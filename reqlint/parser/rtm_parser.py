# ---
# title: reqlint.parser.rtm_parser
# description: RTM(양방향 추적성 매트릭스) 마크다운 문서에서 TraceRow와 구조적 경고를 추출하는 공유 스캐너 기반 파서
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `parse_rtm_file`(65줄)과 `_RtmTableAccumulator`는 SRS 파서의 표 상태기계를 중복 보유하고 있었고
#   `-1` 매직 센티넬과 보이지 않는 제어문자(R009) 누락 결함이 있었다.
#   *리팩터링 2판*(Consolidate Duplicate Logic · Extract Delegate · Replace Magic Literal),
#   *소프트웨어 아키텍처 The Hard Parts*(Connascence of Algorithm/Meaning 제거), *실용주의 프로그래머*(DRY),
#   ISO/IEC/IEEE 29148:2018 §6.5(양방향 추적성), CommonMark 0.31.2, GFM §4.10에 따라
#   `MarkdownTableScanner`, `ColumnSchemaResolver`, `TableTraversalState`를 공유하는 순수 `RtmDocumentParser`로 정리한다.
# [동작] `SourceDocument`에서 REQ ID 추적 행(`TraceRow`)과 미닫힘 펜스·열 개수 불일치·보이지 않는 제어문자(R009) 구조 경고를 추출해 `RtmDocument`를 반환한다.
# [확인] `tests/test_req_lint.py`(test_01/14), `tests/test_req_lint_pbt.py`(test_06/08/09),
#   `tests/test_advanced_quality.py`(EC-03/05/10/23, Round 2 RTM R009), `tests/test_mutation_and_stateful.py`(SM-2)로 검증한다.
# [한계] 마크다운 파이프 표 행만 파싱하며 YAML/CSV 등 비마크다운 RTM 형식은 지원하지 않는다.

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from reqlint.domain.models import Finding, RtmDocument, SourceDocument, TraceRow
from reqlint.domain.text import strip_inline_emphasis_and_code
from reqlint.domain.vocabulary import REQ_ID_RE
from reqlint.parser.block_scanner import MarkdownTableScanner, ScannedTableRow
from reqlint.parser.pipe_table import ColumnSchemaResolver, TableHeaderSchema
from reqlint.parser.table_traversal import TableTraversalState

_FALLBACK_PRIORITY_COLUMN = 1
_FALLBACK_GOAL_COLUMN = 2
_FALLBACK_STANDARD_VERIFY_COLUMN = 5
_MIN_FALLBACK_VERIFY_CELLS = 4


@dataclass(frozen=True)
class _RtmColumnIndices:
    priority_column_index: int | None
    goal_column_index: int | None
    verify_column_index: int | None


def _resolve_rtm_column_indices(
    active_schema: TableHeaderSchema | None,
    cell_count: int,
) -> _RtmColumnIndices:
    if active_schema is not None:
        return _RtmColumnIndices(
            priority_column_index=active_schema.column_map.get("priority"),
            goal_column_index=active_schema.column_map.get("goal"),
            verify_column_index=active_schema.column_map.get("verify"),
        )
    if cell_count > _FALLBACK_STANDARD_VERIFY_COLUMN:
        verify_column_index: int | None = _FALLBACK_STANDARD_VERIFY_COLUMN
    elif cell_count >= _MIN_FALLBACK_VERIFY_CELLS:
        verify_column_index = cell_count - 1
    else:
        verify_column_index = None
    return _RtmColumnIndices(
        priority_column_index=_FALLBACK_PRIORITY_COLUMN,
        goal_column_index=_FALLBACK_GOAL_COLUMN,
        verify_column_index=verify_column_index,
    )


def _extract_stripped_cell(cells: Sequence[str], column_index: int | None) -> str:
    if column_index is None or not (0 <= column_index < len(cells)):
        return ""
    return strip_inline_emphasis_and_code(cells[column_index])


def _extract_trace_row(
    source_path: str,
    scanned_row: ScannedTableRow,
    req_id: str,
    active_schema: TableHeaderSchema | None,
) -> TraceRow:
    cells = scanned_row.cells
    indices = _resolve_rtm_column_indices(active_schema, len(cells))
    return TraceRow(
        file=source_path,
        line=scanned_row.line_number,
        req_id=req_id,
        priority=_extract_stripped_cell(cells, indices.priority_column_index),
        goal_id=_extract_stripped_cell(cells, indices.goal_column_index),
        verify_ref=_extract_stripped_cell(cells, indices.verify_column_index),
    )


class _RtmTableAccumulator:
    """공용 `TableTraversalState`에 표 상태와 R009 구조 검증을 위임하는 RTM 누적기."""

    def __init__(self, source_path: str, schema_resolver: ColumnSchemaResolver) -> None:
        self.source_path = source_path
        self.traversal = TableTraversalState(source_path, schema_resolver, table_label="RTM 표")
        self.trace_rows: list[TraceRow] = []
        self.structural_findings: list[Finding] = []

    def consume_row(self, scanned_row: ScannedTableRow) -> None:
        if self.traversal.advance_table_boundary(scanned_row):
            self.structural_findings.extend(self.traversal.collect_invisible_control_findings(scanned_row))
            return

        first_token = self.traversal.extract_id_token(scanned_row)
        if not REQ_ID_RE.match(first_token):
            self.traversal.record_header_candidate(scanned_row)
            self.structural_findings.extend(self.traversal.collect_invisible_control_findings(scanned_row))
            return

        self.traversal.mark_body_row()
        if self.traversal.is_non_requirement_table:
            self.structural_findings.extend(self.traversal.collect_invisible_control_findings(scanned_row, first_token))
            return

        self.trace_rows.append(
            _extract_trace_row(self.source_path, scanned_row, first_token, self.traversal.active_schema)
        )
        self.structural_findings.extend(self.traversal.collect_row_structural_findings(scanned_row, first_token))


class RtmDocumentParser:
    """RTM `SourceDocument`를 도메인 `RtmDocument`로 변환하는 순수 파서."""

    def __init__(
        self,
        scanner: MarkdownTableScanner | None = None,
        schema_resolver: ColumnSchemaResolver | None = None,
    ) -> None:
        self._scanner = scanner or MarkdownTableScanner()
        self._schema_resolver = schema_resolver or ColumnSchemaResolver()

    def parse(self, document: SourceDocument) -> RtmDocument:
        """RTM 문서를 스캔해 추적 행(`TraceRow`)과 구조적 경고를 추출한다."""
        scan_result = self._scanner.scan(document)
        accumulator = _RtmTableAccumulator(document.source_path, self._schema_resolver)
        accumulator.structural_findings.extend(scan_result.structural_findings)
        for scanned_row in scan_result.rows:
            accumulator.consume_row(scanned_row)
        return RtmDocument(
            source_path=document.source_path,
            trace_rows=tuple(accumulator.trace_rows),
            structural_findings=tuple(accumulator.structural_findings),
        )


def parse_rtm_document(document: SourceDocument) -> RtmDocument:
    """기본 스캐너·리졸버로 단일 RTM 문서를 파싱하는 편의 함수."""
    return RtmDocumentParser().parse(document)

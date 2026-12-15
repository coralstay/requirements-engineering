# ---
# title: reqlint.parser.srs_parser
# description: SRS 마크다운 문서에서 RequirementRow · GoalDefinition · 구조적 진단(R009)을 추출하는 순수 파서
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `parse_srs_file`(102줄·27분기)은 파일 I/O·펜스 상태기계·헤더 매핑·열 폴백 휴리스틱이 한 함수에 뒤섞여 있었고,
#   `-1` 매직 센티넬과 Goal 행 제어문자 R009 누락이 있었다. *리팩터링 2판*(Split Phase · Extract Class · Decompose Conditional ·
#   Replace Magic Literal), *소프트웨어 아키텍처 The Hard Parts*(Connascence of Meaning 제거), *Code Complete 2*(Ch.7 함수 <=65줄 ·
#   CC <= 12), *만들면서 배우는 클린아키텍처*(I/O 없는 순수 파서), ISO/IEC/IEEE 29148:2018(SRS 명세 구조), CommonMark 0.31.2,
#   GFM §4.10(https://github.github.com/gfm/#tables-extension-)에 따라 `TableTraversalState` 위임 기반 `SrsDocumentParser`로 정리한다.
# [동작] `SourceDocument`를 받아 `MarkdownTableScanner`와 `ColumnSchemaResolver`로 표 행을 순회하고,
#   보조 표(EC-25) 제외, 열 수 불일치 경고(EC-23), 보이지 않는 제어문자 경고(EC-16), Goal 정의 위치 추적을 수행해 `SrsDocument`를 반환한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`(EC-05/09/10/16/17/23/25/27),
#   `tests/test_metamorphic_differential_pairwise.py`(MR-2/MR-4), `tests/test_mutation_and_stateful.py`(SM-1)로 검증한다.
# [한계] 마크다운 파이프 표 형식의 요구사항만 파싱하며 자유 산문 단락 내 요구사항은 추출하지 않는다.

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from reqlint.domain.ears import classify_ears
from reqlint.domain.models import (
    Finding,
    GoalDefinition,
    RequirementRow,
    SourceDocument,
    SrsDocument,
)
from reqlint.domain.text import normalize_for_match, strip_inline_emphasis_and_code
from reqlint.domain.vocabulary import GOAL_ID_RE, REQ_ID_RE
from reqlint.parser.block_scanner import MarkdownTableScanner, ScannedTableRow
from reqlint.parser.pipe_table import ColumnSchemaResolver, TableHeaderSchema
from reqlint.parser.table_traversal import TableTraversalState

_FALLBACK_PRIORITY_COLUMN = 1
_FALLBACK_STATEMENT_COLUMN = 2
_FALLBACK_STATEMENT_AFTER_EARS_COLUMN = 3
_MIN_FALLBACK_VERIFY_CELLS = 4


@dataclass(frozen=True)
class _SrsColumnIndices:
    priority_column_index: int | None
    ears_column_index: int | None
    statement_column_index: int | None
    goal_column_index: int | None
    verify_column_index: int | None


def _resolve_priority_column_index(
    active_schema: TableHeaderSchema | None,
    used_indices: set[int],
    cell_count: int,
) -> int | None:
    if active_schema is not None and "priority" in active_schema.column_map:
        return active_schema.column_map["priority"]
    if cell_count <= _FALLBACK_PRIORITY_COLUMN:
        return None
    if active_schema is None or _FALLBACK_PRIORITY_COLUMN not in used_indices:
        return _FALLBACK_PRIORITY_COLUMN
    return None


def _resolve_statement_column_index(
    active_schema: TableHeaderSchema | None,
    ears_column_index: int | None,
    used_indices: set[int],
    cell_count: int,
) -> int | None:
    if active_schema is not None and "statement" in active_schema.column_map:
        return active_schema.column_map["statement"]
    fallback_column = (
        _FALLBACK_STATEMENT_AFTER_EARS_COLUMN
        if ears_column_index is not None and cell_count > _FALLBACK_STATEMENT_AFTER_EARS_COLUMN
        else _FALLBACK_STATEMENT_COLUMN
    )
    if fallback_column < cell_count and fallback_column not in used_indices:
        return fallback_column
    return None


def _resolve_verify_column_index(
    active_schema: TableHeaderSchema | None,
    cell_count: int,
) -> int | None:
    if active_schema is not None:
        return active_schema.column_map.get("verify")
    return cell_count - 1 if cell_count >= _MIN_FALLBACK_VERIFY_CELLS else None


def _resolve_srs_column_indices(
    active_schema: TableHeaderSchema | None,
    cell_count: int,
) -> _SrsColumnIndices:
    """활성 헤더 스키마 또는 헤더 부재 시 위치 기반 폴백 열 인덱스(`int | None`)를 계산한다."""
    used_indices = active_schema.known_column_indices if active_schema is not None else set()
    ears_column_index = active_schema.column_map.get("ears") if active_schema is not None else None
    goal_column_index = active_schema.column_map.get("goal") if active_schema is not None else None

    return _SrsColumnIndices(
        priority_column_index=_resolve_priority_column_index(active_schema, used_indices, cell_count),
        ears_column_index=ears_column_index,
        statement_column_index=_resolve_statement_column_index(active_schema, ears_column_index, used_indices, cell_count),
        goal_column_index=goal_column_index,
        verify_column_index=_resolve_verify_column_index(active_schema, cell_count),
    )


def _extract_cell(cells: Sequence[str], column_index: int | None, strip_markup: bool) -> str | None:
    if column_index is None or not (0 <= column_index < len(cells)):
        return None
    raw_cell = cells[column_index]
    return strip_inline_emphasis_and_code(raw_cell) if strip_markup else raw_cell.strip()


def _build_requirement_row(
    source_path: str,
    scanned_row: ScannedTableRow,
    req_id: str,
    active_schema: TableHeaderSchema | None,
) -> RequirementRow:
    cells = scanned_row.cells
    indices = _resolve_srs_column_indices(active_schema, len(cells))
    priority = _extract_cell(cells, indices.priority_column_index, strip_markup=True) or ""
    declared_ears = _extract_cell(cells, indices.ears_column_index, strip_markup=True)
    statement = _extract_cell(cells, indices.statement_column_index, strip_markup=False) or ""
    goal_id = _extract_cell(cells, indices.goal_column_index, strip_markup=True)
    verify_ref = _extract_cell(cells, indices.verify_column_index, strip_markup=True)

    return RequirementRow(
        file=source_path,
        line=scanned_row.line_number,
        req_id=req_id,
        kind=req_id.split("-", 1)[0],
        priority=priority,
        declared_ears=declared_ears,
        inferred_ears=classify_ears(statement),
        statement=statement,
        goal_id=goal_id,
        verify_ref=verify_ref,
    )


class _SrsTableAccumulator:
    """공용 `TableTraversalState`에 표 상태와 R009 구조 검증을 위임하는 SRS 누적기."""

    def __init__(self, source_path: str, schema_resolver: ColumnSchemaResolver) -> None:
        self.source_path = source_path
        self.traversal = TableTraversalState(source_path, schema_resolver, table_label="표")
        self.requirements: list[RequirementRow] = []
        self.goal_definitions: list[GoalDefinition] = []
        self.structural_findings: list[Finding] = []

    def _is_goal_definition_table(self) -> bool:
        active_schema = self.traversal.active_schema
        if active_schema is None:
            return False
        schema_keys = set(active_schema.column_map.keys())
        return "goal" in schema_keys and not (schema_keys & {"priority", "statement", "verify", "ears"})

    def _extract_goal_token(self, cells: Sequence[str], id_token: str) -> str | None:
        if GOAL_ID_RE.match(id_token):
            return id_token
        active_schema = self.traversal.active_schema
        if not self._is_goal_definition_table() or active_schema is None:
            return None
        goal_column_index = active_schema.column_map["goal"]
        if not (0 <= goal_column_index < len(cells)):
            return None
        candidate = strip_inline_emphasis_and_code(normalize_for_match(cells[goal_column_index]))
        return candidate if GOAL_ID_RE.match(candidate) else None

    def consume_row(self, scanned_row: ScannedTableRow) -> None:
        if self.traversal.advance_table_boundary(scanned_row):
            self.structural_findings.extend(self.traversal.collect_invisible_control_findings(scanned_row))
            return

        first_token = self.traversal.extract_id_token(scanned_row)
        goal_token = self._extract_goal_token(scanned_row.cells, first_token)
        if goal_token is not None:
            self._record_goal(scanned_row, goal_token)
            return

        if not REQ_ID_RE.match(first_token):
            self.traversal.record_header_candidate(scanned_row)
            self.structural_findings.extend(self.traversal.collect_invisible_control_findings(scanned_row))
            return

        self._record_requirement(scanned_row, first_token)

    def _record_goal(self, scanned_row: ScannedTableRow, goal_id: str) -> None:
        self.traversal.mark_body_row()
        self.goal_definitions.append(
            GoalDefinition(
                goal_id=goal_id,
                source_path=self.source_path,
                line_number=scanned_row.line_number,
            )
        )
        self.structural_findings.extend(self.traversal.collect_row_structural_findings(scanned_row, goal_id))

    def _record_requirement(self, scanned_row: ScannedTableRow, req_id: str) -> None:
        self.traversal.mark_body_row()
        if self.traversal.is_non_requirement_table:
            self.structural_findings.extend(self.traversal.collect_invisible_control_findings(scanned_row, req_id))
            return
        self.requirements.append(
            _build_requirement_row(self.source_path, scanned_row, req_id, self.traversal.active_schema)
        )
        self.structural_findings.extend(self.traversal.collect_row_structural_findings(scanned_row, req_id))


class SrsDocumentParser:
    """SRS `SourceDocument`를 도메인 `SrsDocument`로 변환하는 순수 파서."""

    def __init__(
        self,
        scanner: MarkdownTableScanner | None = None,
        schema_resolver: ColumnSchemaResolver | None = None,
    ) -> None:
        self._scanner = scanner or MarkdownTableScanner()
        self._schema_resolver = schema_resolver or ColumnSchemaResolver()

    def parse(self, document: SourceDocument) -> SrsDocument:
        """문서를 스캔해 요구사항 행, Goal 정의, 구조적 경고를 추출한다."""
        scan_result = self._scanner.scan(document)
        accumulator = _SrsTableAccumulator(document.source_path, self._schema_resolver)
        accumulator.structural_findings.extend(scan_result.structural_findings)
        for scanned_row in scan_result.rows:
            accumulator.consume_row(scanned_row)

        return SrsDocument(
            source_path=document.source_path,
            requirements=tuple(accumulator.requirements),
            goal_definitions=tuple(accumulator.goal_definitions),
            structural_findings=tuple(accumulator.structural_findings),
        )


def parse_srs_document(document: SourceDocument) -> SrsDocument:
    """기본 스캐너·리졸버로 단일 SRS 문서를 파싱하는 편의 함수."""
    return SrsDocumentParser().parse(document)

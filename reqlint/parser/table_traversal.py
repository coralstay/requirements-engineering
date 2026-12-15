# ---
# title: reqlint.parser.table_traversal
# description: SRS·RTM 파서 공용 마크다운 표 헤더 상태기계 및 행 단위 R009 구조 무결성 검증기
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `_SrsTableAccumulator`와 `_RtmTableAccumulator`가 표 상태기계를 중복 보유했고, ID 셀의 비가시 제어문자
#   (`FR-\u200b002`, `G-\u200b002`)가 `REQ_ID_RE`/`GOAL_ID_RE` 불일치를 유발해 행 자체가 무음 증발하며 헤더·구분선·비매칭 행의
#   BiDi/제어문자 R009 검증이 누락되었다. Martin Fowler *리팩터링 2판*(Consolidate Duplicate Logic · Extract Delegate),
#   Neal Ford *소프트웨어 아키텍처 The Hard Parts*(Connascence of Algorithm 제거), *굳코드 배드코드*(입력 정규화 일관성 · Fail-Closed),
#   CVE-2021-42574(Unicode BiDi UAX #9), MITRE CWE-150, OWASP ASVS v5.0, CommonMark 0.31.2 §2.3에 근거해 전수 검증기로 강화한다.
# [동작] `detect_invisible_control_finding`과 `TableTraversalState`가 ID 토큰을 정규화해 무음 증발을 차단하고,
#   요구사항·Goal·RTM 행은 물론 헤더·구분선·보조 표·비매칭 행까지 모든 스캔 표 행에 R009 비가시 제어문자 검증을 강제한다.
# [확인] `tests/test_advanced_quality.py`(RTM·SRS Goal·헤더·ID 비가시 제어문자 R009 회귀, EC-16/23/25) 및
#   `tests/test_architectural_fitness.py`(FF-1~FF-3)로 검증한다.
# [한계] 마크다운 파이프 표의 행 단위 구조 검증을 담당하며, 문서 수준 코드 펜스·HTML 주석 미닫힘은 `MarkdownTableScanner`가 처리한다.

from __future__ import annotations

from reqlint.domain.enums import Severity
from reqlint.domain.models import Finding
from reqlint.domain.text import (
    has_invisible_control_chars,
    normalize_for_match,
    strip_inline_emphasis_and_code,
)
from reqlint.parser.block_scanner import ScannedTableRow
from reqlint.parser.pipe_table import ColumnSchemaResolver, TableHeaderSchema


def detect_invisible_control_finding(
    raw_line: str,
    source_path: str,
    line_number: int,
    req_id: str,
) -> Finding | None:
    """보이지 않는 제어문자(NUL/ZWSP/중간 BOM/BiDi)가 포함되면 R009 구조 경고를 생성한다."""
    if not has_invisible_control_chars(raw_line):
        return None
    return Finding(
        file=source_path,
        line=line_number,
        level=Severity.WARNING.value,
        code="R009",
        req_id=req_id,
        message="보이지 않는 제어문자(NUL/ZWSP/중간 BOM/BiDi)가 포함되었습니다(모호어·식별자 위장 위험)",
    )


class TableTraversalState:
    """SRS와 RTM 파서가 공유하는 표 경계·헤더 스키마·R009 구조 검증 위임 객체."""  # ---- 1

    def __init__(
        self,
        source_path: str,
        schema_resolver: ColumnSchemaResolver,
        table_label: str = "표",
    ) -> None:
        self.source_path = source_path
        self._schema_resolver = schema_resolver
        self._table_label = table_label
        self.active_schema: TableHeaderSchema | None = None
        self.pending_header_cells: tuple[str, ...] | None = None
        self.in_table_body: bool = False

    def reset_table(self) -> None:
        self.active_schema = None
        self.pending_header_cells = None
        self.in_table_body = False

    def advance_table_boundary(self, scanned_row: ScannedTableRow) -> bool:
        """새 표 초기화와 구분선 헤더 확정을 처리하고, 구분선 행이면 `True`를 반환한다."""
        if scanned_row.starts_new_table:
            self.reset_table()
        if not scanned_row.is_separator:
            return False
        if self.pending_header_cells is not None:
            self.active_schema = self._schema_resolver.resolve(self.pending_header_cells)
            self.pending_header_cells = None
        self.in_table_body = True
        return True

    def extract_id_token(self, scanned_row: ScannedTableRow) -> str:
        """활성 스키마의 ID 열(없으면 0번 열)에서 비가시 제어문자를 정규화한 식별자 토큰을 추출한다."""
        id_column_index = self.active_schema.column_map.get("id", 0) if self.active_schema is not None else 0
        id_cell = (
            scanned_row.cells[id_column_index]
            if id_column_index < len(scanned_row.cells)
            else scanned_row.cells[0]
        )
        return strip_inline_emphasis_and_code(normalize_for_match(id_cell))

    def record_header_candidate(self, scanned_row: ScannedTableRow) -> None:
        """비데이터 행을 헤더 후보로 기록하고, 본문 진입 전이면 즉시 스키마를 해석한다."""
        self.pending_header_cells = scanned_row.cells
        if not self.in_table_body:
            self.active_schema = self._schema_resolver.resolve(scanned_row.cells)

    def mark_body_row(self) -> None:
        """현재 표가 본문 영역에 진입했음을 표시하고 대기 헤더를 비운다."""
        self.in_table_body = True
        self.pending_header_cells = None

    @property
    def is_non_requirement_table(self) -> bool:
        return self.active_schema is not None and not self.active_schema.is_requirement_table

    def collect_invisible_control_findings(self, scanned_row: ScannedTableRow, entity_id: str = "DOC") -> list[Finding]:
        """헤더·구분선·보조 표·비매칭 행에서도 보이지 않는 제어문자(R009)를 누락 없이 검사한다."""
        control_finding = detect_invisible_control_finding(
            scanned_row.raw_line,
            self.source_path,
            scanned_row.line_number,
            entity_id,
        )
        return [control_finding] if control_finding is not None else []

    def collect_row_structural_findings(self, scanned_row: ScannedTableRow, entity_id: str) -> list[Finding]:
        """열 개수 불일치와 보이지 않는 제어문자(R009)를 모든 표 행에 일관되게 검사한다."""
        findings: list[Finding] = []
        if self.active_schema is not None and len(scanned_row.cells) != self.active_schema.column_count:
            findings.append(
                Finding(
                    file=self.source_path,
                    line=scanned_row.line_number,
                    level=Severity.WARNING.value,
                    code="R009",
                    req_id=entity_id,
                    message=(
                        f"{self._table_label} 열 개수가 헤더({self.active_schema.column_count}열)와 일치하지 않습니다"
                        f"(현재 {len(scanned_row.cells)}열 — 셀 내 이스케이프 누락 파이프 `|` 확인 필요)"
                    ),
                )
            )
        control_finding = detect_invisible_control_finding(
            scanned_row.raw_line,
            self.source_path,
            scanned_row.line_number,
            entity_id,
        )
        if control_finding is not None:
            findings.append(control_finding)
        return findings


# ======== 노트 ========
# 1 단일 진실 표 순회 위임 (Connascence of Algorithm 제거)
#   설명: SRS 요구사항 행, SRS Goal 행, RTM 추적 행이 모두 `TableTraversalState.collect_row_structural_findings`를
#   경유하므로 BiDi/ZWSP/NUL 제어문자나 열 수 불일치가 특정 표 유형에서만 무음 통과하는 회귀를 구조적으로 차단한다.
#   관련: reqlint/parser/srs_parser.py, reqlint/parser/rtm_parser.py, tests/test_advanced_quality.py(test_r2_r009_invisible_control_chars_detected_on_rtm_and_srs_goal_rows)
#   개념: 알고리즘 동결 제거(Connascence of Algorithm), 위임, 구조 무결성

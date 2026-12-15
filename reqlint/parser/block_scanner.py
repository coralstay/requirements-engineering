# ---
# title: reqlint.parser.block_scanner
# description: CommonMark 0.31.2 펜스·4공백/탭 코드 블록·리스트 중첩 펜스·HTML 주석 및 GFM 표 행 공유 상태기계
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `parse_srs_file`과 `parse_rtm_file`이 펜스·줄 스캔·표 경계 상태기계를 중복 보유했고,
#   `_consume_html_comment_token`이 닫힘 없는 `<!--` 반복 줄에서 매번 줄 끝까지 `line.find("-->", ...)`를 반복해
#   O(n^2) CPU DoS(CWE-407/CWE-1333)가 발생했으며, 백틱 스팬 색인기가 `reqlint.domain.text`와 분리되어 있었다.
#   *리팩터링 2판*(Extract Class · Consolidate Duplicate Logic), *실용주의 프로그래머*(DRY · Fail Early),
#   *데이터 중심 어플리케이션 설계*(알고리즘 확장성), *굳코드 배드코드*(방어적 선형 시간 보장),
#   OWASP ASVS v5.0(Resource Exhaustion), NIST SP 800-218 SSDF(PW.5), MITRE CWE-407/CWE-1333,
#   CommonMark 0.31.2 §4.4/§4.5/§4.6/§6.1(https://spec.commonmark.org/0.31.2/) 및 GFM §4.10에 따라 선형 단일 스캐너로 통합한다.
# [동작] `MarkdownTableScanner.scan(document)`이 `reqlint.domain.text`의 공유 O(n) 백틱 스팬 스캐너와 단조 `no_more_comment_closes`
#   상태를 이용해 비활성 블록(코드 펜스·들여쓰기 코드·HTML 주석)을 진정한 O(n) 단일 패스로 제거하고 표 행과 `R009` 경고를 생성한다.
# [확인] `tests/test_req_lint.py`(test_03), `tests/test_req_lint_pbt.py`(test_05),
#   `tests/test_advanced_quality.py`(EC-05/10, Round 5 30k `<!--` 선형 성능 벤치), `tests/test_mutation_and_stateful.py`(SM-1)로 검증한다.
# [한계] Setext 제목이나 인용구(`>`) 내부에 중첩된 마크다운 표는 요구사항 표 대상으로 지원하지 않는다.

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from reqlint.domain.enums import Severity
from reqlint.domain.models import Finding, SourceDocument
from reqlint.domain.text import (
    consume_backtick_span,
    index_backtick_runs,
    is_escaped_markdown_special,
)
from reqlint.domain.value_objects import ActiveCodeFence
from reqlint.domain.vocabulary import (
    CODE_FENCE_LINE_PATTERN,
    LIST_ITEM_MARKER_PATTERN,
    LIST_NESTED_FENCE_PATTERN,
)
from reqlint.parser.pipe_table import is_separator_row, split_pipe_row


@dataclass(frozen=True)
class ScannedTableRow:
    """스캐너가 비활성 블록을 걸러낸 뒤 방출하는 단일 표 행."""

    line_number: int
    raw_line: str
    cells: tuple[str, ...]
    is_separator: bool
    starts_new_table: bool


@dataclass(frozen=True)
class BlockScanResult:
    """문서 전체 스캔 결과(추출된 표 행 튜플 및 구조적 진단 목록)."""

    rows: tuple[ScannedTableRow, ...]
    structural_findings: tuple[Finding, ...]


def match_fence_open(normalized_line: str, line_number: int, list_content_indent: int = 0) -> ActiveCodeFence | None:
    """CommonMark §4.5 코드 펜스 열림 줄인지 판정해 `ActiveCodeFence`를 반환한다."""
    fence_match = CODE_FENCE_LINE_PATTERN.match(normalized_line)
    if fence_match is None and list_content_indent > 0:
        nested_match = LIST_NESTED_FENCE_PATTERN.match(normalized_line)
        if nested_match is not None and len(nested_match.group(1)) <= list_content_indent + 3:
            fence_match = nested_match
    if fence_match is None:
        return None
    leading_spaces, marker, info_string = fence_match.group(1), fence_match.group(2), fence_match.group(3)
    if marker[0] == "`" and "`" in info_string:
        return None
    return ActiveCodeFence(
        fence_char=marker[0],
        opening_fence_length=len(marker),
        opening_line_number=line_number,
        indent_width=len(leading_spaces),
    )


def is_fence_close(normalized_line: str, active_code_fence: ActiveCodeFence) -> bool:
    """열린 코드 펜스를 닫는 CommonMark §4.5 종료 줄인지 판정한다."""
    closing_match = CODE_FENCE_LINE_PATTERN.match(normalized_line)
    if closing_match is None and active_code_fence.indent_width > 0:
        nested_match = LIST_NESTED_FENCE_PATTERN.match(normalized_line)
        if nested_match is not None and len(nested_match.group(1)) <= active_code_fence.indent_width + 3:
            closing_match = nested_match
    if closing_match is None:
        return False
    marker, trailing = closing_match.group(2), closing_match.group(3)
    return (
        marker[0] == active_code_fence.fence_char
        and len(marker) >= active_code_fence.opening_fence_length
        and trailing.strip() == ""
    )


def _consume_html_comment_token(
    line: str,
    scan_index: int,
    allow_block_open: bool,
    no_more_comment_closes: bool = False,
) -> tuple[int, str, bool, bool]:
    """`<!--` 위치에서 단일 줄 주석 제거 또는 다중 줄 HTML 블록 시작을 O(1) 분할상환으로 판정한다(CWE-407)."""
    if not no_more_comment_closes:
        close_index = line.find("-->", scan_index + 2)
        if close_index != -1:
            return close_index + 3, "", False, False
        no_more_comment_closes = True
    if allow_block_open and scan_index <= 3 and line[:scan_index] == " " * scan_index:
        return len(line), "", True, no_more_comment_closes
    return scan_index + 4, "<!--", False, no_more_comment_closes


def _scan_line_outside_code_spans(line: str, allow_block_open: bool) -> tuple[str, bool]:
    """인라인 백틱 코드 스팬(CommonMark §6.1)을 보존하며 `<!-- ... -->` 주석을 O(n)으로 제거한다."""  # ---- 1
    runs_by_length = index_backtick_runs(line) if "`" in line else {}
    cursor_by_length: dict[int, int] = {}
    output_parts: list[str] = []
    scan_index = 0
    line_length = len(line)
    no_more_comment_closes = False

    while scan_index < line_length:
        if is_escaped_markdown_special(line, scan_index):
            output_parts.append(line[scan_index : scan_index + 2])
            scan_index += 2
        elif line[scan_index] == "`":
            next_index, _ = consume_backtick_span(line, scan_index, runs_by_length, cursor_by_length)
            output_parts.append(line[scan_index:next_index])
            scan_index = next_index
        elif line.startswith("<!--", scan_index):
            next_index, literal, opened_block, no_more_comment_closes = _consume_html_comment_token(
                line, scan_index, allow_block_open, no_more_comment_closes
            )
            if opened_block:
                return "".join(output_parts), True
            if literal:
                output_parts.append(literal)
            scan_index = next_index
        else:
            output_parts.append(line[scan_index])
            scan_index += 1

    return "".join(output_parts), False


def _strip_html_comments(line: str, in_html_comment: bool) -> tuple[str, bool]:
    """단일·다중 줄 HTML 주석(`<!-- ... -->`, CommonMark §4.6)을 인라인 코드 스팬(§6.1) 보존 하에 제거한다."""
    working = line
    allow_block_open = True
    if in_html_comment:
        close_index = working.find("-->")
        if close_index == -1:
            return "", True
        working = working[close_index + 3 :]
        allow_block_open = False

    if "<!--" not in working:
        return working, False
    return _scan_line_outside_code_spans(working, allow_block_open=allow_block_open)


@dataclass(frozen=True)
class _PendingOptionalHeader:
    """외곽 `|` 생략 GFM 표의 구분선 확인 전 대기 헤더 값 객체(Connascence of Position 제거)."""

    line_number: int
    raw_line: str
    cells: tuple[str, ...]


class _ScannerState:
    """`MarkdownTableScanner.scan` 내부의 단일 패스 전이 상태 캡슐화 객체."""

    def __init__(self) -> None:
        self.active_code_fence: ActiveCodeFence | None = None
        self.html_comment_open_line: int | None = None
        self.list_content_indent: int = 0
        self.table_broken: bool = True
        self.in_optional_pipe_table: bool = False
        self.pending_optional_header: _PendingOptionalHeader | None = None
        self.rows: list[ScannedTableRow] = []

    def break_table(self) -> None:
        self.table_broken = True
        self.in_optional_pipe_table = False
        self.pending_optional_header = None

    def emit_row(self, line_number: int, raw_line: str, cells: list[str] | tuple[str, ...], separator: bool) -> None:
        self.rows.append(
            ScannedTableRow(
                line_number=line_number,
                raw_line=raw_line,
                cells=tuple(cells),
                is_separator=separator,
                starts_new_table=self.table_broken,
            )
        )
        self.table_broken = False


class MarkdownTableScanner:
    """CommonMark 0.31.2 비활성 블록 필터링 + GFM §4.10 파이프 표 공유 스캐너."""  # ---- 2

    def scan(self, document: SourceDocument) -> BlockScanResult:
        """문서 줄 스트림을 O(n) 단일 패스로 스캔해 표 행과 미닫힘 펜스 경고를 반환한다."""
        state = _ScannerState()
        for line_number, raw_line_with_newline in enumerate(document.lines, start=1):
            normalized_line = unicodedata.normalize("NFC", raw_line_with_newline.rstrip("\r\n"))
            self._process_line(state, line_number, normalized_line)

        structural_findings: list[Finding] = []
        if state.active_code_fence is not None:
            structural_findings.append(
                Finding(
                    file=document.source_path,
                    line=state.active_code_fence.opening_line_number,
                    level=Severity.WARNING.value,
                    code="R009",
                    req_id="DOC",
                    message="닫히지 않은 코드 펜스가 파일 끝까지 이어집니다(후속 요구사항 누락 위험)",
                )
            )
        if state.html_comment_open_line is not None:
            structural_findings.append(
                Finding(
                    file=document.source_path,
                    line=state.html_comment_open_line,
                    level=Severity.WARNING.value,
                    code="R009",
                    req_id="DOC",
                    message="닫히지 않은 HTML 주석(`<!--`)이 파일 끝까지 이어집니다(후속 요구사항 누락 위험)",
                )
            )
        return BlockScanResult(
            rows=tuple(state.rows),
            structural_findings=tuple(structural_findings),
        )

    def _process_line(self, state: _ScannerState, line_number: int, normalized_line: str) -> None:
        if state.active_code_fence is not None:
            if is_fence_close(normalized_line, state.active_code_fence):
                state.active_code_fence = None
            return

        was_in_html_comment = state.html_comment_open_line is not None
        effective_line, now_in_html_comment = _strip_html_comments(normalized_line, was_in_html_comment)
        if now_in_html_comment and not was_in_html_comment:
            state.html_comment_open_line = line_number
        elif not now_in_html_comment:
            state.html_comment_open_line = None
        if not effective_line.strip():
            state.break_table()
            return

        if self._handle_list_and_code_blocks(state, line_number, effective_line):
            return

        self._handle_table_line(state, line_number, effective_line)

    def _handle_list_and_code_blocks(
        self,
        state: _ScannerState,
        line_number: int,
        effective_line: str,
    ) -> bool:
        list_match = LIST_ITEM_MARKER_PATTERN.match(effective_line)
        if list_match is not None:
            state.list_content_indent = list_match.end()
            state.break_table()
            return True

        leading_spaces = len(effective_line) - len(effective_line.lstrip(" "))
        if state.list_content_indent > 0 and leading_spaces < state.list_content_indent and not effective_line.startswith("\t"):
            state.list_content_indent = 0

        opened_fence = match_fence_open(effective_line, line_number, state.list_content_indent)
        if opened_fence is not None:
            state.active_code_fence = opened_fence
            state.break_table()
            return True

        if effective_line.startswith(("\t", "    ")):
            state.break_table()
            return True
        return False

    def _handle_table_line(self, state: _ScannerState, line_number: int, effective_line: str) -> None:
        outer_pipe_cells = split_pipe_row(effective_line, allow_outer_pipe_optional=False)
        if outer_pipe_cells is not None:
            state.pending_optional_header = None
            state.in_optional_pipe_table = False
            state.emit_row(line_number, effective_line, outer_pipe_cells, is_separator_row(outer_pipe_cells))
            return

        optional_cells = split_pipe_row(effective_line, allow_outer_pipe_optional=True)
        if optional_cells is None:
            state.break_table()
            return

        if is_separator_row(optional_cells) and state.pending_optional_header is not None:
            pending_header = state.pending_optional_header
            state.pending_optional_header = None
            state.in_optional_pipe_table = True
            state.emit_row(pending_header.line_number, pending_header.raw_line, pending_header.cells, separator=False)
            state.emit_row(line_number, effective_line, optional_cells, separator=True)
            return

        if state.in_optional_pipe_table:
            state.emit_row(line_number, effective_line, optional_cells, is_separator_row(optional_cells))
            return

        state.break_table()
        state.pending_optional_header = _PendingOptionalHeader(
            line_number=line_number,
            raw_line=effective_line,
            cells=tuple(optional_cells),
        )


# ======== 노트 ========
# 1 인라인 코드 스팬 보호 및 O(n) HTML 주석 스캔 (CommonMark §4.6/§6.1 · MITRE CWE-407/CWE-1333)
#   설명: `reqlint.domain.text`의 O(n) 백틱 색인기를 공유해 인라인 코드 스팬을 보존하고, `no_more_comment_closes` 단조 플래그로
#   닫힘 없는 `<!--` 반복 줄의 O(n^2) 재탐색 CPU DoS를 차단하며, 다중 줄 HTML 주석 블록은 `^ {0,3}<!--`일 때만 연다.
#   관련: reqlint/domain/text.py, tests/test_advanced_quality.py(test_r1_html_comment_inline_code_span_and_unclosed_r009), CommonMark 0.31.2 §4.6/§6.1
#   개념: 선형 시간 보장, 분할상환 O(1) 주석 스캔, HTML 블록 경계
# 2 CommonMark 0.31.2 비활성 블록 + GFM §4.10 통합 상태기계 (EC-05, EC-10)
#   설명: 0~3 공백 펜스(탭 제외), 리스트 하위 중첩 펜스, 4공백/탭 들여쓰기 코드 블록, 단일/다중 줄 HTML 주석,
#   외곽 `|` 생략 GFM 표(헤더+구분선 확인 시에만 활성화), 미닫힘 펜스·미닫힘 HTML 주석 R009 경고를 단일 클래스에서 일관 처리한다.
#   관련: reqlint/parser/srs_parser.py, reqlint/parser/rtm_parser.py, tests/test_mutation_and_stateful.py(SM-1)
#   개념: 상태기계, 단일 진실 파서, Fail Early

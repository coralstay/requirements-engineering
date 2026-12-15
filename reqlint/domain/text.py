# ---
# title: reqlint.domain.text
# description: 유니코드 NFC 정규화·유니코드 범주 기반 제어문자 방어·CommonMark §6.1 O(n) 코드 스팬 마스킹·인라인 언래핑 순수 함수
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `mask_inline_code_spans`의 `(`+)([^`]*?)\1` 정규식은 `` ``a ` b`` `` 같은 CommonMark §6.1 이중 백틱 스팬에서
#   스팬 패리티를 뒤집어 R002/R003/R004를 우회(CWE-185)했고, 고정 15자 제어문자 목록은 Soft Hyphen(`U+00AD`),
#   Trojan Source ALM(`U+061C`, CVE-2021-42574), CGJ(`U+034F`), ANSI CSI(`T\x1b[0mBD`)를 놓쳤다.
#   *읽기 쉬운 코드*(Ch.2-3 명확한 이름), *굳코드 배드코드*(멱등 함수 · 구문 분석기 일관성 · Fail-Closed), *실용주의 프로그래머*(DRY),
#   CommonMark 0.31.2 §2.3/§6.1/§6.5(https://spec.commonmark.org/0.31.2/), CVE-2021-42574(Unicode BiDi UAX #9),
#   MITRE CWE-150/CWE-185, OWASP ASVS v5.0, RFC 3629, ISO/IEC/IEEE 29148(N:M 추적성)에 근거해 순수 도메인 텍스트 유틸리티로 정립한다.
# [동작] `is_invisible_control_char`·`has_invisible_control_chars`·`normalize_for_match`(NFC + ANSI/Cf/Cc/CGJ 제거 + `<br>` 공백화),
#   `index_backtick_runs`·`consume_backtick_span`·`is_escaped_markdown_special`·`mask_inline_code_spans`(CommonMark §6.1 O(n) 공유 스캐너),
#   `strip_inline_emphasis_and_code`(멱등 언래핑), `extract_goal_ids`, `extract_verify_tokens`, `is_empty_reference`를 제공한다.
# [확인] `tests/test_req_lint_pbt.py`(strip_ticks 멱등성·NFC/NFD 동치), `tests/test_advanced_quality.py`(EC-16/26/27, Round 5),
#   `tests/test_mutation_and_stateful.py`(AST 변이 살해)로 검증한다.
# [한계] 중첩 대괄호를 포함하는 비표준 마크다운 링크 문법은 단순 1단계 `[label](url)` 형식만 언래핑한다.

from __future__ import annotations

import re
import unicodedata

from reqlint.domain.vocabulary import (
    ALLOWED_CONTROL_WHITESPACE,
    ANSI_ESCAPE_SEQUENCE_RE,
    COMBINING_GRAPHEME_JOINER,
    HTML_BR_RE,
    MARKDOWN_LINK_PATTERN,
    PLACEHOLDER_VALUES,
    POTENTIAL_INVISIBLE_CONTROL_RE,
    VERIFY_TOKEN_PATTERN,
)


def is_invisible_control_char(char: str) -> bool:
    """유니코드 일반 범주(`Cf`·`\\t`/`\\n`/`\\r` 제외 `Cc`) 및 CGJ(`U+034F`) 비가시 제어문자를 판정한다."""  # ---- 1
    if char in ALLOWED_CONTROL_WHITESPACE:
        return False
    return char == COMBINING_GRAPHEME_JOINER or unicodedata.category(char) in ("Cf", "Cc")


def has_invisible_control_chars(text: str) -> bool:
    """NUL·ZWSP·Soft Hyphen(`U+00AD`)·ALM(`U+061C`)·BiDi·CGJ·ANSI 제어문자 포함 여부를 반환한다."""
    return any(
        is_invisible_control_char(match.group(0))
        for match in POTENTIAL_INVISIBLE_CONTROL_RE.finditer(text)
    )


def _strip_invisible_controls(text: str) -> str:
    without_ansi = ANSI_ESCAPE_SEQUENCE_RE.sub("", text) if "\x1b" in text else text
    return POTENTIAL_INVISIBLE_CONTROL_RE.sub(
        lambda match: "" if is_invisible_control_char(match.group(0)) else match.group(0),
        without_ansi,
    )


def normalize_for_match(text: str) -> str:
    """유니코드 NFC 정규화, ANSI·보이지 않는 제어문자 제거, `<br>` 공백 치환을 수행한다."""
    normalized = unicodedata.normalize("NFC", text)
    stripped_control = _strip_invisible_controls(normalized)
    return HTML_BR_RE.sub(" ", stripped_control).strip()


def is_escaped_markdown_special(line: str, scan_index: int) -> bool:
    """백슬래시로 이스케이프된 백슬래시(`\\\\`) 또는 백틱(`\\``) 위치인지 판정한다."""
    return line[scan_index] == "\\" and scan_index + 1 < len(line) and line[scan_index + 1] in ("\\", "`")


def index_backtick_runs(line: str) -> dict[int, list[tuple[int, int]]]:
    """O(n) 단일 패스로 줄 내 연속 백틱 구간(CommonMark §6.1)을 길이별로 색인한다."""  # ---- 2
    runs_by_length: dict[int, list[tuple[int, int]]] = {}
    scan_index = 0
    line_length = len(line)
    while scan_index < line_length:
        if line[scan_index] != "`":
            scan_index += 1
            continue
        run_end = scan_index + 1
        while run_end < line_length and line[run_end] == "`":
            run_end += 1
        runs_by_length.setdefault(run_end - scan_index, []).append((scan_index, run_end))
        scan_index = run_end
    return runs_by_length


def _find_matching_code_span_end(
    run_end: int,
    tick_length: int,
    runs_by_length: dict[int, list[tuple[int, int]]],
    cursor_by_length: dict[int, int],
) -> int | None:
    """`run_end` 이후 동일 길이의 첫 닫힘 백틱 구간 끝 인덱스를 분할상환 O(1)로 찾는다."""
    candidates = runs_by_length.get(tick_length, [])
    cursor = cursor_by_length.get(tick_length, 0)
    while cursor < len(candidates) and candidates[cursor][0] < run_end:
        cursor += 1
    cursor_by_length[tick_length] = cursor
    if cursor >= len(candidates):
        return None
    return candidates[cursor][1]


def consume_backtick_span(
    line: str,
    scan_index: int,
    runs_by_length: dict[int, list[tuple[int, int]]],
    cursor_by_length: dict[int, int],
) -> tuple[int, bool]:
    """백틱 구간을 소비해 `(다음 인덱스, 짝이 맞는 코드 스팬 여부)`를 반환한다(CommonMark §6.1)."""
    line_length = len(line)
    run_end = scan_index + 1
    while run_end < line_length and line[run_end] == "`":
        run_end += 1
    span_end = _find_matching_code_span_end(run_end, run_end - scan_index, runs_by_length, cursor_by_length)
    if span_end is not None:
        return span_end, True
    return run_end, False


def mask_inline_code_spans(text: str) -> str:
    """CommonMark §6.1 선형 백틱 스캐너로 인라인 코드 스팬 내용을 공백으로 마스킹한다."""
    if "`" not in text:
        return text
    runs_by_length = index_backtick_runs(text)
    cursor_by_length: dict[int, int] = {}
    output_parts: list[str] = []
    scan_index = 0
    text_length = len(text)

    while scan_index < text_length:
        if is_escaped_markdown_special(text, scan_index):
            output_parts.append(text[scan_index : scan_index + 2])
            scan_index += 2
        elif text[scan_index] == "`":
            next_index, matched_span = consume_backtick_span(text, scan_index, runs_by_length, cursor_by_length)
            output_parts.append(" " if matched_span else text[scan_index:next_index])
            scan_index = next_index
        else:
            output_parts.append(text[scan_index])
            scan_index += 1
    return "".join(output_parts)


def _unwrap_matching_backticks(text: str) -> str:
    if not (text.startswith("`") and text.endswith("`")):
        return text
    leading_ticks = len(text) - len(text.lstrip("`"))
    trailing_ticks = len(text) - len(text.rstrip("`"))
    if leading_ticks == len(text):
        return "" if leading_ticks % 2 == 0 else text
    if leading_ticks != trailing_ticks:
        return text
    delimiter = "`" * leading_ticks
    inner = text[leading_ticks:-trailing_ticks]
    if delimiter not in inner:
        return inner.strip()
    return text


_EMPHASIS_MARKER_SPECS: tuple[tuple[str, int, bool], ...] = (
    ("**", 4, False),
    ("__", 4, False),
    ("*", 2, False),
    ("_", 3, True),
)


def _unwrap_single_emphasis_marker(text: str, marker: str, min_length: int, reject_edge_spaces: bool) -> str | None:
    if len(text) < min_length or not (text.startswith(marker) and text.endswith(marker)):
        return None
    marker_length = len(marker)
    inner = text[marker_length:-marker_length]
    if marker in inner:
        return None
    if reject_edge_spaces and (inner.startswith(" ") or inner.endswith(" ")):
        return None
    return inner.strip()


def _unwrap_matching_emphasis(text: str) -> str:
    for marker, min_length, reject_edge_spaces in _EMPHASIS_MARKER_SPECS:
        unwrapped = _unwrap_single_emphasis_marker(text, marker, min_length, reject_edge_spaces)
        if unwrapped is not None:
            return unwrapped
    return text


def _unwrap_markdown_link(text: str) -> str:
    link_match = MARKDOWN_LINK_PATTERN.match(text)
    if link_match is None:
        return text
    return link_match.group(1).strip()


def strip_inline_emphasis_and_code(raw_value: str) -> str:
    """셀 양끝 공백, 마크다운 링크, 백틱 스팬, 굵게/기울임 강조를 멱등하게 제거한다."""  # ---- 3
    cleaned = raw_value.strip()
    while True:
        previous_cleaned = cleaned
        cleaned = _unwrap_markdown_link(cleaned)
        cleaned = _unwrap_matching_emphasis(cleaned)
        cleaned = _unwrap_matching_backticks(cleaned)
        if cleaned == previous_cleaned:
            return cleaned


def is_empty_reference(reference_value: str | None) -> bool:
    """검증·목표 참조 셀이 비어 있거나 플레이스홀더(`-`, `N/A`, `미정` 등)인지 판정한다."""
    if reference_value is None:
        return True
    normalized = normalize_for_match(strip_inline_emphasis_and_code(reference_value)).lower()
    return normalized in PLACEHOLDER_VALUES


def extract_goal_ids(raw_goal_cell: str | None) -> tuple[str, ...]:
    """쉼표/세미콜론으로 구분된 단일 또는 복수 상위 목표 ID 셀을 정규화 튜플로 추출한다."""
    if raw_goal_cell is None:
        return ()
    stripped_whole = strip_inline_emphasis_and_code(raw_goal_cell)
    if not stripped_whole:
        return ()
    parts = [strip_inline_emphasis_and_code(token) for token in re.split(r"[,;]+", raw_goal_cell)]
    non_empty_parts = tuple(part for part in parts if part)
    return non_empty_parts


def extract_verify_tokens(raw_verify_cell: str | None) -> frozenset[str]:
    """검증 오라클 셀에서 비교 가능한 식별자 토큰 집합(`TEST-001` 등)을 추출한다."""
    if raw_verify_cell is None or is_empty_reference(raw_verify_cell):
        return frozenset()
    normalized = normalize_for_match(raw_verify_cell)
    explicit_tokens = {token.upper() for token in VERIFY_TOKEN_PATTERN.findall(normalized)}
    if explicit_tokens:
        return frozenset(explicit_tokens)
    fallback_parts = {
        strip_inline_emphasis_and_code(part).upper()
        for part in re.split(r"[,;]+", normalized)
        if strip_inline_emphasis_and_code(part)
    }
    return frozenset(fallback_parts)


# ======== 노트 ========
# 1 유니코드 일반 범주 기반 Trojan Source·Soft Hyphen·ANSI 제어문자 차단 (CVE-2021-42574 · MITRE CWE-150)
#   설명: `Cf`(U+00AD Soft Hyphen, U+061C ALM, 모든 BiDi/ZWSP/Tag 문자), `\t`/`\n`/`\r` 제외 `Cc`(NUL/ESC/BEL/C1),
#   `U+034F`(CGJ) 전체를 포괄하고 ANSI CSI/OSC 시퀀스를 선형 제거해 모호어·식별자 우회를 원천 차단한다.
#   관련: reqlint/parser/table_traversal.py, tests/test_round5_security_regressions.py, CVE-2021-42574
#   개념: 유니코드 일반 범주 필터, Trojan Source 방어, 정규화 일관성
# 2 CommonMark §6.1 O(n) 공유 백틱 스팬 스캐너 (MITRE CWE-185 · 실용주의 프로그래머 DRY)
#   설명: 백틱 연속 구간을 길이별로 색인해 `block_scanner.py`와 `mask_inline_code_spans`가 동일한 O(n) 스캐너를 공유함으로써
#   `` ``a ` b`` `` 이중 백틱 스팬 패리티 반전 우회를 제거하고 선형 시간 복잡도를 보장한다.
#   관련: reqlint/parser/block_scanner.py, tests/test_round5_security_regressions.py, CommonMark 0.31.2 §6.1
#   개념: 선형 토큰 색인, CommonMark 코드 스팬, 단일 진실 파서(DRY)
# 3 멱등 수렴 루프 및 다중 스팬 보존 (EC-27, WA-06)
#   설명: `` `TEST-001`, `TEST-002` ``처럼 복수 인라인 코드가 나열된 셀은 내부에 구분자가 존재하므로 원본을 보존하고,
#   `[FR-001](#fr-001)`, `*P0*`, `` ``FR-001`` ``, `****`, `` `` `` 등은 안전하고 멱등하게 언래핑한다.
#   관련: tests/test_req_lint_pbt.py(test_pbt_01), tests/test_advanced_quality.py(EC-27), tests/test_mutation_and_stateful.py
#   개념: 멱등성, 고정점 수렴, CommonMark §6.1/§6.5

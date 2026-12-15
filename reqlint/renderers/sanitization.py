# ---
# title: reqlint.renderers.sanitization
# description: RFC 8259/3629 단독 서로게이트 정화 및 C0/DEL/C1 ANSI 터미널 제어 시퀀스 중화 유틸리티
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 비-UTF-8 CLI 인자(PEP 383 `surrogateescape` 단독 서로게이트 `U+DC80..U+DCFF`)가 `JsonReportRenderer`와 `stdout`으로
#   그대로 흘러가면 RFC 8259 §8.1 / RFC 3629 §4를 위반하고 `UnicodeEncodeError` 트레이스백(exit 1)으로 크래시한다.
#   또한 비신뢰 마크다운 셀·파일명에 포함된 `\x1b`(ESC CSI/OSC-52), `\x07`(BEL), `\r`, C1(`\x80~\x9f`)이 텍스트 출력과
#   `stderr`에 원시 방출되면 `NO_COLOR=1` 무-ANSI 계약을 깨뜨리고 터미널 스푸핑·클립보드 조작(CWE-117/CWE-150)을 허용한다.
#   IETF RFC 8259 §8.1, RFC 3629 §4, OWASP ASVS v5.0(Output Encoding), MITRE CWE-117/CWE-150/CWE-755,
#   NIST SP 800-218 SSDF(PW.5), *굳코드 배드코드*(신뢰 경계 출력 정화), *실용주의 프로그래머*(방어적 프로그래밍),
#   *데이터 중심 어플리케이션 설계*(인코딩 계약 안정성)에 근거해 출력 정화 전담 모듈로 분리한다.
# [동작] `sanitize_utf8_surrogates`(단독 서로게이트 백슬래시 치환), `sanitize_terminal_text`(C0/DEL/C1 제어문자 이스케이프),
#   `sanitize_json_value`(JSON 페이로드 재귀 서로게이트 정화)를 제공한다.
# [확인] `tests/test_advanced_quality.py`(비-UTF-8 인자 JSON 오류 계약 · ANSI CSI/OSC-52 주입 차단) 및
#   `tests/test_module_contracts.py`로 검증한다.
# [한계] 구조적 줄바꿈(`\n`)은 호출자(렌더러)가 각 필드를 개별 정화한 뒤 조합해야 한다.

from __future__ import annotations

from collections.abc import Mapping


def sanitize_utf8_surrogates(text: str) -> str:
    """PEP 383 단독 서로게이트(U+D800..U+DFFF)를 RFC 8259/3629 유효 UTF-8 문자열로 치환한다."""  # ---- 1
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _escape_terminal_char(char: str) -> str:
    codepoint = ord(char)
    if codepoint <= 0x1F or 0x7F <= codepoint <= 0x9F:
        return f"\\x{codepoint:02x}"
    return char


def sanitize_terminal_text(text: str) -> str:
    """C0(0x00~0x1F)·DEL(0x7F)·C1(0x80~0x9F) 터미널 제어 시퀀스와 단독 서로게이트를 중화한다(CWE-117/150)."""  # ---- 2
    safe_utf8 = sanitize_utf8_surrogates(text)
    if all(0x20 <= ord(char) <= 0x7E or ord(char) >= 0xA0 for char in safe_utf8):
        return safe_utf8
    return "".join(_escape_terminal_char(char) for char in safe_utf8)


def sanitize_json_value(value: object) -> object:
    """JSON 직렬화 페이로드 내 모든 문자열 키·값에서 단독 서로게이트를 재귀 정화한다."""
    if isinstance(value, str):
        return sanitize_utf8_surrogates(value)
    if isinstance(value, Mapping):
        return {sanitize_utf8_surrogates(str(key)): sanitize_json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_json_value(item) for item in value]
    return value


# ======== 노트 ========
# 1 RFC 8259 §8.1 / RFC 3629 §4 UTF-8 서로게이트 정화 (MITRE CWE-755)
#   설명: Python은 비-UTF-8 OS 경로를 PEP 383 `surrogateescape`(`\udc80~\udcff`)로 적재하지만 UTF-8 `stdout` 출력과
#   RFC 8259 JSON은 서로게이트를 금지한다. `encode('utf-8', 'backslashreplace').decode('utf-8')`로 손실 없이 유효 UTF-8로 변환한다.
#   관련: reqlint/renderers/json_renderer.py, reqlint/cli/app.py, RFC 8259 §8.1, RFC 3629 §4
#   개념: 인코딩 계약, PEP 383 서로게이트 정화, Fail-Safe 출력
# 2 터미널 제어문자(CSI/OSC-52) 중화 (MITRE CWE-117/CWE-150 · OWASP ASVS v5.0)
#   설명: 모든 C0(`0x00~0x1F`), DEL(`0x7F`), C1(`0x80~0x9F`) 바이트를 `\xNN` 가시 표기로 이스케이프해
#   비신뢰 셀·파일명이 `NO_COLOR=1` 환경에서 ANSI 라인 지우기(`[PASS]` 스푸핑)나 OSC-52 클립보드 쓰기를 주입하지 못하게 차단한다.
#   관련: reqlint/renderers/text_renderer.py, reqlint/cli/app.py, MITRE CWE-117, MITRE CWE-150
#   개념: 출력 중화(Output Neutralization), 터미널 인젝션 방어, NO_COLOR 불변식

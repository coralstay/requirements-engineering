# ---
# title: reqlint.renderers.text_renderer
# description: 사람이 읽는 결정론적 무-ANSI 텍스트 리포트 및 통계 렌더러(NO_COLOR/TERM=dumb 안전)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `main()`이 텍스트 출력과 집계 카운트를 직접 수행했고, 비신뢰 SRS/RTM 셀·파일명에 삽입된 ANSI CSI/OSC-52
#   제어 시퀀스(`\x1b[2K`, `\x1b]52;...`, `\x07`, `\r`, C1) 및 PEP 383 서로게이트가 `stdout`에 원시 방출되어 `NO_COLOR=1`
#   무-ANSI 계약을 위반하고 터미널 출력 스푸핑(CWE-117/CWE-150)을 허용했다. *오브젝트*(Ch.11 전략 패턴), *리팩터링 2판*(Split Phase),
#   *굳코드 배드코드*(신뢰 경계 출력 정화), *실용주의 프로그래머*(방어적 프로그래밍), OWASP ASVS v5.0(Output Encoding),
#   MITRE CWE-117/CWE-150, NIST SP 800-218 SSDF(PW.5), no-color.org(https://no-color.org/) 규약에 따라 출력 정화 텍스트 렌더러로 강화한다.
# [동작] `LintReport`와 `RequirementStats`의 모든 비신뢰 필드를 `sanitize_terminal_text`로 중화한 뒤
#   기존 `req-lint` 텍스트 출력 계약과 동일한 결정론적 무-ANSI 문자열로 직렬화한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`(NO_COLOR/TERM=dumb, Round 5 ANSI 주입 차단)로 검증한다.
# [한계] 파이프·CI·TTY 전 환경에서 결정론적 바이트 일치와 터미널 안전을 위해 ANSI 색상 코드를 의도적으로 방출하지 않는다.

from __future__ import annotations

from reqlint.domain.enums import Severity
from reqlint.domain.models import LintReport, RequirementStats
from reqlint.renderers.sanitization import sanitize_terminal_text


class TextReportRenderer:
    """`ReportRendererPort`의 결정론적 무-ANSI·제어문자 중화 텍스트 출력 구현체."""

    def render_report(self, report: LintReport) -> str:
        """진단 목록과 요약 줄(`[PASS]`/`[FAIL]`)을 터미널 제어문자 중화 텍스트로 렌더링한다."""
        lines = [
            f"{sanitize_terminal_text(finding.source_path)}:{finding.line_number}: "
            f"{sanitize_terminal_text(finding.severity)}: "
            f"[{sanitize_terminal_text(finding.req_id)}] {sanitize_terminal_text(finding.message)} "
            f"({sanitize_terminal_text(finding.code)})"
            for finding in report.findings
        ]
        error_count = sum(1 for finding in report.findings if finding.severity == Severity.ERROR.value)
        warning_count = sum(1 for finding in report.findings if finding.severity == Severity.WARNING.value)
        status_label = "PASS" if report.is_ok else "FAIL"
        lines.append(
            f"[{status_label}] 검사 요구사항 {report.stats.total_requirements}건 · "
            f"오류 {error_count}건 · 경고 {warning_count}건"
        )
        return "\n".join(lines)

    def render_stats(self, stats: RequirementStats) -> str:
        """요구사항 분포 통계를 터미널 제어문자 중화 텍스트로 렌더링한다."""
        safe_priority = {sanitize_terminal_text(key): value for key, value in stats.by_priority.items()}
        safe_kind = {sanitize_terminal_text(key): value for key, value in stats.by_kind.items()}
        safe_ears = {sanitize_terminal_text(key): value for key, value in stats.by_ears.items()}
        return "\n".join(
            [
                f"총 요구사항: {stats.total_requirements}건 (P0 비중: {stats.p0_ratio_percent}%)",
                f"우선순위별 : {safe_priority}",
                f"유형별     : {safe_kind}",
                f"EARS 패턴별: {safe_ears}",
            ]
        )

    def render_error(self, message: str, error_path: str | None = None) -> str | None:
        """텍스트 모드에서는 오류를 `stderr`로만 보고하므로 `stdout` 본문은 반환하지 않는다."""
        del message, error_path
        return None

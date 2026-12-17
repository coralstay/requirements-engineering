# ---
# title: reqlint.renderers.json_renderer
# description: 기계 판독 UTF-8 JSON 리포트·통계·오류 렌더러(EC-15 구조화 오류 JSON 계약 포함)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 CLI는 `--format json` 실행 중 디코딩/I/O 오류(EC-15) 발생 시 `stdout`을 빈 문자열로 남겨 JSON 파서 파이프라인을
#   깨뜨렸고, 비-UTF-8 CLI 경로(PEP 383 단독 서로게이트)를 `json.dumps(..., ensure_ascii=False)`로 그대로 방출해 RFC 8259 §8.1 /
#   RFC 3629 §4를 위반하고 `UnicodeEncodeError` 크래시를 유발했다. *오브젝트*(Ch.11 전략 패턴), *리팩터링 2판*(Split Phase),
#   *데이터 중심 어플리케이션 설계*(인코딩 계약 안정성), *굳코드 배드코드*(명시적 예외 처리), MITRE CWE-755,
#   IETF RFC 8259 §8.1(https://datatracker.ietf.org/doc/html/rfc8259), RFC 3629 §4, clig.dev(https://clig.dev/#output),
#   engineering-baselines AE-01 · AE-09(명령줄 간 파이프 전용 통신 봉투)에 따라 단독 서로게이트 정화가 내장된
#   표준 5키 JSON 봉투 직렬화 전담 렌더러로 구현한다.
# [동작] `LintReport`·`RequirementStats`·실행 오류의 모든 문자열에서 PEP 383 단독 서로게이트를 정화한 뒤
#   표준 파이프 봉투(`schema_version`, `tool`, `verdict`, `summary`, `items`)와 하위 호환 스키마
#   (`ok`, `strict`, `stats`, `findings`, 오류 시 `ok=false`/`error`/`error_path`)를 함께 UTF-8 직렬화한다.
# [확인] `tests/test_req_lint.py`(test_15/16), `tests/test_module_contracts.py`,
#   `tests/test_advanced_quality.py`(EC-15, Round 5 비-UTF-8 인자 JSON 계약), `cli-audit --pipe-probe --strict`로 검증한다.
# [한계] 출력 인코딩은 유효 RFC 8259 UTF-8(`ensure_ascii=False`)로 고정한다.

from __future__ import annotations

import json

from reqlint.domain.enums import Severity
from reqlint.domain.models import LintReport, RequirementStats
from reqlint.renderers.sanitization import sanitize_json_value

PIPE_SCHEMA_VERSION = 1
PIPE_TOOL_NAME = "req-lint"


class JsonReportRenderer:
    """`ReportRendererPort`의 RFC 8259 UTF-8 JSON 직렬화 구현체."""

    def render_report(self, report: LintReport) -> str:
        """린트 리포트를 AE-01 표준 봉투와 하위 호환 필드(`ok`/`strict`/`stats`/`findings`)로 렌더링한다."""
        finding_items = [finding.to_json_dict() for finding in report.findings]
        stats_dict = report.stats.to_dict()
        error_count = sum(1 for finding in report.findings if finding.severity == Severity.ERROR.value)
        warning_count = sum(1 for finding in report.findings if finding.severity == Severity.WARNING.value)
        if not report.is_ok:
            verdict = "FAIL"
        elif warning_count > 0:
            verdict = "WARN"
        else:
            verdict = "PASS"
        payload = {
            "schema_version": PIPE_SCHEMA_VERSION,
            "tool": PIPE_TOOL_NAME,
            "command": "check",
            "verdict": verdict,
            "summary": {
                **stats_dict,
                "findings": len(finding_items),
                "errors": error_count,
                "warnings": warning_count,
            },
            "items": finding_items,
            "ok": report.is_ok,
            "strict": report.strict,
            "stats": stats_dict,
            "findings": finding_items,
        }
        return json.dumps(sanitize_json_value(payload), ensure_ascii=False, indent=2)

    def render_stats(self, stats: RequirementStats) -> str:
        """요구사항 분포 통계를 AE-01 표준 봉투와 하위 호환 통계 키로 렌더링한다."""
        stats_dict = stats.to_dict()
        payload = {
            "schema_version": PIPE_SCHEMA_VERSION,
            "tool": PIPE_TOOL_NAME,
            "command": "stats",
            "verdict": "PASS",
            "summary": stats_dict,
            "items": [],
            **stats_dict,
        }
        return json.dumps(sanitize_json_value(payload), ensure_ascii=False, indent=2)

    def render_error(self, message: str, error_path: str | None = None) -> str | None:
        """실행 오류를 AE-01·AE-04 표준 오류 봉투(`verdict=FAIL`, 구조화 `error`)와 하위 호환 키로 렌더링한다."""
        error_item: dict[str, object] = {"message": message}
        if error_path is not None:
            error_item["path"] = error_path
        payload: dict[str, object] = {
            "schema_version": PIPE_SCHEMA_VERSION,
            "tool": PIPE_TOOL_NAME,
            "command": "error",
            "verdict": "FAIL",
            "summary": {"error": message},
            "items": [error_item],
            "ok": False,
            "error": {
                "code": "INPUT_ERROR",
                "message": message,
                "target": error_path,
                "fix": "입력 경로·인코딩·옵션을 확인한 뒤 `req-lint --help`로 사용법을 점검하세요.",
            },
        }
        if error_path is not None:
            payload["error_path"] = error_path
        return json.dumps(sanitize_json_value(payload), ensure_ascii=False, indent=2)

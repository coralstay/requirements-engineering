# ---
# title: reqlint.renderers.json_renderer
# description: 기계 판독 UTF-8 JSON 리포트·통계·오류 렌더러(EC-15 구조화 오류 JSON 계약 포함)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 CLI는 `--format json` 실행 중 디코딩/I/O 오류(EC-15) 발생 시 `stdout`을 빈 문자열로 남겨 JSON 파서 파이프라인을
#   깨뜨렸고, 비-UTF-8 CLI 경로(PEP 383 단독 서로게이트)를 `json.dumps(..., ensure_ascii=False)`로 그대로 방출해 RFC 8259 §8.1 /
#   RFC 3629 §4를 위반하고 `UnicodeEncodeError` 크래시를 유발했다. *오브젝트*(Ch.11 전략 패턴), *리팩터링 2판*(Split Phase),
#   *데이터 중심 어플리케이션 설계*(인코딩 계약 안정성), *굳코드 배드코드*(명시적 예외 처리), MITRE CWE-755,
#   IETF RFC 8259 §8.1(https://datatracker.ietf.org/doc/html/rfc8259), RFC 3629 §4, clig.dev(https://clig.dev/#output)에 따라
#   단독 서로게이트 정화가 내장된 JSON 직렬화 전담 렌더러로 구현한다.
# [동작] `LintReport`·`RequirementStats`·실행 오류의 모든 문자열에서 PEP 383 단독 서로게이트를 정화한 뒤
#   기존 JSON 스키마(`ok`, `strict`, `stats`, `findings`, 오류 시 `ok=false`/`error`/`error_path`)로 UTF-8 직렬화한다.
# [확인] `tests/test_req_lint.py`(test_15/16) 및 `tests/test_advanced_quality.py`(EC-15, Round 5 비-UTF-8 인자 JSON 계약)로 검증한다.
# [한계] 출력 인코딩은 유효 RFC 8259 UTF-8(`ensure_ascii=False`)로 고정한다.

from __future__ import annotations

import json

from reqlint.domain.models import LintReport, RequirementStats
from reqlint.renderers.sanitization import sanitize_json_value


class JsonReportRenderer:
    """`ReportRendererPort`의 RFC 8259 UTF-8 JSON 직렬화 구현체."""

    def render_report(self, report: LintReport) -> str:
        """린트 리포트를 UTF-8 JSON 문자열(`ok`/`strict`/`stats`/`findings`)로 렌더링한다."""
        payload = {
            "ok": report.is_ok,
            "strict": report.strict,
            "stats": report.stats.to_dict(),
            "findings": [finding.to_json_dict() for finding in report.findings],
        }
        return json.dumps(sanitize_json_value(payload), ensure_ascii=False, indent=2)

    def render_stats(self, stats: RequirementStats) -> str:
        """요구사항 분포 통계를 UTF-8 JSON 문자열로 렌더링한다."""
        return json.dumps(sanitize_json_value(stats.to_dict()), ensure_ascii=False, indent=2)

    def render_error(self, message: str, error_path: str | None = None) -> str | None:
        """실행 오류를 구조화된 JSON 페이로드(`ok=false`, `error`, 선택적 `error_path`)로 렌더링한다."""
        payload: dict[str, object] = {
            "ok": False,
            "error": message,
        }
        if error_path is not None:
            payload["error_path"] = error_path
        return json.dumps(sanitize_json_value(payload), ensure_ascii=False, indent=2)

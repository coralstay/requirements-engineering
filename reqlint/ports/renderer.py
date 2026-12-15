# ---
# title: reqlint.ports.renderer
# description: 린트 리포트 및 통계 출력 렌더러 포트(PEP 544 Protocol · Strategy 패턴)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] `main()` 내부에 텍스트/JSON 포맷팅 분기가 하드코딩되어 있어 새 출력 형식(SARIF 등) 추가나 JSON 오류 계약 일관성
#   유지가 어려웠다. *오브젝트*(Ch.11 전략 패턴), *클린 소프트웨어*(OCP), *리팩터링 2판*(Split Phase), PEP 544에 따라
#   렌더러 포트를 추상화한다.
# [동작] `ReportRendererPort`가 `render_report`, `render_stats`, `render_error` 계약을 정의한다.
# [확인] `reqlint/renderers/` 구현체 및 `tests/test_req_lint.py`, `tests/test_advanced_quality.py`(EC-15 JSON 오류 계약)로 검증한다.
# [한계] 스트리밍 청크 출력이 아닌 단일 문자열 직렬화 계약을 사용한다.

from __future__ import annotations

from typing import Protocol

from reqlint.domain.models import LintReport, RequirementStats


class ReportRendererPort(Protocol):
    """진단 결과·통계·오류를 특정 직렬화 형식(text/json)으로 렌더링하는 포트."""

    def render_report(self, report: LintReport) -> str:
        """린트 리포트(`LintReport`)를 출력 문자열로 직렬화한다."""

    def render_stats(self, stats: RequirementStats) -> str:
        """요구사항 분포 통계(`RequirementStats`)를 출력 문자열로 직렬화한다."""

    def render_error(self, message: str, error_path: str | None = None) -> str | None:
        """실행 오류를 형식별 `stdout` 페이로드로 렌더링하며, 필요 없으면 `None`을 반환한다."""

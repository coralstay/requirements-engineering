# ---
# title: reqlint.renderers
# description: Split Phase 3(텍스트/JSON 출력 전략 렌더러) 공개 파사드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *오브젝트*(전략 패턴)와 *리팩터링 2판*(Split Phase)에 따라 출력 포맷터 구현체와 팩토리를 한 곳에서 노출한다.
# [동작] `TextReportRenderer`, `JsonReportRenderer`, `create_renderer(output_format)`를 제공한다.
# [확인] `tests/test_req_lint.py` 및 `tests/test_architectural_fitness.py`(FF-1)로 검증한다.
# [한계] 지원 형식은 `text`와 `json` 두 가지다.

from __future__ import annotations

from reqlint.ports.renderer import ReportRendererPort
from reqlint.renderers.json_renderer import JsonReportRenderer
from reqlint.renderers.sanitization import (
    sanitize_json_value,
    sanitize_terminal_text,
    sanitize_utf8_surrogates,
)
from reqlint.renderers.text_renderer import TextReportRenderer


def create_renderer(output_format: str) -> ReportRendererPort:
    """출력 형식 문자열(`text` 또는 `json`)에 대응하는 렌더러 전략 인스턴스를 생성한다."""
    if output_format == "json":
        return JsonReportRenderer()
    if output_format == "text":
        return TextReportRenderer()
    raise ValueError(f"지원하지 않는 출력 형식입니다: '{output_format}' (허용: text, json)")


__all__ = [
    "JsonReportRenderer",
    "TextReportRenderer",
    "create_renderer",
    "sanitize_json_value",
    "sanitize_terminal_text",
    "sanitize_utf8_surrogates",
]

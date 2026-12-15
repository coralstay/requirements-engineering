# ---
# title: reqlint.domain
# description: 순수 도메인 계층 공개 파사드 (외부 및 상위 계층 의존성 Ce=0)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *만들면서 배우는 클린아키텍처*와 *소프트웨어 아키텍처 The Hard Parts*(안정성 지표 I=0)에 따라 도메인 계층의 공개 심볼을
#   명시적 `__all__` 인터페이스로 제공해 상위 계층의 임포트 팬아웃(Ce)을 낮춘다.
# [동작] 도메인 열거형, 값 객체, 모델, 어휘 SSOT, 텍스트 정규화, EARS 선형 분류기를 재수출한다.
# [확인] `tests/test_architectural_fitness.py`(FF-1 DAG · Ce<=12 팬아웃 상한 · FF-2 순수성)로 검증한다.
# [한계] 실행 가능한 I/O나 CLI 로직은 포함하지 않는다.

from __future__ import annotations

from reqlint.domain.ears import classify_ears, classify_ears_pattern
from reqlint.domain.enums import (
    EarsPattern,
    Priority,
    RequirementKind,
    Severity,
)
from reqlint.domain.models import (
    Finding,
    GoalDefinition,
    LintReport,
    RequirementRow,
    RequirementStats,
    RtmDocument,
    SourceDocument,
    SrsDocument,
    TraceRow,
)
from reqlint.domain.text import (
    extract_goal_ids,
    extract_verify_tokens,
    has_invisible_control_chars,
    is_empty_reference,
    mask_inline_code_spans,
    normalize_for_match,
    strip_inline_emphasis_and_code,
)
from reqlint.domain.value_objects import (
    ActiveCodeFence,
    LinearSequenceMatcher,
)
from reqlint.domain.vocabulary import (
    CANONICAL_EARS,
    CODE_FENCE_LINE_PATTERN,
    COMPOUND_EN_RE,
    COMPOUND_KO_RE,
    GOAL_ID_RE,
    HTML_BR_RE,
    KNOWN_HEADER_KEYS,
    MAY_DATE_CONTEXT_PATTERN,
    MODAL_PATTERNS,
    NON_METRIC_TOKEN_PATTERN,
    PLACEHOLDER_VALUES,
    QUANTITATIVE_METRIC_PATTERN,
    REQ_ID_RE,
    SUPPORTED_REQUIREMENT_PREFIXES,
    TRACKED_TBD_RE,
    VALID_PRIORITIES,
    WEASEL_RULES,
)

__all__ = [
    "CANONICAL_EARS",
    "CODE_FENCE_LINE_PATTERN",
    "COMPOUND_EN_RE",
    "COMPOUND_KO_RE",
    "GOAL_ID_RE",
    "HTML_BR_RE",
    "KNOWN_HEADER_KEYS",
    "MAY_DATE_CONTEXT_PATTERN",
    "MODAL_PATTERNS",
    "NON_METRIC_TOKEN_PATTERN",
    "PLACEHOLDER_VALUES",
    "QUANTITATIVE_METRIC_PATTERN",
    "REQ_ID_RE",
    "SUPPORTED_REQUIREMENT_PREFIXES",
    "TRACKED_TBD_RE",
    "VALID_PRIORITIES",
    "WEASEL_RULES",
    "ActiveCodeFence",
    "EarsPattern",
    "Finding",
    "GoalDefinition",
    "LinearSequenceMatcher",
    "LintReport",
    "Priority",
    "RequirementKind",
    "RequirementRow",
    "RequirementStats",
    "RtmDocument",
    "Severity",
    "SourceDocument",
    "SrsDocument",
    "TraceRow",
    "classify_ears",
    "classify_ears_pattern",
    "extract_goal_ids",
    "extract_verify_tokens",
    "has_invisible_control_chars",
    "is_empty_reference",
    "mask_inline_code_spans",
    "normalize_for_match",
    "strip_inline_emphasis_and_code",
]

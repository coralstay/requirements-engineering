# ---
# title: reqlint.rules
# description: Split Phase 2(도메인 규칙 평가 엔진 · 전략 규칙 군 · 통계 집계) 공개 파사드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *리팩터링 2판*(Split Phase) 및 *클린 소프트웨어*(OCP/ADP)에 따라 규칙 계층의 공개 심볼을 단일 파사드로 노출한다.
# [동작] `LintEngine`, 개별 규칙 전략 클래스, 순수 술어 함수, `StatsAggregator`를 재수출한다.
# [확인] `tests/test_architectural_fitness.py`(FF-1: `rules`는 `domain`만 참조)로 검증한다.
# [한계] 파일 I/O 및 CLI 인자 처리는 포함하지 않는다.

from __future__ import annotations

from reqlint.domain.ears import classify_ears, classify_ears_pattern
from reqlint.rules.document_rules import (
    DEFAULT_DOCUMENT_RULES,
    DuplicateGoalIdRule,
    DuplicateRequirementIdRule,
    OrphanGoalRule,
)
from reqlint.rules.engine import (
    LintEngine,
    check_traceability,
    compute_exit_code,
    lint_requirements,
)
from reqlint.rules.protocol import (
    DocumentRule,
    RequirementRule,
    RowRuleContext,
    TraceabilityRule,
)
from reqlint.rules.row_rules import (
    DEFAULT_ROW_RULES,
    CompoundObligationRule,
    EarsPatternRule,
    ModalVerbRule,
    PriorityAndBodyRule,
    QuantitativeNfrRule,
    RequirementGoalRefRule,
    VerificationRefRule,
    WeaselWordRule,
    find_weasel_words,
    has_compound_obligation,
    has_modal_verb,
    has_quantitative_metric,
)
from reqlint.rules.stats import StatsAggregator, build_stats
from reqlint.rules.traceability_rules import BidirectionalTraceabilityRule

__all__ = [
    "DEFAULT_DOCUMENT_RULES",
    "DEFAULT_ROW_RULES",
    "BidirectionalTraceabilityRule",
    "CompoundObligationRule",
    "DocumentRule",
    "DuplicateGoalIdRule",
    "DuplicateRequirementIdRule",
    "EarsPatternRule",
    "LintEngine",
    "ModalVerbRule",
    "OrphanGoalRule",
    "PriorityAndBodyRule",
    "QuantitativeNfrRule",
    "RequirementGoalRefRule",
    "RequirementRule",
    "RowRuleContext",
    "StatsAggregator",
    "TraceabilityRule",
    "VerificationRefRule",
    "WeaselWordRule",
    "build_stats",
    "check_traceability",
    "classify_ears",
    "classify_ears_pattern",
    "compute_exit_code",
    "find_weasel_words",
    "has_compound_obligation",
    "has_modal_verb",
    "has_quantitative_metric",
    "lint_requirements",
]

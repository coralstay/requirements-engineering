# ---
# title: reqlint.rules.protocol
# description: 도메인 규칙 평가 전략 프로토콜(RequirementRule · DocumentRule · TraceabilityRule, PEP 544)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `lint_requirements`(151줄)는 R000~R008 규칙을 단일 `for` 루프와 중첩 `if`로 하드코딩하여 새 규칙 추가 시
#   핵심 엔진을 매번 수정해야 했다(OCP 위반). *오브젝트*(Ch.9 역할·책임·다형성), *클린 소프트웨어*(OCP),
#   *리팩터링 2판*(Replace Conditional with Polymorphism), *Fluent Python*(PEP 544 Protocol)에 따라 규칙 전략 인터페이스를 정의한다.
# [동작] `RowRuleContext`, `RequirementRule`, `DocumentRule`, `TraceabilityRule` 프로토콜을 정의한다.
# [확인] `reqlint/rules/row_rules.py`, `document_rules.py`, `traceability_rules.py`, `engine.py` 및 `tests/test_advanced_quality.py`로 검증한다.
# [한계] 규칙은 순수 함수적(비상태·부작용 없음)으로 동작해야 하며 파일 I/O를 수행해서는 안 된다.

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from reqlint.domain.models import Finding, GoalDefinition, RequirementRow, TraceRow


@dataclass(frozen=True)
class RowRuleContext:
    """행 단위 규칙 평가에 필요한 불변 문맥(정규화된 명세 본문 · 정의된 상위 목표 집합)."""

    normalized_statement: str
    defined_goals: frozenset[str]


class RequirementRule(Protocol):
    """단일 `RequirementRow`를 평가해 진단 항목 목록을 반환하는 규칙 전략."""

    rule_code: str

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        """단일 요구사항 행을 평가해 위반 `Finding` 목록을 반환한다."""


class DocumentRule(Protocol):
    """문서 전체 요구사항·목표 정의 집합의 전역 불변식(중복 ID · 고아 목표 등)을 검증하는 규칙 전략."""

    rule_code: str

    def evaluate_document(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: frozenset[str],
        goal_definitions: Sequence[GoalDefinition],
        trace_rows: Sequence[TraceRow] | None,
    ) -> list[Finding]:
        """문서 전체 요구사항·목표 정의·추적 행 집합의 전역 불변식을 평가한다."""


class TraceabilityRule(Protocol):
    """SRS 요구사항과 RTM 추적 행 사이의 양방향 일관성·드리프트를 검증하는 규칙 전략."""

    rule_code: str

    def evaluate_traceability(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: frozenset[str],
        trace_rows: Sequence[TraceRow],
        rtm_label: str,
    ) -> list[Finding]:
        """SRS 요구사항과 RTM 추적 행 간의 양방향 추적성 및 드리프트를 평가한다."""

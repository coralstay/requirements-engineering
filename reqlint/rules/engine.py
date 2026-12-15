# ---
# title: reqlint.rules.engine
# description: 도메인 규칙 오케스트레이터(LintEngine) · 결정론적 정렬 · 엄격 모드 종료 코드 정책
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `lint_requirements`(151줄)가 개별 규칙 구현과 오케스트레이션·정렬을 모두 겸해 OCP를 위반했다.
#   *리팩터링 2판*(Split Phase · Extract Class), *클린 소프트웨어*(OCP), *오브젝트*(협력 오케스트레이션),
#   ISO/IEC/IEEE 29148:2018(요구사항 정합성 검증), POSIX.1-2024 / clig.dev(종료 코드 정책)에 따라
#   규칙 전략을 조립·실행·결정론적 정렬하는 순수 `LintEngine`으로 분리한다.
# [동작] 등록된 `DocumentRule`·`RequirementRule`·`TraceabilityRule` 전략을 순회해 구조적 진단과 병합하고,
#   `Finding.sort_key()` 기준으로 결정론적 정렬한 `LintReport` 또는 `list[Finding]`을 반환한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`,
#   `tests/test_mutation_and_stateful.py`(`compute_exit_code` 변이 살해)로 검증한다.
# [한계] I/O를 전혀 수행하지 않으며, 입력 행·문서 수집은 호출 측(CLI/어댑터)이 담당한다.

from __future__ import annotations

from collections.abc import Sequence

from reqlint.domain.enums import Severity
from reqlint.domain.models import (
    Finding,
    GoalDefinition,
    LintReport,
    RequirementRow,
    TraceRow,
)
from reqlint.domain.text import normalize_for_match
from reqlint.rules.document_rules import DEFAULT_DOCUMENT_RULES
from reqlint.rules.protocol import (
    DocumentRule,
    RequirementRule,
    RowRuleContext,
    TraceabilityRule,
)
from reqlint.rules.row_rules import (
    DEFAULT_ROW_RULES,
    PriorityAndBodyRule,
)
from reqlint.rules.stats import StatsAggregator
from reqlint.rules.traceability_rules import BidirectionalTraceabilityRule

_EXIT_OK = 0
_EXIT_LINT_FAILURE = 1


def compute_exit_code(findings: Sequence[Finding], strict: bool) -> int:
    """진단 결과와 엄격 모드(`--strict`) 여부에 따라 종료 코드(0 또는 1)를 결정한다."""  # ---- 1
    for finding in findings:
        if finding.severity == Severity.ERROR.value or (strict and finding.severity == Severity.WARNING.value):
            return _EXIT_LINT_FAILURE
    return _EXIT_OK


class LintEngine:
    """등록된 규칙 전략들을 순회해 결정론적 진단 목록과 `LintReport`를 생성하는 순수 엔진."""

    def __init__(
        self,
        document_rules: Sequence[DocumentRule] | None = None,
        body_rule: RequirementRule | None = None,
        row_rules: Sequence[RequirementRule] | None = None,
        traceability_rules: Sequence[TraceabilityRule] | None = None,
        stats_aggregator: StatsAggregator | None = None,
    ) -> None:
        self._document_rules: tuple[DocumentRule, ...] = tuple(
            document_rules if document_rules is not None else DEFAULT_DOCUMENT_RULES
        )
        self._body_rule: RequirementRule = body_rule if body_rule is not None else PriorityAndBodyRule()
        self._row_rules: tuple[RequirementRule, ...] = tuple(
            row_rules if row_rules is not None else DEFAULT_ROW_RULES
        )
        self._traceability_rules: tuple[TraceabilityRule, ...] = tuple(
            traceability_rules if traceability_rules is not None else (BidirectionalTraceabilityRule(),)
        )
        self._stats_aggregator = stats_aggregator or StatsAggregator()

    @property
    def stats_aggregator(self) -> StatsAggregator:
        return self._stats_aggregator

    def evaluate_findings(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: set[str] | frozenset[str],
        rtm_rows: Sequence[TraceRow] | None = None,
        rtm_label: str | None = None,
        goal_definitions: Sequence[GoalDefinition] = (),
        structural_findings: Sequence[Finding] = (),
    ) -> list[Finding]:
        """모든 규칙을 평가해 결정론적으로 정렬된 `Finding` 목록을 반환한다."""
        frozen_goals = frozenset(defined_goals)
        findings: list[Finding] = list(structural_findings)

        for document_rule in self._document_rules:
            findings.extend(
                document_rule.evaluate_document(requirements, frozen_goals, goal_definitions, rtm_rows)
            )

        for requirement in requirements:
            normalized_statement = normalize_for_match(requirement.statement)
            context = RowRuleContext(normalized_statement=normalized_statement, defined_goals=frozen_goals)
            findings.extend(self._body_rule.evaluate(requirement, context))
            if not normalized_statement:
                continue
            for row_rule in self._row_rules:
                findings.extend(row_rule.evaluate(requirement, context))

        if rtm_rows is not None:
            resolved_rtm_label = rtm_label if rtm_label else "<rtm>"
            for traceability_rule in self._traceability_rules:
                findings.extend(
                    traceability_rule.evaluate_traceability(
                        requirements,
                        frozen_goals,
                        rtm_rows,
                        resolved_rtm_label,
                    )
                )

        return sorted(findings, key=lambda finding: finding.sort_key())

    def evaluate_report(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: set[str] | frozenset[str],
        strict: bool,
        rtm_rows: Sequence[TraceRow] | None = None,
        rtm_label: str | None = None,
        goal_definitions: Sequence[GoalDefinition] = (),
        structural_findings: Sequence[Finding] = (),
    ) -> LintReport:
        """진단 결과·통계·종료 코드를 포함한 불변 `LintReport`를 생성한다."""
        findings = self.evaluate_findings(
            requirements=requirements,
            defined_goals=defined_goals,
            rtm_rows=rtm_rows,
            rtm_label=rtm_label,
            goal_definitions=goal_definitions,
            structural_findings=structural_findings,
        )
        exit_code = compute_exit_code(findings, strict=strict)
        stats = self._stats_aggregator.aggregate(requirements)
        return LintReport(exit_code=exit_code, strict=bool(strict), stats=stats, findings=tuple(findings))


def lint_requirements(
    requirements: Sequence[RequirementRow],
    defined_goals: set[str],
    rtm_rows: Sequence[TraceRow] | None = None,
    rtm_path: object = None,
) -> list[Finding]:
    """기존 호환 함수 API: 기본 `LintEngine`으로 진단 목록을 반환한다."""
    rtm_label = str(rtm_path) if rtm_path else None
    return LintEngine().evaluate_findings(
        requirements=requirements,
        defined_goals=defined_goals,
        rtm_rows=rtm_rows,
        rtm_label=rtm_label,
    )


def check_traceability(
    requirements: Sequence[RequirementRow],
    defined_goals: set[str],
    rtm_rows: Sequence[TraceRow],
    rtm_path: object = None,
) -> list[Finding]:
    """기존 호환 `_check_traceability` 위임 함수(`LintEngine`과 100% 동일한 드리프트 검증 의미론 적용)."""
    rtm_label = str(rtm_path) if rtm_path else "<rtm>"
    return BidirectionalTraceabilityRule().evaluate_traceability(
        requirements=requirements,
        defined_goals=frozenset(defined_goals),
        trace_rows=rtm_rows,
        rtm_label=rtm_label,
    )


# ======== 노트 ========
# 1 엄격 모드(--strict) 경고 승격 정책
#   설명: 기본 모드에서는 `error` 등급만 exit 1로 차단하고, `--strict` 활성화 시 `warning`(R004/R006/R008 고아 목표/R009 구조 경고)도
#   즉시 exit 1로 승격한다.
#   관련: reqlint/cli/signals.py, tests/test_req_lint.py(test_09), tests/test_mutation_and_stateful.py(_run_engine_killer)
#   개념: 심각도 승격 정책, 결정론적 종료 코드

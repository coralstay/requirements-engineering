# ---
# title: reqlint.rules.document_rules
# description: 문서 전역 불변식 검증 규칙 전략 군(R000 요구사항·목표 ID 유일성 · R008 고아 목표 전방 추적)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `DuplicateRequirementIdRule`은 `DocumentRule`인데도 `row_rules.py`에 섞여 있었고, `GoalGovernanceRule`은
#   `rule_code = "R008"`을 선언하면서 내부에 `R000`과 `R008`을 하드코딩해 단일 책임 원칙(SRP)과 계약 정직성을 위반했다.
#   *클린 소프트웨어*(SRP · CCP · LSP), *오브젝트*(Ch.4-5 응집도), *리팩터링 2판*(Extract Module · Split Class),
#   ISO/IEC/IEEE 29148:2018(Uniqueness · Forward Traceability)에 근거해 문서 전역 규칙들을 단일 코드 규칙으로 분리·집결한다.
# [동작] `DuplicateRequirementIdRule`(R000), `DuplicateGoalIdRule`(R000), `OrphanGoalRule`(R008 경고)과
#   기본 튜플 `DEFAULT_DOCUMENT_RULES`를 제공한다. 각 규칙은 선언된 `self.rule_code`만 발행한다.
# [확인] `tests/test_req_lint.py`(test_04), `tests/test_req_lint_pbt.py`(test_09/pbt_06),
#   `tests/test_advanced_quality.py`(EC-14/26) 및 `tests/test_architectural_fitness.py`(FF-1~FF-6)로 검증한다.
# [한계] 문서 전역 식별자·목표 집합 불변식만 검사하며 SRS↔RTM 행 단위 드리프트는 `BidirectionalTraceabilityRule`이 담당한다.

from __future__ import annotations

from collections.abc import Sequence

from reqlint.domain.enums import Severity
from reqlint.domain.models import Finding, GoalDefinition, RequirementRow, TraceRow
from reqlint.domain.text import extract_goal_ids


class DuplicateRequirementIdRule:
    """R000: 파일 간·파일 내 요구사항 식별자 유일성 검사(ISO/IEC/IEEE 29148 Uniqueness)."""

    rule_code = "R000"

    def evaluate_document(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: frozenset[str],
        goal_definitions: Sequence[GoalDefinition],
        trace_rows: Sequence[TraceRow] | None,
    ) -> list[Finding]:
        del defined_goals, goal_definitions, trace_rows
        findings: list[Finding] = []
        first_seen_locations: dict[str, tuple[str, int]] = {}
        for requirement in requirements:
            if requirement.req_id in first_seen_locations:
                first_defined_file, first_defined_line = first_seen_locations[requirement.req_id]
                findings.append(
                    Finding(
                        file=requirement.source_path,
                        line=requirement.line_number,
                        level=Severity.ERROR.value,
                        code=self.rule_code,
                        req_id=requirement.req_id,
                        message=f"중복된 요구사항 ID입니다 (선행 정의: {first_defined_file}:{first_defined_line})",
                    )
                )
            else:
                first_seen_locations[requirement.req_id] = (requirement.source_path, requirement.line_number)
        return findings


class DuplicateGoalIdRule:
    """R000: 상위 목표(Goal ID) 중복 정의 차단(EC-14)."""

    rule_code = "R000"

    def evaluate_document(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: frozenset[str],
        goal_definitions: Sequence[GoalDefinition],
        trace_rows: Sequence[TraceRow] | None,
    ) -> list[Finding]:
        del requirements, defined_goals, trace_rows
        findings: list[Finding] = []
        first_seen_goals: dict[str, tuple[str, int]] = {}
        for definition in goal_definitions:
            if definition.goal_id in first_seen_goals:
                first_file, first_line = first_seen_goals[definition.goal_id]
                findings.append(
                    Finding(
                        file=definition.source_path,
                        line=definition.line_number,
                        level=Severity.ERROR.value,
                        code=self.rule_code,
                        req_id=definition.goal_id,
                        message=f"중복된 상위 목표 ID입니다 (선행 정의: {first_file}:{first_line})",
                    )
                )
            else:
                first_seen_goals[definition.goal_id] = (definition.source_path, definition.line_number)
        return findings


class OrphanGoalRule:
    """R008: 정의되었으나 어떤 요구사항·RTM 행도 참조하지 않는 고아 상위 목표 경고(EC-14)."""

    rule_code = "R008"

    def evaluate_document(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: frozenset[str],
        goal_definitions: Sequence[GoalDefinition],
        trace_rows: Sequence[TraceRow] | None,
    ) -> list[Finding]:
        goal_locations: dict[str, tuple[str, int]] = {}
        for definition in goal_definitions:
            goal_locations.setdefault(definition.goal_id, (definition.source_path, definition.line_number))

        referenced_goals = _collect_referenced_goals(requirements, trace_rows)
        default_source = requirements[0].source_path if requirements else "<srs>"
        findings: list[Finding] = []
        for goal_id in sorted(defined_goals):
            if goal_id not in referenced_goals:
                source_path, line_number = goal_locations.get(goal_id, (default_source, 1))
                findings.append(
                    Finding(
                        file=source_path,
                        line=line_number,
                        level=Severity.WARNING.value,
                        code=self.rule_code,
                        req_id=goal_id,
                        message=f"정의된 상위 목표('{goal_id}')를 참조하는 요구사항이 없습니다(고아 목표 — 전방 추적 누락)",
                    )
                )
        return findings


def _collect_referenced_goals(
    requirements: Sequence[RequirementRow],
    trace_rows: Sequence[TraceRow] | None,
) -> set[str]:
    referenced: set[str] = set()
    for requirement in requirements:
        referenced.update(extract_goal_ids(requirement.goal_id))
    if trace_rows is not None:
        for trace_row in trace_rows:
            referenced.update(extract_goal_ids(trace_row.goal_id))
    return referenced


DEFAULT_DOCUMENT_RULES = (
    DuplicateRequirementIdRule(),
    DuplicateGoalIdRule(),
    OrphanGoalRule(),
)

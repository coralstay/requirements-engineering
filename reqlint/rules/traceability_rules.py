# ---
# title: reqlint.rules.traceability_rules
# description: SRS↔RTM 양방향 추적성·드리프트 검증 규칙(R008, EC-03, EC-26)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `_check_traceability`(89줄)는 `TraceRow.priority`를 파싱하고도 쓰지 않는 죽은 필드로 방치해 SRS↔RTM 간
#   우선순위·목표·검증 ID 드리프트(EC-03)를 통과시켰고, 이전 리팩터링의 플래그 인자(`check_verify_drift`)가 파사드와 엔진 간
#   의미 괴리를 유발했다. *리팩터링 2판*(Extract Class · Remove Flag Argument), *오브젝트*(Ch.6 인터페이스 일관성),
#   *클린 소프트웨어*(SRP · LSP), ISO/IEC/IEEE 29148:2018 §5.2.6(일관성) · §6.5(양방향 추적성)에 근거해 전담 규칙으로 정리한다.
# [동작] `BidirectionalTraceabilityRule`(RTM 중복·허상 REQ·고아 REQ·Goal 검증·SRS↔RTM priority/goal/verify 드리프트 `R008`)을 제공한다.
# [확인] `tests/test_req_lint.py`(test_14), `tests/test_req_lint_pbt.py`(test_06/08/09/pbt_07),
#   `tests/test_advanced_quality.py`(EC-03/14/26), `tests/test_mutation_and_stateful.py`(SM-2 · 변이 살해)로 검증한다.
# [한계] SRS↔RTM 간 `verify_ref` 비교는 추출된 식별자 토큰 집합의 교집합 존재로 정합성을 판정한다.

from __future__ import annotations

from collections.abc import Sequence

from reqlint.domain.enums import Severity
from reqlint.domain.models import Finding, RequirementRow, TraceRow
from reqlint.domain.text import (
    extract_goal_ids,
    extract_verify_tokens,
    is_empty_reference,
)
from reqlint.domain.vocabulary import GOAL_ID_RE


def _check_trace_row_goals(
    trace_row: TraceRow,
    defined_goals: frozenset[str],
    rule_code: str = "R008",
) -> list[Finding]:
    goal_ids = extract_goal_ids(trace_row.goal_id)
    if not goal_ids or is_empty_reference(trace_row.goal_id):
        return [
            Finding(
                file=trace_row.source_path,
                line=trace_row.line_number,
                level=Severity.ERROR.value,
                code=rule_code,
                req_id=trace_row.req_id,
                message=f"RTM 행에 유효한 상위 목표(G-NNN)가 없습니다: '{trace_row.goal_id}'",
            )
        ]

    findings: list[Finding] = []
    for single_goal_id in goal_ids:
        if not GOAL_ID_RE.match(single_goal_id):
            findings.append(
                Finding(
                    file=trace_row.source_path,
                    line=trace_row.line_number,
                    level=Severity.ERROR.value,
                    code=rule_code,
                    req_id=trace_row.req_id,
                    message=f"RTM 행에 유효한 상위 목표(G-NNN)가 없습니다: '{single_goal_id}'",
                )
            )
        elif defined_goals and single_goal_id not in defined_goals:
            findings.append(
                Finding(
                    file=trace_row.source_path,
                    line=trace_row.line_number,
                    level=Severity.ERROR.value,
                    code=rule_code,
                    req_id=trace_row.req_id,
                    message=f"RTM 행이 SRS에 정의되지 않은 상위 목표를 참조합니다: '{single_goal_id}'",
                )
            )
    return findings


def _check_srs_rtm_drift(
    srs_row: RequirementRow,
    trace_row: TraceRow,
    rule_code: str = "R008",
) -> list[Finding]:
    """SRS와 RTM 간 우선순위·상위 목표·검증 오라클 불일치(드리프트)를 항상 일관되게 R008로 검출한다(EC-03)."""  # ---- 1
    findings: list[Finding] = []
    if trace_row.priority and srs_row.priority and trace_row.priority != srs_row.priority:
        findings.append(
            Finding(
                file=trace_row.source_path,
                line=trace_row.line_number,
                level=Severity.ERROR.value,
                code=rule_code,
                req_id=trace_row.req_id,
                message=f"RTM 우선순위('{trace_row.priority}')가 SRS('{srs_row.priority}')와 불일치합니다(RTM 드리프트)",
            )
        )

    srs_goals = set(extract_goal_ids(srs_row.goal_id))
    rtm_goals = set(extract_goal_ids(trace_row.goal_id))
    if srs_goals and rtm_goals and srs_goals != rtm_goals:
        findings.append(
            Finding(
                file=trace_row.source_path,
                line=trace_row.line_number,
                level=Severity.ERROR.value,
                code=rule_code,
                req_id=trace_row.req_id,
                message=f"RTM 상위 목표('{trace_row.goal_id}')가 SRS('{srs_row.goal_id}')와 불일치합니다(RTM 드리프트)",
            )
        )

    srs_verify_tokens = extract_verify_tokens(srs_row.verify_ref)
    rtm_verify_tokens = extract_verify_tokens(trace_row.verify_ref)
    if srs_verify_tokens and rtm_verify_tokens and srs_verify_tokens.isdisjoint(rtm_verify_tokens):
        findings.append(
            Finding(
                file=trace_row.source_path,
                line=trace_row.line_number,
                level=Severity.ERROR.value,
                code=rule_code,
                req_id=trace_row.req_id,
                message=(
                    f"RTM 검증 오라클('{trace_row.verify_ref}')이 "
                    f"SRS('{srs_row.verify_ref}')와 불일치합니다(RTM 드리프트)"
                ),
            )
        )
    return findings


class BidirectionalTraceabilityRule:
    """R008: SRS ↔ RTM 양방향 추적성(고아·허상·중복·목표·검증·드리프트) 통합 검증 규칙."""

    rule_code = "R008"

    def evaluate_traceability(
        self,
        requirements: Sequence[RequirementRow],
        defined_goals: frozenset[str],
        trace_rows: Sequence[TraceRow],
        rtm_label: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        srs_by_id: dict[str, RequirementRow] = {}
        for requirement in requirements:
            srs_by_id.setdefault(requirement.req_id, requirement)

        rtm_by_id: dict[str, TraceRow] = {}
        for trace_row in trace_rows:
            findings.extend(
                self._evaluate_single_trace_row(
                    trace_row=trace_row,
                    srs_by_id=srs_by_id,
                    rtm_by_id=rtm_by_id,
                    defined_goals=defined_goals,
                )
            )

        for req_id, srs_row in srs_by_id.items():
            if req_id not in rtm_by_id:
                findings.append(
                    Finding(
                        file=srs_row.source_path,
                        line=srs_row.line_number,
                        level=Severity.ERROR.value,
                        code=self.rule_code,
                        req_id=req_id,
                        message=f"SRS 요구사항이 추적 매트릭스({rtm_label})에 누락되었습니다(고아 요구사항)",
                    )
                )
        return findings

    def _evaluate_single_trace_row(
        self,
        trace_row: TraceRow,
        srs_by_id: dict[str, RequirementRow],
        rtm_by_id: dict[str, TraceRow],
        defined_goals: frozenset[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        if trace_row.req_id in rtm_by_id:
            findings.append(
                Finding(
                    file=trace_row.source_path,
                    line=trace_row.line_number,
                    level=Severity.ERROR.value,
                    code=self.rule_code,
                    req_id=trace_row.req_id,
                    message="RTM 내에 중복된 요구사항 추적 행이 존재합니다",
                )
            )
        else:
            rtm_by_id[trace_row.req_id] = trace_row

        if trace_row.req_id not in srs_by_id:
            findings.append(
                Finding(
                    file=trace_row.source_path,
                    line=trace_row.line_number,
                    level=Severity.ERROR.value,
                    code=self.rule_code,
                    req_id=trace_row.req_id,
                    message="RTM이 SRS에 존재하지 않는 허상 요구사항 ID를 참조합니다(후방 추적 실패)",
                )
            )
        else:
            findings.extend(_check_srs_rtm_drift(srs_by_id[trace_row.req_id], trace_row, self.rule_code))

        findings.extend(_check_trace_row_goals(trace_row, defined_goals, self.rule_code))
        if is_empty_reference(trace_row.verify_ref):
            findings.append(
                Finding(
                    file=trace_row.source_path,
                    line=trace_row.line_number,
                    level=Severity.ERROR.value,
                    code=self.rule_code,
                    req_id=trace_row.req_id,
                    message="RTM 행에 검증 오라클(Test ID)이 비어 있습니다(전방 추적 실패)",
                )
            )
        return findings


# ======== 노트 ========
# 1 SRS↔RTM 드리프트 검출 (ISO/IEC/IEEE 29148 §5.2.6 · §6.5, EC-03)
#   설명: `TraceRow.priority`·`goal_id`·`verify_ref`가 SRS 원문과 불일치하면 즉시 R008 오류를 발행한다.
#   단, SRS에 목표 열이 없는 `ASM-*` 행이나 복수 검증 ID 중 일부가 일치하는 경우는 정상 매핑으로 허용한다.
#   관련: tests/test_advanced_quality.py(EC-03), tests/test_mutation_and_stateful.py(_run_traceability_killer, SM-2)
#   개념: 양방향 추적성, 드리프트 검출, ISO/IEC/IEEE 29148 §6.5

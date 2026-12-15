# ---
# title: reqlint.rules.row_rules
# description: 행 단위 요구사항 검증 규칙 전략 군(R001~R008) 및 순수 술어 함수
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `lint_requirements`(151줄)에 9개 규칙이 조건문 수프로 결합되어 있어 규칙별 단위 검증·변이 살해·확장이 어려웠다.
#   *오브젝트*(Ch.9 다형성), *리팩터링 2판*(Replace Conditional with Polymorphism · Extract Class), *클린 소프트웨어*(SRP/OCP),
#   *읽기 쉬운 코드*(Ch.2 `modal_pattern`, `weasel_pattern`, `normalized_statement`)와
#   국제 표준(ISO/IEC/IEEE 29148:2018, IETF RFC 2119/8174, NASA Appendix C, EARS RE'09, SWEBOK v4.0)에 따라 규칙별 전략 클래스로 분리한다.
# [동작] `has_modal_verb`, `find_weasel_words`, `has_compound_obligation`, `has_quantitative_metric` 순수 함수와
#   `PriorityAndBodyRule`(R001), `ModalVerbRule`(R002), `WeaselWordRule`(R003),
#   `CompoundObligationRule`(R004), `QuantitativeNfrRule`(R005), `EarsPatternRule`(R006), `VerificationRefRule`(R007),
#   `RequirementGoalRefRule`(R008) 행 단위 전략 클래스를 제공한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`(EC-01/11/12/13/14/16/21/22/26),
#   `tests/test_mutation_and_stateful.py`(AST 변이 살해율 >= 85%)로 검증한다.
# [한계] 규칙은 단일 행 문장 및 선언 메타데이터만 검증하며 자연어 의미론적 모순(예: 상반된 두 FR 간 충돌)은 판정하지 않는다.

from __future__ import annotations

from reqlint.domain.enums import EarsPattern, Priority, RequirementKind, Severity
from reqlint.domain.models import Finding, RequirementRow
from reqlint.domain.text import (
    extract_goal_ids,
    is_empty_reference,
    mask_inline_code_spans,
    normalize_for_match,
)
from reqlint.domain.vocabulary import (
    CANONICAL_EARS,
    COMPOUND_EN_RE,
    COMPOUND_KO_RE,
    GOAL_ID_RE,
    MAY_DATE_CONTEXT_PATTERN,
    MODAL_PATTERNS,
    NON_METRIC_TOKEN_PATTERN,
    QUANTITATIVE_METRIC_PATTERN,
    TRACKED_TBD_RE,
    VALID_PRIORITIES,
    WEASEL_RULES,
)
from reqlint.rules.protocol import RowRuleContext

_NORMATIVE_KINDS = frozenset({RequirementKind.FR.value, RequirementKind.NFR.value})
_MANDATORY_VERIFY_PRIORITIES = frozenset({Priority.P0.value, Priority.P1.value})


def has_modal_verb(statement: str) -> bool:
    """RFC 2119/8174 및 한국어 규범 동사 포함 여부를 검사한다(백틱 코드 스팬·날짜 MAY 제외)."""  # ---- 1
    normalized_text = normalize_for_match(statement)
    masked_text = MAY_DATE_CONTEXT_PATTERN.sub(" ", mask_inline_code_spans(normalized_text))
    return any(modal_pattern.search(masked_text) is not None for modal_pattern in MODAL_PATTERNS)


def find_weasel_words(statement: str) -> list[str]:
    """인라인 코드 스팬을 제외한 본문에서 NASA/INCOSE 금지 모호어·미추적 보류 표현 목록을 반환한다."""
    normalized_text = normalize_for_match(statement)
    masked_text = mask_inline_code_spans(normalized_text)
    return [label for label, weasel_pattern in WEASEL_RULES if weasel_pattern.search(masked_text) is not None]


def has_compound_obligation(statement: str) -> bool:
    """한 문장에 복수 독립 의무가 결합되었는지 O(n) 선형 매처로 판정한다(EC-01, EC-22)."""
    normalized_text = normalize_for_match(statement)
    masked_text = mask_inline_code_spans(normalized_text)
    return COMPOUND_KO_RE.search(masked_text) is not None or COMPOUND_EN_RE.search(masked_text) is not None


def has_quantitative_metric(statement: str) -> bool:
    """비정량 표준/버전/식별자 토큰을 제거한 뒤 정량 수치·단위 또는 측정 불가 사유를 검증한다(EC-13)."""  # ---- 2
    normalized_text = normalize_for_match(statement).replace("`", "")
    without_tracked_tbd = TRACKED_TBD_RE.sub(" ", normalized_text)
    without_non_metrics = NON_METRIC_TOKEN_PATTERN.sub(" ", without_tracked_tbd)
    return QUANTITATIVE_METRIC_PATTERN.search(without_non_metrics) is not None


class PriorityAndBodyRule:
    """R001: 우선순위(P0/P1/P2) 유효성 및 요구사항 명세 본문 공백 여부 검사(Wiegers Priority Triage)."""

    rule_code = "R001"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        findings: list[Finding] = []
        if requirement.priority not in VALID_PRIORITIES:
            findings.append(
                Finding(
                    file=requirement.source_path,
                    line=requirement.line_number,
                    level=Severity.ERROR.value,
                    code=self.rule_code,
                    req_id=requirement.req_id,
                    message=f"우선순위는 P0·P1·P2 중 하나여야 합니다 (현재 값: '{requirement.priority}')",
                )
            )
        if not context.normalized_statement:
            findings.append(
                Finding(
                    file=requirement.source_path,
                    line=requirement.line_number,
                    level=Severity.ERROR.value,
                    code=self.rule_code,
                    req_id=requirement.req_id,
                    message="요구사항 명세 본문이 비어 있습니다",
                )
            )
        return findings


class ModalVerbRule:
    """R002: FR·NFR 문장의 RFC 2119/8174 및 한국어 규범 의무 동사 포함 여부 검사."""

    rule_code = "R002"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        if requirement.kind not in _NORMATIVE_KINDS:
            return []
        if has_modal_verb(context.normalized_statement):
            return []
        return [
            Finding(
                file=requirement.source_path,
                line=requirement.line_number,
                level=Severity.ERROR.value,
                code=self.rule_code,
                req_id=requirement.req_id,
                message="규범 의무 동사(MUST/SHALL/반드시 ~해야 한다 등)가 누락되었습니다",
            )
        ]


class WeaselWordRule:
    """R003: NASA Appendix C & INCOSE 금지 모호어 및 미추적 TBD/TODO 검사."""

    rule_code = "R003"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        return [
            Finding(
                file=requirement.source_path,
                line=requirement.line_number,
                level=Severity.ERROR.value,
                code=self.rule_code,
                req_id=requirement.req_id,
                message=f"금지 모호어 또는 미추적 보류 표현이 포함되었습니다: {weasel_label}",
            )
            for weasel_label in find_weasel_words(context.normalized_statement)
        ]


class CompoundObligationRule:
    """R004: 단일성 원칙(ISO/IEC/IEEE 29148 Singular) 위반 복합 의무 경고."""

    rule_code = "R004"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        if not has_compound_obligation(context.normalized_statement):
            return []
        return [
            Finding(
                file=requirement.source_path,
                line=requirement.line_number,
                level=Severity.WARNING.value,
                code=self.rule_code,
                req_id=requirement.req_id,
                message="한 문장에 복수 독립 의무가 결합되었습니다(단일성 원칙 위반 — 행 분리 권장)",
            )
        ]


class QuantitativeNfrRule:
    """R005: 품질 요구사항(NFR) 정량 지표·단위 또는 측정 불가 사유 필수 검사(ISO 29148 Verifiable)."""

    rule_code = "R005"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        if requirement.kind != RequirementKind.NFR.value:
            return []
        if has_quantitative_metric(context.normalized_statement):
            return []
        return [
            Finding(
                file=requirement.source_path,
                line=requirement.line_number,
                level=Severity.ERROR.value,
                code=self.rule_code,
                req_id=requirement.req_id,
                message="품질 요구사항(NFR)에 정량 수치·단위 또는 '측정 불가' 사유가 없습니다",
            )
        ]


class EarsPatternRule:
    """R006: EARS 6대 구문 표지 및 선언-추론 유형 일관성 검사(Mavin et al., RE'09, EC-21)."""

    rule_code = "R006"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        del context
        if requirement.kind not in _NORMATIVE_KINDS:
            return []
        if requirement.declared_ears is not None:
            if requirement.declared_ears not in CANONICAL_EARS:
                return [
                    Finding(
                        file=requirement.source_path,
                        line=requirement.line_number,
                        level=Severity.WARNING.value,
                        code=self.rule_code,
                        req_id=requirement.req_id,
                        message=f"비표준 EARS 유형 표기입니다: '{requirement.declared_ears}'",
                    )
                ]
            if requirement.inferred_ears != requirement.declared_ears:
                return [
                    Finding(
                        file=requirement.source_path,
                        line=requirement.line_number,
                        level=Severity.WARNING.value,
                        code=self.rule_code,
                        req_id=requirement.req_id,
                        message=(
                            f"선언된 EARS 유형('{requirement.declared_ears}')과 "
                            f"문장 추론 유형('{requirement.inferred_ears}')이 일치하지 않습니다"
                        ),
                    )
                ]
            return []

        if requirement.inferred_ears == EarsPattern.UNSTRUCTURED.value:
            return [
                Finding(
                    file=requirement.source_path,
                    line=requirement.line_number,
                    level=Severity.WARNING.value,
                    code=self.rule_code,
                    req_id=requirement.req_id,
                    message="EARS 6대 구문 패턴(항상/~할 때/~동안/만약 ~이면/~경우) 표지가 감지되지 않았습니다",
                )
            ]
        return []


class VerificationRefRule:
    """R007: P0/P1 요구사항의 검증 식별자(Verify/Test) 필수 검사(SWEBOK v4.0 V&V)."""

    rule_code = "R007"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        del context
        if requirement.priority not in _MANDATORY_VERIFY_PRIORITIES:
            return []
        if not is_empty_reference(requirement.verify_ref):
            return []
        return [
            Finding(
                file=requirement.source_path,
                line=requirement.line_number,
                level=Severity.ERROR.value,
                code=self.rule_code,
                req_id=requirement.req_id,
                message=f"{requirement.priority} 요구사항에 검증 식별자(Verify/Test)가 비어 있습니다",
            )
        ]


class RequirementGoalRefRule:
    """R008: 요구사항 행의 단일·복수 상위 목표 ID 유효성 검사(EC-14, EC-26)."""

    rule_code = "R008"

    def evaluate(self, requirement: RequirementRow, context: RowRuleContext) -> list[Finding]:
        if requirement.goal_id is None:
            return []
        goal_ids = extract_goal_ids(requirement.goal_id)
        if not context.defined_goals:
            if not goal_ids or is_empty_reference(requirement.goal_id):
                return []
            return [
                Finding(
                    file=requirement.source_path,
                    line=requirement.line_number,
                    level=Severity.WARNING.value,
                    code=self.rule_code,
                    req_id=requirement.req_id,
                    message=f"SRS에 상위 목표 표(Goal ID)가 정의되지 않아 목표 참조를 검증할 수 없습니다: '{requirement.goal_id}'",
                )
            ]

        if not goal_ids:
            return [
                Finding(
                    file=requirement.source_path,
                    line=requirement.line_number,
                    level=Severity.ERROR.value,
                    code=self.rule_code,
                    req_id=requirement.req_id,
                    message=f"SRS에 정의되지 않은 상위 목표 ID를 참조합니다: '{requirement.goal_id}'",
                )
            ]

        findings: list[Finding] = []
        for single_goal_id in goal_ids:
            if not GOAL_ID_RE.match(single_goal_id) or single_goal_id not in context.defined_goals:
                findings.append(
                    Finding(
                        file=requirement.source_path,
                        line=requirement.line_number,
                        level=Severity.ERROR.value,
                        code=self.rule_code,
                        req_id=requirement.req_id,
                        message=f"SRS에 정의되지 않은 상위 목표 ID를 참조합니다: '{single_goal_id}'",
                    )
                )
        return findings


DEFAULT_ROW_RULES = (
    ModalVerbRule(),
    WeaselWordRule(),
    CompoundObligationRule(),
    QuantitativeNfrRule(),
    EarsPatternRule(),
    VerificationRefRule(),
    RequirementGoalRefRule(),
)


# ======== 노트 ========
# 1 RFC 2119/8174 규범 동사 매칭 (EC-12)
#   설명: 백틱 인라인 코드 스팬과 날짜 문맥(`MAY 2026`)을 마스킹한 뒤 대문자 영문 규범어와 한국어 의무/금지 종결형을 검사한다.
#   관련: reqlint/domain/vocabulary.py, tests/test_advanced_quality.py(EC-12), tests/test_mutation_and_stateful.py(_run_row_rules_killer)
#   개념: 규범 의무 동사, 인라인 코드 마스킹, RFC 2119/8174
# 2 정량 지표 검증 (EC-13)
#   설명: `UTF-8`, `HTTP/2`, `ISO 25010`, `SHA-256`, `RFC 2119`, `v2`, `TBD(Q-12)` 등 비정량 숫자를 마스킹한 뒤
#   수치+단위/비교연산자 또는 `측정 불가`/`unmeasurable` 존재를 요구한다.
#   관련: reqlint/domain/vocabulary.py, tests/test_advanced_quality.py(EC-13), tests/test_req_lint_pbt.py(test_10)
#   개념: 검증 가능성(ISO 29148 Verifiable), 비정량 토큰 마스킹

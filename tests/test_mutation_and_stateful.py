# ---
# title: test_mutation_and_stateful
# description: 순수 stdlib 인메모리 AST 변이 테스트(Kill Rate >= 85%) 및 3종 상태기계(SM-1~SM-3) 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 약한 단언은 구현에 버그를 넣어도 통과하는 공허한 참(Vacuous Truth)을 만들고, 기준 원본 무예외 검증이 없는 변이 게이트는
#   프로덕션 가드가 훼손되어도 변이 예외를 살해로 오인하는 순환 논리(tautology)에 빠진다. 또한 단일 입력 테스트는 코드 펜스·HTML 주석·
#   다중 파일 추적성·헤더 리졸버의 임의 상태 전이 조합을 검증하지 못한다. Jia & Harman(IEEE TSE 2011), Papadakis et al.(2019,
#   Baseline Soundness, DOI 10.1016/bs.adcom.2018.03.015), ISTQB CTFL v4.0.1 §4.3.2-4.3.3, Hypothesis Stateful Testing,
#   *유닛 테스팅 단위 테스트*(Khorikov), *테스트 주도 개발*(Kent Beck), *리팩터링 2판*(Extract Function)에 근거해 분리·고정한다.
# [동작] ① `_verify_mutation_baseline`으로 원본 소스 대상 심볼 실존·기준 무예외 통과를 fail-fast 검증한 뒤 `_AstMutantGenerator`
#   (TCE 바이트코드 동치 필터 포함)로 핵심 규칙·도메인·격리 어댑터 변이를 살해(>=85%)하고,
#   ② SM-1(마크다운 블록 스캐너), SM-2(다중 파일 SRS+RTM+*.bak 워크스페이스), SM-3(헤더 스키마 리졸버) 상태기계를 검증한다.
# [확인] `/usr/bin/python3 -B -m unittest`, `python3 -B -m unittest`, `pytest -p no:cacheprovider`(Hypothesis 활성),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] 인메모리 AST 변이는 핵심 결정론 규칙·분류기·격리 함수에 집중하며 CLI 서브프로세스 계층은 별도 장애 주입 테스트가 담당한다.

from __future__ import annotations

import ast
import json
import random
import signal
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from types import CodeType, FrameType
from typing import Any, ClassVar

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._cli_test_helpers import REPO_ROOT, execute_compiled_module, run_cli

try:
    from hypothesis import settings, stateful, strategies

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

from reqlint import (
    ColumnSchemaResolver,
    Finding,
    RequirementRow,
    SourceDocument,
    SrsDocumentParser,
    TraceRow,
)


def _replace_in_ast_list(items: list[object], target_node: ast.AST, replacement: ast.AST) -> None:
    for item_index, item in enumerate(items):
        if item is target_node:
            items[item_index] = replacement


def _replace_ast_child(parent: ast.AST, target_node: ast.AST, replacement: ast.AST) -> None:
    """`parent`의 단일 필드 또는 리스트 필드에서 `target_node`를 `replacement`로 치환한다."""
    for field_name, field_value in ast.iter_fields(parent):
        if field_value is target_node:
            setattr(parent, field_name, replacement)
        elif isinstance(field_value, list):
            _replace_in_ast_list(field_value, target_node, replacement)


class _AstMutantGenerator:
    """순수 Python 3.9 stdlib AST 1차 변이 생성기(TCE 바이트코드 동치 필터 내장)."""  # ---- 1

    _CMP_SWAPS: ClassVar[dict[type[ast.cmpop], type[ast.cmpop]]] = {
        ast.Eq: ast.NotEq,
        ast.NotEq: ast.Eq,
        ast.Lt: ast.LtE,
        ast.LtE: ast.Lt,
        ast.Gt: ast.GtE,
        ast.GtE: ast.Gt,
        ast.In: ast.NotIn,
        ast.NotIn: ast.In,
        ast.Is: ast.IsNot,
        ast.IsNot: ast.Is,
    }

    def generate(self, source_code: str, target_functions: frozenset[str]) -> list[tuple[str, ast.Module]]:
        original_tree = ast.parse(source_code)
        original_bytecode = self._bytecode_signature(compile(original_tree, "<orig>", "exec", optimize=0))
        site_specs = self._collect_sites(original_tree, target_functions)

        mutants: list[tuple[str, ast.Module]] = []
        for site_id, mutator in site_specs:
            mutated_tree = ast.parse(source_code)
            mutator(mutated_tree)
            ast.fix_missing_locations(mutated_tree)
            try:
                mutated_code = compile(mutated_tree, "<mutant>", "exec", optimize=0)
            except SyntaxError:
                continue
            if self._bytecode_signature(mutated_code) == original_bytecode:
                continue
            mutants.append((site_id, mutated_tree))
        return mutants

    def _bytecode_signature(self, code_object: CodeType) -> tuple[object, ...]:
        nested = tuple(
            self._bytecode_signature(const)
            if isinstance(const, CodeType)
            else (type(const).__name__, repr(const))
            for const in code_object.co_consts
        )
        return (code_object.co_code, code_object.co_names, nested)

    def _collect_sites(
        self,
        tree: ast.Module,
        target_functions: frozenset[str],
    ) -> list[tuple[str, Callable[[ast.Module], None]]]:
        sites: list[tuple[str, Callable[[ast.Module], None]]] = []
        for function_index, node in enumerate(self._iter_target_functions(tree, target_functions)):
            for child_index, child in enumerate(ast.walk(node)):
                site = self._build_site_for_node(target_functions, node.name, function_index, child_index, child)
                if site is not None:
                    sites.append(site)
        return sites

    def _build_site_for_node(
        self,
        target_functions: frozenset[str],
        function_name: str,
        function_index: int,
        child_index: int,
        child: ast.AST,
    ) -> tuple[str, Callable[[ast.Module], None]] | None:
        if isinstance(child, ast.Compare) and len(child.ops) == 1 and type(child.ops[0]) in self._CMP_SWAPS:
            swap_type = self._CMP_SWAPS[type(child.ops[0])]
            label = f"{function_name}:L{child.lineno}:CMP:{type(child.ops[0]).__name__}->{swap_type.__name__}"
            return label, self._make_cmp_mutator(target_functions, function_index, child_index, swap_type)
        if isinstance(child, ast.BoolOp):
            swap_bool = ast.Or if isinstance(child.op, ast.And) else ast.And
            label = f"{function_name}:L{child.lineno}:BOOL:{type(child.op).__name__}->{swap_bool.__name__}"
            return label, self._make_bool_mutator(target_functions, function_index, child_index, swap_bool)
        if isinstance(child, ast.UnaryOp) and isinstance(child.op, ast.Not):
            label = f"{function_name}:L{child.lineno}:UNARY:not->id"
            return label, self._make_unary_not_mutator(target_functions, function_index, child_index)
        return self._build_return_or_quantifier_site(target_functions, function_name, function_index, child_index, child)

    def _build_return_or_quantifier_site(
        self,
        target_functions: frozenset[str],
        function_name: str,
        function_index: int,
        child_index: int,
        child: ast.AST,
    ) -> tuple[str, Callable[[ast.Module], None]] | None:
        if isinstance(child, ast.Return) and isinstance(child.value, ast.Constant) and isinstance(child.value.value, bool):
            flipped = not child.value.value
            label = f"{function_name}:L{child.lineno}:RET:{child.value.value}->{flipped}"
            return label, self._make_ret_bool_mutator(target_functions, function_index, child_index, flipped)
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id in ("any", "all"):
            swapped = "all" if child.func.id == "any" else "any"
            label = f"{function_name}:L{child.lineno}:CALL:{child.func.id}->{swapped}"
            return label, self._make_quantifier_mutator(target_functions, function_index, child_index, swapped)
        return None

    def _iter_target_functions(self, tree: ast.Module, target_functions: frozenset[str]) -> list[ast.FunctionDef]:
        return [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in target_functions]

    def _make_cmp_mutator(
        self,
        target_functions: frozenset[str],
        function_index: int,
        child_index: int,
        swap_type: type[ast.cmpop],
    ) -> Callable[[ast.Module], None]:
        def mutate(tree: ast.Module) -> None:
            target_function = self._iter_target_functions(tree, target_functions)[function_index]
            target_node = list(ast.walk(target_function))[child_index]
            assert isinstance(target_node, ast.Compare)
            target_node.ops[0] = swap_type()

        return mutate

    def _make_bool_mutator(
        self,
        target_functions: frozenset[str],
        function_index: int,
        child_index: int,
        swap_bool: type[ast.boolop],
    ) -> Callable[[ast.Module], None]:
        def mutate(tree: ast.Module) -> None:
            target_function = self._iter_target_functions(tree, target_functions)[function_index]
            target_node = list(ast.walk(target_function))[child_index]
            assert isinstance(target_node, ast.BoolOp)
            target_node.op = swap_bool()

        return mutate

    def _make_unary_not_mutator(
        self,
        target_functions: frozenset[str],
        function_index: int,
        child_index: int,
    ) -> Callable[[ast.Module], None]:
        def mutate(tree: ast.Module) -> None:
            target_function = self._iter_target_functions(tree, target_functions)[function_index]
            target_node = list(ast.walk(target_function))[child_index]
            assert isinstance(target_node, ast.UnaryOp)
            for parent in ast.walk(target_function):
                _replace_ast_child(parent, target_node, target_node.operand)

        return mutate

    def _make_ret_bool_mutator(
        self,
        target_functions: frozenset[str],
        function_index: int,
        child_index: int,
        flipped: bool,
    ) -> Callable[[ast.Module], None]:
        def mutate(tree: ast.Module) -> None:
            target_function = self._iter_target_functions(tree, target_functions)[function_index]
            target_node = list(ast.walk(target_function))[child_index]
            assert isinstance(target_node, ast.Return)
            target_node.value = ast.Constant(value=flipped)

        return mutate

    def _make_quantifier_mutator(
        self,
        target_functions: frozenset[str],
        function_index: int,
        child_index: int,
        swapped_name: str,
    ) -> Callable[[ast.Module], None]:
        def mutate(tree: ast.Module) -> None:
            target_function = self._iter_target_functions(tree, target_functions)[function_index]
            target_node = list(ast.walk(target_function))[child_index]
            assert isinstance(target_node, ast.Call) and isinstance(target_node.func, ast.Name)
            target_node.func.id = swapped_name

        return mutate


def _finding_tags(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(finding.code, finding.severity) for finding in findings]


def _run_row_rules_killer(namespace: dict[str, Any]) -> None:
    context_class = namespace["RowRuleContext"]
    assert namespace["has_modal_verb"]("시스템은 항상 입력을 반드시 검증해야 한다.") is True
    assert namespace["has_modal_verb"]("시스템은 입력을 검증한다.") is False
    assert namespace["has_modal_verb"]("시스템은 `MUST` 토큰을 파싱한다.") is False
    assert namespace["has_modal_verb"]("The report covers MAY 2026 metrics.") is False
    assert namespace["find_weasel_words"]("적절히 처리해야 한다.") == ["적절히/적절하게"]
    assert namespace["find_weasel_words"]("부적절한 입력을 거부해야 한다.") == []
    assert namespace["has_compound_obligation"]("저장해야 하며 전송해야 한다.") is True
    assert namespace["has_compound_obligation"]("The system MUST log and MUST alert.") is True
    assert namespace["has_compound_obligation"]("시스템은 항상 저장해야 한다.") is False
    assert namespace["has_quantitative_metric"]("50ms 이내로 응답해야 한다.") is True
    assert namespace["has_quantitative_metric"]("UTF-8 입력을 빠르게 처리해야 한다.") is False

    base_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", "시스템은 항상 50ms 이내로 반드시 검증해야 한다.", "G-001", "TEST-001")
    valid_context = context_class(normalized_statement=base_row.statement, defined_goals=frozenset({"G-001"}))
    assert namespace["PriorityAndBodyRule"]().evaluate(base_row, valid_context) == []
    invalid_priority_row = RequirementRow("a.md", 3, "FR-001", "FR", "P9", None, "Ubiquitous", "", "G-001", "TEST-001")
    assert _finding_tags(namespace["PriorityAndBodyRule"]().evaluate(invalid_priority_row, context_class("", frozenset()))) == [
        ("R001", "error"),
        ("R001", "error"),
    ]

    asm_row = RequirementRow("a.md", 3, "ASM-001", "ASM", "P0", None, "Unstructured", "입력이 주어진다.", None, "TEST-001")
    assert namespace["ModalVerbRule"]().evaluate(base_row, valid_context) == []
    assert namespace["ModalVerbRule"]().evaluate(asm_row, context_class("입력이 주어진다.", frozenset())) == []
    assert _finding_tags(namespace["ModalVerbRule"]().evaluate(base_row, context_class("입력을 처리한다.", frozenset()))) == [("R002", "error")]
    assert namespace["CompoundObligationRule"]().evaluate(base_row, valid_context) == []
    assert _finding_tags(namespace["CompoundObligationRule"]().evaluate(base_row, context_class("저장해야 하며 전송해야 한다.", frozenset()))) == [
        ("R004", "warning")
    ]

    nfr_row = RequirementRow("a.md", 3, "NFR-001", "NFR", "P0", None, "Ubiquitous", "항상 50ms 이내로 처리해야 한다.", None, "TEST-001")
    assert namespace["QuantitativeNfrRule"]().evaluate(base_row, context_class("지연 없음", frozenset())) == []
    assert namespace["QuantitativeNfrRule"]().evaluate(nfr_row, context_class("항상 50ms 이내로 처리해야 한다.", frozenset())) == []
    assert _finding_tags(namespace["QuantitativeNfrRule"]().evaluate(nfr_row, context_class("항상 낮은 지연 유지해야 한다.", frozenset()))) == [
        ("R005", "error")
    ]

    _run_row_rules_metadata_killer(namespace, base_row, asm_row, valid_context)


def _run_row_rules_metadata_killer(
    namespace: dict[str, Any],
    base_row: RequirementRow,
    asm_row: RequirementRow,
    valid_context: object,
) -> None:
    context_class = namespace["RowRuleContext"]
    assert namespace["EarsPatternRule"]().evaluate(asm_row, valid_context) == []
    assert namespace["EarsPatternRule"]().evaluate(base_row, valid_context) == []
    invalid_declared_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", "Custom", "Ubiquitous", base_row.statement, None, "TEST-001")
    valid_declared_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", "Ubiquitous", "Ubiquitous", base_row.statement, None, "TEST-001")
    mismatched_declared_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", "Ubiquitous", "Event-Driven", base_row.statement, None, "TEST-001")
    unstructured_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Unstructured", base_row.statement, None, "TEST-001")
    assert namespace["EarsPatternRule"]().evaluate(valid_declared_row, valid_context) == []
    assert _finding_tags(namespace["EarsPatternRule"]().evaluate(invalid_declared_row, valid_context)) == [("R006", "warning")]
    assert _finding_tags(namespace["EarsPatternRule"]().evaluate(mismatched_declared_row, valid_context)) == [("R006", "warning")]
    assert _finding_tags(namespace["EarsPatternRule"]().evaluate(unstructured_row, valid_context)) == [("R006", "warning")]

    p2_empty = RequirementRow("a.md", 3, "FR-001", "FR", "P2", None, "Ubiquitous", base_row.statement, None, "-")
    p1_empty = RequirementRow("a.md", 3, "FR-001", "FR", "P1", None, "Ubiquitous", base_row.statement, None, "-")
    assert namespace["VerificationRefRule"]().evaluate(base_row, valid_context) == []
    assert namespace["VerificationRefRule"]().evaluate(p2_empty, valid_context) == []
    assert _finding_tags(namespace["VerificationRefRule"]().evaluate(p1_empty, valid_context)) == [("R007", "error")]

    no_goal_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", base_row.statement, None, "TEST-001")
    empty_goal_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", base_row.statement, "", "TEST-001")
    dash_goal_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", base_row.statement, "-", "TEST-001")
    bad_goal_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", base_row.statement, "INVALID", "TEST-001")
    undefined_goal_row = RequirementRow("a.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", base_row.statement, "G-999", "TEST-001")
    assert namespace["RequirementGoalRefRule"]().evaluate(no_goal_row, valid_context) == []
    assert namespace["RequirementGoalRefRule"]().evaluate(base_row, valid_context) == []
    assert _finding_tags(namespace["RequirementGoalRefRule"]().evaluate(empty_goal_row, valid_context)) == [("R008", "error")]
    assert _finding_tags(namespace["RequirementGoalRefRule"]().evaluate(bad_goal_row, valid_context)) == [("R008", "error")]
    assert _finding_tags(namespace["RequirementGoalRefRule"]().evaluate(undefined_goal_row, valid_context)) == [("R008", "error")]
    assert _finding_tags(namespace["RequirementGoalRefRule"]().evaluate(base_row, context_class(base_row.statement, frozenset()))) == [
        ("R008", "warning")
    ]
    assert namespace["RequirementGoalRefRule"]().evaluate(empty_goal_row, context_class(base_row.statement, frozenset())) == []
    assert namespace["RequirementGoalRefRule"]().evaluate(dash_goal_row, context_class(base_row.statement, frozenset())) == []


def _run_engine_killer(namespace: dict[str, Any]) -> None:
    error_finding = Finding("a.md", 1, "error", "R001", "FR-001", "e")
    warning_finding = Finding("a.md", 2, "warning", "R004", "FR-001", "w")
    assert namespace["compute_exit_code"]([], False) == 0
    assert namespace["compute_exit_code"]([warning_finding], False) == 0
    assert namespace["compute_exit_code"]([warning_finding], True) == 1
    assert namespace["compute_exit_code"]([error_finding], False) == 1


def _run_ears_killer(namespace: dict[str, Any]) -> None:
    classify_function = namespace["classify_ears_pattern"]
    assert classify_function("시스템은 항상 서명을 검증해야 한다.").value == "Ubiquitous"
    assert classify_function("요청이 입력될 때 시스템은 응답해야 한다.").value == "Event-Driven"
    assert classify_function("시스템이 동작하는 때 응답해야 한다.").value == "Event-Driven"
    assert classify_function("시스템은 항상 제때 응답해야 한다.").value == "Ubiquitous"
    assert classify_function("시스템은 그 때 응답해야 한다.").value == "Unstructured"
    assert classify_function("오후 때 로그를 기록해야 한다.").value == "Unstructured"
    assert classify_function("만약 면 시스템은 종료해야 한다.").value == "Unstructured"
    assert classify_function("격리 상태인 동안 시스템은 차단해야 한다.").value == "State-Driven"
    assert classify_function("만약 오류가 발생하면 시스템은 종료해야 한다.").value == "Unwanted-Behavior"
    assert classify_function("JSON 플래그가 활성화된 경우 출력해야 한다.").value == "Optional"
    assert classify_function("대기 상태인 동안 시그널이 발생할 때 회수해야 한다.").value == "Complex"
    assert classify_function("Where JSON is enabled, when input arrives the system SHALL emit JSON.").value == "Complex"
    assert classify_function("단순 평서문이다.").value == "Unstructured"


def _run_traceability_killer(namespace: dict[str, Any]) -> None:
    srs_row = RequirementRow("srs.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", "항상 검증해야 한다.", "G-001", "TEST-001")
    rtm_valid = TraceRow("rtm.md", 3, "FR-001", "P0", "G-001", "TEST-001")
    rtm_priority_drift = TraceRow("rtm.md", 3, "FR-001", "P2", "G-001", "TEST-001")
    rtm_goal_drift = TraceRow("rtm.md", 3, "FR-001", "P0", "G-002", "TEST-001")
    rtm_verify_drift = TraceRow("rtm.md", 3, "FR-001", "P0", "G-001", "TEST-999")
    rtm_bad_goal = TraceRow("rtm.md", 3, "FR-001", "P0", "INVALID", "TEST-001")
    rtm_empty_goal = TraceRow("rtm.md", 3, "FR-001", "P0", "-", "TEST-001")
    rtm_undefined_goal = TraceRow("rtm.md", 3, "FR-001", "P0", "G-999", "TEST-001")

    assert namespace["_check_srs_rtm_drift"](srs_row, rtm_valid) == []
    assert _finding_tags(namespace["_check_srs_rtm_drift"](srs_row, rtm_priority_drift)) == [("R008", "error")]
    assert _finding_tags(namespace["_check_srs_rtm_drift"](srs_row, rtm_goal_drift)) == [("R008", "error")]
    assert _finding_tags(namespace["_check_srs_rtm_drift"](srs_row, rtm_verify_drift)) == [("R008", "error")]

    defined = frozenset({"G-001", "G-002"})
    assert namespace["_check_trace_row_goals"](rtm_valid, defined) == []
    assert _finding_tags(namespace["_check_trace_row_goals"](rtm_bad_goal, defined)) == [("R008", "error")]
    assert _finding_tags(namespace["_check_trace_row_goals"](rtm_empty_goal, defined)) == [("R008", "error")]
    assert _finding_tags(namespace["_check_trace_row_goals"](rtm_undefined_goal, defined)) == [("R008", "error")]
    assert namespace["_check_trace_row_goals"](rtm_undefined_goal, frozenset()) == []


def _run_bak_killer(namespace: dict[str, Any]) -> None:
    quarantine_function = namespace["is_quarantined_backup_path"]
    assert quarantine_function(Path("a.md.bak")) is True
    assert quarantine_function(Path("dir.BAK/a.md")) is True
    assert quarantine_function(Path("/tmp/secret.md.bak (deleted)")) is True
    assert quarantine_function(Path("a.md")) is False


def _run_text_killer(namespace: dict[str, Any]) -> None:
    assert namespace["is_empty_reference"](None) is True
    assert namespace["is_empty_reference"]("-") is True
    assert namespace["is_empty_reference"]("TEST-001") is False
    assert namespace["strip_inline_emphasis_and_code"]("`") == "`"
    assert namespace["strip_inline_emphasis_and_code"]("``FR-001`") == "``FR-001`"
    assert namespace["strip_inline_emphasis_and_code"]("`FR-001`") == "FR-001"
    assert namespace["strip_inline_emphasis_and_code"]("**FR-001**") == "FR-001"
    assert namespace["strip_inline_emphasis_and_code"]("__FR-001__") == "FR-001"
    assert namespace["strip_inline_emphasis_and_code"]("_italic_") == "italic"
    assert namespace["strip_inline_emphasis_and_code"]("_ spaced _") == "_ spaced _"
    assert namespace["strip_inline_emphasis_and_code"]("**a** and **b**") == "**a** and **b**"
    assert namespace["strip_inline_emphasis_and_code"]("*P0*") == "P0"
    assert namespace["strip_inline_emphasis_and_code"]("****") == ""
    assert namespace["strip_inline_emphasis_and_code"]("``") == ""
    assert namespace["strip_inline_emphasis_and_code"]("``FR-001``") == "FR-001"
    assert namespace["strip_inline_emphasis_and_code"]("[FR-001](#id)") == "FR-001"
    assert namespace["strip_inline_emphasis_and_code"]("`**FR-001**`") == "FR-001"
    assert namespace["strip_inline_emphasis_and_code"]("`TEST-001`, `TEST-002`") == "`TEST-001`, `TEST-002`"
    assert namespace["extract_verify_tokens"]("-") == frozenset()
    assert namespace["extract_verify_tokens"]("manual_audit") == frozenset({"MANUAL_AUDIT"})


_MUTANT_KILL_EXCEPTIONS = (
    AssertionError,
    AttributeError,
    IndexError,
    RecursionError,
    RuntimeError,
    TimeoutError,
    TypeError,
    ValueError,
    ZeroDivisionError,
)


def _build_mutation_targets() -> list[tuple[Path, frozenset[str], Callable[[dict[str, Any]], None]]]:
    return [
        (
            REPO_ROOT / "reqlint" / "rules" / "row_rules.py",
            frozenset({"has_modal_verb", "find_weasel_words", "has_compound_obligation", "has_quantitative_metric", "evaluate"}),
            _run_row_rules_killer,
        ),
        (
            REPO_ROOT / "reqlint" / "rules" / "traceability_rules.py",
            frozenset({"_check_srs_rtm_drift", "_check_trace_row_goals"}),
            _run_traceability_killer,
        ),
        (
            REPO_ROOT / "reqlint" / "rules" / "engine.py",
            frozenset({"compute_exit_code"}),
            _run_engine_killer,
        ),
        (
            REPO_ROOT / "reqlint" / "domain" / "ears.py",
            frozenset(
                {
                    "_has_korean_adnominal_time_trigger",
                    "_has_event_signal",
                    "_has_unwanted_signal",
                    "_has_ubiquitous_signal",
                    "_is_complex_ears",
                    "classify_ears_pattern",
                }
            ),
            _run_ears_killer,
        ),
        (
            REPO_ROOT / "reqlint" / "domain" / "text.py",
            frozenset(
                {
                    "is_empty_reference",
                    "strip_inline_emphasis_and_code",
                    "_unwrap_matching_backticks",
                    "_unwrap_single_emphasis_marker",
                    "extract_verify_tokens",
                }
            ),
            _run_text_killer,
        ),
        (
            REPO_ROOT / "reqlint" / "adapters" / "local_filesystem.py",
            frozenset({"is_quarantined_backup_path"}),
            _run_bak_killer,
        ),
    ]


def _execute_single_mutant(
    file_path: Path,
    mutated_tree: ast.Module,
    killer_func: Callable[[dict[str, Any]], None],
    mutant_index: int,
) -> bool:
    signal.setitimer(signal.ITIMER_REAL, 0.25)
    try:
        compiled_mutant = compile(mutated_tree, str(file_path), "exec")
        namespace = execute_compiled_module(compiled_mutant, f"mutant_{mutant_index}")
        killer_func(namespace)
    except _MUTANT_KILL_EXCEPTIONS:
        return True
    else:
        return False
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)


def _verify_mutation_baseline(
    file_path: Path,
    source_code: str,
    target_functions: frozenset[str],
    killer_func: Callable[[dict[str, Any]], None],
) -> None:
    """변이 생성 전 원본 소스에서 대상 심볼 실존과 기준 스위트 무예외 통과를 fail-fast 검증한다."""  # ---- 2
    original_tree = ast.parse(source_code, filename=str(file_path))
    defined_functions = {
        node.name for node in ast.walk(original_tree) if isinstance(node, ast.FunctionDef)
    }
    missing_functions = sorted(target_functions - defined_functions)
    if missing_functions:
        raise AssertionError(f"{file_path.name}: missing mutation target functions: {missing_functions}")
    compiled_original = compile(original_tree, str(file_path), "exec")
    baseline_namespace = execute_compiled_module(compiled_original, f"baseline_{file_path.stem}")
    killer_func(baseline_namespace)


def _evaluate_file_mutants(
    generator: _AstMutantGenerator,
    file_path: Path,
    target_functions: frozenset[str],
    killer_func: Callable[[dict[str, Any]], None],
    start_index: int,
) -> tuple[int, int, list[str]]:
    source_code = file_path.read_text(encoding="utf-8")
    _verify_mutation_baseline(file_path, source_code, target_functions, killer_func)
    mutants = generator.generate(source_code, target_functions)
    if not mutants:
        raise AssertionError(f"{file_path.name}: generated zero non-equivalent mutants for {sorted(target_functions)}")
    total_count = 0
    killed_count = 0
    survivors: list[str] = []
    for mutant_label, mutated_tree in mutants:
        total_count += 1
        if _execute_single_mutant(file_path, mutated_tree, killer_func, start_index + total_count):
            killed_count += 1
        else:
            survivors.append(f"{file_path.name}:{mutant_label}")
    return total_count, killed_count, survivors


class TestAstMutationQuality(unittest.TestCase):
    def test_mutation_gate_fails_fast_when_production_guard_is_gutted(self) -> None:
        generator = _AstMutantGenerator()
        with tempfile.TemporaryDirectory() as temp_dir:
            gutted_adapter = Path(temp_dir) / "gutted_filesystem.py"
            gutted_adapter.write_text(
                "from pathlib import Path\n\n"
                "def is_quarantined_backup_path(path: Path) -> bool:\n"
                "    return False\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                _evaluate_file_mutants(
                    generator,
                    gutted_adapter,
                    frozenset({"is_quarantined_backup_path"}),
                    _run_bak_killer,
                    0,
                )

            missing_symbol_file = Path(temp_dir) / "missing_symbol.py"
            missing_symbol_file.write_text("def unrelated() -> bool:\n    return True\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                _evaluate_file_mutants(
                    generator,
                    missing_symbol_file,
                    frozenset({"is_quarantined_backup_path"}),
                    _run_bak_killer,
                    0,
                )

    def test_ast_mutation_score_core_rules_exceeds_85_percent(self) -> None:
        generator = _AstMutantGenerator()
        total_mutants = 0
        killed_mutants = 0
        survivors: list[str] = []

        def _timeout_handler(_signum: int, _frame: FrameType | None) -> None:
            raise TimeoutError("mutant execution exceeded 0.25s budget (AE-M02)")

        previous_handler = signal.signal(signal.SIGALRM, _timeout_handler)
        try:
            for file_path, target_functions, killer_func in _build_mutation_targets():
                file_total, file_killed, file_survivors = _evaluate_file_mutants(
                    generator, file_path, target_functions, killer_func, total_mutants
                )
                total_mutants += file_total
                killed_mutants += file_killed
                survivors.extend(file_survivors)
        finally:
            signal.signal(signal.SIGALRM, previous_handler)

        self.assertGreaterEqual(total_mutants, 40)
        mutation_score = (killed_mutants / total_mutants) * 100.0
        self.assertGreaterEqual(
            mutation_score,
            85.0,
            msg=f"Mutation score {mutation_score:.1f}% ({killed_mutants}/{total_mutants}) < 85%; survivors={survivors}",
        )


class _ScannerModelHarness:
    """SM-1 상태 전이 참조 모델(Hypothesis RuleBasedStateMachine 및 stdlib 폴백 공용)."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.fence_char: str | None = None
        self.fence_length: int = 0
        self.in_html_comment: bool = False
        self.expected_req_ids: list[str] = []
        self.req_counter: int = 0

    def open_fence(self, fence_char: str, length: int) -> None:
        self.lines.append(f"{fence_char * length}markdown")
        if self.fence_char is None and not self.in_html_comment:
            self.fence_char = fence_char
            self.fence_length = length

    def close_fence(self, fence_char: str, length: int) -> None:
        self.lines.append(fence_char * length)
        if self.fence_char is not None:
            if fence_char == self.fence_char and length >= self.fence_length:
                self.fence_char = None
                self.fence_length = 0
        elif not self.in_html_comment:
            self.fence_char = fence_char
            self.fence_length = length

    def emit_indented_code_row(self) -> None:
        self.lines.append("    | `FR-999` | `P0` | 시스템은 항상 무시되어야 한다. | `TEST-999` |")

    def open_html_comment(self) -> None:
        self.lines.append("<!--")
        if self.fence_char is None:
            self.in_html_comment = True

    def close_html_comment(self) -> None:
        self.lines.append("-->")
        if self.fence_char is None:
            self.in_html_comment = False

    def emit_valid_req_row(self) -> None:
        self.req_counter += 1
        req_id = f"FR-{self.req_counter:03d}"
        self.lines.append(f"| `{req_id}` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-{self.req_counter:03d}` |")
        if self.fence_char is None and not self.in_html_comment:
            self.expected_req_ids.append(req_id)

    def emit_blank(self) -> None:
        self.lines.append("")

    def assert_invariant(self) -> None:
        source_document = SourceDocument(source_path="sm1.md", lines=tuple(f"{line}\n" for line in self.lines))
        parsed = SrsDocumentParser().parse(source_document)
        actual_ids = [row.req_id for row in parsed.requirements]
        assert actual_ids == self.expected_req_ids, f"expected={self.expected_req_ids}, actual={actual_ids}"
        has_r009 = any(finding.code == "R009" for finding in parsed.structural_findings)
        assert has_r009 == (self.fence_char is not None or self.in_html_comment)


class _WorkspaceTraceModelHarness:
    """SM-2 다중 파일 SRS+RTM+*.bak 상태기계 모델."""

    def __init__(self) -> None:
        self.goals: list[str] = ["G-001"]
        self.srs_rows: list[tuple[str, str, str, str]] = [("FR-001", "P0", "G-001", "TEST-001")]
        self.rtm_rows: dict[str, tuple[str, str, str]] = {"FR-001": ("P0", "G-001", "TEST-001")}
        self.bak_counter: int = 0

    def add_goal(self, goal_id: str) -> None:
        if goal_id not in self.goals:
            self.goals.append(goal_id)

    def add_req(self, req_id: str, priority: str) -> None:
        self.srs_rows.append((req_id, priority, self.goals[0], "TEST-001"))

    def set_rtm(self, req_id: str, priority: str, goal_id: str, verify_ref: str) -> None:
        self.rtm_rows[req_id] = (priority, goal_id, verify_ref)

    def delete_rtm(self, req_id: str) -> None:
        self.rtm_rows.pop(req_id, None)

    def mutate_bak(self) -> None:
        self.bak_counter += 1

    def assert_invariant(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            goal_lines = ["| Goal ID | 상위 목표 |", "| --- | --- |"] + [
                f"| `{goal_id}` | 목표 |" for goal_id in self.goals
            ]
            req_lines = ["", "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |", "| --- | --- | --- | --- | --- |"]
            for req_id, priority, goal_id, verify_ref in self.srs_rows:
                req_lines.append(
                    f"| `{req_id}` | `{priority}` | 시스템은 항상 입력을 반드시 검증해야 한다. | `{goal_id}` | `{verify_ref}` |"
                )
            srs_path = root / "srs.md"
            srs_path.write_text("\n".join(goal_lines + req_lines) + "\n", encoding="utf-8")

            rtm_lines = ["| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |", "| --- | --- | --- | --- |"]
            for req_id, (priority, goal_id, verify_ref) in sorted(self.rtm_rows.items()):
                rtm_lines.append(f"| `{req_id}` | `{priority}` | `{goal_id}` | `{verify_ref}` |")
            rtm_path = root / "rtm.md"
            rtm_path.write_text("\n".join(rtm_lines) + "\n", encoding="utf-8")
            (root / f"decoy_{self.bak_counter}.md.bak").write_bytes(b"\xff\xfe| FR-001 | P9 | \x80 |")

            exit_code, stdout_text, _ = run_cli("check", str(root), "--require-trace", str(rtm_path), "--format", "json")
            self.assert_findings_match_model(exit_code, json.loads(stdout_text)["findings"])

    def _ids_with_message(self, findings: list[dict[str, Any]], marker: str) -> set[str]:
        return {item["req_id"] for item in findings if marker in item["message"]}

    def _expected_drift_ids(self, srs_first: dict[str, tuple[str, str, str]], field_index: int) -> set[str]:
        return {
            req_id
            for req_id, rtm_tuple in self.rtm_rows.items()
            if req_id in srs_first and rtm_tuple[field_index] != srs_first[req_id][field_index]
        }

    def assert_findings_match_model(self, returncode: int, findings: list[dict[str, Any]]) -> None:
        has_error = any(item["level"] == "error" for item in findings)
        assert returncode == (1 if has_error else 0)
        r000_count = sum(1 for item in findings if item["code"] == "R000")
        srs_ids = [row[0] for row in self.srs_rows]
        assert r000_count == len(srs_ids) - len(set(srs_ids))

        assert self._ids_with_message(findings, "고아 요구사항") == (set(srs_ids) - set(self.rtm_rows.keys()))
        assert self._ids_with_message(findings, "허상 요구사항") == (set(self.rtm_rows.keys()) - set(srs_ids))
        self._assert_drift_and_goal_findings(findings)

    def _assert_drift_and_goal_findings(self, findings: list[dict[str, Any]]) -> None:
        srs_first: dict[str, tuple[str, str, str]] = {}
        for req_id, priority, goal_id, verify_ref in self.srs_rows:
            srs_first.setdefault(req_id, (priority, goal_id, verify_ref))

        assert self._ids_with_message(findings, "RTM 우선순위") == self._expected_drift_ids(srs_first, 0)
        assert self._ids_with_message(findings, "RTM 상위 목표") == self._expected_drift_ids(srs_first, 1)
        assert self._ids_with_message(findings, "RTM 검증 오라클") == self._expected_drift_ids(srs_first, 2)
        goal_set = set(self.goals)
        expected_undefined = {req_id for req_id, (_, rg, _) in self.rtm_rows.items() if rg not in goal_set}
        assert self._ids_with_message(findings, "RTM 행이 SRS에 정의되지 않은 상위 목표") == expected_undefined


if HAS_HYPOTHESIS:

    class _HypothesisScannerMachine(stateful.RuleBasedStateMachine):
        def __init__(self) -> None:
            super().__init__()
            self.model = _ScannerModelHarness()

        @stateful.rule(
            fence_char=strategies.sampled_from(["`", "~"]),
            length=strategies.integers(min_value=3, max_value=5),
        )
        def open_fence(self, fence_char: str, length: int) -> None:
            self.model.open_fence(fence_char, length)

        @stateful.rule(
            fence_char=strategies.sampled_from(["`", "~"]),
            length=strategies.integers(min_value=3, max_value=5),
        )
        def close_fence(self, fence_char: str, length: int) -> None:
            self.model.close_fence(fence_char, length)

        @stateful.rule()
        def indented_code(self) -> None:
            self.model.emit_indented_code_row()

        @stateful.rule()
        def open_comment(self) -> None:
            self.model.open_html_comment()

        @stateful.rule()
        def close_comment(self) -> None:
            self.model.close_html_comment()

        @stateful.rule()
        def valid_req(self) -> None:
            self.model.emit_valid_req_row()

        @stateful.rule()
        def blank_line(self) -> None:
            self.model.emit_blank()

        @stateful.invariant()
        def scanner_matches_model(self) -> None:
            self.model.assert_invariant()


class TestStatefulModelBased(unittest.TestCase):
    def test_sm1_markdown_block_scanner_state_machine(self) -> None:
        if HAS_HYPOTHESIS:
            stateful.run_state_machine_as_test(
                _HypothesisScannerMachine,
                settings=settings(max_examples=35, stateful_step_count=15, deadline=None, database=None),
            )
            return

        rng = random.Random(20261212)
        for _ in range(40):
            model = _ScannerModelHarness()
            for _ in range(15):
                self._apply_scanner_step(model, rng)
                model.assert_invariant()

    def _apply_scanner_step(self, model: _ScannerModelHarness, rng: random.Random) -> None:
        action = rng.choice(["open", "close", "indent", "open_c", "close_c", "req", "blank"])
        if action == "open":
            model.open_fence(rng.choice(["`", "~"]), rng.randint(3, 5))
        elif action == "close":
            model.close_fence(rng.choice(["`", "~"]), rng.randint(3, 5))
        elif action == "indent":
            model.emit_indented_code_row()
        elif action == "open_c":
            model.open_html_comment()
        elif action == "close_c":
            model.close_html_comment()
        elif action == "req":
            model.emit_valid_req_row()
        else:
            model.emit_blank()

    def test_sm2_multi_file_workspace_trace_state_machine(self) -> None:
        rng = random.Random(20261213)
        for _ in range(25):
            model = _WorkspaceTraceModelHarness()
            for _ in range(8):
                self._apply_workspace_step(model, rng)
            model.assert_invariant()

    def _apply_workspace_step(self, model: _WorkspaceTraceModelHarness, rng: random.Random) -> None:
        operation = rng.choice(["add_goal", "add_req", "set_rtm", "del_rtm", "bak"])
        if operation == "add_goal":
            model.add_goal(rng.choice(["G-001", "G-002", "G-003"]))
        elif operation == "add_req":
            model.add_req(rng.choice(["FR-001", "FR-002", "FR-003"]), rng.choice(["P0", "P1"]))
        elif operation == "set_rtm":
            model.set_rtm(
                rng.choice(["FR-001", "FR-002", "FR-999"]),
                rng.choice(["P0", "P1", "P2"]),
                rng.choice(["G-001", "G-002", "G-999"]),
                rng.choice(["TEST-001", "TEST-999"]),
            )
        elif operation == "del_rtm":
            model.delete_rtm(rng.choice(["FR-001", "FR-002"]))
        else:
            model.mutate_bak()

    def test_sm3_column_resolver_state_machine(self) -> None:
        resolver = ColumnSchemaResolver()
        rng = random.Random(20261214)
        role_synonyms = {
            "id": ["ID", "REQ ID", "Requirement ID"],
            "priority": ["Priority", "우선순위"],
            "statement": ["Requirement Statement", "요구사항 명세", "Statement"],
            "goal": ["Goal ID", "상위 목표"],
            "verify": ["Verification", "Test ID", "검증 식별자"],
        }
        decoys = ["Requirement Type", "Goal Summary", "Verification Status", "Notes"]
        for _ in range(50):
            chosen = [(role, rng.choice(names)) for role, names in role_synonyms.items()]
            header_pairs = chosen + [(None, decoy) for decoy in rng.sample(decoys, k=rng.randint(1, 3))]
            rng.shuffle(header_pairs)
            schema = resolver.resolve([label for _, label in header_pairs])
            for column_index, (expected_role, _) in enumerate(header_pairs):
                if expected_role is not None:
                    self.assertEqual(schema.column_map.get(expected_role), column_index)


if __name__ == "__main__":
    unittest.main()

# ======== 노트 ========
# 1 순수 Python 3.9 stdlib AST 변이 생성기 (Jia & Harman 2011 · Papadakis et al. 2019)
#   설명: 외부 도구(`mutmut`) 없이 `ast` 변이와 `compile(..., optimize=0)` 바이트코드 TCE 동치 필터링을
#   메모리 내에서 수행하여 원본 파일을 0바이트도 변경하지 않고 핵심 린터 규칙의 실제 Mutation Score를 측정한다.
#   관련: reqlint/rules/row_rules.py, reqlint/rules/traceability_rules.py, reqlint/domain/ears.py, reqlint/domain/text.py
#   개념: AST 변이 테스트, Trivial Compiler Equivalence(TCE), 비변이 실행
# 2 기준 건전성(Baseline Soundness) fail-fast 검증 (Papadakis et al. 2019 · ISTQB CTFL v4.0.1 §4.3.2-4.3.3)
#   설명: 변이 실행 전 비변이 원본 소스에서 대상 함수 실존과 killer 함수의 무예외 통과를 먼저 강제하고
#   `KeyError`/`NameError`를 살해 예외에서 제외하여, 프로덕션 가드 훼손이나 심볼 누락 시 변이 게이트가 거짓 통과하지 않도록 차단한다.
#   관련: tests/test_mutation_and_stateful.py(test_mutation_gate_fails_fast_when_production_guard_is_gutted), reqlint/adapters/local_filesystem.py
#   개념: Baseline Soundness, 순환 논리(tautology) 차단, fail-fast 변이 게이트

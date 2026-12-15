# ---
# title: test_architectural_fitness
# description: Neal Ford 아키텍처 적합성 함수(FF-0 메타검증 · FF-1~FF-8 DAG·임포트·순수성·복잡도·성능·격리·RTM·CWD독립·주석) 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `_measure_real_nesting`은 중첩 제어문 자체를 건너뛰어 6단 중첩을 3단으로 절반 축소하는 거짓 통과 결함이 있었고,
#   `test_ff1`은 `ast.Import` 엣지·`total_imports <= 15`·McCabe CC `<= 12` 검사를 누락했다.
#   Neal Ford *Building Evolutionary Architectures*(신뢰 가능한 자동 적합성 함수) & *소프트웨어 아키텍처 The Hard Parts*,
#   *Code Complete 2*(Ch.7/11), *만들면서 배우는 클린아키텍처*(계층 순수성), ISO/IEC 25010(Maintainability)에 근거해
#   전담 아키텍처 적합성 스위트로 분리·정밀화한다.
# [동작] FF-0(실중첩 6단·flat elif 1단·McCabe CC 메타 검증), FF-1(Tarjan SCC 순환 0 · 계층 DAG · Ce<=12 · total_imports<=15),
#   FF-2(외부 의존 0 · domain/rules 순수성), FF-3(함수 <=65L · 파라미터 <=7 · 실중첩 <=3 · CC <=12 · Py3.9),
#   FF-4(500행 <500ms), FF-5(`.bak` 격리), FF-6(파사드 심볼 + 자체 RTM 심볼 실존),
#   FF-7(CWD 무관 테스트 임포트 · `pyproject.toml` Ruff 설정), FF-8(공개 API 독스트링 · 노트 표식/필드 정합)을 검증한다.
# [확인] `/usr/bin/python3 -B -m unittest`, `python3 -B -m unittest`, `pytest -p no:cacheprovider`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] 정적 AST 분석 기반이므로 동적 `importlib` 호출이나 런타임 패치는 별도 통합 테스트가 담당한다.

from __future__ import annotations

import ast
import importlib
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Sequence
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._cli_test_helpers import REPO_ROOT, SCRIPT_PATH, load_facade_module

FACADE = load_facade_module()

from reqlint import (
    LintEngine,
    MarkdownTableScanner,
    SafeLocalFileSystem,
    SourceDocument,
    SrsDocumentParser,
    is_quarantined_backup_path,
    strip_inline_emphasis_and_code,
)

_ALLOWED_LAYERS: dict[str, set[str]] = {
    "domain": {"domain"},
    "ports": {"domain", "ports"},
    "parser": {"domain", "parser"},
    "rules": {"domain", "rules"},
    "adapters": {"domain", "ports", "adapters"},
    "renderers": {"domain", "ports", "renderers"},
    "cli": {"domain", "ports", "parser", "rules", "adapters", "renderers", "cli"},
}
_PY39_FALLBACK_STDLIB = frozenset(
    {
        "__future__",
        "argparse",
        "collections",
        "contextlib",
        "dataclasses",
        "enum",
        "errno",
        "fcntl",
        "io",
        "json",
        "os",
        "pathlib",
        "re",
        "signal",
        "stat",
        "sys",
        "types",
        "typing",
        "unicodedata",
    }
)
_FORBIDDEN_PY310_NAMES = frozenset({"StrEnum", "pairwise", "batched", "tomllib"})
_FORBIDDEN_DOMAIN_MODULES = frozenset({"os", "pathlib", "io"})
_FORBIDDEN_RULES_MODULES = frozenset({"os", "pathlib"})


def _max_block_depth(statements: Sequence[ast.stmt], current_depth: int) -> int:
    deepest = current_depth
    for statement in statements:
        deepest = max(deepest, _statement_nesting_depth(statement, current_depth))
    return deepest


def _if_nesting_depth(if_node: ast.If, current_depth: int) -> int:
    body_depth = _max_block_depth(if_node.body, current_depth + 1)
    if len(if_node.orelse) == 1 and isinstance(if_node.orelse[0], ast.If):
        return max(body_depth, _if_nesting_depth(if_node.orelse[0], current_depth))
    else_depth = _max_block_depth(if_node.orelse, current_depth + 1) if if_node.orelse else current_depth
    return max(body_depth, else_depth)


def _try_nesting_depth(try_node: ast.Try, current_depth: int) -> int:
    depths = [
        _max_block_depth(try_node.body, current_depth + 1),
        _max_block_depth(try_node.orelse, current_depth + 1) if try_node.orelse else current_depth,
        _max_block_depth(try_node.finalbody, current_depth + 1) if try_node.finalbody else current_depth,
    ]
    depths.extend(_max_block_depth(handler.body, current_depth + 1) for handler in try_node.handlers)
    return max(depths)


def _statement_nesting_depth(statement: ast.stmt, current_depth: int) -> int:
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return current_depth
    if isinstance(statement, ast.If):
        return _if_nesting_depth(statement, current_depth)
    if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
        return max(
            _max_block_depth(statement.body, current_depth + 1),
            _max_block_depth(statement.orelse, current_depth + 1),
        )
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return _max_block_depth(statement.body, current_depth + 1)
    if isinstance(statement, ast.Try):
        return _try_nesting_depth(statement, current_depth)
    return current_depth


def _measure_real_nesting(function_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """각 문장 노드를 직접 검사하고 평탄한 `elif` 체인은 가산하지 않는 실중첩 깊이 계측기."""  # ---- 1
    return _max_block_depth(function_node.body, current_depth=0)


def _node_branch_increment(node: ast.AST) -> int:
    if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
        return 1
    if isinstance(node, ast.BoolOp):
        return max(0, len(node.values) - 1)
    if isinstance(node, ast.comprehension):
        return 1 + len(node.ifs)
    return 0


def _compute_mccabe_complexity(function_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """중첩 함수·클래스 정의를 제외한 함수의 McCabe 순환 복잡도를 계산한다."""
    complexity = 1
    stack: list[ast.AST] = list(function_node.body)
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        complexity += _node_branch_increment(current)
        stack.extend(ast.iter_child_nodes(current))
    return complexity


def _count_toplevel_imports(statements: Sequence[ast.stmt]) -> int:
    total = 0
    for statement in statements:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            total += 1
        elif isinstance(statement, ast.Try):
            total += _count_toplevel_imports(statement.body)
            total += sum(_count_toplevel_imports(handler.body) for handler in statement.handlers)
            total += _count_toplevel_imports(statement.orelse)
            total += _count_toplevel_imports(statement.finalbody)
    return total


def _extract_imported_modules(tree: ast.Module) -> list[str]:
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.append(node.module)
    return imported


def _count_parameters(function_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    parameters = (
        list(function_node.args.posonlyargs)
        + list(function_node.args.args)
        + list(function_node.args.kwonlyargs)
    )
    if parameters and parameters[0].arg in ("self", "cls"):
        parameters = parameters[1:]
    return len(parameters) + (1 if function_node.args.vararg else 0) + (1 if function_node.args.kwarg else 0)


def _check_py39_node(file_name: str, node: ast.AST) -> str | None:
    if isinstance(node, ast.keyword) and node.arg in {"slots", "kw_only"}:
        return f"{file_name}:L{node.lineno}:py310_kwarg:{node.arg}"
    if isinstance(node, ast.alias) and node.name in _FORBIDDEN_PY310_NAMES:
        return f"{file_name}:L{node.lineno}:py310_import:{node.name}"
    return None


def _check_function_limits(file_name: str, function_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    assert function_node.end_lineno is not None
    function_length = function_node.end_lineno - function_node.lineno + 1
    parameter_count = _count_parameters(function_node)
    nesting = _measure_real_nesting(function_node)
    complexity = _compute_mccabe_complexity(function_node)
    if function_length > 65 or parameter_count > 7 or nesting > 3 or complexity > 12:
        return f"{file_name}:{function_node.name}(L={function_length},P={parameter_count},N={nesting},CC={complexity})"
    return None


def _audit_file_complexity_and_py39(py_file: Path, check_py39: bool) -> list[str]:
    violations: list[str] = []
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    for node in ast.walk(tree):
        if check_py39:
            py39_issue = _check_py39_node(py_file.name, node)
            if py39_issue is not None:
                violations.append(py39_issue)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function_issue = _check_function_limits(py_file.name, node)
            if function_issue is not None:
                violations.append(function_issue)
    return violations


def _tarjan_scc(graph: dict[str, set[str]]) -> list[list[str]]:
    index_counter = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    components: list[list[str]] = []

    def strongconnect(vertex: str) -> None:
        nonlocal index_counter
        indices[vertex] = index_counter
        lowlinks[vertex] = index_counter
        index_counter += 1
        stack.append(vertex)
        on_stack.add(vertex)

        for neighbor in graph.get(vertex, set()):
            if neighbor not in indices:
                strongconnect(neighbor)
                lowlinks[vertex] = min(lowlinks[vertex], lowlinks[neighbor])
            elif neighbor in on_stack:
                lowlinks[vertex] = min(lowlinks[vertex], indices[neighbor])

        if lowlinks[vertex] == indices[vertex]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == vertex:
                    break
            components.append(component)

    for node in sorted(graph.keys()):
        if node not in indices:
            strongconnect(node)
    return components


class TestArchitecturalFitnessFunctions(unittest.TestCase):
    def _production_files(self) -> list[Path]:
        return [SCRIPT_PATH, *sorted((REPO_ROOT / "reqlint").rglob("*.py"))]

    def _test_files(self) -> list[Path]:
        return sorted((REPO_ROOT / "tests").rglob("*.py"))

    def test_ff0_fitness_helpers_catch_deep_nesting_and_high_cc(self) -> None:
        deep_source = (
            "def deep(items):\n"
            "    for a in items:\n"
            "        if a:\n"
            "            for b in a:\n"
            "                if b:\n"
            "                    for c in b:\n"
            "                        if c:\n"
            "                            return c\n"
            "    return None\n"
        )
        deep_function = ast.parse(deep_source).body[0]
        assert isinstance(deep_function, ast.FunctionDef)
        self.assertEqual(_measure_real_nesting(deep_function), 6)

        flat_elif_source = (
            "def flat(value):\n"
            "    if value == 1:\n"
            "        return 1\n"
            "    elif value == 2:\n"
            "        return 2\n"
            "    elif value == 3:\n"
            "        return 3\n"
            "    else:\n"
            "        return 4\n"
        )
        flat_function = ast.parse(flat_elif_source).body[0]
        assert isinstance(flat_function, ast.FunctionDef)
        self.assertEqual(_measure_real_nesting(flat_function), 1)
        self.assertEqual(_compute_mccabe_complexity(flat_function), 4)

    def test_ff1_unidirectional_dag_zero_cycles_and_layer_rules(self) -> None:
        graph: dict[str, set[str]] = {}
        layer_violations: list[str] = []
        import_limit_violations: list[str] = []

        for py_file in sorted((REPO_ROOT / "reqlint").rglob("*.py")):
            relative_path = py_file.relative_to(REPO_ROOT).with_suffix("")
            module_name = (
                ".".join(relative_path.parts[:-1])
                if relative_path.parts[-1] == "__init__"
                else ".".join(relative_path.parts)
            )
            graph.setdefault(module_name, set())
            layer = relative_path.parts[1] if len(relative_path.parts) > 2 else None
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            self._record_reqlint_edges(module_name, layer, tree, graph, layer_violations)
            total_imports = _count_toplevel_imports(tree.body)
            if total_imports > 15:
                import_limit_violations.append(f"{py_file.relative_to(REPO_ROOT)}(imports={total_imports})")

        for test_file in self._test_files():
            tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
            total_imports = _count_toplevel_imports(tree.body)
            if total_imports > 15:
                import_limit_violations.append(f"{test_file.relative_to(REPO_ROOT)}(imports={total_imports})")

        cycles = [component for component in _tarjan_scc(graph) if len(component) > 1]
        self.assertEqual(cycles, [], msg=f"Circular imports detected: {cycles}")
        self.assertEqual(layer_violations, [], msg=f"Layer DAG violations: {layer_violations}")
        high_fanout = [f"{module_name}(Ce={len(deps)})" for module_name, deps in graph.items() if len(deps) > 12]
        self.assertEqual(high_fanout, [], msg=f"Module Ce > 12 violations: {high_fanout}")
        self.assertEqual(import_limit_violations, [], msg=f"Total imports > 15 violations: {import_limit_violations}")

    def _record_reqlint_edges(
        self,
        module_name: str,
        layer: str | None,
        tree: ast.Module,
        graph: dict[str, set[str]],
        layer_violations: list[str],
    ) -> None:
        for target_module in _extract_imported_modules(tree):
            if not target_module.startswith("reqlint"):
                continue
            graph[module_name].add(target_module)
            target_parts = target_module.split(".")
            if layer in _ALLOWED_LAYERS and len(target_parts) >= 2 and target_parts[1] not in _ALLOWED_LAYERS[layer]:
                layer_violations.append(f"{module_name} -> {target_module}")

    def test_ff2_zero_external_dependencies_and_layer_purity(self) -> None:
        stdlib_names = set(getattr(sys, "stdlib_module_names", ())) or set(_PY39_FALLBACK_STDLIB)
        external_imports: list[str] = []
        purity_violations: list[str] = []

        for py_file in self._production_files():
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            relative_parts = py_file.relative_to(REPO_ROOT).parts
            layer = relative_parts[1] if len(relative_parts) > 2 and relative_parts[0] == "reqlint" else None
            for imported_name in _extract_imported_modules(tree):
                top = imported_name.split(".", 1)[0]
                if top != "reqlint" and top not in stdlib_names:
                    external_imports.append(f"{py_file.name}:{top}")
                if layer == "domain" and top in _FORBIDDEN_DOMAIN_MODULES:
                    purity_violations.append(f"domain:{py_file.name}:{top}")
                if layer == "rules" and top in _FORBIDDEN_RULES_MODULES:
                    purity_violations.append(f"rules:{py_file.name}:{top}")

        self.assertEqual(external_imports, [])
        self.assertEqual(purity_violations, [])

    def test_ff3_code_complete_limits_and_py39_compatibility(self) -> None:
        violations: list[str] = []
        for py_file in self._production_files():
            violations.extend(_audit_file_complexity_and_py39(py_file, check_py39=True))
        for test_file in self._test_files():
            violations.extend(_audit_file_complexity_and_py39(test_file, check_py39=False))
        self.assertEqual(violations, [], msg=f"Fitness violations: {violations}")

    def test_ff4_500_row_srs_performance_budget_under_500ms(self) -> None:
        rows = ["| ID | 우선순위 | 요구사항 명세 | 검증 |", "| --- | --- | --- | --- |"]
        rows.extend(
            f"| `FR-{row_index:04d}` | `P0` | 시스템은 항상 항목 {row_index}번을 반드시 검증해야 한다. | `TEST-{row_index:04d}` |"
            for row_index in range(1, 501)
        )
        source_document = SourceDocument("perf500.md", tuple(f"{line}\n" for line in rows))
        started = time.process_time()
        parsed = SrsDocumentParser().parse(source_document)
        report = LintEngine().evaluate_report(parsed.requirements, parsed.defined_goals, strict=True)
        elapsed_ms = (time.process_time() - started) * 1000.0
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.stats.total_requirements, 500)
        self.assertLess(elapsed_ms, 500.0, msg=f"500-row CPU budget exceeded: {elapsed_ms:.1f}ms")

    def test_ff5_bak_quarantine_guard_invariant(self) -> None:
        self.assertTrue(is_quarantined_backup_path(Path("srs.md.bak")))
        self.assertTrue(is_quarantined_backup_path(Path("archive.BAK/srs.md")))
        self.assertFalse(is_quarantined_backup_path(Path("srs.md")))

    def test_ff6_facade_symbols_and_self_rtm_traceability_symbols_exist(self) -> None:
        required_facade_symbols = (
            "RequirementRow",
            "TraceRow",
            "Finding",
            "VALID_PRIORITIES",
            "COMPOUND_EN_RE",
            "COMPOUND_KO_RE",
            "_normalize_for_match",
            "_check_traceability",
            "strip_ticks",
            "split_pipe_row",
            "classify_ears",
            "parse_srs_file",
            "parse_rtm_file",
            "has_modal_verb",
            "find_weasel_words",
            "is_empty_ref",
            "lint_requirements",
            "build_stats",
            "collect_markdown_files",
            "compute_exit_code",
            "build_parser",
            "is_bak_path",
            "main",
            "__version__",
        )
        for symbol_name in required_facade_symbols:
            self.assertTrue(hasattr(FACADE, symbol_name), msg=f"missing facade symbol: {symbol_name}")

        rtm_path = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        rtm_document = SafeLocalFileSystem().read_document(rtm_path)
        scan = MarkdownTableScanner().scan(rtm_document)
        symbol_refs = [
            strip_inline_emphasis_and_code(row.cells[4])
            for row in scan.rows
            if not row.is_separator and len(row.cells) >= 5 and strip_inline_emphasis_and_code(row.cells[4]).startswith("reqlint")
        ]
        self.assertGreaterEqual(len(symbol_refs), 10)
        for symbol_ref in symbol_refs:
            if "::" in symbol_ref:
                module_path, attribute_name = symbol_ref.split("::", 1)
                self.assertTrue(hasattr(importlib.import_module(module_path), attribute_name), msg=f"RTM drift: {symbol_ref}")
            else:
                self.assertIsNotNone(importlib.import_module(symbol_ref))

    def test_ff7_cwd_independent_test_imports_and_pyproject_ruff_config(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file(), msg="missing repository pyproject.toml")
        pyproject_text = pyproject_path.read_text(encoding="utf-8")
        self.assertIn('src = ["."]', pyproject_text)
        self.assertIn('known-first-party = ["reqlint", "tests"]', pyproject_text)

        test_module_names = [
            test_path.stem for test_path in sorted((REPO_ROOT / "tests").glob("test_*.py"))
        ]
        probe_code = (
            "import importlib, sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'tests')!r}); "
            f"[importlib.import_module(name) for name in {test_module_names!r}]"
        )
        completed = subprocess.run(
            [sys.executable, "-B", "-c", probe_code],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stdout + completed.stderr)

    def test_ff8_public_api_docstrings_and_source_header_notes_alignment(self) -> None:
        required_docstrings = (
            ("reqlint.ports.filesystem", "FileDiscoveryPort", "collect_markdown_files"),
            ("reqlint.ports.filesystem", "FileDiscoveryPort", "validate_trace_target"),
            ("reqlint.ports.filesystem", "DocumentReaderPort", "read_document"),
            ("reqlint.ports.renderer", "ReportRendererPort", "render_report"),
            ("reqlint.ports.renderer", "ReportRendererPort", "render_stats"),
            ("reqlint.ports.renderer", "ReportRendererPort", "render_error"),
            ("reqlint.rules.protocol", "RequirementRule", "evaluate"),
            ("reqlint.rules.protocol", "DocumentRule", "evaluate_document"),
            ("reqlint.rules.protocol", "TraceabilityRule", "evaluate_traceability"),
            ("reqlint.renderers.json_renderer", "JsonReportRenderer", "render_report"),
            ("reqlint.renderers.json_renderer", "JsonReportRenderer", "render_stats"),
            ("reqlint.renderers.json_renderer", "JsonReportRenderer", "render_error"),
            ("reqlint.cli.app", "CliApplication", "run"),
            ("reqlint.parser.rtm_parser", "RtmDocumentParser", "parse"),
            ("reqlint.rules.stats", "StatsAggregator", "aggregate"),
        )
        for module_name, class_name, method_name in required_docstrings:
            method_object = getattr(getattr(importlib.import_module(module_name), class_name), method_name)
            self.assertTrue(
                bool((method_object.__doc__ or "").strip()),
                msg=f"missing docstring: {module_name}.{class_name}.{method_name}",
            )

        models_source = (REPO_ROOT / "reqlint" / "domain" / "models.py").read_text(encoding="utf-8")
        stats_section = models_source.split("class RequirementStats:", 1)[1].split("class LintReport:", 1)[0]
        finding_section = models_source.split("class Finding:", 1)[1].split("class SrsDocument:", 1)[0]
        self.assertNotIn("# ---- 2", finding_section)
        self.assertIn("# ---- 2", stats_section)

        for py_file in self._production_files() + self._test_files():
            source_text = py_file.read_text(encoding="utf-8")
            if "# ======== 노트 ========" in source_text:
                notes_block = source_text.split("# ======== 노트 ========", 1)[1]
                self.assertIn("#   관련:", notes_block, msg=f"missing 관련: in {py_file.name}")
                self.assertIn("#   개념:", notes_block, msg=f"missing 개념: in {py_file.name}")


if __name__ == "__main__":
    unittest.main()

# ======== 노트 ========
# 1 정확한 문장 단위 실중첩 깊이 계측 (Neal Ford Building Evolutionary Architectures)
#   설명: `ast.iter_child_nodes`로 문장 자체를 건너뛰어 중첩 깊이를 절반으로 왜곡하던 결함을 제거하고,
#   `function_node.body` 문장 목록을 직접 재귀 검사해 6단 중첩은 정확히 6으로, 평탄한 `if/elif/else`는 1로 계측한다.
#   관련: tests/test_architectural_fitness.py(test_ff0_fitness_helpers_catch_deep_nesting_and_high_cc, test_ff3_code_complete_limits_and_py39_compatibility)
#   개념: 아키텍처 적합성 함수, AST 실중첩 깊이, 메타 검증

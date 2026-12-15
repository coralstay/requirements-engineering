# ---
# title: test_metamorphic_differential_pairwise
# description: 변성 테스트(MR-1~MR-8) · 차등 검증(DT-1~DT-2) · 2-way Pairwise 조합 테스트 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 단일 픽스처는 인코딩·열 순열·인자 순서·비활성 블록 노이즈·엄격 모드 단조성·복합문 분해·파일/stdin 동치,
#   Python 3.9 vs 3.14 교차 해석, 다인자 조합 상호작용 결함을 놓친다. Chen et al.(ACM CSUR 2018, Metamorphic Testing),
#   McKeeman(1998, Differential Testing), Kuhn et al.(NIST CSRC Pairwise), *리팩터링 2판*(Extract Function)에 근거해
#   응집된 테스트 스위트로 분리·고정한다.
# [동작] `TestMetamorphicRelations`(MR-1~MR-8), `TestDifferentialOracles`(DT-1 선형 매처 vs 단순 오라클 · DT-2 Py3.9 vs 현행),
#   `TestCombinatorialPairwise`(10인자 도메인 규칙 · 6인자 CLI 플래그 2-way 커버링 배열)를 실행한다.
# [확인] `/usr/bin/python3 -B -m unittest`, `python3 -B -m unittest`, `pytest -p no:cacheprovider`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] DT-2는 호스트에 `/usr/bin/python3`이 존재할 때 실행된다.

from __future__ import annotations

import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from collections.abc import Sequence
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._cli_test_helpers import REPO_ROOT, SCRIPT_PATH, load_facade_module, run_cli

FACADE = load_facade_module()

from reqlint import (
    CANONICAL_EARS,
    LintEngine,
    RequirementRow,
    SourceDocument,
    SrsDocumentParser,
    classify_ears,
    compute_exit_code,
    lint_requirements,
)


class TestMetamorphicRelations(unittest.TestCase):
    def test_mr1_encoding_line_ending_unicode_br_equivalence(self) -> None:
        base_srs = (
            "| Goal ID | 상위 목표 |\n| --- | --- |\n| `G-001` | 무결성 |\n\n"
            "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상<br>서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
            "| `FR-002` | `P1` | 요청할 때 시스템은 적절히 응답해야 한다. | `G-001` | `TEST-002` |\n"
        )
        variants = [
            base_srs.encode("utf-8"),
            unicodedata.normalize("NFD", base_srs).encode("utf-8"),
            b"\xef\xbb\xbf" + base_srs.replace("\n", "\r\n").replace("<br>", "<BR />").encode("utf-8"),
            base_srs.replace("<br>", "<br/>").encode("utf-8"),
        ]
        baseline_signature: tuple[object, ...] | None = None
        with tempfile.TemporaryDirectory() as temp_dir:
            for index, raw_bytes in enumerate(variants):
                file_path = Path(temp_dir) / f"v{index}.md"
                file_path.write_bytes(raw_bytes)
                exit_code, stdout_text, _ = run_cli("check", str(file_path), "--format", "json")
                payload = json.loads(stdout_text)
                result_signature = (
                    exit_code,
                    payload["stats"],
                    [(finding["line"], finding["code"], finding["req_id"], finding["level"]) for finding in payload["findings"]],
                )
                if baseline_signature is None:
                    baseline_signature = result_signature
                else:
                    self.assertEqual(result_signature, baseline_signature)

    def test_mr2_column_permutation_invariance(self) -> None:
        headers = ["ID", "Priority", "Requirement Statement", "Goal ID", "Verify"]
        data_row = ["`FR-001`", "`P0`", "The system MUST validate input.", "`G-001`", "`TEST-001`"]
        goal_block = "| Goal ID | Summary |\n| --- | --- |\n| `G-001` | Integrity |\n\n"
        baseline: tuple[object, ...] | None = None
        seen_id_positions: set[int] = set()
        for permutation in itertools.permutations(range(len(headers))):
            permuted_headers = [headers[column_position] for column_position in permutation]
            permuted_row = [data_row[column_position] for column_position in permutation]
            seen_id_positions.add(permuted_headers.index("ID"))
            markdown_text = (
                goal_block
                + "| " + " | ".join(permuted_headers) + " |\n"
                + "| " + " | ".join(["---"] * len(headers)) + " |\n"
                + "| " + " | ".join(permuted_row) + " |\n"
            )
            parsed = SrsDocumentParser().parse(
                SourceDocument("perm.md", tuple(markdown_text.splitlines(keepends=True)))
            )
            self.assertEqual(len(parsed.requirements), 1)
            row = parsed.requirements[0]
            row_signature = (row.req_id, row.priority, row.statement, row.goal_id, row.verify_ref, row.inferred_ears)
            if baseline is None:
                baseline = row_signature
            else:
                self.assertEqual(row_signature, baseline)
        self.assertEqual(seen_id_positions, set(range(len(headers))))

    def test_mr3_argument_order_commutativity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            paths = []
            for file_index, req_id in enumerate(("FR-001", "FR-002", "FR-001")):
                file_path = Path(temp_dir) / f"f{file_index}.md"
                file_path.write_text(
                    "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                    f"| `{req_id}` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-00{file_index}` |\n",
                    encoding="utf-8",
                )
                paths.append(str(file_path))
            expected = run_cli("check", *paths, "--format", "json")
            for path_permutation in itertools.permutations(paths):
                self.assertEqual(run_cli("check", *path_permutation, "--format", "json"), expected)

    def test_mr4_inactive_block_noise_insertion_invariance(self) -> None:
        core = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n"
            "| `FR-002` | `P1` | 요청할 때 시스템은 적절히 응답해야 한다. | `TEST-002` |\n"
        )
        noise = (
            "```markdown\n| `FR-991` | `P9` | 적절히 | - |\n```\n\n"
            "~~~\n| `FR-992` | `P9` | 빠르게 | - |\n~~~\n\n"
            "    | `FR-993` | `P9` | 유연하게 | - |\n\n"
            "<!-- | `FR-994` | `P9` | 주석 행 | - | -->\n\n"
            "일반 산문 문단입니다.\n\n"
        )
        parsed_clean = SrsDocumentParser().parse(SourceDocument("x.md", tuple(core.splitlines(keepends=True))))
        parsed_noisy = SrsDocumentParser().parse(SourceDocument("x.md", tuple((noise + core + "\n" + noise).splitlines(keepends=True))))
        findings_clean = [
            (finding.code, finding.req_id, finding.severity)
            for finding in LintEngine().evaluate_findings(parsed_clean.requirements, parsed_clean.defined_goals)
        ]
        findings_noisy = [
            (finding.code, finding.req_id, finding.severity)
            for finding in LintEngine().evaluate_findings(parsed_noisy.requirements, parsed_noisy.defined_goals)
        ]
        self.assertEqual(findings_clean, findings_noisy)

    def test_mr5_mr6_mr7_strict_monotonicity_duplicate_path_and_compound_decomposition(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            compound_path = root / "compound.md"
            compound_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 입력할 때 시스템은 저장해야 하며 알림을 전송해야 한다. | `TEST-001` |\n",
                encoding="utf-8",
            )
            normal_exit_code, normal_stdout, _ = run_cli("check", str(compound_path), "--format", "json")
            strict_exit_code, strict_stdout, _ = run_cli("check", str(compound_path), "--strict", "--format", "json")
            self.assertGreaterEqual(strict_exit_code, normal_exit_code)
            self.assertEqual(json.loads(normal_stdout)["findings"], json.loads(strict_stdout)["findings"])

            self.assertEqual(
                run_cli("check", str(compound_path), str(compound_path), str(root), "--format", "json"),
                run_cli("check", str(root), "--format", "json"),
            )

            split_path = root / "split.md"
            split_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 입력할 때 시스템은 저장해야 한다. | `TEST-001` |\n"
                "| `FR-002` | `P0` | 입력할 때 시스템은 알림을 전송해야 한다. | `TEST-002` |\n",
                encoding="utf-8",
            )
            before_data = json.loads(normal_stdout)
            _, split_stdout, _ = run_cli("check", str(split_path), "--format", "json")
            after_data = json.loads(split_stdout)
            r004_before = sum(1 for item in before_data["findings"] if item["code"] == "R004")
            r004_after = sum(1 for item in after_data["findings"] if item["code"] == "R004")
            self.assertEqual(r004_before - r004_after, 1)
            self.assertEqual(
                after_data["stats"]["total_requirements"],
                before_data["stats"]["total_requirements"] + 1,
            )

    def test_mr8_utf8_bom_and_line_separator_file_vs_stdin_parity(self) -> None:
        cases = {
            "reordered_header": (
                "| Priority | ID | Requirement Statement | Verify |\n"
                "| --- | --- | --- | --- |\n"
                "| `P0` | `FR-001` | The system MUST validate input. | `TEST-001` |\n"
            ),
            "headless_line1": "| `FR-001` | `P0` | The system MUST validate input. | `TEST-001` |\n",
            "six_col_line1": (
                "| ID | 우선순위 | EARS 유형 | 요구사항 명세 | 상위 목표 | 검증 식별자 |\n"
                "| --- | --- | --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | `Ubiquitous` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
            ),
            "mid_bom_and_u2028": (
                "| ID | Priority | Requirement Statement | Verify |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | The system MUST\u2028reject\ufeffcontrol chars. | `TEST-001` |\n"
            ),
        }
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1")
        with tempfile.TemporaryDirectory() as temp_dir:
            for case_name, body in cases.items():
                raw_bytes = b"\xef\xbb\xbf" + body.replace("\n", "\r\n").encode("utf-8")
                file_path = Path(temp_dir) / f"{case_name}.md"
                file_path.write_bytes(raw_bytes)
                result_file = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT_PATH), "check", str(file_path), "--format", "json"],
                    capture_output=True,
                    env=env,
                    check=False,
                )
                result_stdin = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT_PATH), "check", "-", "--format", "json"],
                    input=raw_bytes,
                    capture_output=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(result_file.returncode, result_stdin.returncode, msg=case_name)
                file_payload = json.loads(result_file.stdout.decode("utf-8"))
                stdin_payload = json.loads(result_stdin.stdout.decode("utf-8"))
                self.assertEqual(file_payload["ok"], stdin_payload["ok"], msg=case_name)
                self.assertEqual(file_payload["stats"], stdin_payload["stats"], msg=case_name)
                file_findings = [
                    (finding["line"], finding["level"], finding["code"], finding["req_id"])
                    for finding in file_payload["findings"]
                ]
                stdin_findings = [
                    (finding["line"], finding["level"], finding["code"], finding["req_id"])
                    for finding in stdin_payload["findings"]
                ]
                self.assertEqual(file_findings, stdin_findings, msg=case_name)
                if case_name == "mid_bom_and_u2028":
                    self.assertTrue(any(code == "R009" for _, _, code, _ in stdin_findings))


class TestDifferentialOracles(unittest.TestCase):
    def test_dt1_linear_compound_matcher_matches_naive_oracle(self) -> None:
        naive_english = re.compile(r"\b(?:SHALL|MUST|SHOULD)\b.*(?:\band\b|;).*\b(?:SHALL|MUST|SHOULD)\b", re.IGNORECASE | re.DOTALL)
        naive_korean = re.compile(
            r"(?:(?:해야|하여야)\s*(?:하며|하고)|해서는\s*안\s*되며).*(?:해야\s*한다|하여야\s*한다|해서는\s*안\s*된다|되어서는\s*안\s*된다)",
            re.DOTALL,
        )
        rng = random.Random(20261215)
        english_tokens = ["The", "system", "MUST", "SHALL", "SHOULD", "and", "AND", ";", "log", "verify", "alert"]
        korean_tokens = ["시스템은", "저장해야 하며", "전송하여야 하며", "유출해서는 안 되며", "기록해야 한다", "종료하여야 한다", "입력"]
        for _ in range(150):
            english_sentence = " ".join(rng.choice(english_tokens) for _ in range(rng.randint(2, 8)))
            self.assertEqual(
                bool(FACADE.COMPOUND_EN_RE.search(english_sentence)),
                bool(naive_english.search(english_sentence)),
                msg=english_sentence,
            )
            korean_sentence = " ".join(rng.choice(korean_tokens) for _ in range(rng.randint(2, 6)))
            self.assertEqual(
                bool(FACADE.COMPOUND_KO_RE.search(korean_sentence)),
                bool(naive_korean.search(korean_sentence)),
                msg=korean_sentence,
            )

    def test_dt2_cross_interpreter_py39_vs_current_python(self) -> None:
        system_python39 = Path("/usr/bin/python3")
        if not system_python39.exists():
            self.skipTest("/usr/bin/python3 not available")
        srs_path = str(REPO_ROOT / "templates" / "srs-ears-template.md")
        rtm_path = str(REPO_ROOT / "templates" / "rtm-traceability-template.md")
        cases = [
            ["--version"],
            ["check", srs_path, "--require-trace", rtm_path, "--strict", "--format", "json"],
            ["stats", srs_path, "--format", "json"],
            ["check", srs_path, "--require-trace", ""],
        ]
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1")
        for argv in cases:
            result_py39 = subprocess.run(
                [str(system_python39), "-B", str(SCRIPT_PATH), *argv], capture_output=True, text=True, env=env, check=False
            )
            result_current = subprocess.run(
                [sys.executable, "-B", str(SCRIPT_PATH), *argv], capture_output=True, text=True, env=env, check=False
            )
            self.assertEqual(result_py39.returncode, result_current.returncode, msg=f"argv={argv}")
            self.assertEqual(result_py39.stdout, result_current.stdout, msg=f"argv={argv}")
            self.assertEqual(result_py39.stderr, result_current.stderr, msg=f"argv={argv}")


def _collect_all_factor_pairs(factors: Sequence[Sequence[object]]) -> set[tuple[int, object, int, object]]:
    """모든 2인자 수준 쌍 집합을 생성한다."""
    uncovered: set[tuple[int, object, int, object]] = set()
    for first_factor, second_factor in itertools.combinations(range(len(factors)), 2):
        for first_value, second_value in itertools.product(factors[first_factor], factors[second_factor]):
            uncovered.add((first_factor, first_value, second_factor, second_value))
    return uncovered


def _count_covered_pairs(candidate: tuple[object, ...], uncovered: set[tuple[int, object, int, object]]) -> int:
    return sum(
        1
        for first_factor, second_factor in itertools.combinations(range(len(candidate)), 2)
        if (first_factor, candidate[first_factor], second_factor, candidate[second_factor]) in uncovered
    )


def _pick_best_pairwise_candidate(
    factors: Sequence[Sequence[object]],
    uncovered: set[tuple[int, object, int, object]],
    rng: random.Random,
) -> tuple[object, ...]:
    best_candidate: tuple[object, ...] | None = None
    best_gain = -1
    for _ in range(40):
        candidate = tuple(rng.choice(levels) for levels in factors)
        gain = _count_covered_pairs(candidate, uncovered)
        if gain > best_gain:
            best_gain = gain
            best_candidate = candidate
    if best_candidate is not None and best_gain > 0:
        return best_candidate
    first_factor, first_value, second_factor, second_value = next(iter(uncovered))
    partial = [rng.choice(levels) for levels in factors]
    partial[first_factor] = first_value
    partial[second_factor] = second_value
    return tuple(partial)


def _build_pairwise_matrix(factors: Sequence[Sequence[object]], seed: int = 20261212) -> list[tuple[object, ...]]:
    """순수 stdlib 탐욕적 2-way Pairwise 커버링 배열 생성기(모든 2인자 쌍 100% 커버)."""
    rng = random.Random(seed)
    uncovered = _collect_all_factor_pairs(factors)
    factor_pairs = list(itertools.combinations(range(len(factors)), 2))
    rows: list[tuple[object, ...]] = []
    while uncovered:
        chosen = _pick_best_pairwise_candidate(factors, uncovered, rng)
        rows.append(chosen)
        for first_factor, second_factor in factor_pairs:
            uncovered.discard((first_factor, chosen[first_factor], second_factor, chosen[second_factor]))
    return rows


def _write_encoded_srs(srs_path: Path, valid_srs: str, encoding_mode: str) -> None:
    if encoding_mode == "utf8":
        srs_path.write_text(valid_srs, encoding="utf-8")
    elif encoding_mode == "bom_crlf":
        srs_path.write_bytes(b"\xef\xbb\xbf" + valid_srs.replace("\n", "\r\n").encode("utf-8"))
    else:
        srs_path.write_bytes("한글 CP949".encode("cp949"))


def _build_pairwise_cli_argv(
    subcommand: str,
    target: str,
    output_format: str,
    strict: bool,
    rtm_mode: str,
    root: Path,
    rtm_path: Path,
) -> list[str]:
    argv = [subcommand, target, "--format", output_format]
    if subcommand == "check" and strict:
        argv.append("--strict")
    if subcommand == "check" and rtm_mode != "omitted":
        rtm_value = {"valid": str(rtm_path), "empty": "", "missing": str(root / "nope.md")}[rtm_mode]
        argv.extend(["--require-trace", rtm_value])
    return argv


def _build_pairwise_domain_row(case: tuple[object, ...]) -> RequirementRow:
    kind, priority, declared, ears, modal, weasel, metric, verify, goal_state, _ = case
    prefix = {
        "Ubiquitous": "시스템은 항상 ",
        "Event-Driven": "요청이 입력될 때 시스템은 ",
        "Optional": "플래그가 활성화된 경우 시스템은 ",
        "Unstructured": "모듈은 ",
    }[str(ears)]
    weasel_text = {"NONE": "", "BANNED": "적절히 ", "FALSE_POS": "부적절한 입력에 대해 ", "TRACKED_TBD": "TBD(Q-1) "}[str(weasel)]
    metric_text = {"UNIT": "50ms 이내로 ", "UTF8_ONLY": "UTF-8로 ", "UNMEASURABLE": "측정 불가 사유로 ", "NONE": "지연 없이 "}[str(metric)]
    modal_text = {"EN_MUST": "MUST 처리한다.", "KO_NEG": "노출되어서는 안 된다.", "NONE": "처리한다."}[str(modal)]
    statement = f"{prefix}{weasel_text}{metric_text}{modal_text}"
    return RequirementRow(
        file="pw.md",
        line=3,
        req_id=f"{kind}-001",
        kind=str(kind),
        priority=str(priority),
        declared_ears=str(declared) if declared is not None else None,
        inferred_ears=classify_ears(statement),
        statement=statement,
        goal_id="G-001" if goal_state != "UNDEFINED" else "G-999",
        verify_ref=str(verify),
    )


def _expects_r006(kind: object, declared: object, ears: object) -> bool:
    if kind not in {"FR", "NFR"}:
        return False
    if declared is not None:
        return declared not in CANONICAL_EARS or declared != ears
    return ears == "Unstructured"


class TestCombinatorialPairwise(unittest.TestCase):
    def _assert_pairwise_domain_case(self, case: tuple[object, ...]) -> None:
        kind, priority, declared, ears, modal, weasel, metric, verify, goal_state, strict = case
        row = _build_pairwise_domain_row(case)
        self.assertEqual(row.inferred_ears, ears)
        defined_goals = {"G-001"} if goal_state != "NO_TABLE" else set()
        findings = lint_requirements([row], defined_goals)
        codes = {finding.code for finding in findings}
        self.assertEqual("R001" in codes, priority == "P9")
        self.assertEqual("R002" in codes, kind in {"FR", "NFR"} and modal == "NONE")
        self.assertEqual("R003" in codes, weasel == "BANNED")
        self.assertEqual("R005" in codes, kind == "NFR" and metric in {"UTF8_ONLY", "NONE"})
        self.assertEqual("R006" in codes, _expects_r006(kind, declared, ears))
        self.assertEqual("R007" in codes, priority in {"P0", "P1"} and verify == "-")
        self.assertEqual("R008" in codes, goal_state in {"UNDEFINED", "NO_TABLE"})
        severities = {finding.severity for finding in findings}
        expected_exit = 1 if ("error" in severities or (bool(strict) and "warning" in severities)) else 0
        self.assertEqual(compute_exit_code(findings, strict=bool(strict)), expected_exit)

    def test_pairwise_matrix_1_domain_rules_10_factors(self) -> None:
        factors = [
            ["FR", "NFR", "ASM", "DOM"],
            ["P0", "P1", "P2", "P9"],
            [None, "Ubiquitous", "Custom"],
            ["Ubiquitous", "Event-Driven", "Optional", "Unstructured"],
            ["EN_MUST", "KO_NEG", "NONE"],
            ["NONE", "BANNED", "FALSE_POS", "TRACKED_TBD"],
            ["UNIT", "UTF8_ONLY", "UNMEASURABLE", "NONE"],
            ["TEST-001", "-"],
            ["DEFINED", "UNDEFINED", "NO_TABLE"],
            [False, True],
        ]
        cases = _build_pairwise_matrix(factors, seed=101)
        self.assertLess(len(cases), 80)
        for case in cases:
            self._assert_pairwise_domain_case(case)

    def _assert_pairwise_cli_outcome(
        self,
        subcommand: str,
        output_format: str,
        is_error_case: bool,
        outcome: tuple[int, str, str],
    ) -> None:
        exit_code, stdout_text, stderr_text = outcome
        self.assertNotIn("\x1b", stdout_text + stderr_text)
        if is_error_case:
            self.assertEqual(exit_code, 2)
            self.assertIn("error:", stderr_text)
            if output_format == "json":
                self.assertFalse(json.loads(stdout_text)["ok"])
            else:
                self.assertEqual(stdout_text, "")
            return

        self.assertEqual(exit_code, 0, msg=stdout_text + stderr_text)
        if output_format == "json":
            payload = json.loads(stdout_text)
            self.assertEqual(payload["ok"] if subcommand == "check" else payload["total_requirements"], True if subcommand == "check" else 1)
        else:
            expected_marker = "[PASS]" if subcommand == "check" else "총 요구사항: 1건"
            self.assertIn(expected_marker, stdout_text)

    def test_pairwise_matrix_2_cli_flags_encoding_and_paths(self) -> None:
        factors = [
            ["check", "stats"],
            ["text", "json"],
            [False, True],
            ["omitted", "valid", "empty", "missing"],
            ["utf8", "bom_crlf", "cp949"],
            ["single", "dir", "upper_md"],
        ]
        valid_srs = (
            "| Goal ID | 상위 목표 |\n| --- | --- |\n| `G-001` | 목표 |\n\n"
            "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
        )
        valid_rtm = (
            "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n"
        )
        for subcommand, output_format, strict, rtm_mode, encoding_mode, path_kind in _build_pairwise_matrix(factors, seed=202):
            with tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                srs_dir = root / "srs"
                rtm_dir = root / "rtm"
                srs_dir.mkdir()
                rtm_dir.mkdir()
                srs_path = srs_dir / ("SRS.MD" if path_kind == "upper_md" else "srs.md")
                _write_encoded_srs(srs_path, valid_srs, str(encoding_mode))
                rtm_path = rtm_dir / "rtm.md"
                rtm_path.write_text(valid_rtm, encoding="utf-8")

                target = str(srs_dir) if path_kind == "dir" else str(srs_path)
                argv = _build_pairwise_cli_argv(
                    str(subcommand), target, str(output_format), bool(strict), str(rtm_mode), root, rtm_path
                )
                is_error_case = encoding_mode == "cp949" or (subcommand == "check" and rtm_mode in {"empty", "missing"})
                self._assert_pairwise_cli_outcome(str(subcommand), str(output_format), is_error_case, run_cli(*argv))


if __name__ == "__main__":
    unittest.main()

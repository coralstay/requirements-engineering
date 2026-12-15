# ---
# title: test_req_lint_pbt
# description: req-lint.py의 멱등성·비변이성·경계 회귀 결함 및 프로퍼티 기반 불변식을 검증하는 회귀·PBT 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 고정된 소수 픽스처만으로는 깨진 마크다운 표, 중첩 코드 펜스, `*.bak` 혼입, NFD/NFC 유니코드 차이, `<br>` 멀티라인,
#   중복 ID·추적성 경계 조합에서 발생하는 파서 붕괴나 비결정론을 잡기 어렵다. ISO/IEC/IEEE 29148:2018, Unicode UAX #15(NFC/NFD),
#   CommonMark 0.31.2, Claessen & Hughes(QuickCheck PBT), *유닛 테스팅 단위 테스트*(Khorikov), *굳코드 배드코드*(멱등성·불변식)에
#   근거해 회귀 테스트와 프로퍼티 기반 테스트로 불변식을 고정한다.
# [동작] 준비: 격리된 임시 디렉터리에 경계 픽스처와 무작위 마크다운/요구사항(Hypothesis `@given` 또는 시드 고정 120회 생성기)을
#   생성 → 실행: `req-lint.py` 파서·린터·CLI(`main()` 및 서브프로세스)를 2회 연속 호출 → 단언: 멱등성(동일 종료코드·출력),
#   비변이성(입력 SHA-256 100% 동일), 무크래시, 규칙 R000~R008 불변식, 통계 보존 법칙 검증
# [확인] `python3 -m unittest`(3.9·3.14, stdlib 폴백 활성) 및 `pytest`(Hypothesis 활성), `source-header lint --strict`,
#   `ruff check` 전수 통과.
# [한계] 로컬 파일시스템·UTF-8/비-UTF-8 입력과 CLI 경계만 검증하며, 자연어 문장의 도메인 타당성 자체는 판정하지 않는다.

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests._cli_test_helpers import (
    SCRIPT_PATH,
    load_facade_module,
    run_cli,
    sha256_file,
    sha256_tree,
)

try:
    from hypothesis import given, settings, strategies

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

req_lint = load_facade_module("req_lint")

FALLBACK_ITERATIONS = 120


def snapshot_tree_hashes(root: Path) -> dict[str, str]:
    """디렉터리 내 정규 파일 전체의 SHA-256 해시 스냅샷을 반환한다."""
    return sha256_tree(root)


# ---------------------------------------------------------------------------
# 공통 불변식 검사 함수 (Hypothesis 및 순수 stdlib 시드 폴백이 동일하게 호출)
# ---------------------------------------------------------------------------


def _assert_strip_ticks_invariants(raw: str) -> None:
    once = req_lint.strip_ticks(raw)
    twice = req_lint.strip_ticks(once)
    assert once == twice, f"strip_ticks not idempotent: {raw!r} -> {once!r} -> {twice!r}"
    assert len(once) <= len(raw)


def _assert_split_pipe_row_safety_and_roundtrip(cells: list[str], noise_line: str) -> None:
    # 1) 임의 문자열 무크래시 + 비어 있지 않은 리스트 반환 계약
    parsed_noise = req_lint.split_pipe_row(noise_line)
    if parsed_noise is not None:
        assert isinstance(parsed_noise, list)
        assert len(parsed_noise) >= 1

    # 2) 역슬래시가 없는 임의 셀 리스트는 `|` -> `\|` 이스케이프 후 라운드트립 성립
    if cells:
        escaped_cells = [cell.replace("|", r"\|") for cell in cells]
        row = "| " + " | ".join(escaped_cells) + " |"
        parsed = req_lint.split_pipe_row(row)
        assert parsed == [cell.strip() for cell in cells], f"roundtrip mismatch: {cells!r} -> {row!r} -> {parsed!r}"


def _assert_arbitrary_markdown_idempotency_and_non_mutation(markdown_text: str) -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        srs_path = root / "임의 명세.md"
        srs_path.write_text(markdown_text, encoding="utf-8")
        before_hashes = snapshot_tree_hashes(root)

        # 파서·린터 직접 호출 무크래시
        requirements, goals = req_lint.parse_srs_file(srs_path)
        findings_first = req_lint.lint_requirements(requirements, goals)
        findings_second = req_lint.lint_requirements(requirements, goals)
        assert findings_first == findings_second

        # 결정론적 정렬 불변식 검증
        sort_keys = [
            (finding.file, finding.line, finding.code, finding.req_id, finding.level, finding.message)
            for finding in findings_first
        ]
        assert sort_keys == sorted(sort_keys)

        # CLI JSON 2회 연속 실행 멱등성 검증
        first_json_run = run_cli("check", str(srs_path), "--format", "json")
        second_json_run = run_cli("check", str(srs_path), "--format", "json")
        assert first_json_run == second_json_run
        exit_code, stdout_text, _ = first_json_run
        assert exit_code in (0, 1, 2)

        # CLI --strict 2회 연속 실행 멱등성 + 단조성 검증
        first_strict_run = run_cli("check", str(srs_path), "--strict")
        second_strict_run = run_cli("check", str(srs_path), "--strict")
        assert first_strict_run == second_strict_run
        if exit_code in (0, 1):
            assert first_strict_run[0] >= exit_code
            payload = json.loads(stdout_text)
            assert payload["ok"] == (exit_code == 0)
            stats = payload["stats"]
            total = stats["total_requirements"]
            assert total == len(requirements)
            assert sum(stats["by_priority"].values()) == total
            assert sum(stats["by_kind"].values()) == total
            assert sum(stats["by_ears"].values()) == total
            assert 0.0 <= stats["p0_ratio_percent"] <= 100.0

        # 비변이성: 파일 해시 및 파일 집합 100% 동일 (임시 파일 누수 없음)
        after_hashes = snapshot_tree_hashes(root)
        assert before_hashes == after_hashes


@dataclass(frozen=True)
class _RuleInvariantCase:
    """`test_pbt_04_rule_invariants`용 파라미터 객체(Martin Fowler Introduce Parameter Object)."""

    kind: str
    priority: str
    ears_kind: str
    include_modal: bool
    weasel_token: str | None
    metric_mode: str
    verify_ref: str
    strict: bool


_EARS_PREFIX_BY_KIND = {
    "Ubiquitous": "시스템은 항상 ",
    "Event-Driven": "요청이 입력될 때 시스템은 ",
    "State-Driven": "격리 상태인 동안 시스템은 ",
    "Unwanted-Behavior": "만약 오류가 발생하면 시스템은 ",
    "Optional": "감사 플래그가 활성화된 경우 시스템은 ",
    "Complex": "대기 상태인 동안 시그널이 발생할 때 시스템은 ",
    "Unstructured": "모듈은 ",
}
_METRIC_PART_BY_MODE = {
    "number": "응답 시간을 50ms 이내로 ",
    "unmeasurable": "지표를 측정 불가 사유와 함께 ",
    "none": "지연 시간을 ",
}


def _build_rule_invariant_row(case: _RuleInvariantCase) -> object:
    ears_prefix = _EARS_PREFIX_BY_KIND[case.ears_kind]
    metric_part = _METRIC_PART_BY_MODE[case.metric_mode]
    weasel_part = f"{case.weasel_token} " if case.weasel_token else ""
    modal_part = "반드시 처리해야 한다." if case.include_modal else "처리한다."
    statement = f"{ears_prefix}{weasel_part}{metric_part}{modal_part}"
    return req_lint.RequirementRow(
        file="virtual.md",
        line=3,
        req_id=f"{case.kind}-001",
        kind=case.kind,
        priority=case.priority,
        declared_ears=None,
        inferred_ears=req_lint.classify_ears(statement),
        statement=statement,
        goal_id=None,
        verify_ref=case.verify_ref,
    )


def _assert_rule_invariants(case: _RuleInvariantCase) -> None:
    row = _build_rule_invariant_row(case)
    findings = req_lint.lint_requirements([row], set())
    codes = {finding.code for finding in findings}

    assert ("R001" in codes) == (case.priority not in req_lint.VALID_PRIORITIES)
    assert ("R002" in codes) == (case.kind in {"FR", "NFR"} and not case.include_modal)
    assert ("R003" in codes) == (case.weasel_token not in (None, "TBD(Q-12)"))
    assert ("R005" in codes) == (case.kind == "NFR" and case.metric_mode == "none")
    assert ("R006" in codes) == (case.kind in {"FR", "NFR"} and case.ears_kind == "Unstructured")

    is_empty_verify = req_lint.is_empty_ref(case.verify_ref)
    assert ("R007" in codes) == (case.priority in {"P0", "P1"} and is_empty_verify)

    normal_exit_code = req_lint.compute_exit_code(findings, strict=False)
    strict_exit_code = req_lint.compute_exit_code(findings, strict=True)
    assert strict_exit_code >= normal_exit_code
    if case.strict:
        assert strict_exit_code == (1 if findings else 0)


def _assert_nfc_nfd_equivalence(rows_spec: list[tuple[str, str, str, str]]) -> None:
    lines = [
        "| Goal ID | 상위 목표 |",
        "| --- | --- |",
        "| `G-001` | 무결성 보장 |",
        "",
        "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for req_id, priority, statement, verify_ref in rows_spec:
        lines.append(f"| `{req_id}` | `{priority}` | {statement} | `G-001` | `{verify_ref}` |")
    nfc_markdown = unicodedata.normalize("NFC", "\n".join(lines) + "\n")
    nfd_markdown = unicodedata.normalize("NFD", nfc_markdown)

    with tempfile.TemporaryDirectory() as temp_dir:
        nfc_path = Path(temp_dir) / "nfc.md"
        nfd_path = Path(temp_dir) / "nfd.md"
        nfc_path.write_text(nfc_markdown, encoding="utf-8")
        nfd_path.write_text(nfd_markdown, encoding="utf-8")

        nfc_exit_code, nfc_stdout, _ = run_cli("check", str(nfc_path), "--format", "json")
        nfd_exit_code, nfd_stdout, _ = run_cli("check", str(nfd_path), "--format", "json")
        assert nfc_exit_code == nfd_exit_code

        nfc_payload = json.loads(nfc_stdout)
        nfd_payload = json.loads(nfd_stdout)
        assert nfc_payload["stats"] == nfd_payload["stats"]
        nfc_findings = [
            (finding["line"], finding["level"], finding["code"], finding["req_id"])
            for finding in nfc_payload["findings"]
        ]
        nfd_findings = [
            (finding["line"], finding["level"], finding["code"], finding["req_id"])
            for finding in nfd_payload["findings"]
        ]
        assert nfc_findings == nfd_findings


def _assert_duplicate_id_invariant(req_ids: list[str]) -> None:
    rows = [
        req_lint.RequirementRow(
            file="dup.md",
            line=row_index + 3,
            req_id=req_id,
            kind=req_id.split("-", 1)[0],
            priority="P0",
            declared_ears="Ubiquitous",
            inferred_ears="Ubiquitous",
            statement="시스템은 항상 10ms 이내로 입력을 반드시 검증해야 한다.",
            goal_id=None,
            verify_ref=f"TEST-{row_index + 1:03d}",
        )
        for row_index, req_id in enumerate(req_ids)
    ]
    findings = req_lint.lint_requirements(rows, set())
    duplicate_findings = [finding for finding in findings if finding.code == "R000"]
    expected_duplicates = len(req_ids) - len(set(req_ids))
    assert len(duplicate_findings) == expected_duplicates

    first_line: dict[str, int] = {}
    for row in rows:
        first_line.setdefault(row.req_id, row.line)
    for finding in duplicate_findings:
        assert f"dup.md:{first_line[finding.req_id]}" in finding.message


def _assert_traceability_set_algebra(
    defined_goals: list[str],
    srs_ids: list[str],
    rtm_specs: list[tuple[str, str, str]],
) -> None:
    goal_set = set(defined_goals)
    primary_goal = defined_goals[0]
    srs_rows = [
        req_lint.RequirementRow(
            file="srs.md",
            line=row_index + 5,
            req_id=req_id,
            kind="FR",
            priority="P0",
            declared_ears="Ubiquitous",
            inferred_ears="Ubiquitous",
            statement="시스템은 항상 입력을 반드시 검증해야 한다.",
            goal_id=primary_goal,
            verify_ref=f"TEST-{row_index + 1:03d}",
        )
        for row_index, req_id in enumerate(srs_ids)
    ]
    rtm_rows = [
        req_lint.TraceRow(
            file="rtm.md",
            line=row_index + 3,
            req_id=req_id,
            priority="P0",
            goal_id=goal_id,
            verify_ref=verify_ref,
        )
        for row_index, (req_id, goal_id, verify_ref) in enumerate(rtm_specs)
    ]
    findings = req_lint._check_traceability(srs_rows, goal_set, rtm_rows, Path("rtm.md"))

    srs_id_set = set(srs_ids)
    rtm_id_set = {req_id for req_id, _, _ in rtm_specs}

    orphan_ids = {finding.req_id for finding in findings if "고아 요구사항" in finding.message}
    dangling_ids = {finding.req_id for finding in findings if "허상 요구사항" in finding.message}
    assert orphan_ids == (srs_id_set - rtm_id_set)
    assert dangling_ids == (rtm_id_set - srs_id_set)

    # 완전 매칭 시 추적 오류 0건 (중복 SRS ID는 선행 정의의 verify_ref와 정합 유지)
    first_verify_by_id: dict[str, str] = {}
    for srs_row in srs_rows:
        first_verify_by_id.setdefault(srs_row.req_id, srs_row.verify_ref or "TEST-001")
    perfect_rtm = [
        req_lint.TraceRow(
            file="rtm.md",
            line=row_index + 3,
            req_id=req_id,
            priority="P0",
            goal_id=primary_goal,
            verify_ref=first_verify_by_id[req_id],
        )
        for row_index, req_id in enumerate(dict.fromkeys(srs_ids))
    ]
    assert req_lint._check_traceability(srs_rows, goal_set, perfect_rtm, Path("rtm.md")) == []


def _assert_stats_conservation(rows_data: list[tuple[str, str, str | None, str]]) -> None:
    rows = [
        req_lint.RequirementRow(
            file="s.md",
            line=row_index + 1,
            req_id=f"{kind}-{row_index + 1:03d}",
            kind=kind,
            priority=priority,
            declared_ears=declared_ears,
            inferred_ears=inferred_ears,
            statement="시스템은 항상 검증해야 한다.",
            goal_id=None,
            verify_ref="TEST-001",
        )
        for row_index, (kind, priority, declared_ears, inferred_ears) in enumerate(rows_data)
    ]
    first_stats = req_lint.build_stats(rows)
    second_stats = req_lint.build_stats(rows)
    assert first_stats == second_stats
    total = first_stats["total_requirements"]
    assert total == len(rows)
    assert sum(first_stats["by_priority"].values()) == total
    assert sum(first_stats["by_kind"].values()) == total
    assert sum(first_stats["by_ears"].values()) == total
    assert 0.0 <= first_stats["p0_ratio_percent"] <= 100.0


# ---------------------------------------------------------------------------
# 회귀 테스트 스위트 (경계 조건·버그 고정·실제 CLI 2회 실행 멱등성·비변이성)
# ---------------------------------------------------------------------------


class ReqLintRegressionTests(unittest.TestCase):
    def test_01_cli_subprocess_idempotent_and_non_mutating_on_templates(self) -> None:
        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm_path = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        srs_hash_before = sha256_file(srs_path)
        rtm_hash_before = sha256_file(rtm_path)

        command = [sys.executable, str(SCRIPT_PATH), "check", str(srs_path), "--require-trace", str(rtm_path), "--strict"]
        first_run = subprocess.run(command, capture_output=True, text=True, check=False)
        second_run = subprocess.run(command, capture_output=True, text=True, check=False)

        self.assertEqual(first_run.returncode, 0, msg=first_run.stdout + first_run.stderr)
        self.assertEqual(first_run.returncode, second_run.returncode)
        self.assertEqual(first_run.stdout, second_run.stdout)
        self.assertEqual(first_run.stderr, second_run.stderr)
        self.assertEqual(sha256_file(srs_path), srs_hash_before)
        self.assertEqual(sha256_file(rtm_path), rtm_hash_before)

    def test_02_directory_scan_excludes_bak_files_and_bak_dirs_and_symlinks(self) -> None:
        valid_srs = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            srs_path = root / "srs.md"
            srs_path.write_text(valid_srs, encoding="utf-8")

            # 격리된 *.bak 파일(잘못된 바이트 포함) 및 *.bak 디렉터리 내부 .md
            backup_file = root / "srs.md.bak"
            backup_file.write_bytes(b"\xff\xfe| FR-001 | P9 | \x80 |")
            backup_dir = root / "archive.bak"
            backup_dir.mkdir()
            (backup_dir / "dup.md").write_text(valid_srs, encoding="utf-8")

            # *.bak를 가리키는 심볼릭 링크
            backup_link = root / "link.md"
            backup_link.symlink_to(backup_file)

            # 디렉터리 스캔: srs.md만 읽고 *.bak·심볼릭 링크는 모두 무시해야 함
            first_exit_code, first_stdout, first_stderr = run_cli("check", str(root), "--strict", "--format", "json")
            second_exit_code, second_stdout, second_stderr = run_cli("check", str(root), "--strict", "--format", "json")
            self.assertEqual((first_exit_code, first_stdout, first_stderr), (second_exit_code, second_stdout, second_stderr))
            self.assertEqual(first_exit_code, 0, msg=first_stdout + first_stderr)
            payload = json.loads(first_stdout)
            self.assertEqual(payload["stats"]["total_requirements"], 1)

            # 명시적 글롭 확장처럼 srs.md + srs.md.bak를 함께 넘겨도 *.bak는 무시
            glob_exit_code, glob_stdout, glob_stderr = run_cli("check", str(srs_path), str(backup_file), "--strict")
            self.assertEqual(glob_exit_code, 0, msg=glob_stdout + glob_stderr)

            # *.bak만 단독 전달 시 읽지 않고 0건 종료 코드 2
            backup_only_exit_code, _, backup_only_stderr = run_cli("check", str(backup_file))
            self.assertEqual(backup_only_exit_code, 2)
            self.assertIn("0건", backup_only_stderr)

            # --require-trace에 *.bak 전달 시 거부(exit 2)
            backup_rtm_exit_code, _, backup_rtm_stderr = run_cli("check", str(srs_path), "--require-trace", str(backup_file))
            self.assertEqual(backup_rtm_exit_code, 2)
            self.assertIn(".bak", backup_rtm_stderr)

    def test_03_duplicate_path_args_and_rtm_inside_scanned_dir(self) -> None:
        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm_path = REPO_ROOT / "templates" / "rtm-traceability-template.md"

        # 동일 파일 중복 인자 전달 시 자기 중복 R000 오탐 없음 & stats 중복 집계 없음
        duplicate_exit_code, duplicate_stdout, duplicate_stderr = run_cli("check", str(srs_path), str(srs_path), "--strict")
        self.assertEqual(duplicate_exit_code, 0, msg=duplicate_stdout + duplicate_stderr)
        stats_exit_code, stats_stdout, _ = run_cli("stats", str(srs_path), str(srs_path), "--format", "json")
        self.assertEqual(stats_exit_code, 0)
        self.assertEqual(json.loads(stats_stdout)["total_requirements"], 11)

        # 디렉터리 스캔 시 --require-trace로 지정한 RTM 파일이 SRS 목록에서 자동 제외됨
        dir_exit_code, dir_stdout, dir_stderr = run_cli(
            "check", str(REPO_ROOT / "templates"), "--require-trace", str(rtm_path), "--strict"
        )
        self.assertEqual(dir_exit_code, 0, msg=dir_stdout + dir_stderr)

    def test_04_split_pipe_row_backslash_and_unclosed_boundaries(self) -> None:
        # 짝수 역슬래시 뒤 파이프는 구분자
        self.assertEqual(req_lint.split_pipe_row(r"| `FR-001` | 경로 \\| `TEST-001` |"), ["`FR-001`", r"경로 \\", "`TEST-001`"])
        # 홀수 역슬래시로 끝나는 미완성 행은 표 행이 아님
        self.assertIsNone(req_lint.split_pipe_row(r"| `FR-001` | `P0` | stmt \|"))
        # 단독 파이프·빈 행 경계
        self.assertIsNone(req_lint.split_pipe_row("|"))
        self.assertEqual(req_lint.split_pipe_row("||"), [""])

    def test_05_commonmark_fences_tilde_nested_and_inline_backticks(self) -> None:
        markdown_text = (
            "~~~markdown\n"
            "| `FR-991` | `P9` | 적절히 동작한다 | - |\n"
            "~~~\n"
            "````markdown\n"
            "```text\n"
            "| `FR-992` | `P9` | 빠르게 동작한다 | - |\n"
            "```\n"
            "| `FR-993` | `P9` | 유연하게 동작한다 | - |\n"
            "````\n"
            "```inline-span``` 일반 문장이다.\n"
            "\n"
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| - | :- | -: | :-: |\n"
            "| `FR-001` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-001` |\n"
            "| `NOTE` | - | 중간 비고 행 | - |\n"
            "| | | | |\n"
            "| `FR-002` | `P1` | 요청이 입력될 때 시스템은 결과를 반드시 기록해야 한다. | `TEST-002` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "srs.md"
            srs_path.write_text(markdown_text, encoding="utf-8")
            requirements, _ = req_lint.parse_srs_file(srs_path)
            self.assertEqual([requirement.req_id for requirement in requirements], ["FR-001", "FR-002"])
            exit_code, stdout_text, stderr_text = run_cli("check", str(srs_path), "--strict")
            self.assertEqual(exit_code, 0, msg=stdout_text + stderr_text)

    def test_06_english_goal_id_and_missing_verify_column_do_not_bypass_r007_r008(self) -> None:
        # 1) SRS에 Verify 열이 없고 Goal ID 열만 있는 경우: Goal ID가 verify_ref로 오인되지 않고 R007 검출 + 미정의 Goal ID R008 검출
        srs_no_verify = (
            "| Goal ID | Summary |\n"
            "| --- | --- |\n"
            "| `G-001` | Core integrity |\n"
            "\n"
            "| REQ ID | Priority | Requirement Statement (Valid) | Goal ID |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | The system MUST validate signatures. | `G-999` |\n"
            "| `FR-002` | `P0` | The system MUST reject empty payloads. |  |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "srs.md"
            srs_path.write_text(srs_no_verify, encoding="utf-8")
            exit_code, stdout_text, _ = run_cli("check", str(srs_path), "--format", "json")
            self.assertEqual(exit_code, 1)
            findings = json.loads(stdout_text)["findings"]
            codes_by_id: dict[str, set[str]] = {}
            for finding in findings:
                codes_by_id.setdefault(finding["req_id"], set()).add(finding["code"])
            self.assertIn("R007", codes_by_id["FR-001"])
            self.assertIn("R008", codes_by_id["FR-001"])
            self.assertIn("R007", codes_by_id["FR-002"])
            self.assertIn("R008", codes_by_id["FR-002"])

        # 2) RTM 열 순서 변경(Goal ID가 1번 열) + Verify 열 누락 RTM 탐지
        srs_valid = (
            "| Goal ID | Summary |\n"
            "| --- | --- |\n"
            "| `G-001.1` | Subgoal integrity |\n"
            "\n"
            "| REQ ID | Priority | Statement | Goal ID | Verification |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | The system MUST validate hashes. | `G-001.1` | `TEST-001` |\n"
        )
        rtm_reordered = (
            "| REQ ID | Goal ID | Priority | Test ID |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `G-001.1` | `P0` | `TEST-001` |\n"
        )
        rtm_no_verify = (
            "| REQ ID | Priority | Goal ID | Status |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | `G-001.1` | `Verified` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "srs.md"
            valid_rtm_path = Path(temp_dir) / "rtm-ok.md"
            invalid_rtm_path = Path(temp_dir) / "rtm-bad.md"
            srs_path.write_text(srs_valid, encoding="utf-8")
            valid_rtm_path.write_text(rtm_reordered, encoding="utf-8")
            invalid_rtm_path.write_text(rtm_no_verify, encoding="utf-8")

            valid_exit_code, valid_stdout, _ = run_cli(
                "check", str(srs_path), "--require-trace", str(valid_rtm_path), "--strict"
            )
            self.assertEqual(valid_exit_code, 0, msg=valid_stdout)

            invalid_exit_code, invalid_stdout, _ = run_cli(
                "check", str(srs_path), "--require-trace", str(invalid_rtm_path)
            )
            self.assertEqual(invalid_exit_code, 1)
            self.assertIn("전방 추적 실패", invalid_stdout)

    def test_07_ears_and_gore_and_dom_boundaries(self) -> None:
        # '때문에'가 Event-Driven으로 오분류되지 않음
        self.assertEqual(req_lint.classify_ears("보안 때문에 시스템은 암호화를 반드시 적용해야 한다."), "Unstructured")
        # 영문 MUST 기반 Ubiquitous 분류
        self.assertEqual(req_lint.classify_ears("The system MUST reject malformed UTF-8."), "Ubiquitous")
        # 상태 + 비정상 조합 -> Complex
        self.assertEqual(
            req_lint.classify_ears("While in safe mode, if a checksum fails then the system SHALL halt."),
            "Complex",
        )
        # DOM-* 도메인 가정은 ASM-*와 동일하게 R002/R005/R006 면제, R003·R007 적용
        markdown_text = (
            "| ID | 우선순위 | 진술 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `DOM-001` | `P0` | 운영체제 시계는 단조 증가한다. | `TEST-001` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            domain_path = Path(temp_dir) / "dom.md"
            domain_path.write_text(markdown_text, encoding="utf-8")
            exit_code, stdout_text, _ = run_cli("check", str(domain_path), "--strict")
            self.assertEqual(exit_code, 0, msg=stdout_text)

    def test_08_unicode_paths_bom_crlf_line_separator_nfd_and_multiline_br(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            nested = Path(temp_dir) / "요구사항 명세 01" / "서브 폴더"
            nested.mkdir(parents=True)
            srs_path = nested / "srs 명세.md"
            rtm_path = nested / "rtm 추적표.md"

            # UTF-8 BOM + CRLF + \u2028 + <br/> + NFD 한글 혼합
            raw_srs = (
                "| Goal ID | 상위 목표 |\r\n"
                "| --- | --- |\r\n"
                "| `G-001` | 멀티라인 무결성 |\r\n"
                "\r\n"
                "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\r\n"
                "| --- | --- | --- | --- | --- |\r\n"
                "| `FR-001` | `P0` | 시스템은 항상<br>입력을 반드시\u2028검증해야<br/>한다. | `G-001` | `TEST-001`, `TEST-002` |\r\n"
                "| `FR-002` | `P1` | If an error occurs,<br />then the system MUST<br>NOT leak keys. | `G-001` | `TEST-003` |\r\n"
                "| `NFR-001` | `P1` | 계측기가 없을 때 시스템은 측정<br>불가 사유를 반드시 기록해야 한다. | `G-001` | `TEST-004` |\r\n"
            )
            raw_rtm = (
                "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\r\n"
                "| --- | --- | --- | --- |\r\n"
                "| `FR-001` | `P0` | `G-001` | `TEST-001` |\r\n"
                "| `FR-002` | `P1` | `G-001` | `TEST-003` |\r\n"
                "| `NFR-001` | `P1` | `G-001` | `TEST-004` |\r\n"
            )
            srs_path.write_bytes(b"\xef\xbb\xbf" + unicodedata.normalize("NFD", raw_srs).encode("utf-8"))
            rtm_path.write_bytes(b"\xef\xbb\xbf" + unicodedata.normalize("NFD", raw_rtm).encode("utf-8"))

            first_exit_code, first_stdout, first_stderr = run_cli(
                "check", str(srs_path), "--require-trace", str(rtm_path), "--strict"
            )
            second_exit_code, second_stdout, second_stderr = run_cli(
                "check", str(srs_path), "--require-trace", str(rtm_path), "--strict"
            )
            self.assertEqual((first_exit_code, first_stdout, first_stderr), (second_exit_code, second_stdout, second_stderr))
            self.assertEqual(first_exit_code, 0, msg=first_stdout + first_stderr)

            # <br>가 포함된 복합문·모호어 탐지 확인
            self.assertTrue(req_lint.COMPOUND_KO_RE.search(req_lint._normalize_for_match("저장해야 하며<br>전송해야 한다.")))
            self.assertTrue(req_lint.COMPOUND_EN_RE.search(req_lint._normalize_for_match("SHALL log\nand\nSHALL alert.")))
            self.assertIn("가급적/최대한/가능한 한", req_lint.find_weasel_words("가능한<br>한 유지해야 한다."))
            # 다중 백틱 스팬 보존
            self.assertEqual(req_lint.strip_ticks("`TEST-001`, `TEST-002`"), "`TEST-001`, `TEST-002`")
            self.assertEqual(req_lint.strip_ticks("`**FR-001**`"), "FR-001")

    def test_09_cross_file_duplicates_empty_rtm_broken_rows_and_error_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            first_srs_path = root / "a.md"
            second_srs_path = root / "b.md"
            empty_rtm_path = root / "empty-rtm.md"
            duplicate_rtm_path = root / "dup-rtm.md"
            binary_file_path = root / "broken.md"

            first_srs_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n"
                "| `FR-002` |\n",
                encoding="utf-8",
            )
            second_srs_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P1` | 시스템은 항상 로그를 반드시 기록해야 한다. | `TEST-002` |\n",
                encoding="utf-8",
            )
            empty_rtm_path.write_text("# 빈 RTM\n", encoding="utf-8")
            duplicate_rtm_path.write_text(
                "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n"
                "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n",
                encoding="utf-8",
            )
            binary_file_path.write_bytes(b"\x80\x81\x82\xff")

            # 교차 파일 중복 R000 + 잘린 행 R001 + 빈 RTM 고아 R008(선행 정의 a.md:3 참조)
            exit_code, stdout_text, _ = run_cli(
                "check", str(first_srs_path), str(second_srs_path), "--require-trace", str(empty_rtm_path), "--format", "json"
            )
            self.assertEqual(exit_code, 1)
            findings = json.loads(stdout_text)["findings"]
            self.assertTrue(any(finding["code"] == "R000" and str(first_srs_path) in finding["message"] for finding in findings))
            self.assertTrue(any(finding["code"] == "R001" and finding["req_id"] == "FR-002" for finding in findings))
            orphans_fr001 = [finding for finding in findings if finding["code"] == "R008" and finding["req_id"] == "FR-001"]
            self.assertEqual(len(orphans_fr001), 1)
            self.assertEqual(orphans_fr001[0]["file"], str(first_srs_path))
            self.assertEqual(orphans_fr001[0]["line"], 3)

            # RTM 내부 중복 행 R008
            duplicate_rtm_exit_code, duplicate_rtm_stdout, _ = run_cli(
                "check", str(first_srs_path), "--require-trace", str(duplicate_rtm_path)
            )
            self.assertEqual(duplicate_rtm_exit_code, 1)
            self.assertIn("중복된 요구사항 추적 행", duplicate_rtm_stdout)

            # 비-UTF-8 파일(SRS/RTM) 및 잘못된 CLI 인자 -> exit 2
            self.assertEqual(run_cli("check", str(binary_file_path))[0], 2)
            self.assertEqual(run_cli("check", str(first_srs_path), "--require-trace", str(binary_file_path))[0], 2)
            self.assertEqual(run_cli("check", str(first_srs_path), "--require-trace", str(root))[0], 2)
            self.assertEqual(run_cli()[0], 2)
            self.assertEqual(run_cli("check", "--unknown-flag")[0], 2)
            self.assertEqual(run_cli("--help")[0], 0)

    def test_10_nfr_tracked_tbd_does_not_bypass_r005(self) -> None:
        markdown_text = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `NFR-001` | `P0` | 시스템은 항상 지연 시간 상한 TBD(Q-12)를 반드시 준수해야 한다. | `TEST-001` |\n"
            "| `NFR-002` | `P1` | 시스템은 항상 50ms 이내(세부 TBD(Q-13))로 반드시 응답해야 한다. | `TEST-002` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "nfr-tbd.md"
            srs_path.write_text(markdown_text, encoding="utf-8")
            exit_code, stdout_text, _ = run_cli("check", str(srs_path), "--format", "json")
            self.assertEqual(exit_code, 1)
            findings = json.loads(stdout_text)["findings"]
            self.assertEqual([(finding["req_id"], finding["code"]) for finding in findings], [("NFR-001", "R005")])


# ---------------------------------------------------------------------------
# 프로퍼티 기반 테스트 스위트 (Hypothesis 활성 시 @given, 미설치 시 시드 고정 120회 폴백)
# ---------------------------------------------------------------------------


if HAS_HYPOTHESIS:
    _HYP_SETTINGS = settings(max_examples=100, deadline=None, database=None)

    _REQ_KINDS = strategies.sampled_from(["FR", "NFR", "ASM", "DOM"])
    _PRIORITIES = strategies.sampled_from(["P0", "P1", "P2", "P9", ""])
    _EARS_KINDS = strategies.sampled_from(
        ["Ubiquitous", "Event-Driven", "State-Driven", "Unwanted-Behavior", "Optional", "Complex", "Unstructured"]
    )
    _WEASEL_CHOICES = strategies.sampled_from(
        [None, "TBD(Q-12)", "적절히", "빠르게", "유연하게", "및/또는", "and/or", "fast", "TBD", "TODO", "etc."]
    )
    _METRIC_MODES = strategies.sampled_from(["number", "unmeasurable", "none"])
    _VERIFY_CHOICES = strategies.sampled_from(["TEST-001", "TEST-099", "-", "", "N/A", "미정"])

    _MD_LINE_STRATEGY = strategies.one_of(
        strategies.text(alphabet="가나다라항상만약때동안적절히빠르게MUSTSHALL| `*~-\t\u2028", max_size=40),
        strategies.sampled_from(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| - | - | - | - |",
                "| `FR-001` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-001` |",
                "| `NFR-001` | `P1` | 요청할 때 시스템은 100ms 이내로 응답해야 한다. | `TEST-002` |",
                "| `ASM-001` | `P0` | UTF-8 입력이 주어진다. | `TEST-003` |",
                "| `FR-002` | `P2` | 적절히 빠르게 동작한다 | - |",
                "| `FR-003` |",
                "```markdown",
                "```",
                "~~~",
                "# 제목",
                "",
            ]
        ),
    )

    class ReqLintPropertyTests(unittest.TestCase):
        @_HYP_SETTINGS
        @given(strategies.text(alphabet="`* abcFR-001한글,\t", max_size=32))
        def test_pbt_01_strip_ticks_idempotency(self, raw: str) -> None:
            _assert_strip_ticks_invariants(raw)

        @_HYP_SETTINGS
        @given(
            strategies.lists(strategies.text(alphabet="abc123가나다| -`()", max_size=18), min_size=1, max_size=6),
            strategies.text(alphabet="abc| \\`-\t가나다", max_size=40),
        )
        def test_pbt_02_split_pipe_row_safety_and_roundtrip(self, cells: list[str], noise_line: str) -> None:
            _assert_split_pipe_row_safety_and_roundtrip(cells, noise_line)

        @_HYP_SETTINGS
        @given(strategies.lists(_MD_LINE_STRATEGY, min_size=0, max_size=16).map(lambda lines: "\n".join(lines)))
        def test_pbt_03_arbitrary_markdown_idempotency_and_non_mutation(self, markdown_text: str) -> None:
            _assert_arbitrary_markdown_idempotency_and_non_mutation(markdown_text)

        @_HYP_SETTINGS
        @given(
            strategies.builds(
                _RuleInvariantCase,
                kind=_REQ_KINDS,
                priority=_PRIORITIES,
                ears_kind=_EARS_KINDS,
                include_modal=strategies.booleans(),
                weasel_token=_WEASEL_CHOICES,
                metric_mode=_METRIC_MODES,
                verify_ref=_VERIFY_CHOICES,
                strict=strategies.booleans(),
            )
        )
        def test_pbt_04_rule_invariants(self, case: _RuleInvariantCase) -> None:
            _assert_rule_invariants(case)

        @_HYP_SETTINGS
        @given(
            strategies.lists(
                strategies.tuples(
                    strategies.sampled_from(["FR-001", "FR-002", "NFR-001", "ASM-001"]),
                    strategies.sampled_from(["P0", "P1", "P2", "P9"]),
                    strategies.sampled_from(
                        [
                            "시스템은 항상 50ms 이내로 입력을 반드시 검증해야 한다.",
                            "요청이 입력될 때 시스템은 적절히 빠르게 응답한다.",
                            "계측기가 없을 때 시스템은 측정 불가 사유를 반드시 기록해야 한다.",
                            "만약 오류가 발생하면 시스템은 종료해야 하며 알림을 전송해야 한다.",
                        ]
                    ),
                    strategies.sampled_from(["TEST-001", "-"]),
                ),
                min_size=1,
                max_size=6,
            )
        )
        def test_pbt_05_nfc_nfd_unicode_equivalence(self, rows_spec: list[tuple[str, str, str, str]]) -> None:
            _assert_nfc_nfd_equivalence(rows_spec)

        @_HYP_SETTINGS
        @given(
            strategies.lists(
                strategies.sampled_from(["FR-001", "FR-002", "FR-003", "NFR-001", "ASM-001", "DOM-001"]),
                min_size=1,
                max_size=15,
            )
        )
        def test_pbt_06_duplicate_id_counting_invariant(self, req_ids: list[str]) -> None:
            _assert_duplicate_id_invariant(req_ids)

        @_HYP_SETTINGS
        @given(
            defined_goals=strategies.lists(strategies.sampled_from(["G-001", "G-002", "G-001.1"]), min_size=1, max_size=3, unique=True),
            srs_ids=strategies.lists(strategies.sampled_from(["FR-001", "FR-002", "FR-003", "FR-004"]), min_size=1, max_size=6),
            rtm_specs=strategies.lists(
                strategies.tuples(
                    strategies.sampled_from(["FR-001", "FR-002", "FR-003", "FR-004", "FR-999"]),
                    strategies.sampled_from(["G-001", "G-002", "G-999", "-"]),
                    strategies.sampled_from(["TEST-001", "-"]),
                ),
                min_size=0,
                max_size=6,
            ),
        )
        def test_pbt_07_traceability_set_algebra(
            self,
            defined_goals: list[str],
            srs_ids: list[str],
            rtm_specs: list[tuple[str, str, str]],
        ) -> None:
            _assert_traceability_set_algebra(defined_goals, srs_ids, rtm_specs)

        @_HYP_SETTINGS
        @given(
            strategies.lists(
                strategies.tuples(
                    _REQ_KINDS,
                    _PRIORITIES,
                    strategies.sampled_from([None, "Ubiquitous", "Event-Driven", "Custom"]),
                    _EARS_KINDS,
                ),
                min_size=0,
                max_size=20,
            )
        )
        def test_pbt_08_stats_conservation_and_bounds(
            self, rows_data: list[tuple[str, str, str | None, str]]
        ) -> None:
            _assert_stats_conservation(rows_data)

else:

    class ReqLintPropertyTests(unittest.TestCase):  # type: ignore[no-redef]
        def _rng(self, salt: int) -> random.Random:
            return random.Random(20261211 + salt)

        def test_pbt_01_strip_ticks_idempotency(self) -> None:
            rng = self._rng(1)
            alphabet = "`* abcFR-001한글,\t"
            for _ in range(FALLBACK_ITERATIONS):
                raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 30)))
                _assert_strip_ticks_invariants(raw)

        def test_pbt_02_split_pipe_row_safety_and_roundtrip(self) -> None:
            rng = self._rng(2)
            cell_alphabet = "abc123가나다| -`()"
            noise_alphabet = "abc| \\`-\t가나다"
            for _ in range(FALLBACK_ITERATIONS):
                cells = [
                    "".join(rng.choice(cell_alphabet) for _ in range(rng.randint(0, 14)))
                    for _ in range(rng.randint(1, 6))
                ]
                noise = "".join(rng.choice(noise_alphabet) for _ in range(rng.randint(0, 35)))
                _assert_split_pipe_row_safety_and_roundtrip(cells, noise)

        def test_pbt_03_arbitrary_markdown_idempotency_and_non_mutation(self) -> None:
            rng = self._rng(3)
            pool = [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| - | - | - | - |",
                "| `FR-001` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-001` |",
                "| `NFR-001` | `P1` | 요청할 때 시스템은 100ms 이내로 응답해야 한다. | `TEST-002` |",
                "| `ASM-001` | `P0` | UTF-8 입력이 주어진다. | `TEST-003` |",
                "| `FR-002` | `P2` | 적절히 빠르게 동작한다 | - |",
                "| `FR-003` |",
                "```markdown",
                "```",
                "~~~",
                "# 제목",
                "",
            ]
            alphabet = "가나다라항상만약때동안적절히빠르게MUSTSHALL| `*~-\t\u2028"
            for _ in range(FALLBACK_ITERATIONS):
                lines = []
                for _ in range(rng.randint(0, 14)):
                    if rng.random() < 0.7:
                        lines.append(rng.choice(pool))
                    else:
                        lines.append("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 30))))
                _assert_arbitrary_markdown_idempotency_and_non_mutation("\n".join(lines))

        def test_pbt_04_rule_invariants(self) -> None:
            rng = self._rng(4)
            kinds = ["FR", "NFR", "ASM", "DOM"]
            priorities = ["P0", "P1", "P2", "P9", ""]
            ears_choices = [
                "Ubiquitous",
                "Event-Driven",
                "State-Driven",
                "Unwanted-Behavior",
                "Optional",
                "Complex",
                "Unstructured",
            ]
            weasels: list[str | None] = [
                None,
                "TBD(Q-12)",
                "적절히",
                "빠르게",
                "유연하게",
                "및/또는",
                "and/or",
                "fast",
                "TBD",
                "TODO",
                "etc.",
            ]
            metrics = ["number", "unmeasurable", "none"]
            verifies = ["TEST-001", "TEST-099", "-", "", "N/A", "미정"]
            for _ in range(FALLBACK_ITERATIONS):
                _assert_rule_invariants(
                    _RuleInvariantCase(
                        kind=rng.choice(kinds),
                        priority=rng.choice(priorities),
                        ears_kind=rng.choice(ears_choices),
                        include_modal=rng.choice([True, False]),
                        weasel_token=rng.choice(weasels),
                        metric_mode=rng.choice(metrics),
                        verify_ref=rng.choice(verifies),
                        strict=rng.choice([True, False]),
                    )
                )

        def test_pbt_05_nfc_nfd_unicode_equivalence(self) -> None:
            rng = self._rng(5)
            req_id_choices = ["FR-001", "FR-002", "NFR-001", "ASM-001"]
            priorities = ["P0", "P1", "P2", "P9"]
            statements = [
                "시스템은 항상 50ms 이내로 입력을 반드시 검증해야 한다.",
                "요청이 입력될 때 시스템은 적절히 빠르게 응답한다.",
                "계측기가 없을 때 시스템은 측정 불가 사유를 반드시 기록해야 한다.",
                "만약 오류가 발생하면 시스템은 종료해야 하며 알림을 전송해야 한다.",
            ]
            verifies = ["TEST-001", "-"]
            for _ in range(FALLBACK_ITERATIONS):
                rows_spec = [
                    (rng.choice(req_id_choices), rng.choice(priorities), rng.choice(statements), rng.choice(verifies))
                    for _ in range(rng.randint(1, 5))
                ]
                _assert_nfc_nfd_equivalence(rows_spec)

        def test_pbt_06_duplicate_id_counting_invariant(self) -> None:
            rng = self._rng(6)
            pool = ["FR-001", "FR-002", "FR-003", "NFR-001", "ASM-001", "DOM-001"]
            for _ in range(FALLBACK_ITERATIONS):
                req_ids = [rng.choice(pool) for _ in range(rng.randint(1, 15))]
                _assert_duplicate_id_invariant(req_ids)

        def test_pbt_07_traceability_set_algebra(self) -> None:
            rng = self._rng(7)
            goal_pool = ["G-001", "G-002", "G-001.1"]
            srs_pool = ["FR-001", "FR-002", "FR-003", "FR-004"]
            rtm_id_pool = ["FR-001", "FR-002", "FR-003", "FR-004", "FR-999"]
            rtm_goal_pool = ["G-001", "G-002", "G-999", "-"]
            verify_pool = ["TEST-001", "-"]
            for _ in range(FALLBACK_ITERATIONS):
                goals = rng.sample(goal_pool, rng.randint(1, len(goal_pool)))
                srs_ids = [rng.choice(srs_pool) for _ in range(rng.randint(1, 6))]
                rtm_specs = [
                    (rng.choice(rtm_id_pool), rng.choice(rtm_goal_pool), rng.choice(verify_pool))
                    for _ in range(rng.randint(0, 6))
                ]
                _assert_traceability_set_algebra(goals, srs_ids, rtm_specs)

        def test_pbt_08_stats_conservation_and_bounds(self) -> None:
            rng = self._rng(8)
            kinds = ["FR", "NFR", "ASM", "DOM"]
            priorities = ["P0", "P1", "P2", "P9", ""]
            declared_choices: list[str | None] = [None, "Ubiquitous", "Event-Driven", "Custom"]
            inferred_choices = [
                "Ubiquitous",
                "Event-Driven",
                "State-Driven",
                "Unwanted-Behavior",
                "Optional",
                "Complex",
                "Unstructured",
            ]
            for _ in range(FALLBACK_ITERATIONS):
                rows_data: list[tuple[str, str, str | None, str]] = [
                    (rng.choice(kinds), rng.choice(priorities), rng.choice(declared_choices), rng.choice(inferred_choices))
                    for _ in range(rng.randint(0, 20))
                ]
                _assert_stats_conservation(rows_data)


if __name__ == "__main__":
    unittest.main()

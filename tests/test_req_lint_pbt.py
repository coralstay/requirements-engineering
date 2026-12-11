# ---
# title: test_req_lint_pbt
# description: req-lint.py의 멱등성·비변이성·경계 회귀 결함 및 프로퍼티 기반 불변식을 검증하는 회귀·PBT 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 고정된 소수 픽스처만으로는 깨진 마크다운 표, 중첩 코드 펜스, `*.bak` 혼입, NFD/NFC 유니코드 차이, `<br>` 멀티라인,
#   중복 ID·추적성 경계 조합에서 발생하는 파서 붕괴나 비결정론을 잡기 어렵다. 회귀 테스트와 프로퍼티 기반 테스트로 불변식을 고정한다.
# [동작] 준비: 격리된 임시 디렉터리에 경계 픽스처와 무작위 마크다운/요구사항(Hypothesis `@given` 또는 시드 고정 120회 생성기)을
#   생성 → 실행: `req-lint.py` 파서·린터·CLI(`main()` 및 서브프로세스)를 2회 연속 호출 → 단언: 멱등성(동일 종료코드·출력),
#   비변이성(입력 SHA-256 100% 동일), 무크래시, 규칙 R000~R008 불변식, 통계 보존 법칙 검증
# [확인] `python3 -m unittest`(3.9·3.14, stdlib 폴백 활성) 및 `pytest`(Hypothesis 활성), `source-header lint --strict`,
#   `ruff check` 전수 통과.
# [한계] 로컬 파일시스템·UTF-8/비-UTF-8 입력과 CLI 경계만 검증하며, 자연어 문장의 도메인 타당성 자체는 판정하지 않는다.

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import random
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "req-lint.py"

spec = importlib.util.spec_from_file_location("req_lint", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
req_lint = importlib.util.module_from_spec(spec)
sys.modules["req_lint"] = req_lint
spec.loader.exec_module(req_lint)

FALLBACK_ITERATIONS = 120


def run_cli(*args: str) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = req_lint.main(list(args))
    return rc, out_buf.getvalue(), err_buf.getvalue()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot_tree_hashes(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for p in sorted(root.rglob("*"), key=lambda x: str(x)):
        if p.is_file() and not p.is_symlink():
            result[str(p.relative_to(root))] = sha256_file(p)
    return result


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
        escaped_cells = [c.replace("|", r"\|") for c in cells]
        row = "| " + " | ".join(escaped_cells) + " |"
        parsed = req_lint.split_pipe_row(row)
        assert parsed == [c.strip() for c in cells], f"roundtrip mismatch: {cells!r} -> {row!r} -> {parsed!r}"


def _assert_arbitrary_markdown_idempotency_and_non_mutation(md_text: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        srs = root / "임의 명세.md"
        srs.write_text(md_text, encoding="utf-8")
        before_hashes = snapshot_tree_hashes(root)

        # 파서·린터 직접 호출 무크래시
        reqs, goals = req_lint.parse_srs_file(srs)
        findings_1 = req_lint.lint_requirements(reqs, goals)
        findings_2 = req_lint.lint_requirements(reqs, goals)
        assert findings_1 == findings_2

        # 결정론적 정렬 불변식 검증
        sort_keys = [(f.file, f.line, f.code, f.req_id, f.level, f.message) for f in findings_1]
        assert sort_keys == sorted(sort_keys)

        # CLI JSON 2회 연속 실행 멱등성 검증
        r1 = run_cli("check", str(srs), "--format", "json")
        r2 = run_cli("check", str(srs), "--format", "json")
        assert r1 == r2
        rc, out, _ = r1
        assert rc in (0, 1, 2)

        # CLI --strict 2회 연속 실행 멱등성 + 단조성 검증
        s1 = run_cli("check", str(srs), "--strict")
        s2 = run_cli("check", str(srs), "--strict")
        assert s1 == s2
        if rc in (0, 1):
            assert s1[0] >= rc
            payload = json.loads(out)
            assert payload["ok"] == (rc == 0)
            stats = payload["stats"]
            total = stats["total_requirements"]
            assert total == len(reqs)
            assert sum(stats["by_priority"].values()) == total
            assert sum(stats["by_kind"].values()) == total
            assert sum(stats["by_ears"].values()) == total
            assert 0.0 <= stats["p0_ratio_percent"] <= 100.0

        # 비변이성: 파일 해시 및 파일 집합 100% 동일 (임시 파일 누수 없음)
        after_hashes = snapshot_tree_hashes(root)
        assert before_hashes == after_hashes


def _assert_rule_invariants(
    kind: str,
    priority: str,
    ears_kind: str,
    include_modal: bool,
    weasel_token: str | None,
    metric_mode: str,
    verify_ref: str,
    strict: bool,
) -> None:
    ears_prefix = {
        "Ubiquitous": "시스템은 항상 ",
        "Event-Driven": "요청이 입력될 때 시스템은 ",
        "State-Driven": "격리 상태인 동안 시스템은 ",
        "Unwanted-Behavior": "만약 오류가 발생하면 시스템은 ",
        "Optional": "감사 플래그가 활성화된 경우 시스템은 ",
        "Complex": "대기 상태인 동안 시그널이 발생할 때 시스템은 ",
        "Unstructured": "모듈은 ",
    }[ears_kind]

    metric_part = {
        "number": "응답 시간을 50ms 이내로 ",
        "unmeasurable": "지표를 측정 불가 사유와 함께 ",
        "none": "지연 시간을 ",
    }[metric_mode]

    weasel_part = f"{weasel_token} " if weasel_token else ""
    modal_part = "반드시 처리해야 한다." if include_modal else "처리한다."
    statement = f"{ears_prefix}{weasel_part}{metric_part}{modal_part}"

    row = req_lint.RequirementRow(
        file="virtual.md",
        line=3,
        req_id=f"{kind}-001",
        kind=kind,
        priority=priority,
        declared_ears=None,
        inferred_ears=req_lint.classify_ears(statement),
        statement=statement,
        goal_id=None,
        verify_ref=verify_ref,
    )

    findings = req_lint.lint_requirements([row], set())
    codes = {f.code for f in findings}

    # R001: 유효 우선순위
    assert ("R001" in codes) == (priority not in req_lint.VALID_PRIORITIES)

    # R002: FR/NFR 규범 동사
    if kind in {"FR", "NFR"}:
        assert ("R002" in codes) == (not include_modal)
    else:
        assert "R002" not in codes

    # R003: 모호어 (추적된 TBD(Q-12)는 허용, 나머지 금지 모호어는 반드시 검출)
    if weasel_token in (None, "TBD(Q-12)"):
        assert "R003" not in codes
    else:
        assert "R003" in codes

    # R005: NFR 정량 지표
    if kind == "NFR":
        assert ("R005" in codes) == (metric_mode == "none")
    else:
        assert "R005" not in codes

    # R006: FR/NFR EARS 패턴 분류
    if kind in {"FR", "NFR"}:
        assert ("R006" in codes) == (ears_kind == "Unstructured")
    else:
        assert "R006" not in codes

    # R007: P0/P1 검증 식별자 필수, P2는 플레이스홀더 허용
    is_empty_verify = req_lint.is_empty_ref(verify_ref)
    assert ("R007" in codes) == (priority in {"P0", "P1"} and is_empty_verify)

    # strict 단조성
    rc_normal = req_lint.compute_exit_code(findings, strict=False)
    rc_strict = req_lint.compute_exit_code(findings, strict=True)
    assert rc_strict >= rc_normal
    if strict:
        assert rc_strict == (1 if findings else 0)


def _assert_nfc_nfd_equivalence(rows_spec: list[tuple[str, str, str, str]]) -> None:
    lines = [
        "| Goal ID | 상위 목표 |",
        "| --- | --- |",
        "| `G-001` | 무결성 보장 |",
        "",
        "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for req_id, prio, stmt, verify in rows_spec:
        lines.append(f"| `{req_id}` | `{prio}` | {stmt} | `G-001` | `{verify}` |")
    nfc_md = unicodedata.normalize("NFC", "\n".join(lines) + "\n")
    nfd_md = unicodedata.normalize("NFD", nfc_md)

    with tempfile.TemporaryDirectory() as td:
        p_nfc = Path(td) / "nfc.md"
        p_nfd = Path(td) / "nfd.md"
        p_nfc.write_text(nfc_md, encoding="utf-8")
        p_nfd.write_text(nfd_md, encoding="utf-8")

        rc_nfc, out_nfc, _ = run_cli("check", str(p_nfc), "--format", "json")
        rc_nfd, out_nfd, _ = run_cli("check", str(p_nfd), "--format", "json")
        assert rc_nfc == rc_nfd

        data_nfc = json.loads(out_nfc)
        data_nfd = json.loads(out_nfd)
        assert data_nfc["stats"] == data_nfd["stats"]
        norm_nfc = [(f["line"], f["level"], f["code"], f["req_id"]) for f in data_nfc["findings"]]
        norm_nfd = [(f["line"], f["level"], f["code"], f["req_id"]) for f in data_nfd["findings"]]
        assert norm_nfc == norm_nfd


def _assert_duplicate_id_invariant(req_ids: list[str]) -> None:
    rows = [
        req_lint.RequirementRow(
            file="dup.md",
            line=idx + 3,
            req_id=rid,
            kind=rid.split("-", 1)[0],
            priority="P0",
            declared_ears="Ubiquitous",
            inferred_ears="Ubiquitous",
            statement="시스템은 항상 10ms 이내로 입력을 반드시 검증해야 한다.",
            goal_id=None,
            verify_ref=f"TEST-{idx + 1:03d}",
        )
        for idx, rid in enumerate(req_ids)
    ]
    findings = req_lint.lint_requirements(rows, set())
    r000 = [f for f in findings if f.code == "R000"]
    expected_dups = len(req_ids) - len(set(req_ids))
    assert len(r000) == expected_dups

    first_line: dict[str, int] = {}
    for row in rows:
        first_line.setdefault(row.req_id, row.line)
    for finding in r000:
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
            line=i + 5,
            req_id=rid,
            kind="FR",
            priority="P0",
            declared_ears="Ubiquitous",
            inferred_ears="Ubiquitous",
            statement="시스템은 항상 입력을 반드시 검증해야 한다.",
            goal_id=primary_goal,
            verify_ref=f"TEST-{i + 1:03d}",
        )
        for i, rid in enumerate(srs_ids)
    ]
    rtm_rows = [
        req_lint.TraceRow(
            file="rtm.md",
            line=i + 3,
            req_id=rid,
            priority="P0",
            goal_id=gid,
            verify_ref=vref,
        )
        for i, (rid, gid, vref) in enumerate(rtm_specs)
    ]
    findings = req_lint._check_traceability(srs_rows, goal_set, rtm_rows, Path("rtm.md"))

    srs_id_set = set(srs_ids)
    rtm_id_set = {rid for rid, _, _ in rtm_specs}

    orphan_ids = {f.req_id for f in findings if "고아 요구사항" in f.message}
    dangling_ids = {f.req_id for f in findings if "허상 요구사항" in f.message}
    assert orphan_ids == (srs_id_set - rtm_id_set)
    assert dangling_ids == (rtm_id_set - srs_id_set)

    # 완전 매칭 시 추적 오류 0건
    perfect_rtm = [
        req_lint.TraceRow(
            file="rtm.md",
            line=i + 3,
            req_id=rid,
            priority="P0",
            goal_id=primary_goal,
            verify_ref=f"TEST-{i + 1:03d}",
        )
        for i, rid in enumerate(dict.fromkeys(srs_ids))
    ]
    assert req_lint._check_traceability(srs_rows, goal_set, perfect_rtm, Path("rtm.md")) == []


def _assert_stats_conservation(rows_data: list[tuple[str, str, str | None, str]]) -> None:
    rows = [
        req_lint.RequirementRow(
            file="s.md",
            line=i + 1,
            req_id=f"{kind}-{i + 1:03d}",
            kind=kind,
            priority=prio,
            declared_ears=decl_ears,
            inferred_ears=inf_ears,
            statement="시스템은 항상 검증해야 한다.",
            goal_id=None,
            verify_ref="TEST-001",
        )
        for i, (kind, prio, decl_ears, inf_ears) in enumerate(rows_data)
    ]
    s1 = req_lint.build_stats(rows)
    s2 = req_lint.build_stats(rows)
    assert s1 == s2
    total = s1["total_requirements"]
    assert total == len(rows)
    assert sum(s1["by_priority"].values()) == total
    assert sum(s1["by_kind"].values()) == total
    assert sum(s1["by_ears"].values()) == total
    assert 0.0 <= s1["p0_ratio_percent"] <= 100.0


# ---------------------------------------------------------------------------
# 회귀 테스트 스위트 (경계 조건·버그 고정·실제 CLI 2회 실행 멱등성·비변이성)
# ---------------------------------------------------------------------------


class ReqLintRegressionTests(unittest.TestCase):
    def test_01_cli_subprocess_idempotent_and_non_mutating_on_templates(self) -> None:
        srs = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        srs_hash_before = sha256_file(srs)
        rtm_hash_before = sha256_file(rtm)

        cmd = [sys.executable, str(SCRIPT_PATH), "check", str(srs), "--require-trace", str(rtm), "--strict"]
        p1 = subprocess.run(cmd, capture_output=True, text=True, check=False)
        p2 = subprocess.run(cmd, capture_output=True, text=True, check=False)

        self.assertEqual(p1.returncode, 0, msg=p1.stdout + p1.stderr)
        self.assertEqual(p1.returncode, p2.returncode)
        self.assertEqual(p1.stdout, p2.stdout)
        self.assertEqual(p1.stderr, p2.stderr)
        self.assertEqual(sha256_file(srs), srs_hash_before)
        self.assertEqual(sha256_file(rtm), rtm_hash_before)

    def test_02_directory_scan_excludes_bak_files_and_bak_dirs_and_symlinks(self) -> None:
        valid_srs = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            srs = root / "srs.md"
            srs.write_text(valid_srs, encoding="utf-8")

            # 격리된 *.bak 파일(잘못된 바이트 포함) 및 *.bak 디렉터리 내부 .md
            bak_file = root / "srs.md.bak"
            bak_file.write_bytes(b"\xff\xfe| FR-001 | P9 | \x80 |")
            bak_dir = root / "archive.bak"
            bak_dir.mkdir()
            (bak_dir / "dup.md").write_text(valid_srs, encoding="utf-8")

            # *.bak를 가리키는 심볼릭 링크
            bak_link = root / "link.md"
            bak_link.symlink_to(bak_file)

            # 디렉터리 스캔: srs.md만 읽고 *.bak·심볼릭 링크는 모두 무시해야 함
            rc1, out1, err1 = run_cli("check", str(root), "--strict", "--format", "json")
            rc2, out2, err2 = run_cli("check", str(root), "--strict", "--format", "json")
            self.assertEqual((rc1, out1, err1), (rc2, out2, err2))
            self.assertEqual(rc1, 0, msg=out1 + err1)
            payload = json.loads(out1)
            self.assertEqual(payload["stats"]["total_requirements"], 1)

            # 명시적 글롭 확장처럼 srs.md + srs.md.bak를 함께 넘겨도 *.bak는 무시
            rc_glob, out_glob, err_glob = run_cli("check", str(srs), str(bak_file), "--strict")
            self.assertEqual(rc_glob, 0, msg=out_glob + err_glob)

            # *.bak만 단독 전달 시 읽지 않고 0건 종료 코드 2
            rc_only_bak, _, err_only_bak = run_cli("check", str(bak_file))
            self.assertEqual(rc_only_bak, 2)
            self.assertIn("0건", err_only_bak)

            # --require-trace에 *.bak 전달 시 거부(exit 2)
            rc_bak_rtm, _, err_bak_rtm = run_cli("check", str(srs), "--require-trace", str(bak_file))
            self.assertEqual(rc_bak_rtm, 2)
            self.assertIn(".bak", err_bak_rtm)

    def test_03_duplicate_path_args_and_rtm_inside_scanned_dir(self) -> None:
        srs = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm = REPO_ROOT / "templates" / "rtm-traceability-template.md"

        # 동일 파일 중복 인자 전달 시 자기 중복 R000 오탐 없음 & stats 중복 집계 없음
        rc_dup, out_dup, err_dup = run_cli("check", str(srs), str(srs), "--strict")
        self.assertEqual(rc_dup, 0, msg=out_dup + err_dup)
        rc_st, out_st, _ = run_cli("stats", str(srs), str(srs), "--format", "json")
        self.assertEqual(rc_st, 0)
        self.assertEqual(json.loads(out_st)["total_requirements"], 11)

        # 디렉터리 스캔 시 --require-trace로 지정한 RTM 파일이 SRS 목록에서 자동 제외됨
        rc_dir, out_dir, err_dir = run_cli(
            "check", str(REPO_ROOT / "templates"), "--require-trace", str(rtm), "--strict"
        )
        self.assertEqual(rc_dir, 0, msg=out_dir + err_dir)

    def test_04_split_pipe_row_backslash_and_unclosed_boundaries(self) -> None:
        # 짝수 역슬래시 뒤 파이프는 구분자
        self.assertEqual(req_lint.split_pipe_row(r"| `FR-001` | 경로 \\| `TEST-001` |"), ["`FR-001`", r"경로 \\", "`TEST-001`"])
        # 홀수 역슬래시로 끝나는 미완성 행은 표 행이 아님
        self.assertIsNone(req_lint.split_pipe_row(r"| `FR-001` | `P0` | stmt \|"))
        # 단독 파이프·빈 행 경계
        self.assertIsNone(req_lint.split_pipe_row("|"))
        self.assertEqual(req_lint.split_pipe_row("||"), [""])

    def test_05_commonmark_fences_tilde_nested_and_inline_backticks(self) -> None:
        md = (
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
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            reqs, _ = req_lint.parse_srs_file(p)
            self.assertEqual([r.req_id for r in reqs], ["FR-001", "FR-002"])
            rc, out, err = run_cli("check", str(p), "--strict")
            self.assertEqual(rc, 0, msg=out + err)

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
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(srs_no_verify, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p), "--format", "json")
            self.assertEqual(rc, 1)
            findings = json.loads(out)["findings"]
            codes_by_id: dict[str, set[str]] = {}
            for f in findings:
                codes_by_id.setdefault(f["req_id"], set()).add(f["code"])
            self.assertIn("R007", codes_by_id["FR-001"])
            self.assertIn("R008", codes_by_id["FR-001"])
            self.assertIn("R007", codes_by_id["FR-002"])
            self.assertIn("R008", codes_by_id["FR-002"])

        # 2) RTM 열 순서 변경(Goal ID가 1번 열) + Verify 열 누락 RTM 탐지
        srs_ok = (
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
        with tempfile.TemporaryDirectory() as td:
            srs_p = Path(td) / "srs.md"
            rtm_ok_p = Path(td) / "rtm-ok.md"
            rtm_bad_p = Path(td) / "rtm-bad.md"
            srs_p.write_text(srs_ok, encoding="utf-8")
            rtm_ok_p.write_text(rtm_reordered, encoding="utf-8")
            rtm_bad_p.write_text(rtm_no_verify, encoding="utf-8")

            rc_ok, out_ok, _ = run_cli("check", str(srs_p), "--require-trace", str(rtm_ok_p), "--strict")
            self.assertEqual(rc_ok, 0, msg=out_ok)

            rc_bad, out_bad, _ = run_cli("check", str(srs_p), "--require-trace", str(rtm_bad_p))
            self.assertEqual(rc_bad, 1)
            self.assertIn("전방 추적 실패", out_bad)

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
        md = (
            "| ID | 우선순위 | 진술 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `DOM-001` | `P0` | 운영체제 시계는 단조 증가한다. | `TEST-001` |\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dom.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p), "--strict")
            self.assertEqual(rc, 0, msg=out)

    def test_08_unicode_paths_bom_crlf_line_separator_nfd_and_multiline_br(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nested = Path(td) / "요구사항 명세 01" / "서브 폴더"
            nested.mkdir(parents=True)
            srs_p = nested / "srs 명세.md"
            rtm_p = nested / "rtm 추적표.md"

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
            srs_p.write_bytes(b"\xef\xbb\xbf" + unicodedata.normalize("NFD", raw_srs).encode("utf-8"))
            rtm_p.write_bytes(b"\xef\xbb\xbf" + unicodedata.normalize("NFD", raw_rtm).encode("utf-8"))

            rc1, out1, err1 = run_cli("check", str(srs_p), "--require-trace", str(rtm_p), "--strict")
            rc2, out2, err2 = run_cli("check", str(srs_p), "--require-trace", str(rtm_p), "--strict")
            self.assertEqual((rc1, out1, err1), (rc2, out2, err2))
            self.assertEqual(rc1, 0, msg=out1 + err1)

            # <br>가 포함된 복합문·모호어 탐지 확인
            self.assertTrue(req_lint.COMPOUND_KO_RE.search(req_lint._normalize_for_match("저장해야 하며<br>전송해야 한다.")))
            self.assertTrue(req_lint.COMPOUND_EN_RE.search(req_lint._normalize_for_match("SHALL log\nand\nSHALL alert.")))
            self.assertIn("가급적/최대한/가능한 한", req_lint.find_weasel_words("가능한<br>한 유지해야 한다."))
            # 다중 백틱 스팬 보존
            self.assertEqual(req_lint.strip_ticks("`TEST-001`, `TEST-002`"), "`TEST-001`, `TEST-002`")
            self.assertEqual(req_lint.strip_ticks("`**FR-001**`"), "FR-001")

    def test_09_cross_file_duplicates_empty_rtm_broken_rows_and_error_exits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = root / "a.md"
            f2 = root / "b.md"
            rtm_empty = root / "empty-rtm.md"
            rtm_dup = root / "dup-rtm.md"
            bin_file = root / "broken.md"

            f1.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n"
                "| `FR-002` |\n",
                encoding="utf-8",
            )
            f2.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P1` | 시스템은 항상 로그를 반드시 기록해야 한다. | `TEST-002` |\n",
                encoding="utf-8",
            )
            rtm_empty.write_text("# 빈 RTM\n", encoding="utf-8")
            rtm_dup.write_text(
                "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n"
                "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n",
                encoding="utf-8",
            )
            bin_file.write_bytes(b"\x80\x81\x82\xff")

            # 교차 파일 중복 R000 + 잘린 행 R001 + 빈 RTM 고아 R008(선행 정의 a.md:3 참조)
            rc, out, _ = run_cli("check", str(f1), str(f2), "--require-trace", str(rtm_empty), "--format", "json")
            self.assertEqual(rc, 1)
            findings = json.loads(out)["findings"]
            self.assertTrue(any(f["code"] == "R000" and str(f1) in f["message"] for f in findings))
            self.assertTrue(any(f["code"] == "R001" and f["req_id"] == "FR-002" for f in findings))
            orphans_fr001 = [f for f in findings if f["code"] == "R008" and f["req_id"] == "FR-001"]
            self.assertEqual(len(orphans_fr001), 1)
            self.assertEqual(orphans_fr001[0]["file"], str(f1))
            self.assertEqual(orphans_fr001[0]["line"], 3)

            # RTM 내부 중복 행 R008
            rc_rdup, out_rdup, _ = run_cli("check", str(f1), "--require-trace", str(rtm_dup))
            self.assertEqual(rc_rdup, 1)
            self.assertIn("중복된 요구사항 추적 행", out_rdup)

            # 비-UTF-8 파일(SRS/RTM) 및 잘못된 CLI 인자 -> exit 2
            self.assertEqual(run_cli("check", str(bin_file))[0], 2)
            self.assertEqual(run_cli("check", str(f1), "--require-trace", str(bin_file))[0], 2)
            self.assertEqual(run_cli("check", str(f1), "--require-trace", str(root))[0], 2)
            self.assertEqual(run_cli()[0], 2)
            self.assertEqual(run_cli("check", "--unknown-flag")[0], 2)
            self.assertEqual(run_cli("--help")[0], 0)

    def test_10_nfr_tracked_tbd_does_not_bypass_r005(self) -> None:
        md = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `NFR-001` | `P0` | 시스템은 항상 지연 시간 상한 TBD(Q-12)를 반드시 준수해야 한다. | `TEST-001` |\n"
            "| `NFR-002` | `P1` | 시스템은 항상 50ms 이내(세부 TBD(Q-13))로 반드시 응답해야 한다. | `TEST-002` |\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nfr-tbd.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p), "--format", "json")
            self.assertEqual(rc, 1)
            findings = json.loads(out)["findings"]
            self.assertEqual([(f["req_id"], f["code"]) for f in findings], [("NFR-001", "R005")])


# ---------------------------------------------------------------------------
# 프로퍼티 기반 테스트 스위트 (Hypothesis 활성 시 @given, 미설치 시 시드 고정 120회 폴백)
# ---------------------------------------------------------------------------


if HAS_HYPOTHESIS:
    _HYP_SETTINGS = settings(max_examples=100, deadline=None, database=None)

    _REQ_KINDS = st.sampled_from(["FR", "NFR", "ASM", "DOM"])
    _PRIORITIES = st.sampled_from(["P0", "P1", "P2", "P9", ""])
    _EARS_KINDS = st.sampled_from(
        ["Ubiquitous", "Event-Driven", "State-Driven", "Unwanted-Behavior", "Optional", "Complex", "Unstructured"]
    )
    _WEASEL_CHOICES = st.sampled_from(
        [None, "TBD(Q-12)", "적절히", "빠르게", "유연하게", "및/또는", "and/or", "fast", "TBD", "TODO", "etc."]
    )
    _METRIC_MODES = st.sampled_from(["number", "unmeasurable", "none"])
    _VERIFY_CHOICES = st.sampled_from(["TEST-001", "TEST-099", "-", "", "N/A", "미정"])

    _MD_LINE_STRATEGY = st.one_of(
        st.text(alphabet="가나다라항상만약때동안적절히빠르게MUSTSHALL| `*~-\t\u2028", max_size=40),
        st.sampled_from(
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
        @given(st.text(alphabet="`* abcFR-001한글,\t", max_size=32))
        def test_pbt_01_strip_ticks_idempotency(self, raw: str) -> None:
            _assert_strip_ticks_invariants(raw)

        @_HYP_SETTINGS
        @given(
            st.lists(st.text(alphabet="abc123가나다| -`()", max_size=18), min_size=1, max_size=6),
            st.text(alphabet="abc| \\`-\t가나다", max_size=40),
        )
        def test_pbt_02_split_pipe_row_safety_and_roundtrip(self, cells: list[str], noise_line: str) -> None:
            _assert_split_pipe_row_safety_and_roundtrip(cells, noise_line)

        @_HYP_SETTINGS
        @given(st.lists(_MD_LINE_STRATEGY, min_size=0, max_size=16).map(lambda xs: "\n".join(xs)))
        def test_pbt_03_arbitrary_markdown_idempotency_and_non_mutation(self, md_text: str) -> None:
            _assert_arbitrary_markdown_idempotency_and_non_mutation(md_text)

        @_HYP_SETTINGS
        @given(
            kind=_REQ_KINDS,
            priority=_PRIORITIES,
            ears_kind=_EARS_KINDS,
            include_modal=st.booleans(),
            weasel_token=_WEASEL_CHOICES,
            metric_mode=_METRIC_MODES,
            verify_ref=_VERIFY_CHOICES,
            strict=st.booleans(),
        )
        def test_pbt_04_rule_invariants(
            self,
            kind: str,
            priority: str,
            ears_kind: str,
            include_modal: bool,
            weasel_token: str | None,
            metric_mode: str,
            verify_ref: str,
            strict: bool,
        ) -> None:
            _assert_rule_invariants(kind, priority, ears_kind, include_modal, weasel_token, metric_mode, verify_ref, strict)

        @_HYP_SETTINGS
        @given(
            st.lists(
                st.tuples(
                    st.sampled_from(["FR-001", "FR-002", "NFR-001", "ASM-001"]),
                    st.sampled_from(["P0", "P1", "P2", "P9"]),
                    st.sampled_from(
                        [
                            "시스템은 항상 50ms 이내로 입력을 반드시 검증해야 한다.",
                            "요청이 입력될 때 시스템은 적절히 빠르게 응답한다.",
                            "계측기가 없을 때 시스템은 측정 불가 사유를 반드시 기록해야 한다.",
                            "만약 오류가 발생하면 시스템은 종료해야 하며 알림을 전송해야 한다.",
                        ]
                    ),
                    st.sampled_from(["TEST-001", "-"]),
                ),
                min_size=1,
                max_size=6,
            )
        )
        def test_pbt_05_nfc_nfd_unicode_equivalence(self, rows_spec: list[tuple[str, str, str, str]]) -> None:
            _assert_nfc_nfd_equivalence(rows_spec)

        @_HYP_SETTINGS
        @given(
            st.lists(
                st.sampled_from(["FR-001", "FR-002", "FR-003", "NFR-001", "ASM-001", "DOM-001"]),
                min_size=1,
                max_size=15,
            )
        )
        def test_pbt_06_duplicate_id_counting_invariant(self, req_ids: list[str]) -> None:
            _assert_duplicate_id_invariant(req_ids)

        @_HYP_SETTINGS
        @given(
            defined_goals=st.lists(st.sampled_from(["G-001", "G-002", "G-001.1"]), min_size=1, max_size=3, unique=True),
            srs_ids=st.lists(st.sampled_from(["FR-001", "FR-002", "FR-003", "FR-004"]), min_size=1, max_size=6),
            rtm_specs=st.lists(
                st.tuples(
                    st.sampled_from(["FR-001", "FR-002", "FR-003", "FR-004", "FR-999"]),
                    st.sampled_from(["G-001", "G-002", "G-999", "-"]),
                    st.sampled_from(["TEST-001", "-"]),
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
            st.lists(
                st.tuples(
                    _REQ_KINDS,
                    _PRIORITIES,
                    st.sampled_from([None, "Ubiquitous", "Event-Driven", "Custom"]),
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
            cell_alpha = "abc123가나다| -`()"
            noise_alpha = "abc| \\`-\t가나다"
            for _ in range(FALLBACK_ITERATIONS):
                cells = [
                    "".join(rng.choice(cell_alpha) for _ in range(rng.randint(0, 14)))
                    for _ in range(rng.randint(1, 6))
                ]
                noise = "".join(rng.choice(noise_alpha) for _ in range(rng.randint(0, 35)))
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
            alpha = "가나다라항상만약때동안적절히빠르게MUSTSHALL| `*~-\t\u2028"
            for _ in range(FALLBACK_ITERATIONS):
                lines = []
                for _ in range(rng.randint(0, 14)):
                    if rng.random() < 0.7:
                        lines.append(rng.choice(pool))
                    else:
                        lines.append("".join(rng.choice(alpha) for _ in range(rng.randint(0, 30))))
                _assert_arbitrary_markdown_idempotency_and_non_mutation("\n".join(lines))

        def test_pbt_04_rule_invariants(self) -> None:
            rng = self._rng(4)
            kinds = ["FR", "NFR", "ASM", "DOM"]
            prios = ["P0", "P1", "P2", "P9", ""]
            ears_list = [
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
                    kind=rng.choice(kinds),
                    priority=rng.choice(prios),
                    ears_kind=rng.choice(ears_list),
                    include_modal=rng.choice([True, False]),
                    weasel_token=rng.choice(weasels),
                    metric_mode=rng.choice(metrics),
                    verify_ref=rng.choice(verifies),
                    strict=rng.choice([True, False]),
                )

        def test_pbt_05_nfc_nfd_unicode_equivalence(self) -> None:
            rng = self._rng(5)
            ids = ["FR-001", "FR-002", "NFR-001", "ASM-001"]
            prios = ["P0", "P1", "P2", "P9"]
            stmts = [
                "시스템은 항상 50ms 이내로 입력을 반드시 검증해야 한다.",
                "요청이 입력될 때 시스템은 적절히 빠르게 응답한다.",
                "계측기가 없을 때 시스템은 측정 불가 사유를 반드시 기록해야 한다.",
                "만약 오류가 발생하면 시스템은 종료해야 하며 알림을 전송해야 한다.",
            ]
            verifies = ["TEST-001", "-"]
            for _ in range(FALLBACK_ITERATIONS):
                rows_spec = [
                    (rng.choice(ids), rng.choice(prios), rng.choice(stmts), rng.choice(verifies))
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
            ver_pool = ["TEST-001", "-"]
            for _ in range(FALLBACK_ITERATIONS):
                goals = rng.sample(goal_pool, rng.randint(1, len(goal_pool)))
                srs_ids = [rng.choice(srs_pool) for _ in range(rng.randint(1, 6))]
                rtm_specs = [
                    (rng.choice(rtm_id_pool), rng.choice(rtm_goal_pool), rng.choice(ver_pool))
                    for _ in range(rng.randint(0, 6))
                ]
                _assert_traceability_set_algebra(goals, srs_ids, rtm_specs)

        def test_pbt_08_stats_conservation_and_bounds(self) -> None:
            rng = self._rng(8)
            kinds = ["FR", "NFR", "ASM", "DOM"]
            prios = ["P0", "P1", "P2", "P9", ""]
            decl: list[str | None] = [None, "Ubiquitous", "Event-Driven", "Custom"]
            inf = [
                "Ubiquitous",
                "Event-Driven",
                "State-Driven",
                "Unwanted-Behavior",
                "Optional",
                "Complex",
                "Unstructured",
            ]
            for _ in range(FALLBACK_ITERATIONS):
                rows_data: list[Any] = [
                    (rng.choice(kinds), rng.choice(prios), rng.choice(decl), rng.choice(inf))
                    for _ in range(rng.randint(0, 20))
                ]
                _assert_stats_conservation(rows_data)


if __name__ == "__main__":
    unittest.main()

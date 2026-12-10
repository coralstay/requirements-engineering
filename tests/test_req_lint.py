#!/usr/bin/env python3
# ---
# title: test_req_lint
# description: req-lint.py의 EARS 분류·모호어 검출·정량 NFR·양방향 추적성(RTM) 및 CLI 종료 코드를 검증하는 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 요구사항 린터 자체가 모호어를 놓치거나 이스케이프된 파이프(`\|`)·코드 블록 예시에서 오탐을 내면 상류 명세 게이트로
#   쓸 수 없으므로 R000~R008 전 규칙과 종료 코드(0/1/2)를 결정론적으로 고정해야 한다.
# [동작] 준비: 임시 디렉터리에 정상/결함 SRS·RTM 마크다운 픽스처 생성 → 실행: req-lint.py의 main() 및 파서 함수 호출 →
#   단언: 규칙 코드(R000~R008), JSON 출력 스키마, 종료 코드(0/1/2), 저장소 내 표준 템플릿 통과 여부 검증
# [확인] 이 파일 자체 — 테스트 18개, 시스템 python3(3.9) unittest 및 pytest 모두 통과.
# [한계] 실제 외부 이슈 트래커 연동은 없으며 로컬 UTF-8 마크다운 파일 입력만 검증한다.

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "req-lint.py"

spec = importlib.util.spec_from_file_location("req_lint", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
req_lint = importlib.util.module_from_spec(spec)
sys.modules["req_lint"] = req_lint
spec.loader.exec_module(req_lint)


def run_cli(*args: str) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = req_lint.main(list(args))
    return rc, out_buf.getvalue(), err_buf.getvalue()


class ReqLintTests(unittest.TestCase):
    def test_01_bundled_templates_pass_strict_and_traceability(self) -> None:
        srs = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        rc, out, err = run_cli("check", str(srs), "--require-trace", str(rtm), "--strict")
        self.assertEqual(rc, 0, msg=out + err)
        self.assertIn("[PASS]", out)

    def test_02_escaped_pipe_in_table_cell_does_not_shift_columns(self) -> None:
        cells = req_lint.split_pipe_row(r"| `ASM-001` | `P0` | 파이프(`\|`) 구분자 표 | `TEST-001` |")
        self.assertEqual(cells, ["`ASM-001`", "`P0`", "파이프(`|`) 구분자 표", "`TEST-001`"])

    def test_03_fenced_code_block_rows_are_ignored(self) -> None:
        md = "\n".join(
            [
                "```markdown",
                "| FR-999 | P9 | 적절히 빠르게 동작한다 | - |",
                "```",
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P0` | 시스템은 항상 입력 길이를 반드시 검증해야 한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p), "--strict")
            self.assertEqual(rc, 0, msg=out)

    def test_04_r000_duplicate_id_detected(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |",
                "| `FR-001` | `P1` | 시스템은 항상 해시를 반드시 기록해야 한다. | `TEST-002` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p))
            self.assertEqual(rc, 1)
            self.assertIn("(R000)", out)

    def test_05_r001_invalid_priority_detected(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P3` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p))
            self.assertEqual(rc, 1)
            self.assertIn("(R001)", out)

    def test_06_r002_missing_modal_verb_detected(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P0` | 요청이 들어오면 시스템은 응답을 반환한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p))
            self.assertEqual(rc, 1)
            self.assertIn("(R002)", out)

    def test_07_r003_weasel_words_and_untracked_tbd_detected(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P0` | 요청할 때 시스템은 적절히 빠르게 응답해야 한다(상한 TBD). | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p))
            self.assertEqual(rc, 1)
            self.assertIn("(R003)", out)
            self.assertIn("TBD", out)

    def test_08_tracked_tbd_with_question_id_is_allowed(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P1` | 재시도 한도가 초과될 때 시스템은 최대 TBD(Q-11)회까지만 재시도해야 한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p), "--strict")
            self.assertEqual(rc, 0, msg=out)

    def test_09_r004_compound_statement_warns_and_fails_in_strict(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P0` | 입력할 때 시스템은 파일을 저장해야 하며 외부 알림을 전송해야 한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc_default, out_default, _ = run_cli("check", str(p))
            self.assertEqual(rc_default, 0)
            self.assertIn("(R004)", out_default)
            rc_strict, _, _ = run_cli("check", str(p), "--strict")
            self.assertEqual(rc_strict, 1)

    def test_10_r005_nfr_without_quantitative_metric_fails(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `NFR-001` | `P0` | 시스템은 항상 낮은 지연 시간을 반드시 유지해야 한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p))
            self.assertEqual(rc, 1)
            self.assertIn("(R005)", out)

    def test_11_r005_nfr_with_explicit_unmeasurable_reason_passes(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `NFR-001` | `P1` | 계측기가 없을 때 시스템은 추정치 대신 측정 불가 사유를 반드시 기록해야 한다. | `TEST-001` |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p), "--strict")
            self.assertEqual(rc, 0, msg=out)

    def test_12_ears_6_patterns_classification(self) -> None:
        self.assertEqual(req_lint.classify_ears("시스템은 항상 서명을 검증해야 한다."), "Ubiquitous")
        self.assertEqual(req_lint.classify_ears("요청이 입력될 때 시스템은 응답해야 한다."), "Event-Driven")
        self.assertEqual(req_lint.classify_ears("격리 상태인 동안 시스템은 네트워크를 차단해야 한다."), "State-Driven")
        self.assertEqual(req_lint.classify_ears("만약 체크섬이 틀리면 시스템은 종료해야 한다."), "Unwanted-Behavior")
        self.assertEqual(req_lint.classify_ears("JSON 플래그가 활성화된 경우 시스템은 JSON을 출력해야 한다."), "Optional")
        self.assertEqual(req_lint.classify_ears("대기 상태인 동안 시그널이 발생할 때 시스템은 회수해야 한다."), "Complex")

    def test_13_r007_missing_verify_on_p0_fails_but_p2_allows_placeholder(self) -> None:
        md = "\n".join(
            [
                "| ID | 우선순위 | 요구사항 명세 | 검증 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P2` | 테마가 활성화된 경우 시스템은 색상을 표시할 수 있다. | - |",
                "| `FR-002` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | - |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srs.md"
            p.write_text(md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(p))
            self.assertEqual(rc, 1)
            self.assertIn("[FR-002]", out)
            self.assertIn("(R007)", out)
            self.assertNotIn("[FR-001]", out)

    def test_14_r008_bidirectional_traceability_detects_orphan_and_dangling(self) -> None:
        srs_md = "\n".join(
            [
                "| Goal ID | 상위 목표 |",
                "| --- | --- |",
                "| `G-001` | 무결성 보장 |",
                "",
                "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |",
                "| --- | --- | --- | --- | --- |",
                "| `FR-001` | `P0` | 시스템은 항상 해시를 반드시 검사해야 한다. | `G-001` | `TEST-001` |",
                "| `FR-002` | `P1` | 시스템은 항상 로그를 반드시 남겨야 한다. | `G-001` | `TEST-002` |",
            ]
        )
        rtm_md = "\n".join(
            [
                "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |",
                "| --- | --- | --- | --- |",
                "| `FR-001` | `P0` | `G-001` | `TEST-001` |",
                "| `FR-999` | `P1` | `G-999` | - |",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            srs_p = Path(td) / "srs.md"
            rtm_p = Path(td) / "rtm.md"
            srs_p.write_text(srs_md, encoding="utf-8")
            rtm_p.write_text(rtm_md, encoding="utf-8")
            rc, out, _ = run_cli("check", str(srs_p), "--require-trace", str(rtm_p))
            self.assertEqual(rc, 1)
            self.assertIn("고아 요구사항", out)
            self.assertIn("허상 요구사항", out)

    def test_15_stats_json_output_schema(self) -> None:
        srs = REPO_ROOT / "templates" / "srs-ears-template.md"
        rc, out, _ = run_cli("stats", str(srs), "--format", "json")
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["total_requirements"], 11)
        self.assertEqual(data["by_priority"]["P0"], 5)
        self.assertEqual(data["by_priority"]["P1"], 5)
        self.assertEqual(data["by_priority"]["P2"], 1)

    def test_16_check_json_output_schema(self) -> None:
        srs = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        rc, out, _ = run_cli("check", str(srs), "--require-trace", str(rtm), "--format", "json")
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["findings"], [])

    def test_17_missing_file_returns_exit_2(self) -> None:
        rc, _, err = run_cli("check", "/nonexistent/path/srs.md")
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)

    def test_18_markdown_without_requirements_returns_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "empty.md"
            p.write_text("# 빈 문서\n\n일반 텍스트입니다.\n", encoding="utf-8")
            rc, _, err = run_cli("check", str(p))
            self.assertEqual(rc, 2)
            self.assertIn("0건", err)


if __name__ == "__main__":
    unittest.main()

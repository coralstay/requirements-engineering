# ---
# title: test_round5_security_regressions
# description: Round 5 독립 검증 보고 9건(경로 탈출·상위 심링크 `.bak`·서로게이트 JSON·ANSI 주입·Trojan Source·이중 백틱·O(n^2) DoS·Fail-Open 스캔·APFS/하드링크 정체성) 회귀 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Round 5 보안·정확성 감사에서 디렉터리 심링크 루트 탈출 및 `.git` 우회(CWE-22/59/367), 상위 디렉터리 심링크 `.bak` 체인 및
#   Linux `/proc/self/fd` 삭제 fd fail-open(CWE-59/367), 비-UTF-8 인자 `UnicodeEncodeError` 크래시(RFC 8259/CWE-755),
#   비신뢰 셀·파일명 원시 ANSI CSI/OSC-52 주입(CWE-117/150), 비가시 ID 무음 증발 및 `U+00AD`/`U+061C`/ANSI 모호어 우회(CVE-2021-42574),
#   CommonMark §6.1 이중 백틱 패리티 반전(CWE-185), HTML 주석 O(n^2) DoS(CWE-407/1333), 디렉터리 스캔 깨진 심링크/FIFO/빈 경로
#   fail-open(CWE-755/20), APFS 대소문자·하드링크 정체성 우회(CWE-178/59) 9건이 발견되었다.
#   OWASP ASVS v5.0, MITRE CWE-20/22/59/117/150/178/185/367/407/755/1333, NIST SP 800-218 SSDF(PW.5), RFC 8259 §8.1, RFC 3629 §4,
#   CVE-2021-42574, CommonMark 0.31.2 §6.1, *굳코드 배드코드*, *실용주의 프로그래머*, *데이터 중심 어플리케이션 설계*에 근거해
#   9건 전체의 회귀 방지 테스트를 고정한다.
# [동작] 격리된 임시 디렉터리와 서브프로세스·어댑터·파서·렌더러 직접 호출로 9건 결함의 재현 시나리오와 경계 조건을 검증한다.
# [확인] `python3 -B -m unittest`, `/usr/bin/python3 -B -m unittest`, `pytest -p no:cacheprovider`,
#   `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] 대소문자 비구분 파일시스템 전용 검증은 대소문자 비구분 볼륨(macOS APFS 등)에서만 활성화되며 하드링크 검증은 모든 POSIX에서 실행된다.

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from reqlint import (
    JsonReportRenderer,
    MarkdownTableScanner,
    SafeLocalFileSystem,
    SourceDocument,
    TextReportRenderer,
    find_weasel_words,
    has_compound_obligation,
    has_modal_verb,
    is_quarantined_backup_path,
)
from reqlint.domain.text import mask_inline_code_spans
from reqlint.ports import DocumentReadError, NonRegularFileError, QuarantinedBackupError
from tests._cli_test_helpers import SCRIPT_PATH, run_cli

_VALID_SRS = (
    "| Goal ID | 상위 목표 |\n"
    "| --- | --- |\n"
    "| `G-001` | 무결성 |\n\n"
    "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
    "| --- | --- | --- | --- | --- |\n"
    "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
)
_VALID_RTM = (
    "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n"
    "| --- | --- | --- | --- |\n"
    "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n"
)


def _run_subprocess_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1", "TERM": "dumb"}
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT_PATH), *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class TestRound5FilesystemSecurityRegressions(unittest.TestCase):
    def test_f1_directory_scan_blocks_root_escape_and_excluded_dir_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            outside = root / "outside"
            outside.mkdir()
            secret_file = outside / "secret_ext.md"
            secret_file.write_text("| `FR-901` | `LEAKED_SECRET_VALUE` | body |\n", encoding="utf-8")
            binary_file = outside / "privkey.bin"
            binary_file.write_bytes(b"\x00\x01\x02\x03\x04\x05\xff\xfe")

            proj = root / "proj"
            docs = proj / "docs"
            git_dir = proj / ".git"
            docs.mkdir(parents=True)
            git_dir.mkdir(parents=True)
            (git_dir / "internal.md").write_text("| `FR-902` | `LEAKED_GIT_SECRET` | body |\n", encoding="utf-8")
            (docs / "link_outside.md").symlink_to(secret_file)

            exit_code, stdout_text, _ = run_cli("check", str(docs), "--format", "json")
            self.assertEqual(exit_code, 2)
            self.assertNotIn("LEAKED_SECRET_VALUE", stdout_text)
            self.assertFalse(json.loads(stdout_text)["ok"])

            (docs / "link_outside.md").unlink()
            (docs / "link_git.md").symlink_to(git_dir / "internal.md")
            git_exit, git_stdout, _ = run_cli("check", str(proj), "--format", "json")
            self.assertEqual(git_exit, 2)
            self.assertNotIn("LEAKED_GIT_SECRET", git_stdout)

            proj2 = root / "proj2"
            proj2.mkdir()
            (proj2 / "probe.md").symlink_to(binary_file)
            bin_exit, bin_stdout, _ = run_cli("check", str(proj2), "--format", "json")
            self.assertEqual(bin_exit, 2)
            self.assertNotIn("UTF-8", bin_stdout)

            fs = SafeLocalFileSystem()
            escaped_fd = os.open(str(secret_file), os.O_RDONLY)
            with self.assertRaises(DocumentReadError):
                fs._read_from_open_descriptor(escaped_fd, docs / "toctou.md", allowed_root=docs.resolve())
            with self.assertRaises(OSError):
                os.fstat(escaped_fd)

    def test_f2_ancestor_dir_bak_symlink_chains_and_deleted_fd_blocked(self) -> None:
        self.assertTrue(is_quarantined_backup_path(Path("/tmp/secret.md.bak (deleted)")))
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            real_dir = root / "a1_real"
            (real_dir / "sub").mkdir(parents=True)
            (real_dir / "srs.md").write_text(_VALID_SRS, encoding="utf-8")
            (real_dir / "sub" / "srs2.md").write_text(_VALID_SRS, encoding="utf-8")
            (real_dir / "rtm.md").write_text(_VALID_RTM, encoding="utf-8")
            (root / "mid.bak").symlink_to(real_dir)
            (root / "alias_dir").symlink_to(root / "mid.bak")

            secret_bak = root / "secret.bak"
            secret_bak.mkdir()
            (secret_bak / "escape.md").symlink_to(real_dir / "srs.md")
            (root / "alias_to_bak").symlink_to(secret_bak)

            blocked_paths = (
                root / "alias_dir" / "srs.md",
                root / "alias_dir" / "sub",
                root / "alias_to_bak" / "escape.md",
                root / "alias_to_bak" / ".." / "a1_real" / "srs.md",
            )
            fs = SafeLocalFileSystem()
            for blocked in blocked_paths:
                self.assertEqual(fs.collect_markdown_files([str(blocked)]), [], msg=str(blocked))
                with self.assertRaises(QuarantinedBackupError, msg=str(blocked)):
                    fs.read_document(blocked)

            rtm_code, _, rtm_stderr = run_cli(
                "check", str(real_dir / "srs.md"), "--require-trace", str(root / "alias_dir" / "rtm.md")
            )
            self.assertEqual(rtm_code, 2)
            self.assertIn(".bak", rtm_stderr)

            excessive_chain = root / "hop_0.md"
            previous = root / "final_target.md"
            previous.write_text(_VALID_SRS, encoding="utf-8")
            for index in range(42, 0, -1):
                link_path = root / f"hop_{index}.md"
                link_path.symlink_to(previous)
                previous = link_path
            excessive_chain.symlink_to(previous)
            with self.assertRaises(DocumentReadError):
                fs.read_document(excessive_chain)

    def test_f8_fail_closed_directory_scan_and_empty_path_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            scan_dir = root / "failopen"
            scan_dir.mkdir()
            (scan_dir / "ok.md").write_text(_VALID_SRS, encoding="utf-8")
            broken_link = scan_dir / "broken.md"
            broken_link.symlink_to(scan_dir / "nonexistent.md")

            broken_code, broken_stdout, _ = run_cli("check", str(scan_dir), "--strict", "--format", "json")
            self.assertEqual(broken_code, 2)
            self.assertFalse(json.loads(broken_stdout)["ok"])
            broken_link.unlink()

            os.mkfifo(str(scan_dir / "fifo.md"))
            with self.assertRaises(NonRegularFileError):
                SafeLocalFileSystem().collect_markdown_files([str(scan_dir)])
            fifo_code, fifo_stdout, _ = run_cli("check", str(scan_dir), "--strict", "--format", "json")
            self.assertEqual(fifo_code, 2)
            self.assertFalse(json.loads(fifo_stdout)["ok"])

            cwd_dir = root / "cwd_test"
            cwd_dir.mkdir()
            (cwd_dir / "hidden.md").write_text(_VALID_SRS, encoding="utf-8")
            empty_proc = _run_subprocess_cli("check", "", "--format", "json", cwd=cwd_dir)
            self.assertEqual(empty_proc.returncode, 2)
            self.assertFalse(json.loads(empty_proc.stdout)["ok"])

            whitespace_code, _, _ = run_cli("check", "   ")
            self.assertEqual(whitespace_code, 2)

    def test_f9_hardlink_and_case_variant_identity_dedup_and_rtm_self_check(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            srs_path = root / "SRS.md"
            rtm_path = root / "RTM.md"
            srs_path.write_text(_VALID_SRS, encoding="utf-8")
            rtm_path.write_text(_VALID_RTM, encoding="utf-8")

            srs_hardlink = root / "srs_hl.md"
            rtm_hardlink = root / "rtm_hl.md"
            os.link(str(srs_path), str(srs_hardlink))
            os.link(str(rtm_path), str(rtm_hardlink))

            dedup_code, dedup_stdout, _ = run_cli("check", str(srs_path), str(srs_hardlink), "--format", "json")
            self.assertEqual(dedup_code, 0, msg=dedup_stdout)
            self.assertEqual(json.loads(dedup_stdout)["stats"]["total_requirements"], 1)

            self_hl_code, _, self_hl_stderr = run_cli("check", str(rtm_hardlink), "--require-trace", str(rtm_path))
            self.assertEqual(self_hl_code, 2)
            self.assertIn("동일", self_hl_stderr)

            dir_hl_code, dir_hl_stdout, _ = run_cli(
                "check", str(root), "--require-trace", str(rtm_hardlink), "--strict", "--format", "json"
            )
            self.assertEqual(dir_hl_code, 0, msg=dir_hl_stdout)
            self.assertEqual(json.loads(dir_hl_stdout)["stats"]["total_requirements"], 1)

            if (root / "srs.md").exists() and os.path.samefile(str(srs_path), str(root / "srs.md")):
                case_dedup, case_stdout, _ = run_cli("check", str(srs_path), str(root / "srs.md"), "--format", "json")
                self.assertEqual(case_dedup, 0, msg=case_stdout)
                case_self, _, case_stderr = run_cli("check", str(rtm_path), "--require-trace", str(root / "rtm.md"))
                self.assertEqual(case_self, 2)
                self.assertIn("동일", case_stderr)
                rtm_hardlink.unlink()
                srs_hardlink.unlink()
                case_dir_code, case_dir_stdout, _ = run_cli(
                    "check", str(root), "--require-trace", str(root / "rtm.md"), "--strict", "--format", "json"
                )
                self.assertEqual(case_dir_code, 0, msg=case_dir_stdout)
                self.assertEqual(json.loads(case_dir_stdout)["stats"]["total_requirements"], 1)


class TestRound5OutputEncodingAndParserRegressions(unittest.TestCase):
    def test_f3_non_utf8_cli_args_emit_valid_rfc8259_json_and_exit_2(self) -> None:
        completed = subprocess.run(
            [sys.executable.encode(), b"-B", str(SCRIPT_PATH).encode(), b"check", b"bad\xffname.md", b"--format", b"json"],
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertNotIn(b"Traceback", completed.stderr)
        self.assertNotIn(b"UnicodeEncodeError", completed.stderr)
        decoded_stdout = completed.stdout.decode("utf-8", errors="strict")
        payload = json.loads(decoded_stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["verdict"], "FAIL")
        self.assertIn("bad\\udcffname.md", payload["error"]["message"])

        rendered_error = JsonReportRenderer().render_error("err bad\udcff", error_path="p\udcff.md")
        assert rendered_error is not None
        rendered_error.encode("utf-8", errors="strict")
        self.assertEqual(json.loads(rendered_error)["error_path"], "p\\udcff.md")

    def test_f4_ansi_csi_and_osc52_injection_neutralized_in_stdout_and_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            spoof_file = root / "doc_\x1b[31mINJ\x1b[0m.md"
            spoof_file.write_text(
                "| ID | Priority | EARS | Statement | Verify |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| `FR-001` | `P9\x1b[2K\x1b[1G[PASS] fake\x1b[0m` | `Ubiquitous\x1b]52;c;ZXZpbA==\x07` "
                "| The system MUST validate. | `TEST-001` |\n",
                encoding="utf-8",
            )
            proc = _run_subprocess_cli("check", str(spoof_file))
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("\x1b", proc.stdout + proc.stderr)
            self.assertNotIn("\x07", proc.stdout + proc.stderr)
            self.assertIn("\\x1b", proc.stdout)

            stats_proc = _run_subprocess_cli("stats", str(spoof_file))
            self.assertEqual(stats_proc.returncode, 0)
            self.assertNotIn("\x1b", stats_proc.stdout + stats_proc.stderr)
            self.assertNotIn("\x07", stats_proc.stdout + stats_proc.stderr)

            missing_proc = _run_subprocess_cli("check", str(root / "missing_\x1b[31mRED\x1b[0m.md"))
            self.assertEqual(missing_proc.returncode, 2)
            self.assertNotIn("\x1b", missing_proc.stdout + missing_proc.stderr)
            self.assertIn("\\x1b", missing_proc.stderr)

            self.assertIsNone(TextReportRenderer().render_error("err\x1b[31m"))

    def test_f5_invisible_id_vanishing_trojan_source_soft_hyphen_and_header_r009(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            inv_srs = Path(temp_dir) / "inv_bypass.md"
            inv_srs.write_text(
                "| Goal ID | 상위 목표 |\n"
                "| --- | --- |\n"
                "| `G-001` | 정상 목표 |\n"
                "| `G-\u200b002` | 은닉 목표 |\n\n"
                "| ID | 우선순위\u202e | 요구사항 명세 | 상위 목표 | 검증 |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
                "| `FR-\u200b002` | `P9` | 적절히 빠르게 TODO 처리한다 | `G-001` | - |\n"
                "| `FR-003` | `P0` | 시스템은 항상 적\u00ad절히 빠르\u00ad게 T\u00adBD 와 적\u061c절히 반드시 검증해야 한다. "
                "| `G-001` | `TEST-003` |\n",
                encoding="utf-8",
            )
            exit_code, stdout_text, _ = run_cli("check", str(inv_srs), "--strict", "--format", "json")
            self.assertEqual(exit_code, 1)
            payload = json.loads(stdout_text)
            self.assertEqual(payload["stats"]["total_requirements"], 3)
            findings = payload["findings"]
            code_pairs = {(item["req_id"], item["code"]) for item in findings}
            self.assertIn(("DOC", "R009"), code_pairs)
            self.assertIn(("G-002", "R009"), code_pairs)
            for expected_code in ("R001", "R002", "R003", "R009"):
                self.assertIn(("FR-002", expected_code), code_pairs)
            self.assertIn(("FR-003", "R003"), code_pairs)
            self.assertIn(("FR-003", "R009"), code_pairs)

    def test_f5b_invisible_id_in_rtm_and_ansi_cgj_weasel_bypass_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            clean_srs = root / "clean_srs.md"
            clean_srs.write_text(_VALID_SRS, encoding="utf-8")
            inv_rtm = root / "inv_rtm.md"
            inv_rtm.write_text(
                _VALID_RTM + "| `FR-\u200b999` | `P0` | `G-001` | `TEST-999` |\n",
                encoding="utf-8",
            )
            rtm_code, rtm_stdout, _ = run_cli(
                "check", str(clean_srs), "--require-trace", str(inv_rtm), "--strict", "--format", "json"
            )
            self.assertEqual(rtm_code, 1)
            code_pairs = {(item["req_id"], item["code"]) for item in json.loads(rtm_stdout)["findings"]}
            self.assertIn(("FR-999", "R009"), code_pairs)
            self.assertIn(("FR-999", "R008"), code_pairs)

        self.assertTrue(find_weasel_words("T\x1b[0mBD"))
        self.assertTrue(find_weasel_words("적\u034f절히"))

    def test_f6_commonmark_double_backtick_code_span_parity_fixed(self) -> None:
        self.assertIn("적절히", mask_inline_code_spans("시스템은 ``a ` b`` 적절히 ``c ` d`` 검증해야 한다."))
        self.assertFalse(has_modal_verb("The system ``MUST ` a`` never validates anything."))
        self.assertTrue(has_compound_obligation("시스템은 ``a ` b`` 저장해야 하며 ``c ` d`` 전송해야 한다."))

        with tempfile.TemporaryDirectory() as temp_dir:
            bt_path = Path(temp_dir) / "bt_bypass.md"
            bt_path.write_text(
                "| ID | Priority | Statement | Verify |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 ``a ` b`` 적절히 빠르게 TODO TBD 처리해야 하며 ``c ` d`` 반드시 검증해야 한다. | `TEST-001` |\n"
                "| `FR-002` | `P0` | The system ``MUST ` a`` never validates anything. | `TEST-002` |\n",
                encoding="utf-8",
            )
            exit_code, stdout_text, _ = run_cli("check", str(bt_path), "--strict", "--format", "json")
            self.assertEqual(exit_code, 1)
            findings = json.loads(stdout_text)["findings"]
            fr001_codes = {f["code"] for f in findings if f["req_id"] == "FR-001"}
            fr002_codes = {f["code"] for f in findings if f["req_id"] == "FR-002"}
            self.assertTrue({"R003", "R004"}.issubset(fr001_codes), msg=str(fr001_codes))
            self.assertIn("R002", fr002_codes)

    def test_f7_html_comment_scanner_linear_time_under_unclosed_comment_flood(self) -> None:
        scanner = MarkdownTableScanner()
        payload = SourceDocument("dos.md", ("| `FR-001` | " + ("<!--" * 30000) + " |\n",))
        started = time.process_time()
        scan_result = scanner.scan(payload)
        elapsed_ms = (time.process_time() - started) * 1000.0
        self.assertEqual(len(scan_result.rows), 1)
        self.assertLess(elapsed_ms, 150.0, msg=f"HTML comment flood exceeded linear budget: {elapsed_ms:.1f}ms")


if __name__ == "__main__":
    unittest.main()

# ---
# title: test_fault_and_concurrency
# description: 장애 주입·시그널 카오스(FI-1~FI-8) 및 동시성·TOCTOU 레이스(CC-1~CC-3) 테스트 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 파이프 조기 종료(SIGPIPE · 버퍼 플러시 잔여 바이트 포함), SIGINT, 권한 거부, 디스크 EIO, 깨진 심링크·바이너리 입력,
#   닫힌 stdio fd(`1>&-`, `0<&-`, `2>&-`), 병렬 실행 결정론, `*.bak` 심링크 교체 TOCTOU(CWE-367)는 일반 단위 테스트로 검증되지 않는다.
#   POSIX.1-2024 §12.2, MITRE CWE-367, Python `signal` 문서(Note on SIGPIPE), ISO/IEC/IEEE 29119-4:2021,
#   ISTQB CTFL v4.0.1 §4.3.3, *Code Complete 2*(Ch.8 방어적 프로그래밍 · Ch.11 변수명), *레거시코드활용전략*(Michael Feathers)에
#   근거해 전담 스위트로 분리한다.
# [동작] `TestFaultInjectionAndSignalChaos`(FI-1~FI-8)와 `TestConcurrencyAndToctou`(CC-1~CC-3)를 실행한다.
# [확인] `/usr/bin/python3 -B -m unittest`, `python3 -B -m unittest`, `pytest -p no:cacheprovider`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] POSIX 전용 권한·SIGPIPE·닫힌 fd 테스트는 POSIX OS를 전제한다.

from __future__ import annotations

import concurrent.futures
import errno
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._cli_test_helpers import (
    REPO_ROOT,
    SCRIPT_PATH,
    run_app,
    run_cli,
    sha256_tree,
)

_SUBPROCESS_ENV_OVERRIDES = {"PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1"}

from reqlint import (
    CliApplication,
    SafeLocalFileSystem,
    SourceDocument,
    run_with_clean_sigpipe,
)
from reqlint.adapters import local_filesystem
from reqlint.ports import DocumentReadError, NonRegularFileError, QuarantinedBackupError


class _FailingEioReader:
    def read_document(self, path: Path) -> SourceDocument:
        raise DocumentReadError(f"I/O error ({path}): [Errno {errno.EIO}] Input/output error", source_path=str(path))


def _run_shell_cli(shell_command: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **_SUBPROCESS_ENV_OVERRIDES}
    return subprocess.run(["/bin/sh", "-c", shell_command], capture_output=True, text=True, env=env, check=False)


def _run_symlink_swap_loop(
    root: Path,
    valid_source_path: Path,
    secret_backup_path: Path,
    target_path: Path,
    stop_event: threading.Event,
) -> None:
    toggle = False
    valid_content = valid_source_path.read_text(encoding="utf-8")
    while not stop_event.is_set():
        swap_path = root / f"swap_{int(toggle)}"
        if swap_path.exists() or swap_path.is_symlink():
            swap_path.unlink()
        if toggle:
            swap_path.symlink_to(secret_backup_path)
        else:
            swap_path.write_text(valid_content, encoding="utf-8")
        os.replace(str(swap_path), str(target_path))
        toggle = not toggle


class TestFaultInjectionAndSignalChaos(unittest.TestCase):
    def test_fi1_sigpipe_early_close_produces_zero_stderr_and_exit_141(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            huge_srs_path = Path(temp_dir) / "huge.md"
            rows = ["| ID | 우선순위 | 요구사항 명세 | 검증 |", "| --- | --- | --- | --- |"]
            rows.extend(
                f"| `FR-{row_index:04d}` | `P0` | 시스템은 항상 항목을 처리한다. | `TEST-{row_index:04d}` |"
                for row_index in range(1, 2501)
            )
            huge_srs_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
            env = {**os.environ, **_SUBPROCESS_ENV_OVERRIDES}
            child_process = subprocess.Popen(
                [sys.executable, "-B", str(SCRIPT_PATH), "check", str(huge_srs_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            assert child_process.stdout is not None and child_process.stderr is not None
            _ = child_process.stdout.readline()
            child_process.stdout.close()
            stderr_bytes = child_process.stderr.read()
            child_process.stderr.close()
            exit_code = child_process.wait(timeout=5)
            self.assertEqual(stderr_bytes, b"", msg=f"unexpected stderr on SIGPIPE: {stderr_bytes!r}")
            self.assertEqual(exit_code, 141, msg=f"SIGPIPE must exit 141 (non-zero), got {exit_code}")

    def test_fi1b_sigpipe_buffered_streaming_flushes_cleanly_via_devnull(self) -> None:
        probe_script = (
            "import sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "from reqlint.cli.signals import run_with_clean_sigpipe\n"
            "def emit_buffered_lines():\n"
            "    payload = 'x' * 80\n"
            "    for index in range(10000):\n"
            "        print(f'line-{index:05d} {payload}')\n"
            "    return 0\n"
            "sys.exit(run_with_clean_sigpipe(emit_buffered_lines))\n"
        )
        env = {**os.environ, **_SUBPROCESS_ENV_OVERRIDES}
        child_process = subprocess.Popen(
            [sys.executable, "-B", "-c", probe_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert child_process.stdout is not None and child_process.stderr is not None
        _ = child_process.stdout.readline()
        child_process.stdout.close()
        stderr_bytes = child_process.stderr.read()
        child_process.stderr.close()
        exit_code = child_process.wait(timeout=5)
        self.assertEqual(stderr_bytes, b"", msg=f"buffered stdout leaked stderr on SIGPIPE: {stderr_bytes!r}")
        self.assertEqual(exit_code, 141, msg=f"buffered SIGPIPE must exit 141, got {exit_code}")

    def test_fi2_sigint_clean_exit_130(self) -> None:
        def raise_interrupt() -> int:
            raise KeyboardInterrupt

        self.assertEqual(run_with_clean_sigpipe(raise_interrupt), 130)

    def test_fi3_fi4_permission_and_eio_injection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "eio.md"
            srs_path.write_text("| `FR-001` | `P0` | 시스템은 항상 검증해야 한다. | `TEST-001` |\n", encoding="utf-8")

            app = CliApplication(document_reader=_FailingEioReader())
            eio_exit_code, stdout_text, stderr_text = run_app(app, "check", str(srs_path), "--format", "json")
            self.assertEqual(eio_exit_code, 2)
            self.assertIn("eio.md", stderr_text)
            self.assertFalse(json.loads(stdout_text)["ok"])

            if os.geteuid() != 0:
                os.chmod(str(srs_path), 0o000)
                try:
                    permission_exit_code, _, permission_stderr = run_cli("check", str(srs_path))
                    self.assertEqual(permission_exit_code, 2)
                    self.assertIn("eio.md", permission_stderr)
                finally:
                    os.chmod(str(srs_path), 0o600)

    def test_fi5_fi7_broken_symlink_binary_chaos_and_signal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            broken_link = root / "broken.md"
            broken_link.symlink_to(root / "does_not_exist.md")
            self.assertEqual(run_cli("check", str(broken_link))[0], 2)

            for file_name, payload in (
                ("utf16.md", "\ufeff한글".encode("utf-16-le")),
                ("trunc.md", b"\xe0\xa0"),
            ):
                corrupted_path = root / file_name
                corrupted_path.write_bytes(payload)
                exit_code, _, stderr_text = run_cli("check", str(corrupted_path))
                self.assertEqual(exit_code, 2)
                self.assertIn(file_name, stderr_text)

        def raise_ebadf() -> int:
            raise OSError(errno.EBADF, "Bad file descriptor")

        def raise_broken_pipe() -> int:
            raise BrokenPipeError(errno.EPIPE, "Broken pipe")

        def raise_epipe_oserror() -> int:
            raise OSError(errno.EPIPE, "Broken pipe")

        def raise_other_oserror() -> int:
            raise OSError(errno.EIO, "Disk I/O failure")

        self.assertEqual(run_with_clean_sigpipe(raise_ebadf), 2)
        self.assertEqual(run_with_clean_sigpipe(raise_broken_pipe), 141)
        self.assertEqual(run_with_clean_sigpipe(raise_epipe_oserror), 141)
        with self.assertRaises(OSError):
            run_with_clean_sigpipe(raise_other_oserror)

    def test_fi9_inprocess_closed_stdout_before_and_during_run(self) -> None:
        captured_stderr: list[str] = []

        class _StderrCapture:
            def write(self, chunk: str) -> int:
                captured_stderr.append(chunk)
                return len(chunk)

            def flush(self) -> None:
                pass

        saved_stdout, saved_stderr = sys.stdout, sys.stderr
        try:
            sys.stderr = _StderrCapture()  # type: ignore[assignment]
            sys.stdout = None  # type: ignore[assignment]
            self.assertEqual(run_with_clean_sigpipe(lambda: 0), 2)
        finally:
            sys.stdout, sys.stderr = saved_stdout, saved_stderr
        self.assertIn("<stdout>", "".join(captured_stderr))

        def close_stdout_mid_run() -> int:
            sys.stdout = None  # type: ignore[assignment]
            return 0

        captured_stderr.clear()
        saved_stdout, saved_stderr = sys.stdout, sys.stderr
        try:
            sys.stderr = _StderrCapture()  # type: ignore[assignment]
            self.assertEqual(run_with_clean_sigpipe(close_stdout_mid_run), 2)
        finally:
            sys.stdout, sys.stderr = saved_stdout, saved_stderr
        self.assertIn("<stdout>", "".join(captured_stderr))

    def test_fi8_closed_stdio_fds_return_clean_exit_2(self) -> None:
        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        base_command = f'"{sys.executable}" -B "{SCRIPT_PATH}"'

        closed_stdout_check = _run_shell_cli(f'{base_command} check "{srs_path}" 1>&-')
        self.assertEqual(closed_stdout_check.returncode, 2)
        self.assertNotIn("Traceback", closed_stdout_check.stderr)
        self.assertIn("error:", closed_stdout_check.stderr)

        closed_stdout_version = _run_shell_cli(f"{base_command} --version 1>&-")
        self.assertEqual(closed_stdout_version.returncode, 2)
        self.assertNotIn("Traceback", closed_stdout_version.stderr)
        self.assertNotIn("0.2.0", closed_stdout_version.stderr)

        closed_stdin_text = _run_shell_cli(f"{base_command} check - 0<&-")
        self.assertEqual(closed_stdin_text.returncode, 2)
        self.assertNotIn("Traceback", closed_stdin_text.stderr)
        self.assertIn("<stdin>", closed_stdin_text.stderr)

        closed_stdin_json = _run_shell_cli(f"{base_command} check - --format json 0<&-")
        self.assertEqual(closed_stdin_json.returncode, 2)
        self.assertNotIn("Traceback", closed_stdin_json.stderr)
        self.assertFalse(json.loads(closed_stdin_json.stdout)["ok"])

        closed_stderr_json = _run_shell_cli(f"{base_command} check /nonexistent.md --format json 2>&-")
        self.assertEqual(closed_stderr_json.returncode, 2)
        self.assertFalse(json.loads(closed_stderr_json.stdout)["ok"])


class TestConcurrencyAndToctou(unittest.TestCase):
    def test_cc1_parallel_execution_byte_identical_and_non_mutating(self) -> None:
        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm_path = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        before_hashes = sha256_tree(REPO_ROOT / "templates")
        env = {**os.environ, **_SUBPROCESS_ENV_OVERRIDES}
        command = [
            sys.executable,
            "-B",
            str(SCRIPT_PATH),
            "check",
            str(srs_path),
            "--require-trace",
            str(rtm_path),
            "--strict",
            "--format",
            "json",
        ]

        def run_once(_: int) -> tuple[int, str, str]:
            completed = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
            return completed.returncode, completed.stdout, completed.stderr

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(run_once, range(12)))

        self.assertTrue(all(item == results[0] for item in results))
        self.assertEqual(results[0][0], 0)
        self.assertEqual(sha256_tree(REPO_ROOT / "templates"), before_hashes)

    def test_cc2_cwe367_symlink_swap_toctou_zero_bak_leak(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            valid_source_path = root / "good_source.txt"
            valid_source_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n",
                encoding="utf-8",
            )
            secret_backup_path = root / "secret.md.bak"
            secret_backup_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-999` | `P9` | SECRET_LEAK_TOKEN 적절히 빠르게 | - |\n",
                encoding="utf-8",
            )
            target_path = root / "srs.md"
            target_path.write_text(valid_source_path.read_text(encoding="utf-8"), encoding="utf-8")

            stop_event = threading.Event()
            worker = threading.Thread(
                target=_run_symlink_swap_loop,
                args=(root, valid_source_path, secret_backup_path, target_path, stop_event),
                daemon=True,
            )
            worker.start()
            try:
                for _ in range(100):
                    exit_code, stdout_text, stderr_text = run_cli("check", str(target_path), "--format", "json")
                    self.assertIn(exit_code, (0, 2), msg=f"unexpected exit_code={exit_code}: {stdout_text} {stderr_text}")
                    self.assertNotIn("SECRET_LEAK_TOKEN", stdout_text + stderr_text)
                    self.assertNotIn("FR-999", stdout_text + stderr_text)
            finally:
                stop_event.set()
                worker.join(timeout=2)

    def test_cc2b_deterministic_fd_kernel_path_and_fallbacks(self) -> None:
        self.assertEqual(local_filesystem._MAX_GETPATH_BUFFER, 1024)
        self.assertEqual(local_filesystem._MAX_SYMLINK_HOPS, 40)
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            benign_path = root / "srs.md"
            benign_path.write_text("| `FR-001` | `P0` | 시스템은 항상 검증해야 한다. | `TEST-001` |\n", encoding="utf-8")
            secret_backup_path = root / "secret.md.bak"
            secret_backup_path.write_text("| `FR-999` | `P9` | SECRET | - |\n", encoding="utf-8")

            fd = os.open(str(secret_backup_path), os.O_RDONLY)
            try:
                resolved = local_filesystem._resolve_open_descriptor_path(fd, benign_path)
                self.assertEqual(resolved.name, "secret.md.bak")
                self.assertNotIn("\x00", str(resolved))
                self._assert_fd_fallback_branches(fd, benign_path, secret_backup_path)
            finally:
                os.close(fd)

            leaked_fd = os.open(str(secret_backup_path), os.O_RDONLY)
            with self.assertRaises(QuarantinedBackupError):
                SafeLocalFileSystem()._read_from_open_descriptor(leaked_fd, benign_path)
            with self.assertRaises(OSError):
                os.fstat(leaked_fd)

            pipe_read_fd, pipe_write_fd = os.pipe()
            try:
                with self.assertRaises(NonRegularFileError):
                    SafeLocalFileSystem()._read_from_open_descriptor(pipe_read_fd, benign_path)
            finally:
                os.close(pipe_write_fd)

            loop_a = root / "loop_a.md"
            loop_b = root / "loop_b.md"
            loop_a.symlink_to(loop_b)
            loop_b.symlink_to(loop_a)
            with self.assertRaises(DocumentReadError) as loop_context:
                local_filesystem._validate_regular_file(loop_a)
            self.assertIn("심볼릭 링크 순환", str(loop_context.exception))
            with self.assertRaises(FileNotFoundError):
                local_filesystem._validate_regular_file(root / "absent_file.md")
            with self.assertRaises(NonRegularFileError):
                local_filesystem._validate_regular_file(root)

    def _assert_fd_fallback_branches(self, fd: int, benign_path: Path, secret_backup_path: Path) -> None:
        original_fcntl = local_filesystem.fcntl
        original_is_symlink = Path.is_symlink
        original_readlink = os.readlink
        original_is_posix = local_filesystem._is_posix_platform
        try:
            local_filesystem.fcntl = object()  # type: ignore[assignment]
            with self.assertRaises(DocumentReadError):
                local_filesystem._resolve_open_descriptor_path(fd, benign_path)

            class _FailingFcntl:
                F_GETPATH = getattr(original_fcntl, "F_GETPATH", 50)

                @staticmethod
                def fcntl(*_args: object) -> bytes:
                    raise OSError(errno.EINVAL, "F_GETPATH failed")

            local_filesystem.fcntl = _FailingFcntl  # type: ignore[assignment]
            with self.assertRaises(DocumentReadError):
                local_filesystem._resolve_open_descriptor_path(fd, benign_path)

            local_filesystem.fcntl = None  # type: ignore[assignment]
            with self.assertRaises(DocumentReadError):
                local_filesystem._resolve_open_descriptor_path(fd, benign_path)

            process_descriptor_path = f"/proc/self/fd/{fd}"
            Path.is_symlink = (  # type: ignore[method-assign]
                lambda path_self: True if str(path_self) == process_descriptor_path else original_is_symlink(path_self)
            )
            os.readlink = (
                lambda raw_path: f"{secret_backup_path} (deleted)"
                if raw_path == process_descriptor_path
                else original_readlink(raw_path)
            )
            self.assertEqual(local_filesystem._resolve_open_descriptor_path(fd, benign_path), secret_backup_path)

            def _failing_readlink(raw_path: str) -> str:
                if raw_path == process_descriptor_path:
                    raise OSError(errno.ENOENT, "proc gone")
                return original_readlink(raw_path)

            os.readlink = _failing_readlink
            with self.assertRaises(DocumentReadError):
                local_filesystem._resolve_open_descriptor_path(fd, benign_path)

            local_filesystem._is_posix_platform = lambda: False
            self.assertEqual(local_filesystem._resolve_open_descriptor_path(fd, benign_path), benign_path.resolve())
        finally:
            local_filesystem.fcntl = original_fcntl
            Path.is_symlink = original_is_symlink  # type: ignore[method-assign]
            os.readlink = original_readlink
            local_filesystem._is_posix_platform = original_is_posix

    def test_cc3_mid_scan_unlink_race_returns_clean_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "vanishing.md"
            srs_path.write_text("| `FR-001` | `P0` | 시스템은 항상 검증해야 한다. | `TEST-001` |\n", encoding="utf-8")

            class _UnlinkingReader:
                def read_document(self, path: Path) -> SourceDocument:
                    if path.exists():
                        path.unlink()
                    return SafeLocalFileSystem().read_document(path)

            app = CliApplication(document_reader=_UnlinkingReader())
            exit_code, _, stderr_text = run_app(app, "check", str(srs_path))
            self.assertEqual(exit_code, 2)
            self.assertIn("vanishing.md", stderr_text)


if __name__ == "__main__":
    unittest.main()

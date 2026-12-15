# ---
# title: tests._cli_test_helpers
# description: 단위·PBT·고급 품질 테스트 스위트가 공유하는 CLI 실행·파사드 로더·SHA-256 스냅샷 헬퍼
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 2,093줄 단일 테스트 모듈(`test_advanced_quality.py`)의 임포트 수가 35개(한도 15)를 초과했고, 여러 테스트 파일이
#   동일한 `req-lint.py` 파사드 로더·CLI 캡처·트리 해시 스냅샷 코드를 중복 보유했다. Martin Fowler *리팩터링 2판*(Extract Module),
#   Neal Ford *Building Evolutionary Architectures*(Fitness Function 통과)에 따라 공통 테스트 헬퍼를 분리한다.
# [동작] `REPO_ROOT`, `SCRIPT_PATH`, `load_facade_module`, `execute_compiled_module`, `run_app`, `run_cli`,
#   `sha256_file`, `sha256_tree`를 순수 Python 3.9 stdlib로 제공한다.
# [확인] `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`, `tests/test_mutation_and_stateful.py`,
#   `tests/test_metamorphic_differential_pairwise.py`, `tests/test_fault_and_concurrency.py`,
#   `tests/test_architectural_fitness.py` 전수 실행으로 검증한다.
# [한계] 테스트 전용 지원 모듈이며 프로덕션 패키지(`reqlint/`)에서는 절대 임포트하지 않는다.

from __future__ import annotations

import hashlib
import importlib.abc
import importlib.util
import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import CodeType, ModuleType
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "req-lint.py"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from reqlint.cli import CliApplication, run_with_clean_sigpipe


class _InMemoryCodeLoader(importlib.abc.InspectLoader):
    """PEP 451 `InspectLoader` 프로토콜로 컴파일된 바이트코드를 메모리 모듈로 적재한다."""

    def __init__(self, code_object: CodeType) -> None:
        self._code_object = code_object

    def get_source(self, fullname: str) -> str | None:
        del fullname
        return None

    def get_code(self, fullname: str) -> CodeType:
        del fullname
        return self._code_object


def execute_compiled_module(code_object: CodeType, module_name: str) -> dict[str, Any]:
    """컴파일된 모듈 바이트코드를 격리된 `ModuleType`에서 실행하고 심볼 네임스페이스를 반환한다."""
    module = ModuleType(module_name)
    _InMemoryCodeLoader(code_object).exec_module(module)
    return module.__dict__


def load_facade_module(module_name: str = "req_lint_facade_test") -> ModuleType:
    """`req-lint.py` 진입점 파사드를 `importlib`으로 적재해 반환한다."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def run_app(app: CliApplication, *args: str) -> tuple[int, str, str]:
    """주입된 `CliApplication` 인스턴스를 인메모리 stdout/stderr로 실행한다."""
    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        returncode = app.run(list(args))
    return returncode, stdout_buffer.getvalue(), stderr_buffer.getvalue()


def run_cli(*args: str, stdin_text: str | None = None) -> tuple[int, str, str]:
    """인메모리 stdout/stderr/stdin으로 `CliApplication`을 실행해 `(exit_code, stdout, stderr)`를 반환한다."""
    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    stdin_stream = io.StringIO(stdin_text) if stdin_text is not None else None
    app = CliApplication(stdin_stream=stdin_stream)
    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        returncode = run_with_clean_sigpipe(lambda: app.run(list(args)))
    return returncode, stdout_buffer.getvalue(), stderr_buffer.getvalue()


def sha256_file(path: Path) -> str:
    """단일 파일의 SHA-256 16진 해시를 계산한다."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_tree(root: Path) -> dict[str, str]:
    """디렉터리 내 정규 파일 전체의 상대 경로 -> SHA-256 스냅샷을 반환한다."""
    snapshot: dict[str, str] = {}
    for entry in sorted(root.rglob("*"), key=lambda path: str(path)):
        if entry.is_file() and not entry.is_symlink():
            snapshot[str(entry.relative_to(root))] = sha256_file(entry)
    return snapshot

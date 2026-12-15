# ---
# title: reqlint.cli.signals
# description: POSIX.1-2024 / clig.dev CLI 종료 코드 열거형 및 SIGPIPE·SIGINT·닫힌 fd 안전 실행 가드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] POSIX/CLI 종료 코드(`ExitCode`)가 순수 도메인 계층(`reqlint.domain.enums`)에 섞여 있었고, `reqlint.cli.app`이
#   시그널/fd 처리(`errno`, `os`)까지 떠안아 임포트 팬아웃(16건) 한도를 초과했다.
#   *만들면서 배우는 클린아키텍처*(도메인에서 CLI/POSIX 경계 분리), *소프트웨어 아키텍처 The Hard Parts*(결합도 축소),
#   POSIX.1-2024(§12.2 시그널 종료 코드 128+sig), Python `signal` 문서(https://docs.python.org/3/library/signal.html#note-on-sigpipe),
#   clig.dev(https://clig.dev/#the-basics)에 따라 CLI 시그널·종료 코드 모듈로 분리한다.
# [동작] `ExitCode`(OK=0 · LINT_FAILURE=1 · USAGE_OR_IO_ERROR=2 · INTERRUPTED=130 · BROKEN_PIPE=141)와
#   `run_with_clean_sigpipe` 가드를 제공한다.
# [확인] `tests/test_fault_and_concurrency.py`(FI-1/FI-2/FI-8 실제 서브프로세스 `1>&-`/SIGPIPE) 및 `tests/test_architectural_fitness.py`(FF-1~FF-3)로 검증한다.
# [한계] POSIX 파일 디스크립터(`os.dup2`, `os.devnull`)를 전제로 하며 비-POSIX 환경에서는 예외를 무시하고 안전 종료한다.

from __future__ import annotations

import contextlib
import errno
import os
import sys
from collections.abc import Callable
from enum import IntEnum


class ExitCode(IntEnum):
    """POSIX.1-2024 / clig.dev CLI 종료 코드 계약."""  # ---- 1

    OK = 0
    LINT_FAILURE = 1
    USAGE_OR_IO_ERROR = 2
    INTERRUPTED = 130
    BROKEN_PIPE = 141


def _silence_broken_stdout() -> None:
    """Python 공식 `signal` 문서 권장 패턴대로 깨진 `stdout`을 `os.devnull`로 전환한다."""  # ---- 2
    if sys.stdout is None:
        return
    try:
        devnull_descriptor = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_descriptor, sys.stdout.fileno())
        finally:
            os.close(devnull_descriptor)
    except (OSError, ValueError, AttributeError):
        pass


def _emit_closed_stdout_error() -> None:
    """닫힌 표준출력(`sys.stdout is None`, `1>&-`) 감지 시 `stderr`가 열려 있으면 오류 메시지를 출력한다."""
    if sys.stderr is None:
        return
    with contextlib.suppress(OSError):
        print("req-lint: error: 표준출력(<stdout>)이 닫혀 있습니다", file=sys.stderr)


def run_with_clean_sigpipe(entry_callable: Callable[[], int]) -> int:
    """조기 파이프 종료(`BrokenPipeError`)·`SIGINT`·닫힌 표준출력(`1>&-`)을 안전 처리한다(EC-20, FI-8)."""
    if sys.stdout is None:
        _emit_closed_stdout_error()
        return int(ExitCode.USAGE_OR_IO_ERROR)
    try:
        exit_code = entry_callable()
        if sys.stdout is None:
            _emit_closed_stdout_error()
            return int(ExitCode.USAGE_OR_IO_ERROR)
        sys.stdout.flush()
        return exit_code
    except BrokenPipeError:
        _silence_broken_stdout()
        return int(ExitCode.BROKEN_PIPE)
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return int(ExitCode.USAGE_OR_IO_ERROR)
        raise
    except KeyboardInterrupt:
        return int(ExitCode.INTERRUPTED)


# ======== 노트 ========
# 1 POSIX.1-2024 / clig.dev 종료 코드 표준
#   설명: 성공=0, 도메인 규칙 위반=1, 사용법/인자/파일 I/O 오류=2, SIGINT 중단=130(128+2),
#   SIGPIPE 조기 파이프 종료=141(128+13)로 고정해 실패한 파이프라인이 0으로 오인되지 않도록 한다.
#   관련: reqlint/cli/app.py, tests/test_fault_and_concurrency.py(FI-1/FI-2/FI-8), POSIX.1-2024 §12.2
#   개념: 종료 코드 계약, 시그널 규약
# 2 Python 공식 `signal` 문서 Note on SIGPIPE 패턴 (EC-20, FI-1)
#   설명: `req-lint check huge.md | head -n 1`처럼 하류 파이프가 먼저 닫힐 때 인터프리터 종료 플러시에서
#   `BrokenPipeError` 트레이스백이 `stderr`에 남지 않도록 `os.dup2(devnull, stdout.fileno())`로 스트림을 정화한다.
#   관련: tests/test_fault_and_concurrency.py(test_fi1_sigpipe_early_close_produces_zero_stderr_and_exit_141), Python signal 문서
#   개념: SIGPIPE 정화, 파일 디스크립터 전환

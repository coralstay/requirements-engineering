# ---
# title: reqlint.cli
# description: CLI 조립 루트 계층 공개 파사드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *만들면서 배우는 클린아키텍처*(Composition Root)에 따라 CLI 파서·애플리케이션·진입점을 한 곳에서 노출한다.
# [동작] `APP_VERSION`, `CliApplication`, `ExitCode`, `build_parser`, `main`, `run_with_clean_sigpipe`를 재수출한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`,
#   `tests/test_fault_and_concurrency.py`, `tests/test_metamorphic_differential_pairwise.py`,
#   `tests/test_architectural_fitness.py`로 검증한다.
# [한계] 최상위 실행 진입 계층이다.

from __future__ import annotations

from reqlint.cli.app import (
    APP_VERSION,
    CliApplication,
    build_parser,
    main,
)
from reqlint.cli.signals import ExitCode, run_with_clean_sigpipe

__all__ = [
    "APP_VERSION",
    "CliApplication",
    "ExitCode",
    "build_parser",
    "main",
    "run_with_clean_sigpipe",
]

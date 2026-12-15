#!/usr/bin/env python3
# ---
# title: req-lint
# description: ISO/IEC/IEEE 29148 · RFC 2119/8174 · EARS 기반 마크다운 요구사항 명세(SRS) 및 양방향 추적성(RTM) 결정론적 린터 호환 파사드
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 883줄 모놀리스를 Martin Fowler *리팩터링 2판*(Split Phase · Extract Module), Neal Ford *소프트웨어 아키텍처
#   The Hard Parts*(모듈 결합도 분리 · 아키텍처 적합성 함수), *만들면서 배우는 클린아키텍처*(Ports & Adapters), *레거시코드활용전략*
#   (Seam · 무파괴 파사드) 원칙에 따라 `reqlint/` 패키지로 분리하되, `~/githubs/bin/req-lint` 심볼릭 링크 실행과 기존 테스트의
#   `importlib.util.spec_from_file_location("req_lint", ...)` 계약을 100% 보존하는 얇은 진입점 파사드가 필요하다.
# [동작] 입력: `check`/`stats` 서브커맨드·`--version`·`--require-trace`·`--strict`·`--format`·`-`(stdin) → 처리: 저장소 루트를
#   `sys.path`에 부트스트랩한 뒤 `reqlint` 6계층 패키지(도메인·포트·파서·규칙·어댑터·렌더러·CLI)로 위임 →
#   출력: 위반 목록 또는 통계(text/json), exit 0(통과) · 1(규칙 위반) · 2(인자/I/O 오류) · 130(SIGINT) · 141(SIGPIPE).
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`,
#   `tests/test_mutation_and_stateful.py`, `tests/test_metamorphic_differential_pairwise.py`,
#   `tests/test_fault_and_concurrency.py`, `tests/test_architectural_fitness.py`,
#   `/usr/bin/python3`(3.9) 및 `python3`(3.14), `~/githubs/bin/req-lint`, `cli-audit`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] 마크다운 파이프 표에 기술된 요구사항만 정적 검증하며 자유 산문 암묵 요구사항이나 비즈니스 타당성(Validation)은
#   사람이 직접 검토해야 한다.

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)  # ---- 1
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from reqlint import (
    CANONICAL_EARS,
    CODE_FENCE_LINE_PATTERN,
    COMPOUND_EN_RE,
    COMPOUND_KO_RE,
    GOAL_ID_RE,
    HTML_BR_RE,
    KNOWN_HEADER_KEYS,
    MODAL_PATTERNS,
    PLACEHOLDER_VALUES,
    QUANTITATIVE_METRIC_PATTERN,
    REQ_ID_RE,
    TRACKED_TBD_RE,
    VALID_PRIORITIES,
    WEASEL_RULES,
    Finding,
    RequirementRow,
    TraceRow,
    __version__,
    build_parser,
    build_stats,
    check_traceability,
    classify_ears,
    collect_markdown_files,
    compute_exit_code,
    find_weasel_words,
    has_compound_obligation,
    has_modal_verb,
    has_quantitative_metric,
    is_empty_reference,
    is_quarantined_backup_path,
    is_separator_row,
    lint_requirements,
    main,
    normalize_for_match,
    parse_rtm_file,
    parse_srs_file,
    split_pipe_row,
    strip_inline_emphasis_and_code,
)

# 기존 테스트·외부 호출자 100% 호환 별칭 (레거시 심볼 계약 보존)
METRIC_RE = QUANTITATIVE_METRIC_PATTERN  # ---- 2
FENCE_OPEN_RE = CODE_FENCE_LINE_PATTERN
_normalize_for_match = normalize_for_match
_check_traceability = check_traceability
is_bak_path = is_quarantined_backup_path
strip_ticks = strip_inline_emphasis_and_code
is_empty_ref = is_empty_reference

__all__ = [
    "CANONICAL_EARS",
    "CODE_FENCE_LINE_PATTERN",
    "COMPOUND_EN_RE",
    "COMPOUND_KO_RE",
    "FENCE_OPEN_RE",
    "GOAL_ID_RE",
    "HTML_BR_RE",
    "KNOWN_HEADER_KEYS",
    "METRIC_RE",
    "MODAL_PATTERNS",
    "PLACEHOLDER_VALUES",
    "QUANTITATIVE_METRIC_PATTERN",
    "REQ_ID_RE",
    "TRACKED_TBD_RE",
    "VALID_PRIORITIES",
    "WEASEL_RULES",
    "Finding",
    "RequirementRow",
    "TraceRow",
    "__version__",
    "_check_traceability",
    "_normalize_for_match",
    "build_parser",
    "build_stats",
    "check_traceability",
    "classify_ears",
    "collect_markdown_files",
    "compute_exit_code",
    "find_weasel_words",
    "has_compound_obligation",
    "has_modal_verb",
    "has_quantitative_metric",
    "is_bak_path",
    "is_empty_ref",
    "is_empty_reference",
    "is_quarantined_backup_path",
    "is_separator_row",
    "lint_requirements",
    "main",
    "normalize_for_match",
    "parse_rtm_file",
    "parse_srs_file",
    "split_pipe_row",
    "strip_inline_emphasis_and_code",
    "strip_ticks",
]

if __name__ == "__main__":
    sys.exit(main())

# ======== 노트 ========
# 1 심볼릭 링크 독립 부트스트랩 (`~/githubs/bin/req-lint`)
#   설명: 어떤 작업 디렉터리에서 `~/githubs/bin/req-lint` 심볼릭 링크로 실행하든 또는 `spec_from_file_location("req_lint", ...)`로
#   적재하든 `Path(__file__).resolve().parent`를 `sys.path`에 추가해 내부 `reqlint/` 패키지를 결정론적으로 로드한다.
#   관련: reqlint/__init__.py, tests/test_architectural_fitness.py(FF-6)
#   개념: 부트스트랩, Seam
# 2 기존 공개·테스트 심볼 무파괴 별칭 유지
#   설명: 가독성 개명(45건)으로 정식 심볼을 현대화하면서도 기존 테스트(`test_req_lint.py`, `test_req_lint_pbt.py`)가 참조하는
#   레거시 심볼(`strip_ticks`, `is_empty_ref`, `is_bak_path`, `_check_traceability`, `_normalize_for_match`, `METRIC_RE`, `FENCE_OPEN_RE`)을 유지한다.
#   관련: tests/test_req_lint.py, tests/test_req_lint_pbt.py, tests/test_architectural_fitness.py(FF-6)
#   개념: 무파괴 파사드, 하위 호환 계약

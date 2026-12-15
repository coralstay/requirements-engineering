# ---
# title: reqlint
# description: ISO/IEC/IEEE 29148 · RFC 2119/8174 · EARS 기반 마크다운 요구사항·추적성 린터 패키지 공개 API
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 883줄 단일 파일(`req-lint.py`)을 6계층 패키지(`domain`/`ports`/`parser`/`rules`/`adapters`/`renderers`/`cli`)로
#   분리하면서 `req-lint.py` 파사드와 외부 호출자가 안정된 패키지 공개 API를 참조할 수 있도록 최상위 진입 모듈을 제공한다.
#   (기존 테스트의 `sys.modules["req_lint"]` 충돌을 피하기 위해 패키지명을 `reqlint`로 확정 — *레거시코드활용전략* Seam 패턴)
# [동작] 패키지 버전(`__version__`)과 기존 호환 파서 헬퍼(`parse_srs_file`, `parse_rtm_file`) 및 핵심 공개 심볼을 내보낸다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_architectural_fitness.py`(FF-6 파사드 완전성)로 검증한다.
# [한계] Python 3.9+ 표준 라이브러리 전용 패키지로 외부 서드파티 의존성이 0개다(`NFR-001`, `ASM-002`).

from __future__ import annotations

from pathlib import Path

from reqlint.adapters import (
    SafeLocalFileSystem,
    collect_markdown_files,
    is_quarantined_backup_path,
)
from reqlint.cli import (
    APP_VERSION,
    CliApplication,
    build_parser,
    main,
    run_with_clean_sigpipe,
)
from reqlint.domain import (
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
    GoalDefinition,
    LintReport,
    RequirementRow,
    RequirementStats,
    RtmDocument,
    SourceDocument,
    SrsDocument,
    TraceRow,
    classify_ears,
    is_empty_reference,
    normalize_for_match,
    strip_inline_emphasis_and_code,
)
from reqlint.parser import (
    ColumnSchemaResolver,
    MarkdownTableScanner,
    RtmDocumentParser,
    SrsDocumentParser,
    is_separator_row,
    split_pipe_row,
)
from reqlint.renderers import JsonReportRenderer, TextReportRenderer, create_renderer
from reqlint.rules import (
    LintEngine,
    StatsAggregator,
    build_stats,
    check_traceability,
    compute_exit_code,
    find_weasel_words,
    has_compound_obligation,
    has_modal_verb,
    has_quantitative_metric,
    lint_requirements,
)

__version__ = APP_VERSION


def parse_srs_file(path: Path) -> tuple[list[RequirementRow], set[str]]:
    """기존 호환 파일 파서 API: 안전 fd 열기 후 `(requirements, defined_goals)` 2-튜플을 반환한다."""
    document = SafeLocalFileSystem().read_document(path)
    parsed = SrsDocumentParser().parse(document)
    return list(parsed.requirements), parsed.defined_goals


def parse_rtm_file(path: Path) -> list[TraceRow]:
    """기존 호환 파일 파서 API: 안전 fd 열기 후 `TraceRow` 목록을 반환한다."""
    document = SafeLocalFileSystem().read_document(path)
    parsed = RtmDocumentParser().parse(document)
    return list(parsed.trace_rows)


__all__ = [
    "CANONICAL_EARS",
    "CODE_FENCE_LINE_PATTERN",
    "COMPOUND_EN_RE",
    "COMPOUND_KO_RE",
    "GOAL_ID_RE",
    "HTML_BR_RE",
    "KNOWN_HEADER_KEYS",
    "MODAL_PATTERNS",
    "PLACEHOLDER_VALUES",
    "QUANTITATIVE_METRIC_PATTERN",
    "REQ_ID_RE",
    "TRACKED_TBD_RE",
    "VALID_PRIORITIES",
    "WEASEL_RULES",
    "CliApplication",
    "ColumnSchemaResolver",
    "Finding",
    "GoalDefinition",
    "JsonReportRenderer",
    "LintEngine",
    "LintReport",
    "MarkdownTableScanner",
    "RequirementRow",
    "RequirementStats",
    "RtmDocument",
    "RtmDocumentParser",
    "SafeLocalFileSystem",
    "SourceDocument",
    "SrsDocument",
    "SrsDocumentParser",
    "StatsAggregator",
    "TextReportRenderer",
    "TraceRow",
    "__version__",
    "build_parser",
    "build_stats",
    "check_traceability",
    "classify_ears",
    "collect_markdown_files",
    "compute_exit_code",
    "create_renderer",
    "find_weasel_words",
    "has_compound_obligation",
    "has_modal_verb",
    "has_quantitative_metric",
    "is_empty_reference",
    "is_quarantined_backup_path",
    "is_separator_row",
    "lint_requirements",
    "main",
    "normalize_for_match",
    "parse_rtm_file",
    "parse_srs_file",
    "run_with_clean_sigpipe",
    "split_pipe_row",
    "strip_inline_emphasis_and_code",
]

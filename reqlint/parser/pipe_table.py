# ---
# title: reqlint.parser.pipe_table
# description: GFM §4.10 파이프 표 행 분할기·구분선 판정기 및 우선순위 점수 기반 헤더 스키마 리졸버
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `_build_header_map`은 `setdefault` 첫 매칭 때문에 `Requirement Type`이 `Requirement Statement`를 하이재킹(EC-09)했고,
#   외곽 `|` 없는 GFM 표(EC-10, 선행·후행 편측 파이프 대칭 및 선행 파이프 전용 행 끝 이스케이프 `\|` 포함)와 변경 이력 같은
#   비요구사항 표(EC-25)를 구분하지 못했으며, 성긴 매직 정수 점수(100/90/80/75/60/50)는 비의미 ±1 변이와 동점 충돌을 유발했다.
#   *클린 소프트웨어*(SRP), *Code Complete 2*(Ch.11 명확한 변수명 · 대칭성), *유닛 테스팅 단위 테스트*(Khorikov),
#   Papadakis et al.(2019, DOI 10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4:2021(Decision Table/BVA),
#   GitHub Flavored Markdown Spec §4.10(https://github.github.com/gfm/#tables-extension-)에 따라 파이프 토크나이저와
#   연속 순위(`_HeaderMatchRank`) 기반 `ColumnSchemaResolver`로 정립한다.
# [동작] `split_pipe_row`(이스케이프 파이프 보존 + 선택적 외곽 파이프 및 끝 `\|` 폴백), `is_separator_row`,
#   `ColumnSchemaResolver`(연속 `IntEnum` 특이도 순위 기반 열 배정 및 보조 표 판별)를 제공한다.
# [확인] `tests/test_req_lint.py`(test_02), `tests/test_req_lint_pbt.py`(test_04/06/pbt_02),
#   `tests/test_advanced_quality.py`(EC-09/10/23/25, 선행 파이프 끝 `\|`), `tests/test_module_contracts.py`(동점·순위 경계 계약),
#   `tests/test_mutation_and_stateful.py`(SM-3), `mut-audit.py --min-score 85`로 검증한다.
# [한계] GFM §4.10 표준 표 문법(단일 행 헤더 + 구분선)을 지원하며 멀티라인 병합 셀(rowspan/colspan)은 지원하지 않는다.

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
from types import MappingProxyType

from reqlint.domain.text import normalize_for_match, strip_inline_emphasis_and_code
from reqlint.domain.vocabulary import KNOWN_HEADER_KEYS

_SEPARATOR_CELL_PATTERN = re.compile(r"^:?-+:?$")
_REQ_ID_HEADER_PATTERN = re.compile(r"\breq(?:uirement)?[\s_-]*id\b", re.ASCII)
_TEST_ID_HEADER_PATTERN = re.compile(r"\btest[\s_-]*id\b", re.ASCII)
_NON_STATEMENT_QUALIFIERS = ("type", "category", "status", "summary", "count", "유형", "분류", "속성", "상태")
_NON_VERIFY_QUALIFIERS = ("status", "상태", "summary", "요약", "count")
_NON_GOAL_QUALIFIERS = ("summary", "status", "description", "설명", "요약", "상태")
_REQUIREMENT_ATTRIBUTE_KEYS = frozenset({"priority", "statement", "verify", "ears", "goal"})


class _PipeRowTokenizer:
    r"""역슬래시 홀짝 이스케이프(`\|`) 상태를 유지하며 파이프 행 셀을 분할하는 단일 패스 토크나이저."""  # ---- 1

    def __init__(self, require_outer_pipes: bool) -> None:
        self._require_outer_pipes = require_outer_pipes
        self._cells: list[str] = []
        self._current_cell_chars: list[str] = []
        self._escape_next_char = False
        self._saw_unescaped_pipe = False
        self._ends_with_unescaped_pipe = False

    def feed_backslash(self) -> None:
        self._escape_next_char = not self._escape_next_char
        self._current_cell_chars.append("\\")

    def feed_pipe(self, is_last_char: bool) -> None:
        if self._escape_next_char:
            self._current_cell_chars.pop()
            self._current_cell_chars.append("|")
            self._escape_next_char = False
            return
        if self._require_outer_pipes and not self._saw_unescaped_pipe:
            self._saw_unescaped_pipe = True
            self._current_cell_chars.clear()
            return
        self._saw_unescaped_pipe = True
        self._cells.append("".join(self._current_cell_chars).strip())
        self._current_cell_chars.clear()
        if is_last_char:
            self._ends_with_unescaped_pipe = True

    def feed_regular_char(self, char: str) -> None:
        self._escape_next_char = False
        self._current_cell_chars.append(char)

    def finalize(self) -> list[str] | None:
        if self._require_outer_pipes:
            return self._cells if (self._ends_with_unescaped_pipe and self._cells) else None
        if not self._saw_unescaped_pipe:
            return None
        if not self._ends_with_unescaped_pipe:
            self._cells.append("".join(self._current_cell_chars).strip())
        return self._cells if len(self._cells) >= 2 else None


def _tokenize_escaped_pipes(line: str, require_outer_pipes: bool) -> list[str] | None:
    r"""선행 역슬래시 개수의 홀짝으로 이스케이프된 파이프(`\|`)를 보존하며 셀을 분할한다."""
    tokenizer = _PipeRowTokenizer(require_outer_pipes=require_outer_pipes)
    last_index = len(line) - 1
    for char_index, char in enumerate(line):
        if char == "\\":
            tokenizer.feed_backslash()
        elif char == "|":
            tokenizer.feed_pipe(is_last_char=char_index == last_index)
        else:
            tokenizer.feed_regular_char(char)
    return tokenizer.finalize()


def split_pipe_row(raw_line: str, allow_outer_pipe_optional: bool = False) -> list[str] | None:
    """마크다운 파이프 표 행을 셀 목록으로 분할한다(기본은 외곽 `|` 필수, 옵션 시 GFM §4.10 대칭 허용)."""
    stripped = raw_line.strip()
    if not stripped:
        return None
    has_leading_pipe = stripped.startswith("|")
    has_trailing_pipe = stripped.endswith("|")
    if has_leading_pipe and has_trailing_pipe:
        outer_pipe_cells = _tokenize_escaped_pipes(stripped, require_outer_pipes=True)
        if outer_pipe_cells is not None:
            return outer_pipe_cells
    if not allow_outer_pipe_optional:
        return None
    normalized_row = stripped[1:] if has_leading_pipe else stripped
    return _tokenize_escaped_pipes(normalized_row, require_outer_pipes=False)


def is_separator_row(cells: Sequence[str]) -> bool:
    """모든 셀이 GFM 표 구분선(`---`, `:---:`, `---:` 등)인지 판정한다."""
    return bool(cells) and all(_SEPARATOR_CELL_PATTERN.match(cell.strip()) is not None for cell in cells)


class _HeaderMatchRank(IntEnum):
    """헤더 역할 매칭 특이도 연속 순위 등급(비의미 ±1 매직 정수 변이 원천 제거)."""

    NONE = 0
    FALLBACK = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    EXACT = 5


def _score_id_header(normalized_header: str) -> _HeaderMatchRank:
    if normalized_header in {"id", "req id", "requirement id"}:
        return _HeaderMatchRank.EXACT
    if _REQ_ID_HEADER_PATTERN.search(normalized_header) is not None:
        return _HeaderMatchRank.HIGH
    return _HeaderMatchRank.NONE


def _score_priority_header(normalized_header: str) -> _HeaderMatchRank:
    if normalized_header in {"priority", "우선순위"}:
        return _HeaderMatchRank.EXACT
    if "우선순위" in normalized_header or "priority" in normalized_header:
        return _HeaderMatchRank.MEDIUM
    return _HeaderMatchRank.NONE


def _score_ears_header(normalized_header: str) -> _HeaderMatchRank:
    if normalized_header in {"ears", "ears 유형", "ears pattern"}:
        return _HeaderMatchRank.EXACT
    if "ears" in normalized_header:
        return _HeaderMatchRank.MEDIUM
    return _HeaderMatchRank.NONE


def _score_statement_header(normalized_header: str) -> _HeaderMatchRank:
    if normalized_header in {"statement", "requirement statement", "요구사항 명세", "진술", "specification"}:
        return _HeaderMatchRank.EXACT
    if any(keyword in normalized_header for keyword in ("요구사항 명세", "requirement statement", "가정 진술", "specification")):
        return _HeaderMatchRank.HIGH
    if any(keyword in normalized_header for keyword in ("statement", "진술")):
        return _HeaderMatchRank.MEDIUM
    if "requirement" in normalized_header:
        if any(qualifier in normalized_header for qualifier in _NON_STATEMENT_QUALIFIERS):
            return _HeaderMatchRank.NONE
        if _REQ_ID_HEADER_PATTERN.search(normalized_header) is not None:
            return _HeaderMatchRank.NONE
        return _HeaderMatchRank.FALLBACK
    return _HeaderMatchRank.NONE


def _score_goal_header(normalized_header: str) -> _HeaderMatchRank:
    if normalized_header in {"goal id", "상위 목표", "goal"}:
        return _HeaderMatchRank.EXACT
    if "상위 목표" in normalized_header or "goal id" in normalized_header:
        return _HeaderMatchRank.HIGH
    if "goal" in normalized_header and not any(qualifier in normalized_header for qualifier in _NON_GOAL_QUALIFIERS):
        return _HeaderMatchRank.LOW
    return _HeaderMatchRank.NONE


def _score_verify_header(normalized_header: str) -> _HeaderMatchRank:
    if any(qualifier in normalized_header for qualifier in _NON_VERIFY_QUALIFIERS):
        return _HeaderMatchRank.NONE
    if normalized_header in {"verify", "verification", "test", "tests", "test id", "검증", "검증 식별자", "검증 오라클"}:
        return _HeaderMatchRank.EXACT
    if any(keyword in normalized_header for keyword in ("검증 식별자", "검증 오라클", "오라클")) or (
        _TEST_ID_HEADER_PATTERN.search(normalized_header) is not None
    ):
        return _HeaderMatchRank.HIGH
    if any(keyword in normalized_header for keyword in ("검증", "verify", "verification")):
        return _HeaderMatchRank.LOW
    return _HeaderMatchRank.NONE


_HEADER_SCORERS = (
    ("id", _score_id_header),
    ("priority", _score_priority_header),
    ("ears", _score_ears_header),
    ("statement", _score_statement_header),
    ("goal", _score_goal_header),
    ("verify", _score_verify_header),
)


@dataclass(frozen=True)
class TableHeaderSchema:
    """해석된 마크다운 표 헤더 스키마(`MappingProxyType`으로 열 매핑 제자리 변이 차단)."""

    column_map: Mapping[str, int]
    column_count: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "column_map", MappingProxyType(dict(self.column_map)))

    @property
    def is_requirement_table(self) -> bool:
        """우선순위·명세·검증·EARS·목표 중 하나 이상 매핑된 표만 요구사항 표로 판정한다(EC-25)."""
        return bool(set(self.column_map.keys()) & _REQUIREMENT_ATTRIBUTE_KEYS)

    @property
    def known_column_indices(self) -> set[int]:
        return {
            column_index
            for header_key, column_index in self.column_map.items()
            if header_key in KNOWN_HEADER_KEYS
        }


class ColumnSchemaResolver:
    """우선순위 점수 기반 마크다운 표 헤더 매핑 리졸버(EC-09 하이재킹 차단)."""  # ---- 2

    def resolve(self, header_cells: Sequence[str]) -> TableHeaderSchema:
        """각 역할(id/priority/ears/statement/goal/verify)마다 최고 점수 열을 배정한다."""
        normalized_headers = [
            strip_inline_emphasis_and_code(normalize_for_match(cell)).lower()
            for cell in header_cells
        ]
        candidates: list[tuple[int, int, str]] = []
        for column_index, normalized_header in enumerate(normalized_headers):
            for role_name, scorer in _HEADER_SCORERS:
                score = scorer(normalized_header)
                if score != 0:
                    candidates.append((score, -column_index, role_name))

        candidates.sort(reverse=True)
        column_map: dict[str, int] = {}
        assigned_columns: set[int] = set()
        for _, negated_column_index, role_name in candidates:
            column_index = -negated_column_index
            if role_name in column_map or column_index in assigned_columns:
                continue
            column_map[role_name] = column_index
            assigned_columns.add(column_index)

        return TableHeaderSchema(column_map=column_map, column_count=len(header_cells))


# ======== 노트 ========
# 1 이스케이프 파이프(`\|`) 보존 및 선행 파이프 전용 끝 `\|` 폴백 (GFM §4.10)
#   설명: 선행 역슬래시가 홀수인 `\|`만 셀 리터럴 파이프로 복원하고 짝수(`\\|`)는 열 구분자로 처리하며,
#   `allow_outer_pipe_optional=True`일 때 선행 `|`로 시작하고 이스케이프 `\|`로 끝나는 행도 선택적 외곽 파이프로 폴백 파싱한다.
#   관련: tests/test_req_lint.py(test_02), tests/test_req_lint_pbt.py(test_04/pbt_02), tests/test_advanced_quality.py(test_r1_gfm_optional_outer_pipe_symmetry_leading_trailing_and_none), GFM §4.10
#   개념: 이스케이프 홀짝 상태기계, 단일 패스 토크나이저, 외곽 파이프 대칭 폴백
# 2 연속 순위(`_HeaderMatchRank`) 기반 헤더 매칭 (EC-09 · Papadakis et al. 2019 · ISO/IEC/IEEE 29119-4)
#   설명: 성긴 매직 정수 대신 연속 `IntEnum` 특이도 순위(`EXACT=5 > HIGH=4 > MEDIUM=3 > LOW=2 > FALLBACK=1 > NONE=0`)와
#   `(rank, -column_index, role_name)` 결정론적 동점 규칙으로 배정하여 헤더 하이재킹과 비의미 ±1 변이를 동시에 차단한다.
#   관련: tests/test_advanced_quality.py(EC-09), tests/test_module_contracts.py(test_column_schema_resolver_collisions_partial_scorers_and_known_indices), tests/test_mutation_and_stateful.py(SM-3)
#   개념: 연속 순위 열거형, 특이도 우선 배정, 헤더 하이재킹 차단

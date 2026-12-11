#!/usr/bin/env python3
# ---
# title: req-lint
# description: ISO/IEC/IEEE 29148 · RFC 2119 · EARS 기반 마크다운 요구사항 명세(SRS) 및 양방향 추적성(RTM) 결정론적 린터
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] 자연어 요구사항에 모호어('적절히'·'빠르게'), 규범 동사 누락, 비정량 품질 목표, 추적성 단절이 섞인 채 구현으로 넘어가면
#   하류 코드 생성·테스트 자동화가 잘못된 명세를 증폭한다. 외부 패키지 없이 마크다운 표 명세를 즉시 검증할 도구가 필요했다.
# [동작] 입력: `check` 또는 `stats` 서브커맨드와 SRS 마크다운 경로(선택: `--require-trace <rtm.md>`, `--strict`,
#   `--format text|json`, `*.bak` 격리 경로·중복 경로 자동 제외) → 처리: 파이프 표에서 Goal·REQ(FR/NFR/ASM/DOM) 행을
#   UTF-8(BOM·NFC·멀티라인 `<br>` 허용)으로 파싱하고 R000~R008 규칙을 결정론적 순서로 적용 →
#   출력: 위반 목록 또는 통계(text/json), 위반 없으면 exit 0 · 규칙 위반 시 exit 1 · 인자/파일 오류 시 exit 2
# [확인] tests/test_req_lint.py(단위·회귀·프로퍼티 테스트, Python 3.9/3.14 unittest 및 pytest+Hypothesis 통과),
#   templates/ 표준 템플릿 `--require-trace --strict` 2회 연속 실행 exit 0, `source-header lint --strict` · `ruff check` 통과.
# [한계] 마크다운 파이프(`|`) 표에 적힌 요구사항만 검사하며 자유 산문 문단 속 암묵적 요구사항이나 비즈니스 목표 자체의
#   타당성(Validation)은 사람이 직접 판단해야 한다.

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

REQ_ID_RE = re.compile(r"^(FR|NFR|ASM|DOM)-\d{3,}$")
GOAL_ID_RE = re.compile(r"^G-\d{3,}(?:\.\d+)*$")
VALID_PRIORITIES = {"P0", "P1", "P2"}
CANONICAL_EARS = {
    "Ubiquitous",
    "Event-Driven",
    "State-Driven",
    "Unwanted-Behavior",
    "Optional",
    "Complex",
}
KNOWN_HEADER_KEYS = {"id", "priority", "ears", "statement", "goal", "verify"}

MODAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:MUST\s+NOT|SHALL\s+NOT|SHOULD\s+NOT|MUST|SHALL|REQUIRED|SHOULD|RECOMMENDED|MAY|OPTIONAL)\b"),
    re.compile(
        r"(?:반드시|해야\s*한다|하여야\s*한다|해서는\s*안\s*된다|하지\s*않아야\s*한다|허용하지\s*않는다|권장한다|할\s*수\s*있다|할\s*수\s*있어야\s*한다)"
    ),
)

WEASEL_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("적절히/적절하게", re.compile(r"적절(?:히|하게|한)")),
    ("빠르게/신속히", re.compile(r"(?:빠르게|신속히|신속하게)")),
    ("충분히/충분한", re.compile(r"충분(?:히|한)")),
    ("유연하게/유연한", re.compile(r"유연(?:하게|한)")),
    ("직관적인/직관적으로", re.compile(r"직관적(?:인|으로)")),
    ("가급적/최대한/가능한 한", re.compile(r"(?:가급적|최대한|가능한\s*한)")),
    ("필요시/원칙적으로", re.compile(r"(?:필요\s*시|필요시|원칙적으로)")),
    ("등등/외 다수", re.compile(r"(?:등등|외\s*다수)")),
    ("및/또는", re.compile(r"및\s*/\s*또는")),
    ("and/or", re.compile(r"\band\s*/\s*or\b", re.IGNORECASE)),
    ("fast/quickly", re.compile(r"\b(?:fast|quickly)\b", re.IGNORECASE)),
    ("user-friendly/seamless/adequate", re.compile(r"\b(?:user-friendly|seamless|adequate)\b", re.IGNORECASE)),
    ("etc.", re.compile(r"\betc\.", re.IGNORECASE)),
    ("미추적 TBD(질문 ID 누락)", re.compile(r"\bTBD\b(?!\s*\([A-Za-z]+-\d+\))")),
    ("미해소 TODO", re.compile(r"\bTODO\b")),
)

COMPOUND_KO_RE = re.compile(r"(?:해야\s*하며|해야\s*하고).*(?:해야\s*한다|하여야\s*한다|해서는\s*안\s*된다)", re.DOTALL)
COMPOUND_EN_RE = re.compile(r"\b(?:SHALL|MUST)\b.*\band\b.*\b(?:SHALL|MUST)\b", re.DOTALL)
TRACKED_TBD_RE = re.compile(r"\bTBD\s*\([A-Za-z]+-\d+\)")
METRIC_RE = re.compile(r"(?:\d+|측정\s*불가)")
HTML_BR_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
PLACEHOLDER_VALUES = {"", "-", "—", "n/a", "none", "없음", "미정"}


@dataclass(frozen=True)
class RequirementRow:
    file: str
    line: int
    req_id: str
    kind: str
    priority: str
    declared_ears: str | None
    inferred_ears: str
    statement: str
    goal_id: str | None
    verify_ref: str | None


@dataclass(frozen=True)
class TraceRow:
    file: str
    line: int
    req_id: str
    priority: str
    goal_id: str
    verify_ref: str


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    level: str
    code: str
    req_id: str
    message: str


def _normalize_for_match(text: str) -> str:
    """유니코드 NFC 정규화 및 마크다운 표 셀 내 `<br>` 태그를 공백으로 정규화한다."""
    normalized = unicodedata.normalize("NFC", text)
    return HTML_BR_RE.sub(" ", normalized).strip()


def _match_fence_open(raw_line: str) -> tuple[str, int] | None:
    """CommonMark 펜스 코드 블록 시작 줄(``` 또는 ~~~)이면 (문자, 길이)를 반환한다."""
    m = FENCE_OPEN_RE.match(raw_line)
    if m is None:
        return None
    marker, info = m.group(1), m.group(2)
    if marker[0] == "`" and "`" in info:
        return None
    return marker[0], len(marker)


def _is_fence_close(raw_line: str, fence_char: str, fence_len: int) -> bool:
    """열린 코드 펜스를 닫는 CommonMark 종료 줄인지 판정한다."""
    m = FENCE_OPEN_RE.match(raw_line)
    if m is None:
        return False
    marker, trailing = m.group(1), m.group(2)
    return marker[0] == fence_char and len(marker) >= fence_len and trailing.strip() == ""


def is_bak_path(path: Path) -> bool:
    """경로 자체 또는 상위 구성요소에 격리 확장자(`.bak`)가 포함되었는지 판정한다."""
    return any(part.lower().endswith(".bak") for part in path.parts)


def strip_ticks(value: str) -> str:
    """셀 양끝 공백과 마크다운 백틱·강조 기호를 멱등하게 벗긴다."""
    cleaned = value.strip()
    while True:
        prev = cleaned
        if cleaned.startswith("**") and cleaned.endswith("**") and len(cleaned) >= 4:
            inner = cleaned[2:-2]
            if "**" not in inner:
                cleaned = inner.strip()
        if cleaned.startswith("`") and cleaned.endswith("`") and len(cleaned) >= 2:
            inner = cleaned[1:-1]
            if "`" not in inner:
                cleaned = inner.strip()
        if cleaned == prev:
            return cleaned


def split_pipe_row(raw_line: str) -> list[str] | None:
    stripped = raw_line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return None

    cells: list[str] = []
    buf: list[str] = []
    backslashes = 0
    saw_unescaped_pipe = False
    ends_with_unescaped_pipe = False

    for idx, ch in enumerate(stripped):  # ---- 1
        if ch == "\\":
            backslashes += 1
            buf.append(ch)
            continue
        if ch == "|":
            if backslashes % 2 == 1:
                buf.pop()
                buf.append("|")
                backslashes = 0
                continue
            backslashes = 0
            if not saw_unescaped_pipe:
                saw_unescaped_pipe = True
                buf.clear()
            else:
                cells.append("".join(buf).strip())
                buf.clear()
                if idx == len(stripped) - 1:
                    ends_with_unescaped_pipe = True
            continue
        backslashes = 0
        buf.append(ch)

    if not ends_with_unescaped_pipe or not cells:
        return None
    return cells


def is_separator_row(cells: Sequence[str]) -> bool:
    return bool(cells) and all(re.match(r"^:?-+:?$", c.strip()) is not None for c in cells)


def classify_ears(statement: str) -> str:
    """문장 표면 표지로 EARS 6대 구문 패턴을 분류한다."""
    text = _normalize_for_match(statement)
    has_state = bool(
        re.search(r"(?:\bWhile\b|인\s*동안|하는\s*동안|상태에서|모드가\s*활성화된\s*상태에서)", text, re.IGNORECASE)
    )
    has_event = bool(
        re.search(
            r"(?:\bWhen\b|[가-힣]+\s*때(?!문)|발생하면|수신하면|입력되면|초과되면|호출되면)",
            text,
            re.IGNORECASE,
        )
    )
    has_unwanted = bool(
        re.search(
            r"(?:\bIf\b.*\bthen\b|만약\s+.+면|오류가\s*발생하면|실패하면)",
            text,
            re.IGNORECASE | re.DOTALL,
        )
    )
    has_optional = bool(
        re.search(r"(?:\bWhere\b|활성화된\s*경우|포함된\s*경우|지정된\s*경우|설치된\s*경우)", text, re.IGNORECASE)
    )
    has_ubiquitous = bool(
        re.search(r"(?:\bThe\b.+\b(?:shall|must)\b|항상\s+|모든\s+)", text, re.IGNORECASE | re.DOTALL)
    )

    if has_state and (has_event or has_unwanted):
        return "Complex"
    if has_unwanted:
        return "Unwanted-Behavior"
    if has_state:
        return "State-Driven"
    if has_event:
        return "Event-Driven"
    if has_optional:
        return "Optional"
    if has_ubiquitous:
        return "Ubiquitous"
    return "Unstructured"


def _normalize_header_key(cell: str) -> str:
    low = _normalize_for_match(strip_ticks(cell)).lower()
    if re.search(r"\breq(?:uirement)?[\s_-]*id\b", low) or low == "id":
        return "id"
    if "우선순위" in low or "priority" in low:
        return "priority"
    if "ears" in low:
        return "ears"
    if any(k in low for k in ("요구사항 명세", "진술", "statement", "requirement", "specification")):
        return "statement"
    if any(k in low for k in ("상위 목표", "goal")):
        return "goal"
    if (
        any(k in low for k in ("검증", "verify", "verification", "오라클"))
        or re.search(r"\btest\s*id\b", low) is not None
        or low in {"test", "tests"}
    ):
        return "verify"
    return low


def _build_header_map(cells: Sequence[str]) -> dict[str, int]:
    header_map: dict[str, int] = {}
    for idx, cell in enumerate(cells):
        key = _normalize_header_key(cell)
        header_map.setdefault(key, idx)
    return header_map


def parse_srs_file(path: Path) -> tuple[list[RequirementRow], set[str]]:
    """SRS 마크다운 파일에서 요구사항 행과 정의된 Goal ID 집합을 추출한다."""
    reqs: list[RequirementRow] = []
    defined_goals: set[str] = set()
    fence: tuple[str, int] | None = None
    header_map: dict[str, int] | None = None
    pending_header_cells: list[str] | None = None
    in_table_body = False

    with path.open("r", encoding="utf-8-sig") as fh:
        for lineno, raw in enumerate(fh, start=1):
            raw_line = unicodedata.normalize("NFC", raw.rstrip("\r\n"))
            if fence is not None:
                if _is_fence_close(raw_line, fence[0], fence[1]):
                    fence = None
                continue
            opened = _match_fence_open(raw_line)  # ---- 2
            if opened is not None:
                fence = opened
                header_map = None
                pending_header_cells = None
                in_table_body = False
                continue

            cells = split_pipe_row(raw_line)
            if cells is None:
                header_map = None
                pending_header_cells = None
                in_table_body = False
                continue
            if is_separator_row(cells):
                if pending_header_cells is not None:
                    header_map = _build_header_map(pending_header_cells)
                    pending_header_cells = None
                in_table_body = True
                continue

            first_token = strip_ticks(cells[0])
            if GOAL_ID_RE.match(first_token):
                defined_goals.add(first_token)
                in_table_body = True
                pending_header_cells = None
                continue

            if not REQ_ID_RE.match(first_token):
                pending_header_cells = cells
                if not in_table_body:
                    header_map = _build_header_map(cells)
                continue

            in_table_body = True
            pending_header_cells = None
            kind = first_token.split("-", 1)[0]
            hmap = header_map or {}
            used_indices = {v for k, v in hmap.items() if k in KNOWN_HEADER_KEYS}

            if "priority" in hmap:
                prio_idx = hmap["priority"]
            elif header_map is None:
                prio_idx = 1 if len(cells) > 1 else -1
            else:
                prio_idx = 1 if (len(cells) > 1 and 1 not in used_indices) else -1

            ears_idx = hmap.get("ears", -1)

            if "statement" in hmap:
                stmt_idx = hmap["statement"]
            else:
                cand_stmt = 3 if ears_idx != -1 and len(cells) > 3 else 2
                stmt_idx = cand_stmt if (cand_stmt < len(cells) and cand_stmt not in used_indices) else -1

            goal_idx = hmap.get("goal", -1)

            if "verify" in hmap:
                verify_idx = hmap["verify"]
            elif header_map is None:
                verify_idx = len(cells) - 1 if len(cells) >= 4 else -1
            else:
                verify_idx = -1

            priority = strip_ticks(cells[prio_idx]) if 0 <= prio_idx < len(cells) else ""
            declared_ears = strip_ticks(cells[ears_idx]) if 0 <= ears_idx < len(cells) else None
            statement = cells[stmt_idx].strip() if 0 <= stmt_idx < len(cells) else ""
            goal_id = strip_ticks(cells[goal_idx]) if 0 <= goal_idx < len(cells) else None
            verify_ref = strip_ticks(cells[verify_idx]) if 0 <= verify_idx < len(cells) else None
            inferred_ears = classify_ears(statement)

            reqs.append(
                RequirementRow(
                    file=str(path),
                    line=lineno,
                    req_id=first_token,
                    kind=kind,
                    priority=priority,
                    declared_ears=declared_ears,
                    inferred_ears=inferred_ears,
                    statement=statement,
                    goal_id=goal_id,
                    verify_ref=verify_ref,
                )
            )
    return reqs, defined_goals


def parse_rtm_file(path: Path) -> list[TraceRow]:
    """RTM 마크다운 파일에서 REQ <-> Goal <-> Test 추적 행을 추출한다."""
    rows: list[TraceRow] = []
    fence: tuple[str, int] | None = None
    header_map: dict[str, int] | None = None
    pending_header_cells: list[str] | None = None
    in_table_body = False

    with path.open("r", encoding="utf-8-sig") as fh:
        for lineno, raw in enumerate(fh, start=1):
            raw_line = unicodedata.normalize("NFC", raw.rstrip("\r\n"))
            if fence is not None:
                if _is_fence_close(raw_line, fence[0], fence[1]):
                    fence = None
                continue
            opened = _match_fence_open(raw_line)
            if opened is not None:
                fence = opened
                header_map = None
                pending_header_cells = None
                in_table_body = False
                continue

            cells = split_pipe_row(raw_line)
            if cells is None:
                header_map = None
                pending_header_cells = None
                in_table_body = False
                continue
            if is_separator_row(cells):
                if pending_header_cells is not None:
                    header_map = _build_header_map(pending_header_cells)
                    pending_header_cells = None
                in_table_body = True
                continue

            first_token = strip_ticks(cells[0])
            if not REQ_ID_RE.match(first_token):
                pending_header_cells = cells
                if not in_table_body:
                    header_map = _build_header_map(cells)
                continue

            in_table_body = True
            pending_header_cells = None
            if header_map is None:
                prio_idx = 1
                goal_idx = 2
                verify_idx = 5 if len(cells) > 5 else (len(cells) - 1 if len(cells) >= 4 else -1)
            else:
                prio_idx = header_map.get("priority", -1)
                goal_idx = header_map.get("goal", -1)
                verify_idx = header_map.get("verify", -1)

            rows.append(
                TraceRow(
                    file=str(path),
                    line=lineno,
                    req_id=first_token,
                    priority=strip_ticks(cells[prio_idx]) if 0 <= prio_idx < len(cells) else "",
                    goal_id=strip_ticks(cells[goal_idx]) if 0 <= goal_idx < len(cells) else "",
                    verify_ref=strip_ticks(cells[verify_idx]) if 0 <= verify_idx < len(cells) else "",
                )
            )
    return rows


def has_modal_verb(statement: str) -> bool:
    text = _normalize_for_match(statement)
    return any(p.search(text) is not None for p in MODAL_PATTERNS)


def find_weasel_words(statement: str) -> list[str]:
    text = _normalize_for_match(statement)
    return [label for label, pat in WEASEL_RULES if pat.search(text) is not None]


def is_empty_ref(val: str | None) -> bool:
    return val is None or _normalize_for_match(strip_ticks(val)).lower() in PLACEHOLDER_VALUES


def lint_requirements(
    reqs: Sequence[RequirementRow],
    defined_goals: set[str],
    rtm_rows: Sequence[TraceRow] | None = None,
    rtm_path: Path | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_ids: dict[str, tuple[str, int]] = {}

    for row in reqs:
        if row.req_id in seen_ids:
            prev_file, prev_line = seen_ids[row.req_id]
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R000",
                    req_id=row.req_id,
                    message=f"중복된 요구사항 ID입니다 (선행 정의: {prev_file}:{prev_line})",
                )
            )
        else:
            seen_ids[row.req_id] = (row.file, row.line)

        if row.priority not in VALID_PRIORITIES:
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R001",
                    req_id=row.req_id,
                    message=f"우선순위는 P0·P1·P2 중 하나여야 합니다 (현재 값: '{row.priority}')",
                )
            )

        normalized_stmt = _normalize_for_match(row.statement)
        if not normalized_stmt:
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R001",
                    req_id=row.req_id,
                    message="요구사항 명세 본문이 비어 있습니다",
                )
            )
            continue

        if row.kind in {"FR", "NFR"} and not has_modal_verb(normalized_stmt):
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R002",
                    req_id=row.req_id,
                    message="규범 의무 동사(MUST/SHALL/반드시 ~해야 한다 등)가 누락되었습니다",
                )
            )

        for weasel in find_weasel_words(normalized_stmt):
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R003",
                    req_id=row.req_id,
                    message=f"금지 모호어 또는 미추적 보류 표현이 포함되었습니다: {weasel}",
                )
            )

        if COMPOUND_KO_RE.search(normalized_stmt) or COMPOUND_EN_RE.search(normalized_stmt):
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="warning",
                    code="R004",
                    req_id=row.req_id,
                    message="한 문장에 복수 독립 의무가 결합되었습니다(단일성 원칙 위반 — 행 분리 권장)",
                )
            )

        if row.kind == "NFR" and not METRIC_RE.search(TRACKED_TBD_RE.sub("", normalized_stmt)):
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R005",
                    req_id=row.req_id,
                    message="품질 요구사항(NFR)에 정량 수치·단위 또는 '측정 불가' 사유가 없습니다",
                )
            )

        if row.kind in {"FR", "NFR"}:
            if row.declared_ears is not None and row.declared_ears not in CANONICAL_EARS:
                findings.append(
                    Finding(
                        file=row.file,
                        line=row.line,
                        level="warning",
                        code="R006",
                        req_id=row.req_id,
                        message=f"비표준 EARS 유형 표기입니다: '{row.declared_ears}'",
                    )
                )
            elif row.declared_ears is None and row.inferred_ears == "Unstructured":
                findings.append(
                    Finding(
                        file=row.file,
                        line=row.line,
                        level="warning",
                        code="R006",
                        req_id=row.req_id,
                        message="EARS 6대 구문 패턴(항상/~할 때/~동안/만약 ~이면/~경우) 표지가 감지되지 않았습니다",
                    )
                )

        if row.priority in {"P0", "P1"} and is_empty_ref(row.verify_ref):
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R007",
                    req_id=row.req_id,
                    message=f"{row.priority} 요구사항에 검증 식별자(Verify/Test)가 비어 있습니다",
                )
            )

        if defined_goals and row.goal_id is not None and row.goal_id not in defined_goals:
            findings.append(
                Finding(
                    file=row.file,
                    line=row.line,
                    level="error",
                    code="R008",
                    req_id=row.req_id,
                    message=f"SRS에 정의되지 않은 상위 목표 ID를 참조합니다: '{row.goal_id}'",
                )
            )

    if rtm_rows is not None:
        findings.extend(_check_traceability(reqs, defined_goals, rtm_rows, rtm_path))

    return sorted(findings, key=lambda f: (f.file, f.line, f.code, f.req_id, f.level, f.message))


def _check_traceability(
    reqs: Sequence[RequirementRow],
    defined_goals: set[str],
    rtm_rows: Sequence[TraceRow],
    rtm_path: Path | None,
) -> list[Finding]:
    findings: list[Finding] = []
    srs_by_id: dict[str, RequirementRow] = {}
    for r in reqs:
        srs_by_id.setdefault(r.req_id, r)
    rtm_by_id: dict[str, TraceRow] = {}
    rtm_label = str(rtm_path) if rtm_path else "<rtm>"

    for tr in rtm_rows:
        if tr.req_id in rtm_by_id:
            findings.append(
                Finding(
                    file=tr.file,
                    line=tr.line,
                    level="error",
                    code="R008",
                    req_id=tr.req_id,
                    message="RTM 내에 중복된 요구사항 추적 행이 존재합니다",
                )
            )
        else:
            rtm_by_id[tr.req_id] = tr

        if tr.req_id not in srs_by_id:
            findings.append(
                Finding(
                    file=tr.file,
                    line=tr.line,
                    level="error",
                    code="R008",
                    req_id=tr.req_id,
                    message="RTM이 SRS에 존재하지 않는 허상 요구사항 ID를 참조합니다(후방 추적 실패)",
                )
            )

        if is_empty_ref(tr.goal_id) or not GOAL_ID_RE.match(tr.goal_id):
            findings.append(
                Finding(
                    file=tr.file,
                    line=tr.line,
                    level="error",
                    code="R008",
                    req_id=tr.req_id,
                    message=f"RTM 행에 유효한 상위 목표(G-NNN)가 없습니다: '{tr.goal_id}'",
                )
            )
        elif defined_goals and tr.goal_id not in defined_goals:
            findings.append(
                Finding(
                    file=tr.file,
                    line=tr.line,
                    level="error",
                    code="R008",
                    req_id=tr.req_id,
                    message=f"RTM 행이 SRS에 정의되지 않은 상위 목표를 참조합니다: '{tr.goal_id}'",
                )
            )

        if is_empty_ref(tr.verify_ref):
            findings.append(
                Finding(
                    file=tr.file,
                    line=tr.line,
                    level="error",
                    code="R008",
                    req_id=tr.req_id,
                    message="RTM 행에 검증 오라클(Test ID)이 비어 있습니다(전방 추적 실패)",
                )
            )

    for req_id, srs_row in srs_by_id.items():
        if req_id not in rtm_by_id:
            findings.append(
                Finding(
                    file=srs_row.file,
                    line=srs_row.line,
                    level="error",
                    code="R008",
                    req_id=req_id,
                    message=f"SRS 요구사항이 추적 매트릭스({rtm_label})에 누락되었습니다(고아 요구사항)",
                )
            )

    return findings


def build_stats(reqs: Sequence[RequirementRow]) -> dict[str, object]:
    by_priority: dict[str, int] = {"P0": 0, "P1": 0, "P2": 0, "OTHER": 0}
    by_kind: dict[str, int] = {}
    by_ears: dict[str, int] = {}

    for r in reqs:
        pkey = r.priority if r.priority in VALID_PRIORITIES else "OTHER"
        by_priority[pkey] = by_priority.get(pkey, 0) + 1
        by_kind[r.kind] = by_kind.get(r.kind, 0) + 1
        ekey = r.declared_ears or r.inferred_ears
        by_ears[ekey] = by_ears.get(ekey, 0) + 1

    total = len(reqs)
    p0_ratio = round((by_priority["P0"] / total) * 100.0, 1) if total else 0.0
    return {
        "total_requirements": total,
        "p0_ratio_percent": p0_ratio,
        "by_priority": by_priority,
        "by_kind": by_kind,
        "by_ears": by_ears,
    }


def collect_markdown_files(
    raw_paths: Iterable[str],
    exclude_paths: Iterable[Path] | None = None,
) -> list[Path]:
    excluded: set[Path] = {p.resolve() for p in (exclude_paths or ())}
    collected: list[Path] = []
    seen_resolved: set[Path] = set()

    for raw in raw_paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"경로를 찾을 수 없습니다: {raw}")
        if is_bak_path(p) or is_bak_path(p.resolve()):
            continue
        if p.is_dir():
            candidates = sorted(
                (
                    x
                    for x in p.rglob("*.md")
                    if x.is_file()
                    and ".git" not in x.parts
                    and not is_bak_path(x)
                    and not is_bak_path(x.resolve())
                ),
                key=lambda x: str(x),
            )
            for candidate in candidates:
                resolved = candidate.resolve()
                if resolved in excluded or resolved in seen_resolved:
                    continue
                seen_resolved.add(resolved)
                collected.append(candidate)
        else:
            resolved = p.resolve()
            if resolved in excluded or resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            collected.append(p)
    return collected


def compute_exit_code(findings: Sequence[Finding], strict: bool) -> int:
    for f in findings:
        if f.level == "error" or (strict and f.level == "warning"):  # ---- 3
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="req-lint",
        description="ISO/IEC/IEEE 29148 · RFC 2119 · EARS 기반 마크다운 요구사항 및 양방향 추적성(RTM) 린터",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="SRS 마크다운 표와 선택적 RTM 파일의 정합성을 검사합니다")
    p_check.add_argument("paths", nargs="+", help="검사할 SRS 마크다운 파일 또는 디렉터리")
    p_check.add_argument("--require-trace", dest="rtm", help="양방향 추적성을 대조할 RTM 마크다운 파일 경로")
    p_check.add_argument("--strict", action="store_true", help="경고(warning) 등급도 종료 코드 1 실패로 처리")
    p_check.add_argument("--format", choices=("text", "json"), default="text", help="출력 형식 (기본: text)")

    p_stats = sub.add_parser("stats", help="우선순위(P0/P1/P2) · 유형(FR/NFR/ASM) · EARS 구문 통계를 집계합니다")
    p_stats.add_argument("paths", nargs="+", help="집계할 SRS 마크다운 파일 또는 디렉터리")
    p_stats.add_argument("--format", choices=("text", "json"), default="text", help="출력 형식 (기본: text)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    exclude_paths: list[Path] | None = None
    if args.command == "check" and args.rtm:
        rtm_candidate = Path(args.rtm)
        if rtm_candidate.exists():
            exclude_paths = [rtm_candidate]

    try:
        files = collect_markdown_files(args.paths, exclude_paths=exclude_paths)
        all_reqs: list[RequirementRow] = []
        all_goals: set[str] = set()
        for fpath in files:
            reqs, goals = parse_srs_file(fpath)
            all_reqs.extend(reqs)
            all_goals.update(goals)
    except (FileNotFoundError, UnicodeDecodeError, OSError) as exc:
        print(f"req-lint: error: {exc}", file=sys.stderr)
        return 2

    if not all_reqs:
        print("req-lint: error: 파싱된 요구사항 행(FR-*/NFR-*/ASM-*)이 0건입니다", file=sys.stderr)
        return 2

    if args.command == "stats":
        stats = build_stats(all_reqs)
        if args.format == "json":
            print(json.dumps(stats, ensure_ascii=False, indent=2))
        else:
            print(f"총 요구사항: {stats['total_requirements']}건 (P0 비중: {stats['p0_ratio_percent']}%)")
            print(f"우선순위별 : {stats['by_priority']}")
            print(f"유형별     : {stats['by_kind']}")
            print(f"EARS 패턴별: {stats['by_ears']}")
        return 0

    rtm_rows: list[TraceRow] | None = None
    rtm_path: Path | None = None
    if args.rtm:
        rtm_path = Path(args.rtm)
        if is_bak_path(rtm_path) or (rtm_path.exists() and is_bak_path(rtm_path.resolve())):
            print(f"req-lint: error: 격리된 *.bak 파일은 RTM으로 사용할 수 없습니다: {args.rtm}", file=sys.stderr)
            return 2
        if not rtm_path.is_file():
            print(f"req-lint: error: RTM 파일을 찾을 수 없습니다: {args.rtm}", file=sys.stderr)
            return 2
        try:
            rtm_rows = parse_rtm_file(rtm_path)
        except (UnicodeDecodeError, OSError) as exc:
            print(f"req-lint: error: RTM 파일 읽기 실패: {exc}", file=sys.stderr)
            return 2

    findings = lint_requirements(all_reqs, all_goals, rtm_rows=rtm_rows, rtm_path=rtm_path)
    exit_code = compute_exit_code(findings, strict=args.strict)

    if args.format == "json":
        payload = {
            "ok": exit_code == 0,
            "strict": bool(args.strict),
            "stats": build_stats(all_reqs),
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f"{f.file}:{f.line}: {f.level}: [{f.req_id}] {f.message} ({f.code})")
        err_cnt = sum(1 for f in findings if f.level == "error")
        warn_cnt = sum(1 for f in findings if f.level == "warning")
        status_label = "PASS" if exit_code == 0 else "FAIL"
        print(f"[{status_label}] 검사 요구사항 {len(all_reqs)}건 · 오류 {err_cnt}건 · 경고 {warn_cnt}건")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())

# ======== 노트 ========
# 1 이스케이프된 파이프(`\|`) 보존 분할
#   설명: 선행 역슬래시 개수가 홀수인 `\|`만 셀 내부 리터럴 파이프로 복원하고 짝수(`\\|`)는 열 구분자로 처리하며, 이스케이프된 파이프로 끝나는 미완성 행은 무시한다.
# 2 CommonMark 코드 펜스 내부 예시 무시
#   설명: 문서 안에 '나쁜 요구사항 예시'를 ```` ``` ```` 또는 `~~~` 코드 블록으로 적었을 때 실제 요구사항 행으로 오인하지 않도록 중첩·닫힘 규칙을 지켜 펜스 내부를 건너뛴다.
# 3 엄격 모드(--strict)의 경고 승격
#   설명: 기본 모드에서는 복합문(R004)·비정형 EARS(R006)를 경고(exit 0)로 알리고, CI·게이트에서 `--strict`를 켜면 즉시 exit 1로 차단한다.

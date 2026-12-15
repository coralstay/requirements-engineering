# ---
# title: reqlint.domain.ears
# description: EARS(Easy Approach to Requirements Syntax, RE'09) 6대 구문 패턴의 O(n) 사전 컴파일 선형 분류기
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `classify_ears`는 호출마다 5회 정규식을 조회하고 `If.*then`, `The.+shall`, `만약.+면`의 O(n^2) 역추적을 포함했으며,
#   한국어 '제때' 오분류와 Optional+Event Complex 누락 결함(EC-07, EC-21)이 있었다. Mavin et al.(RE'09, DOI 10.1109/RE.2009.9),
#   OWASP ReDoS 가이드, *Fluent Python*(사전 컴파일 상수), *리팩터링 2판*(Extract Module)에 따라 순수 도메인 서비스로 분리한다.
# [동작] 모든 패턴을 모듈 상수로 사전 컴파일하고 `LinearSequenceMatcher` 및 한글 관형사형 받침('ㄹ'/'는' + 공백 + '때') 검사로
#   O(n) 선형 시간 내에 6대 EARS 패턴 또는 `Unstructured`를 반환한다.
# [확인] `tests/test_req_lint.py`(test_12), `tests/test_req_lint_pbt.py`(test_07/pbt_04),
#   `tests/test_advanced_quality.py`(EC-07/21, WA-06), `tests/test_mutation_and_stateful.py`(AST 변이 살해)로 검증한다.
# [한계] 표면 구문 표지 기반 결정론적 분류기이므로, 구문 표지가 생략된 자연어 문장의 암묵적 조건 관계는 `Unstructured`로 분류한다.

from __future__ import annotations

import re

from reqlint.domain.enums import EarsPattern
from reqlint.domain.text import normalize_for_match
from reqlint.domain.value_objects import LinearSequenceMatcher

_HANGUL_SYLLABLE_START = 0xAC00
_HANGUL_JONGSEONG_COUNT = 28
_HANGUL_RIEUL_JONGSEONG_INDEX = 8

_STATE_PATTERN = re.compile(
    r"(?:\bWhile\b|인\s*동안|하는\s*동안|상태에서|모드가\s*활성화된\s*상태에서)",
    re.IGNORECASE,
)
_EVENT_KEYWORD_PATTERN = re.compile(
    r"(?:\bWhen\b|발생하면|수신하면|입력되면|초과되면|호출되면)",
    re.IGNORECASE,
)
_KO_TRIGGER_TIME_PATTERN = re.compile(r"([가-힣])\s+때(?!문)")
_UNWANTED_KEYWORD_PATTERN = re.compile(r"(?:오류가\s*발생하면|실패하면)")
_UNWANTED_IF_THEN_MATCHER = LinearSequenceMatcher(
    stages=(
        re.compile(r"\bIf\b", re.IGNORECASE),
        re.compile(r"\bthen\b", re.IGNORECASE),
    )
)
_UNWANTED_KO_IF_MATCHER = LinearSequenceMatcher(
    stages=(
        re.compile(r"만약\s+"),
        re.compile(r"면"),
    ),
    min_gap=1,
)
_OPTIONAL_PATTERN = re.compile(
    r"(?:\bWhere\b|활성화된\s*경우|포함된\s*경우|지정된\s*경우|설치된\s*경우)",
    re.IGNORECASE,
)
_UBIQUITOUS_KO_PATTERN = re.compile(r"(?:항상\s+|모든\s+)")
_UBIQUITOUS_EN_MATCHER = LinearSequenceMatcher(
    stages=(
        re.compile(r"\bThe\b", re.IGNORECASE),
        re.compile(r"\b(?:shall|must)\b", re.IGNORECASE),
    ),
)


def _has_korean_adnominal_time_trigger(text: str) -> bool:
    """관형사형('~(으)ㄹ 때', '~는 때') 트리거만 인정해 '제때'/'그때'/'그 때' 오탐을 배제한다."""  # ---- 1
    for time_match in _KO_TRIGGER_TIME_PATTERN.finditer(text):
        preceding_syllable = time_match.group(1)
        if preceding_syllable == "는":
            return True
        jongseong_index = (ord(preceding_syllable) - _HANGUL_SYLLABLE_START) % _HANGUL_JONGSEONG_COUNT
        if jongseong_index == _HANGUL_RIEUL_JONGSEONG_INDEX:
            return True
    return False


def _has_event_signal(text: str) -> bool:
    return _EVENT_KEYWORD_PATTERN.search(text) is not None or _has_korean_adnominal_time_trigger(text)


def _has_unwanted_signal(text: str) -> bool:
    return (
        _UNWANTED_KEYWORD_PATTERN.search(text) is not None
        or _UNWANTED_IF_THEN_MATCHER.search(text) is not None
        or _UNWANTED_KO_IF_MATCHER.search(text) is not None
    )


def _has_ubiquitous_signal(text: str) -> bool:
    return _UBIQUITOUS_KO_PATTERN.search(text) is not None or _UBIQUITOUS_EN_MATCHER.search(text) is not None


def _is_complex_ears(has_state: bool, has_event: bool, has_unwanted: bool, has_optional: bool) -> bool:
    if has_state and (has_event or has_unwanted):
        return True
    return has_optional and (has_state or has_event or has_unwanted)


def classify_ears_pattern(statement: str) -> EarsPattern:
    """문장의 표면 EARS 표지를 O(n) 선형 탐색해 `EarsPattern` 열거값을 반환한다."""
    text = normalize_for_match(statement)
    has_state = _STATE_PATTERN.search(text) is not None
    has_event = _has_event_signal(text)
    has_unwanted = _has_unwanted_signal(text)
    has_optional = _OPTIONAL_PATTERN.search(text) is not None

    if _is_complex_ears(has_state, has_event, has_unwanted, has_optional):
        return EarsPattern.COMPLEX
    priority_table = (
        (has_unwanted, EarsPattern.UNWANTED_BEHAVIOR),
        (has_state, EarsPattern.STATE_DRIVEN),
        (has_event, EarsPattern.EVENT_DRIVEN),
        (has_optional, EarsPattern.OPTIONAL),
        (_has_ubiquitous_signal(text), EarsPattern.UBIQUITOUS),
    )
    for matched, pattern in priority_table:
        if matched:
            return pattern
    return EarsPattern.UNSTRUCTURED


def classify_ears(statement: str) -> str:
    """기존 호환 문자열 API: `EarsPattern.value`를 반환한다."""
    return classify_ears_pattern(statement).value


# ======== 노트 ========
# 1 한국어 관형사형 '때' 판별 (EC-21)
#   설명: 유니코드 한글 완성형(U+AC00~U+D7A3)의 종성 인덱스 8('ㄹ' 받침: 할/될/없을/들어올 등) 또는 '는' 뒤에 공백과 '때'(단 '때문' 제외)가
#   올 때만 이벤트 구동으로 분류하여 '제때' 같은 부사 오탐을 차단한다.
#   관련: tests/test_advanced_quality.py(EC-21), tests/test_mutation_and_stateful.py(_run_ears_killer)
#   개념: 한글 음절 분해, EARS 이벤트 구동 분류, 오탐 차단

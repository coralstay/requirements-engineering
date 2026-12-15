# ---
# title: reqlint.domain.enums
# description: 요구사항 도메인의 열거형 값 객체(심각도·요구사항 유형·우선순위·EARS 패턴)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 원시 문자열("error", "P0", "Ubiquitous")을 코드 전역에 흩뿌리면 오타와 도메인 경계 붕괴가 발생한다.
#   Martin Fowler *리팩터링 2판*(Replace Primitive with Object), 최범균 *도메인 주도 개발 시작하기*(Value Object ·
#   보편 언어), *만들면서 배우는 클린아키텍처*(도메인 순수성 — CLI 종료 코드는 `reqlint.cli`로 분리),
#   Luciano Ramalho *Fluent Python*(Python 3.9 호환 `str, Enum` 패턴) 원칙에 따라 순수 도메인 열거형만 단일 모듈에 고정한다.
#   (근거 표준: ISO/IEC/IEEE 29148:2018, Mavin et al. EARS RE'09)
# [동작] 외부·하위 패키지 의존성 0개(Ce=0)로 `Severity`, `RequirementKind`, `Priority`, `EarsPattern`을 정의한다.
#   `str` 혼합 열거형이므로 JSON 직렬화 및 기존 문자열 비교와 100% 호환된다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`(Python 3.9/3.14) 및
#   `tests/test_architectural_fitness.py`(FF-1/FF-2 `domain` Ce=0 순수성 검사)로 검증한다.
# [한계] Python 3.9(`ASM-002`) 호환을 위해 Python 3.11+ `enum.StrEnum` 대신 `(str, Enum)` 상속을 사용한다.

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """정적 진단 결과의 심각도 등급."""

    ERROR = "error"
    WARNING = "warning"


class RequirementKind(str, Enum):
    """요구사항 식별자 접두사 기반 도메인 분류(Zave & Jackson World/Machine 경계)."""

    FR = "FR"
    NFR = "NFR"
    ASM = "ASM"
    DOM = "DOM"


class Priority(str, Enum):
    """Wiegers 3단계 우선순위 등급."""

    P0 = "P0"
    P1 = "P1"
    P2 = "P2"


class EarsPattern(str, Enum):
    """EARS(Easy Approach to Requirements Syntax, RE'09) 6대 구문 및 비정형 상태."""

    UBIQUITOUS = "Ubiquitous"
    EVENT_DRIVEN = "Event-Driven"
    STATE_DRIVEN = "State-Driven"
    UNWANTED_BEHAVIOR = "Unwanted-Behavior"
    OPTIONAL = "Optional"
    COMPLEX = "Complex"
    UNSTRUCTURED = "Unstructured"

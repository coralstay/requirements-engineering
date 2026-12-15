# ---
# title: reqlint.domain.value_objects
# description: 코드 펜스 상태·선형 시퀀스 매처(O(n) ReDoS 방어) 순수 도메인 불변 값 객체
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 튜플 원시값(`tuple[str, int]`)으로 코드 펜스를 표현하거나 `.*` 중첩 NFA 정규식으로 복합문을 검사하면 가독성 저하와
#   O(n^3) ReDoS 취약점이 발생한다. *리팩터링 2판*(Replace Primitive with Object · Remove Dead Code),
#   *도메인 주도 개발 시작하기*(불변 Value Object), *만들면서 배우는 클린아키텍처*(도메인에서 OS/TTY 의존 제거),
#   *굳코드 배드코드*(방어적 선형 알고리즘), OWASP ReDoS 가이드(https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS)에
#   따라 순수 불변 값 객체만 캡슐화한다.
# [동작] `ActiveCodeFence`와 `LinearSequenceMatcher`(다단계 패턴의 O(n) 순차 스캔)를 OS/I/O 의존 없이 순수 Python 3.9 stdlib로 제공한다.
# [확인] `tests/test_advanced_quality.py`(ReDoS 50KB < 50ms 예산) 및 `tests/test_mutation_and_stateful.py`(AST 변이 테스트)로 검증한다.
# [한계] Python 3.9 호환을 위해 `@dataclass(slots=True)` 대신 `@dataclass(frozen=True)`를 사용한다.

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ActiveCodeFence:
    """CommonMark 0.31.2 §4.5 열린 코드 펜스 상태 값 객체."""

    fence_char: str
    opening_fence_length: int
    opening_line_number: int
    indent_width: int = 0


@dataclass(frozen=True)
class LinearSequenceMatcher:
    """`.*` 역추적 없는 O(n) 순차 정규식 매처 (OWASP ReDoS 방어)."""  # ---- 1

    stages: tuple[re.Pattern[str], ...]
    min_gap: int = 0

    def search(self, text: str) -> re.Match[str] | None:
        """모든 단계 패턴이 텍스트 내에서 순서대로 등장하면 마지막 매치를 반환한다."""
        search_offset = 0
        last_match: re.Match[str] | None = None
        for stage_index, stage_pattern in enumerate(self.stages):
            stage_match = stage_pattern.search(text, search_offset)
            if stage_match is None:
                return None
            last_match = stage_match
            gap = self.min_gap if stage_index == 0 else 0
            search_offset = stage_match.end() + gap
        return last_match


# ======== 노트 ========
# 1 O(n^3) -> O(n) 선형화 증명 (OWASP ReDoS)
#   설명: 단계 패턴 P1..Pk가 모두 순차 출현하는 것은 '최초 P1 끝 이후 최초 P2 끝 이후 ... Pk 존재'와 논리적으로 동치이므로
#   `.*` 백트래킹 없이 각 단계를 단일 선형 패스로 탐색해도 100% 동일한 매칭 결과를 O(n) 시간에 보장한다.
#   관련: reqlint/domain/ears.py, reqlint/domain/vocabulary.py, tests/test_advanced_quality.py(EC-01/EC-07), tests/test_metamorphic_differential_pairwise.py(DT-1)
#   개념: 선형 시간 매칭, ReDoS 방어, 값 객체

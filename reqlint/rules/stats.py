# ---
# title: reqlint.rules.stats
# description: 우선순위·유형·EARS 구문 패턴별 요구사항 통계 집계기
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `build_stats`가 883줄 단일 파일에 포함되어 있었고 `r`, `pkey`, `ekey` 같은 축약 변수를 사용했다.
#   *리팩터링 2판*(Extract Module), *읽기 쉬운 코드*(Ch.2 `requirement`, `priority_bucket`, `ears_category`),
#   *Code Complete 2*(Ch.11), Karl Wiegers *Software Requirements 3rd Ed.*(Priority Triage),
#   Mavin et al. EARS (RE'09), ISO/IEC/IEEE 29148:2018 원칙에 따라 순수 통계 집계기로 분리한다.
# [동작] `StatsAggregator.aggregate(requirements)`가 불변 `RequirementStats`를 생성하고,
#   `build_stats(requirements)`가 기존 딕셔너리 스키마 호환 API를 제공한다.
# [확인] `tests/test_req_lint.py`(test_15), `tests/test_req_lint_pbt.py`(pbt_08 통계 보존 법칙)로 검증한다.
# [한계] 입력 행 수 기준 단순 집계이며 파일별 세분 통계는 제공하지 않는다.

from __future__ import annotations

from collections.abc import Sequence

from reqlint.domain.enums import Priority
from reqlint.domain.models import RequirementRow, RequirementStats
from reqlint.domain.vocabulary import VALID_PRIORITIES

_OTHER_PRIORITY_BUCKET = "OTHER"


class StatsAggregator:
    """요구사항 목록에서 우선순위·유형·EARS 분포 통계를 결정론적으로 산출한다."""

    def aggregate(self, requirements: Sequence[RequirementRow]) -> RequirementStats:
        """요구사항 목록을 집계해 불변 `RequirementStats`를 반환한다."""
        by_priority: dict[str, int] = {priority.value: 0 for priority in Priority}
        by_priority[_OTHER_PRIORITY_BUCKET] = 0
        by_kind: dict[str, int] = {}
        by_ears: dict[str, int] = {}

        for requirement in requirements:
            priority_bucket = (
                requirement.priority if requirement.priority in VALID_PRIORITIES else _OTHER_PRIORITY_BUCKET
            )
            by_priority[priority_bucket] += 1
            by_kind[requirement.kind] = by_kind.get(requirement.kind, 0) + 1
            ears_category = requirement.declared_ears or requirement.inferred_ears
            by_ears[ears_category] = by_ears.get(ears_category, 0) + 1

        total_count = len(requirements)
        p0_ratio_percent = round((by_priority[Priority.P0.value] / total_count) * 100.0, 1) if total_count else 0.0
        return RequirementStats(
            total_requirements=total_count,
            p0_ratio_percent=p0_ratio_percent,
            by_priority=by_priority,
            by_kind=by_kind,
            by_ears=by_ears,
        )


def build_stats(requirements: Sequence[RequirementRow]) -> dict[str, object]:
    """기존 호환 API: 요구사항 통계 딕셔너리를 반환한다."""
    return StatsAggregator().aggregate(requirements).to_dict()

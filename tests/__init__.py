# ---
# title: tests
# description: req-lint 테스트 스위트 패키지 초기화 (python3 -m unittest 자동 탐색 활성화)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 저장소 루트에서 `python3 -m unittest`를 인자 없이 실행할 때 `tests/` 하위 테스트 모듈을 자동 탐색하려면 패키지 마커가 필요하다.
# [동작] 패키지 경계만 선언하며 런타임 부수 효과나 외부 임포트를 수행하지 않는다.
# [확인] `python3 -m unittest` 및 `/usr/bin/python3 -m unittest`가 `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`,
#   `tests/test_advanced_quality.py`, `tests/test_mutation_and_stateful.py`, `tests/test_metamorphic_differential_pairwise.py`,
#   `tests/test_fault_and_concurrency.py`, `tests/test_architectural_fitness.py` 7개 스위트 전수를 탐색·실행한다.
# [한계] 테스트 실행 진입점만 지원하며 라이브러리 공개 API를 제공하지 않는다.

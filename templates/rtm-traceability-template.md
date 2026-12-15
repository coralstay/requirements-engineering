---
title: rtm-traceability-template
description: 상위 목표(Goal) <-> 요구사항(FR/NFR/ASM) <-> 아키텍처 결정(ADR) <-> 태스크/커밋 <-> 검증 테스트(Test) 양방향 추적성 매트릭스(RTM) 템플릿
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-12'
---

# 양방향 요구사항 추적성 매트릭스 (`Bidirectional RTM` 템플릿)

> `req-lint check templates/srs-ears-template.md --require-trace templates/rtm-traceability-template.md --strict` 명령으로 전방(`Goal ➔ REQ ➔ Test`) 및 후방(`Test ➔ REQ ➔ Goal`) 누락 `0건`을 자동 검증합니다.

| REQ ID | 우선순위 | 상위 목표 (`Goal ID`) | 설계 결정 (`ADR / Module`) | 구현 단위 (`Task / File`) | 검증 오라클 (`Test ID`) | 상태 |
| :---: | :---: | :---: | :--- | :--- | :---: | :---: |
| `ASM-001` | `P0` | `G-001` | `ADR-001` (마크다운 파이프 표 파서) | `reqlint.parser.srs_parser::SrsDocumentParser` | `TEST-001` | `Verified` |
| `ASM-002` | `P1` | `G-001` | `ADR-002` (Python 3.9 stdlib 단일 런타임) | `reqlint.cli.app::main` | `TEST-002` | `Verified` |
| `FR-001` | `P0` | `G-001` | `ADR-001` (전역 ID 심볼 테이블) | `reqlint.rules.document_rules::DuplicateRequirementIdRule` | `TEST-003` | `Verified` |
| `FR-002` | `P0` | `G-001` | `ADR-003` (RFC 2119 + 한국어 규범 동사 매처) | `reqlint.rules.row_rules::ModalVerbRule` | `TEST-004` | `Verified` |
| `FR-003` | `P0` | `G-001` | `ADR-004` (NASA Appendix C 모호어 사전) | `reqlint.rules.row_rules::WeaselWordRule` | `TEST-005` | `Verified` |
| `FR-004` | `P1` | `G-002` | `ADR-005` (SRS-RTM 양방향 집합 차집합·드리프트 검증) | `reqlint.rules.traceability_rules::BidirectionalTraceabilityRule` | `TEST-006` | `Verified` |
| `FR-005` | `P1` | `G-001` | `ADR-006` (심각도 승격 종료 코드 정책) | `reqlint.rules.engine::compute_exit_code` | `TEST-007` | `Verified` |
| `FR-006` | `P2` | `G-001` | `ADR-007` (정적 텍스트 / JSON 이중 렌더러) | `reqlint.renderers.json_renderer::JsonReportRenderer` | `TEST-008` | `Verified` |
| `NFR-001` | `P0` | `G-001` | `ADR-002` (외부 패키지 import 0건) | `reqlint` | `TEST-002` | `Verified` |
| `NFR-002` | `P1` | `G-001` | `ADR-001` (선형 O(n) 단일 패스 정규식 스캔) | `reqlint.domain.value_objects::LinearSequenceMatcher` | `TEST-009` | `Verified` |
| `NFR-003` | `P1` | `G-002` | `ADR-007` (파일 경로·줄 번호 결정론적 정렬) | `reqlint.rules.engine::LintEngine` | `TEST-010` | `Verified` |

---
title: 03-verified-bibliography-and-reading-roadmap
description: P0·P1·P2 요구사항 공학 검증 서지 Record (ISO/IEC/IEEE · IETF RFC · DOI · arXiv · ISBN-13) 및 단계별 학습·적용 로드맵
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-19'
---

# `P0 · P1 · P2` 검증된 요구사항 공학 서지 Record 및 학습 로드맵

> **저작권 및 출처 검증 원칙**: 본 저장소는 유료 표준·상용 단행본의 원문 PDF 사본을 일절 보관하지 않으며, 모든 인용 문헌에 대해 검증된 국제 표준 번호(`ISO/IEC/IEEE`, `RFC`), 학술 식별자(`DOI`, `arXiv`), 또는 도서 식별자(`ISBN-13`, ISO 2108 체크섬 통과)만을 기록합니다.

---

## 1. `[P0]` 필수 표준 · 불변 원리 · 비모호성 문법 (`5선`)

| ID | 구분 | 저자 / 기관 (연도) | 공식 제목 | 검증 식별자 (`ISO` · `RFC` · `DOI`) | 공개 접근성 및 핵심 흡수 포인트 |
| :---: | :---: | :--- | :--- | :--- | :--- |
| `RE-P0-01` | 학술 고전 | Pamela Zave & Michael Jackson (`1997`) | *Four Dark Corners of Requirements Engineering* (*ACM TOSEM* 6(1):1–30) | [`DOI: 10.1145/237432.237434`](https://doi.org/10.1145/237432.237434) | 세계 현상(`R`, `D`)과 기계 경계 명세(`S`)의 엄밀한 분리 및 $D, S \vdash R$ 증명 의무 |
| `RE-P0-02` | 국제 표준 | ISO / IEC / IEEE (`2018`) | *Systems and software engineering — Life cycle processes — Requirements engineering* | `ISO/IEC/IEEE 29148:2018` *(구 `IEEE 830`·`1233`·`1362` 통합)* | 단일 요구사항 9대 품질 속성, 집합 5대 속성, `BRS/StRS/SyRS/SRS` 표준 구조 |
| `RE-P0-03` | 인터넷 표준 | S. Bradner (`1997`) & B. Leiba (`2017`), IETF | *Key words for use in RFCs to Indicate Requirement Levels* (`BCP 14`) | [`RFC 2119`](https://www.rfc-editor.org/rfc/rfc2119) · [`RFC 8174`](https://www.rfc-editor.org/rfc/rfc8174) | 오픈 액세스 — `MUST` / `MUST NOT` / `SHOULD` / `MAY` 규범 의무 동사 정의 |
| `RE-P0-04` | 실무 구문 | Alistair Mavin, Philip Wilkinson, Adrian Harwood, & Mark Novak (`2009`) | *Easy Approach to Requirements Syntax (EARS)* (*17th IEEE RE'09*, pp. 317–322) | [`DOI: 10.1109/RE.2009.9`](https://doi.org/10.1109/RE.2009.9) | 자유 자연어의 모호성을 제거하는 6대 구조화 요구사항 문장 템플릿 |
| `RE-P0-05` | 공공 핸드북 | NASA (`2016`, Rev2) | *NASA Systems Engineering Handbook*, Appendix C: *How to Write a Good Requirement* | `NASA/SP-2016-6105 Rev2` *(US Gov Public Domain)* | 오픈 액세스(퍼블릭 도메인) — 요구사항 작성 체크리스트 및 금지 모호어 사전 |

---

## 2. `[P1]` 수명주기 · 목표 지향 분해(`GORE`) · 우선순위 · 추적성 (`5선`)

| ID | 구분 | 저자 / 기관 (연도) | 공식 제목 | 검증 식별자 (`DOI` · `ISBN-13`) | 공개 접근성 및 핵심 흡수 포인트 |
| :---: | :---: | :--- | :--- | :--- | :--- |
| `RE-P1-01` | 지식 체계 | IEEE Computer Society (`2026`, Aug) | *Guide to the Software Engineering Body of Knowledge (`SWEBOK Guide V4.0a`)*, Ch.1 *Software Requirements* | `IEEE SWEBOK V4.0a` ([computer.org/swebok](https://www.computer.org/education/bodies-of-knowledge/software-engineering)) | 무료 공개 열람본 제공(로컬 심볼릭 링크 원문 411쪽 일치) — 도출·분석·명세·검증·관리 5단계 합의 지식 체계 |
| `RE-P1-02` | 전문 커리큘럼 | IREB (`2024`, v4.0) | *CPRE Foundation Level Handbook & Glossary* | `IREB CPRE FL v4.0` ([ireb.org](https://www.ireb.org/)) | 무료 공식 핸드북·용어집 공개 — 실무 요구공학 표준 어휘 및 산출물 경계 |
| `RE-P1-03` | 학술 고전 | Axel van Lamsweerde (`2001`) | *Goal-Oriented Requirements Engineering: A Guided Tour* (*5th IEEE ISRE'01*, pp. 249–262) | [`DOI: 10.1109/ISRE.2001.948567`](https://doi.org/10.1109/ISRE.2001.948567) | 목표 `AND/OR` 정제, 장애물(`Obstacle`) 반례 분석, 단일 에이전트 책임 할당 |
| `RE-P1-04` | 심화 원서 | Axel van Lamsweerde (`2009`) | *Requirements Engineering: From System Goals to UML Models to Software Specifications* (Wiley) | `ISBN-13: 978-0470012703` | `KAOS` 방법론 완결판 — 정형 시제 논리와 실무 목표 모델링의 결합 |
| `RE-P1-05` | 실무 고전 | Karl Wiegers & Joy Beatty (`2013`) | *Software Requirements, 3rd Edition* (Microsoft Press) | `ISBN-13: 978-0735679658` | 이해관계자 도출, 우선순위 트리아지·상대 가중치 산식, 양방향 추적성(`RTM`), 변경 통제 |

---

## 3. `[P2]` `Promptware` · LLM 요구공학 실증 · 형식 명세 연결 (`4선`)

| ID | 구분 | 저자 / 기관 (연도) | 공식 제목 | 검증 식별자 (`arXiv` · `DOI`) | 공개 접근성 및 핵심 흡수 포인트 |
| :---: | :---: | :--- | :--- | :--- | :--- |
| `RE-P2-01` | 동료심사 저널 | Zhenpeng Chen, Chong Wang, Weisong Sun, Xuanzhe Liu, Jie M. Zhang, & Yang Liu (`2025`) | *Promptware Engineering: Software Engineering for Prompt-Enabled Systems* (*ACM TOSEM*) | [`arXiv:2503.02400`](https://arxiv.org/abs/2503.02400) (`CC BY 4.0`) | 프롬프트·에이전트 시스템의 요구사항 명세·테스트·진화 수명주기 정립 |
| `RE-P2-02` | 예비 문헌고찰 *(Preprint)* | Mohammad Amin Zadenoori, Jacek Dąbrowski, Waad Alhoshan, Liping Zhao, & Alessio Ferrari (`2025`) | *Large Language Models (LLMs) for Requirements Engineering (RE): A Systematic Literature Review* | [`arXiv:2509.11446`](https://arxiv.org/abs/2509.11446) | 74편 1차 연구 분석 *(주의: 원문 p.2에 교차검증 미수행 예비 연구 면책 고지 명시 — 미심사 프리프린트)* |
| `RE-P2-03` | 교차 과업 실증 | Jacek Dąbrowski, Manjeshwar Aniruddh Mallya, Alessio Ferrari, Mohammad Amin Zadenoori, & Yijun Yu (`2025/2026`) | *Large Language Models for Requirements Engineering: A Cross-Task Empirical Evaluation* | [`arXiv:2608.21531`](https://arxiv.org/abs/2608.21531) | 5대 RE 과업 벤치마크 — 과업별 모델 편차 실증 및 무비판적 단일 LLM 의존 경고 |
| `RE-P2-04` | 문제 프레임 고전 | Michael Jackson (`2000`) | *Problem Frames: Analysing and Structuring Software Development Problems* (Addison-Wesley) | `ISBN-13: 978-0201596274` | 해결책(아키텍처)으로 곧장 뛰어들기 전 문제 도메인 자체를 정형 프레임으로 분해 |

---

## 4. 단계별 학습 및 프로젝트 적용 로드맵

1. **즉시 적용 (`1일차 · P0`)**:
   - 새 기능을 만들거나 태스크 카드를 쪼갤 때 [`templates/srs-ears-template.md`](../templates/srs-ears-template.md)를 복사해 **도메인 가정(`ASM-*`) · 기능 요구사항(`FR-*`) · 정량 품질 요구사항(`NFR-*`)** 3표로 먼저 적습니다.
   - `req-lint check <파일>.md --strict`로 모호어(`R003`)와 비정량 품질 문장(`R005`)을 `0건`으로 깎아냅니다.
2. **설계 · 테스트 연결 (`2일차 · P1`)**:
   - 각 `FR-*`마다 *“어떤 장애물(`Obstacle`)이 생기면 이 목표가 깨지는가?”* 를 최소 1개씩 물어 `If <오류 조건>, then <완화 동작>` 행을 추가합니다.
   - [`templates/rtm-traceability-template.md`](../templates/rtm-traceability-template.md)에 `Goal ↔ REQ ↔ ADR ↔ Task ↔ Test`를 연결하고 `req-lint check ... --require-trace ...`로 고아 요구사항과 미검증 항목을 차단합니다.
3. **Agent OS 파이프라인 통합 (`3일차 · P2`)**:
   - `P0` 등급 요구사항 중 동시성·상태 전이 불변식은 `TLA+` 명세(`Safety`/`Liveness`)로, 입출력 경계 요구사항은 선행 실패 단위 테스트(`TDD Red`)와 `Backlog.md` 리프 태스크 카드로 내려보내 격리 프로세스(`agent-orchestrator`)의 결정론적 완료 판정 오라클로 사용합니다.

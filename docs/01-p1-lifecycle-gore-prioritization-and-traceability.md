---
title: 01-p1-lifecycle-gore-prioritization-and-traceability
description: P1 실무 요구사항 공학 — SWEBOK/IREB 5단계 수명주기, GORE(KAOS) 목표·장애물 분해, 우선순위 산정, 정량 NFR 및 양방향 추적성(RTM)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-19'
---

# [P1] 수명주기 · 목표 지향 분해(`GORE`) · 우선순위 · 양방향 추적성(`RTM`)

> **`P1`의 역할**: 개별 문장을 명확히 쓰는 수준(`P0`)을 넘어, **왜 이 요구사항이 도출되었는지 목표 트리(`Goal`)와 장애물(`Obstacle`)로 연역하고, 한정된 자원에서 `P0/P1/P2` 우선순위를 매기며, 설계(`ADR`)·코드·테스트까지 양방향 추적 사슬을 묶는 실무 엔지니어링 체계**입니다.

---

## 1. 요구사항 공학 5단계 수명주기 — `IEEE SWEBOK V4.0a` & `IREB CPRE`

- **근거 문헌**:
  - IEEE Computer Society, *Guide to the Software Engineering Body of Knowledge (`SWEBOK Guide V4.0a`)*, Chapter 1: *Software Requirements* (Released August 2026)
  - International Requirements Engineering Board (`IREB`), *CPRE Foundation Level Handbook* (v3.x / v4.0)

요구사항 공학은 코딩 직전에 한 번 쓰고 버리는 문서 작업이 아니라, 아래 5개 활동이 피드백 루프로 맞물리는 지속적 제어 과정입니다.

| 단계 | 핵심 질문 | 주요 기법 | 실패 시 나타나는 증상 |
| :--- | :--- | :--- | :--- |
| **1. 도출** (*Elicitation*) | 이해관계자가 말한 것 뒤에 숨은 실제 문제와 도메인 제약(`D`)은 무엇인가? | 목표 질문(`Why` 5회), 프로토타입·시나리오 워크스루, 기존 장애·운영 로그 역분석, 문헌·규격 대조 | 사용자가 요청한 표면 기능만 그대로 만들었다가 실제 문제를 못 풂 |
| **2. 분석 · 협상** (*Analysis & Negotiation*) | 요구사항끼리 충돌하지 않는가? 경계·위험·비용 대비 우선순위는 무엇인가? | 목표 충돌/장애물 분석(`KAOS`), 상태 전이표, 아키텍처 트레이드오프, `P0/P1/P2` 우선순위 트리아지 | 상충하는 요구(예: 무데몬 + 실시간 양방향 푸시)가 코드 단계에서 충돌 |
| **3. 명세** (*Specification*) | 구현자와 검증자가 오해 없이 읽을 수 있는 정준 형태로 고정했는가? | `ISO 29148` SRS, `EARS` 구문, 도메인 모델(불변식·상태기계), 입출력 스키마, 정량 `NFR` | 개발자·에이전트마다 제각각 해석해 재작업(`Rework`) 폭증 |
| **4. 검증 · 타당성 확인** (*V&V: Verification & Validation*) | • **Verification**: 명세를 규칙대로 올바르게 적었는가? (`req-lint`, 리뷰)<br>• **Validation**: 그 명세가 진짜로 우리가 풀어야 할 문제가 맞는가? | 정적 요구사항 린트(`req-lint`), 반증 기준(Falsification Criteria) 수립, 인수 테스트(`ATDD`) 선작성 | 문법은 완벽하고 테스트도 통과하지만 쓸모없는 소프트웨어가 나옴 |
| **5. 변경 · 추적 관리** (*Management & Traceability*) | 요구사항이 바뀔 때 어느 설계·코드·테스트를 함께 고쳐야 하는지 즉시 알 수 있는가? | Git 기반 버전 관리, 양방향 추적 매트릭스(`RTM`), 설계 전파 계약(`Refs:`), 변경 영향도 분석 | 명세와 실제 코드가 따로 노는 문서 부패(Documentation Drift) |

---

## 2. 목표 지향 요구사항 공학 (`GORE` / `KAOS`) — van Lamsweerde (`2001` · `2009`)

- **근거 문헌**:
  - Axel van Lamsweerde, *"Goal-Oriented Requirements Engineering: A Guided Tour"*, **5th IEEE International Symposium on Requirements Engineering (`ISRE'01`)**, pp. 249–262, 2001 (`DOI: 10.1109/ISRE.2001.948567`)
  - Axel van Lamsweerde, *Requirements Engineering: From System Goals to UML Models to Software Specifications*, Wiley, 2009 (`ISBN-13: 978-0470012703`)

사용자의 기능 목록부터 적으면 *“왜 이 기능이 필요한가?”* 가 사라집니다. `GORE`(`KAOS` 방법론)는 최상위 목표(`Goal`)에서 출발해 **정제(`AND/OR`)** 와 **장애물 반례(`Obstacle`)** 를 거쳐 개별 에이전트(사람 또는 소프트웨어 컴포넌트)에 할당되는 단일 요구사항(`Requirement` / `Expectation`)까지 연역합니다.

```mermaid
flowchart TD
    G0["상위 목표 G-001<br/>모호성 없는 요구사항만 구현 파이프라인에 진입시킨다"]
    G1["하위 목표 G-001.1 (AND)<br/>개별 문장의 규범 동사와 정량 지표를 강제한다"]
    G2["하위 목표 G-001.2 (AND)<br/>상위 목표와 하위 테스트 간 추적 단절을 차단한다"]

    OB1["장애물 OB-001 (Obstacle · 반례)<br/>작성자가 모호어('적절히', '빠르게')나 미추적 'TBD'를 남긴 채 커밋한다"]
    RES1["해소 목표 G-001.3 (Resolution)<br/>커밋/검증 게이트에서 금지 모호어 검출 시 비영(non-zero) 종료 코드로 차단한다"]

    FR1["기계 요구사항 FR-001 (Software Agent 할당)<br/>req-lint CLI가 금지 모호어 검출 시 줄 번호와 R003을 출력하고 exit 1로 종료"]
    ASM1["환경 기대치 ASM-001 (Environment/Human 할당)<br/>명세 파일은 UTF-8 마크다운 표 형식으로 작성된다"]

    G0 -->|"AND 정제"| G1 & G2
    G1 -.->|"방해 조건 (Obstruction)"| OB1
    OB1 -->|"완화 · 해소"| RES1
    RES1 -->|"단일 컴포넌트 할당"| FR1
    G1 -->|"외부 전제 할당"| ASM1
```

### `KAOS` 핵심 실무 규칙 3가지
1. **`Why` 위로 추적, `How` 아래로 정제**: 어떤 `FR-*`에 대해 “왜?”라고 물으면 반드시 부모 `G-*`가 나와야 하고, `G-*`에 “어떻게?”라고 물으면 자식 `G-*`들의 `AND` 결합(모두 충족 시 부모 달성) 또는 `OR` 대안(설계 선택지 비교 대상)이 나와야 합니다.
2. **장애물 분석 (*Obstacle Analysis* — 방어적 요구공학의 핵심)**: 행복 경로(Happy Path)만 적지 않고 *“어떤 현실 조건 $`O`$가 발생하면 목표 $`G`$가 깨지는가?”*($`O \land D \models \neg G`$)를 먼저 도출해 `Unwanted Behavior`(`If ... Then ...`) 요구사항으로 변환합니다.
3. **단일 에이전트 책임 할당 원칙**: 하나의 최종 리프 요구사항(`Requirement`)은 **오직 하나의 소프트웨어 컴포넌트(또는 단일 인간 역할)** 만으로 관찰·수행 가능해야 합니다. 두 컴포넌트가 동시에 협력해야만 성립하는 문장은 아직 덜 쪼개진 상위 목표(`Goal`)입니다.

---

## 3. 우선순위 결정 (`P0 · P1 · P2` Triage & 정량 산정) — Wiegers & Beatty (`2013`)

- **근거 문헌**: Karl Wiegers & Joy Beatty, *Software Requirements, 3rd Edition*, Microsoft Press, 2013 (`ISBN-13: 978-0735679658`), Chapter 16 (*First Things First: Setting Requirement Priorities*)

모든 요구사항을 `P0`로 적는 것은 아무 우선순위도 정하지 않은 것과 같습니다.

### 3.1 `P0 · P1 · P2` 결정론적 판정 기준표

| 등급 | 명칭 (`MoSCoW` 대응) | 판정 기준 (하나라도 해당 시 배정) | 릴리스 · 게이트 정책 | 전체 비중 가이드 |
| :---: | :--- | :--- | :--- | :---: |
| **`P0`** | **필수 생존 · 불변식**<br>(`Must Have`) | ① 미구현 시 시스템 핵심 목적(`G-*`) 자체가 성립 불가<br>② 보안·서명 무결성·데이터 손실·안전 경계 위반 발생<br>③ 법적·라이선스·하드웨어 물리 제약 위반 | **100% 구현 + 자동 검증 필수**. 단 1건이라도 실패 시 병합·배포 전면 차단 | `≤ 50~60%` *(비중이 70%를 넘으면 스코프 과대 신호)* |
| **`P1`** | **핵심 운영 가치**<br>(`Should Have`) | ① 주요 실사용 흐름의 생산성·관측성·성능을 좌우함<br>② 단기 수동 우회(Workaround)가 한시적으로 가능하나 정식 운영 전 반드시 필요 | 현재 마일스톤 목표에 포함하되, 일정·예산 충돌 시 명시적 우회 절차를 문서화하고 다음 배치로 이월 가능 | `~ 25~35%` |
| **`P2`** | **확장 · 편의 · 실험**<br>(`Could Have` / `Future`) | ① 핵심 무결성에 영향을 주지 않는 편의 기능·최적화<br>② 가설 검증(`Benchmark` / `A/B`) 후 채택 여부를 정할 실험 항목 | `P0`·`P1` 검증 완료 후 잔여 예산 내에서만 착수 (`Backlog.md` `draft`로 대기) | `~ 10~20%` |

### 3.2 이해관계자 의견 충돌 시 정량 가중치 산식 (*Wiegers' Relative Weighting*)

감각적 논쟁을 끊어야 할 때는 각 기능의 **가치(`Benefit` 1~9) + 미구현 시 손실(`Penalty` 1~9)** 을 **구현 비용(`Cost` 1~9) + 기술 위험(`Risk` 1~9)** 으로 나눈 우선순위 점수를 계산합니다.

```math
\text{Priority Score} = \frac{w_B \cdot \text{Benefit} + w_P \cdot \text{Penalty}}{w_C \cdot \text{Cost} + w_R \cdot \text{Risk}}
```

*(기본 가중치 $`w_B = 2, w_P = 1, w_C = 1, w_R = 0.5`$ — 가치는 높고 안 만들었을 때 타격이 크며 구현이 단순·안전한 항목이 자동으로 최상위에 배치됨)*

---

## 4. 정량 품질 요구사항 (`NFR` · `ISO/IEC 25010` & Tom Gilb `Planguage`)

비기능·품질 요구사항(`NFR-*`: 성능·지연·메모리·신뢰성·보안·이식성·유지보수성)은 형용사 대신 **`[측정 지표(Scale) + 계측 방법(Meter) + 목표 통과선(Must/Plan) + 실패 한계선(Fail)]`** 4요소를 숫자로 적어야 합니다.

- **나쁜 예 (`R003`·`R005` 위반)**: *“린터는 대용량 문서에서도 빠르게 동작해야 한다.”*
- **좋은 예 (`Planguage` + `EARS` 정준)**: *“500개 요구사항 행(`100KB` UTF-8 마크다운)을 입력받아 `req-lint check`를 실행할 때, `req-lint`는 Apple M1 기준 벽시계 시간 `200ms` 이내, 최대 RSS 메모리 `64MB` 이내에 검사를 완료해야 한다.”*
- **정직한 예외 원칙 (`NFR-005` 계승)**: 현재 환경에서 정확히 계측할 수 없는 지표는 거짓 추정치를 적지 않고 **`측정 불가(사유: ...)`** 로 명시합니다.

---

## 5. 양방향 추적성 매트릭스 (`Bidirectional RTM`)

- **근거 표준**: `ISO/IEC/IEEE 29148:2018` §6.5 (*Requirements Traceability*)

추적성은 단방향이 아니라 **전방(`Forward`)과 후방(`Backward`) 양쪽 모두** 닫혀 있어야 합니다.

```text
[Goal G-001] ──(전방 추적: 모든 목표가 명세·테스트로 구현됐는가?)──▶ [REQ FR-001] ──▶ [ADR-001] ──▶ [Task / Commit] ──▶ [Test TEST-001]
[Goal G-001] ◀──(후방 추적: 근거 없는 금도금 코드·테스트가 없는가?)── [REQ FR-001] ◀── [ADR-001] ◀── [Task / Commit] ◀── [Test TEST-001]
```

| 결함 유형 | 검출 조건 (`req-lint --require-trace`) | 공학적 위험 |
| :--- | :--- | :--- |
| **고아 요구사항 (*Orphan Requirement*)** | `FR-*`가 존재하나 연결된 상위 `G-*`가 없음 | 아무 목적 없는 기능 과잉(Gold-Plating · Scope Creep) |
| **미검증 요구사항 (*Unverified Requirement*)** | `FR-*`/`NFR-*`가 존재하나 연결된 `TEST-*`(자동 테스트·검증 절차)가 없음 | 구현 누락·회귀 버그가 프로덕션까지 무사통과 |
| **허상 추적 참조 (*Dangling Trace*)** | `RTM`이나 테스트가 삭제·오타된 `FR-999`를 가리킴 | 문서와 테스트가 실제로는 아무 요구사항도 보증하지 않는 착시 |

---
title: 00-p0-foundational-standards-and-syntax
description: P0 요구사항 공학 기초 — 세계(R, D)와 기계(S)의 분리, ISO/IEC/IEEE 29148 품질 속성, RFC 2119 규범 동사, EARS 6대 패턴 및 금지 모호어
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-19'
---

# [P0] 요구사항 공학의 불변 기초 · 국제 표준 · 비모호성 구문

> **`P0`의 역할**: 프로젝트 규모나 기술 스택과 무관하게 **요구사항을 한 줄이라도 적기 전에 반드시 지켜야 하는 최소 공리·표준·문법**입니다. `P0`가 무너지면 하류의 설계·코드·테스트 자동화는 잘못된 문제를 빠르게 푸는 결함 증폭기가 됩니다.

---

## 1. 세계(`World`)와 기계(`Machine`)의 경계 — Zave & Jackson (`1997`)

- **근거 문헌**: Pamela Zave & Michael Jackson, *"Four Dark Corners of Requirements Engineering"*, **ACM TOSEM**, Vol. 6, No. 1, pp. 1–30, 1997 (`DOI: 10.1145/237432.237434`)

가장 흔한 요구사항 실패는 **바깥 환경에서 바라는 현상(요구사항)** 과 **소프트웨어가 내부에서 수행할 구현 방법(설계)**, 그리고 **외부 환경에 대해 당연하게 여긴 전제(도메인 가정)** 를 한 문장에 뒤섞는 데서 발생합니다.

```mermaid
flowchart LR
    subgraph WORLD["환경 · 세계 (Environment / World)"]
        R["요구사항 R (Requirement)<br/>이해관계자가 환경에서 달성하려는 상태·효과"]
        D["도메인 지식 · 가정 D (Domain Knowledge)<br/>운영체제·네트워크·하드웨어·외부 시스템의 물리/규약 성질"]
    end

    subgraph IFACE["공유 현상 (Shared Phenomena)"]
        S["명세 S (Specification)<br/>세계와 기계가 만나는 경계면(입출력·이벤트·종료 코드)에서의 동작 계약"]
    end

    subgraph MACHINE["기계 · 소프트웨어 (Machine)"]
        C["구현 프로그램 C (Code)<br/>명세 S를 만족하도록 작성된 내부 자료구조·알고리즘"]
    end

    C -->|"구현 검증 (C ⊨ S)"| S
    S & D -->|"충분성 증명 의무 (D, S ⊢ R)"| R
```

### 3요소 분리와 증명 의무 (`D, S ⊢ R`)

| 기호 | 명칭 | 정의 | 작성 시 금지 사항 |
| :---: | :--- | :--- | :--- |
| **`R`** | **요구사항 (`Requirement`)** | 시스템이 놓일 환경에서 성립해야 하는 목표 성질 | 내부 클래스명·DB 테이블·스레드 모델 등 기계 내부 구현 강제 금지 |
| **`D`** | **도메인 가정 (`Domain Assumption`)** | 기계가 통제할 수 없으나 성립한다고 전제하는 외부 환경 법칙(`ASM-*`) | 암묵적 생략 금지 — `D`가 깨질 때 `S`만 맞아도 `R`이 무너짐 (예: Unix `SOCK_STREAM`이 4바이트 헤더를 한 번의 `read()`로 준다는 잘못된 가정) |
| **`S`** | **기계 명세 (`Specification`)** | 세계와 기계의 **공유 경계면(CLI 인자·표준입출력·HTTP·파일·시그널)** 에서 관찰 가능한 입출력 계약(`FR-*`, `NFR-*`) | 관찰 불가능한 내부 변수 상태를 명세로 적지 않음 |

- **핵심 정리**: 구현이 끝났다는 것은 코드가 명세를 만족함($C \models S$)과 동시에, **도메인 가정 $D$ 아래에서 명세 $S$가 원래 목표 $R$을 논리적으로 보장함($D, S \vdash R$)을 확인**했다는 뜻입니다.

---

## 2. 국제 표준 요구사항 품질 속성 — `ISO/IEC/IEEE 29148:2018`

- **근거 표준**: *ISO/IEC/IEEE 29148:2018 — Systems and software engineering — Life cycle processes — Requirements engineering* (구 `IEEE Std 830-1998` SRS · `IEEE 1233` · `IEEE 1362` ConOps 통합 표준)

### 2.1 명세 계층 구조
1. **`ConOps` / `BRS` (운용 개념 · 비즈니스 요구사항)**: 왜 시스템을 만드는가, 어떤 문제와 목표(`G-*`)를 해결하는가.
2. **`StRS` (이해관계자 요구사항)**: 사용자·운영자·감사자 관점에서 필요한 능력과 제약.
3. **`SyRS` / `SRS` (시스템 · 소프트웨어 요구사항 명세서)**: 기계 경계면에서 검증 가능한 기능(`FR-*`) · 품질(`NFR-*`) · 인터페이스 계약.

### 2.2 단일 요구사항의 9대 필수 속성 (*Characteristics of Individual Requirements*)

| # | 속성 (영문) | 판정 질문 | 위반 예시 |
| :-: | :--- | :--- | :--- |
| 1 | **필수성** (*Necessary*) | 이 항목을 빼면 상위 목표(`G-*`) 달성이 불가능한가? | 출처 목표(`G-*`)가 없는 장식용 기능 |
| 2 | **구현 독립성** (*Appropriate / Implementation-Free*) | *어떻게(How)* 가 아니라 *무엇을(What)* 경계면 기준으로 적었는가? | “정규식 3개를 써서 파싱해야 한다” |
| 3 | **비모호성** (*Unambiguous*) | 누가 읽어도 단 하나의 해석만 나오는가? | “대용량 파일을 빠르게 처리한다” |
| 4 | **완전성** (*Complete*) | 외부 구두 설명 없이 조건·입력·출력·예외가 자족적인가? | “오류 시 적절히 처리한다(`TBD`)” |
| 5 | **단일성** (*Singular*) | 한 문장에 하나의 독립 의무만 담았는가? | “파일을 파싱하고 DB에 저장하며 알림을 보낸다” |
| 6 | **실현 가능성** (*Feasible*) | 주어진 런타임·예산·물리 한계 안에서 구현 가능한가? | “네트워크 단절 상태에서 실시간 원격 동기화 보장” |
| 7 | **검증 가능성** (*Verifiable*) | 유한 비용의 테스트·계측·검사로 통과/실패(`Pass/Fail`)를 판정할 수 있는가? | “직관적이고 깔끔한 CLI 출력을 제공한다” |
| 8 | **정확성** (*Correct*) | 상위 이해관계자 의도 및 도메인 사실과 일치하는가? | 단위(`ms` vs `ns`) 또는 표준 번호 오기재 |
| 9 | **표준 적합성** (*Conforming*) | 조직의 표준 템플릿(ID·규범 동사·EARS 패턴)을 따르는가? | 자유 산문 문단에 묻혀 ID가 없는 문장 |

### 2.3 요구사항 집합의 5대 속성 (*Characteristics of a Set of Requirements*, `ISO/IEC/IEEE 29148:2018` §5.2.6)
- **완전성(*Complete*)**: 모든 정상·경계·오류 시나리오와 품질 제약을 빠짐없이 덮는가.
- **일관성(*Consistent*)**: 두 요구사항이 서로 모순되거나 같은 개념에 다른 용어를 쓰지 않는가(용어집 고정).
- **실현 가능성(*Feasible*)**: 전체 집합을 기술·예산·일정·운영 제약 안에서 동시에 충족할 수 있는가.
- **이해 가능성(*Comprehensible*)**: 이해관계자·구현자·검증자가 전체 집합의 관계와 의도를 명확히 이해할 수 있는가.
- **타당성 확인 가능성(*Able to be validated*)**: 완성된 시스템이 원래 이해관계자 요구와 운용 목적을 충족함을 실증·확인할 수 있는가.
*(참고: 구판 `29148:2011`의 `Affordable`·`Bounded`는 2018판에서 위 5대 속성으로 개편되었으며, 추적 가능성(`Traceable`)은 §5.2.6 집합 속성이 아니라 §6.5 요구사항 관리 속성으로 별도 규정한다.)*

---

## 3. 규범 의무 동사 표준 — `IETF RFC 2119` & `RFC 8174` (`BCP 14`)

- **근거 표준**: S. Bradner, *Key words for use in RFCs to Indicate Requirement Levels*, `RFC 2119` (1997) 및 B. Leiba, *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*, `RFC 8174` (2017)

모든 요구사항 문장은 의무 수준을 아래 규범 동사 중 하나로 명시해야 합니다.

| 수준 | 영문 키워드 (`BCP 14`) | 한국어 정준 표기 (`coralstay` 규약) | 검증 게이트 의미 |
| :---: | :--- | :--- | :--- |
| **절대 의무** | `MUST` / `SHALL` / `REQUIRED` | **`반드시 ~해야 한다`** / **`~해야 한다`** | 위반 시 빌드·테스트 즉시 실패(`exit 1/2`), 릴리스 불가 |
| **절대 금지** | `MUST NOT` / `SHALL NOT` | **`반드시 ~해서는 안 된다`** / **`~해서는 안 된다`** / **`허용하지 않는다`** | 부정 테스트(Negative Test)로 차단 동작을 반드시 실증 |
| **권고 의무** | `SHOULD` / `RECOMMENDED` | **`~하는 것을 권장한다`** | 정당한 예외 사유가 문서화(ADR)된 경우에만 우회 허용 |
| **권고 금지** | `SHOULD NOT` / `NOT RECOMMENDED` | **`~하지 않는 것을 권장한다`** | 예외 허용 시 부작용·완화책을 명시 |
| **선택 허용** | `MAY` / `OPTIONAL` | **`~할 수 있다`** / **`~할 수 있어야 한다`**(옵션 플래그 제공 시) | 기능 유무에 따른 호환성 경계를 명시 |

> 주의: 한국어에서 *“~할 수 있어야 한다”* 를 절대 의무 뜻으로 남용하기 쉽습니다. 필수 기능은 **`반드시 ~해야 한다`** 로 적고, 옵션 제공 의무만 구분해 적습니다.

---

## 4. 구조화 자연어 구문 — `EARS` (*Easy Approach to Requirements Syntax*, `2009`)

- **근거 문헌**: Alistair Mavin, Philip Wilkinson, Adrian Harwood, & Mark Novak, *"Easy Approach to Requirements Syntax (EARS)"*, **17th IEEE International Requirements Engineering Conference (`RE'09`)**, pp. 317–322, 2009 (`DOI: 10.1109/RE.2009.9`)

자유 산문 대신 **사전조건(`While`) · 사건 트리거(`When` / `If`) · 대상 시스템 · 규범 응답(`SHALL`)** 순서를 고정하면 자연어의 가독성을 유지하면서도 상태기계와 테스트 케이스(`Given-When-Then`)로 1:1 변환됩니다.

| 패턴명 | 영문 구문 원형 | 한국어 정준 구문 템플릿 | 대응 테스트 형태 |
| :--- | :--- | :--- | :--- |
| **1. 상시 (`Ubiquitous`)** | `The <system> shall <response>.` | `<시스템>은 항상 [반드시] <동작>해야 한다.` | 불변식(Invariant) / 정적·속성 검사 |
| **2. 이벤트 구동 (`Event-Driven`)** | **`When`** `<trigger>, the <system> shall <response>.` | **`<트리거 이벤트>가 발생하면(할 때)`**, `<시스템>은 [반드시] <동작>해야 한다.` | 입력 이벤트 단위·통합 테스트 |
| **3. 상태 구동 (`State-Driven`)** | **`While`** `<precondition>, the <system> shall <response>.` | **`<특정 상태>인 동안(<상태>에서)`**, `<시스템>은 [반드시] <동작>해야 한다.` | 상태 전이·모드별 경계 테스트 |
| **4. 비정상·오류 (`Unwanted Behavior`)** | **`If`** `<fault/unwanted condition>,` **`then`** `the <system> shall <response>.` | **`만약 <오류·예외 조건>이면`**, `<시스템>은 [반드시] <완화·차단 동작>해야 한다.` | 장애 주입·실패 경로(Negative) 테스트 |
| **5. 선택 기능 (`Optional Feature`)** | **`Where`** `<feature is included>, the <system> shall <response>.` | **`<선택 기능·플래그>가 활성화된 경우`**, `<시스템>은 [반드시] <동작>해야 한다.` | 피처 플래그·옵션 매트릭스 테스트 |
| **6. 복합 (`Complex`)** | **`While`** `<state>,` **`when`** `<trigger>, the <system> shall <response>.` | **`<상태>인 동안 <트리거>가 발생하면`**, `<시스템>은 [반드시] <동작>해야 한다.` | 상태 × 이벤트 조합 테스트 |

---

## 5. 금지 모호어 사전 (*Banned Weasel Words*) — `NASA Appendix C` & `INCOSE`

- **근거 문헌**: *NASA Systems Engineering Handbook* (`NASA/SP-2016-6105 Rev2`, Public Domain), Appendix C (*How to Write a Good Requirement*) 및 *INCOSE Guide to Writing Requirements*

아래 단어는 판정 기준이 주관적이거나 경계가 열려 있어 명세 본문에서 금지하며, `req-lint` 규칙 `R003`이 자동 적발합니다.

| 분류 | 금지 표현 (한국어 · 영문) | 대체 작성법 |
| :--- | :--- | :--- |
| **비정량 부사·형용사** | `적절히`, `빠르게`, `신속히`, `충분히`, `유연하게`, `직관적인`, `효율적으로`, `최소한의`, `fast`, `quickly`, `user-friendly`, `seamless`, `robust`, `adequate` | 상한·하한 수치와 단위로 치환 (`p99 <= 50ms`, `메모리 <= 64MB`, `외부 의존성 0개`) |
| **도피성 완화어** | `가급적`, `최대한`, `가능한 한`, `필요시`, `원칙적으로`, `as much as possible`, `if possible`, `when appropriate` | 정확한 발동 조건(`When` / `If`)을 적거나 `SHOULD` 예외 조건을 명시 |
| **열린 나열어** | `등`, `등등`, `기타`, `외 다수`, `etc.`, `and so on` | 지원 대상을 닫힌 집합으로 전수 열거 (예: `23종 확장자 목록`) |
| **논리 모호 접속사** | `및/또는`, `and/or` | `A와 B 모두(AND)`인지 `A 또는 B 중 하나 이상(Inclusive OR)`인지 분리 |
| **미추적 보류 표기** | 단독 `TBD`, `TODO`, `추후 결정` | 미결 질문 Record ID를 반드시 결합 (`TBD(Q-11)` 형태만 허용) |

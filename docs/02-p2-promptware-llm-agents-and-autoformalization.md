---
title: 02-p2-promptware-llm-agents-and-autoformalization
description: P2 심화 요구사항 공학 — Promptware Engineering(TOSEM 2025), LLM 요구공학 실증 경계(2025~2026 SLR) 및 EARS-to-TLA+/Test 자동 형식화
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-19'
---

# [P2] `Promptware` · LLM 에이전트 요구공학의 실증 경계 · 자동 형식화(`Auto-formalization`)

> **`P2`의 역할**: 확률적 LLM·에이전트가 코드를 생성하고 프롬프트 자체가 소프트웨어 부품으로 작동하는 **Agent OS 시대**에 맞춰, ① **프롬프트·하네스 자체의 요구사항 명세법(`Promptware RE`)**, ② **요구공학 과업에 LLM을 쓸 때의 실증 효용과 환각 경계**, ③ **자연어 요구사항을 형식 명세(`TLA+`)와 결정론적 테스트 게이트로 자동 연결하는 파이프라인**을 다룹니다.

---

## 1. `Promptware Engineering`에서의 요구사항 공학 — Chen et al. (`ACM TOSEM 2025`)

- **근거 문헌**: Zhenpeng Chen, Chong Wang, Weisong Sun, Xuanzhe Liu, Jie M. Zhang, & Yang Liu, *"Promptware Engineering: Software Engineering for Prompt-Enabled Systems"*, **ACM TOSEM**, 2025 (`arXiv:2503.02400`)

전통 소프트웨어는 **형식 언어(코드) + 결정론적 런타임(CPU/OS)** 위에서 돌지만, 프롬프트·스킬(`SKILL.md`)·에이전트 하네스는 **자연어 명세 + 확률적 런타임(LLM)** 위에서 돕니다. 시행착오식 프롬프트 수정을 벗어나려면 프롬프트 자산에도 아래 **5대 요구사항 계약**을 명시해야 합니다.

| 계약 요소 | 전통 소프트웨어 (`SRS`) | 프롬프트 · 에이전트 하네스 (`Promptware SRS`) | 결정론적 검증 수단 |
| :--- | :--- | :--- | :--- |
| **1. 입력 전제 (`Precondition / Context Budget`)** | 함수 인자 타입·범위 | 주입 컨텍스트 스키마, 최대 토큰 예산, 허용/차단 파일 경계(예: `*.bak` 열람 금지) | 스키마 검증기 · 토큰 상한 검사 · 런타임 파일 접근 훅 |
| **2. 출력 구조 계약 (`Output Schema`)** | 반환 타입·HTTP 응답 스키마 | 정형 JSON/YAML 스키마, 코드 헤더 4절, 커밋 트레일러 형식 | `jsonschema` · `source-header lint` · `prepare-commit-msg` |
| **3. 행동 불변식 (`Behavioral Invariants`)** | 상태 불변식(`Safety`) | 절대 수행 금지 행동(원격 무단 `push` 금지, 테스트 삭제 금지, 타 신원 서명 금지) | 물리 런타임 훅(`exit 2` 차단) · 샌드박스 권한 분리 |
| **4. 비용 · 지연 예산 (`Resource Bound`)** | `p99` 지연·메모리 상한 | 태스크당 최대 비용(`$1` 상한), 왕복 횟수 상한, 타임아웃 후 `SIGTERM -> SIGKILL` 회수 | 오케스트레이터 예산·타임아웃 강제 종료 게이트 |
| **5. 실패 · 폴백 계약 (`Uncertainty & Fallback`)** | 예외 코드·재시도 정책 | 근거 부재 시 추측 생성 금지(`미검증` / `측정 불가` 명시), 한도 초과 시 `blocked` 전이 후 사람 호출 | 금지어·환각 검사 + 유한 상태 전이(`Backlog.md`) |

---

## 2. 요구공학(`RE`)에 LLM을 꽂을 때의 실증 경계 (`2025 ~ 2026` 문헌 근거)

- **근거 문헌**:
  - Mohammad Amin Zadenoori, Jacek Dąbrowski, Waad Alhoshan, Liping Zhao, & Alessio Ferrari, *"Large Language Models (LLMs) for Requirements Engineering (RE): A Systematic Literature Review"*, `arXiv:2509.11446` (2025, 74편 1차 연구 종합; **주의: 원문 p.2에 교차검증 미수행 예비 연구(`preliminary study`) 면책 고지 명시**)
  - Jacek Dąbrowski, Manjeshwar Aniruddh Mallya, Alessio Ferrari, Mohammad Amin Zadenoori, & Yijun Yu, *"Large Language Models for Requirements Engineering: A Cross-Task Empirical Evaluation"*, `arXiv:2608.21531` (2025/2026; 온라인 피드백 기반 요구사항 분류·명세 생성 및 추적성 링크 식별·설명 평가 — 본문에 `EARS`·`req-lint`·`Touch ID`는 미다룸)

> **핵심 실증 결론**: *“모든 RE 과업을 지배하는 단일 LLM은 존재하지 않으며(Dąbrowski et al.), 탐색·초안 도출과 최종 정합성 판정을 반드시 분리해야 한다.”* 아래 표에서 문헌 실증 범위와 `coralstay` 내부 아키텍처 원칙(`EARS`·`req-lint`·`Touch ID`)을 구분해 표기한다.

### RE 과업별 `[문헌 실증 범위 vs coralstay 내부 아키텍처 분담표]`

| RE 수명주기 과업 | 문헌 실증 범위 (`Zadenoori` 예비 SLR · `Dąbrowski` 교차 실증) | 주요 실패 모드 (환각 · 편향 위험) | `coralstay` 내부 권장 아키텍처 (자체 설계 원칙) |
| :--- | :--- | :--- | :--- |
| **① 도출 · 엣지케이스 발굴**<br>(*Elicitation & Obstacle Brainstorming*) | **초안·분류 보조 유효** (문헌은 피드백 분류·초안 생성을 평가) | 실재하지 않는 외부 규정·도메인 제약을 그럴듯하게 지어냄(Plausible Fabrication) | **LLM 보조 허용** (반례·질문 후보 생성기) ➔ 채택 여부는 **사람이 도메인 원전으로 확정** |
| **② 자유 발화 ➔ `EARS` 초안 변환**<br>(*Specification Drafting*) | **문서 초안 생성 보조 가능** *(주의: `Dąbrowski`는 `EARS` 구문을 직접 평가하지 않음)* | 모호어를 교묘히 남기거나 원문에 없던 임의 수치(예: 임의 `100ms` 상한)를 멋대로 발명함 | **LLM 초안 변환 허용** ➔ 직후 **무-LLM `req-lint` 게이트** 통과 + **사람이 수치 승인** |
| **③ 명세 문법 · 모호어 · ID 중복 검사**<br>(*Syntactic Verification*) | **문헌 미평가 (`coralstay` 자체 결정론 원칙)** — 정적 구문·ID 검사는 결정론 파서가 확률 모델보다 우월 | 비결정적 누락(False Negative) 및 불필요한 문체 지적(False Positive) | **LLM 배제 (100% 결정론적 `req-lint` 담당)** |
| **④ 추적성 링크 후보 탐색**<br>(*Traceability Link Recovery, TLR*) | **조건부 유효 (`Dąbrowski` 추적성 식별·설명 직접 평가)** — 후보 탐색 `Recall` 향상 대비 정밀도 편차 존재 | 어휘만 비슷한 무관한 테스트를 연결해 ‘검증 완료’ 착시를 만듦 | 후보 탐색은 **역색인(`Apache Lucene` `BM25`) + LLM 보조**, 확정 링크 무결성 검사는 **`req-lint --require-trace`** |
| **⑤ 우선순위 · 범위 확정 · 최종 승인**<br>(*Validation & Sign-Off*) | **거버넌스 경계 (`coralstay` 자체 책임 원칙)** — 책임·예산·손익 판단은 확률 모델 위임 불가 | 과잉 엔지니어링(Scope Creep) 유인 | **100% 인간 최종 서명 (`Touch ID` `Plan-Approved`)** |

---

## 3. 자동 형식화 (`Auto-formalization`): 자연어 요구사항 ➔ 형식 명세 · 실행 테스트

자연어 요구사항이 `P0`(`EARS` 구문 + 정량 경계)와 `P1`(`KAOS` 장애물 + `RTM`) 규율을 통과하면, 아래 3갈래의 **기계 실행 가능한 오라클(Executable Oracle)** 로 직접 컴파일·변환할 수 있습니다.

```mermaid
flowchart TD
    NL["사람의 초기 자연어 의도"] -->|"1. 도출 · 장애물 반례 점검 + 사람 승인"| EARS["정준 SRS 명세 (EARS + RFC 2119 + 도메인 가정 D)"]
    EARS -->|"2. 무-LLM 정적 검증 (req-lint check --strict)"| GATE{"R000~R009<br/>위반 0건?"}
    GATE -->|"실패 (exit 1)"| NL

    GATE -->|"통과 (exit 0)"| TLA["갈래 A · 상태/동시성 불변식 (TLA+ / Alloy)<br/>Safety(절대 발생 금지 상태) · Liveness(종국적 진행 보장)<br/>+ 돌연변이 버그 주입(Mutation)으로 공허 참 반증"]
    GATE -->|"통과 (exit 0)"| TEST["갈래 B · 인수·속성 기반 단위 테스트 (ATDD / PBT)<br/>When/While/If 절 ➔ Given-When-Then 선행 실패 테스트(TDD Red)"]
    GATE -->|"통과 (exit 0)"| CARD["갈래 C · 격리 실행 태스크 카드 (Backlog.md)<br/>단일 에이전트 책임 리프 카드 + AC 체크리스트 + Refs 추적"]

    TLA & TEST & CARD -->|"Sigkill Foundry 격리 구현 · 독립 판정"| VERIFIED["검증된 소프트웨어 산출물 (D, S ⊢ R)"]
```

### `EARS` 패턴 ➔ `TLA+` 시제 논리 & 선행 테스트 매핑 규칙

| `EARS` 요구사항 유형 | `TLA+` 시제 논리 불변식 대응 | 단위 · 인수 테스트(`pytest` / `JUnit`) 대응 |
| :--- | :--- | :--- |
| **`Ubiquitous`** (`항상 <동작>해야 한다`) | 상태 불변식 $\Box I$ (`Invariant`: 모든 도달 가능 상태에서 참) | 속성 기반 테스트(Property-Based Test) 불변 단언 |
| **`Event-Driven`** (`<E> 발생 시 <R>해야 한다`) | 전이 행동식 $\Box (E \Rightarrow R')$ 또는 응답성 $\Box (E \Rightarrow \Diamond R)$ | `Given 초기상태` + `When 이벤트 E 호출` + `Then 결과 R 단언` |
| **`State-Driven`** (`<P> 상태인 동안 <R>해야 한다`) | 조건부 불변식 $\Box (P \Rightarrow R)$ | 상태 픽스처 `P` 고정 후 경계 입력 전수 단언 |
| **`Unwanted Behavior`** (`만약 <F>이면 <M>으로 차단해야 한다`) | 결함 내성 불변식 $\Box (F \Rightarrow M' \land \text{Safe})$ | 장애 주입(Fault Injection: 타임아웃·단절·손상 입력) Negative Test |

> **공허한 참(*Vacuous Truth*) 방어 규칙**: `TLA+` 명세든 단위 테스트든, **고의로 요구사항을 어긴 돌연변이 구현(Mutant)을 넣었을 때 반드시 빨간불(`Fail`)로 잡아내는지 반증 확인**해야만 유효한 검증 오라클로 인정합니다.

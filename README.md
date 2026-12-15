---
title: requirements-engineering
description: P0·P1·P2 요구사항 공학(Requirements Engineering) 표준·이론·프롬프트웨어 체계화 및 결정론적 요구사항·추적성 린터(req-lint)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-15'
---

# requirements-engineering

자연어 발화 속 의도가 구현 과정에서 누락·왜곡되지 않도록 **요구사항 공학(Requirements Engineering, RE)** 의 핵심 표준·고전 이론·현대 LLM/Agent 연구를 **`P0 · P1 · P2` 3단계 우선순위**로 체계화하고, 마크다운 요구사항 명세서(SRS)와 양방향 추적성 매트릭스(RTM)를 기계적으로 검증하는 무의존성 CLI(**`req-lint`**)를 함께 관리하는 저장소입니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | Agent OS 파이프라인(`Backlog.md` 태스크 카드 · SDD 5문서 · 격리 구현)에서 하류 코드 생성이 빨라질수록, 상류 자연어 요구사항의 **모호어(`적절히`·`빠르게`), 환경 가정(`D`)과 기계 명세(`S`)의 혼동, 추적성 단절**이 가장 큰 결함 증폭 원인이 됩니다. 기존 234권 서재에 요구공학 전담 Record가 비어 있어 국제 표준·고전 논문·최신 LLM 연구를 단일 Git 저장소로 정립했습니다. |
| **2. 어떻게 동작하는가 (`How`)** | ① **지식 계층(`docs/00~03`)**: `P0`(필수 국제 표준·세계/기계 경계·비모호성 구문) ➔ `P1`(수명주기·목표 지향 분해 `GORE`·우선순위·양방향 추적성) ➔ `P2`(`Promptware`·LLM RE 실증 경계·`TLA+` 자동 형식화) 순으로 구조화합니다.<br>② **실행 계층(`req-lint.py` 파사드 + `reqlint/` 6계층 패키지 + `templates/`)**: 시스템 Python 3.9+ 표준 라이브러리만으로 마크다운 표 기반 요구사항(`FR-*`, `NFR-*`, `ASM-*`, `DOM-*`)을 파싱해 RFC 2119/8174 규범 동사, 금지 모호어, EARS 구문 패턴, 정량 NFR 지표, `Goal ↔ REQ ↔ Test` 양방향 추적성 및 구조 무결성(`R000~R009`)을 결정론적으로 검사합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • `python3 -B -m unittest discover -s tests`: 기본 단위(`test_req_lint.py`), 프로퍼티/회귀(`test_req_lint_pbt.py`), 적대적 경계·아키텍처 회귀(`test_advanced_quality.py`), 모듈 경계 계약(`test_module_contracts.py`), AST 변이·상태기계(`test_mutation_and_stateful.py`), 변성·차등·조합(`test_metamorphic_differential_pairwise.py`), 장애·동시성(`test_fault_and_concurrency.py`), 적합성 함수(`test_architectural_fitness.py`), 보안 회귀(`test_round5_security_regressions.py`) 전수 통과<br>• `req-lint check templates/srs-ears-template.md --require-trace templates/rtm-traceability-template.md --strict` 종료 코드 `0`<br>• `ruff check .`, `cli-audit --strict ./req-lint.py` 및 `source-header lint --strict` 전 파일 헤더·4절 주석 검사 통과 |
| **4. 적용 경계 및 한계 (`Limit`)** | • 저작권 보호를 위해 유료 국제 표준(`ISO/IEC/IEEE 29148`) 및 단행본(*Software Requirements 3rd Ed.* 등) 원문 PDF는 저장하지 않고, 검증된 서지 식별자(`ISO`·`RFC`·`DOI`·`arXiv`·`ISBN-13`)와 핵심 공학 원리·자체 템플릿만 수록합니다.<br>• `req-lint`는 무-LLM 정적 규칙 검사기이므로 도메인 목표의 비즈니스 타당성(Validation) 자체는 사람이 직접 승인해야 합니다. |

---

## 2. `P0 · P1 · P2` 요구사항 공학 체계 요약

```mermaid
flowchart LR
    subgraph P0["P0 · 필수 표준 · 비모호성 기반"]
        ZJ["Zave & Jackson (1997)<br/>World(R, D) vs Machine(S)<br/>증명 의무: D, S ⊢ R"]
        ISO["ISO/IEC/IEEE 29148:2018<br/>단일 9속성 · 집합 5속성<br/>StRS / SyRS / SRS 계층"]
        EARS["RFC 2119/8174 + EARS (2009)<br/>6대 구조화 문장 패턴 &<br/>NASA 금지 모호어 차단"]
    end

    subgraph P1["P1 · 목표 분해 · 우선순위 · 추적성"]
        LC["SWEBOK v4.0 & IREB CPRE<br/>도출 ➔ 분석 ➔ 명세 ➔ V&V ➔ 관리"]
        GORE["van Lamsweerde GORE/KAOS<br/>Goal AND/OR 정제 ×<br/>Obstacle(반례) × Agent 할당"]
        RTM["Wiegers Triage & 양방향 RTM<br/>P0/P1/P2 · 정량 NFR ·<br/>Goal ↔ REQ ↔ ADR ↔ Test"]
    end

    subgraph P2["P2 · Promptware · LLM 경계 · 형식 검증"]
        PW["Chen et al. (TOSEM 2025)<br/>Promptware Engineering<br/>프롬프트·하네스 요구공학"]
        SLR["Zadenoori (2025) & Dąbrowski (2026)<br/>RE 과업별 LLM 실증 효용과<br/>환각·문맥 한계 경계"]
        FORMAL["Auto-formalization<br/>EARS/SRS ➔ TLA+ 불변식 ·<br/>결정론적 테스트 게이트"]
    end

    P0 --> P1 --> P2
```

| 우선순위 | 문서 | 다루는 핵심 표준 · 이론 · 기법 |
| :---: | :--- | :--- |
| **`P0`** | [`docs/00-p0-foundational-standards-and-syntax.md`](./docs/00-p0-foundational-standards-and-syntax.md) | `Zave & Jackson (1997)` 세계(`R`,`D`)와 기계(`S`)의 경계 (`D, S ⊢ R`), `ISO/IEC/IEEE 29148:2018` 요구사항 품질 속성, `RFC 2119/8174` 규범 동사, `EARS` 6대 구문 패턴, `NASA/INCOSE` 금지 모호어 사전 |
| **`P1`** | [`docs/01-p1-lifecycle-gore-prioritization-and-traceability.md`](./docs/01-p1-lifecycle-gore-prioritization-and-traceability.md) | `SWEBOK v4.0` & `IREB CPRE` 5단계 수명주기, `van Lamsweerde` 목표 지향 요구공학(`GORE`/`KAOS` 및 `Obstacle` 반례 분석), `Wiegers` 우선순위 산정(`P0/P1/P2`·`MoSCoW`·가중치), 정량 `NFR`, 양방향 추적성(`RTM`) |
| **`P2`** | [`docs/02-p2-promptware-llm-agents-and-autoformalization.md`](./docs/02-p2-promptware-llm-agents-and-autoformalization.md) | `Promptware Engineering`(`ACM TOSEM 2025`), LLM 기반 요구공학 74편 체계적 문헌 고찰(`arXiv:2509.11446`) 및 교차 과업 실증(`arXiv:2608.21531`), `EARS ➔ TLA+ / 단위 테스트` 자동 형식화 및 Agent OS 연결 |
| **서지 Record** | [`docs/03-verified-bibliography-and-reading-roadmap.md`](./docs/03-verified-bibliography-and-reading-roadmap.md) | `P0 · P1 · P2` 전 문헌의 검증된 `ISO/IEC/IEEE` · `RFC` · `DOI` · `arXiv` · `ISBN-13` 서지 Record 및 학습·적용 순서 |

---

## 3. 표준 템플릿 및 결정론적 요구사항 린터 (`req-lint`)

### 디렉터리 구조

```text
requirements-engineering/
├── pyproject.toml                                              # CWD 독립 Ruff 린트 및 1st-party import 분류 설정
├── req-lint.py                                                 # Python 3.9+ stdlib 요구사항·추적성 린터 CLI 호환 파사드
├── reqlint/                                                    # 6계층 Ports & Adapters 패키지 (외부 의존성 0건)
│   ├── domain/                                                 # 순수 도메인 모델·열거형·값 객체·어휘 SSOT·텍스트 정규화·EARS 분류기
│   ├── ports/                                                  # 파일 탐색·문서 읽기·리포트 렌더러 프로토콜(PEP 544) 및 경계 예외
│   ├── parser/                                                 # CommonMark/GFM 블록 스캐너·파이프 표·공용 표 순회·SRS/RTM 파서
│   ├── rules/                                                  # 문서 전역 규칙·행 단위 전략 규칙(R000~R008)·양방향 추적·엔진·통계
│   ├── adapters/                                               # TOCTOU/FIFO/`.bak` 격리 방어 POSIX 로컬 파일시스템 어댑터
│   ├── renderers/                                              # 결정론적 무-ANSI 텍스트·UTF-8 JSON 리포트/오류 렌더러
│   └── cli/                                                    # CLI 인자 파서·조립 루트(`CliApplication`)·시그널/종료 코드(`ExitCode`)
├── docs/
│   ├── 00-p0-foundational-standards-and-syntax.md              # [P0] 필수 표준·원리·EARS 문법
│   ├── 01-p1-lifecycle-gore-prioritization-and-traceability.md # [P1] 수명주기·GORE·우선순위·양방향 RTM
│   ├── 02-p2-promptware-llm-agents-and-autoformalization.md    # [P2] Promptware·LLM RE 경계·자동 형식화
│   └── 03-verified-bibliography-and-reading-roadmap.md         # 검증된 표준·논문·단행본 서지 Record
├── ref/                                                        # 공식 공개 원문 로컬 보관함 (.gitignore 격리 · README.md만 추적)
│   └── README.md                                               # 확보 완료 11종 SHA-256 색인 및 유료·로그인 제한 문헌 안내
├── templates/
│   ├── srs-ears-template.md                                    # 도메인 가정(ASM/DOM) + 기능(FR) + 품질(NFR) EARS 표준 템플릿
│   └── rtm-traceability-template.md                            # Goal ↔ REQ ↔ ADR ↔ Task ↔ Test 양방향 추적성 템플릿
└── tests/
    ├── _cli_test_helpers.py                                    # 테스트 공용 파사드 로더·CLI 캡처·해시 스냅샷 헬퍼
    ├── test_req_lint.py                                        # 기본 결정론적 단위 테스트 스위트
    ├── test_req_lint_pbt.py                                    # 멱등성·비변이성·경계 회귀 및 프로퍼티 기반 테스트(PBT)
    ├── test_advanced_quality.py                                # 적대적 엣지케이스(EC-01~EC-31) 및 아키텍처 회귀 스위트
    ├── test_module_contracts.py                                # 도메인·파서·규칙·렌더러·파사드·CLI 모듈 경계 계약 단위 테스트
    ├── test_mutation_and_stateful.py                           # 인메모리 AST 변이 테스트(기준 건전성·>=85%) 및 3종 상태기계(SM-1~SM-3)
    ├── test_metamorphic_differential_pairwise.py               # 변성(MR-1~MR-8) · 차등(DT-1~DT-2) · 2-way Pairwise 조합 테스트
    ├── test_fault_and_concurrency.py                           # 장애 주입·시그널 카오스(FI-1~FI-9) 및 동시성/TOCTOU(CC-1~CC-3)
    ├── test_architectural_fitness.py                           # 아키텍처 적합성 함수(FF-0~FF-8: DAG·임포트·순수성·복잡도·성능·격리·RTM·CWD·주석)
    └── test_round5_security_regressions.py                     # Round 5 보안·유니코드·경로 격리 회귀 테스트 스위트
```

### CLI 사용법 (`req-lint`)

`~/githubs/bin/req-lint` 심볼릭 링크를 통해 워크스페이스 어디서나 실행할 수 있습니다.

```sh
# 1) 단일 SRS 문서의 규범 동사·모호어·정량 NFR·검증 기준 검사
req-lint check templates/srs-ears-template.md

# 2) 양방향 추적성 매트릭스(RTM) 대조 + 엄격 모드(--strict: 경고도 실패 처리)
req-lint check templates/srs-ears-template.md \
  --require-trace templates/rtm-traceability-template.md \
  --strict

# 3) 우선순위(P0/P1/P2) · 유형(FR/NFR/ASM/DOM) · EARS 구문 분포 통계 출력 (text 또는 json)
req-lint stats templates/srs-ears-template.md --format json
```

### `req-lint` 검사 규칙 (`R000 ~ R009`)

| 코드 | 기본 수준 | 검사 내용 | 근거 표준 · 문헌 |
| :---: | :---: | :--- | :--- |
| `R000` | `error` | 요구사항 식별자(`FR-*`, `NFR-*`, `ASM-*`, `DOM-*`) 및 상위 목표 식별자(`G-*`) 중복 정의 차단 | `ISO/IEC/IEEE 29148` Uniqueness |
| `R001` | `error` | 우선순위 등급(`P0`, `P1`, `P2`) 누락·비표준 등급 또는 요구사항 명세 본문 공백 차단 | `Wiegers` Priority Triage |
| `R002` | `error` | `FR-*`·`NFR-*` 문장 내 규범 의무 동사(`MUST`/`SHALL`/`반드시 ~해야 한다` 등) 누락 검출 | `IETF RFC 2119` · `RFC 8174` |
| `R003` | `error` | 비정량 모호어(`적절히`, `빠르게`, `유연하게`, `및/또는`, `and/or`, 미추적 `TBD` 등) 검출 | `ISO/IEC/IEEE 29148` · `NASA Appendix C` |
| `R004` | `warning` | 한 요구사항 문장에 복수 독립 의무를 묶은 복합문(`--strict` 시 `error`) | `ISO/IEC/IEEE 29148` Singular |
| `R005` | `error` | 품질 요구사항(`NFR-*`)에 정량 수치·단위(또는 명시적 `측정 불가` 사유) 누락 검출 | `ISO/IEC/IEEE 29148` Verifiable · `Planguage` |
| `R006` | `warning` | `EARS` 6대 구문 패턴 미매칭 비정형 문장 또는 선언·추론 불일치 경고(`--strict` 시 `error`) | `Mavin et al. (RE'09)` EARS |
| `R007` | `error` | `P0`·`P1` 요구사항의 검증 방법·테스트 식별자(`Verify`) 누락 검출 | `SWEBOK v4.0` V&V |
| `R008` | `error`/`warning` | 고아 상위 목표(`warning`) 및 `--require-trace` 지정 시 `SRS ↔ RTM` 양방향 추적 누락·드리프트(고아/허상 REQ · Goal/Test 빈칸 · priority/goal/verify 불일치) 검출 | `ISO/IEC/IEEE 29148` Bidirectional Traceability |
| `R009` | `warning` | 구조 무결성 위반(닫히지 않은 코드 펜스·HTML 주석, SRS/RTM 표 열 개수 불일치, 보이지 않는 제어문자 NUL/ZWSP/BiDi 삽입 — `--strict` 시 `error`) | `CommonMark 0.31.2` · `GFM §4.10` |

## 라이선스

`AGPL-3.0-only` ([`LICENSE`](./LICENSE))

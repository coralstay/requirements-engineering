---
title: requirements-engineering-guide
description: requirements-engineering 아키텍처, 설계 결정(Why·How·Verify·Limit), req-lint 명령줄 계약·규칙 사전(R000~R009), 보안 경계 및 전체 문서 색인
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# `requirements-engineering` 아키텍처 · 명령줄 계약 · 보안 경계 · 전체 가이드

<!-- [왜] 루트 README.md를 5단 요약과 통일 5절 중심의 간결한 진입점으로 유지하면서도, 기존 설계 결정(Why·How·Verify·Limit), P0·P1·P2 체계도, 6계층 패키지 아키텍처, req-lint 명령줄 인터페이스 계약·옵션·종료 코드, R000~R009 규칙 사전, 보안 경계, 검증 스위트 및 전체 문서 색인을 손실 없이 한곳에 보존해야 한다. -->
<!-- [동작] 요구사항 공학(Requirements Engineering) 지식 계층(docs/00~03)과 실행 계층(req-lint.py 파사드 및 reqlint/ 6계층 포트·어댑터 패키지)의 구조, 입출력·종료 코드 계약, 정적 규칙 10종, POSIX 파일시스템 실패 폐쇄(fail-closed) 보안 경계, 로컬 검증 명령 및 문서 색인을 체계적으로 기술한다. -->
<!-- [확인] python3 -B -m unittest discover -s tests(130건 통과), req-lint check templates/srs-ears-template.md --require-trace templates/rtm-traceability-template.md --strict(종료 코드 0), ruff check ., source-header lint --strict, docsync check --strict . 실행으로 정합성을 검증한다. -->
<!-- [한계] req-lint는 마크다운 파이프 표 기반의 무-LLM 정적 규칙 검사기이므로 자유 산문 속 암묵 요구사항이나 도메인 목표의 비즈니스 타당성(Validation) 판정은 사람이 직접 수행해야 한다. -->

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | Agent OS 파이프라인(`Backlog.md` 태스크 카드 · 명세 주도 개발(Spec-Driven Development) 5문서 · 격리 구현)에서 하류 코드 생성이 빨라질수록, 상류 자연어 요구사항의 **모호어(`적절히`·`빠르게`), 환경 가정(`D`)과 기계 명세(`S`)의 혼동, 추적성 단절**이 가장 큰 결함 증폭 원인이 됩니다. 기존 234권 서재에 요구공학 전담 기록이 비어 있어 국제 표준·고전 논문·최신 대규모 언어 모델(LLM) 연구를 단일 Git 저장소로 정립했습니다. |
| **2. 어떻게 동작하는가 (`How`)** | ① **지식 계층(`docs/00~03`)**: `P0`(필수 국제 표준·세계/기계 경계·비모호성 구문) ➔ `P1`(수명주기·목표 지향 분해 `GORE`·우선순위·양방향 추적성) ➔ `P2`(`Promptware`·대규모 언어 모델 요구공학 실증 경계·`TLA+` 자동 형식화) 순으로 구조화합니다.<br>② **실행 계층(`req-lint.py` 파사드 + `reqlint/` 6계층 패키지 + `templates/`)**: 시스템 Python 3.9 이상 표준 라이브러리만으로 마크다운 표 기반 요구사항(`FR-*`, `NFR-*`, `ASM-*`, `DOM-*`)을 파싱해 `RFC 2119`/`8174` 규범 동사, 금지 모호어, `EARS` 구문 패턴, 정량 품질 요구사항(`NFR`) 지표, `Goal ↔ REQ ↔ Test` 양방향 추적성 및 구조 무결성(`R000~R009`)을 결정론적으로 검사합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • `python3 -B -m unittest discover -s tests`: 기본 단위(`test_req_lint.py`), 프로퍼티·회귀(`test_req_lint_pbt.py`), 적대적 경계·아키텍처 회귀(`test_advanced_quality.py`), 모듈 경계 계약(`test_module_contracts.py`), 추상 구문 트리(AST) 변이·상태기계(`test_mutation_and_stateful.py`), 변성·차등·조합(`test_metamorphic_differential_pairwise.py`), 장애·동시성(`test_fault_and_concurrency.py`), 적합성 함수(`test_architectural_fitness.py`), 보안 회귀(`test_round5_security_regressions.py`) 9개 스위트 130건 전수 통과<br>• `req-lint check templates/srs-ears-template.md --require-trace templates/rtm-traceability-template.md --strict` 종료 코드 `0`<br>• `ruff check .`, `cli-audit --strict ./req-lint.py`, `source-header lint --strict`, `docsync check --strict .` 전 파일 검증 통과 |
| **4. 적용 경계 및 한계 (`Limit`)** | • 저작권 보호를 위해 유료 국제 표준(`ISO/IEC/IEEE 29148`) 및 단행본(*Software Requirements 3rd Ed.* 등) 원문 PDF는 저장하지 않고, 검증된 서지 식별자(`ISO`·`RFC`·`DOI`·`arXiv`·`ISBN-13`)와 핵심 공학 원리·자체 템플릿만 수록합니다.<br>• `req-lint`는 무-LLM 정적 규칙 검사기이므로 도메인 목표의 비즈니스 타당성(Validation) 자체는 사람이 직접 승인해야 합니다. |

---

## 2. `P0 · P1 · P2` 요구사항 공학 체계 및 6계층 아키텍처

### 2.1 지식 계층 (`P0 · P1 · P2`)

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

### 2.2 실행 계층 (`reqlint/` 포트·어댑터 6계층 아키텍처)

`req-lint.py`는 `~/githubs/bin/req-lint` 심볼릭 링크 실행과 하위 호환 심볼 계약을 보존하는 얇은 파사드이며, 실제 구현은 단방향 비순환 의존성 그래프(Directed Acyclic Graph)를 따르는 `reqlint/` 6계층 패키지에 분리되어 있습니다.

| 계층 | 경로 | 허용 의존 계층 | 책임 |
| :--- | :--- | :--- | :--- |
| **도메인 (`domain`)** | `reqlint/domain/` | `domain` 단독 (순수) | 불변 도메인 모델(`RequirementRow`, `TraceRow`, `Finding`, `SourceDocument`), 열거형, 값 객체(`LinearSequenceMatcher`), 어휘 단일 정본(`vocabulary.py`), 텍스트 정규화, `EARS` 6대 구문 분류기 (`os`/`pathlib`/`io` 임포트 금지) |
| **포트 (`ports`)** | `reqlint/ports/` | `domain`, `ports` | 파일 탐색(`FileDiscoveryPort`), 문서 읽기(`DocumentReaderPort`), 리포트 렌더러(`ReportRendererPort`) 프로토콜(PEP 544) 및 경계 예외(`DocumentReadError`, `NonRegularFileError`, `QuarantinedBackupError`) |
| **파서 (`parser`)** | `reqlint/parser/` | `domain`, `parser` | CommonMark 0.31.2 / GitHub Flavored Markdown 블록 스캐너, 파이프 표 파서, 공용 표 순회기, `SRS`/`RTM` 문서 파서 |
| **규칙 (`rules`)** | `reqlint/rules/` | `domain`, `rules` | 문서 전역 규칙(`R000`), 행 단위 전략 규칙(`R001~R007`), 양방향 추적성·고아 목표 규칙(`R008`), 구조 무결성 집계(`R009`), 엔진(`LintEngine`), 통계 집계기(`StatsAggregator`) (`os`/`pathlib` 임포트 금지) |
| **어댑터 (`adapters`)** | `reqlint/adapters/` | `domain`, `ports`, `adapters` | `SafeLocalFileSystem` POSIX 실패 폐쇄(fail-closed) 로컬 파일시스템 어댑터 |
| **렌더러 (`renderers`)** | `reqlint/renderers/` | `domain`, `ports`, `renderers` | 결정론적 무-ANSI 텍스트 렌더러, RFC 8259 UTF-8 JSON 렌더러, 터미널 제어문자·단독 서로게이트 정화기 |
| **명령줄 조립 루트 (`cli`)** | `reqlint/cli/` | 전 계층 조립 | 인자 파서(`build_parser`), 의존성 조립 루트(`CliApplication`), `SIGINT`/`SIGPIPE` 처리 및 POSIX 종료 코드(`ExitCode`) |

아키텍처 적합성 함수(`tests/test_architectural_fitness.py`, `FF-0~FF-8`)가 Tarjan 강연결 요소 순환 의존 0건, 계층 역행 0건, 외부 패키지 의존 0건, 함수 길이 65줄 이하·파라미터 7개 이하·실중첩 깊이 3 이하·McCabe 순환 복잡도 12 이하, Python 3.9 호환성, 500행 명세서 500ms 미만 처리 예산을 자동 강제합니다.

### 2.3 전체 디렉터리 구조

```text
requirements-engineering/
├── .docsync.json                                               # docsync v2 선언적 매니페스트 (cli_engine)
├── .source-header.json                                         # source-header 헤더·4절 주석 검사 설정
├── pyproject.toml                                              # 현재 작업 디렉터리 독립 Ruff 린트 및 1st-party import 분류 설정
├── req-lint.py                                                 # Python 3.9+ 표준 라이브러리 요구사항·추적성 린터 호환 파사드
├── reqlint/                                                    # 6계층 포트·어댑터 패키지 (외부 의존성 0건)
│   ├── domain/                                                 # 순수 도메인 모델·열거형·값 객체·어휘 단일 정본·텍스트 정규화·EARS 분류기
│   ├── ports/                                                  # 파일 탐색·문서 읽기·리포트 렌더러 프로토콜(PEP 544) 및 경계 예외
│   ├── parser/                                                 # CommonMark/GFM 블록 스캐너·파이프 표·공용 표 순회·SRS/RTM 파서
│   ├── rules/                                                  # 문서 전역 규칙·행 단위 전략 규칙(R000~R008)·양방향 추적·엔진·통계
│   ├── adapters/                                               # TOCTOU/FIFO/격리 백업 경로 방어 POSIX 로컬 파일시스템 어댑터
│   ├── renderers/                                              # 결정론적 무-ANSI 텍스트·UTF-8 JSON 리포트/오류 렌더러
│   └── cli/                                                    # 명령줄 인자 파서·조립 루트(CliApplication)·시그널/종료 코드(ExitCode)
├── docs/
│   ├── GUIDE.md                                                # 본 문서 (아키텍처·명령줄 계약·규칙 사전·보안 경계·문서 색인)
│   ├── 00-p0-foundational-standards-and-syntax.md              # [P0] 필수 표준·원리·EARS 문법
│   ├── 01-p1-lifecycle-gore-prioritization-and-traceability.md # [P1] 수명주기·GORE·우선순위·양방향 RTM
│   ├── 02-p2-promptware-llm-agents-and-autoformalization.md    # [P2] Promptware·LLM RE 경계·자동 형식화
│   ├── 03-verified-bibliography-and-reading-roadmap.md         # 검증된 표준·논문·단행본 서지 기록 및 로드맵
│   └── docsync/VERIFICATION.md                                 # docsync 표준 기계 실측 검증 리포트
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
    ├── test_mutation_and_stateful.py                           # 인메모리 AST 변이 테스트(>=85%) 및 3종 상태기계(SM-1~SM-3)
    ├── test_metamorphic_differential_pairwise.py               # 변성(MR-1~MR-8) · 차등(DT-1~DT-2) · 2-way Pairwise 조합 테스트
    ├── test_fault_and_concurrency.py                           # 장애 주입·시그널 카오스(FI-1~FI-9) 및 동시성/TOCTOU(CC-1~CC-3)
    ├── test_architectural_fitness.py                           # 아키텍처 적합성 함수(FF-0~FF-8)
    └── test_round5_security_regressions.py                     # Round 5 보안·유니코드·경로 격리 회귀 테스트 스위트
```

---

## 3. `req-lint` 명령줄 계약 및 규칙 사전 (`R000 ~ R009`)

### 3.1 진입점 · 하위 명령 · 옵션 계약 (`v0.2.0`)

`~/githubs/bin/req-lint` 심볼릭 링크 또는 저장소 루트의 `./req-lint.py`로 실행합니다.

| 구분 | 인자 · 옵션 | 설명 |
| :--- | :--- | :--- |
| **전역 옵션** | `-V`, `--version` | 버전(`req-lint 0.2.0`) 출력 후 종료 코드 `0` 반환 |
| **전역/하위 공용** | `--format {text,json}`, `--json` | 출력 형식 지정(기본 `text`, `--json`은 RFC 8259 JSON 단축 별칭; 전치·후치 모두 지원) |
| **`check` 인자** | `paths...` | 검사할 마크다운 파일, 디렉터리 또는 표준입력 본문(`-`) |
| **`check` 옵션** | `--require-trace RTM` | 양방향 추적성 매트릭스(`RTM`) 파일 경로(중복 지정 및 공백 경로 차단) |
| **`check` 옵션** | `--strict` | 경고(`warning`) 등급 위반도 종료 코드 `1` 실패로 승격 |
| **`check`/`stats` 파이프** | `--from-stdin`, `--files-from -` | 표준입력 파이프(줄 단위 경로 · JSON · NDJSON)에서 검사 대상 경로 목록 수신 (본문 `-`와 병행 불가) |
| **`stats` 인자·옵션** | `paths...`, `--allow-empty` | 우선순위(`P0`/`P1`/`P2`)·유형(`FR`/`NFR`/`ASM`/`DOM`)·`EARS` 구문 분포 집계 (`--allow-empty` 시 0건 입력도 종료 코드 `0`) |
| **환경 변수** | `NO_COLOR` | ANSI 색상 비활성화 존중 (기본 출력도 결정론적 무-ANSI 텍스트) |

### 3.2 종료 코드 계약 (`POSIX`)

| 종료 코드 | 상수 | 의미 |
| :---: | :--- | :--- |
| `0` | `OK` | 모든 규칙 통과(또는 `stats` 집계 정상 완료) |
| `1` | `LINT_FAILURE` | 오류(`error`) 1건 이상 검출, 또는 `--strict` 모드에서 경고(`warning`) 1건 이상 검출 |
| `2` | `USAGE_OR_IO_ERROR` | 잘못된 인자, 빈 입력(0건), 파일 미존재, 비-UTF-8 디코딩 오류, 보안 격리 차단, 입출력 오류 |
| `130` | `SIGINT` | 사용자 인터럽트 시그널 종료 (`128 + 2`) |
| `141` | `SIGPIPE` | 하류 파이프 조기 종료 시 트레이스백 없이 정리 종료 (`128 + 13`) |

### 3.3 대표 실행 예시

```sh
# 1) 단일 SRS 문서의 규범 동사·모호어·정량 NFR·검증 기준 검사
req-lint check templates/srs-ears-template.md

# 2) 양방향 추적성 매트릭스(RTM) 대조 + 엄격 모드(--strict: 경고도 실패 처리)
req-lint check templates/srs-ears-template.md \
  --require-trace templates/rtm-traceability-template.md \
  --strict

# 3) 우선순위(P0/P1/P2) · 유형(FR/NFR/ASM/DOM) · EARS 구문 분포 통계 출력 (text 또는 json)
req-lint stats templates/srs-ears-template.md --format json

# 4) 표준입력 NDJSON 파이프 연계 실행
source-header status --format ndjson . | req-lint check --from-stdin --strict --json
```

### 3.4 정적 검사 규칙 사전 (`R000 ~ R009`)

| 코드 | 기본 수준 | 검사 내용 | 근거 표준 · 문헌 |
| :---: | :---: | :--- | :--- |
| `R000` | `error` | 요구사항 식별자(`FR-*`, `NFR-*`, `ASM-*`, `DOM-*`) 및 상위 목표 식별자(`G-*`) 중복 정의 차단 | `ISO/IEC/IEEE 29148` Uniqueness |
| `R001` | `error` | 우선순위 등급(`P0`, `P1`, `P2`) 누락·비표준 등급 또는 요구사항 명세 본문 공백 차단 | `Wiegers` Priority Triage |
| `R002` | `error` | `FR-*`·`NFR-*` 문장 내 규범 의무 동사(`MUST`/`SHALL`/`반드시 ~해야 한다` 등) 누락 검출 | `IETF RFC 2119` · `RFC 8174` |
| `R003` | `error` | 비정량 모호어(`적절히`, `빠르게`, `유연하게`, `및/또는`, `and/or`, 미추적 보류 표기 등) 검출 | `ISO/IEC/IEEE 29148` · `NASA Appendix C` |
| `R004` | `warning` | 한 요구사항 문장에 복수 독립 의무를 묶은 복합문(`--strict` 시 `error`) | `ISO/IEC/IEEE 29148` Singular |
| `R005` | `error` | 품질 요구사항(`NFR-*`)에 정량 수치·단위(또는 명시적 `측정 불가` 사유) 누락 검출 | `ISO/IEC/IEEE 29148` Verifiable · `Planguage` |
| `R006` | `warning` | `EARS` 6대 구문 패턴 미매칭 비정형 문장 또는 선언·추론 불일치 경고(`--strict` 시 `error`) | `Mavin et al. (RE'09)` EARS |
| `R007` | `error` | `P0`·`P1` 요구사항의 검증 방법·테스트 식별자(`Verify`) 누락 검출 | `SWEBOK v4.0` V&V |
| `R008` | `error`/`warning` | 고아 상위 목표(`warning`) 및 `--require-trace` 지정 시 `SRS ↔ RTM` 양방향 추적 누락·드리프트(고아/허상 REQ · Goal/Test 빈칸 · priority/goal/verify 불일치) 검출 | `ISO/IEC/IEEE 29148` Bidirectional Traceability |
| `R009` | `warning` | 구조 무결성 위반(닫히지 않은 코드 펜스·HTML 주석, SRS/RTM 표 열 개수 불일치, 보이지 않는 제어문자 NUL/ZWSP/BiDi 삽입 — `--strict` 시 `error`) | `CommonMark 0.31.2` · `GFM §4.10` |

---

## 4. 보안 · 파일시스템 격리 경계

`reqlint/adapters/local_filesystem.py`와 `reqlint/renderers/sanitization.py`는 아래 보안 경계를 실패 폐쇄(fail-closed) 방식으로 강제합니다.

1. **파일 디스크립터 기반 검사·사용 시간차(`TOCTOU`, CWE-367) 방어**: `os.open()` 이후 커널 파일 디스크립터 경로(`fcntl.F_GETPATH` 또는 Linux `/proc/self/fd`)를 재검증하고, 일반 파일(`S_ISREG`)이 아닌 FIFO·소켓·디바이스 및 깨진 심볼릭 링크를 즉시 거부합니다.
2. **경로 탈출 · 심볼릭 링크 · 제외 디렉터리 우회 차단 (CWE-22 · CWE-59)**: 루트부터 리프까지 모든 경로 구성요소의 심볼릭 링크를 추적(최대 40홉 초과 또는 `readlink` 실패 시 차단)하고, 디렉터리 스캔 시 스캔 루트 이탈과 기본 제외 디렉터리(`.git`, `.venv`, `venv`, `node_modules`, `__pycache__`) 우회를 차단합니다.
3. **격리 백업 경로 차단 및 삭제 파일 디스크립터 격리**: 경로 자체·상위 디렉터리·심볼릭 링크 체인에 격리 대상 백업 확장자가 포함되거나 커널 경로 조회가 실패하면 열람을 거부합니다.
4. **POSIX inode 정체성 기반 중복·자기참조 차단 (CWE-178)**: 대소문자 비구분 파일시스템(APFS)이나 하드링크 환경에서도 `(st_dev, st_ino)` 쌍으로 중복 스캔과 `--require-trace` 자기참조(`SRS == RTM`)를 차단합니다.
5. **표준입력 크기 상한 및 출력 제어문자 정화 (CWE-117 · CWE-150 · CWE-755)**: 표준입력(`-`, `--from-stdin`)을 `2 MiB`로 제한하고 UTF-8 디코딩 실패 시 종료 코드 `2`로 종료합니다. 표준출력·표준오류의 비신뢰 메시지에서 ANSI 터미널 제어 시퀀스와 단독 서로게이트를 중화합니다.
6. **저작권 및 원문 격리**: `.gitignore` 규칙으로 `ref/` 내 PDF·원문 본체는 Git에서 격리하고 `ref/README.md`의 출처·`SHA-256` 색인만 추적합니다.

---

## 5. 로컬 검증 게이트 및 전체 문서 색인

### 5.1 검증 명령

이 저장소는 원격 지속적 통합 파이프라인(`.github/workflows`) 없이 아래 로컬 검증 게이트로 정합성을 확인합니다.

```sh
# 1) 전체 단위·프로퍼티·변이·장애·적합성·보안 회귀 테스트 (9개 스위트 130건)
python3 -B -m unittest discover -s tests

# 2) 기본 단위 테스트 빠른 실행 (18건)
python3 -B -m unittest tests/test_req_lint.py

# 3) 자체 템플릿 SRS + RTM 엄격 교차 검증
~/githubs/bin/req-lint check templates/srs-ears-template.md \
  --require-trace templates/rtm-traceability-template.md --strict

# 4) 코드 린트 · CLI 계약 감사 · 헤더 감사 · 문서일치 검증
ruff check .
~/githubs/bin/cli-audit --strict ./req-lint.py
~/githubs/bin/source-header lint --strict .
~/githubs/bin/docsync check --strict .
```

### 5.2 전체 문서 및 템플릿 색인

| 구분 | 문서 | 다루는 핵심 내용 |
| :---: | :--- | :--- |
| **통합 가이드** | [`docs/GUIDE.md`](./GUIDE.md) | 설계 결정(`Why · How · Verify · Limit`), 6계층 아키텍처, `req-lint` 명령줄 계약·규칙 사전(`R000~R009`), 보안 경계 |
| **`P0` 정본** | [`docs/00-p0-foundational-standards-and-syntax.md`](./00-p0-foundational-standards-and-syntax.md) | `Zave & Jackson (1997)` 세계(`R`,`D`)와 기계(`S`) 경계(`D, S ⊢ R`), `ISO/IEC/IEEE 29148:2018` 품질 속성, `RFC 2119/8174` 규범 동사, `EARS` 6대 구문, `NASA/INCOSE` 금지 모호어 |
| **`P1` 정본** | [`docs/01-p1-lifecycle-gore-prioritization-and-traceability.md`](./01-p1-lifecycle-gore-prioritization-and-traceability.md) | `SWEBOK v4.0` & `IREB CPRE` 5단계 수명주기, `van Lamsweerde` 목표 지향 요구공학(`GORE`/`KAOS`·`Obstacle`), `Wiegers` 우선순위, 정량 `NFR`, 양방향 추적성(`RTM`) |
| **`P2` 정본** | [`docs/02-p2-promptware-llm-agents-and-autoformalization.md`](./02-p2-promptware-llm-agents-and-autoformalization.md) | `Promptware Engineering`(`ACM TOSEM 2025`), LLM 요구공학 74편 체계적 문헌 고찰(`arXiv:2509.11446`) 및 교차 과업 실증(`arXiv:2608.21531`), `EARS ➔ TLA+`/테스트 자동 형식화 |
| **서지 · 로드맵** | [`docs/03-verified-bibliography-and-reading-roadmap.md`](./03-verified-bibliography-and-reading-roadmap.md) | `P0 · P1 · P2` 전 문헌의 검증된 `ISO/IEC/IEEE`·`RFC`·`DOI`·`arXiv`·`ISBN-13` 서지 기록 및 3단계 학습·적용 로드맵 |
| **표준 템플릿** | [`templates/srs-ears-template.md`](../templates/srs-ears-template.md) | 도메인 가정(`ASM`/`DOM`) + 기능(`FR`) + 정량 품질(`NFR`) `EARS` 표준 소프트웨어 요구사항 명세서 템플릿 |
| **추적 템플릿** | [`templates/rtm-traceability-template.md`](../templates/rtm-traceability-template.md) | `Goal ↔ REQ ↔ ADR ↔ Task ↔ Test` 양방향 요구사항 추적성 매트릭스 템플릿 |
| **기계 실측** | [`docs/docsync/VERIFICATION.md`](./docsync/VERIFICATION.md) | `docsync` 표준 기계 실측 검증 및 문서일치 리포트 |
| **원문 색인** | [`ref/README.md`](../ref/README.md) | 공식 공개 원문 11종 `SHA-256` 무결성 색인 및 유료·로그인 제한 문헌 안내 |

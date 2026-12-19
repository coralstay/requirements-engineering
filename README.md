---
title: requirements-engineering
description: P0·P1·P2 요구사항 공학(Requirements Engineering) 표준·이론·프롬프트웨어 체계화 및 결정론적 요구사항·추적성 린터(req-lint)
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-19'
---

# requirements-engineering

- **소개**: 자연어 요구사항의 모호어, 환경 가정(`D`)과 기계 명세(`S`)의 혼동, 추적성 단절을 구현 착수 전에 차단하기 위해 요구사항 공학(Requirements Engineering) 핵심 표준·고전 이론·프롬프트웨어 연구를 `P0 · P1 · P2` 우선순위로 체계화하고, 마크다운 요구사항 명세서(`SRS`)와 양방향 추적성 매트릭스(`RTM`)를 검증하는 무의존성 명령줄 린터(`req-lint`)를 제공하는 저장소입니다.
- **실측 · 특징**: Python 3.9 이상 표준 라이브러리 단독 실행(외부 패키지 의존성 0건), 6계층 포트·어댑터 아키텍처(`reqlint/`), `R000~R009` 정적 규칙 10종, 단위·프로퍼티·적대적·변이·적합성·보안 회귀 9개 테스트 스위트(`tests/`, 130건) 및 공개 원문 11종 `SHA-256` 색인을 유지합니다. 무-LLM 정적 검사기이므로 비즈니스 타당성(Validation)은 사람이 직접 승인합니다.
- **설치 · CLI**: [`req-lint.py`](req-lint.py) (`~/githubs/bin/req-lint` 심볼릭 링크 · v0.2.0) · [빠른 시작](#3-빠른-시작) · [명령줄 계약 · 규칙 사전](docs/GUIDE.md)
- **설계 · 운영 문서**: [통합 가이드 (아키텍처 · 명령줄 계약 · 보안 경계 · 전체 색인)](docs/GUIDE.md) · [P0 표준 · EARS 구문](docs/00-p0-foundational-standards-and-syntax.md) · [P1 수명주기 · GORE · RTM](docs/01-p1-lifecycle-gore-prioritization-and-traceability.md) · [P2 Promptware · 자동 형식화](docs/02-p2-promptware-llm-agents-and-autoformalization.md)
- **실측 · 근거**: [기계 실측 검증 리포트](docs/docsync/VERIFICATION.md) · [공개 원문 SHA-256 색인](ref/README.md) · [검증 서지 · 학습 로드맵](docs/03-verified-bibliography-and-reading-roadmap.md)

---

## 1. 핵심 구조

지식 계층(`docs/00~03`)과 실행 계층(`req-lint.py` 파사드 · `reqlint/` 6계층 패키지 · `templates/`)이 분리되어 있으며, 모든 실행 경로는 단방향 의존성 그래프와 실패 폐쇄(fail-closed) POSIX 파일시스템 경계를 따릅니다.

```mermaid
flowchart LR
    P0["P0 기초 표준<br/>Zave&Jackson · ISO 29148<br/>RFC 2119 · EARS · NASA"] --> P1["P1 수명주기 · 추적<br/>SWEBOK · IREB · GORE<br/>Wiegers · 양방향 RTM"]
    P1 --> P2["P2 에이전트 · 형식화<br/>Promptware · LLM 실증 경계<br/>EARS ➔ TLA+ / 테스트"]
    P2 --> LINT["req-lint (reqlint/ 6계층)<br/>domain · ports · parser · rules<br/>adapters · renderers · cli"]
```

| 계층 | 구성 요소 | 역할 및 검증 기준 |
| :--- | :--- | :--- |
| **지식 계층** | `docs/00~03`, `ref/README.md` | `P0`(세계/기계 경계·비모호 구문) ➔ `P1`(수명주기·목표 분해·양방향 추적성) ➔ `P2`(프롬프트웨어·실증 경계·자동 형식화) 및 검증 서지 기록 |
| **실행 계층** | `req-lint.py`, `reqlint/` 6계층 | 마크다운 표 기반 `FR-*`/`NFR-*`/`ASM-*`/`DOM-*` 파싱, 규범 동사·모호어·`EARS`·정량 `NFR`·양방향 `RTM`·구조 무결성(`R000~R009`) 검사 |
| **템플릿 · 검증** | `templates/`, `tests/` | 표준 `SRS`/`RTM` 템플릿 2종, 9개 테스트 스위트(아키텍처 적합성 함수 `FF-0~FF-8`, 변이·상태기계·동시성·보안 회귀 포함) |

세부 설계 결정(`Why · How · Verify · Limit`), 6계층 의존 규칙, `R000~R009` 전체 규칙 표와 보안 경계는 [통합 가이드](docs/GUIDE.md)에 수록되어 있습니다.

---

## 2. 저장소 구조

```text
requirements-engineering/
├── .docsync.json               # docsync v2 선언적 매니페스트 (cli_engine)
├── .source-header.json         # source-header 머리말·4절 주석 검사 설정
├── pyproject.toml              # 현재 작업 디렉터리 독립 Ruff 린트 및 import 분류 설정
├── req-lint.py                 # Python 3.9+ 표준 라이브러리 CLI 호환 파사드
├── reqlint/                    # 6계층 포트·어댑터 패키지 (외부 의존성 0건)
│   ├── domain/                 # 순수 도메인 모델·어휘 단일 정본·텍스트 정규화·EARS 분류기
│   ├── ports/                  # 파일 탐색·문서 읽기·렌더러 프로토콜(PEP 544) 및 예외
│   ├── parser/                 # CommonMark/GFM 블록 스캐너·파이프 표·SRS/RTM 파서
│   ├── rules/                  # 전역·행 단위·양방향 추적성·구조 규칙(R000~R009) 및 통계
│   ├── adapters/               # TOCTOU/FIFO/격리 백업 경로 방어 POSIX 로컬 파일시스템 어댑터
│   ├── renderers/              # 결정론적 무-ANSI 텍스트 및 RFC 8259 UTF-8 JSON 렌더러
│   └── cli/                    # 인자 파서·조립 루트(CliApplication)·시그널/종료 코드
├── docs/                       # P0~P2 정본(00~03), 통합 가이드(GUIDE.md), docsync 실측 리포트
├── ref/                        # 공개 원문 로컬 보관함 (.gitignore 격리 · README.md 색인만 추적)
├── templates/                  # 표준 SRS(EARS) 및 양방향 RTM 마크다운 템플릿
└── tests/                      # 단위·PBT·적대적·변이·변성·장애·적합성·보안 회귀 9개 스위트
```

---

## 3. 빠른 시작

`~/githubs/bin/req-lint` 심볼릭 링크를 통해 워크스페이스 어느 경로에서나 실행할 수 있습니다.

```sh
# 1) 단일 SRS 문서의 규범 동사·모호어·정량 NFR·검증 기준 검사
req-lint check templates/srs-ears-template.md

# 2) 양방향 추적성 매트릭스(RTM) 대조 및 엄격 모드(경고도 실패 처리)
req-lint check templates/srs-ears-template.md \
  --require-trace templates/rtm-traceability-template.md --strict

# 3) 우선순위(P0/P1/P2)·유형(FR/NFR/ASM/DOM)·EARS 분포 JSON 집계
req-lint stats templates/srs-ears-template.md --format json

# 4) 기본 단위 테스트 및 문서일치 검증
python3 -B -m unittest tests/test_req_lint.py
~/githubs/bin/docsync check --strict .
```

전체 옵션(`--from-stdin`, `--files-from -`, `--allow-empty`, `--json`, `-V`), 종료 코드(`0`/`1`/`2`/`130`/`141`) 및 `R000~R009` 규칙 사전은 [통합 가이드](docs/GUIDE.md)를 참고하십시오.

---

## 4. 문서 지도

| 구분 | 문서 | 설명 |
| :---: | :--- | :--- |
| **통합 가이드** | [`docs/GUIDE.md`](docs/GUIDE.md) | 설계 결정(`Why · How · Verify · Limit`), 6계층 아키텍처, `req-lint` 명령줄 계약·`R000~R009` 규칙 사전, 보안 경계, 전체 색인 |
| **`P0` 정본** | [`docs/00-p0-foundational-standards-and-syntax.md`](docs/00-p0-foundational-standards-and-syntax.md) | `Zave & Jackson (1997)`, `ISO/IEC/IEEE 29148:2018`, `RFC 2119/8174`, `EARS` 6대 구문, `NASA/INCOSE` 금지 모호어 |
| **`P1` 정본** | [`docs/01-p1-lifecycle-gore-prioritization-and-traceability.md`](docs/01-p1-lifecycle-gore-prioritization-and-traceability.md) | `SWEBOK v4.0` · `IREB CPRE` 수명주기, `GORE`/`KAOS` 목표·장애물 분해, `Wiegers` 우선순위, 정량 `NFR`, 양방향 `RTM` |
| **`P2` 정본** | [`docs/02-p2-promptware-llm-agents-and-autoformalization.md`](docs/02-p2-promptware-llm-agents-and-autoformalization.md) | `Promptware Engineering`(`TOSEM 2025`), LLM 요구공학 실증 경계(`arXiv:2509.11446`·`2608.21531`), `EARS ➔ TLA+`/테스트 형식화 |
| **서지 · 로드맵** | [`docs/03-verified-bibliography-and-reading-roadmap.md`](docs/03-verified-bibliography-and-reading-roadmap.md) | `P0 · P1 · P2` 전 문헌의 검증된 `ISO`·`RFC`·`DOI`·`arXiv`·`ISBN-13` 서지 기록 및 3단계 학습·적용 로드맵 |
| **SRS 템플릿** | [`templates/srs-ears-template.md`](templates/srs-ears-template.md) | 도메인 가정(`ASM`/`DOM`) + 기능(`FR`) + 품질(`NFR`) `EARS` 표준 명세서 템플릿 |
| **RTM 템플릿** | [`templates/rtm-traceability-template.md`](templates/rtm-traceability-template.md) | `Goal ↔ REQ ↔ ADR ↔ Task ↔ Test` 양방향 추적성 매트릭스 템플릿 |
| **기계 실측** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `docsync` 표준 기계 실측 검증 및 문서일치 리포트 |
| **원문 색인** | [`ref/README.md`](ref/README.md) | 공식 공개 원문 11종 `SHA-256` 무결성 색인 및 유료·로그인 제한 문헌 안내 |

---

## 5. 적용 경계 및 라이선스

- **정적 검증 경계**: `req-lint`는 마크다운 파이프 표에 기술된 요구사항만 결정론적으로 검사합니다. 자유 산문 속 암묵 요구사항과 도메인 목표의 비즈니스 타당성(Validation)은 사람이 직접 검토·승인해야 합니다.
- **저작권 · 원문 격리**: 유료 국제 표준(`ISO/IEC/IEEE 29148`, `ISO/IEC 25010`) 및 상용 단행본 원문 PDF는 Git에 저장하지 않으며, 검증된 서지 식별자와 공개 원문 `SHA-256` 색인([`ref/README.md`](ref/README.md))만 관리합니다.
- **실행 · 검증 환경**: 원격 지속적 통합 파이프라인(`.github/workflows`)을 두지 않고 Python 3.9 이상 표준 라이브러리 로컬 테스트·린트 게이트로 검증합니다.
- **라이선스**: `AGPL-3.0-only` ([`LICENSE`](LICENSE))

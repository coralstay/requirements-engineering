---
title: requirements-engineering-ref-index
description: docs/00~03 인용 원문 로컬 보관함(ref/) 색인 — 공식 공개 원문 11종 무결성 검증 Record 및 유료·로그인 제한 문헌 안내
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# `ref/` — 요구사항 공학 인용 원문 로컬 보관함 색인

> **격리 원칙**: `.gitignore`의 `ref/*` · `!ref/README.md` 규칙으로 이 디렉터리의 PDF·원문 파일은 Git에 커밋하지 않고 로컬에만 격리 보관합니다. 이 문서(`ref/README.md`)만 Git으로 추적해 출처·버전·`SHA-256` 무결성을 기록합니다.

---

## 1. 로컬 확보 완료 원문 (`11종` · 공식 공개 / 퍼블릭 도메인 / 저자 공개)

| 서지 ID | 등급 | 로컬 파일명 (`ref/`) | 분량 · 크기 | `SHA-256` (앞 16자) | 공식 출처 및 라이선스 |
| :---: | :---: | :--- | :---: | :---: | :--- |
| `RE-P0-01` | `P0` | `p0-01-zave-jackson-1997-four-dark-corners.pdf` | `35p` · `92 KB` | `40a70db91789545b` | [Pamela Zave 공식 사이트](https://pamelazave.com/4dc.pdf) *(저자 직접 공개)* |
| `RE-P0-03` | `P0` | `p0-03a-ietf-rfc2119.txt` | `174줄` · `4.7 KB` | `3c2ceb7bfc84cd34` | [IETF RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.txt) *(오픈 액세스)* |
| `RE-P0-03` | `P0` | `p0-03b-ietf-rfc8174.txt` | `231줄` · `6.1 KB` | `5ca0e2f90be0bc59` | [IETF RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.txt) *(오픈 액세스)* |
| `RE-P0-05` | `P0` | `p0-05-nasa-se-handbook-sp-2016-6105-rev2.pdf` | `356p` · `4.1 MB` | `3153ae2e53e29452` | [NASA NTRS `20170001761`](https://ntrs.nasa.gov/api/citations/20170001761/downloads/20170001761.pdf) *(US Gov Public Domain)* |
| `RE-P1-01` | `P1` | `p1-01-ieee-swebok-v4.pdf` *(심링크)* | `411p` · `6.0 MB` | `0c9db4da0b2425c5` | `../../engineering-standards/raw/swebok-v4.pdf` *(IEEE 공식 무료 배포본)* |
| `RE-P1-02` | `P1` | `p1-02a-ireb-cpre-fl-syllabus-v3.3.0.pdf` | `49p` · `845 KB` | `feed272cb0de2085` | [IREB 공식 Hub Syllabus v3.3.0](https://hub.ireb.org/media/pages/resources/cpre-foundation-level-syllabus/9c084b1cfd-1787039954/cpre_foundationlevel_syllabus_en_v.3.3.0.pdf) |
| `RE-P1-02` | `P1` | `p1-02b-ireb-cpre-glossary-v2.2.pdf` | `39p` · `686 KB` | `ef1f6b9bf95b444a` | [IREB 공식 Hub Glossary v2.2](https://hub.ireb.org/media/pages/resources/cpre-glossary/bb302c52fe-1787039949/ireb_cpre_glossary_en_2.2.pdf) |
| `RE-P1-03` | `P1` | `p1-03-van-lamsweerde-2001-gore-guided-tour.pdf` | `14p` · `200 KB` | `43ed0430b2d00ae5` | [UCLouvain 저자 공식 페이지](https://webperso.info.ucl.ac.be/~avl/files/RE01.pdf) *(ISRE'01)* |
| `RE-P2-01` | `P2` | `p2-01-chen-2025-promptware-engineering-arxiv-2503.02400.pdf` | `22p` · `789 KB` | `d16fe3bb4b43bd53` | [arXiv:2503.02400](https://arxiv.org/pdf/2503.02400.pdf) *(CC BY 4.0)* |
| `RE-P2-02` | `P2` | `p2-02-zadenoori-2025-llms-for-re-slr-arxiv-2509.11446.pdf` | `73p` · `1.16 MB` | `724044726a0f99e2` | [arXiv:2509.11446](https://arxiv.org/pdf/2509.11446.pdf) *(오픈 액세스)* |
| `RE-P2-03` | `P2` | `p2-03-dabrowski-2026-llms-for-re-empirical-arxiv-2608.21531.pdf` | `39p` · `560 KB` | `70559d739167c445` | [arXiv:2608.21531](https://arxiv.org/pdf/2608.21531.pdf) *(오픈 액세스)* |

---

## 2. 자동 다운로드 제외 문헌 (로그인·등록 필요 / 유료 표준·상업 단행본)

아래 문헌은 저작권·접근 제어 정책에 따라 자동 수집하지 않습니다. 직접 합법적으로 구매하거나 공식 사이트에서 수령한 PDF는 이 `ref/` 디렉터리에 그대로 두시면 `.gitignore`로 자동 격리됩니다.

| 서지 ID / 출처 | 문헌명 | 제외 사유 | 공식 접근·수령 경로 |
| :---: | :--- | :--- | :--- |
| `RE-P1-02` | **IREB `CPRE Foundation Level Handbook`** 본편 | 무료이나 계정 로그인 필요 | [IREB Cockpit](https://cockpit.ireb.org/) 무료 가입 후 다운로드 |
| `docs/01` §4 | **Tom Gilb**, *Competitive Engineering* (`Planguage`) | 무료이나 이메일 등록 필요 | [gilb.com/p/competitive-engineering](https://www.gilb.com/p/competitive-engineering) |
| `RE-P0-02` | **`ISO/IEC/IEEE 29148:2018`** (Requirements Engineering) | 유료 국제 표준 | ISO / IEEE 공식 스토어 |
| `docs/01` §4 | **`ISO/IEC 25010`** (Quality Model) | 유료 국제 표준 | ISO 공식 스토어 |
| `RE-P0-04` | **Alistair Mavin et al. (`2009`)**, *EARS* (`IEEE RE'09`) | IEEE Xplore 유료 논문 | [`DOI: 10.1109/RE.2009.9`](https://doi.org/10.1109/RE.2009.9) · [저자 공식 EARS 안내](https://alistairmavin.com/ears/) |
| `docs/00` §5 | **INCOSE**, *Guide to Writing Requirements (GtWR)* | INCOSE 스토어 배포 | [incose.org](https://www.incose.org/) 스토어 |
| `RE-P1-04` | **Axel van Lamsweerde (`2009`)**, *Requirements Engineering* (Wiley) | 유료 단행본 (`978-0470012703`) | 출판사·서점 *(핵심 `KAOS` 이론은 `p1-03-...RE01.pdf` 참조)* |
| `RE-P1-05` | **Karl Wiegers & Joy Beatty (`2013`)**, *Software Requirements, 3rd Ed.* | 유료 단행본 (`978-0735679658`) | 출판사·서점 · [저자 공개 원조 글(*First Things First*, Medium)](https://medium.com/@karlwiegers/first-things-first-prioritizing-requirements-or-anything-else-43553ec11b0e) |
| `RE-P2-04` | **Michael Jackson (`2000`)**, *Problem Frames* (Addison-Wesley) | 유료 단행본 (`978-0201596274`) | 출판사·서점 |

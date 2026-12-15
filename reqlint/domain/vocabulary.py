# ---
# title: reqlint.domain.vocabulary
# description: ISO/IEC/IEEE 29148 · RFC 2119/8174 · NASA Appendix C · EARS · CommonMark 도메인 어휘 및 정규식 SSOT 사전
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 규범 동사·금지 모호어·정량 지표·식별자 접두사 규칙이 코드 여러 곳에 분산되면 `docs/00` 명세와 구현이 괴리된다.
#   또한 고정 15자 `INVISIBLE_CONTROL_CHARS` 허용 목록은 Soft Hyphen(`U+00AD`), Trojan Source ALM(`U+061C`, CVE-2021-42574),
#   CGJ(`U+034F`), ANSI 제어 시퀀스(`\x1b[0m`)를 놓쳤고, 정규식 `(`+)([^`]*?)\1`는 CommonMark §6.1 이중 백틱 스팬을 오파싱(CWE-185)했다.
#   *실용주의 프로그래머*(DRY · SSOT), *읽기 쉬운 코드*(Ch.2 오해 방지 상수명), *굳코드 배드코드*(입력 정규화 일관성 · Fail-Closed),
#   CVE-2021-42574(Unicode BiDi UAX #9), MITRE CWE-150/CWE-185, OWASP ASVS v5.0, RFC 3629, ISO/IEC/IEEE 29148:2018,
#   IETF RFC 2119/8174, NASA/SP-2016-6105 Rev2 Appendix C, CommonMark 0.31.2 §4.5/§6.1, OWASP ReDoS를 SSOT로 통합한다.
# [동작] ASCII 전용 식별자 패턴, RFC 2119/8174 규범 동사, 부정 접두어 배제 모호어 사전, O(n) 선형 복합 의무 매처,
#   비정량 토큰 마스킹 정량 지표 패턴, ANSI 제어 시퀀스 및 비가시 제어문자 후보 스캔 정규식을 사전 컴파일 상수로 제공한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`(EC-01/07/11/12/13/16/17/22/28, Round 5)로 검증한다.
# [한계] 자연어 어휘 사전은 한국어·영문 요구공학 표준 표현을 대상으로 하며, 타 언어 어휘 확장은 본 모듈에 규칙을 추가해야 한다.

from __future__ import annotations

import re

from reqlint.domain.enums import EarsPattern, Priority, RequirementKind
from reqlint.domain.value_objects import LinearSequenceMatcher

SUPPORTED_REQUIREMENT_PREFIXES: tuple[str, ...] = tuple(kind.value for kind in RequirementKind)

REQ_ID_RE = re.compile(
    r"^(" + "|".join(SUPPORTED_REQUIREMENT_PREFIXES) + r")-[0-9]{3,}$",
    re.ASCII,
)  # ---- 1
GOAL_ID_RE = re.compile(r"^G-[0-9]{3,}(?:\.[0-9]+)*$", re.ASCII)

VALID_PRIORITIES: frozenset[str] = frozenset(priority.value for priority in Priority)
CANONICAL_EARS: frozenset[str] = frozenset(
    pattern.value for pattern in EarsPattern if pattern is not EarsPattern.UNSTRUCTURED
)
KNOWN_HEADER_KEYS: frozenset[str] = frozenset({"id", "priority", "ears", "statement", "goal", "verify"})

MAY_DATE_CONTEXT_PATTERN = re.compile(r"\bMAY\s+(?:(?:19|20)[0-9]{2}|[0-3]?[0-9])\b", re.ASCII)

MODAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:MUST\s+NOT|SHALL\s+NOT|SHOULD\s+NOT|NOT\s+RECOMMENDED|"
        r"MUST|SHALL|REQUIRED|SHOULD|RECOMMENDED|MAY|OPTIONAL)\b"
    ),
    re.compile(
        r"(?:해야\s*한다|하여야\s*한다|해서는\s*안\s*된다|되어서는\s*안\s*된다|"
        r"있어서는\s*안\s*된다|하지\s*않아야\s*한다|허용하지\s*않는다|"
        r"금지한다|권장한다|권장하지\s*않는다|할\s*수\s*있다|할\s*수\s*있어야\s*한다)"
    ),
)  # ---- 2

WEASEL_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("적절히/적절하게", re.compile(r"(?<!부)(?<!비)적절(?:히|하게|한)")),
    ("빠르게/신속히", re.compile(r"(?:빠르게|신속히|신속하게)")),
    ("충분히/충분한", re.compile(r"(?<!불)충분(?:히|한)")),
    ("유연하게/유연한", re.compile(r"유연(?:하게|한)")),
    ("직관적인/직관적으로", re.compile(r"직관적(?:인|으로)")),
    ("효율적으로/효율적인", re.compile(r"(?<!비)효율적(?:으로|인)")),
    ("최소한의", re.compile(r"최소한(?:의)?")),
    ("가급적/최대한/가능한 한", re.compile(r"(?:가급적|최대한|가능한\s*한)")),
    ("필요시/원칙적으로", re.compile(r"(?:필요\s*시|필요시|원칙적으로)")),
    ("등등/외 다수", re.compile(r"(?:등등|외\s*다수)")),
    ("기타/and so on", re.compile(r"(?:(?:^|\s)기타(?:\s|$|[,.])|\band\s+so\s+on\b)", re.IGNORECASE)),
    ("및/또는", re.compile(r"및\s*/\s*또는")),
    ("and/or", re.compile(r"\band\s*/\s*or\b", re.IGNORECASE)),
    ("fast/quickly", re.compile(r"(?<!-)\b(?:fast|quickly)\b(?!-)", re.IGNORECASE)),
    (
        "user-friendly/seamless/adequate/robust",
        re.compile(r"(?<!-)\b(?:user-friendly|seamless|adequate|robust)\b(?!-)", re.IGNORECASE),
    ),
    (
        "도피성 영문 완화어(if possible/when appropriate)",
        re.compile(r"\b(?:as\s+much\s+as\s+possible|if\s+possible|when\s+appropriate)\b", re.IGNORECASE),
    ),
    ("etc.", re.compile(r"\betc\.", re.IGNORECASE)),
    ("미추적 보류(추후 결정)", re.compile(r"추후\s*결정")),
    (
        "미추적 TBD(질문 ID 누락)",
        re.compile(r"\bTBD\b(?!\s*\([A-Za-z]+-[0-9]+\))", re.IGNORECASE | re.ASCII),
    ),
    ("미해소 TODO", re.compile(r"\b(?:TODO|FIXME)\b", re.IGNORECASE)),
)  # ---- 3

COMPOUND_KO_RE = LinearSequenceMatcher(
    stages=(
        re.compile(r"(?:(?:해야|하여야)\s*(?:하며|하고)|해서는\s*안\s*되며)"),
        re.compile(r"(?:해야\s*한다|하여야\s*한다|해서는\s*안\s*된다|되어서는\s*안\s*된다)"),
    )
)

COMPOUND_EN_RE = LinearSequenceMatcher(
    stages=(
        re.compile(r"\b(?:SHALL|MUST|SHOULD)\b"),
        re.compile(r"(?:\band\b|;)", re.IGNORECASE),
        re.compile(r"\b(?:SHALL|MUST|SHOULD)\b"),
    )
)

TRACKED_TBD_RE = re.compile(r"\bTBD\s*\([A-Za-z]+-[0-9]+\)", re.IGNORECASE | re.ASCII)

NON_METRIC_TOKEN_PATTERN = re.compile(
    r"\b(?:"
    r"UTF-[0-9]+|"
    r"ISO(?:/IEC)?(?:/IEEE)?\s*[0-9]+(?::[0-9]+)?|"
    r"RFC\s*[0-9]+|"
    r"SHA-?[0-9]+|"
    r"AES-?[0-9]+|"
    r"MD5|"
    r"HTTP/[0-9]+(?:\.[0-9]+)?|"
    r"TLS\s*[0-9]+(?:\.[0-9]+)?|"
    r"IPv[46]|"
    r"base(?:32|64)|"
    r"CWE-[0-9]+|"
    r"v[0-9]+(?:\.[0-9]+)*|"
    r"(?:FR|NFR|ASM|DOM|G|Q|TEST|ADR)-[0-9]+(?:\.[0-9]+)*|"
    r"P[0-2]"
    r")\b",
    re.IGNORECASE | re.ASCII,
)

QUANTITATIVE_METRIC_PATTERN = re.compile(
    r"(?:"
    r"측정\s*불가|"
    r"\b(?:unmeasurable|not\s+measurable)\b|"
    r"(?:<=|>=|==|<|>|≤|≥|±)\s*[0-9]+(?:\.[0-9]+)?|"
    r"[0-9]+(?:\.[0-9]+)?\s*%|"
    r"[0-9]+(?:\.[0-9]+)?\s*(?:ms|us|µs|ns|s|sec|seconds?|min|minutes?|h|hr|hours?|days?|"
    r"bps|kbps|mbps|gbps|kb|mb|gb|tb|bytes?|hz|khz|mhz|ghz|rps|qps|tps|fps|ops|px)(?![A-Za-z0-9_])|"
    r"[0-9]+(?:\.[0-9]+)?\s*(?:개|건|회|초|분|시간|일|바이트|배|명|줄|행|단|퍼센트|이내|이상|이하|미만|초과)|"
    r"\b(?:within|under|below|above|over|at\s+least|at\s+most|max|min|up\s+to|p[0-9]{2})\s+[0-9]+(?:\.[0-9]+)?"
    r")",
    re.IGNORECASE | re.ASCII,
)  # ---- 4

HTML_BR_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
CODE_FENCE_LINE_PATTERN = re.compile(r"^( {0,3})(`{3,}|~{3,})(.*)$")
LIST_NESTED_FENCE_PATTERN = re.compile(r"^( {1,12})(`{3,}|~{3,})(.*)$")
LIST_ITEM_MARKER_PATTERN = re.compile(r"^ {0,3}(?:[-+*]|[0-9]{1,9}[.)])(?: +|\t)")
MARKDOWN_LINK_PATTERN = re.compile(r"^\[([^\[\]]+)\]\([^()\s]+\)$")
VERIFY_TOKEN_PATTERN = re.compile(r"\b[A-Za-z][A-Za-z0-9_]*-[0-9]+(?:\.[0-9]+)*\b", re.ASCII)

ALLOWED_CONTROL_WHITESPACE: frozenset[str] = frozenset({"\t", "\n", "\r"})
COMBINING_GRAPHEME_JOINER = "\u034f"
ANSI_ESCAPE_SEQUENCE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")  # ---- 5
POTENTIAL_INVISIBLE_CONTROL_RE = re.compile(r"[^\x20-\x7e\t\n\r\uac00-\ud7a3]")

PLACEHOLDER_VALUES: frozenset[str] = frozenset({"", "-", "—", "n/a", "none", "없음", "미정"})


# ======== 노트 ========
# 1 ASCII 숫자 한정 (`re.ASCII`, PEP 3131 / UAX #15)
#   설명: 전각 숫자(`U+FF10~U+FF19`)나 아라비아-인도 숫자(`U+0660~U+0669`)가 `\d`에 매칭되어 `R000` 중복 검사를 우회하는 결함(EC-17)을 차단한다.
#   관련: tests/test_advanced_quality.py(EC-17), reqlint/parser/srs_parser.py
#   개념: ASCII 제한, 유니코드 정규화 우회 방지
# 2 RFC 2119/8174 규범 동사 + 한국어 금지형 (EC-12)
#   설명: `NOT RECOMMENDED`, `되어서는 안 된다`, `금지한다` 등을 추가하고, 동사 없는 `반드시` 단독 사용과 날짜 문맥 `MAY 2026`은 제외한다.
#   관련: reqlint/rules/row_rules.py(has_modal_verb), tests/test_advanced_quality.py(EC-12)
#   개념: 규범 의무 동사, RFC 2119/8174
# 3 docs/00 금지 모호어 사전 SSOT 동기화 및 오탐 배제 (EC-11, EC-16)
#   설명: 부정 접두어(`부적절한`, `불충분한`)와 하이픈 복합어(`fail-fast`) 오탐을 부정 후방/전방 탐색으로 제거하고 `docs/00` 금지어를 동기화했다.
#   관련: docs/00-p0-foundational-standards-and-syntax.md, reqlint/rules/row_rules.py(find_weasel_words), tests/test_advanced_quality.py(EC-11/16)
#   개념: SSOT, 모호어 검출, 부정 전후방 탐색
# 4 비정량 표준/식별자 토큰 마스킹 및 ASCII 단위 경계 정밀화 (EC-13 · ISO/IEC/IEEE 29148 Verifiable)
#   설명: `UTF-8`, `HTTP/2`, `ISO 25010`, `SHA-256`, `RFC 2119`, `v2` 등 비정량 숫자를 사전 마스킹하고,
#   ASCII 단위 뒤에 `(?![A-Za-z0-9_])` 경계를 강제해 `3.9 standard`, `61508 safety`, `2 hosts`, `4 minimal`의 R005 우회를 차단한다.
#   관련: reqlint/rules/row_rules.py(has_quantitative_metric), tests/test_advanced_quality.py(EC-13)
#   개념: 정량 검증 가능성, 토큰 마스킹, 단어 경계
# 5 유니코드 범주 기반 제어문자·ANSI 시퀀스 선형 스캔 (CVE-2021-42574 · MITRE CWE-150 · OWASP ReDoS)
#   설명: 고정 15자 목록을 제거하고 `Cf`·`Cc`(\t/\n/\r 제외)·`U+034F` 일반 범주 필터와 O(n) 역추적 없는 ANSI CSI/OSC
#   정규식을 조합해 Soft Hyphen(`U+00AD`), ALM(`U+061C`), `T\x1b[0mBD` 모호어 우회를 원천 차단한다.
#   관련: reqlint/domain/text.py, tests/test_advanced_quality.py, CVE-2021-42574
#   개념: Trojan Source 방어, 유니코드 일반 범주, 선형 정규식

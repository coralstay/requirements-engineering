# ---
# title: reqlint.domain.models
# description: SRS·RTM·목표 정의·진단 결과·통계·리포트 불변 도메인 모델 (기존 파사드 속성 호환 포함)
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 도메인 모델이 883줄 스크립트에 뒤섞여 있었고, `RequirementStats` 내부 딕셔너리가 불변 선언(`frozen=True`)에도
#   제자리 변이되는 구멍이 있었다. *엔터프라이즈 애플리케이션 아키텍처 패턴*(Domain Model), *도메인 주도 개발 시작하기*(불변 모델 ·
#   보편 언어), *오브젝트*(Ch.6 인터페이스 일관성), *클린 소프트웨어*(LSP · 인터페이스 안정성), *리팩터링 2판*(Extract Module ·
#   Remove Dead Code), *Fluent Python*(불변 매핑 `MappingProxyType`), ISO/IEC/IEEE 29148:2018(요구사항 속성 · 양방향 추적성) 원칙을
#   적용해 `RequirementRow`·`TraceRow`·`Finding`의 생성자 계약(`file`/`line`/`level`)과 도메인 프로퍼티
#   (`source_path`/`line_number`/`severity`)를 통일하고, `MappingProxyType`으로 통계 매핑을 진짜 불변으로 봉인한다.
# [동작] `SourceDocument`, `GoalDefinition`, `RequirementRow`, `TraceRow`, `Finding`, `SrsDocument`, `RtmDocument`,
#   `RequirementStats`, `LintReport` 불변 데이터클래스를 정의한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`로 직렬화 및 호환성을 검증한다.
# [한계] Python 3.9 호환을 위해 `@dataclass(frozen=True)`만 사용하며 `slots=True`는 사용하지 않는다.

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class SourceDocument:
    """포트(DocumentReaderPort)가 파일시스템 또는 stdin에서 읽어 파서로 전달하는 원문 문서."""

    source_path: str
    lines: tuple[str, ...]


@dataclass(frozen=True)
class GoalDefinition:
    """SRS 상위 목표 표에 정의된 Goal ID와 정의 위치(중복·전방 추적 검증용)."""

    goal_id: str
    source_path: str
    line_number: int


@dataclass(frozen=True)
class RequirementRow:
    """파싱된 단일 요구사항 행(기존 파사드 키워드 인자 `file`/`line` 호환 + `source_path`/`line_number` 속성)."""  # ---- 1

    file: str
    line: int
    req_id: str
    kind: str
    priority: str
    declared_ears: str | None
    inferred_ears: str
    statement: str
    goal_id: str | None
    verify_ref: str | None

    @property
    def source_path(self) -> str:
        return self.file

    @property
    def line_number(self) -> int:
        return self.line


@dataclass(frozen=True)
class TraceRow:
    """파싱된 RTM 추적 행(기존 파사드 키워드 인자 `file`/`line` 호환 + `source_path`/`line_number` 속성)."""

    file: str
    line: int
    req_id: str
    priority: str
    goal_id: str
    verify_ref: str

    @property
    def source_path(self) -> str:
        return self.file

    @property
    def line_number(self) -> int:
        return self.line


@dataclass(frozen=True)
class Finding:
    """결정론적 린트 진단 항목(`file`/`line`/`level` 일관 생성자 + `source_path`/`line_number`/`severity` 도메인 속성)."""

    file: str
    line: int
    level: str
    code: str
    req_id: str
    message: str

    @property
    def source_path(self) -> str:
        return self.file

    @property
    def line_number(self) -> int:
        return self.line

    @property
    def severity(self) -> str:
        return self.level

    def sort_key(self) -> tuple[str, int, str, str, str, str]:
        return (self.file, self.line, self.code, self.req_id, self.level, self.message)

    def to_json_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "level": self.level,
            "code": self.code,
            "req_id": self.req_id,
            "message": self.message,
        }


@dataclass(frozen=True)
class SrsDocument:
    """SRS 파싱 결과 집계체(요구사항 행 · Goal 정의 목록 · 구조적 진단 목록)."""

    source_path: str
    requirements: tuple[RequirementRow, ...]
    goal_definitions: tuple[GoalDefinition, ...]
    structural_findings: tuple[Finding, ...]

    @property
    def defined_goals(self) -> set[str]:
        return {definition.goal_id for definition in self.goal_definitions}


@dataclass(frozen=True)
class RtmDocument:
    """RTM 파싱 결과 집계체(추적 행 · 구조적 진단 목록)."""

    source_path: str
    trace_rows: tuple[TraceRow, ...]
    structural_findings: tuple[Finding, ...]


@dataclass(frozen=True)
class RequirementStats:
    """우선순위·유형·EARS 패턴별 집계 통계 불변 모델(`MappingProxyType`으로 내부 딕셔너리 변이 차단)."""

    total_requirements: int
    p0_ratio_percent: float
    by_priority: Mapping[str, int]
    by_kind: Mapping[str, int]
    by_ears: Mapping[str, int]

    def __post_init__(self) -> None:  # ---- 2
        object.__setattr__(self, "by_priority", MappingProxyType(dict(self.by_priority)))
        object.__setattr__(self, "by_kind", MappingProxyType(dict(self.by_kind)))
        object.__setattr__(self, "by_ears", MappingProxyType(dict(self.by_ears)))

    def to_dict(self) -> dict[str, object]:
        return {
            "total_requirements": self.total_requirements,
            "p0_ratio_percent": self.p0_ratio_percent,
            "by_priority": dict(self.by_priority),
            "by_kind": dict(self.by_kind),
            "by_ears": dict(self.by_ears),
        }


@dataclass(frozen=True)
class LintReport:
    """린트 실행 최종 결과 리포트(종료 코드 · 엄격 모드 · 통계 · 진단 목록)."""

    exit_code: int
    strict: bool
    stats: RequirementStats
    findings: tuple[Finding, ...]

    @property
    def is_ok(self) -> bool:
        return self.exit_code == 0


# ======== 노트 ========
# 1 기존 생성자 호환성 및 모델 일관성 보존 (레거시코드활용전략 Seam · 오브젝트 Ch.6)
#   설명: `RequirementRow`, `TraceRow`, `Finding` 3개 모델 모두 기존 `req-lint.py` 생성자 필드(`file`/`line`/`level`)를
#   동일하게 유지하고, 상위 도메인 독해용 읽기 프로퍼티(`source_path`/`line_number`/`severity`)를 일관되게 제공한다.
#   관련: req-lint.py, tests/test_advanced_quality.py(test_r2_finding_legacy_kwargs_and_traceability_drift_parity)
#   개념: 불변 도메인 모델, Seam, 인터페이스 일관성
# 2 불변 통계 매핑 (`MappingProxyType`)
#   설명: `@dataclass(frozen=True)`만으로는 내부 `dict`의 제자리 변이(`stats.by_priority['P0'] = 999`)를 막지 못하므로
#   `__post_init__`에서 `types.MappingProxyType`으로 감싸 런타임 불변성을 보장한다.
#   관련: reqlint/rules/stats.py, tests/test_advanced_quality.py(test_r2_single_code_document_rules_and_frozen_mapping_immutability)
#   개념: 방어적 복사, 불변성, MappingProxyType

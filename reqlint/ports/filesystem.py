# ---
# title: reqlint.ports.filesystem
# description: 파일 탐색·안전 문서 읽기 포트(PEP 544 Protocol) 및 I/O 경계 예외 계층
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 파서와 CLI가 `Path.open`/`rglob`에 직접 결합되어 있으면 장애 주입(EIO·PermissionError·TOCTOU) 테스트와
#   stdin/인메모리 문서 입력 교체가 어렵다. *만들면서 배우는 클린아키텍처*(Ports & Adapters), *클린 소프트웨어*(DIP),
#   *레거시코드활용전략*(Ch.4 Object Seam), *Fluent Python*(PEP 544 Protocol, https://peps.python.org/pep-0544/)에 따라
#   파일시스템 경계 포트와 구조화 예외를 정의한다.
# [동작] `FileDiscoveryPort`, `DocumentReaderPort` 프로토콜과 경로/바이트 오프셋 정보를 보존하는
#   `DocumentReadError`, `QuarantinedBackupError`, `NonRegularFileError` 예외 클래스를 제공한다.
# [확인] `tests/test_advanced_quality.py`(EC-04 FIFO, EC-06 순환 심링크, EC-15 경로 명시, Round 2 MemFS DI) 및
#   `tests/test_fault_and_concurrency.py`(FI-4 `EIO` 주입, CC-2 CWE-367 TOCTOU)로 검증한다.
# [한계] 읽기 전용 로컬/스트림 문서 접근만 추상화하며 파일 쓰기 포트는 제공하지 않는다(비변이 도구 불변식).

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Protocol

from reqlint.domain.models import SourceDocument


class DocumentReadError(OSError):
    """문서 읽기·디코딩·경로 해석 실패 시 실패 경로와 원인을 보존하는 경계 예외."""

    def __init__(self, message: str, source_path: str | None = None) -> None:
        super().__init__(message)
        self.source_path = source_path


class QuarantinedBackupError(DocumentReadError):
    """격리 규칙 대상(`*.bak`) 경로 또는 심링크 열람 시도 시 발생하는 예외."""


class NonRegularFileError(DocumentReadError):
    """FIFO·소켓·디바이스 등 비정규 특수 파일 입력을 거부할 때 발생하는 예외."""


class FileDiscoveryPort(Protocol):
    """입력 경로(파일·디렉터리) 탐색과 `--require-trace` RTM 대상 경로 검증을 추상화하는 포트."""

    def collect_markdown_files(
        self,
        raw_paths: Iterable[str],
        exclude_paths: Iterable[Path] | None = None,
    ) -> list[Path]:
        """입력 경로 목록에서 제외 경로와 격리 파일을 걸러 결정론적 정렬된 마크다운 파일 목록을 반환한다."""

    def validate_trace_target(
        self,
        raw_rtm_path: str,
        raw_input_paths: Sequence[str],
    ) -> Path:
        """`--require-trace` RTM 경로의 유효성·격리 여부·SRS 중복 여부를 검증해 정규 경로를 반환한다."""


class DocumentReaderPort(Protocol):
    """단일 파일 경로를 안전하게 열어 `SourceDocument`로 읽는 포트."""

    def read_document(self, path: Path) -> SourceDocument:
        """지정 경로의 정규 텍스트 파일을 안전하게 읽어 `SourceDocument`로 반환한다."""

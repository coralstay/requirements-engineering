# ---
# title: reqlint.ports
# description: 육각형 아키텍처 포트 계층 공개 파사드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *만들면서 배우는 클린아키텍처* Ports & Adapters 경계에 따라 포트 프로토콜과 경계 예외를 한 곳에서 노출한다.
# [동작] `filesystem` 및 `renderer` 포트의 공개 심볼을 재수출한다.
# [확인] `tests/test_architectural_fitness.py`(FF-1 단방향 DAG)로 검증한다.
# [한계] 인터페이스 정의만 포함하며 구체 구현을 담지 않는다.

from __future__ import annotations

from reqlint.ports.filesystem import (
    DocumentReaderPort,
    DocumentReadError,
    FileDiscoveryPort,
    NonRegularFileError,
    QuarantinedBackupError,
)
from reqlint.ports.renderer import ReportRendererPort

__all__ = [
    "DocumentReadError",
    "DocumentReaderPort",
    "FileDiscoveryPort",
    "NonRegularFileError",
    "QuarantinedBackupError",
    "ReportRendererPort",
]

# ---
# title: reqlint.adapters
# description: 인프라 어댑터 계층 공개 파사드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *만들면서 배우는 클린아키텍처* Adapters 계층의 공개 심볼을 단일 파사드로 제공한다.
# [동작] `SafeLocalFileSystem`, `is_quarantined_backup_path`, `collect_markdown_files`, `safe_resolve_path`를 재수출한다.
# [확인] `tests/test_architectural_fitness.py`(FF-1: `adapters`는 `domain`/`ports`만 참조)로 검증한다.
# [한계] 로컬 POSIX 파일시스템 어댑터만 포함한다.

from __future__ import annotations

from reqlint.adapters.local_filesystem import (
    DEFAULT_EXCLUDED_DIRS,
    MARKDOWN_EXTENSIONS,
    SafeLocalFileSystem,
    collect_markdown_files,
    is_quarantined_backup_path,
    safe_resolve_path,
)

__all__ = [
    "DEFAULT_EXCLUDED_DIRS",
    "MARKDOWN_EXTENSIONS",
    "SafeLocalFileSystem",
    "collect_markdown_files",
    "is_quarantined_backup_path",
    "safe_resolve_path",
]

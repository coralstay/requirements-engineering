# ---
# title: reqlint.parser
# description: Split Phase 1(마크다운 블록 스캔 · 파이프 표 파싱 · SRS/RTM 파서) 공개 파사드
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] *리팩터링 2판*(Split Phase)과 *클린 소프트웨어*(ADP)에 따라 파싱 계층의 공개 API를 단일 파사드로 묶어 노출한다.
# [동작] 블록 스캐너(`MarkdownTableScanner`, `ScannedTableRow`, `BlockScanResult`), 파이프 표 분할기·스키마 리졸버
#   (`split_pipe_row`, `is_separator_row`, `ColumnSchemaResolver`, `TableHeaderSchema`), 표 순회 상태기계
#   (`TableTraversalState`, `detect_invisible_control_finding`), SRS/RTM 파서(`SrsDocumentParser`, `RtmDocumentParser`)를 재수출한다.
# [확인] `tests/test_architectural_fitness.py`(FF-1: `parser`는 `domain`만 참조)로 검증한다.
# [한계] 파일시스템 I/O는 수행하지 않으며 `SourceDocument` 인메모리 입력만 처리한다.

from __future__ import annotations

from reqlint.parser.block_scanner import (
    BlockScanResult,
    MarkdownTableScanner,
    ScannedTableRow,
    is_fence_close,
    match_fence_open,
)
from reqlint.parser.pipe_table import (
    ColumnSchemaResolver,
    TableHeaderSchema,
    is_separator_row,
    split_pipe_row,
)
from reqlint.parser.rtm_parser import RtmDocumentParser, parse_rtm_document
from reqlint.parser.srs_parser import SrsDocumentParser, parse_srs_document
from reqlint.parser.table_traversal import (
    TableTraversalState,
    detect_invisible_control_finding,
)

__all__ = [
    "BlockScanResult",
    "ColumnSchemaResolver",
    "MarkdownTableScanner",
    "RtmDocumentParser",
    "ScannedTableRow",
    "SrsDocumentParser",
    "TableHeaderSchema",
    "TableTraversalState",
    "detect_invisible_control_finding",
    "is_fence_close",
    "is_separator_row",
    "match_fence_open",
    "parse_rtm_document",
    "parse_srs_document",
    "split_pipe_row",
]

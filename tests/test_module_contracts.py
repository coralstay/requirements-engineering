# ---
# title: test_module_contracts
# description: 도메인·파서·렌더러·엔진·파사드·CLI 경계 계약 및 변이 살해 결정론 단위 테스트 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 통합·PBT 테스트만으로는 헤더 없는 RTM/SRS 폴백 분기, 중복 구분선 행, 3/4 역슬래시 및 2열 GFM 표,
#   역할 충돌·동점 헤더 리졸버, 0번 열 RTM/Goal 파싱, 3열 EARS SRS 폴백, 백틱 코드 스팬 커서 초기화,
#   빈 상위 목표 목록 플레이스홀더(`-`/`""`), 고아 목표 폴백 줄 번호(1), `req-lint.py` 독립 부트스트랩,
#   `_silence_broken_stdout` 파이프 fd 전환, 한글 공백+'때' 음절 판별, `LinearSequenceMatcher` 간격 경계,
#   `TextReportRenderer` 카운트/통계/오류, `JsonReportRenderer` `error_path`, Python 3.14 `FORCE_COLOR=1` ANSI 억제의
#   비동치 변이가 살아남는다. Papadakis et al. Mutation Testing Advances(2019, DOI 10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021(BVA · Decision Table · Fault Masking), ISTQB CTFL v4.0.1 §4.2-4.3, CommonMark 0.31.2 §4.5/§4.6/§6.1,
#   GFM §4.10, POSIX.1-2024 §12.2, Python `signal` 문서, *유닛 테스팅 단위 테스트*(Vladimir Khorikov),
#   *테스트 주도 개발*(Kent Beck), *레거시코드활용전략*(Michael Feathers)에 근거해 모듈별 결정론적 계약 단위 테스트를 고정한다.
# [동작] 순수 인메모리 단위 호출과 격리된 임시 디렉터리로 `reqlint` 전 계층의 경계 계약을 검증한다.
# [확인] `python3 -B -m unittest`, `/usr/bin/python3 -B -m unittest`, `pytest -p no:cacheprovider`,
#   `mut-audit.py`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] 시그널·fd 레이스·대규모 변성/조합 검증은 각각 `test_fault_and_concurrency.py`와
#   `test_metamorphic_differential_pairwise.py`가 담당한다.

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._cli_test_helpers import REPO_ROOT, SCRIPT_PATH, load_facade_module

FACADE = load_facade_module()

from reqlint import (
    ColumnSchemaResolver,
    Finding,
    JsonReportRenderer,
    LintEngine,
    LintReport,
    MarkdownTableScanner,
    RequirementRow,
    SourceDocument,
    StatsAggregator,
    TextReportRenderer,
    TraceRow,
    build_parser,
    build_stats,
    check_traceability,
    classify_ears,
    collect_markdown_files,
    is_separator_row,
    lint_requirements,
    parse_rtm_file,
    split_pipe_row,
    strip_inline_emphasis_and_code,
)
from reqlint.cli import app, signals
from reqlint.domain import (
    ActiveCodeFence,
    LinearSequenceMatcher,
    extract_goal_ids,
    extract_verify_tokens,
)
from reqlint.parser import (
    ScannedTableRow,
    TableHeaderSchema,
    TableTraversalState,
    block_scanner,
    is_fence_close,
    match_fence_open,
    parse_rtm_document,
    parse_srs_document,
)
from reqlint.rules import OrphanGoalRule, RequirementGoalRefRule, RowRuleContext


class TestDomainAndStatsContracts(unittest.TestCase):
    def test_ears_korean_space_ttae_and_ko_if_min_gap_boundaries(self) -> None:
        self.assertEqual(classify_ears("시스템은 그 때 응답해야 한다."), "Unstructured")
        self.assertEqual(classify_ears("오후 때 로그를 기록해야 한다."), "Unstructured")
        self.assertEqual(classify_ears("곧 때 응답해야 한다."), "Unstructured")
        self.assertEqual(classify_ears("읽 때 응답해야 한다."), "Unstructured")
        self.assertEqual(classify_ears("갈 때 시스템은 응답해야 한다."), "Event-Driven")
        self.assertEqual(classify_ears("동작하는 때 시스템은 응답해야 한다."), "Event-Driven")
        self.assertEqual(classify_ears("만약 면 시스템은 종료해야 한다."), "Unstructured")
        self.assertEqual(classify_ears("만약 A면 시스템은 종료해야 한다."), "Unwanted-Behavior")

    def test_text_emphasis_backticks_goals_and_verify_tokens_contracts(self) -> None:
        self.assertEqual(strip_inline_emphasis_and_code("`"), "`")
        self.assertEqual(strip_inline_emphasis_and_code("`unclosed"), "`unclosed")
        self.assertEqual(strip_inline_emphasis_and_code("unclosed`"), "unclosed`")
        self.assertEqual(strip_inline_emphasis_and_code("```"), "```")
        self.assertEqual(strip_inline_emphasis_and_code("````"), "")
        self.assertEqual(strip_inline_emphasis_and_code("``FR-001`"), "``FR-001`")
        self.assertEqual(strip_inline_emphasis_and_code("__bold__"), "bold")
        self.assertEqual(strip_inline_emphasis_and_code("____"), "")
        self.assertEqual(strip_inline_emphasis_and_code("___"), "___")
        self.assertEqual(strip_inline_emphasis_and_code("***"), "***")
        self.assertEqual(strip_inline_emphasis_and_code("**"), "")
        self.assertEqual(strip_inline_emphasis_and_code("*"), "*")
        self.assertEqual(strip_inline_emphasis_and_code("*left"), "*left")
        self.assertEqual(strip_inline_emphasis_and_code("right*"), "right*")
        self.assertEqual(strip_inline_emphasis_and_code("_a_"), "a")
        self.assertEqual(strip_inline_emphasis_and_code("_italic_"), "italic")
        self.assertEqual(strip_inline_emphasis_and_code("_ spaced _"), "_ spaced _")
        self.assertEqual(strip_inline_emphasis_and_code("_ left_"), "_ left_")
        self.assertEqual(strip_inline_emphasis_and_code("_right _"), "_right _")
        self.assertEqual(strip_inline_emphasis_and_code("** spaced **"), "spaced")
        self.assertEqual(strip_inline_emphasis_and_code("**a** and **b**"), "**a** and **b**")
        self.assertEqual(strip_inline_emphasis_and_code("__"), "__")
        self.assertEqual(strip_inline_emphasis_and_code("_"), "_")

        self.assertEqual(extract_goal_ids(None), ())
        self.assertEqual(extract_goal_ids("   "), ())
        self.assertEqual(extract_goal_ids("`G-001`, `G-002`"), ("G-001", "G-002"))

        self.assertEqual(extract_verify_tokens(None), frozenset())
        self.assertEqual(extract_verify_tokens("-"), frozenset())
        self.assertEqual(extract_verify_tokens("N/A"), frozenset())
        self.assertEqual(extract_verify_tokens("`TEST-001`, test-002"), frozenset({"TEST-001", "TEST-002"}))
        self.assertEqual(extract_verify_tokens("manual_audit, peer_review"), frozenset({"MANUAL_AUDIT", "PEER_REVIEW"}))

        p2_srs = [RequirementRow("s.md", 3, "FR-001", "FR", "P2", None, "Ubiquitous", "항상 검증해야 한다.", "G-001", "-")]
        rtm = [TraceRow("r.md", 3, "FR-001", "P2", "G-001", "TEST-001")]
        self.assertEqual(check_traceability(p2_srs, {"G-001"}, rtm, Path("r.md")), [])

    def test_value_objects_active_fence_and_linear_sequence_matcher(self) -> None:
        fence = ActiveCodeFence(fence_char="`", opening_fence_length=3, opening_line_number=1)
        self.assertEqual(fence.indent_width, 0)

        default_gap = LinearSequenceMatcher(stages=(re.compile(r"a"), re.compile(r"b")))
        self.assertEqual(default_gap.min_gap, 0)
        self.assertIsNotNone(default_gap.search("ab"))
        self.assertIsNone(default_gap.search("ba"))

        three_stage = LinearSequenceMatcher(
            stages=(re.compile(r"a"), re.compile(r"b"), re.compile(r"c")),
            min_gap=2,
        )
        matched = three_stage.search("a..bc")
        self.assertIsNotNone(matched)
        assert matched is not None
        self.assertEqual(matched.group(0), "c")
        self.assertIsNone(three_stage.search("a.bc"))
        self.assertIsNone(three_stage.search("ab..c"))

        repeated_stage = LinearSequenceMatcher(
            stages=(re.compile(r"a"), re.compile(r"b"), re.compile(r"b")),
            min_gap=1,
        )
        self.assertIsNone(repeated_stage.search("a.b"))
        self.assertIsNotNone(repeated_stage.search("a.bb"))

    def test_stats_aggregator_exact_ratio_other_priority_and_ears_fallback(self) -> None:
        rows = [
            RequirementRow("s.md", 1, "FR-001", "FR", "P0", "Optional", "Ubiquitous", "s", None, "T-1"),
            RequirementRow("s.md", 2, "NFR-001", "NFR", "P1", None, "Event-Driven", "s", None, "T-2"),
            RequirementRow("s.md", 3, "ASM-001", "ASM", "P9", None, "Unstructured", "s", None, "T-3"),
        ]
        stats = StatsAggregator().aggregate(rows)
        self.assertEqual(stats.total_requirements, 3)
        self.assertEqual(stats.p0_ratio_percent, 33.3)
        self.assertEqual(dict(stats.by_priority), {"P0": 1, "P1": 1, "P2": 0, "OTHER": 1})
        self.assertEqual(dict(stats.by_kind), {"FR": 1, "NFR": 1, "ASM": 1})
        self.assertEqual(dict(stats.by_ears), {"Optional": 1, "Event-Driven": 1, "Unstructured": 1})

        empty_dict = build_stats(())
        self.assertEqual(empty_dict["total_requirements"], 0)
        self.assertEqual(empty_dict["p0_ratio_percent"], 0.0)


class TestParserAndTableContracts(unittest.TestCase):
    def test_pipe_table_backslashes_two_column_gfm_and_leading_pipe(self) -> None:
        self.assertIsNone(split_pipe_row("   "))
        self.assertFalse(is_separator_row([]))
        self.assertEqual(split_pipe_row(r"| a \\\| b | c |"), [r"a \\| b", "c"])
        self.assertEqual(split_pipe_row(r"| a \\\\| b |"), [r"a \\\\", "b"])
        self.assertEqual(split_pipe_row(r"| a \|| b |"), ["a |", "b"])
        self.assertEqual(split_pipe_row(r"| a || b |"), ["a", "", "b"])
        self.assertEqual(split_pipe_row(r"| a \x| b |"), [r"a \x", "b"])
        self.assertEqual(split_pipe_row("Goal ID | Summary", allow_outer_pipe_optional=True), ["Goal ID", "Summary"])
        self.assertIsNone(split_pipe_row("single |", allow_outer_pipe_optional=True))
        self.assertEqual(split_pipe_row("|ID | Priority", allow_outer_pipe_optional=True), ["ID", "Priority"])
        self.assertEqual(
            split_pipe_row(r"| `FR-001` | `P0` | The system MUST handle \|", allow_outer_pipe_optional=True),
            ["`FR-001`", "`P0`", "The system MUST handle |"],
        )
        self.assertEqual(
            split_pipe_row(r"| `FR-001` | `P0` | stmt \\\|", allow_outer_pipe_optional=True),
            ["`FR-001`", "`P0`", r"stmt \\|"],
        )
        self.assertEqual(
            split_pipe_row(r"| `FR-001` | `P0` | stmt \\|", allow_outer_pipe_optional=True),
            ["`FR-001`", "`P0`", r"stmt \\"],
        )
        self.assertIsNone(split_pipe_row(r"| single \|", allow_outer_pipe_optional=True))

    def test_column_schema_resolver_collisions_partial_scorers_and_known_indices(self) -> None:
        resolver = ColumnSchemaResolver()
        duplicate_role = resolver.resolve(["ID", "Priority", "Priority Level", "Statement"])
        self.assertEqual(dict(duplicate_role.column_map), {"id": 0, "priority": 1, "statement": 3})

        dual_role = resolver.resolve(["ID", "Priority Requirement", "Goal Requirement"])
        self.assertEqual(dual_role.column_map["priority"], 1)
        self.assertEqual(dual_role.column_map["goal"], 2)
        self.assertNotIn("statement", dual_role.column_map)

        req_id_only = resolver.resolve(["Requirement ID", "Priority", "Notes"])
        self.assertEqual(req_id_only.column_map["id"], 0)
        self.assertNotIn("statement", req_id_only.column_map)

        no_id_header = resolver.resolve(["Notes", "Priority", "Statement"])
        self.assertNotIn("id", no_id_header.column_map)
        req_id_decoy = resolver.resolve(["ID", "Requirement ID Notes", "Priority"])
        self.assertNotIn("statement", req_id_decoy.column_map)

        partial_scores = resolver.resolve(
            ["Custom Req ID", "우선순위 등급", "EARS 분류", "상세 진술", "상위 목표 링크", "검증 방법"]
        )
        self.assertEqual(
            dict(partial_scores.column_map),
            {"id": 0, "priority": 1, "ears": 2, "statement": 3, "goal": 4, "verify": 5},
        )
        oracle_schema = resolver.resolve(["ID", "우선순위", "가정 진술 내용", "검증 방법", "검증 오라클 ID"])
        self.assertEqual(dict(oracle_schema.column_map), {"id": 0, "priority": 1, "statement": 2, "verify": 4})
        test_id_schema = resolver.resolve(["ID", "Priority", "Statement", "Verify Notes", "Custom Test ID"])
        self.assertEqual(test_id_schema.column_map["verify"], 4)

        schema = TableHeaderSchema(column_map={"id": 0, "custom_unknown": 2}, column_count=3)
        self.assertEqual(schema.known_column_indices, {0})

    def test_column_schema_resolver_rank_tiers_and_dual_keyword_tie_breaking(self) -> None:
        resolver = ColumnSchemaResolver()
        self.assertEqual(dict(resolver.resolve(["Notes", "Remarks"]).column_map), {})
        self.assertEqual(
            dict(resolver.resolve(["ID", "Priority", "Requirement"]).column_map),
            {"id": 0, "priority": 1, "statement": 2},
        )
        self.assertEqual(dict(resolver.resolve(["ID", "Goal Requirement"]).column_map), {"id": 0, "goal": 1})
        self.assertEqual(dict(resolver.resolve(["ID", "Priority Verify"]).column_map), {"id": 0, "priority": 1})
        self.assertEqual(
            dict(resolver.resolve(["Priority", "Custom Req ID Statement"]).column_map),
            {"priority": 0, "id": 1},
        )
        self.assertEqual(
            dict(resolver.resolve(["ID", "Goal Notes", "Goal ID Link"]).column_map),
            {"id": 0, "goal": 2},
        )
        self.assertEqual(
            dict(resolver.resolve(["Custom Req ID", "ID", "Priority"]).column_map),
            {"id": 1, "priority": 2},
        )
        self.assertEqual(dict(resolver.resolve(["ID", "Priority Statement"]).column_map), {"id": 0, "statement": 1})
        self.assertEqual(dict(resolver.resolve(["ID", "Priority EARS"]).column_map), {"id": 0, "priority": 1})
        self.assertEqual(
            dict(resolver.resolve(["ID", "Priority", "Goal ID Test ID"]).column_map),
            {"id": 0, "priority": 1, "verify": 2},
        )
        self.assertEqual(dict(resolver.resolve(["Priority", "Req ID Goal ID"]).column_map), {"priority": 0, "id": 1})

    def test_rtm_parser_headerless_column_counts_and_parse_rtm_file_facade(self) -> None:
        markdown = (
            "| `FR-001` |\n\n"
            "| `FR-002` | `P0` | `G-001` |\n\n"
            "| `FR-003` | `P1` | `G-001` | `TEST-003` |\n\n"
            "| `FR-004` | `P1` | `G-001` | impl | `TEST-004` |\n\n"
            "| `FR-005` | `P0` | `G-002` | design | impl | `TEST-005` | extra |\n\n"
            "| 대상 | 날짜 | 비고 |\n| --- | --- | --- |\n| `FR-999` | 2026-12-12 | 무시 |\n"
        )
        parsed = parse_rtm_document(SourceDocument("rtm.md", tuple(markdown.splitlines(keepends=True))))
        by_id = {row.req_id: row for row in parsed.trace_rows}
        self.assertEqual(set(by_id.keys()), {"FR-001", "FR-002", "FR-003", "FR-004", "FR-005"})
        self.assertEqual((by_id["FR-001"].priority, by_id["FR-001"].goal_id, by_id["FR-001"].verify_ref), ("", "", ""))
        self.assertEqual((by_id["FR-002"].priority, by_id["FR-002"].goal_id, by_id["FR-002"].verify_ref), ("P0", "G-001", ""))
        self.assertEqual(by_id["FR-003"].verify_ref, "TEST-003")
        self.assertEqual(by_id["FR-004"].verify_ref, "TEST-004")
        self.assertEqual(by_id["FR-005"].verify_ref, "TEST-005")

        with tempfile.TemporaryDirectory() as temp_dir:
            rtm_path = Path(temp_dir) / "rtm.md"
            rtm_path.write_text(markdown, encoding="utf-8")
            direct_rows = parse_rtm_file(rtm_path)
            facade_rows = FACADE.parse_rtm_file(rtm_path)
            self.assertEqual([row.req_id for row in direct_rows], ["FR-001", "FR-002", "FR-003", "FR-004", "FR-005"])
            self.assertEqual(facade_rows, direct_rows)

        reordered_rtm = (
            "| Priority | REQ ID | Goal ID | Test ID |\n"
            "| --- | --- | --- | --- |\n"
            "| `P0` | `FR-001` | `G-001` | `TEST-001` |\n"
        )
        reordered_parsed = parse_rtm_document(SourceDocument("reordered.md", tuple(reordered_rtm.splitlines(keepends=True))))
        self.assertEqual(len(reordered_parsed.trace_rows), 1)
        reordered_row = reordered_parsed.trace_rows[0]
        self.assertEqual(
            (reordered_row.req_id, reordered_row.priority, reordered_row.goal_id, reordered_row.verify_ref),
            ("FR-001", "P0", "G-001", "TEST-001"),
        )

    def test_srs_parser_partial_header_headerless_and_non_col0_goal_tables(self) -> None:
        markdown = (
            "| Category | Goal ID | Description |\n"
            "| --- | --- | --- |\n"
            "| Security | `G-001` | Core integrity |\n"
            "| ShortOnly |\n"
            "| Security | NOT_A_GOAL | Ignored |\n\n"
            "| ID | Priority | EARS | Details | Verify |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | `Ubiquitous` | The system MUST validate. | `TEST-001` |\n\n"
            "| ID | Priority | EARS |\n"
            "| --- | --- | --- |\n"
            "| `FR-002` | `P0` | `Ubiquitous` |\n\n"
            "| ID | Statement | Verify |\n"
            "| --- | --- | --- |\n"
            "| `FR-003` | The system MUST log. | `TEST-003` |\n\n"
            "| ID | Notes | Statement | Verify |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-007` | `P1` | The system MUST fallback priority. | `TEST-007` |\n\n"
            "| `FR-004` | `P1` | The system MUST audit. |\n\n"
            "| `FR-005` | `P0` | The system MUST verify. | `TEST-005` |\n\n"
            "| `FR-006` |\n"
        )
        parsed = parse_srs_document(SourceDocument("srs.md", tuple(markdown.splitlines(keepends=True))))
        self.assertEqual(parsed.defined_goals, {"G-001"})
        by_id = {row.req_id: row for row in parsed.requirements}
        self.assertEqual(by_id["FR-001"].statement, "The system MUST validate.")
        self.assertEqual(by_id["FR-002"].statement, "")
        self.assertEqual(by_id["FR-003"].priority, "")
        self.assertEqual(by_id["FR-007"].priority, "P1")
        self.assertEqual((by_id["FR-004"].priority, by_id["FR-004"].verify_ref), ("P1", None))
        self.assertEqual(by_id["FR-005"].verify_ref, "TEST-005")
        self.assertEqual((by_id["FR-006"].priority, by_id["FR-006"].statement), ("", ""))

        non_goal_req_table = (
            "| ID | Priority | Goal ID | Statement |\n"
            "| --- | --- | --- | --- |\n"
            "| NOTE | `P0` | `G-999` | Not a goal definition row |\n"
        )
        parsed_non_goal = parse_srs_document(SourceDocument("ng.md", tuple(non_goal_req_table.splitlines(keepends=True))))
        self.assertEqual(parsed_non_goal.goal_definitions, ())

        three_col_ears_and_col0_goal = (
            "| ID | EARS | Notes |\n"
            "| --- | --- | --- |\n"
            "| `FR-010` | `Ubiquitous` | The system MUST validate. |\n\n"
            "| Goal ID | ID | Summary |\n"
            "| --- | --- | --- |\n"
            "| `G-010` | `ROW-1` | Core security goal |\n"
        )
        parsed_boundary = parse_srs_document(
            SourceDocument("boundary.md", tuple(three_col_ears_and_col0_goal.splitlines(keepends=True)))
        )
        self.assertEqual(parsed_boundary.defined_goals, {"G-010"})
        self.assertEqual(parsed_boundary.requirements[0].statement, "The system MUST validate.")

    def test_table_traversal_duplicate_separator_and_oob_id_column(self) -> None:
        markdown = (
            "| Priority | Statement | ID |\n"
            "| --- | --- | --- |\n"
            "| --- | --- | --- |\n"
            "| `P0` | The system MUST validate. | `FR-001` |\n"
            "| `FR-002` | `P0` |\n\n"
            "| Code | Priority | Statement | Verify |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-003` | `P0` | The system MUST default id col 0. | `TEST-003` |\n"
        )
        parsed = parse_srs_document(SourceDocument("dupsep.md", tuple(markdown.splitlines(keepends=True))))
        by_id = {row.req_id: row for row in parsed.requirements}
        self.assertEqual(set(by_id.keys()), {"FR-001", "FR-002", "FR-003"})
        self.assertEqual((by_id["FR-001"].priority, by_id["FR-001"].statement), ("P0", "The system MUST validate."))
        self.assertTrue(any(f.code == "R009" and f.req_id == "FR-002" for f in parsed.structural_findings))

        traversal = TableTraversalState("t.md", ColumnSchemaResolver())
        header_row = ScannedTableRow(1, "| Priority | Statement | ID |", ("Priority", "Statement", "ID"), False, True)
        sep_row = ScannedTableRow(2, "| --- | --- | --- |", ("---", "---", "---"), is_separator=True, starts_new_table=False)
        traversal.record_header_candidate(header_row)
        self.assertIsNotNone(traversal.active_schema)
        assert traversal.active_schema is not None
        self.assertEqual(traversal.active_schema.column_map["id"], 2)
        self.assertTrue(traversal.advance_table_boundary(sep_row))
        self.assertTrue(traversal.advance_table_boundary(sep_row))
        traversal.record_header_candidate(ScannedTableRow(3, "| Notes | Misc | Other |", ("Notes", "Misc", "Other"), False, False))
        self.assertEqual(traversal.active_schema.column_map["id"], 2)

        sep_less_srs = (
            "| Priority | Statement | ID |\n"
            "| `P0` | The system MUST parse without separator. | `FR-009` |\n"
        )
        parsed_sep_less = parse_srs_document(SourceDocument("nosep.md", tuple(sep_less_srs.splitlines(keepends=True))))
        self.assertEqual([r.req_id for r in parsed_sep_less.requirements], ["FR-009"])
        self.assertEqual(parsed_sep_less.requirements[0].priority, "P0")

    def test_block_scanner_fence_info_list_reset_and_comment_edge_cases(self) -> None:
        self.assertIsNone(match_fence_open("```foo`bar", 1))
        self.assertIsNone(match_fence_open("    ```", 1))
        self.assertEqual(match_fence_open("  ```py", 1).indent_width, 2)  # type: ignore[union-attr]
        self.assertIsNotNone(match_fence_open("    ```", 1, list_content_indent=1))
        self.assertIsNotNone(match_fence_open("     ```", 1, list_content_indent=2))
        self.assertIsNone(match_fence_open("      ```", 1, list_content_indent=2))
        tilde_fence = match_fence_open("~~~foo`bar", 1)
        assert tilde_fence is not None
        self.assertTrue(is_fence_close("~~~", tilde_fence))
        self.assertFalse(is_fence_close("```", tilde_fence))
        self.assertTrue(is_fence_close("    ```", ActiveCodeFence("`", 3, 1, indent_width=1)))
        self.assertTrue(is_fence_close("       ```", ActiveCodeFence("`", 3, 1, indent_width=4)))
        self.assertFalse(is_fence_close("        ```", ActiveCodeFence("`", 3, 1, indent_width=4)))

        self.assertEqual(block_scanner._scan_line_outside_code_spans("` <!-- -->`", True), ("` <!-- -->`", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("a`<!--xx-->`", True), ("a`<!--xx-->`", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("`` <!-- -->``", True), ("`` <!-- -->``", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("```<!-- -->```", True), ("```<!-- -->```", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("<!-- c -->`", True), ("`", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("<!-->keep", True), ("keep", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("<!-- c -->X", True), ("X", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("<!-- c -->\\", True), ("\\", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans(r"\<!-- c -->", True), ("\\", False))
        self.assertEqual(block_scanner._scan_line_outside_code_spans("<!-- c -->\\`", True), ("\\`", False))
        self.assertEqual(
            block_scanner._scan_line_outside_code_spans(r"\``<!-- keep -->`", True),
            (r"\``<!-- keep -->`", False),
        )
        self.assertEqual(
            block_scanner._scan_line_outside_code_spans(r"\``<!-- a -->`<!-- drop -->`", True),
            (r"\``<!-- a -->``", False),
        )

    def test_block_scanner_list_indent_and_comment_close_boundaries(self) -> None:
        markdown = (
            "    ```not-a-fence-at-doc-start\n"
            "| `FR-000` | `P0` | The system MUST parse after 4-space code line. | `TEST-000` |\n\n"
            "- a | b\n"
            "--- | ---\n"
            "- 예시:\n"
            "  동일 들여쓰기 유지\n"
            "    ```md\n"
            "  | `FR-998` | `P9` | 숨김 | - |\n"
            "    ```\n"
            "prose resets list indent\n"
            "    ```not-a-list-fence\n"
            "| `FR-001` | `P0` | The system MUST pass. | `TEST-001` |\n\n"
            "<!--\n"
            "-->| `FR-002` | `P0` | The system MUST keep <!-- inline. | `TEST-002` |\n\n"
            "```a | b\n"
            "```\n"
            "--- | ---\n\n"
            "ID | Priority | Statement | Verify\n"
            "--- | --- | --- | ---\n"
            "`FR-003` | `P0` | The system MUST scan. | `TEST-003`\n"
            "| `FR-004` | `P0` | The system MUST reset optional pipe. | `TEST-004` |\n"
            "FR-999 | P9 | 적절히 | -\n"
        )
        scan = MarkdownTableScanner().scan(SourceDocument("edge.md", tuple(markdown.splitlines(keepends=True))))
        self.assertEqual(scan.structural_findings, ())
        self.assertTrue(all(row.cells[0] not in ("- a", "```a") for row in scan.rows))
        parsed = parse_srs_document(SourceDocument("edge.md", tuple(markdown.splitlines(keepends=True))))
        self.assertEqual([row.req_id for row in parsed.requirements], ["FR-000", "FR-001", "FR-002", "FR-003", "FR-004"])
        self.assertIn("<!-- inline.", parsed.requirements[2].statement)


class TestRendererEngineAdapterAndCliContracts(unittest.TestCase):
    def test_text_and_json_renderers_exact_counts_stats_and_error_path(self) -> None:
        stats = StatsAggregator().aggregate(
            [
                RequirementRow("s.md", 1, "FR-001", "FR", "P0", None, "Ubiquitous", "s", None, "T-1"),
                RequirementRow("s.md", 2, "FR-002", "FR", "P1", None, "Ubiquitous", "s", None, "T-2"),
                RequirementRow("s.md", 3, "NFR-001", "NFR", "P2", None, "Optional", "s", None, "-"),
            ]
        )
        findings = (
            Finding("s.md", 1, "error", "R001", "FR-001", "err1"),
            Finding("s.md", 2, "error", "R002", "FR-002", "err2"),
            Finding("s.md", 3, "warning", "R004", "NFR-001", "warn1"),
        )
        text_renderer = TextReportRenderer()
        fail_output = text_renderer.render_report(LintReport(exit_code=1, strict=False, stats=stats, findings=findings))
        self.assertIn("s.md:1: error: [FR-001] err1 (R001)", fail_output)
        self.assertTrue(fail_output.endswith("[FAIL] 검사 요구사항 3건 · 오류 2건 · 경고 1건"))

        warn_pass = text_renderer.render_report(LintReport(exit_code=0, strict=False, stats=stats, findings=(findings[2],)))
        self.assertTrue(warn_pass.endswith("[PASS] 검사 요구사항 3건 · 오류 0건 · 경고 1건"))
        self.assertEqual(
            text_renderer.render_stats(stats),
            "총 요구사항: 3건 (P0 비중: 33.3%)\n"
            "우선순위별 : {'P0': 1, 'P1': 1, 'P2': 1, 'OTHER': 0}\n"
            "유형별     : {'FR': 2, 'NFR': 1}\n"
            "EARS 패턴별: {'Ubiquitous': 2, 'Optional': 1}",
        )
        self.assertIsNone(text_renderer.render_error("boom", error_path="bad.md"))
        self.assertIsNone(text_renderer.render_error("boom", error_path=None))

    def test_json_renderer_ae01_pipe_envelope_and_error_path(self) -> None:
        stats = StatsAggregator().aggregate(
            [
                RequirementRow("s.md", 1, "FR-001", "FR", "P0", None, "Ubiquitous", "s", None, "T-1"),
                RequirementRow("s.md", 2, "FR-002", "FR", "P1", None, "Ubiquitous", "s", None, "T-2"),
                RequirementRow("s.md", 3, "NFR-001", "NFR", "P2", None, "Optional", "s", None, "-"),
            ]
        )
        findings = (
            Finding("s.md", 1, "error", "R001", "FR-001", "err1"),
            Finding("s.md", 2, "error", "R002", "FR-002", "err2"),
            Finding("s.md", 3, "warning", "R004", "NFR-001", "warn1"),
        )
        json_renderer = JsonReportRenderer()
        report_json = json_renderer.render_report(LintReport(exit_code=1, strict=False, stats=stats, findings=findings))
        self.assertIn('\n  "ok": false,', report_json)
        report_payload = json.loads(report_json)
        self.assertEqual(report_payload["schema_version"], 1)
        self.assertEqual(report_payload["tool"], "req-lint")
        self.assertEqual(report_payload["command"], "check")
        self.assertEqual(report_payload["verdict"], "FAIL")
        self.assertEqual(report_payload["summary"]["errors"], 2)
        self.assertEqual(report_payload["summary"]["warnings"], 1)
        self.assertEqual(report_payload["items"], report_payload["findings"])

        warn_payload = json.loads(
            json_renderer.render_report(LintReport(exit_code=0, strict=False, stats=stats, findings=(findings[2],)))
        )
        self.assertEqual(warn_payload["verdict"], "WARN")
        pass_payload = json.loads(
            json_renderer.render_report(LintReport(exit_code=0, strict=False, stats=stats, findings=()))
        )
        self.assertEqual(pass_payload["verdict"], "PASS")

        stats_json = json_renderer.render_stats(stats)
        self.assertIn('\n  "total_requirements": 3,', stats_json)
        stats_payload = json.loads(stats_json)
        self.assertEqual((stats_payload["schema_version"], stats_payload["tool"], stats_payload["verdict"]), (1, "req-lint", "PASS"))

        with_path_raw = json_renderer.render_error("boom", error_path="bad.md")
        without_path_raw = json_renderer.render_error("boom", error_path=None)
        assert with_path_raw is not None and without_path_raw is not None
        self.assertIn('\n  "error_path": "bad.md"', with_path_raw)
        with_path_payload = json.loads(with_path_raw)
        self.assertEqual(with_path_payload["verdict"], "FAIL")
        self.assertEqual(with_path_payload["command"], "error")
        self.assertEqual(with_path_payload["error"]["code"], "INPUT_ERROR")
        self.assertEqual(with_path_payload["error"]["message"], "boom")
        self.assertEqual(with_path_payload["error"]["target"], "bad.md")
        self.assertEqual(with_path_payload["items"], [{"message": "boom", "path": "bad.md"}])
        self.assertEqual(json.loads(without_path_raw)["items"], [{"message": "boom"}])
        self.assertNotIn("error_path", json.loads(without_path_raw))

    def test_engine_and_facade_rtm_label_propagation(self) -> None:
        srs = [RequirementRow("srs.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", "항상 검증해야 한다.", "G-001", "TEST-001")]
        engine_named = LintEngine().evaluate_findings(srs, {"G-001"}, rtm_rows=[], rtm_label="custom/rtm.md")
        self.assertTrue(any("custom/rtm.md" in f.message for f in engine_named if f.code == "R008"))
        engine_default = LintEngine().evaluate_findings(srs, {"G-001"}, rtm_rows=[], rtm_label=None)
        self.assertTrue(any("<rtm>" in f.message for f in engine_default if f.code == "R008"))

        lint_named = lint_requirements(srs, {"G-001"}, rtm_rows=[], rtm_path=Path("my_rtm.md"))
        self.assertTrue(any("my_rtm.md" in f.message for f in lint_named if f.code == "R008"))
        lint_default = lint_requirements(srs, {"G-001"}, rtm_rows=[], rtm_path=None)
        self.assertTrue(any("<rtm>" in f.message for f in lint_default if f.code == "R008"))

        trace_named = check_traceability(srs, {"G-001"}, [], rtm_path=Path("trace.md"))
        self.assertTrue(any("trace.md" in f.message for f in trace_named))
        trace_default = check_traceability(srs, {"G-001"}, [], rtm_path=None)
        self.assertTrue(any("<rtm>" in f.message for f in trace_default))

    def test_goal_rules_empty_defined_goals_and_orphan_fallback_line(self) -> None:
        goal_rule = RequirementGoalRefRule()
        dash_row = RequirementRow(
            "srs.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", "시스템은 항상 입력을 반드시 검증해야 한다.", "-", "TEST-001"
        )
        empty_row = RequirementRow(
            "srs.md", 4, "FR-002", "FR", "P0", None, "Ubiquitous", "시스템은 항상 입력을 반드시 검증해야 한다.", "", "TEST-002"
        )
        comma_row = RequirementRow(
            "srs.md", 5, "FR-003", "FR", "P0", None, "Ubiquitous", "시스템은 항상 입력을 반드시 검증해야 한다.", ",", "TEST-003"
        )
        explicit_goal_row = RequirementRow(
            "srs.md", 6, "FR-004", "FR", "P0", None, "Ubiquitous", "시스템은 항상 입력을 반드시 검증해야 한다.", "G-001", "TEST-004"
        )
        empty_goals: frozenset[str] = frozenset()

        for ignored_row in (dash_row, empty_row, comma_row):
            self.assertEqual(goal_rule.evaluate(ignored_row, RowRuleContext(ignored_row.statement, empty_goals)), [])
        self.assertEqual(LintEngine().evaluate_findings([dash_row, empty_row, comma_row], empty_goals), [])

        missing_table_findings = goal_rule.evaluate(
            explicit_goal_row, RowRuleContext(explicit_goal_row.statement, empty_goals)
        )
        self.assertEqual(len(missing_table_findings), 1)
        self.assertEqual((missing_table_findings[0].code, missing_table_findings[0].severity), ("R008", "warning"))

        orphan_default = OrphanGoalRule().evaluate_document([], frozenset({"G-001"}), (), None)
        self.assertEqual(len(orphan_default), 1)
        self.assertEqual((orphan_default[0].source_path, orphan_default[0].line), ("<srs>", 1))
        self.assertEqual((orphan_default[0].code, orphan_default[0].severity, orphan_default[0].req_id), ("R008", "warning", "G-001"))

        orphan_with_source = OrphanGoalRule().evaluate_document([dash_row], frozenset({"G-001"}), (), None)
        self.assertEqual(len(orphan_with_source), 1)
        self.assertEqual((orphan_with_source[0].source_path, orphan_with_source[0].line), ("srs.md", 1))

    def test_silence_broken_stdout_redirects_live_broken_pipe_fd_to_devnull(self) -> None:
        pipe_read_descriptor, pipe_write_descriptor = os.pipe()
        os.close(pipe_read_descriptor)
        broken_stream = os.fdopen(pipe_write_descriptor, "w", encoding="utf-8")
        saved_stdout = sys.stdout
        try:
            sys.stdout = broken_stream
            signals._silence_broken_stdout()
            broken_stream.write("silenced payload after os.dup2 to os.devnull\n")
            broken_stream.flush()
        finally:
            sys.stdout = saved_stdout
            broken_stream.close()

    def test_req_lint_facade_standalone_bootstrap_inserts_repo_root(self) -> None:
        resolved_repo_root = REPO_ROOT.resolve()
        saved_sys_path = list(sys.path)
        saved_reqlint_modules = {
            module_name: module_object
            for module_name, module_object in sys.modules.items()
            if module_name == "reqlint" or module_name.startswith("reqlint.")
        }
        bootstrap_name = "req_lint_standalone_bootstrap_test"
        try:
            filtered_path = [
                entry for entry in saved_sys_path if Path(entry or ".").resolve() != resolved_repo_root
            ]
            sys.path[:] = [tempfile.gettempdir(), *filtered_path]
            for module_name in list(saved_reqlint_modules):
                sys.modules.pop(module_name, None)

            spec = importlib.util.spec_from_file_location(bootstrap_name, SCRIPT_PATH)
            assert spec is not None and spec.loader is not None
            loaded_module = importlib.util.module_from_spec(spec)
            sys.modules[bootstrap_name] = loaded_module
            spec.loader.exec_module(loaded_module)

            self.assertEqual(sys.path[0], str(resolved_repo_root))
            self.assertEqual(loaded_module.__version__, FACADE.__version__)
        finally:
            sys.modules.pop(bootstrap_name, None)
            for module_name in list(sys.modules):
                if module_name == "reqlint" or module_name.startswith("reqlint."):
                    sys.modules.pop(module_name, None)
            sys.modules.update(saved_reqlint_modules)
            sys.path[:] = saved_sys_path

    def test_collect_markdown_files_facade_and_canonical_sort_order(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            a_real = root / "a_real.md"
            b_file = root / "b_file.md"
            a_real.write_text("# a\n", encoding="utf-8")
            b_file.write_text("# b\n", encoding="utf-8")
            z_link = root / "z_link.md"
            z_link.symlink_to(a_real)

            collected = collect_markdown_files([str(b_file), str(z_link)])
            self.assertEqual(collected, [z_link, b_file])
            self.assertEqual(FACADE.collect_markdown_files([str(b_file), str(z_link)]), [z_link, b_file])

    def _collect_subparsers(self, parser: object) -> list[object]:
        subparsers: list[object] = []
        for action in getattr(parser, "_actions", ()):
            choices = getattr(action, "choices", None)
            if isinstance(choices, dict):
                subparsers.extend(choices.values())
        return subparsers

    def test_cli_exit_code_contract_and_py314_force_color_suppression(self) -> None:
        self.assertEqual(int(signals.ExitCode.OK), 0)
        self.assertEqual(int(signals.ExitCode.LINT_FAILURE), 1)
        self.assertEqual(int(signals.ExitCode.USAGE_OR_IO_ERROR), 2)
        self.assertEqual(int(signals.ExitCode.INTERRUPTED), 130)
        self.assertEqual(int(signals.ExitCode.BROKEN_PIPE), 141)

        saved_stdout = sys.stdout
        try:
            sys.stdout = None  # type: ignore[assignment]
            signals._silence_broken_stdout()
        finally:
            sys.stdout = saved_stdout

        saved_env = {key: os.environ.get(key) for key in ("FORCE_COLOR", "NO_COLOR")}
        try:
            os.environ["FORCE_COLOR"] = "1"
            os.environ.pop("NO_COLOR", None)
            parser = build_parser()
            self.assertNotIn("\x1b", parser.format_help())
            for subparser in self._collect_subparsers(parser):
                self.assertNotIn("\x1b", subparser.format_help())  # type: ignore[attr-defined]
        finally:
            for key, value in saved_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        saved_version = app.sys.version_info
        try:
            app.sys.version_info = (3, 13, 9, "final", 0)  # type: ignore[assignment]
            self.assertEqual(app._parser_color_kwargs(), {})
            app.sys.version_info = (3, 14)  # type: ignore[assignment]
            self.assertEqual(app._parser_color_kwargs(), {"color": False})
        finally:
            app.sys.version_info = saved_version  # type: ignore[assignment]


if __name__ == "__main__":
    unittest.main()

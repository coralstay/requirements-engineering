# ---
# title: test_advanced_quality
# description: 적대적 엣지케이스 31건 회귀(EC-01~EC-31) 및 Round 2 아키텍처·보안·파사드·불변성 회귀 스위트
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기본 단위·PBT 테스트만으로는 ReDoS 역추적, 빈 `--require-trace` 우회, RTM 드리프트, FIFO 무한 대기,
#   미닫힘 코드 펜스·HTML 주석, 선행 파이프 끝 이스케이프(`\|`) 누락, 헤더 하이재킹, 다중 홉 중간 `.bak` 심링크 우회,
#   Ports & Adapters 우회, RTM·Goal 행 제어문자 우회, 파사드 생성자 비호환 및 frozen 딕셔너리 변이를 차단하지 못한다.
#   OWASP ReDoS, CommonMark 0.31.2, GFM §4.10, MITRE CWE-59/CWE-367, ISO/IEC/IEEE 29119-4:2021(BVA),
#   *만들면서 배우는 클린아키텍처*(DIP), *리팩터링 2판*, *유닛 테스팅 단위 테스트*(Khorikov),
#   *테스트 주도 개발*(Kent Beck), *레거시코드활용전략*(Michael Feathers)에 근거해 적대적 경계·아키텍처 회귀 스위트를 고정한다.
# [동작] `TestAdversarialEdgeCases`(EC-01~EC-31, R1)와 `TestRound2ArchitectureRegressions`(MemFS DI, dangling `.bak`
#   심링크 RTM 차단, `create_renderer` 미지원 형식 거부, RTM·SRS Goal 행 R009 제어문자 검출, `Finding` 레거시 생성자,
#   `_check_traceability` vs `LintEngine` 드리프트 동치, 단일 코드 문서 규칙, `MappingProxyType` 불변성)를 실행한다.
# [확인] `/usr/bin/python3 -B -m unittest`, `python3 -B -m unittest`, `pytest -p no:cacheprovider`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 전수 통과.
# [한계] 변이·상태기계·변성·차등·조합·장애주입·동시성·적합성 함수 스위트는 임포트 결합도 상한 준수를 위해
#   `tests/test_mutation_and_stateful.py`, `tests/test_metamorphic_differential_pairwise.py`,
#   `tests/test_fault_and_concurrency.py`, `tests/test_architectural_fitness.py`로 분리했다.

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from collections.abc import Iterable, Sequence
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._cli_test_helpers import REPO_ROOT, load_facade_module, run_app, run_cli

FACADE = load_facade_module()

from reqlint import (
    CliApplication,
    ColumnSchemaResolver,
    GoalDefinition,
    LintEngine,
    LintReport,
    MarkdownTableScanner,
    RequirementRow,
    RequirementStats,
    SafeLocalFileSystem,
    SourceDocument,
    SrsDocumentParser,
    StatsAggregator,
    TraceRow,
    classify_ears,
    create_renderer,
    find_weasel_words,
    has_compound_obligation,
    has_modal_verb,
    has_quantitative_metric,
    lint_requirements,
    strip_inline_emphasis_and_code,
)
from reqlint.ports import QuarantinedBackupError
from reqlint.rules import DuplicateGoalIdRule, OrphanGoalRule


class _InMemoryWorkspacePort:
    """OS 파일시스템 호출 0회로 `FileDiscoveryPort`와 `DocumentReaderPort` 계약을 검증하는 인메모리 테스트 더블."""

    def __init__(self, files: dict[str, str]) -> None:
        self._files = dict(files)

    def collect_markdown_files(
        self,
        raw_paths: Iterable[str],
        exclude_paths: Iterable[Path] | None = None,
    ) -> list[Path]:
        excluded = {str(path) for path in (exclude_paths or ())}
        collected: list[Path] = []
        for raw_path in raw_paths:
            if raw_path not in self._files:
                raise FileNotFoundError(f"경로를 찾을 수 없습니다: {raw_path}")
            if raw_path not in excluded:
                collected.append(Path(raw_path))
        return collected

    def validate_trace_target(
        self,
        raw_rtm_path: str,
        raw_input_paths: Sequence[str],
    ) -> Path:
        if raw_rtm_path not in self._files:
            raise FileNotFoundError(f"RTM 파일을 찾을 수 없습니다: {raw_rtm_path}")
        if raw_rtm_path in raw_input_paths:
            raise ValueError(f"SRS 입력과 --require-trace RTM 파일이 동일합니다: {raw_rtm_path}")
        return Path(raw_rtm_path)

    def read_document(self, path: Path) -> SourceDocument:
        key = str(path)
        if key not in self._files:
            raise FileNotFoundError(f"파일을 찾을 수 없습니다: {key}")
        return SourceDocument(source_path=key, lines=tuple(self._files[key].splitlines(keepends=True)))


class _SpyRenderer:
    """`CliApplication(renderer_factory=...)` 주입 훅 동작을 검증하는 스파이 렌더러."""

    def __init__(self) -> None:
        self.rendered_reports: list[LintReport] = []

    def render_report(self, report: LintReport) -> str:
        self.rendered_reports.append(report)
        return "SPY_RENDERED_OK"

    def render_stats(self, stats: RequirementStats) -> str:
        return f"SPY_STATS:{stats.total_requirements}"

    def render_error(self, message: str, error_path: str | None = None) -> str | None:
        del message, error_path
        return None


class TestAdversarialEdgeCases(unittest.TestCase):
    def test_ec01_ec07_redos_linear_time_budget(self) -> None:
        payloads = [
            "MUST " * 500 + "and " * 2000 + "end",
            "해야 하며 " * 3000 + "끝",
            "If " * 3000 + "system",
            "The " * 3000 + "system",
            "만약 " * 3000 + "조건",
        ]
        for payload in payloads:
            started = time.process_time()
            _ = has_compound_obligation(payload)
            _ = FACADE.COMPOUND_EN_RE.search(payload)
            _ = FACADE.COMPOUND_KO_RE.search(payload)
            _ = classify_ears(payload)
            elapsed_ms = (time.process_time() - started) * 1000.0
            self.assertLess(elapsed_ms, 50.0, msg=f"ReDoS CPU budget exceeded: {elapsed_ms:.1f}ms")

        adversarial_backticks = " ".join("`" * ((token_index % 7) + 1) for token_index in range(3000)) + " <!-- literal\n"
        started = time.process_time()
        _ = MarkdownTableScanner().scan(SourceDocument("backticks.md", (adversarial_backticks,)))
        scan_elapsed_ms = (time.process_time() - started) * 1000.0
        self.assertLess(scan_elapsed_ms, 50.0, msg=f"HTML/backtick scanner CPU budget exceeded: {scan_elapsed_ms:.1f}ms")

    def test_ec02_empty_require_trace_blocked_exit_2(self) -> None:
        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        exit_code, _, stderr_text = run_cli("check", str(srs_path), "--require-trace", "", "--strict")
        self.assertEqual(exit_code, 2)
        self.assertIn("--require-trace", stderr_text)

    def test_ec03_rtm_drift_priority_goal_and_verify_detected(self) -> None:
        srs_markdown = (
            "| Goal ID | 상위 목표 |\n"
            "| --- | --- |\n"
            "| `G-001` | 목표 1 |\n"
            "| `G-002` | 목표 2 |\n\n"
            "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
            "| `FR-002` | `P1` | 시스템은 항상 로그를 반드시 기록해야 한다. | `G-002` | `TEST-002` |\n"
        )
        rtm_markdown = (
            "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P2` | `G-002` | `TEST-999` |\n"
            "| `FR-002` | `P1` | `G-002` | `TEST-002` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "srs.md"
            rtm_path = Path(temp_dir) / "rtm.md"
            srs_path.write_text(srs_markdown, encoding="utf-8")
            rtm_path.write_text(rtm_markdown, encoding="utf-8")
            exit_code, stdout_text, _ = run_cli("check", str(srs_path), "--require-trace", str(rtm_path), "--format", "json")
            self.assertEqual(exit_code, 1)
            findings = json.loads(stdout_text)["findings"]
            drift_messages = [item["message"] for item in findings if item["code"] == "R008" and item["req_id"] == "FR-001"]
            self.assertTrue(any("우선순위" in message for message in drift_messages))
            self.assertTrue(any("상위 목표" in message for message in drift_messages))
            self.assertTrue(any("검증 오라클" in message for message in drift_messages))

    def test_ec04_fifo_and_device_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "pipe.md"
            os.mkfifo(str(fifo_path))
            started = time.perf_counter()
            exit_code, _, stderr_text = run_cli("check", str(fifo_path))
            elapsed = time.perf_counter() - started
            self.assertEqual(exit_code, 2)
            self.assertLess(elapsed, 1.0)
            self.assertIn("특수 파일", stderr_text)

        if Path("/dev/zero").exists():
            device_exit_code, _, _ = run_cli("check", "/dev/zero")
            self.assertEqual(device_exit_code, 2)

    def test_ec05_unclosed_code_fence_emits_r009_and_fails_strict(self) -> None:
        markdown_text = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n\n"
            "````markdown\n"
            "```\n"
            "| `FR-002` | `P9` | 적절히 빠르게 동작한다 | - |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "unclosed.md"
            srs_path.write_text(markdown_text, encoding="utf-8")
            default_exit_code, default_stdout, _ = run_cli("check", str(srs_path))
            strict_exit_code, strict_stdout, _ = run_cli("check", str(srs_path), "--strict")
            self.assertEqual(default_exit_code, 0)
            self.assertIn("(R009)", default_stdout)
            self.assertEqual(strict_exit_code, 1)
            self.assertIn("닫히지 않은 코드 펜스", strict_stdout)

    def test_ec06_cyclic_symlink_rejected_cleanly_on_py39_and_py314(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            link_a = root / "a.md"
            link_b = root / "b.md"
            link_a.symlink_to(link_b)
            link_b.symlink_to(link_a)
            returncode, stdout_text, stderr_text = run_cli("check", str(link_a))
            self.assertEqual(returncode, 2)
            self.assertEqual(stdout_text, "")
            self.assertIn("심볼릭 링크 순환", stderr_text)
            self.assertNotIn("Traceback", stderr_text)

            srs_path = root / "srs.md"
            srs_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n",
                encoding="utf-8",
            )
            rtm_code, rtm_stdout, rtm_stderr = run_cli("check", str(srs_path), "--require-trace", str(link_a))
            self.assertEqual(rtm_code, 2)
            self.assertEqual(rtm_stdout, "")
            self.assertIn("심볼릭 링크 순환", rtm_stderr)
            self.assertNotIn("Traceback", rtm_stderr)

    def test_ec08_permission_denied_subdir_propagates_exit_2(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores chmod 000")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "ok.md").write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-001` |\n",
                encoding="utf-8",
            )
            locked_dir = root / "locked"
            locked_dir.mkdir()
            (locked_dir / "bad.md").write_text("| `FR-002` | `P9` | 적절히 | - |\n", encoding="utf-8")
            os.chmod(str(locked_dir), 0o000)
            try:
                returncode, _, stderr_text = run_cli("check", str(root))
                self.assertEqual(returncode, 2)
                self.assertIn("locked", stderr_text)
            finally:
                os.chmod(str(locked_dir), 0o700)

    def test_ec09_header_hijacking_prevented(self) -> None:
        markdown_text = (
            "| Goal ID | Goal Summary |\n"
            "| --- | --- |\n"
            "| `G-001` | Core integrity |\n\n"
            "| ID | Priority | Requirement Type | Requirement Statement | Goal Summary | Goal ID | Verification Status | Verification |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | Security | The system MUST validate signatures. | Summary text | `G-001` | Passed | `TEST-001` |\n"
        )
        source_document = SourceDocument(source_path="hijack.md", lines=tuple(markdown_text.splitlines(keepends=True)))
        parsed = SrsDocumentParser().parse(source_document)
        self.assertEqual(len(parsed.requirements), 1)
        row = parsed.requirements[0]
        self.assertEqual(row.statement, "The system MUST validate signatures.")
        self.assertEqual(row.goal_id, "G-001")
        self.assertEqual(row.verify_ref, "TEST-001")
        self.assertEqual(LintEngine().evaluate_findings(parsed.requirements, parsed.defined_goals), [])

        resolver = ColumnSchemaResolver()
        stmt_schema = resolver.resolve(["ID", "Priority", "Requirement Type", "Requirement"])
        self.assertEqual(stmt_schema.column_map.get("statement"), 3)
        self.assertIsNone(resolver.resolve(["ID", "Priority", "Requirement Type", "Notes"]).column_map.get("statement"))
        goal_schema = resolver.resolve(["ID", "Priority", "Statement", "Goal Summary", "Goal Ref"])
        self.assertEqual(goal_schema.column_map.get("goal"), 4)
        self.assertIsNone(resolver.resolve(["ID", "Priority", "Statement", "Goal Summary"]).column_map.get("goal"))
        self.assertIsNone(resolver.resolve(["ID", "Priority", "Statement", "Verification Status"]).column_map.get("verify"))

    def test_ec10_commonmark_blocks_and_gfm_outer_pipe_optional(self) -> None:
        markdown_text = (
            "    | `FR-999` | `P9` | 4공백 들여쓰기 코드 블록 | - |\n\n"
            "- 예시 1(2공백 중첩 펜스):\n"
            "  ```md\n"
            "  | `FR-998` | `P9` | 2공백 리스트 중첩 펜스 | - |\n"
            "  ```\n\n"
            "- 예시 2(4공백 리스트 중첩 펜스 + 2공백 본문):\n"
            "    ```md\n"
            "  | `FR-995` | `P9` | 4공백 리스트 펜스 내 2공백 행 | - |\n"
            "    ```\n\n"
            "- 예시 3(6공백은 들여쓰기 코드 블록으로 펜스 미오픈):\n"
            "      ```md\n"
            "\t```md\n"
            "<!-- | `FR-997` | `P9` | 한 줄 주석 | - | -->\n"
            "<!--\n"
            "| `FR-996` | `P9` | 여러 줄 주석 | - |\n"
            "-->\n"
            "FR-994 | P9 | 구분선 없는 파이프 산문은 무시되어야 함 | -\n\n"
            "ID | Priority | Requirement Statement | Verify\n"
            "--- | --- | --- | ---\n"
            "`FR-001` | `P0` | The system MUST validate UTF-8 payloads. | `TEST-001`\n"
            "`FR-002` | `P1` | The system MUST log audit events. | `TEST-002`\n\n"
            "FR-993 | P9 | 표 종료 후 파이프 산문도 무시되어야 함 | -\n"
        )
        source_document = SourceDocument(source_path="cm.md", lines=tuple(markdown_text.splitlines(keepends=True)))
        parsed = SrsDocumentParser().parse(source_document)
        self.assertEqual([row.req_id for row in parsed.requirements], ["FR-001", "FR-002"])
        self.assertEqual(parsed.structural_findings, ())

        unclosed_list_fence = (
            "| ID | Priority | Requirement Statement | Verify |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | The system MUST validate UTF-8 payloads. | `TEST-001` |\n\n"
            "- 미닫힘 리스트 펜스:\n"
            "    ```md\n"
            "  | `FR-992` | `P9` | 미닫힘 내부 행 | - |\n"
        )
        parsed_unclosed = SrsDocumentParser().parse(
            SourceDocument(source_path="unclosed_list.md", lines=tuple(unclosed_list_fence.splitlines(keepends=True)))
        )
        self.assertEqual([row.req_id for row in parsed_unclosed.requirements], ["FR-001"])
        self.assertTrue(any(finding.code == "R009" and finding.line == 6 for finding in parsed_unclosed.structural_findings))

    def test_ec11_ec16_weasel_words_false_positives_ssot_and_control_chars(self) -> None:
        self.assertEqual(find_weasel_words("만약 부적절한 입력이 수신되면 시스템은 거부해야 한다."), [])
        self.assertEqual(find_weasel_words("메모리가 불충분한 경우 시스템은 요청을 거부해야 한다."), [])
        self.assertEqual(find_weasel_words("The system MUST adopt a fail-fast strategy."), [])
        self.assertEqual(find_weasel_words("시스템은 항상 `fast` 플래그를 50ms 이내에 파싱해야 한다."), [])

        for banned in ("tbd", "todo", "FIXME", "효율적으로", "최소한의", "robust", "기타 항목", "추후 결정", "if possible"):
            self.assertTrue(find_weasel_words(f"시스템은 항상 {banned} 처리해야 한다."), msg=f"missed {banned}")

        for hidden in ("적\x00절히", "적\u200b절히", "적\ufeff절히", "적\u202e절히"):
            self.assertTrue(find_weasel_words(f"시스템은 항상 {hidden} 처리해야 한다."), msg=f"bypassed {hidden!r}")

    def test_ec12_rfc2119_modal_verb_boundaries(self) -> None:
        self.assertTrue(has_modal_verb("시스템은 항상 비밀키가 노출되어서는 안 된다."))
        self.assertTrue(has_modal_verb("시스템은 항상 메모리 누수가 있어서는 안 된다."))
        self.assertTrue(has_modal_verb("시스템은 항상 평문 저장을 금지한다."))
        self.assertTrue(has_modal_verb("시스템은 항상 재시도 무제한을 권장하지 않는다."))
        self.assertTrue(has_modal_verb("The system is NOT RECOMMENDED to cache raw passwords."))

        self.assertFalse(has_modal_verb("The report covers MAY 2026 metrics."))
        self.assertFalse(has_modal_verb("시스템은 `MUST` 토큰을 파싱한다."))
        self.assertFalse(has_modal_verb("시스템은 반드시 응답한다."))

    def test_ec13_r005_nfr_non_metric_tokens_and_unmeasurable(self) -> None:
        for false_metric in ("UTF-8", "HTTP/2", "ISO 25010", "SHA-256", "RFC 2119", "v2", "TLS 1.3"):
            self.assertFalse(
                has_quantitative_metric(f"시스템은 항상 {false_metric} 입력을 낮은 지연으로 반드시 처리해야 한다."),
                msg=f"false R005 pass for {false_metric}",
            )
        for non_quantitative in (
            "The system MUST support Python 3.9 standard library only.",
            "The system MUST comply with IEC 61508 safety rules.",
            "The system MUST support 2 hosts cleanly.",
            "The system MUST render 4 minimal badges.",
            "The system MUST configure 3 s3_buckets reliably.",
        ):
            self.assertFalse(has_quantitative_metric(non_quantitative), msg=f"R005 bypass: {non_quantitative}")
        for valid_quantitative in (
            "The system MUST log an unmeasurable justification.",
            "시스템은 항상 50ms 이내로 응답해야 한다.",
            "시스템은 항상 50ms로 응답해야 한다.",
            "The system MUST respond in 5s.",
            "The system MUST finish in 2h.",
            "The system MUST finish in 3 min.",
            "The system MUST achieve 99.9% availability.",
            "The system MUST keep latency <= 100.",
        ):
            self.assertTrue(has_quantitative_metric(valid_quantitative), msg=f"false R005 fail: {valid_quantitative}")

    def test_ec14_ec26_goals_forward_trace_duplicates_missing_table_and_multi_goal(self) -> None:
        markdown_text = (
            "| Goal ID | 상위 목표 |\n"
            "| --- | --- |\n"
            "| `G-001` | 목표 1 |\n"
            "| `G-001` | 중복 목표 |\n"
            "| `G-002` | 목표 2 |\n"
            "| `G-003` | 고아 목표 |\n\n"
            "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001`, `G-002` | `TEST-001` |\n"
        )
        source_document = SourceDocument(source_path="goals.md", lines=tuple(markdown_text.splitlines(keepends=True)))
        parsed = SrsDocumentParser().parse(source_document)
        findings = LintEngine().evaluate_findings(
            parsed.requirements,
            parsed.defined_goals,
            goal_definitions=parsed.goal_definitions,
        )
        self.assertTrue(any(finding.code == "R000" and finding.req_id == "G-001" for finding in findings))
        self.assertTrue(
            any(finding.code == "R008" and finding.req_id == "G-003" and finding.severity == "warning" for finding in findings)
        )
        self.assertFalse(any(finding.req_id == "FR-001" for finding in findings))

        missing_goal_table_markdown = (
            "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-999` | `TEST-001` |\n"
        )
        missing_goal_document = SourceDocument(
            source_path="nogoal.md", lines=tuple(missing_goal_table_markdown.splitlines(keepends=True))
        )
        parsed_missing_goal = SrsDocumentParser().parse(missing_goal_document)
        missing_goal_findings = LintEngine().evaluate_findings(
            parsed_missing_goal.requirements, parsed_missing_goal.defined_goals
        )
        self.assertTrue(
            any(finding.code == "R008" and finding.severity == "warning" for finding in missing_goal_findings)
        )

    def test_ec15_mixed_encoding_reports_filename_and_structured_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            bad_path = Path(temp_dir) / "cp949_broken.md"
            bad_path.write_bytes("한글 깨짐".encode("cp949"))
            exit_code, stdout_text, stderr_text = run_cli("check", str(bad_path), "--format", "json")
            self.assertEqual(exit_code, 2)
            self.assertIn("cp949_broken.md", stderr_text)
            payload = json.loads(stdout_text)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["verdict"], "FAIL")
            self.assertEqual(payload["command"], "error")
            self.assertIn("cp949_broken.md", payload["error"]["message"])
            self.assertEqual(payload["error_path"], str(bad_path))

    def test_ec17_non_ascii_digits_rejected(self) -> None:
        markdown_text = (
            "| Goal ID | 상위 목표 |\n| --- | --- |\n| `G-\u0660\u0660\u0661` | 비-ASCII 목표 |\n\n"
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
            "| `FR-\uff10\uff10\uff11` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-001` |\n"
        )
        source_document = SourceDocument(source_path="nonascii.md", lines=tuple(markdown_text.splitlines(keepends=True)))
        parsed = SrsDocumentParser().parse(source_document)
        self.assertEqual(parsed.requirements, ())
        self.assertEqual(parsed.goal_definitions, ())

    def test_ec18_multi_file_order_commutativity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            file_a = Path(temp_dir) / "a.md"
            file_b = Path(temp_dir) / "b.md"
            body = (
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n"
            )
            file_a.write_text(body, encoding="utf-8")
            file_b.write_text(body, encoding="utf-8")
            result_ab = run_cli("check", str(file_a), str(file_b), "--format", "json")
            result_ba = run_cli("check", str(file_b), str(file_a), "--format", "json")
            self.assertEqual(result_ab, result_ba)

    def test_ec19_duplicate_rtm_flag_same_file_and_validation_order(self) -> None:
        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        rtm_path = REPO_ROOT / "templates" / "rtm-traceability-template.md"
        duplicate_exit_code, _, duplicate_stderr = run_cli(
            "check", str(srs_path), "--require-trace", str(rtm_path), "--require-trace", str(rtm_path)
        )
        self.assertEqual(duplicate_exit_code, 2)
        self.assertIn("한 번만", duplicate_stderr)

        same_file_exit_code, _, same_file_stderr = run_cli("check", str(rtm_path), "--require-trace", str(rtm_path))
        self.assertEqual(same_file_exit_code, 2)
        self.assertIn("동일", same_file_stderr)

        with tempfile.TemporaryDirectory() as temp_dir:
            empty_path = Path(temp_dir) / "empty.md"
            empty_path.write_text("# empty\n", encoding="utf-8")
            order_exit_code, _, order_stderr = run_cli(
                "check", str(empty_path), "--require-trace", str(Path(temp_dir) / "missing.md")
            )
            self.assertEqual(order_exit_code, 2)
            self.assertIn("RTM 파일을 찾을 수 없습니다", order_stderr)

    def test_ec21_wa06_ears_je_ttae_optional_complex_mismatch_and_unstructured(self) -> None:
        self.assertEqual(classify_ears("시스템은 항상 입력을 제때 반드시 검증해야 한다."), "Ubiquitous")
        self.assertEqual(
            classify_ears("Where JSON flag is enabled, when input arrives the system SHALL output JSON."),
            "Complex",
        )
        self.assertEqual(classify_ears("시스템은 응답을 반환한다."), "Unstructured")

        row = RequirementRow(
            file="mismatch.md",
            line=3,
            req_id="FR-001",
            kind="FR",
            priority="P0",
            declared_ears="Ubiquitous",
            inferred_ears=classify_ears("요청이 입력될 때 시스템은 응답해야 한다."),
            statement="요청이 입력될 때 시스템은 응답해야 한다.",
            goal_id=None,
            verify_ref="TEST-001",
        )
        findings = lint_requirements([row], set())
        self.assertTrue(any(finding.code == "R006" and "일치하지 않습니다" in finding.message for finding in findings))

    def test_ec22_compound_obligation_extensions(self) -> None:
        for statement in (
            "시스템은 저장하여야 하며 전송하여야 한다.",
            "시스템은 유출해서는 안 되며 복제되어서는 안 된다.",
            "The system MUST log AND MUST alert.",
            "The system SHOULD cache and SHOULD invalidate.",
        ):
            self.assertTrue(has_compound_obligation(statement), msg=f"missed compound: {statement}")

    def test_ec23_ec25_ec27_wa06_table_boundaries_and_markup(self) -> None:
        self.assertEqual(strip_inline_emphasis_and_code("****"), "")
        self.assertEqual(strip_inline_emphasis_and_code("``"), "")
        self.assertEqual(strip_inline_emphasis_and_code("[FR-001](#fr-001)"), "FR-001")
        self.assertEqual(strip_inline_emphasis_and_code("*P0*"), "P0")
        self.assertEqual(strip_inline_emphasis_and_code("``FR-001``"), "FR-001")

        markdown_text = (
            "## 변경 이력\n"
            "| 대상 | 날짜 | 변경 내용 |\n"
            "| --- | --- | --- |\n"
            "| `FR-001` | 2026-12-12 | 오타 수정 |\n\n"
            "## 요구사항\n"
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n"
            "| --- | --- | --- | --- |\n"
            "| [FR-001](#fr-001) | *P0* | 시스템은 항상 `a|b`를 반드시 검증해야 한다. | `TEST-001` |\n"
        )
        source_document = SourceDocument(source_path="table.md", lines=tuple(markdown_text.splitlines(keepends=True)))
        parsed = SrsDocumentParser().parse(source_document)
        self.assertEqual(len(parsed.requirements), 1)
        self.assertEqual(parsed.requirements[0].req_id, "FR-001")
        self.assertEqual(parsed.requirements[0].priority, "P0")
        self.assertTrue(
            any(finding.code == "R009" and "열 개수" in finding.message for finding in parsed.structural_findings)
        )

    def test_ec24_uppercase_md_and_excluded_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            uppercase_srs_path = root / "SRS.MD"
            uppercase_srs_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n",
                encoding="utf-8",
            )
            for excluded_name in (".venv", "node_modules"):
                excluded_dir = root / excluded_name
                excluded_dir.mkdir()
                (excluded_dir / "ignored.md").write_text("| `FR-999` | `P9` | 적절히 | - |\n", encoding="utf-8")

            exit_code, stdout_text, _ = run_cli("check", str(root), "--strict", "--format", "json")
            self.assertEqual(exit_code, 0, msg=stdout_text)
            self.assertEqual(json.loads(stdout_text)["stats"]["total_requirements"], 1)

    def test_ec28_ec29_ec30_cli_dom_allow_empty_version_format_stdin_and_no_ansi(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            empty_path = Path(temp_dir) / "empty.md"
            empty_path.write_text("# empty\n", encoding="utf-8")
            empty_exit_code, empty_stdout, empty_stderr = run_cli("check", str(empty_path))
            self.assertEqual(empty_exit_code, 2)
            self.assertEqual(empty_stdout, "")
            self.assertIn("DOM-*", empty_stderr)

            empty_stats_code, empty_stats_stdout, empty_stats_stderr = run_cli("stats", str(empty_path))
            self.assertEqual(empty_stats_code, 2)
            self.assertEqual(empty_stats_stdout, "")
            self.assertIn("0건", empty_stats_stderr)

            allow_empty_exit_code, allow_empty_stdout, _ = run_cli(
                "stats", str(empty_path), "--allow-empty", "--format", "json"
            )
            self.assertEqual(allow_empty_exit_code, 0)
            self.assertEqual(json.loads(allow_empty_stdout)["total_requirements"], 0)

        version_exit_code, version_stdout, version_stderr = run_cli("--version")
        self.assertEqual(version_exit_code, 0)
        self.assertIn("req-lint", version_stdout)
        self.assertEqual(version_stderr, "")

        srs_path = REPO_ROOT / "templates" / "srs-ears-template.md"
        prefix_format_exit_code, prefix_format_stdout, _ = run_cli("--format", "json", "check", str(srs_path))
        self.assertEqual(prefix_format_exit_code, 0)
        self.assertTrue(json.loads(prefix_format_stdout)["ok"])

        stdin_markdown = (
            "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 입력을 반드시 검증해야 한다. | `TEST-001` |\n"
        )
        stdin_exit_code, stdin_stdout, stdin_stderr = run_cli("check", "-", "--strict", stdin_text=stdin_markdown)
        self.assertEqual(stdin_exit_code, 0, msg=stdin_stdout)
        self.assertNotIn("\x1b", stdin_stdout + stdin_stderr)

    def test_r1_html_comment_inline_code_span_and_unclosed_r009(self) -> None:
        inline_markdown = (
            "| ID | Priority | Requirement Statement | Verify |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | The system MUST validate input. | `TEST-001` |\n"
            "| `FR-002` | `P0` | The system MUST escape `<!--` and `-->` and `` `<!--` `` markers. | `TEST-002` |\n"
            "| `FR-003` | `P9` | 적절히 빠르게 처리한다 | - |\n"
            r"| `FR-004` | `P0` | The system MUST strip \`<!-- hidden -->` comments. | `TEST-004` |"
            "\n"
            r"| `FR-005` | `P0` | The system MUST keep \\`<!-- kept -->` intact. | `TEST-005` |"
            "\n"
            "| `FR-006` | `P0` | The system MUST preserve <!-- unclosed inline marker. | `TEST-006` |\n"
        )
        parsed_inline = SrsDocumentParser().parse(
            SourceDocument(source_path="inline_comment.md", lines=tuple(inline_markdown.splitlines(keepends=True)))
        )
        by_id = {row.req_id: row for row in parsed_inline.requirements}
        self.assertEqual(by_id["FR-002"].statement, "The system MUST escape `<!--` and `-->` and `` `<!--` `` markers.")
        self.assertNotIn("hidden", by_id["FR-004"].statement)
        self.assertEqual(by_id["FR-005"].statement, r"The system MUST keep \\`<!-- kept -->` intact.")
        self.assertEqual(by_id["FR-006"].statement, "The system MUST preserve <!-- unclosed inline marker.")
        self.assertEqual(parsed_inline.structural_findings, ())

        with tempfile.TemporaryDirectory() as temp_dir:
            inline_path = Path(temp_dir) / "inline_comment.md"
            inline_path.write_text(inline_markdown, encoding="utf-8")
            inline_exit_code, inline_stdout, _ = run_cli("check", str(inline_path), "--strict", "--format", "json")
            self.assertEqual(inline_exit_code, 1)
            inline_payload = json.loads(inline_stdout)
            self.assertEqual(inline_payload["stats"]["total_requirements"], 6)
            fr003_codes = {finding["code"] for finding in inline_payload["findings"] if finding["req_id"] == "FR-003"}
            self.assertTrue({"R001", "R002", "R003", "R006"}.issubset(fr003_codes), msg=str(fr003_codes))
            self.assertFalse(any(finding["code"] == "R009" for finding in inline_payload["findings"]))
            self._assert_html_comment_indent_boundaries(Path(temp_dir))

    def _assert_html_comment_indent_boundaries(self, temp_root: Path) -> None:
        unclosed_markdown = (
            "| ID | Priority | Requirement Statement | Verify |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | The system MUST validate input. | `TEST-001` |\n"
            "   <!-- 3공백 허용 HTML 주석 열림\n"
            "| `FR-002` | `P9` | 적절히 빠르게 처리한다 | - |\n"
        )
        unclosed_path = temp_root / "unclosed_comment.md"
        unclosed_path.write_text(unclosed_markdown, encoding="utf-8")
        default_exit_code, default_stdout, _ = run_cli("check", str(unclosed_path), "--format", "json")
        strict_exit_code, strict_stdout, _ = run_cli("check", str(unclosed_path), "--strict", "--format", "json")
        self.assertEqual(default_exit_code, 0)
        self.assertEqual(strict_exit_code, 1)
        strict_findings = json.loads(strict_stdout)["findings"]
        self.assertTrue(
            any(
                finding["code"] == "R009" and finding["line"] == 4 and "HTML 주석" in finding["message"]
                for finding in strict_findings
            ),
            msg=default_stdout,
        )

        indented_markdown = (
            "    <!-- indented code block literal\n\n"
            "| ID | Priority | Requirement Statement | Verify |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | The system MUST validate input. | `TEST-001` |\n"
        )
        indented_path = temp_root / "indented_comment.md"
        indented_path.write_text(indented_markdown, encoding="utf-8")
        indented_exit_code, indented_stdout, _ = run_cli("check", str(indented_path), "--strict", "--format", "json")
        self.assertEqual(indented_exit_code, 0, msg=indented_stdout)
        self.assertEqual(json.loads(indented_stdout)["findings"], [])

    def test_r1_gfm_optional_outer_pipe_symmetry_leading_trailing_and_none(self) -> None:
        variants = {
            "both_outer": (
                "| ID | Priority | Requirement Statement | Verify |\n"
                "| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | The system MUST validate UTF-8 payloads. | `TEST-001` |\n"
            ),
            "no_outer": (
                "ID | Priority | Requirement Statement | Verify\n"
                "--- | --- | --- | ---\n"
                "`FR-001` | `P0` | The system MUST validate UTF-8 payloads. | `TEST-001`\n"
            ),
            "trailing_only": (
                "ID | Priority | Requirement Statement | Verify |\n"
                "--- | --- | --- | --- |\n"
                "`FR-001` | `P0` | The system MUST validate UTF-8 payloads. | `TEST-001` |\n"
            ),
            "leading_only": (
                "| ID | Priority | Requirement Statement | Verify\n"
                "| --- | --- | --- | ---\n"
                "| `FR-001` | `P0` | The system MUST validate UTF-8 payloads. | `TEST-001`\n"
            ),
            "leading_only_escaped_trailing_pipe": (
                "| ID | Priority | Requirement Statement\n"
                "| --- | --- | ---\n"
                "| `FR-001` | `P0` | The system MUST handle \\|\n"
            ),
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            for variant_name, content in variants.items():
                variant_path = Path(temp_dir) / f"{variant_name}.md"
                variant_path.write_text(content, encoding="utf-8")
                exit_code, stdout_text, stderr_text = run_cli("check", str(variant_path), "--strict", "--format", "json")
                payload = json.loads(stdout_text)
                self.assertEqual(payload["stats"]["total_requirements"], 1, msg=f"{variant_name}: {stdout_text}{stderr_text}")
                if variant_name != "leading_only_escaped_trailing_pipe":
                    self.assertEqual(exit_code, 0, msg=f"{variant_name}: {stdout_text}{stderr_text}")
                    self.assertTrue(payload["ok"])

        escaped_doc = SourceDocument(
            "leading_escaped.md",
            tuple(variants["leading_only_escaped_trailing_pipe"].splitlines(keepends=True)),
        )
        parsed_escaped = SrsDocumentParser().parse(escaped_doc)
        self.assertEqual(len(parsed_escaped.requirements), 1)
        self.assertEqual(parsed_escaped.requirements[0].statement, "The system MUST handle |")

        self.assertIsNone(FACADE.split_pipe_row(r"| `FR-001` | `P0` | stmt \|", allow_outer_pipe_optional=False))
        self.assertEqual(
            FACADE.split_pipe_row(r"| `FR-001` | `P0` | The system MUST handle \|", allow_outer_pipe_optional=True),
            ["`FR-001`", "`P0`", "The system MUST handle |"],
        )
        self.assertIsNone(FACADE.split_pipe_row("| single_cell", allow_outer_pipe_optional=True))
        self.assertEqual(
            FACADE.split_pipe_row(r"| `FR-001` | a \| b | `TEST-001`", allow_outer_pipe_optional=True),
            ["`FR-001`", "a | b", "`TEST-001`"],
        )


class TestRound2ArchitectureRegressions(unittest.TestCase):
    """Round 2 결함 8건의 재발을 영구 차단하는 아키텍처·보안·계약 회귀 테스트."""

    def test_r2_ports_and_adapters_memfs_di_and_renderer_factory(self) -> None:
        mem_workspace = _InMemoryWorkspacePort(
            {
                "mem_srs.md": (
                    "| Goal ID | 상위 목표 |\n| --- | --- |\n| `G-001` | 무결성 |\n\n"
                    "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
                    "| --- | --- | --- | --- | --- |\n"
                    "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
                ),
                "mem_rtm.md": (
                    "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n"
                    "| --- | --- | --- | --- |\n"
                    "| `FR-001` | `P0` | `G-001` | `TEST-001` |\n"
                ),
            }
        )
        spy_renderer = _SpyRenderer()
        app = CliApplication(
            file_discovery=mem_workspace,
            document_reader=mem_workspace,
            renderer_factory=lambda _fmt: spy_renderer,
        )
        exit_code, stdout_text, stderr_text = run_app(
            app, "check", "mem_srs.md", "--require-trace", "mem_rtm.md", "--strict"
        )
        self.assertEqual(exit_code, 0, msg=stdout_text + stderr_text)
        self.assertEqual(stdout_text.strip(), "SPY_RENDERED_OK")
        self.assertEqual(len(spy_renderer.rendered_reports), 1)

        with self.assertRaises(ValueError):
            create_renderer("unknown-sarif-format")

    def test_r2_dangling_bak_symlink_on_require_trace_raises_quarantined_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fs = SafeLocalFileSystem()
            srs_path = root / "srs.md"
            srs_path.write_text(
                "| ID | 우선순위 | 요구사항 명세 | 검증 |\n| --- | --- | --- | --- |\n"
                "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `TEST-001` |\n",
                encoding="utf-8",
            )
            dangling_bak_link = root / "rtm_link.md"
            dangling_bak_link.symlink_to(root / "missing.md.bak")
            hop2 = root / "hop2.md"
            hop2.symlink_to(root / "secret.md.bak")
            hop1 = root / "hop1.md"
            hop1.symlink_to(hop2)
            nonexistent_bak = root / "absent.md.bak"
            real_rtm = root / "real_rtm.md"
            real_rtm.write_text("| REQ ID | 우선순위 | 상위 목표 | 검증 |\n| --- | --- | --- | --- |\n", encoding="utf-8")
            bak_named_link = root / "alias.md.bak"
            bak_named_link.symlink_to(real_rtm)
            mid_bak_link = root / "link_to_mid.md"
            mid_bak_link.symlink_to(bak_named_link)
            two_hop_mid_bak_link = root / "two_hop_mid.md"
            two_hop_mid_bak_link.symlink_to(mid_bak_link)
            subdir = root / "nested"
            subdir.mkdir()
            relative_hop2 = subdir / "rel_hop2.md"
            relative_hop2.symlink_to(Path("..") / "alias.md.bak")
            relative_hop1 = subdir / "rel_hop1.md"
            relative_hop1.symlink_to(Path("rel_hop2.md"))

            blocked_candidates = (
                dangling_bak_link,
                hop1,
                nonexistent_bak,
                bak_named_link,
                mid_bak_link,
                two_hop_mid_bak_link,
                relative_hop1,
            )
            for blocked in blocked_candidates:
                with self.assertRaises(QuarantinedBackupError, msg=str(blocked)):
                    fs.validate_trace_target(str(blocked), [str(srs_path)])
                with self.assertRaises(QuarantinedBackupError, msg=str(blocked)):
                    fs.read_document(blocked)
                self.assertEqual(fs.collect_markdown_files([str(blocked)]), [], msg=str(blocked))

            exit_code, stdout_text, stderr_text = run_cli("check", str(srs_path), "--require-trace", str(hop1))
            self.assertEqual(exit_code, 2)
            self.assertEqual(stdout_text, "")
            self.assertIn(".bak", stderr_text)
            self.assertNotIn("RTM 파일을 찾을 수 없습니다", stderr_text)

    def test_r2_r009_invisible_control_chars_detected_on_rtm_and_srs_goal_rows(self) -> None:
        srs_with_bidi_goal = (
            "| Goal ID | 상위 목표 |\n"
            "| --- | --- |\n"
            "| `G-001` | 무결성\u202e위장 |\n\n"
            "| ID | 우선순위 | 요구사항 명세 | 상위 목표 | 검증 |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | 시스템은 항상 서명을 반드시 검증해야 한다. | `G-001` | `TEST-001` |\n"
        )
        parsed_goal = SrsDocumentParser().parse(
            SourceDocument("goal_bidi.md", tuple(srs_with_bidi_goal.splitlines(keepends=True)))
        )
        self.assertTrue(
            any(finding.code == "R009" and finding.req_id == "G-001" for finding in parsed_goal.structural_findings)
        )

        clean_srs = srs_with_bidi_goal.replace("\u202e", "")
        rtm_with_bidi = (
            "| REQ ID | 우선순위 | 상위 목표 | 검증 오라클 |\n"
            "| --- | --- | --- | --- |\n"
            "| `FR-001` | `P0` | `G-001` | `TEST\u202e\u200b-001` |\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            srs_path = Path(temp_dir) / "srs.md"
            rtm_path = Path(temp_dir) / "rtm.md"
            srs_path.write_text(clean_srs, encoding="utf-8")
            rtm_path.write_text(rtm_with_bidi, encoding="utf-8")
            exit_code, stdout_text, _ = run_cli(
                "check", str(srs_path), "--require-trace", str(rtm_path), "--strict", "--format", "json"
            )
            self.assertEqual(exit_code, 1)
            findings = json.loads(stdout_text)["findings"]
            self.assertTrue(any(finding["code"] == "R009" and finding["req_id"] == "FR-001" for finding in findings))

    def test_r2_finding_legacy_kwargs_and_traceability_drift_parity(self) -> None:
        legacy_finding = FACADE.Finding(
            file="a.md",
            line=1,
            level="error",
            code="R001",
            req_id="FR-001",
            message="x",
        )
        self.assertEqual((legacy_finding.file, legacy_finding.line, legacy_finding.level), ("a.md", 1, "error"))
        self.assertEqual((legacy_finding.source_path, legacy_finding.line_number, legacy_finding.severity), ("a.md", 1, "error"))

        duplicate_srs = [
            RequirementRow("srs.md", 3, "FR-001", "FR", "P0", None, "Ubiquitous", "시스템은 항상 검증해야 한다.", "G-001", "TEST-001"),
            RequirementRow("srs.md", 4, "FR-001", "FR", "P0", None, "Ubiquitous", "시스템은 항상 검증해야 한다.", "G-001", "TEST-002"),
        ]
        drifted_rtm = [TraceRow("rtm.md", 3, "FR-001", "P0", "G-001", "TEST-999")]
        facade_findings = FACADE._check_traceability(duplicate_srs, {"G-001"}, drifted_rtm, Path("rtm.md"))
        engine_findings = [
            finding
            for finding in LintEngine().evaluate_findings(duplicate_srs, {"G-001"}, rtm_rows=drifted_rtm, rtm_label="rtm.md")
            if finding.code == "R008"
        ]
        self.assertEqual(
            [(finding.code, finding.message) for finding in facade_findings],
            [(finding.code, finding.message) for finding in engine_findings],
        )
        self.assertTrue(any("RTM 드리프트" in finding.message for finding in facade_findings))

    def test_r2_single_code_document_rules_and_frozen_mapping_immutability(self) -> None:
        goal_definitions = (
            GoalDefinition(goal_id="G-001", source_path="srs.md", line_number=3),
            GoalDefinition(goal_id="G-001", source_path="srs.md", line_number=4),
            GoalDefinition(goal_id="G-002", source_path="srs.md", line_number=5),
        )
        duplicate_findings = DuplicateGoalIdRule().evaluate_document(
            (), frozenset({"G-001", "G-002"}), goal_definitions, None
        )
        self.assertEqual({finding.code for finding in duplicate_findings}, {DuplicateGoalIdRule.rule_code})
        orphan_findings = OrphanGoalRule().evaluate_document(
            (), frozenset({"G-001", "G-002"}), goal_definitions, None
        )
        self.assertEqual({finding.code for finding in orphan_findings}, {OrphanGoalRule.rule_code})

        stats = StatsAggregator().aggregate(())
        with self.assertRaises(TypeError):
            stats.by_priority["P0"] = 999  # type: ignore[index]
        schema = ColumnSchemaResolver().resolve(["ID", "Priority", "Statement", "Verify"])
        with self.assertRaises(TypeError):
            schema.column_map["hacked"] = 99  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()

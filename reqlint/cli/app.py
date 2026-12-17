# ---
# title: reqlint.cli.app
# description: CLI 인자 파싱·의존성 조립 루트(Composition Root)·SIGPIPE/SIGINT 처리·종료 코드 제어 애플리케이션
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 `main()`(76줄·19분기)은 인자 파싱, 경로 제외, 파일 읽기, 예외 처리, 통계/검사 분기, 출력 렌더링을 모두 떠안고
#   있었고, `--require-trace ""` 우회(EC-02), 중복 `--require-trace`·SRS==RTM·검증 순서 오류(EC-19), `SIGPIPE`/`SIGINT` 미처리
#   (EC-20), `DOM-*` 메시지 누락(EC-28), `stats --allow-empty`·`--version`·`--format` 위치·`-` stdin 미지원(EC-29/30),
#   닫힌 표준 스트림(`1>&-`, `0<&-`, `2>&-`) `NoneType` 크래시, 비-UTF-8 CLI 인자 `UnicodeEncodeError` 트레이스백(RFC 8259/CWE-755),
#   `stderr` 원시 ANSI 제어문자 주입(CWE-117/CWE-150) 결함이 있었다.
#   *리팩터링 2판*(Replace Function with Command · Split Phase), *만들면서 배우는 클린아키텍처*(Composition Root),
#   *굳코드 배드코드*(신뢰 경계 출력 정화 · 명시적 예외 처리), *데이터 중심 어플리케이션 설계*(인코딩 계약 안정성),
#   OWASP ASVS v5.0(5.2.5, 5.3.2, Output Encoding), MITRE CWE-117/CWE-150/CWE-367/CWE-755, RFC 8259 §8.1, RFC 3629 §4,
#   POSIX.1-2024(§12.2 Guideline 13 · 시그널 종료 코드 128+SIGPIPE=141), clig.dev(https://clig.dev/)에 근거해 조립 루트 CLI로 분리한다.
# [동작] `build_parser`(ANSI/서로게이트 중화 파서), `CliApplication`(주입 가능한 파일 탐색·문서 읽기·렌더러 팩토리·파서·엔진 포트,
#   디렉터리 스캔 `allowed_root` TOCTOU 전파, UTF-8 서로게이트·터미널 제어문자 정화 출력), `main`을 제공한다.
# [확인] `tests/test_req_lint.py`, `tests/test_req_lint_pbt.py`, `tests/test_advanced_quality.py`(EC-02/15/19/28/29/30, Round 2/5),
#   `tests/test_fault_and_concurrency.py`(EC-20, FI-1/2/8, 실제 서브프로세스 `1>&-`/`0<&-`/`2>&-`/SIGPIPE),
#   `tests/test_metamorphic_differential_pairwise.py`(MR-8 BOM·개행 파일/stdin 동치, DT-2, Pairwise CLI),
#   `~/githubs/bin/cli-audit req-lint` 5/5 PASS로 검증한다.
# [한계] `-` stdin 입력은 UTF-8 텍스트 스트림을 전제로 하며 바이너리 스트림은 디코딩 오류(exit 2)로 거부한다.

from __future__ import annotations

import argparse
import io
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NamedTuple, NoReturn, TextIO

from reqlint.adapters import SafeLocalFileSystem
from reqlint.cli.signals import ExitCode, run_with_clean_sigpipe
from reqlint.domain import (
    SUPPORTED_REQUIREMENT_PREFIXES,
    Finding,
    GoalDefinition,
    RequirementRow,
    SourceDocument,
    TraceRow,
)
from reqlint.parser import RtmDocumentParser, SrsDocumentParser
from reqlint.ports import (
    DocumentReaderPort,
    DocumentReadError,
    FileDiscoveryPort,
    ReportRendererPort,
)
from reqlint.renderers import (
    create_renderer,
    sanitize_terminal_text,
    sanitize_utf8_surrogates,
)
from reqlint.rules import LintEngine

APP_VERSION = "0.2.0"
MAX_PIPE_STDIN_BYTES = 2 * 1024 * 1024
_STDIN_BYTE_CHUNK = 65536
_STDIN_CHAR_CHUNK = 16384


class _FixedWidthHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """환경 변수 COLUMNS와 무관하게 결정론적 도움말 줄바꿈 너비를 고정한다."""

    def __init__(self, prog: str, **kwargs: Any) -> None:
        kwargs["width"] = 100
        super().__init__(prog, **kwargs)


def _read_bounded_binary_stdin(raw_buffer: Any, *, max_bytes: int, label: str) -> str:
    byte_chunks: list[bytes] = []
    total_bytes = 0
    while True:
        try:
            chunk = raw_buffer.read(_STDIN_BYTE_CHUNK)
        except OSError as exc:
            raise DocumentReadError(f"{label} 표준입력 읽기 실패: {exc}", source_path="<stdin>") from exc
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise DocumentReadError(f"{label} 표준입력이 2 MiB 제한을 초과했습니다", source_path="<stdin>")
        byte_chunks.append(chunk)
    try:
        return b"".join(byte_chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocumentReadError(f"{label} 표준입력 UTF-8 디코딩 실패: {exc}", source_path="<stdin>") from exc


def _read_bounded_text_stdin(stream: TextIO, *, max_bytes: int, label: str) -> str:
    text_chunks: list[str] = []
    total_bytes = 0
    while True:
        try:
            chunk = stream.read(_STDIN_CHAR_CHUNK)
        except (UnicodeDecodeError, OSError) as exc:
            raise DocumentReadError(f"{label} 표준입력 읽기 실패: {exc}", source_path="<stdin>") from exc
        if not chunk:
            break
        total_bytes += len(chunk.encode("utf-8", errors="surrogatepass"))
        if total_bytes > max_bytes:
            raise DocumentReadError(f"{label} 표준입력이 2 MiB 제한을 초과했습니다", source_path="<stdin>")
        text_chunks.append(chunk)
    return "".join(text_chunks)


def _read_bounded_stdin(stream: TextIO | None, *, max_bytes: int, label: str) -> str:
    if stream is None:
        raise DocumentReadError("표준입력(<stdin>)이 닫혀 있습니다", source_path="<stdin>")
    raw_buffer = getattr(stream, "buffer", None)
    if raw_buffer is not None and not isinstance(stream, io.StringIO):
        return _read_bounded_binary_stdin(raw_buffer, max_bytes=max_bytes, label=label)
    return _read_bounded_text_stdin(stream, max_bytes=max_bytes, label=label)


class _SingleRequireTraceAction(argparse.Action):
    """`--require-trace` 옵션이 중복 지정되어 선행 경로를 무음 덮어쓰는 결함(EC-19)을 차단한다."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} 옵션은 한 번만 지정할 수 있습니다")
        setattr(namespace, self.dest, values)


class _SafeArgumentParser(argparse.ArgumentParser):
    """비신뢰 인자 오류 메시지에서 ANSI 제어 시퀀스와 단독 서로게이트를 중화하는 인자 파서."""

    def error(self, message: str) -> NoReturn:
        super().error(sanitize_terminal_text(message))


def _parser_color_kwargs() -> dict[str, Any]:
    """Python 3.14+ `argparse` 자동 ANSI 색상을 비활성화하는 버전 호환 키워드 인자를 반환한다."""
    return {"color": False} if sys.version_info >= (3, 14) else {}


def _create_argument_parser(*, prog: str, description: str, epilog: str = "") -> argparse.ArgumentParser:
    """Python 3.14+ `argparse` 자동 ANSI 색상을 비활성화하고 3.9~3.14 호환 파서를 생성한다."""
    return _SafeArgumentParser(
        prog=prog,
        description=description,
        epilog=epilog or None,
        formatter_class=_FixedWidthHelpFormatter,
        **_parser_color_kwargs(),
    )


def _write_safe_line(stream: TextIO | None, text: str) -> None:
    """단독 서로게이트 및 대상 스트림 인코딩 오류를 안전 치환해 출력한다(RFC 8259 · CWE-755)."""
    if stream is None:
        return
    safe_text = sanitize_utf8_surrogates(text)
    try:
        print(safe_text, file=stream)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "utf-8"
        encoded_fallback = safe_text.encode(encoding, errors="backslashreplace").decode(encoding)
        print(encoded_fallback, file=stream)


def _add_format_flags(
    target_parser: argparse.ArgumentParser,
    *,
    format_dest: str,
    json_dest: str,
    default_value: object,
    help_text: str,
) -> None:
    target_parser.add_argument("--format", dest=format_dest, choices=("text", "json"), default=default_value, help=help_text)
    target_parser.add_argument("--json", dest=json_dest, action="store_true", default=False, help="RFC 8259 JSON 출력 단축(--format json)")


def build_parser() -> argparse.ArgumentParser:
    """`req-lint` CLI 인자 파서를 구성한다(`--version`, 전치/후치 `--format`/`--json`, `--allow-empty`, `-` stdin 지원)."""
    parser = _create_argument_parser(
        prog="req-lint",
        description=(
            "req-lint — ISO/IEC/IEEE 29148 · RFC 2119 · EARS 마크다운 요구사항 및 양방향 추적성(RTM) 린터\n\n"
            "Examples:\n"
            "  req-lint stats --json templates/srs-ears-template.md\n"
            "  source-header status --format ndjson . | req-lint check --from-stdin --strict --json"
        ),
        epilog="Exit Codes: 0 통과 | 1 규격 위반 | 2 인자·입력 오류 | 130 SIGINT | 141 SIGPIPE\nEnvironment: NO_COLOR",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {APP_VERSION}")
    _add_format_flags(parser, format_dest="global_format", json_dest="global_json", default_value=None, help_text="출력 형식 (기본: text)")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparser_kwargs = _parser_color_kwargs()
    check_parser = subparsers.add_parser("check", help="SRS 마크다운 표와 선택적 RTM 파일의 정합성을 검사합니다", **subparser_kwargs)
    check_parser.add_argument("paths", nargs="*", help="검사할 SRS 마크다운 파일, 디렉터리 또는 표준입력(-)")
    check_parser.add_argument("--from-stdin", action="store_true", help="표준입력 파이프(줄·JSON·NDJSON)에서 경로 목록 수신")
    check_parser.add_argument("--files-from", dest="files_from", default=None, help="하위 호환 별칭: 표준입력('-') 파이프에서 경로 읽기")
    check_parser.add_argument("--require-trace", dest="rtm", default=None, action=_SingleRequireTraceAction, help="양방향 추적성 RTM 파일 경로")
    check_parser.add_argument("--strict", action="store_true", help="경고(warning) 등급도 종료 코드 1 실패로 처리")
    _add_format_flags(check_parser, format_dest="format", json_dest="subcommand_json", default_value=argparse.SUPPRESS, help_text="출력 형식")
    stats_parser = subparsers.add_parser("stats", help="우선순위(P0/P1/P2) · 유형(FR/NFR/ASM/DOM) · EARS 통계를 집계합니다", **subparser_kwargs)
    stats_parser.add_argument("paths", nargs="*", help="집계할 SRS 마크다운 파일, 디렉터리 또는 표준입력(-)")
    stats_parser.add_argument("--from-stdin", action="store_true", help="표준입력 파이프(줄·JSON·NDJSON)에서 경로 목록 수신")
    stats_parser.add_argument("--files-from", dest="files_from", default=None, help="하위 호환 별칭: 표준입력('-') 파이프에서 경로 읽기")
    stats_parser.add_argument("--allow-empty", action="store_true", help="요구사항 0건 입력도 빈 통계(exit 0)로 허용")
    _add_format_flags(stats_parser, format_dest="format", json_dest="subcommand_json", default_value=argparse.SUPPRESS, help_text="출력 형식")
    return parser


def _extract_pipe_path_from_record(record: dict[str, object]) -> str | None:
    for candidate_key in ("path", "relative_path", "rel_path", "file", "file_path"):
        value = record.get(candidate_key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_paths_from_pipe_json(parsed: object) -> tuple[str, ...] | None:
    if not isinstance(parsed, dict):
        return None
    for list_key in ("items", "results", "findings"):
        entries = parsed.get(list_key)
        if isinstance(entries, list):
            extracted = [
                candidate
                for entry in entries
                if isinstance(entry, dict)
                for candidate in (_extract_pipe_path_from_record(entry),)
                if candidate is not None
            ]
            return tuple(dict.fromkeys(extracted))
    single = _extract_pipe_path_from_record(parsed)
    return (single,) if single is not None else ()


def _parse_single_pipe_path_line(line: str) -> str | None:
    if not line:
        return None
    if not line.startswith("{"):
        return line
    try:
        parsed_line = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"--files-from NDJSON 파싱 실패: {exc.msg}") from exc
    if isinstance(parsed_line, dict):
        return _extract_pipe_path_from_record(parsed_line)
    return None


def _parse_pipe_file_list(raw_text: str) -> tuple[str, ...]:
    stripped = raw_text.strip()
    if not stripped:
        return ()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        extracted = _extract_paths_from_pipe_json(parsed)
        if extracted is not None:
            return extracted
    paths = [
        candidate
        for raw_line in raw_text.splitlines()
        for candidate in (_parse_single_pipe_path_line(raw_line.strip()),)
        if candidate is not None
    ]
    return tuple(dict.fromkeys(paths))


def _resolve_output_format(args: argparse.Namespace) -> str:
    if getattr(args, "subcommand_json", False) or getattr(args, "global_json", False):
        return "json"
    subcommand_format = getattr(args, "format", None)
    if subcommand_format is not None:
        return str(subcommand_format)
    global_format = getattr(args, "global_format", None)
    return str(global_format) if global_format is not None else "text"


class _AggregatedSrsInputs(NamedTuple):
    requirements: tuple[RequirementRow, ...]
    defined_goals: frozenset[str]
    goal_definitions: tuple[GoalDefinition, ...]
    structural_findings: tuple[Finding, ...]


class CliApplication:
    """포트와 도메인 서비스를 조립해 `check`·`stats` 명령을 실행하는 CLI 커맨드 객체."""  # ---- 1

    def __init__(
        self,
        file_discovery: FileDiscoveryPort | None = None,
        document_reader: DocumentReaderPort | None = None,
        renderer_factory: Callable[[str], ReportRendererPort] | None = None,
        srs_parser: SrsDocumentParser | None = None,
        rtm_parser: RtmDocumentParser | None = None,
        lint_engine: LintEngine | None = None,
        stdin_stream: TextIO | None = None,
    ) -> None:
        default_filesystem = SafeLocalFileSystem()
        self._file_discovery: FileDiscoveryPort = file_discovery or default_filesystem
        self._document_reader: DocumentReaderPort = document_reader or default_filesystem
        self._renderer_factory: Callable[[str], ReportRendererPort] = renderer_factory or create_renderer
        self._srs_parser = srs_parser or SrsDocumentParser()
        self._rtm_parser = rtm_parser or RtmDocumentParser()
        self._lint_engine = lint_engine or LintEngine()
        self._stdin_stream = stdin_stream

    def run(self, argv: Sequence[str] | None = None) -> int:
        """CLI 인자를 파싱해 `check`/`stats` 명령을 실행하고 POSIX 종료 코드를 반환한다."""
        parser = build_parser()
        try:
            args = parser.parse_args(argv)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else int(ExitCode.USAGE_OR_IO_ERROR)

        output_format = _resolve_output_format(args)
        renderer = self._renderer_factory(output_format)

        try:
            resolved_paths = self._resolve_input_paths(args)
            validated_rtm_path = self._validate_rtm_argument(args, resolved_paths)
            srs_inputs = self._load_srs_inputs(resolved_paths, validated_rtm_path)
            rtm_rows, rtm_findings = self._load_rtm_inputs(validated_rtm_path)
        except (FileNotFoundError, UnicodeDecodeError, OSError, ValueError) as exc:
            error_path = getattr(exc, "source_path", None)
            return self._emit_error(renderer, str(exc), error_path=error_path)

        return self._dispatch_command(args, renderer, srs_inputs, rtm_rows, rtm_findings, validated_rtm_path)

    def _resolve_input_paths(self, args: argparse.Namespace) -> list[str]:
        files_from = getattr(args, "files_from", None)
        use_pipe_stdin = bool(getattr(args, "from_stdin", False)) or files_from is not None
        resolved = list(args.paths)
        if use_pipe_stdin:
            if files_from is not None and files_from != "-":
                raise ValueError("--files-from 옵션은 표준입력('-')만 지원합니다")
            if "-" in resolved:
                raise ValueError("--from-stdin/--files-from - 와 본문 표준입력('-')은 함께 지정할 수 없습니다")
            stream = self._stdin_stream if self._stdin_stream is not None else sys.stdin
            raw_pipe_text = _read_bounded_stdin(stream, max_bytes=MAX_PIPE_STDIN_BYTES, label="--from-stdin")
            resolved.extend(_parse_pipe_file_list(raw_pipe_text))
        if not resolved:
            raise ValueError("검사할 경로 또는 --from-stdin 파이프 입력이 필요합니다")
        return resolved

    def _validate_rtm_argument(self, args: argparse.Namespace, resolved_paths: Sequence[str]) -> Path | None:
        """`--require-trace` 인자의 빈 문자열 검사 후 `FileDiscoveryPort`에 경로·격리·중복 검증을 위임한다(EC-02, EC-19)."""
        if args.command != "check" or args.rtm is None:
            return None
        raw_rtm = str(args.rtm)
        if not raw_rtm.strip():
            raise ValueError("--require-trace 경로가 비어 있습니다(추적성 검증 우회 차단)")
        return self._file_discovery.validate_trace_target(raw_rtm, resolved_paths)

    def _load_srs_inputs(self, raw_paths: Sequence[str], rtm_path: Path | None) -> _AggregatedSrsInputs:
        file_args = [raw_path for raw_path in raw_paths if raw_path != "-"]
        include_stdin = any(raw_path == "-" for raw_path in raw_paths)
        exclude_paths = [rtm_path] if rtm_path is not None else None
        discovered_files = self._file_discovery.collect_markdown_files(file_args, exclude_paths=exclude_paths)

        all_requirements: list[RequirementRow] = []
        all_goals: set[str] = set()
        all_goal_definitions: list[GoalDefinition] = []
        structural_findings: list[Finding] = []

        for srs_file_path in discovered_files:
            source_document = self._read_discovered_document(srs_file_path)
            parsed = self._srs_parser.parse(source_document)
            all_requirements.extend(parsed.requirements)
            all_goals.update(parsed.defined_goals)
            all_goal_definitions.extend(parsed.goal_definitions)
            structural_findings.extend(parsed.structural_findings)

        if include_stdin:
            stdin_document = self._read_stdin_document()
            parsed = self._srs_parser.parse(stdin_document)
            all_requirements.extend(parsed.requirements)
            all_goals.update(parsed.defined_goals)
            all_goal_definitions.extend(parsed.goal_definitions)
            structural_findings.extend(parsed.structural_findings)

        return _AggregatedSrsInputs(
            requirements=tuple(all_requirements),
            defined_goals=frozenset(all_goals),
            goal_definitions=tuple(all_goal_definitions),
            structural_findings=tuple(structural_findings),
        )

    def _read_discovered_document(self, file_path: Path) -> SourceDocument:
        if isinstance(self._document_reader, SafeLocalFileSystem) and isinstance(
            self._file_discovery, SafeLocalFileSystem
        ):
            allowed_root = self._file_discovery.allowed_root_for(file_path)
            return self._document_reader.read_document(file_path, allowed_root=allowed_root)
        return self._document_reader.read_document(file_path)

    def _read_stdin_document(self) -> SourceDocument:
        stream = self._stdin_stream if self._stdin_stream is not None else sys.stdin
        raw_content = _read_bounded_stdin(stream, max_bytes=MAX_PIPE_STDIN_BYTES, label="표준입력(<stdin>)")
        raw_content = raw_content.removeprefix("\ufeff")
        lines = tuple(io.StringIO(raw_content, newline=None).readlines())
        return SourceDocument(source_path="<stdin>", lines=lines)

    def _load_rtm_inputs(self, rtm_path: Path | None) -> tuple[tuple[TraceRow, ...] | None, tuple[Finding, ...]]:
        if rtm_path is None:
            return None, ()
        rtm_document = self._document_reader.read_document(rtm_path)
        parsed_rtm = self._rtm_parser.parse(rtm_document)
        return parsed_rtm.trace_rows, parsed_rtm.structural_findings

    def _dispatch_command(
        self,
        args: argparse.Namespace,
        renderer: ReportRendererPort,
        srs_inputs: _AggregatedSrsInputs,
        rtm_rows: tuple[TraceRow, ...] | None,
        rtm_findings: tuple[Finding, ...],
        rtm_path: Path | None,
    ) -> int:
        if not srs_inputs.requirements:
            if args.command == "stats" and getattr(args, "allow_empty", False):
                empty_stats = self._lint_engine.stats_aggregator.aggregate(())
                _write_safe_line(sys.stdout, renderer.render_stats(empty_stats))
                return int(ExitCode.OK)
            supported_label = "/".join(f"{prefix}-*" for prefix in SUPPORTED_REQUIREMENT_PREFIXES)
            return self._emit_error(renderer, f"파싱된 요구사항 행({supported_label})이 0건입니다")

        if args.command == "stats":
            stats = self._lint_engine.stats_aggregator.aggregate(srs_inputs.requirements)
            _write_safe_line(sys.stdout, renderer.render_stats(stats))
            return int(ExitCode.OK)

        combined_structural = srs_inputs.structural_findings + rtm_findings
        report = self._lint_engine.evaluate_report(
            requirements=srs_inputs.requirements,
            defined_goals=srs_inputs.defined_goals,
            strict=bool(args.strict),
            rtm_rows=rtm_rows,
            rtm_label=str(rtm_path) if rtm_path is not None else None,
            goal_definitions=srs_inputs.goal_definitions,
            structural_findings=combined_structural,
        )
        _write_safe_line(sys.stdout, renderer.render_report(report))
        return int(ExitCode.OK if report.is_ok else ExitCode.LINT_FAILURE)

    def _emit_error(self, renderer: ReportRendererPort, message: str, error_path: str | None = None) -> int:
        safe_terminal_message = sanitize_terminal_text(message)
        safe_utf8_message = sanitize_utf8_surrogates(message)
        safe_error_path = sanitize_utf8_surrogates(error_path) if error_path is not None else None
        _write_safe_line(sys.stderr, f"req-lint: error: {safe_terminal_message}")
        structured_payload = renderer.render_error(safe_utf8_message, error_path=safe_error_path)
        if structured_payload is not None:
            _write_safe_line(sys.stdout, structured_payload)
        return int(ExitCode.USAGE_OR_IO_ERROR)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI 공개 진입점."""
    return run_with_clean_sigpipe(lambda: CliApplication().run(argv))


# ======== 노트 ========
# 1 Ports & Adapters 순수 조립 루트 (만들면서 배우는 클린아키텍처 · DIP)
#   설명: `CliApplication`은 OS 파일시스템 호출을 직접 수행하지 않고 `FileDiscoveryPort.validate_trace_target`,
#   `FileDiscoveryPort.collect_markdown_files`, `DocumentReaderPort.read_document`, `renderer_factory` 포트에만 의존한다.
#   관련: reqlint/ports/filesystem.py, reqlint/ports/renderer.py, tests/test_advanced_quality.py(test_r2_ports_and_adapters_memfs_di_and_renderer_factory)
#   개념: Composition Root, 의존성 역전(DIP), Ports & Adapters

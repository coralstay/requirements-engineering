# ---
# title: reqlint.adapters.local_filesystem
# description: fd 기반 TOCTOU(CWE-367) 방어·루트 이탈/제외 디렉터리 우회 차단·전체 경로 `.bak` 격리·inode 정체성 로컬 파일시스템 어댑터
# authors: [ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 `SafeLocalFileSystem`은 ① 디렉터리 스캔 시 파일 심링크의 루트 이탈·`.git`/`.venv` 제외 우회(CWE-22/CWE-59/CWE-367),
#   ② 리프 경로만 검사해 상위 디렉터리 심링크 체인(`alias_dir -> mid.bak -> real`)과 Linux `/proc/self/fd` 삭제 fd(` (deleted)`)·
#   커널 fd 검증 실패 시 fail-open 폴백으로 `*.bak` 격리가 우회되는 결함(CWE-59/CWE-367), ③ 디렉터리 스캔 내 깨진 `.md` 심링크·FIFO
#   무음 통과 및 빈 경로 `""`의 CWD 스캔(CWE-755/CWE-20), ④ 대소문자 비구분 APFS 및 하드링크에서 경로 문자열 비교만으로 중복 제거·
#   `--require-trace` 자기참조(EC-19)·`exclude_paths`가 우회되는 결함(CWE-178/CWE-59)이 있었다.
#   OWASP ASVS v5.0(5.2.5, 5.3.2), MITRE CWE-22/CWE-59/CWE-178/CWE-367/CWE-755/CWE-20, NIST SP 800-218 SSDF(PW.5),
#   *만들면서 배우는 클린아키텍처*(Adapters), *굳코드 배드코드*(방어적 경계 검증·불변식 보존·실패 노출), *실용주의 프로그래머*
#   (신뢰 경계·실패 우선), *데이터 중심 어플리케이션 설계*(멱등성·정규화 식별자)에 근거해 fail-closed 어댑터로 강화한다.
# [동작] `SafeLocalFileSystem`이 루트부터 리프까지 컴포넌트별 심링크 `.bak` 격리 검증(최대 40홉 초과·`readlink` 실패 시 fail-closed),
#   스캔 루트 격납·제외 디렉터리 우회 차단(열기 전 + `os.open()` 후 커널 fd 경로 재검증), Linux `/proc/self/fd` `is_symlink()`+
#   ` (deleted)` 제거 및 POSIX 검증 실패 시 `DocumentReadError` fail-closed, `(st_dev, st_ino)` POSIX inode 정체성 기반 중복 제거·제외,
#   빈 경로 및 디렉터리 내 깨진 심링크/특수 파일 fail-closed 거부를 수행한다.
# [확인] `tests/test_req_lint_pbt.py`(test_02/03/09), `tests/test_advanced_quality.py`(EC-04/06/08/15/18/24, Round 2/5 보안 회귀),
#   `tests/test_fault_and_concurrency.py`(FI-3/5, CC-2/3, POSIX fail-closed 및 Linux `(deleted)` fd 단위 검증),
#   `tests/test_mutation_and_stateful.py`(격리 변이)로 검증한다.
# [한계] POSIX(`os.name == "posix"`)에서 커널 fd 경로 조회(`fcntl.F_GETPATH` 또는 `/proc/self/fd`)가 모두 불가능하면 보안을 위해
#   fail-closed로 열람을 거부하며, 비-POSIX 플랫폼에서만 `safe_resolve_path` 폴백을 허용한다.

from __future__ import annotations

import errno
import os
import stat
import unicodedata
from collections.abc import Iterable, Sequence
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

from reqlint.domain.models import SourceDocument
from reqlint.ports.filesystem import (
    DocumentReadError,
    NonRegularFileError,
    QuarantinedBackupError,
)

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__"})
MARKDOWN_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown"})
_MAX_GETPATH_BUFFER = 1024
_MAX_SYMLINK_HOPS = 40
_LINUX_DELETED_SUFFIX = " (deleted)"

FileIdentity = tuple[int, int]


def is_quarantined_backup_path(path: Path) -> bool:
    """경로 자체 또는 상위 구성요소에 격리 확장자(`.bak`, Linux ` (deleted)` 포함)가 있는지 판정한다."""
    return any(part.removesuffix(_LINUX_DELETED_SUFFIX).lower().endswith(".bak") for part in path.parts)


def safe_resolve_path(path: Path) -> Path:
    """Python 3.9 `RuntimeError`와 Python 3.10+ `OSError(ELOOP)` 순환 심링크를 모두 변환해 경로를 해석한다(EC-06)."""  # ---- 1
    try:
        return path.resolve(strict=True)
    except FileNotFoundError:
        return path.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise DocumentReadError(f"심볼릭 링크 순환 또는 경로 해석 오류({path}): {exc}", source_path=str(path)) from exc


def _read_macos_fd_path(file_descriptor: int) -> Path | None:
    if fcntl is None or not hasattr(fcntl, "F_GETPATH"):
        return None
    try:
        raw_buffer = fcntl.fcntl(file_descriptor, fcntl.F_GETPATH, b"\x00" * _MAX_GETPATH_BUFFER)
        decoded_path = raw_buffer.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
        return Path(decoded_path) if decoded_path else None
    except (OSError, ValueError):
        return None


def _read_linux_proc_fd_path(file_descriptor: int) -> Path | None:
    process_descriptor_link = Path(f"/proc/self/fd/{file_descriptor}")
    if not process_descriptor_link.is_symlink():
        return None
    try:
        raw_target = os.readlink(str(process_descriptor_link))
    except OSError:
        return None
    cleaned_target = raw_target.removesuffix(_LINUX_DELETED_SUFFIX)
    return Path(cleaned_target) if cleaned_target else None


def _is_posix_platform() -> bool:
    return os.name == "posix"


def _resolve_open_descriptor_path(file_descriptor: int, fallback_path: Path) -> Path:
    """이미 열린 파일 디스크립터의 커널 기준 실제 경로를 조회하고 POSIX 검증 실패 시 fail-closed로 차단한다."""  # ---- 2
    kernel_path = _read_macos_fd_path(file_descriptor)
    if kernel_path is not None:
        return kernel_path
    proc_path = _read_linux_proc_fd_path(file_descriptor)
    if proc_path is not None:
        return proc_path
    if _is_posix_platform():
        raise DocumentReadError(
            f"열린 파일 디스크립터의 커널 경로 검증에 실패했습니다({fallback_path})",
            source_path=str(fallback_path),
        )
    return safe_resolve_path(fallback_path)


def _raise_walk_error(walk_error: OSError) -> None:
    """`os.walk`가 권한 거부(`PermissionError`) 등을 무음으로 삼키지 않도록 즉시 전파한다(EC-08)."""
    raise walk_error


def _normalized_sort_key(resolved_path: Path, display_path: Path) -> tuple[str, str]:
    return (
        unicodedata.normalize("NFC", os.path.normpath(str(resolved_path))),
        unicodedata.normalize("NFC", os.path.normpath(str(display_path))),
    )


def _has_bak_component(parts: Iterable[str]) -> bool:
    return any(part.removesuffix(_LINUX_DELETED_SUFFIX).lower().endswith(".bak") for part in parts)


def _initial_symlink_walk_state(path: Path) -> tuple[Path, list[str]] | None:
    if is_quarantined_backup_path(path):
        return None
    if path.is_absolute():
        return Path(path.anchor), list(path.parts[1:])
    cwd = Path(os.getcwd())
    if is_quarantined_backup_path(cwd):
        return None
    return Path(cwd.anchor), list(cwd.parts[1:]) + list(path.parts)


def _lstat_component(candidate: Path, original_path: Path) -> os.stat_result | None:
    try:
        return os.lstat(str(candidate))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise DocumentReadError(f"경로 상태 확인 실패({candidate}): {exc}", source_path=str(original_path)) from exc


def _expand_symlink_hop(
    candidate: Path,
    original_path: Path,
    pending: list[str],
) -> tuple[Path | None, list[str], bool]:
    try:
        raw_target = Path(os.readlink(str(candidate)))
    except OSError as exc:
        raise DocumentReadError(
            f"심볼릭 링크 대상 읽기 실패({candidate}): {exc}",
            source_path=str(original_path),
        ) from exc
    if is_quarantined_backup_path(raw_target):
        return None, [], True
    if raw_target.is_absolute():
        return Path(raw_target.anchor), list(raw_target.parts[1:]) + pending, False
    return None, list(raw_target.parts) + pending, False


def _is_quarantined_symlink_target(path: Path) -> bool:
    """루트부터 리프까지 모든 상위 디렉터리·중간·최종 심링크 홉(최대 40홉)에 `.bak` 격리 경로가 있는지 추적한다(CWE-59)."""  # ---- 3
    initial_state = _initial_symlink_walk_state(path)
    if initial_state is None:
        return True
    resolved, pending = initial_state
    hop_count = 0

    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            resolved = resolved.parent
            continue
        if part.removesuffix(_LINUX_DELETED_SUFFIX).lower().endswith(".bak"):
            return True
        candidate = resolved / part
        component_stat = _lstat_component(candidate, path)
        if component_stat is None:
            return _has_bak_component(pending)
        if not stat.S_ISLNK(component_stat.st_mode):
            resolved = candidate
            continue
        hop_count += 1
        if hop_count > _MAX_SYMLINK_HOPS:
            raise DocumentReadError(
                f"심볼릭 링크 순환 또는 최대 홉({_MAX_SYMLINK_HOPS}) 초과({path})",
                source_path=str(path),
            )
        new_root, pending, is_quarantined = _expand_symlink_hop(candidate, path, pending)
        if is_quarantined:
            return True
        if new_root is not None:
            resolved = new_root
    return False


def _is_same_filesystem_entry(left: Path, right: Path) -> bool:
    try:
        return os.path.samefile(str(left), str(right))
    except OSError:
        return False


def _relative_to_allowed_root(candidate_path: Path, allowed_root: Path) -> Path | None:
    """`candidate_path`가 `allowed_root` 내부인지 확인해 상대 경로를 반환한다(APFS 대소문자 호환)."""  # ---- 4
    try:
        return candidate_path.relative_to(allowed_root)
    except ValueError:
        pass
    for ancestor in candidate_path.parents:
        if _is_same_filesystem_entry(ancestor, allowed_root):
            return candidate_path.relative_to(ancestor)
    return None


def _ensure_within_allowed_root(
    candidate_path: Path,
    allowed_root: Path,
    excluded_dirs: frozenset[str],
    display_path: Path,
) -> None:
    """디렉터리 스캔 대상(및 열린 fd)이 스캔 루트 내부이고 제외 디렉터리(`.git`/`.venv` 등)를 우회하지 않음을 강제한다."""
    relative_path = _relative_to_allowed_root(candidate_path, allowed_root)
    if relative_path is None:
        raise DocumentReadError(
            f"심볼릭 링크가 스캔 루트({allowed_root})를 벗어났습니다: {display_path}",
            source_path=str(display_path),
        )
    excluded_lower = {name.lower() for name in excluded_dirs}
    if any(part.lower() in excluded_lower for part in relative_path.parts[:-1]):
        raise DocumentReadError(
            f"심볼릭 링크가 제외 디렉터리 내부 대상을 참조합니다: {display_path}",
            source_path=str(display_path),
        )


def _file_identity(file_stat: os.stat_result) -> FileIdentity:
    return (file_stat.st_dev, file_stat.st_ino)


def _stat_identity_if_exists(path: Path) -> FileIdentity | None:
    try:
        return _file_identity(os.stat(str(path)))
    except OSError:
        return None


def _validate_regular_file(path: Path) -> os.stat_result:
    try:
        file_stat = os.stat(str(path))
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise DocumentReadError(f"심볼릭 링크 순환 오류({path}): {exc}", source_path=str(path)) from exc
        if exc.errno == errno.ENOENT:
            if path.is_symlink():
                raise DocumentReadError(f"깨진 심볼릭 링크입니다({path}): {exc}", source_path=str(path)) from exc
            raise FileNotFoundError(f"경로를 찾을 수 없습니다: {path}") from exc
        raise DocumentReadError(f"파일 상태 확인 실패({path}): {exc}", source_path=str(path)) from exc

    if not stat.S_ISREG(file_stat.st_mode):
        raise NonRegularFileError(
            f"일반 파일이 아닌 특수 파일(FIFO/디바이스/소켓)은 검사할 수 없습니다: {path}",
            source_path=str(path),
        )
    return file_stat


def _ensure_distinct_from_srs_inputs(
    resolved_rtm: Path,
    rtm_identity: FileIdentity,
    raw_rtm_path: str,
    raw_input_paths: Sequence[str],
) -> None:
    """POSIX inode 정체성(`st_dev`, `st_ino`)과 정규 경로로 APFS 대소문자·하드링크 자기참조를 차단한다(EC-19, CWE-178)."""  # ---- 5
    for raw_input in raw_input_paths:
        if raw_input == "-" or not raw_input.strip():
            continue
        input_path = Path(raw_input)
        try:
            input_stat = os.stat(str(input_path))
        except OSError:
            continue
        if stat.S_ISDIR(input_stat.st_mode):
            continue
        if _file_identity(input_stat) == rtm_identity or safe_resolve_path(input_path) == resolved_rtm:
            raise ValueError(f"SRS 입력과 --require-trace RTM 파일이 동일합니다: {raw_rtm_path}")


class _DiscoveryContext:
    """단일 파일 탐색 실행의 제외·중복·허용 루트 상태를 캡슐화한다."""

    def __init__(
        self,
        excluded_resolved: set[Path],
        excluded_identities: set[FileIdentity],
    ) -> None:
        self.excluded_resolved = excluded_resolved
        self.excluded_identities = excluded_identities
        self.seen_resolved: set[Path] = set()
        self.seen_identities: set[FileIdentity] = set()
        self.collected_pairs: list[tuple[Path, Path]] = []
        self.discovered_roots: dict[Path, Path] = {}

    def is_excluded_or_seen(self, resolved_path: Path, identity: FileIdentity) -> bool:
        return (
            resolved_path in self.excluded_resolved
            or identity in self.excluded_identities
            or resolved_path in self.seen_resolved
            or identity in self.seen_identities
        )

    def record(
        self,
        resolved_path: Path,
        display_path: Path,
        identity: FileIdentity,
        allowed_root: Path | None = None,
    ) -> None:
        self.seen_resolved.add(resolved_path)
        self.seen_identities.add(identity)
        self.collected_pairs.append((resolved_path, display_path))
        if allowed_root is not None:
            self.discovered_roots[display_path] = allowed_root


class SafeLocalFileSystem:
    """`FileDiscoveryPort` 및 `DocumentReaderPort`의 안전한 POSIX 로컬 구현체."""

    def __init__(self, excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS) -> None:
        self._excluded_dirs = excluded_dirs
        self._discovered_roots: dict[Path, Path] = {}

    def allowed_root_for(self, path: Path) -> Path | None:
        """가장 최근 디렉터리 탐색에서 해당 파일에 바인딩된 허용 루트 디렉터리를 반환한다."""
        return self._discovered_roots.get(path)

    def validate_trace_target(
        self,
        raw_rtm_path: str,
        raw_input_paths: Sequence[str],
    ) -> Path:
        """`--require-trace` RTM 대상의 격리 심링크·존재·정규 파일·SRS 중복 여부를 검증한다(EC-02, EC-19)."""
        if not raw_rtm_path.strip():
            raise ValueError("--require-trace 경로가 비어 있습니다(추적성 검증 우회 차단)")

        rtm_path = Path(raw_rtm_path)
        if _is_quarantined_symlink_target(rtm_path):
            raise QuarantinedBackupError(
                f"격리된 *.bak 파일은 RTM으로 사용할 수 없습니다: {raw_rtm_path}",
                source_path=raw_rtm_path,
            )
        resolved_rtm = safe_resolve_path(rtm_path)
        if is_quarantined_backup_path(resolved_rtm):
            raise QuarantinedBackupError(
                f"격리된 *.bak 파일은 RTM으로 사용할 수 없습니다: {raw_rtm_path}",
                source_path=raw_rtm_path,
            )
        if not rtm_path.exists():
            raise FileNotFoundError(f"RTM 파일을 찾을 수 없습니다: {raw_rtm_path}")

        rtm_stat = _validate_regular_file(rtm_path)
        _ensure_distinct_from_srs_inputs(resolved_rtm, _file_identity(rtm_stat), raw_rtm_path, raw_input_paths)
        return rtm_path

    def collect_markdown_files(
        self,
        raw_paths: Iterable[str],
        exclude_paths: Iterable[Path] | None = None,
    ) -> list[Path]:
        """입력 파일·디렉터리에서 격리·제외 경로를 걸러 결정론적 정렬된 마크다운 파일 목록을 반환한다."""
        excluded_list = list(exclude_paths or ())
        excluded_resolved = {safe_resolve_path(excluded_path) for excluded_path in excluded_list}
        excluded_identities = {
            identity
            for excluded_path in excluded_list
            if (identity := _stat_identity_if_exists(excluded_path)) is not None
        }
        context = _DiscoveryContext(
            excluded_resolved=excluded_resolved,
            excluded_identities=excluded_identities,
        )

        for raw_path in raw_paths:
            if not raw_path.strip():
                raise ValueError("검사 대상 경로가 비어 있습니다")
            self._collect_single_input(Path(raw_path), raw_path, context)

        context.collected_pairs.sort(key=lambda pair: _normalized_sort_key(pair[0], pair[1]))
        self._discovered_roots = context.discovered_roots
        return [display_path for _, display_path in context.collected_pairs]

    def _collect_single_input(
        self,
        input_path: Path,
        raw_path: str,
        context: _DiscoveryContext,
    ) -> None:
        if _is_quarantined_symlink_target(input_path):
            return
        resolved_input = safe_resolve_path(input_path)
        if is_quarantined_backup_path(resolved_input):
            return
        if not input_path.exists():
            raise FileNotFoundError(f"경로를 찾을 수 없습니다: {raw_path}")

        if input_path.is_dir():
            self._walk_directory(input_path, context)
            return

        input_stat = _validate_regular_file(input_path)
        input_identity = _file_identity(input_stat)
        if not context.is_excluded_or_seen(resolved_input, input_identity):
            context.record(resolved_input, input_path, input_identity)

    def _walk_directory(self, directory_path: Path, context: _DiscoveryContext) -> None:
        resolved_root = safe_resolve_path(directory_path)
        excluded_lower = {name.lower() for name in self._excluded_dirs}
        for current_root, dirnames, filenames in os.walk(
            str(directory_path),
            topdown=True,
            onerror=_raise_walk_error,
            followlinks=False,
        ):
            dirnames[:] = sorted(
                dirname
                for dirname in dirnames
                if dirname.lower() not in excluded_lower and not dirname.lower().endswith(".bak")
            )
            root_path = Path(current_root)
            for filename in sorted(filenames):
                markdown_path = root_path / filename
                self._consider_directory_file(markdown_path, resolved_root, context)

    def _consider_directory_file(
        self,
        markdown_path: Path,
        resolved_root: Path,
        context: _DiscoveryContext,
    ) -> None:
        if markdown_path.suffix.lower() not in MARKDOWN_EXTENSIONS:
            return
        if _is_quarantined_symlink_target(markdown_path):
            return
        resolved_candidate = safe_resolve_path(markdown_path)
        if is_quarantined_backup_path(resolved_candidate):
            return
        _ensure_within_allowed_root(resolved_candidate, resolved_root, self._excluded_dirs, markdown_path)
        candidate_stat = _validate_regular_file(markdown_path)
        candidate_identity = _file_identity(candidate_stat)
        if context.is_excluded_or_seen(resolved_candidate, candidate_identity):
            return
        context.record(resolved_candidate, markdown_path, candidate_identity, allowed_root=resolved_root)

    def read_document(self, path: Path, *, allowed_root: Path | None = None) -> SourceDocument:
        """단일 fd 열기(`O_NONBLOCK`) + `fstat(S_ISREG)` + 열린 fd 커널 경로 `.bak`/루트 재검증 후 UTF-8 문서를 읽는다."""
        resolved_allowed_root = (
            safe_resolve_path(allowed_root) if allowed_root is not None else self._discovered_roots.get(path)
        )
        if _is_quarantined_symlink_target(path):
            raise QuarantinedBackupError(f"격리된 *.bak 파일은 열람할 수 없습니다: {path}", source_path=str(path))
        resolved_path = safe_resolve_path(path)
        if is_quarantined_backup_path(resolved_path):
            raise QuarantinedBackupError(f"격리된 *.bak 파일은 열람할 수 없습니다: {path}", source_path=str(path))
        if resolved_allowed_root is not None:
            _ensure_within_allowed_root(resolved_path, resolved_allowed_root, self._excluded_dirs, path)

        open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        try:
            file_descriptor = os.open(str(path), open_flags)
        except OSError as exc:
            raise DocumentReadError(f"파일 열기 실패({path}): {exc}", source_path=str(path)) from exc

        return self._read_from_open_descriptor(file_descriptor, path, allowed_root=resolved_allowed_root)

    def _read_from_open_descriptor(
        self,
        file_descriptor: int,
        display_path: Path,
        *,
        allowed_root: Path | None = None,
    ) -> SourceDocument:
        try:
            descriptor_stat = os.fstat(file_descriptor)
            if not stat.S_ISREG(descriptor_stat.st_mode):
                raise NonRegularFileError(
                    f"일반 파일이 아닌 특수 파일(FIFO/디바이스/소켓)은 읽을 수 없습니다: {display_path}",
                    source_path=str(display_path),
                )
            actual_descriptor_path = _resolve_open_descriptor_path(file_descriptor, display_path)
            if is_quarantined_backup_path(actual_descriptor_path):
                raise QuarantinedBackupError(
                    f"격리된 *.bak 대상으로 연결된 파일은 열람할 수 없습니다: {display_path}",
                    source_path=str(display_path),
                )
            if allowed_root is not None:
                _ensure_within_allowed_root(actual_descriptor_path, allowed_root, self._excluded_dirs, display_path)
        except Exception:
            os.close(file_descriptor)
            raise

        try:
            with os.fdopen(file_descriptor, "r", encoding="utf-8-sig") as source_stream:
                lines = tuple(source_stream.readlines())
        except UnicodeDecodeError as exc:
            raise DocumentReadError(
                f"UTF-8 디코딩 실패({display_path}, byte {exc.start}): {exc.reason}",
                source_path=str(display_path),
            ) from exc
        except OSError as exc:
            raise DocumentReadError(f"파일 읽기 실패({display_path}): {exc}", source_path=str(display_path)) from exc

        return SourceDocument(source_path=str(display_path), lines=lines)


def collect_markdown_files(
    raw_paths: Iterable[str],
    exclude_paths: Iterable[Path] | None = None,
) -> list[Path]:
    """기존 호환 함수 API: 기본 `SafeLocalFileSystem`으로 마크다운 파일 목록을 수집한다."""
    return SafeLocalFileSystem().collect_markdown_files(raw_paths=raw_paths, exclude_paths=exclude_paths)


# ======== 노트 ========
# 1 Python 3.9/3.10+ ELOOP 호환성 및 다중 홉 깨진 `.bak` 심링크 차단 (EC-06 · MITRE CWE-59/CWE-367)
#   설명: Python 3.10+에서 `Path.resolve(strict=False)`는 순환 심링크에서 예외를 발생시키지 않고 원본 경로를 반환하므로,
#   `resolve(strict=True)`로 Py3.9 `RuntimeError`와 Py3.10+ `OSError(ELOOP)`를 모두 탐지하고 `FileNotFoundError`인 깨진 심링크만
#   `resolve(strict=False)`로 최종 대상 경로까지 추적해 다중 홉 깨진 `.bak` 심링크 우회도 차단한다.
#   관련: tests/test_advanced_quality.py(EC-06, 다중 홉 `.bak` 심링크), reqlint/ports/filesystem.py
#   개념: 호환성 예외 변환, 순환 심링크 방어, 다중 홉 격리 검증
# 2 CWE-367 TOCTOU 커널 fd 경로 검증 및 POSIX Fail-Closed (OWASP ASVS v5.0 5.3.2 · MITRE CWE-367)
#   설명: `os.open()` 직후 열린 fd에 macOS `fcntl.F_GETPATH` 또는 Linux `/proc/self/fd/<fd>`(`is_symlink()` + ` (deleted)` 제거)를
#   조회해 `.bak` 및 스캔 루트 이탈 여부를 1바이트도 읽기 전에 검증한다. POSIX에서 커널 fd 검증이 모두 실패하면 경로명 폴백으로
#   열리지 않고 즉시 `DocumentReadError`로 fail-closed 차단한다.
#   관련: tests/test_fault_and_concurrency.py(CC-2, test_cc2b_deterministic_fd_kernel_path_and_fallbacks), MITRE CWE-367
#   개념: TOCTOU 방어, 파일 디스크립터 재검증, Fail-Closed
# 3 루트-리프 컴포넌트별 심링크 `.bak` 체인 추적 (MITRE CWE-59 · NIST SP 800-218 SSDF PW.5)
#   설명: 리프 심링크만 추적하면 `alias_dir -> mid.bak -> real`이나 `alias_to_bak/../real/srs.md`처럼 상위 디렉터리 심링크가
#   `.bak`을 경유하는 우회를 놓친다. 루트부터 모든 구성요소를 `os.lstat`/`os.readlink`로 전개해 어느 홉이라도 `.bak`이면 즉시 차단하고
#   40홉 초과 또는 `readlink` 실패 시 `DocumentReadError`로 fail-closed 처리한다.
#   관련: tests/test_advanced_quality.py(test_r2_dangling_bak_symlink_on_require_trace_raises_quarantined_error), MITRE CWE-59
#   개념: 컴포넌트별 심링크 전개, 상위 경로 격리, Fail-Closed
# 4 디렉터리 스캔 루트 격납 및 제외 디렉터리 우회 차단 (MITRE CWE-22/CWE-59/CWE-367 · OWASP ASVS v5.0 5.2.5)
#   설명: 디렉터리 스캔 시 파일 심링크가 `resolved_root`를 벗어나거나 `.git`/`.venv`/`node_modules` 등 제외 디렉터리를 가리키면
#   탐색 단계와 `os.open()` 후 커널 fd 경로 단계 모두에서 `DocumentReadError`로 차단한다. macOS APFS 대소문자 차이는
#   `os.path.samefile` 조상 비교로 오탐 없이 정합성을 유지한다.
#   관련: reqlint/cli/app.py, tests/test_advanced_quality.py, MITRE CWE-22
#   개념: 경로 탈출 차단(Path Traversal), 신뢰 경계, 제외 디렉터리 불변식
# 5 POSIX inode 정체성(`st_dev`, `st_ino`) 기반 중복 제거·자기참조 차단 (MITRE CWE-178/CWE-59 · 데이터 중심 어플리케이션 설계)
#   설명: macOS APFS 대소문자 변형(`SRS.md`/`srs.md`)이나 하드링크는 경로 문자열이 달라도 동일 파일을 가리키므로
#   `(st_dev, st_ino)` 정체성을 병행 추적해 중복 제거, `--require-trace` 자기참조 검사(EC-19), `exclude_paths` 제외를 일관 유지한다.
#   관련: tests/test_advanced_quality.py(EC-19), MITRE CWE-178
#   개념: inode 정체성, 대소문자 비구분 파일시스템, 하드링크 중복 제거

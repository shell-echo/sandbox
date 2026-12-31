"""DeerFlow ``Sandbox`` and ``SandboxProvider`` adapter backed by shell-echo/sandbox.

Configure in DeerFlow's ``config.yaml``::

    # Legacy /instances mode (default, 100% backward compatible):
    sandbox:
      use: sandbox.deerflow:DeerFlowSandboxProvider
      endpoint: http://127.0.0.1:8080
      bash_command_timeout: 120

    # Composable workspaces mode (coding-dev base + WarmPool + on-demand slots & snapshots):
    sandbox:
      use: sandbox.deerflow:DeerFlowSandboxProvider
      backend: composable
      endpoint: http://127.0.0.1:8080
      api_token: $SANDBOX_TOKEN
      base_capability: coding-dev
      bash_command_timeout: 120
"""

import atexit
import base64
import errno
import fnmatch
import hashlib
import io
import logging
import math
import os
import posixpath
import re
import shlex
import stat
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
import urllib.error
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

try:
    from deerflow.config import get_app_config
    from deerflow.config.paths import VIRTUAL_PATH_PREFIX
    from deerflow.sandbox.sandbox import Sandbox
    from deerflow.sandbox.sandbox_provider import SandboxProvider
    from deerflow.sandbox.search import GrepMatch, path_matches, truncate_line
except ImportError as exc:  # pragma: no cover - requires deerflow-harness
    raise ImportError(
        "sandbox.deerflow requires DeerFlow's harness package ('deerflow-harness') to be installed."
    ) from exc

# Optional helpers introduced in newer DeerFlow harness releases; fall back cleanly
# when running against DeerFlow 2.0 harness checkouts that omit these submodules.
try:
    from deerflow.sandbox.download import DEFAULT_DOWNLOAD_LIMIT, download_limit
except ImportError:
    DEFAULT_DOWNLOAD_LIMIT = 50 * 1024 * 1024

    def download_limit(max_bytes: int | None, default_limit: int) -> int:
        if max_bytes is None:
            return default_limit
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer or None")
        return min(max_bytes, default_limit)

try:
    from deerflow.sandbox.exceptions import SandboxCapacityExceededError
except ImportError:
    try:
        from deerflow.sandbox.exceptions import SandboxError as _DeerFlowSandboxError
    except ImportError:
        _DeerFlowSandboxError = RuntimeError  # type: ignore[misc,assignment]

    class SandboxCapacityExceededError(_DeerFlowSandboxError):  # type: ignore[valid-type,misc]
        def __init__(self, message: str, **details: Any) -> None:
            if _DeerFlowSandboxError is not RuntimeError:
                super().__init__(message, details or None)
            else:
                super().__init__(message)
            self.details = details

try:
    from deerflow.sandbox.identity import derive_sandbox_scope_token
except ImportError:
    def derive_sandbox_scope_token(*, user_id: str, thread_id: str) -> str:
        digest = hashlib.sha256(
            f"{len(user_id)}:{user_id}:{len(thread_id)}:{thread_id}".encode("utf-8")
        ).hexdigest()[:16]
        return f"df-{digest}"

try:
    from deerflow.sandbox.read_failure import ReadFailureText
except ImportError:
    class ReadFailureText(str):
        pass

try:
    from deerflow.sandbox.read_file_contract import split_file_lines
except ImportError:
    def split_file_lines(content: str) -> list[str]:
        if not content:
            return []
        lines = content.split("\n")
        if lines[-1] == "":
            lines.pop()
        return [line.rstrip("\r") for line in lines]

_FALLBACK_REPO_IGNORE_PATTERNS = (
    ".git",
    ".svn",
    ".hg",
    ".bzr",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".env",
    "env",
    ".tox",
    ".nox",
    ".eggs",
    "*.egg-info",
    "site-packages",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".output",
    ".turbo",
    "target",
    "out",
    ".idea",
    ".vscode",
    "*.swp",
    "*.swo",
    "*~",
    ".project",
    ".classpath",
    ".settings",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*.lnk",
    ".coverage",
    "coverage",
    ".nyc_output",
    "htmlcov",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
)
_FALLBACK_USER_DATA_PATTERNS = ("*.log", "*.tmp", "*.temp", "*.bak", "*.cache", ".cache", "logs")
_FALLBACK_STAGING_PATTERNS = (".upload-*.part",)
_DF_FIND_STATUS_PREFIX = "__DF_FIND_STATUS__:"
_DF_FIND_MISSING = "missing"
_DF_FIND_NOTADIR = "notadir"
_DF_FIND_OK = (0, 141)
_DF_SEARCH_STATUS_PREFIX = "__DF_SEARCH_STATUS__:"
_DF_SEARCH_MISSING = "missing"
_DF_SEARCH_OK_STATUSES: dict[str, tuple[int, ...]] = {
    "grep": (0, 1, 141),
    "find": (0, 141),
}
_DF_SEARCH_READ_ERROR_STATUS: dict[str, int] = {"grep": 2, "find": 1}


class _RemoteSearchOutput(NamedTuple):
    text: str
    truncated: bool


def _fallback_uses_content_rules(*, glob: str | None, user_data: bool) -> bool:
    return user_data or (
        glob is not None
        and any(
            fnmatch.fnmatchcase(part, candidate)
            for part in glob.split("/")
            for candidate in _FALLBACK_USER_DATA_PATTERNS
        )
    )


try:
    from deerflow.sandbox.remote_list_dir import parse_remote_list_dir_output, remote_list_dir_command
except ImportError:
    def remote_list_dir_command(
        path: str,
        max_depth: int | None = None,
        *,
        limit: int = 500,
        user_data: bool = False,
        name_glob: str | None = None,
        files_only: bool = False,
        glob: str | None = None,
    ) -> str:
        quoted = shlex.quote(path)
        n = int(limit)
        if _fallback_uses_content_rules(glob=glob, user_data=user_data):
            patterns = (*_FALLBACK_REPO_IGNORE_PATTERNS, *_FALLBACK_STAGING_PATTERNS)
        else:
            patterns = (
                *_FALLBACK_REPO_IGNORE_PATTERNS,
                *_FALLBACK_USER_DATA_PATTERNS,
                *_FALLBACK_STAGING_PATTERNS,
            )
        ignored = " -o ".join(f"-name {shlex.quote(pattern)}" for pattern in patterns)
        prune = f"\\( {ignored} \\) -prune -o " if ignored else ""
        depth = f"-maxdepth {int(max_depth)} " if max_depth is not None else ""
        type_test = "-type f" if files_only else "\\( -type f -o -type d \\)"
        name_clause = f"-name {shlex.quote(name_glob)} " if name_glob else ""
        root_print = "" if max_depth is None else f"printf '%s\\n' {quoted}; "
        not_a_dir = (
            f"if [ ! -d {quoted} ]; then printf '%s\\n' {_DF_FIND_STATUS_PREFIX}{_DF_FIND_NOTADIR}; exit 1; fi; "
            if max_depth is None
            else ""
        )
        return (
            f"set +e; ( if [ ! -e {quoted} ]; then printf '%s\\n' {_DF_FIND_STATUS_PREFIX}{_DF_FIND_MISSING}; exit 1; fi; "
            f"{not_a_dir}"
            f"_st=/tmp/df_find_$$; "
            f"{{ {root_print}find -H {quoted} -mindepth 1 {depth}{prune}{type_test} {name_clause}-print 2>/dev/null; "
            f'echo $? > "$_st"; }} | head -n {n}; '
            f'st=$(cat "$_st" 2>/dev/null); '
            f"printf '\\n%s\\n' {_DF_FIND_STATUS_PREFIX}$st; "
            f'rm -f "$_st"; exit "${{st:-126}}" )'
        )

    def parse_remote_list_dir_output(
        stdout: str | None,
        resolved: str,
        *,
        pipeline_exit_code: int | None = None,
        user_data: bool = False,
    ) -> list[str]:
        lines = (stdout or "").split("\n")
        if lines and lines[-1] == "":
            lines.pop()

        find_status: int | None = None
        if lines and lines[-1].startswith(_DF_FIND_STATUS_PREFIX):
            raw = lines.pop()[len(_DF_FIND_STATUS_PREFIX) :]
            if raw == _DF_FIND_MISSING:
                raise FileNotFoundError(resolved)
            if raw == _DF_FIND_NOTADIR:
                raise NotADirectoryError(resolved)
            try:
                find_status = int(raw)
            except ValueError:
                find_status = None
            if lines and lines[-1] == "":
                lines.pop()

        if find_status is None:
            if pipeline_exit_code is not None and pipeline_exit_code not in (*_DF_FIND_OK, 1):
                raise OSError(f"Failed to list_dir {resolved}: command exited with code {pipeline_exit_code}")
            raise OSError(f"Failed to list_dir {resolved}: find status marker missing")

        entries = [line for line in lines if line]
        if find_status == 1:
            raise OSError(f"Failed to list_dir {resolved}: find exited with code 1")
        if find_status not in _DF_FIND_OK:
            raise OSError(f"Failed to list_dir {resolved}: command exited with code {find_status}")
        if not entries:
            raise FileNotFoundError(resolved)

        root = resolved.rstrip("/") or "/"
        prefix = "/" if root == "/" else f"{root}/"
        kept: list[str] = []
        for entry in entries:
            if entry.rstrip("/") == root:
                kept.append(entry)
            elif entry.startswith(prefix):
                if not should_ignore_path_under_root(entry, root, user_data=user_data):
                    kept.append(entry)
            else:
                kept.append(entry)
        return kept

try:
    from deerflow.sandbox.remote_search import parse_remote_search_output, remote_search_command
except ImportError:
    def remote_search_command(search: str, root: str, *, limit: int = 100) -> str:
        quoted = shlex.quote(root)
        n = int(limit) + 1
        return (
            f"set +e; ( if [ ! -e {quoted} ]; then printf '%s\\n' {_DF_SEARCH_STATUS_PREFIX}{_DF_SEARCH_MISSING}; exit 0; fi; "
            f'_st=/tmp/df_search_$$; {{ {search}; echo $? > "$_st"; }} | head -n {n}; '
            f'st=$(cat "$_st" 2>/dev/null); rm -f "$_st"; '
            f"printf '\\n%s\\n' {_DF_SEARCH_STATUS_PREFIX}\"$st\"; exit 0 )"
        )

    def parse_remote_search_output(
        stdout: str | None,
        root: str,
        *,
        tool: str = "grep",
        limit: int = 100,
    ) -> _RemoteSearchOutput:
        lines = (stdout or "").split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        if not lines or not lines[-1].startswith(_DF_SEARCH_STATUS_PREFIX):
            raise OSError(f"Failed to {tool} under {root}: search status marker missing")
        raw = lines.pop()[len(_DF_SEARCH_STATUS_PREFIX) :]
        if raw == _DF_SEARCH_MISSING:
            raise FileNotFoundError(root)
        if lines and lines[-1] == "":
            lines.pop()
        try:
            status = int(raw)
        except ValueError:
            raise OSError(f"Failed to {tool} under {root}: search status unavailable") from None
        ok_statuses = _DF_SEARCH_OK_STATUSES.get(tool, (0, 141))
        if status in ok_statuses:
            return _RemoteSearchOutput("\n".join(lines[:limit]), len(lines) > limit)
        if status == _DF_SEARCH_READ_ERROR_STATUS.get(tool):
            raise OSError(f"Failed to {tool} under {root}: {tool} exited with code {status}")
        raise OSError(f"Failed to {tool} under {root}: command exited with code {status}")

try:
    from deerflow.sandbox.command_scope import (
        CommandScopeCancelled,
        CommandScopes,
        current_command_scope,
    )
except ImportError:
    class CommandScopeCancelled(RuntimeError):  # type: ignore[no-redef]
        """An explicitly cancelled execution must not start or retry commands."""

    @dataclass
    class _FallbackCommandScope:
        token: str = field(default_factory=lambda: uuid.uuid4().hex)
        cancelled: threading.Event = field(default_factory=threading.Event)
        cleaned: threading.Event = field(default_factory=threading.Event)
        lock: threading.Lock = field(default_factory=threading.Lock)
        processes: list[Any] = field(default_factory=list)

        def check(self) -> None:
            if self.cancelled.is_set():
                raise CommandScopeCancelled("Sandbox execution was cancelled")

    class CommandScopes:  # type: ignore[no-redef]
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._scopes: dict[str, _FallbackCommandScope] = {}

        def get(self, owner: str) -> _FallbackCommandScope:
            with self._lock:
                scope = self._scopes.get(owner)
                if scope is None:
                    scope = self._scopes[owner] = _FallbackCommandScope()
                return scope

        def find(self, owner: str) -> _FallbackCommandScope | None:
            with self._lock:
                return self._scopes.get(owner)

        def request_cancel(self, owner: str) -> None:
            self.get(owner).cancelled.set()

        def release(self, owner: str) -> None:
            with self._lock:
                self._scopes.pop(owner, None)

    def current_command_scope(sandbox: object | None = None) -> Any | None:  # type: ignore[misc]
        del sandbox
        return None

try:
    from deerflow.sandbox.sandbox import CommandOutput
except ImportError:
    class CommandOutput(str):
        exit_code: int

        def __new__(cls, text: str, *, exit_code: int = 0) -> "CommandOutput":
            obj = super().__new__(cls, text)
            obj.exit_code = exit_code
            return obj

try:
    from deerflow.sandbox.sandbox import _validate_extra_env
except ImportError:
    _ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    def _validate_extra_env(env: dict[str, str] | None) -> None:
        if env is None:
            return
        for k, v in env.items():
            if not isinstance(k, str) or not _ENV_KEY_RE.fullmatch(k):
                raise ValueError(f"invalid env key: {k!r}")
            if not isinstance(v, str) or "\x00" in v:
                raise ValueError(f"invalid env value for {k!r}")

try:
    from deerflow.sandbox.search import is_user_data_path
except ImportError:
    def is_user_data_path(path: str) -> bool:
        prefix = VIRTUAL_PATH_PREFIX.rstrip("/")
        norm = posixpath.normpath(path.replace("\\", "/"))
        if norm.startswith("//"):
            norm = "/" + norm.lstrip("/")
        return norm == prefix or norm.startswith(f"{prefix}/")

try:
    from deerflow.sandbox.search import should_ignore_path_under_root
except ImportError:
    try:
        from deerflow.sandbox.search import should_ignore_path as _should_ignore_path
    except ImportError:
        _should_ignore_path = None

    def should_ignore_path_under_root(
        path: str,
        root: str,
        *,
        glob: str | None = None,
        user_data: bool = False,
    ) -> bool:
        root_clean = posixpath.normpath((root or "/").replace("\\", "/"))
        if root_clean.startswith("//"):
            root_clean = "/" + root_clean.lstrip("/")
        path_clean = posixpath.normpath((path or "").replace("\\", "/")) if path else ""
        if path_clean.startswith("//"):
            path_clean = "/" + path_clean.lstrip("/")
        if path_clean == root_clean:
            return False
        prefix = "/" if root_clean == "/" else f"{root_clean}/"
        rel = path_clean[len(prefix) :] if path_clean.startswith(prefix) else path_clean
        use_content_rules = _fallback_uses_content_rules(glob=glob, user_data=user_data)
        if _should_ignore_path is not None and not use_content_rules:
            return bool(_should_ignore_path(rel))
        patterns = (
            (*_FALLBACK_REPO_IGNORE_PATTERNS, *_FALLBACK_STAGING_PATTERNS)
            if use_content_rules
            else (
                *_FALLBACK_REPO_IGNORE_PATTERNS,
                *_FALLBACK_USER_DATA_PATTERNS,
                *_FALLBACK_STAGING_PATTERNS,
            )
        )
        for seg in rel.split("/"):
            if not seg:
                continue
            if any(fnmatch.fnmatchcase(seg, pat) for pat in patterns):
                return True
        return False

from .client import (
    MAX_EXEC_TIMEOUT_SECONDS,
    CodeContextDeleteResult,
    ComposableCapability,
    ComposableEnsureResult,
    ComposableGrant,
    ComposableGrantRevokeResult,
    ComposableSlot,
    ComposableSlotDetachResult,
    ComposableSnapshot,
    ComposableSnapshotDeleteResult,
    ComposableWorkspace,
    ComposableWorkspaceSession,
    ExecJobSnapshot,
    ExecResult,
    SandboxClient,
    SandboxError,
    SandboxSession,
    WorkspaceCodeContextInfo,
    WorkspaceCodeExecutionResult,
    _is_exec_job_unsupported,
    _is_file_transfer_unsupported,
    _is_native_file_path,
    _validate_capability_id,
)

logger = logging.getLogger(__name__)

DEFAULT_ENDPOINT = "http://127.0.0.1:8080"
DEFAULT_BACKEND = "instances"
VALID_BACKENDS = frozenset({"instances", "composable"})
DEFAULT_BASE_CAPABILITY = "coding-dev"
DEFAULT_REQUEST_TIMEOUT = 60.0
DEFAULT_COMMAND_TIMEOUT = 120.0
DEFAULT_VOLUME_PREFIX = "df-ws-"
DEFAULT_VOLUME_KEY_VERSION = "v1"
DEFAULT_WORKSPACE_BUSY_RETRIES = 3
DEFAULT_WORKSPACE_BUSY_BACKOFF = 0.5
DEFAULT_SKILLS_CONTAINER_PATH = "/mnt/skills"
_BOOTSTRAP_COMMAND = (
    "mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs"
)
_VOLUME_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_VALID_VOLUME_KEY_VERSIONS = frozenset({"v1", "v2"})
_MAX_SYNC_FILES = 256
_MAX_SYNC_FILE_BYTES = 20 * 1024 * 1024
_MAX_SYNC_TOTAL_BYTES = 64 * 1024 * 1024
_MAX_SYNC_LISTING_BYTES = 256 * 1024
_SYNC_DEADLINE_SECONDS = 30.0
_NATIVE_MAX_SYNC_FILES = 2000
_NATIVE_MAX_SYNC_FILE_BYTES = 50 * 1024 * 1024
_NATIVE_MAX_SYNC_ARCHIVE_BYTES = 64 * 1024 * 1024
_NATIVE_SYNC_DEADLINE_SECONDS = 120.0
_TERMINAL_EXEC_JOB_STATES = frozenset({"exited", "timed_out", "idle_timed_out", "cancelled", "failed"})
_FORBIDDEN_SKILLS_TOP_DIRS = frozenset(
    {
        "",
        "bin",
        "boot",
        "dev",
        "etc",
        "home",
        "lib",
        "lib64",
        "proc",
        "root",
        "run",
        "sbin",
        "sys",
        "tmp",
        "usr",
        "var",
    }
)
_WORKSPACE_SYNC_IGNORED_DIRS = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
)
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_SKILL_CATEGORIES = ("public", "custom", "legacy", "integrations")


def _cfg_get(
    cfg: Any,
    key: str,
    *,
    explicit: Any = None,
    default: Any = None,
    env_var: str | None = None,
    extra_keys: tuple[str, ...] = (),
) -> Any:
    """Resolve one provider option with strict precedence:

    explicit kwarg > cfg.options[key] > legacy top-level cfg.<key> > env var > default.
    """
    options: Mapping[str, Any] | None = None
    if cfg is not None:
        raw_opts = getattr(cfg, "options", None)
        if raw_opts is not None:
            if not isinstance(raw_opts, Mapping):
                raise ValueError(f"sandbox.options must be a mapping, got {type(raw_opts).__name__}")
            options = raw_opts

    if explicit is not None:
        return explicit

    keys = (key, *extra_keys)
    if options is not None:
        for k in keys:
            if k in options and options[k] is not None:
                return options[k]

    if cfg is not None:
        for k in keys:
            val = getattr(cfg, k, None)
            if val is not None:
                return val

    if env_var is not None:
        env_val = os.environ.get(env_var)
        if env_val is not None and env_val != "":
            return env_val

    return default


def _validate_skills_root(raw: str) -> str:
    if not isinstance(raw, str) or not raw or "\x00" in raw or "\r" in raw or "\n" in raw:
        raise ValueError(f"invalid skills container path: {raw!r}")
    normalized_raw = raw.replace("\\", "/")
    if not normalized_raw.startswith("/"):
        raise ValueError(f"skills container path must be absolute: {raw!r}")
    if any(seg == ".." for seg in normalized_raw.split("/")):
        raise ValueError(f"skills container path must not contain '..': {raw!r}")
    norm = posixpath.normpath(normalized_raw)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if norm == "/" or norm == "/mnt":
        raise ValueError(f"skills container path cannot be a system mount root: {raw!r}")
    parts = [p for p in norm.split("/") if p]
    if not parts or parts[0] in _FORBIDDEN_SKILLS_TOP_DIRS:
        raise ValueError(f"skills container path cannot reside under system root '/{parts[0] if parts else ''}': {raw!r}")
    user_data_root = VIRTUAL_PATH_PREFIX.rstrip("/")
    if (
        norm == user_data_root
        or norm.startswith(f"{user_data_root}/")
        or user_data_root.startswith(f"{norm}/")
    ):
        raise ValueError(
            f"skills container path {raw!r} must not overlap user-data root {user_data_root!r}"
        )
    return norm


def _get_deerflow_paths() -> Any | None:
    try:
        from deerflow.config.paths import get_paths

        return get_paths()
    except Exception:
        return None


def _resolve_host_thread_dir(
    paths: Any, method_name: str, thread_id: str, user_id: str
) -> Path | None:
    fn = getattr(paths, method_name, None)
    if not callable(fn):
        return None
    try:
        res = fn(thread_id, user_id=user_id or None)
    except TypeError:
        res = fn(thread_id)
    except Exception:
        return None
    return Path(res) if res is not None else None


def _validate_sync_rel_parts(rel_posix: str) -> tuple[str, ...]:
    if not rel_posix or rel_posix.startswith("/") or "\\" in rel_posix or "\x00" in rel_posix:
        raise ValueError(f"Unsafe relative sync path: {rel_posix!r}")
    parts = rel_posix.split("/")
    for part in parts:
        if (
            part in {"", ".", ".."}
            or ":" in part
            or part.partition(".")[0].rstrip(" ").upper() in _WINDOWS_RESERVED_NAMES
            or part.endswith((" ", "."))
        ):
            raise ValueError(f"Unsafe sync path component: {part!r}")
    return tuple(parts)


def _sync_name_key(name: str) -> str:
    return unicodedata.normalize("NFC", name.casefold())


def _is_link_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    is_junc = getattr(p, "is_junction", None)
    if callable(is_junc):
        try:
            return bool(is_junc())
        except OSError:
            return True
    return False


def _ambiguous_rel_paths(rel_paths: Sequence[str | None]) -> set[str]:
    components: dict[tuple[int, str], tuple[str, int]] = {}
    ambiguous: set[int] = set()
    path_nodes: dict[str, list[int]] = {}
    for rel in rel_paths:
        if rel is None:
            continue
        try:
            parts = _validate_sync_rel_parts(rel)
        except ValueError:
            continue
        parent = 0
        nodes = path_nodes.setdefault(rel, [])
        for part in parts:
            key = (parent, _sync_name_key(part))
            spelling, node = components.setdefault(key, (part, len(components) + 1))
            if spelling != part:
                ambiguous.add(node)
            nodes.append(node)
            parent = node
    return {p for p, nodes in path_nodes.items() if ambiguous.intersection(nodes)}


def _safe_host_destination(root: Path, parts: tuple[str, ...]) -> Path:
    if _is_link_or_junction(root):
        raise ValueError(f"Symlinked destination root: {root}")
    resolved_root = root.resolve()
    target = resolved_root.joinpath(*PurePosixPath(*parts).parts)
    # Check every component strictly below the trusted resolved root for symlinks/junctions
    # (so OS-level root aliases like /var -> /private/var on macOS remain valid while
    # symlinks inside the thread directory are strictly blocked).
    cur = resolved_root
    for part in parts:
        if cur.is_dir():
            key = _sync_name_key(part)
            with os.scandir(cur) as entries:
                if any(entry.name != part and _sync_name_key(entry.name) == key for entry in entries):
                    raise ValueError(f"Destination aliases existing path under {cur}")
        cur = cur / part
        if cur.exists() or _is_link_or_junction(cur):
            if _is_link_or_junction(cur):
                raise ValueError(f"Symlinked destination component: {cur}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        st = target.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Destination is not a regular file: {target}")
    return target


def _resolve_abs_path(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("path must be a non-empty string without null bytes")
    normalized = path.replace("\\", "/")
    if not normalized.startswith("/"):
        raise ValueError(f"path must be absolute: '{path}'")
    if any(segment == ".." for segment in normalized.split("/")):
        raise PermissionError(f"Access denied: path traversal detected in '{path}'")
    return posixpath.normpath(normalized)


def _resolve_download_path(path: str) -> str:
    normalized = _resolve_abs_path(path)
    allowed = VIRTUAL_PATH_PREFIX.rstrip("/")
    if normalized != allowed and not normalized.startswith(f"{allowed}/"):
        raise PermissionError(f"Access denied: path must be under '{VIRTUAL_PATH_PREFIX}': '{path}'")
    return normalized


def _pack_trees_to_tar(
    sources: Sequence[tuple[Path | None, str, frozenset[str]]],
    *,
    max_files: int,
    max_file_bytes: int,
    max_archive_bytes: int,
    deadline: float,
    dereference_intra_category_symlinks: bool = False,
    strict: bool = False,
    include_empty_roots: bool = False,
    skip_unchanged_digests: dict[str, bytes] | None = None,
    digest_remote_prefix: str | None = None,
) -> tuple[bytes, int, int, dict[str, bytes]]:
    """Pack one or more host directory trees into a single POSIX tar archive.

    Returns ``(tar_bytes, file_count, total_content_bytes, new_upload_digests)``.
    When ``strict=True``, any escaping/broken symlink, non-regular file, or
    file/byte/archive/deadline overflow raises ``RuntimeError`` (fail closed).
    """
    buf = io.BytesIO()
    file_count = 0
    total_bytes = 0
    new_digests: dict[str, bytes] = {}
    seen_arcnames: set[str] = set()
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)

    def _add_dir(tf: tarfile.TarFile, arcname: str) -> None:
        if arcname in seen_arcnames:
            return
        ti = tarfile.TarInfo(name=arcname)
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        ti.uid = 0
        ti.gid = 0
        ti.uname = ""
        ti.gname = ""
        tf.addfile(ti)
        seen_arcnames.add(arcname)

    def _add_reg(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int) -> None:
        nonlocal file_count, total_bytes
        if arcname in seen_arcnames:
            if strict:
                raise RuntimeError(f"Duplicate archive entry: {arcname!r}")
            return
        ti = tarfile.TarInfo(name=arcname)
        ti.type = tarfile.REGTYPE
        ti.size = len(data)
        ti.mode = (mode & 0o777) or 0o644
        ti.uid = 0
        ti.gid = 0
        ti.uname = ""
        ti.gname = ""
        tf.addfile(ti, io.BytesIO(data))
        seen_arcnames.add(arcname)
        file_count += 1
        total_bytes += len(data)
        if buf.tell() > max_archive_bytes:
            raise RuntimeError(
                f"archive exceeds limit of {max_archive_bytes} bytes"
            )

    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        limit_hit = False
        for host_root, arc_prefix, ignore_dirs in sources:
            if limit_hit:
                break
            if host_root is None or not host_root.exists() or not host_root.is_dir():
                if include_empty_roots:
                    _add_dir(tf, arc_prefix)
                continue
            if _is_link_or_junction(host_root):
                if strict:
                    raise RuntimeError(f"Symlinked source directory rejected: {host_root}")
                logger.warning("Skipping symlinked host directory during tar pack: %s", host_root)
                if include_empty_roots:
                    _add_dir(tf, arc_prefix)
                continue
            if include_empty_roots:
                _add_dir(tf, arc_prefix)

            resolved_root = host_root.resolve(strict=True)
            root_st = resolved_root.stat()
            stack: list[tuple[Path, tuple[str, ...], frozenset[tuple[int, int]]]] = [
                (resolved_root, (), frozenset({(root_st.st_dev, root_st.st_ino)}))
            ]

            while stack and not limit_hit:
                if time.monotonic() >= deadline:
                    if strict:
                        raise RuntimeError(f"Archive pack exceeded deadline for {arc_prefix!r}")
                    logger.warning("Host-to-sandbox tar sync reached deadline for %s", arc_prefix)
                    limit_hit = True
                    break

                cur_dir, rel_parts, ancestor_inodes = stack.pop()
                try:
                    with os.scandir(cur_dir) as it:
                        entries = sorted(it, key=lambda e: e.name)
                except OSError as exc:
                    if strict:
                        raise RuntimeError(f"Could not read directory {cur_dir}: {exc}") from exc
                    logger.warning("Skipping unreadable directory %s: %s", cur_dir, exc)
                    continue

                child_dirs: list[tuple[Path, tuple[str, ...], frozenset[tuple[int, int]]]] = []
                for entry in entries:
                    if time.monotonic() >= deadline:
                        if strict:
                            raise RuntimeError(f"Archive pack exceeded deadline for {arc_prefix!r}")
                        logger.warning("Host-to-sandbox tar sync reached deadline for %s", arc_prefix)
                        limit_hit = True
                        break
                    name = entry.name
                    if name in ignore_dirs:
                        continue
                    rel_posix = "/".join((*rel_parts, name))
                    try:
                        validated_parts = _validate_sync_rel_parts(rel_posix)
                    except ValueError as exc:
                        if strict:
                            raise RuntimeError(f"Unsafe path in archive source: {rel_posix!r}") from exc
                        continue

                    epath = Path(entry.path)
                    arcname = "/".join((arc_prefix, *validated_parts))
                    is_link = _is_link_or_junction(epath)

                    if is_link:
                        if not dereference_intra_category_symlinks:
                            continue
                        try:
                            resolved_target = epath.resolve(strict=True)
                        except (OSError, RuntimeError) as exc:
                            if strict:
                                raise RuntimeError(f"Broken or invalid symlink rejected: {epath}") from exc
                            continue
                        if not resolved_target.is_relative_to(resolved_root):
                            if strict:
                                raise RuntimeError(f"Symlink escapes category root {resolved_root}: {epath}")
                            continue
                        try:
                            target_st = resolved_target.lstat()
                        except OSError as exc:
                            if strict:
                                raise RuntimeError(f"Failed to stat symlink target {epath}: {exc}") from exc
                            continue
                        if stat.S_ISDIR(target_st.st_mode):
                            key = (target_st.st_dev, target_st.st_ino)
                            if key in ancestor_inodes:
                                if strict:
                                    raise RuntimeError(f"Symlink directory cycle rejected: {epath}")
                                continue
                            child_dirs.append((resolved_target, validated_parts, ancestor_inodes | {key}))
                            continue
                        if not stat.S_ISREG(target_st.st_mode):
                            if strict:
                                raise RuntimeError(f"Non-regular symlink target rejected: {epath}")
                            continue
                        read_path = resolved_target
                    elif entry.is_dir(follow_symlinks=False):
                        try:
                            dst = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        child_dirs.append(
                            (epath, validated_parts, ancestor_inodes | {(dst.st_dev, dst.st_ino)})
                        )
                        continue
                    elif entry.is_file(follow_symlinks=False):
                        read_path = epath
                    else:
                        if strict:
                            raise RuntimeError(f"Non-regular file rejected: {epath}")
                        continue

                    if file_count >= max_files:
                        if strict:
                            raise RuntimeError(f"Archive exceeds limit of {max_files} files")
                        logger.warning("Host-to-sandbox tar sync stopped at %d file limit", max_files)
                        limit_hit = True
                        break

                    try:
                        fd = os.open(read_path, open_flags)
                        with os.fdopen(fd, "rb") as fh:
                            opened_st = os.fstat(fh.fileno())
                            if not stat.S_ISREG(opened_st.st_mode):
                                if strict:
                                    raise RuntimeError(f"Source changed to non-regular file: {read_path}")
                                continue
                            if opened_st.st_size > max_file_bytes:
                                if strict:
                                    raise RuntimeError(
                                        f"File {epath.name!r} ({opened_st.st_size} bytes) exceeds limit of {max_file_bytes} bytes"
                                    )
                                logger.warning(
                                    "Skipping oversized host file %s (%d bytes) during sandbox restore",
                                    epath.name,
                                    opened_st.st_size,
                                )
                                continue
                            data = fh.read(max_file_bytes + 1)
                            file_mode = opened_st.st_mode
                    except OSError as exc:
                        if strict:
                            raise RuntimeError(f"Could not read source file {read_path}: {exc}") from exc
                        logger.warning("Could not read host file %s for sandbox restore: %s", read_path, exc)
                        continue

                    if len(data) > max_file_bytes or total_bytes + len(data) > max_archive_bytes:
                        if strict:
                            raise RuntimeError(
                                f"Archive payload exceeds size limit ({max_archive_bytes} bytes)"
                            )
                        logger.warning(
                            "Skipping oversized host file %s (%d bytes) during sandbox restore",
                            epath.name,
                            len(data),
                        )
                        continue

                    est_entry_bytes = 2048 + ((len(data) + 511) // 512) * 512
                    if buf.tell() + est_entry_bytes + 1024 > max_archive_bytes:
                        if strict:
                            raise RuntimeError(
                                f"archive exceeds limit of {max_archive_bytes} bytes"
                            )
                        logger.warning(
                            "Host-to-sandbox tar sync stopped at %d byte archive limit",
                            max_archive_bytes,
                        )
                        limit_hit = True
                        break

                    if (
                        skip_unchanged_digests is not None
                        and digest_remote_prefix is not None
                        and arc_prefix == "uploads"
                    ):
                        remote_path = posixpath.join(digest_remote_prefix, arcname)
                        digest = hashlib.sha256(data).digest()
                        if skip_unchanged_digests.get(remote_path) == digest:
                            continue
                        new_digests[remote_path] = digest

                    try:
                        _add_reg(tf, arcname, data, file_mode)
                    except RuntimeError:
                        if strict:
                            raise
                        logger.warning("Host-to-sandbox tar sync stopped at %d byte archive limit", max_archive_bytes)
                        limit_hit = True
                        break

                # Preserve sorted traversal order when popping from stack.
                stack.extend(reversed(child_dirs))

    tar_bytes = buf.getvalue()
    if len(tar_bytes) > max_archive_bytes:
        if strict:
            raise RuntimeError(f"Archive exceeds limit of {max_archive_bytes} bytes ({len(tar_bytes)} bytes)")
    return tar_bytes, file_count, total_bytes, new_digests


def _unpack_tar_to_host(
    archive_bytes: bytes,
    *,
    host_root: Path,
    ignore_dirs: frozenset[str],
    file_count: int,
    total_bytes: int,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
    deadline: float,
) -> tuple[int, int]:
    """Safely extract regular files from a sanitized tar archive to ``host_root``."""
    if not archive_bytes:
        return file_count, total_bytes

    entries: list[tuple[tarfile.TarInfo, str, tuple[str, ...]]] = []
    rel_candidates: list[str | None] = []
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if not member.isreg():
                continue
            raw_name = member.name.lstrip("./")
            if raw_name.startswith("/"):
                continue
            try:
                parts = _validate_sync_rel_parts(raw_name)
            except ValueError:
                continue
            if ignore_dirs and any(part in ignore_dirs for part in parts[:-1]):
                continue
            rel_posix = "/".join(parts)
            entries.append((member, rel_posix, parts))
            rel_candidates.append(rel_posix)

        ambiguous = _ambiguous_rel_paths(rel_candidates)
        for member, rel_posix, parts in entries:
            if time.monotonic() >= deadline or file_count >= max_files or total_bytes >= max_total_bytes:
                logger.warning("Sandbox-to-host archive sync stopped at file, byte, or time limit")
                break
            if rel_posix in ambiguous:
                continue
            remaining = max_total_bytes - total_bytes
            limit = min(max_file_bytes, remaining)
            if limit <= 0:
                break
            if member.size > limit:
                logger.warning("Skipping oversized remote archive entry %s (%d bytes)", rel_posix, member.size)
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            data = extracted.read(limit + 1)
            if len(data) > limit:
                logger.warning("Skipping oversized remote archive entry %s", rel_posix)
                continue
            staged: Path | None = None
            try:
                target = _safe_host_destination(host_root, parts)
                with tempfile.NamedTemporaryFile(
                    prefix=".sandbox-sync-", dir=target.parent, delete=False
                ) as tmp:
                    staged = Path(tmp.name)
                    tmp.write(data)
                _safe_host_destination(host_root, parts)
                staged.replace(target)
                staged = None
                file_count += 1
                total_bytes += len(data)
            except (OSError, ValueError) as exc:
                logger.warning("Skipping sandbox archive sync for %s: %s", rel_posix, exc)
            finally:
                if staged is not None:
                    try:
                        staged.unlink(missing_ok=True)
                    except OSError:
                        pass

    return file_count, total_bytes


class DeerFlowSandbox(Sandbox):
    """DeerFlow :class:`Sandbox` backed by one shell-echo/sandbox instance or composable workspace."""

    artifact_root = VIRTUAL_PATH_PREFIX
    persistent_shell_sessions = False
    lark_cli_broker = False
    marks_read_failures = True
    supports_command_cancellation = True

    def __init__(
        self,
        id: str,
        instance_id: str,
        client: SandboxClient,
        *,
        default_env: dict[str, str] | None = None,
        default_cwd: str = "/mnt/user-data/workspace",
        default_timeout: float = DEFAULT_COMMAND_TIMEOUT,
        prefer_bash: bool = True,
        backend: str = DEFAULT_BACKEND,
        base_capability: str | None = None,
        workspace_generation: int | None = None,
        workspace_etag: str | None = None,
        session: SandboxSession | None = None,
        ephemeral_warm: bool = False,
    ) -> None:
        super().__init__(id)
        if not hasattr(self, "_command_scopes") or self._command_scopes is None:
            self._command_scopes = CommandScopes()
        if backend not in VALID_BACKENDS:
            raise ValueError(f"invalid backend: {backend!r} (expected one of {sorted(VALID_BACKENDS)})")
        self.instance_id = instance_id
        self._client = client
        self._backend = backend
        self._ephemeral_warm = bool(ephemeral_warm)
        self._mutation_lock = threading.RLock()
        self._cancel_lock = threading.Lock()
        self._active_jobs_by_token: dict[str, set[str]] = {}
        self._inactive = False
        self._upload_digests: dict[str, bytes] = {}
        if session is not None:
            self._session = session
            self._base_capability = (
                session.default_capability
                if isinstance(session, ComposableWorkspaceSession)
                else base_capability
            )
        elif backend == "composable":
            cap = _validate_capability_id(base_capability or DEFAULT_BASE_CAPABILITY, "base_capability")
            self._base_capability = cap
            self._session = ComposableWorkspaceSession(
                instance_id,
                client,
                default_capability=cap,
                generation=workspace_generation,
                etag=workspace_etag,
                fence_exec=True,
            )
        else:
            self._base_capability = None
            self._session = SandboxSession(instance_id, client)
        self._default_env = dict(default_env or {})
        self._default_cwd = default_cwd
        self._default_timeout = float(default_timeout)
        self._prefer_bash = prefer_bash

    @property
    def backend(self) -> str:
        return self._backend

    @property
    def workspace_id(self) -> str | None:
        return self.instance_id if self._backend == "composable" else None

    @property
    def base_capability(self) -> str | None:
        return self._base_capability

    @property
    def workspace_generation(self) -> int | None:
        if isinstance(self._session, ComposableWorkspaceSession):
            return self._session.generation
        return None

    @property
    def workspace_etag(self) -> str | None:
        if isinstance(self._session, ComposableWorkspaceSession):
            return self._session.etag
        return None

    def _require_composable_session(self, action: str) -> ComposableWorkspaceSession:
        if not isinstance(self._session, ComposableWorkspaceSession):
            raise RuntimeError(f"{action} requires backend='composable'")
        return self._session

    def _timeout_seconds(self, timeout: float | None) -> int:
        eff = self._default_timeout if timeout is None else float(timeout)
        if not math.isfinite(eff) or eff <= 0:
            raise ValueError(f"timeout must be positive, got {timeout}")
        return max(1, min(int(math.ceil(eff)), MAX_EXEC_TIMEOUT_SECONDS))

    def _wrap_command(self, command: str) -> str:
        # Prefer bash when present in the runtime image (e.g. coding-dev / sandbox-full)
        # so bashisms work, while gracefully falling back to POSIX /bin/sh.
        if self._prefer_bash:
            return (
                f"if [ -x /bin/bash ]; then exec /bin/bash -c {shlex.quote(command)}; "
                f"else exec /bin/sh -c {shlex.quote(command)}; fi"
            )
        return command

    @staticmethod
    def _format_command_output(res: Any) -> CommandOutput:
        output = res.stdout
        if res.stderr:
            if output and not output.endswith("\n"):
                output += "\n"
            output += res.stderr
        if res.exit_code != 0:
            output = (
                f"{output}\nExit Code: {res.exit_code}"
                if output
                else f"Command exited with code {res.exit_code}"
            )
        return CommandOutput(output if output else "(no output)", exit_code=res.exit_code)

    def _cancel_remote_jobs(self, job_ids: Sequence[str], *, timeout: float = 5.0) -> None:
        for jid in job_ids:
            try:
                if self._backend == "composable":
                    if callable(getattr(self._client, "cancel_workspace_exec_job", None)):
                        self._client.cancel_workspace_exec_job(self.instance_id, jid, timeout=timeout)
                else:
                    if callable(getattr(self._client, "cancel_exec_job", None)):
                        self._client.cancel_exec_job(self.instance_id, jid, timeout=timeout)
            except SandboxError as exc:
                if exc.status not in (404, 409):
                    logger.warning("Failed to cancel exec job %s on sandbox %s: %s", jid, self.id, exc)
            except Exception as exc:
                logger.warning("Failed to cancel exec job %s on sandbox %s: %s", jid, self.id, exc)

    def _snapshot_scope_jobs(self, scope: Any) -> list[str]:
        token = getattr(scope, "token", None)
        if not token:
            return []
        with self._cancel_lock:
            return list(self._active_jobs_by_token.get(token, ()))

    def request_command_cancel(self, scope_id: str) -> None:
        """Signal cancellation without blocking the caller or event loop."""
        scope = self._command_scopes.get(scope_id)
        scope.cancelled.set()
        job_ids = self._snapshot_scope_jobs(scope)
        if job_ids:
            threading.Thread(
                target=self._cancel_remote_jobs,
                args=(job_ids,),
                kwargs={"timeout": 5.0},
                name=f"deerflow-cancel-{scope_id[:16]}",
                daemon=True,
            ).start()

    def cancel_command_scope(self, scope_id: str) -> None:
        """Mark scope cancelled and synchronously cancel active remote exec jobs."""
        scope = self._command_scopes.get(scope_id)
        scope.cancelled.set()
        job_ids = self._snapshot_scope_jobs(scope)
        if job_ids:
            self._cancel_remote_jobs(job_ids, timeout=5.0)
        scope.cleaned.set()

    def release_command_scope(self, scope_id: str) -> None:
        """Forget completed execution scope ownership without stopping unrelated work."""
        scope = self._command_scopes.find(scope_id)
        if scope is not None:
            token = getattr(scope, "token", None)
            if token:
                with self._cancel_lock:
                    self._active_jobs_by_token.pop(token, None)
        self._command_scopes.release(scope_id)

    def _start_cancellable_job(
        self,
        wrapped: str,
        *,
        env: dict[str, str] | None,
        timeout_seconds: int,
    ) -> ExecJobSnapshot | None:
        try:
            if isinstance(self._session, ComposableWorkspaceSession):
                if not callable(getattr(self._client, "start_workspace_exec_job", None)):
                    return None
                return self._session.start_exec_job(
                    wrapped,
                    cwd=self._default_cwd,
                    env=env,
                    timeout_seconds=timeout_seconds,
                )
            if not callable(getattr(self._client, "start_exec_job", None)):
                return None
            return self._client.start_exec_job(
                self.instance_id,
                wrapped,
                cwd=self._default_cwd,
                env=env,
                timeout_seconds=timeout_seconds,
            )
        except SandboxError as exc:
            if _is_exec_job_unsupported(exc):
                return None
            raise

    def _poll_cancellable_job(self, job_id: str, *, after_seq: int) -> ExecJobSnapshot:
        if isinstance(self._session, ComposableWorkspaceSession):
            return self._session.get_exec_job(job_id, after_seq=after_seq)
        return self._client.poll_exec_job(self.instance_id, job_id, after_seq=after_seq)

    def _stream_cancellable_job(self, job_id: str, *, after_seq: int, timeout: float) -> Any | None:
        if isinstance(self._session, ComposableWorkspaceSession):
            if not callable(getattr(self._client, "stream_workspace_exec_job", None)):
                return None
            return self._session.stream_exec_job(job_id, after_seq=after_seq, timeout=timeout)
        if not callable(getattr(self._client, "stream_exec_job", None)):
            return None
        return self._client.stream_exec_job(self.instance_id, job_id, after_seq=after_seq, timeout=timeout)

    def _execute_cancellable_job(
        self,
        wrapped: str,
        *,
        scopes: tuple[Any, ...],
        env: dict[str, str] | None,
        timeout_seconds: int,
    ) -> CommandOutput:
        for s in scopes:
            s.check()

        snap = self._start_cancellable_job(wrapped, env=env, timeout_seconds=timeout_seconds)
        if snap is None:
            # Legacy server without async exec jobs: check cancellation before synchronous fallback.
            for s in scopes:
                s.check()
            res = self._session.exec_raw(
                wrapped,
                cwd=self._default_cwd,
                env=env,
                timeout_seconds=timeout_seconds,
            )
            for s in scopes:
                s.check()
            return self._format_command_output(res)

        job_id = snap.job_id
        tokens = tuple(t for s in scopes if (t := getattr(s, "token", None)))
        with self._cancel_lock:
            for token in tokens:
                self._active_jobs_by_token.setdefault(token, set()).add(job_id)

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        last_seq = 0

        def _consume_chunks(chunks: Sequence[Any]) -> None:
            nonlocal last_seq
            for ch in chunks:
                if ch.seq <= last_seq:
                    continue
                last_seq = ch.seq
                if ch.stream == "stderr":
                    stderr_parts.append(ch.data)
                else:
                    stdout_parts.append(ch.data)

        try:
            if any(s.cancelled.is_set() for s in scopes):
                self._cancel_remote_jobs([job_id], timeout=5.0)
                raise CommandScopeCancelled("Sandbox execution was cancelled")

            _consume_chunks(snap.chunks)
            deadline = time.monotonic() + float(timeout_seconds) + 30.0

            if snap.state not in _TERMINAL_EXEC_JOB_STATES:
                stream_timeout = min(30.0, max(5.0, float(timeout_seconds) + 15.0))
                stream_iter = self._stream_cancellable_job(job_id, after_seq=last_seq, timeout=stream_timeout)
                if stream_iter is not None:
                    try:
                        for evt in stream_iter:
                            if evt.event == "chunk":
                                _consume_chunks((evt.data,))
                            elif evt.event == "done":
                                snap = evt.data
                                break
                            if any(s.cancelled.is_set() for s in scopes):
                                self._cancel_remote_jobs([job_id], timeout=5.0)
                                raise CommandScopeCancelled("Sandbox execution was cancelled")
                    except CommandScopeCancelled:
                        raise
                    except SandboxError as exc:
                        if not _is_exec_job_unsupported(exc):
                            raise
                    except (TimeoutError, urllib.error.URLError, OSError):
                        # Stream dropped or timed out before terminal event; fall through to poll.
                        pass

            delay = 0.05
            while snap.state not in _TERMINAL_EXEC_JOB_STATES:
                if any(s.cancelled.is_set() for s in scopes):
                    self._cancel_remote_jobs([job_id], timeout=5.0)
                    raise CommandScopeCancelled("Sandbox execution was cancelled")
                if time.monotonic() >= deadline:
                    self._cancel_remote_jobs([job_id], timeout=5.0)
                    return CommandOutput("Error: command timed out", exit_code=124)
                wait_step = 0.05 if len(scopes) > 1 else delay
                scopes[0].cancelled.wait(wait_step)
                delay = min(delay * 1.5, 0.25)
                if any(s.cancelled.is_set() for s in scopes):
                    self._cancel_remote_jobs([job_id], timeout=5.0)
                    raise CommandScopeCancelled("Sandbox execution was cancelled")
                snap = self._poll_cancellable_job(job_id, after_seq=last_seq)
                _consume_chunks(snap.chunks)

            if snap.state == "cancelled" or any(s.cancelled.is_set() for s in scopes):
                raise CommandScopeCancelled("Sandbox execution was cancelled")

            stdout = "".join(stdout_parts)
            stderr = "".join(stderr_parts)
            if snap.error and snap.error not in stderr:
                stderr = f"{stderr}\n{snap.error}" if stderr else snap.error
            if snap.exit_code is not None:
                exit_code = snap.exit_code
            elif snap.state in ("timed_out", "idle_timed_out"):
                exit_code = 124
            elif snap.state == "exited":
                exit_code = 0
            else:
                exit_code = 1
            return self._format_command_output(ExecResult(stdout=stdout, stderr=stderr, exit_code=exit_code))
        finally:
            with self._cancel_lock:
                for token in tokens:
                    jobs = self._active_jobs_by_token.get(token)
                    if jobs is not None:
                        jobs.discard(job_id)
                        if not jobs:
                            self._active_jobs_by_token.pop(token, None)

    def execute_command(
        self,
        command: str,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> str:
        _validate_extra_env(env)
        merged_env = {**self._default_env, **(env or {})} or None
        timeout_seconds = self._timeout_seconds(timeout)
        wrapped = self._wrap_command(command)

        ctx_scope = current_command_scope(self)
        try:
            if ctx_scope is not None:
                return self._execute_cancellable_job(
                    wrapped,
                    scopes=(ctx_scope,),
                    env=merged_env,
                    timeout_seconds=timeout_seconds,
                )
            res = self._session.exec_raw(
                wrapped,
                cwd=self._default_cwd,
                env=merged_env,
                timeout_seconds=timeout_seconds,
            )
        except CommandScopeCancelled:
            raise
        except Exception as exc:
            logger.error("Failed to execute command in sandbox %s (%s): %s", self.id, self.instance_id, exc)
            return CommandOutput(f"Error: {exc}", exit_code=1)

        return self._format_command_output(res)

    def execute_command_in_scope(
        self,
        command: str,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        *,
        scope_id: str | None = None,
    ) -> str:
        """Execute a command bound to a cancellable execution scope."""
        if scope_id is None:
            return self.execute_command(command, env=env, timeout=timeout)
        _validate_extra_env(env)
        merged_env = {**self._default_env, **(env or {})} or None
        timeout_seconds = self._timeout_seconds(timeout)
        wrapped = self._wrap_command(command)

        scopes: list[Any] = [self._command_scopes.get(scope_id)]
        ctx_scope = current_command_scope(self)
        if ctx_scope is not None and ctx_scope not in scopes:
            scopes.append(ctx_scope)

        try:
            return self._execute_cancellable_job(
                wrapped,
                scopes=tuple(scopes),
                env=merged_env,
                timeout_seconds=timeout_seconds,
            )
        except CommandScopeCancelled:
            raise
        except Exception as exc:
            logger.error(
                "Failed to execute scoped command in sandbox %s (%s, scope=%s): %s",
                self.id,
                self.instance_id,
                scope_id,
                exc,
            )
            return CommandOutput(f"Error: {exc}", exit_code=1)

    def execute_in_capability(
        self,
        capability: str,
        command: str,
        *,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> str:
        """Execute a command routed to a specific composable capability slot (auto-attaching if needed)."""
        session = self._require_composable_session("execute_in_capability")
        cap = _validate_capability_id(capability)
        _validate_extra_env(env)
        merged_env = {**self._default_env, **(env or {})} or None
        timeout_seconds = self._timeout_seconds(timeout)
        wrapped = self._wrap_command(command)

        try:
            res = session.exec_raw(
                wrapped,
                cwd=self._default_cwd,
                env=merged_env,
                timeout_seconds=timeout_seconds,
                capability=cap,
            )
        except Exception as exc:
            logger.error(
                "Failed to execute command in sandbox %s (%s, capability=%s): %s",
                self.id,
                self.instance_id,
                cap,
                exc,
            )
            return CommandOutput(f"Error: {exc}", exit_code=1)

        return self._format_command_output(res)

    @contextmanager
    def _mutation(self) -> Iterator[ComposableWorkspaceSession]:
        with self._mutation_lock:
            if self._inactive:
                raise RuntimeError("sandbox is no longer active")
            yield self._require_composable_session("workspace mutation")

    def list_capabilities(self) -> list[ComposableCapability]:
        self._require_composable_session("list_capabilities")
        return self._client.list_capabilities()

    def create_slot_grant(
        self, capability: str, *, access_mode: str | None = None, auto_attach: bool = False
    ) -> ComposableGrant:
        with self._mutation() as session:
            # Ensure separately so the session sees the resulting workspace generation.
            if auto_attach:
                self.ensure_capability(capability, access_mode=access_mode)
            return self._client.issue_slot_grant(
                session.workspace_id, capability, access_mode=access_mode, if_match=session.generation
            )

    def revoke_slot_grant(self, grant_id: str) -> ComposableGrantRevokeResult:
        self._require_composable_session("revoke_slot_grant")
        return self._client.revoke_grant(grant_id)

    def inspect_workspace(self) -> ComposableWorkspace:
        with self._mutation() as session:
            return session.inspect()

    def ensure_capability(
        self,
        capability: str,
        *,
        access_mode: str | None = None,
    ) -> ComposableEnsureResult:
        with self._mutation() as session:
            return session.ensure_capability(
                capability, access_mode=access_mode, expected_generation=session.generation
            )

    def attach_capability(
        self,
        capability: str,
        *,
        access_mode: str | None = None,
    ) -> ComposableSlot:
        with self._mutation() as session:
            slot = session.attach_slot(
                capability, access_mode=access_mode, expected_generation=session.generation
            )
            session.inspect()
            return slot

    def detach_capability(self, capability: str) -> ComposableSlotDetachResult:
        with self._mutation() as session:
            result = session.detach_slot(capability, expected_generation=session.generation)
            session.inspect()
            return result

    def create_snapshot(
        self,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> ComposableSnapshot:
        return self._require_composable_session("create_snapshot").create_snapshot(
            name=name, description=description
        )

    def list_snapshots(self) -> list[ComposableSnapshot]:
        return self._require_composable_session("list_snapshots").list_snapshots()

    def restore_snapshot(self, snapshot_id: str) -> ComposableSnapshot:
        with self._mutation() as session:
            snapshot = session.restore_snapshot(snapshot_id, expected_generation=session.generation)
            self._upload_digests.clear()
            return snapshot

    def delete_snapshot(self, snapshot_id: str) -> ComposableSnapshotDeleteResult:
        return self._require_composable_session("delete_snapshot").delete_snapshot(snapshot_id)

    def create_code_context(
        self,
        *,
        capability: str | None = None,
        language: str = "python",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> WorkspaceCodeContextInfo:
        _validate_extra_env(env)
        merged_env = {**self._default_env, **(env or {})} or None
        return self._require_composable_session("create_code_context").create_code_context(
            capability=capability,
            language=language,
            cwd=cwd or self._default_cwd,
            env=merged_env,
        )

    def list_code_contexts(self) -> list[WorkspaceCodeContextInfo]:
        return self._require_composable_session("list_code_contexts").list_code_contexts()

    def execute_code(
        self,
        context_id: str,
        code: str,
        *,
        timeout_seconds: int | None = None,
    ) -> WorkspaceCodeExecutionResult:
        return self._require_composable_session("execute_code").execute_code(
            context_id, code, timeout_seconds=timeout_seconds
        )

    def reset_code_context(self, context_id: str) -> WorkspaceCodeContextInfo:
        return self._require_composable_session("reset_code_context").reset_code_context(context_id)

    def delete_code_context(self, context_id: str) -> CodeContextDeleteResult:
        return self._require_composable_session("delete_code_context").delete_code_context(context_id)

    def read_file(
        self,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
    ) -> str:
        resolved = _resolve_abs_path(path)
        try:
            raw = self._session._read_bytes_unchecked(resolved, max_bytes=DEFAULT_DOWNLOAD_LIMIT)
            content = raw.decode("utf-8")
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            logger.error("Failed to read file %s in sandbox %s: %s", resolved, self.id, exc)
            return ReadFailureText(f"Error: {exc}")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError, PermissionError, OSError):
            raise
        except Exception as exc:
            logger.error("Failed to read file %s in sandbox %s: %s", resolved, self.id, exc)
            return ReadFailureText(f"Error: {exc}")

        if start_line is None and end_line is None:
            return content
        lines = split_file_lines(content)
        start = max(start_line or 1, 1)
        end = max(end_line, 0) if end_line is not None else len(lines)
        return "\n".join(lines[start - 1 : end])

    def download_file(self, path: str, *, max_bytes: int | None = None) -> bytes:
        limit = download_limit(max_bytes, DEFAULT_DOWNLOAD_LIMIT)
        resolved = _resolve_download_path(path)
        try:
            return self._session._read_bytes_unchecked(resolved, max_bytes=limit)
        except OSError:
            raise
        except Exception as exc:
            raise OSError(f"cannot read '{path}' from sandbox: {exc}") from exc

    def write_file(self, path: str, content: str, append: bool = False) -> None:
        resolved = _resolve_abs_path(path)
        self._session._write_bytes_unchecked(resolved, content.encode("utf-8"), append=append)

    def update_file(self, path: str, content: bytes) -> None:
        resolved = _resolve_abs_path(path)
        self._session._write_bytes_unchecked(resolved, content, append=False)

    def list_dir(self, path: str, max_depth: int = 2) -> list[str]:
        depth = int(max_depth)
        if depth < 0:
            raise ValueError("max_depth must be non-negative")
        resolved = _resolve_abs_path(path)
        user_data = is_user_data_path(resolved)
        res = self._session.exec_raw(remote_list_dir_command(resolved, depth, user_data=user_data))
        return parse_remote_list_dir_output(
            res.stdout,
            resolved,
            pipeline_exit_code=res.exit_code,
            user_data=user_data,
        )

    def glob(
        self,
        path: str,
        pattern: str,
        *,
        include_dirs: bool = False,
        max_results: int = 200,
    ) -> tuple[list[str], bool]:
        if max_results <= 0:
            raise ValueError("max_results must be positive")
        resolved = _resolve_abs_path(path)
        types = ("f", "d") if include_dirs else ("f",)
        type_expr = " -o ".join(f"-type {entry_type}" for entry_type in types)
        hard_limit = max(max_results * 4, max_results + 50)
        search = f"find -H {shlex.quote(resolved)} \\( {type_expr} \\) -print 2>/dev/null"
        res = self._session.exec_raw(remote_search_command(search, resolved, limit=hard_limit))
        output = parse_remote_search_output(res.stdout, resolved, tool="find", limit=hard_limit)

        matches: list[str] = []
        root = resolved.rstrip("/") or "/"
        root_prefix = root if root == "/" else f"{root}/"
        user_data = is_user_data_path(root)
        for entry in output.text.split("\n"):
            if (
                not entry
                or (entry != root and not entry.startswith(root_prefix))
                or should_ignore_path_under_root(entry, root, glob=pattern, user_data=user_data)
            ):
                continue
            relative = entry[len(root) :].lstrip("/")
            if relative and path_matches(pattern, relative):
                matches.append(entry)
                if len(matches) > max_results:
                    return matches[:max_results], True
        return matches, output.truncated

    def grep(
        self,
        path: str,
        pattern: str,
        *,
        glob: str | None = None,
        literal: bool = False,
        case_sensitive: bool = False,
        max_results: int = 100,
    ) -> tuple[list[GrepMatch], bool]:
        if max_results <= 0:
            raise ValueError("max_results must be positive")
        if not literal:
            re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)
        resolved = _resolve_abs_path(path)
        flags = ["-r", "-H", "-n", "-I"]
        if not case_sensitive:
            flags.append("-i")
        flags.append("-F" if literal else "-E")
        portable_flags = list(flags)
        if glob is not None:
            include_pattern = glob.split("/")[-1] or glob
            flags.append(shlex.quote(f"--include={include_pattern}"))
        per_file_cap = max(max_results + 1, 50)
        flags.append(f"-m{per_file_cap}")
        hard_limit = max(max_results * 4, max_results + 50)
        arguments = f" -e {shlex.quote(pattern)} {shlex.quote(resolved)} 2>/dev/null"
        primary = "grep " + " ".join(flags) + arguments
        fallback = "grep " + " ".join(portable_flags) + arguments
        search = f'{primary}; status=$?; if [ "$status" -eq 2 ]; then {fallback}; status=$?; fi; (exit "$status")'
        res = self._session.exec_raw(remote_search_command(search, resolved, limit=hard_limit))
        output = parse_remote_search_output(res.stdout, resolved, tool="grep", limit=hard_limit)

        root = resolved.rstrip("/") or "/"
        root_prefix = root if root == "/" else f"{root}/"
        user_data = is_user_data_path(root)
        matches: list[GrepMatch] = []
        seen_positions: set[tuple[str, int]] = set()
        for raw in output.text.split("\n"):
            try:
                file_path, line_number_text, line = raw.split(":", 2)
                line_number = int(line_number_text)
            except ValueError:
                continue
            if should_ignore_path_under_root(file_path, root, glob=glob, user_data=user_data):
                continue
            if glob is not None:
                if file_path != root and not file_path.startswith(root_prefix):
                    continue
                relative = posixpath.basename(file_path) if file_path == root else file_path[len(root) :].lstrip("/")
                if not path_matches(glob, relative):
                    continue
            position = (file_path, line_number)
            if position in seen_positions:
                continue
            seen_positions.add(position)
            matches.append(GrepMatch(path=file_path, line_number=line_number, line=truncate_line(line)))
            if len(matches) > max_results:
                return matches[:max_results], True
        return matches, output.truncated


@dataclass(frozen=True)
class _ParkedSandbox:
    sandbox: DeerFlowSandbox
    parked_at: float
    expires_at: float


class DeerFlowSandboxProvider(SandboxProvider):
    """DeerFlow :class:`SandboxProvider` backed by the shell-echo/sandbox HTTP API.

    Supports both the legacy ``/instances`` backend (``backend="instances"``, default)
    and the Local Composable Workspaces backend (``backend="composable"``) with
    ``coding-dev`` lightweight base, server-side WarmPool, on-demand capability
    slots, stateful Python code contexts, and workspace snapshots.
    """

    uses_thread_data_mounts = False
    supports_instance_recovery = False
    needs_upload_permission_adjustment = False
    supports_isolated_bash = True
    supports_agent_skill_isolation = True
    supports_lazy_agent_skill_isolation = False

    def __init__(
        self,
        endpoint: str | None = None,
        api_token: str | None = None,
        request_timeout: float | None = None,
        command_timeout: float | None = None,
        default_env: dict[str, str] | None = None,
        use_workspace_volume: bool | None = None,
        volume_prefix: str | None = None,
        volume_key_version: str | None = None,
        workspace_busy_retries: int | None = None,
        workspace_busy_backoff: float | None = None,
        prefer_bash: bool | None = None,
        replicas: int | None = None,
        client: SandboxClient | None = None,
        *,
        backend: str | None = None,
        base_capability: str | None = None,
        initial_capabilities: Sequence[str] | None = None,
        warm_capability: str | None = None,
        prefer_warm_for_ephemeral: bool | None = None,
        auto_snapshot_on_release: bool | None = None,
        adopt_existing_workspace: bool | None = None,
        network_policy_ref: str | None = None,
        sync_thread_data: bool | None = None,
        idle_park_seconds: float | None = None,
        ca_file: str | None = None,
        client_cert_file: str | None = None,
        client_key_file: str | None = None,
        skills_container_path: str | None = None,
    ) -> None:
        cfg = self._load_sandbox_config()
        # Validate cfg.options eagerly even if all options are passed explicitly.
        if cfg is not None:
            raw_opts = getattr(cfg, "options", None)
            if raw_opts is not None and not isinstance(raw_opts, Mapping):
                raise ValueError(f"sandbox.options must be a mapping, got {type(raw_opts).__name__}")

        raw_backend = _cfg_get(cfg, "backend", explicit=backend, default=DEFAULT_BACKEND)
        resolved_backend = str(raw_backend or DEFAULT_BACKEND).strip().lower()
        if resolved_backend not in VALID_BACKENDS:
            raise ValueError(
                f"invalid backend: {resolved_backend!r} (expected one of {sorted(VALID_BACKENDS)})"
            )

        raw_endpoint = _cfg_get(
            cfg,
            "endpoint",
            explicit=endpoint,
            default=DEFAULT_ENDPOINT,
            env_var="SANDBOX_URL",
        )
        resolved_endpoint = str(raw_endpoint).strip() or os.environ.get("SANDBOX_URL") or DEFAULT_ENDPOINT

        raw_token = _cfg_get(
            cfg,
            "api_token",
            explicit=api_token,
            default=None,
            env_var="SANDBOX_TOKEN",
        )
        resolved_token = str(raw_token) if raw_token is not None else None

        raw_ca_file = _cfg_get(
            cfg,
            "ca_file",
            explicit=ca_file,
            default=None,
            env_var="SANDBOX_CA_FILE",
        )
        resolved_ca_file = str(raw_ca_file).strip() if raw_ca_file is not None and str(raw_ca_file).strip() else None

        raw_client_cert = _cfg_get(
            cfg,
            "client_cert_file",
            explicit=client_cert_file,
            default=None,
            env_var="SANDBOX_CLIENT_CERT_FILE",
        )
        resolved_client_cert = (
            str(raw_client_cert).strip()
            if raw_client_cert is not None and str(raw_client_cert).strip()
            else None
        )

        raw_client_key = _cfg_get(
            cfg,
            "client_key_file",
            explicit=client_key_file,
            default=None,
            env_var="SANDBOX_CLIENT_KEY_FILE",
        )
        resolved_client_key = (
            str(raw_client_key).strip()
            if raw_client_key is not None and str(raw_client_key).strip()
            else None
        )

        raw_req_timeout = _cfg_get(
            cfg,
            "request_timeout",
            explicit=request_timeout,
            default=DEFAULT_REQUEST_TIMEOUT,
        )
        if isinstance(raw_req_timeout, bool):
            raise ValueError("request_timeout must be a positive number")
        resolved_req_timeout = float(raw_req_timeout)

        raw_cmd_timeout = _cfg_get(
            cfg,
            "command_timeout",
            explicit=command_timeout,
            default=DEFAULT_COMMAND_TIMEOUT,
            extra_keys=("bash_command_timeout",),
        )
        if isinstance(raw_cmd_timeout, bool):
            raise ValueError("command_timeout must be a positive number")
        resolved_cmd_timeout = min(float(raw_cmd_timeout), float(MAX_EXEC_TIMEOUT_SECONDS))
        if (
            not math.isfinite(resolved_req_timeout)
            or not math.isfinite(resolved_cmd_timeout)
            or resolved_req_timeout <= 0
            or resolved_cmd_timeout <= 0
        ):
            raise ValueError("timeouts must be positive")

        raw_env = _cfg_get(cfg, "environment", explicit=default_env, default={})
        if not isinstance(raw_env, Mapping):
            raise ValueError(f"environment must be a mapping, got {type(raw_env).__name__}")
        resolved_env = dict(raw_env)
        _validate_extra_env(resolved_env)

        resolved_use_volume = bool(
            _cfg_get(cfg, "use_workspace_volume", explicit=use_workspace_volume, default=True)
        )
        resolved_prefix = str(
            _cfg_get(cfg, "volume_prefix", explicit=volume_prefix, default=DEFAULT_VOLUME_PREFIX)
        )
        if not _VOLUME_PREFIX_RE.fullmatch(resolved_prefix):
            raise ValueError(f"invalid volume_prefix: {resolved_prefix!r}")
        resolved_key_version = str(
            _cfg_get(
                cfg,
                "volume_key_version",
                explicit=volume_key_version,
                default=DEFAULT_VOLUME_KEY_VERSION,
            )
        )
        if resolved_key_version not in _VALID_VOLUME_KEY_VERSIONS:
            raise ValueError(f"invalid volume_key_version: {resolved_key_version!r}")
        resolved_busy_retries = int(
            _cfg_get(
                cfg,
                "workspace_busy_retries",
                explicit=workspace_busy_retries,
                default=DEFAULT_WORKSPACE_BUSY_RETRIES,
            )
        )
        resolved_busy_backoff = float(
            _cfg_get(
                cfg,
                "workspace_busy_backoff",
                explicit=workspace_busy_backoff,
                default=DEFAULT_WORKSPACE_BUSY_BACKOFF,
            )
        )
        if resolved_busy_retries < 0 or resolved_busy_backoff < 0:
            raise ValueError("workspace_busy_retries and workspace_busy_backoff must be non-negative")

        resolved_prefer_bash = bool(
            _cfg_get(cfg, "prefer_bash", explicit=prefer_bash, default=True)
        )
        resolved_replicas = _cfg_get(cfg, "replicas", explicit=replicas, default=None)
        if resolved_replicas is not None and (isinstance(resolved_replicas, bool) or int(resolved_replicas) <= 0):
            raise ValueError("replicas must be positive")

        raw_base_cap = _cfg_get(
            cfg,
            "base_capability",
            explicit=base_capability,
            default=DEFAULT_BASE_CAPABILITY,
        )
        resolved_base_cap = _validate_capability_id(
            str(raw_base_cap or DEFAULT_BASE_CAPABILITY), "base_capability"
        )

        raw_initial_caps = _cfg_get(
            cfg,
            "initial_capabilities",
            explicit=initial_capabilities,
            default=None,
        )
        resolved_initial_caps: tuple[str, ...] = ()
        if raw_initial_caps is not None:
            if isinstance(raw_initial_caps, (str, bytes)):
                raise ValueError("initial_capabilities must be a sequence of capability IDs, not a string")
            deduped: list[str] = []
            for item in raw_initial_caps:
                cap_id = _validate_capability_id(str(item), "initial_capabilities item")
                if cap_id not in deduped:
                    deduped.append(cap_id)
            resolved_initial_caps = tuple(deduped)

        raw_warm_cap = _cfg_get(cfg, "warm_capability", explicit=warm_capability, default=None)
        resolved_warm_cap: str | None = None
        if raw_warm_cap is not None and str(raw_warm_cap).strip() != "":
            resolved_warm_cap = _validate_capability_id(str(raw_warm_cap).strip(), "warm_capability")

        resolved_prefer_warm = bool(
            _cfg_get(
                cfg,
                "prefer_warm_for_ephemeral",
                explicit=prefer_warm_for_ephemeral,
                default=True,
            )
        )
        resolved_auto_snapshot = bool(
            _cfg_get(
                cfg,
                "auto_snapshot_on_release",
                explicit=auto_snapshot_on_release,
                default=False,
            )
        )
        # Fail closed by default so multi-process/multi-replica providers sharing
        # a tenant never hijack and destroy another live provider's workspace on
        # HTTP 409 instance.already_exists. Single-owner deployments that want
        # post-crash workspace adoption may opt in explicitly.
        resolved_adopt_existing = bool(
            _cfg_get(
                cfg,
                "adopt_existing_workspace",
                explicit=adopt_existing_workspace,
                default=False,
            )
        )
        raw_net_policy = _cfg_get(
            cfg, "network_policy_ref", explicit=network_policy_ref, default=None
        )
        resolved_net_policy: str | None = None
        if raw_net_policy is not None and str(raw_net_policy).strip() != "":
            if resolved_backend != "composable":
                raise ValueError("network_policy_ref requires backend='composable'")
            resolved_net_policy = _validate_capability_id(
                str(raw_net_policy).strip(), "network_policy_ref"
            )
        resolved_sync_thread_data = bool(
            _cfg_get(cfg, "sync_thread_data", explicit=sync_thread_data, default=True)
        )

        raw_skills_path = _cfg_get(
            cfg,
            "skills_container_path",
            explicit=skills_container_path,
            default=None,
        )
        resolved_skills_path: str | None = None
        if raw_skills_path is not None and str(raw_skills_path).strip() != "":
            resolved_skills_path = _validate_skills_root(str(raw_skills_path).strip())

        ttl = _cfg_get(cfg, "idle_park_seconds", explicit=idle_park_seconds, default=0)
        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, (int, float))
            or not 0 <= ttl <= sys.float_info.max
        ):
            raise ValueError("idle_park_seconds must be a finite non-negative number")
        self._idle_park_seconds = float(ttl)

        self._client = client or SandboxClient(
            endpoint=resolved_endpoint,
            api_token=resolved_token,
            timeout=resolved_req_timeout,
            ca_file=resolved_ca_file,
            client_cert_file=resolved_client_cert,
            client_key_file=resolved_client_key,
        )
        self._backend = resolved_backend
        self._base_capability = resolved_base_cap
        self._initial_capabilities = resolved_initial_caps
        self._warm_capability = resolved_warm_cap
        self._prefer_warm_for_ephemeral = resolved_prefer_warm
        self._auto_snapshot_on_release = resolved_auto_snapshot
        self._adopt_existing_workspace = resolved_adopt_existing
        self._network_policy_ref = resolved_net_policy
        self._sync_thread_data = resolved_sync_thread_data
        self._skills_container_path = resolved_skills_path
        self._command_timeout = resolved_cmd_timeout
        self._default_env = resolved_env
        self._use_workspace_volume = resolved_use_volume
        self._volume_prefix = resolved_prefix
        self._volume_key_version = resolved_key_version
        self._workspace_busy_retries = resolved_busy_retries
        self._workspace_busy_backoff = resolved_busy_backoff
        self._prefer_bash = resolved_prefer_bash
        self._replicas = int(resolved_replicas) if resolved_replicas is not None else None

        self._lock = threading.Lock()
        self._changed = threading.Condition(self._lock)
        self._busy: set[str] = set()
        self._parked_sandboxes: dict[tuple[str, str], _ParkedSandbox] = {}
        self._reaper: threading.Thread | None = None
        self._sandboxes: dict[str, DeerFlowSandbox] = {}
        # Keyed by immutable physical instance_id / workspace_id so repeated
        # release failures never overwrite earlier unreleased containers.
        self._releasing_instances: dict[str, tuple[str, tuple[str, str] | None]] = {}
        self._orphan_instances: set[str] = set()
        self._instance_generations: dict[str, int] = {}
        self._destroying_events: dict[str, threading.Event] = {}
        self._reserved: int = 0
        self._pending_scopes: dict[tuple[str, str], _PendingAcquire] = {}
        self._scope_to_id: dict[tuple[str, str], str] = {}
        self._id_to_scope: dict[str, tuple[str, str]] = {}
        self._shutdown_called = False
        atexit.register(self.shutdown)

    @property
    def backend(self) -> str:
        return self._backend

    @staticmethod
    def _load_sandbox_config() -> Any:
        try:
            return get_app_config().sandbox
        except Exception:
            return None

    def sandbox_network_mode(self) -> str:
        # Both local Docker /instances and /composable slots default to NetworkMode="none".
        # When an operator-predefined composable network_policy_ref is configured,
        # traffic routes strictly through the restricted egress gateway.
        if self._network_policy_ref:
            return "restricted"
        return "isolated"

    def _derive_scope_digest(self, uid: str, tid: str) -> str:
        if self._volume_key_version == "v2":
            # Length-prefixed 128-bit digest eliminates ':' delimiter ambiguity.
            key_material = f"v2:{len(uid)}:{uid}:{len(tid)}:{tid}"
            return hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:32]
        return hashlib.sha256(f"{uid}:{tid}".encode("utf-8")).hexdigest()[:16]

    def _prepare_instance_spec(
        self, thread_id: str | None, user_id: str | None
    ) -> tuple[str, dict[str, Any]]:
        normalized_thread_id = thread_id if (thread_id is not None and thread_id != "") else None
        uid = user_id or ""
        if normalized_thread_id is not None:
            sandbox_id = derive_sandbox_scope_token(user_id=uid, thread_id=normalized_thread_id)
        else:
            sandbox_id = uuid.uuid4().hex[:12]

        anonymous_workspace_id = uuid.uuid4().hex
        suffix = anonymous_workspace_id[:6]
        name = f"df-{sandbox_id[:20]}-{suffix}"
        spec: dict[str, Any] = {
            "name": name,
            "workload": "shell",
        }
        if self._use_workspace_volume:
            # Use full 128-bit randomness for anonymous (no thread_id) workspaces
            # instead of the 24-bit display suffix so persisted volumes do not collide.
            tid = normalized_thread_id if normalized_thread_id is not None else anonymous_workspace_id
            vol_digest = self._derive_scope_digest(uid, tid)
            spec["workspace_volume"] = f"{self._volume_prefix}{vol_digest}"
        return sandbox_id, spec

    def _prepare_composable_spec(
        self, thread_id: str | None, user_id: str | None
    ) -> tuple[str, dict[str, Any]]:
        normalized_thread_id = thread_id if (thread_id is not None and thread_id != "") else None
        uid = user_id or ""
        if normalized_thread_id is not None:
            sandbox_id = derive_sandbox_scope_token(user_id=uid, thread_id=normalized_thread_id)
        else:
            sandbox_id = uuid.uuid4().hex[:12]

        anonymous_workspace_id = uuid.uuid4().hex
        is_persistent = self._use_workspace_volume and normalized_thread_id is not None
        if is_persistent:
            digest = self._derive_scope_digest(uid, normalized_thread_id)
            workspace_id = f"{self._volume_prefix}{digest}"
        else:
            # Ephemeral or anonymous session: still validate UTF-8 on uid/tid inputs
            # before taking any capacity reservation, and use full 128-bit entropy.
            uid.encode("utf-8")
            workspace_id = f"{self._volume_prefix}e-{anonymous_workspace_id}"

        use_warm = (
            self._warm_capability is not None
            and (
                not self._use_workspace_volume
                or (normalized_thread_id is None and self._prefer_warm_for_ephemeral)
            )
        )
        primary_cap = self._warm_capability if (use_warm and self._warm_capability is not None) else self._base_capability
        caps: list[str] = [primary_cap]
        for cap in self._initial_capabilities:
            if use_warm and cap == self._base_capability:
                continue
            if cap not in caps:
                caps.append(cap)

        return sandbox_id, {
            "workspace_id": workspace_id,
            "capabilities": caps,
            "primary_capability": primary_cap,
            "persistent": is_persistent,
            "ephemeral_warm": use_warm,
        }

    @staticmethod
    def _is_workspace_busy_error(exc: SandboxError) -> bool:
        if exc.status != 409:
            return False
        payload = exc.payload
        if isinstance(payload, dict):
            code = payload.get("code")
            if code == "instance.workspace_busy":
                return True
            err_obj = payload.get("error")
            if isinstance(err_obj, dict) and err_obj.get("code") == "instance.workspace_busy":
                return True
        return "workspace_busy" in str(exc)

    @staticmethod
    def _is_already_exists_error(exc: SandboxError) -> bool:
        if exc.status != 409:
            return False
        payload = exc.payload
        if isinstance(payload, dict):
            code = payload.get("code")
            if code == "instance.already_exists":
                return True
            err_obj = payload.get("error")
            if isinstance(err_obj, dict) and err_obj.get("code") == "instance.already_exists":
                return True
        return "already_exists" in str(exc)

    def _create_instance_with_busy_retry(self, spec: dict[str, Any]) -> Any:
        attempts = self._workspace_busy_retries + 1
        for attempt in range(attempts):
            try:
                return self._client.create_instance(spec)
            except SandboxError as exc:
                if not self._is_workspace_busy_error(exc) or attempt + 1 >= attempts:
                    raise
                if self._workspace_busy_backoff > 0:
                    time.sleep(self._workspace_busy_backoff * (attempt + 1))

    def _create_or_adopt_workspace(
        self,
        workspace_id: str,
        capabilities: Sequence[str],
        *,
        allow_adopt: bool,
    ) -> tuple[ComposableWorkspace, bool]:
        """Create a composable workspace, or adopt an existing deterministic persistent
        workspace (e.g. after provider restart) when ``create_workspace`` returns 409
        ``instance.already_exists``."""
        attempts = self._workspace_busy_retries + 1
        for attempt in range(attempts):
            try:
                if self._network_policy_ref is not None:
                    ws = self._client.create_workspace(
                        workspace_id,
                        capabilities,
                        network_policy_ref=self._network_policy_ref,
                    )
                else:
                    ws = self._client.create_workspace(workspace_id, capabilities)
                return ws, False
            except SandboxError as exc:
                if allow_adopt and self._is_already_exists_error(exc):
                    try:
                        ws = self._client.inspect_workspace(workspace_id)
                    except SandboxError as insp_exc:
                        if insp_exc.status == 404 and attempt + 1 < attempts:
                            if self._workspace_busy_backoff > 0:
                                time.sleep(self._workspace_busy_backoff * (attempt + 1))
                            continue
                        raise
                    if ws.state != "ready":
                        if attempt + 1 < attempts:
                            if self._workspace_busy_backoff > 0:
                                time.sleep(self._workspace_busy_backoff * (attempt + 1))
                            continue
                        raise SandboxError(
                            409,
                            f"existing workspace {workspace_id!r} is in state {ws.state!r}",
                            {"code": "instance.workspace_busy"},
                        ) from exc
                    if (self._network_policy_ref or None) != (ws.network_policy_ref or None):
                        raise SandboxError(
                            409,
                            f"existing workspace {workspace_id!r} network_policy_ref {ws.network_policy_ref!r} does not match configured {self._network_policy_ref!r}",
                            {"code": "instance.network_policy_mismatch"},
                        ) from exc
                    ready_caps = {s.capability for s in ws.slots if s.state == "ready"}
                    expected_gen = ws.generation if ws.generation > 0 else None
                    ensured_any = False
                    for cap in capabilities:
                        if cap not in ready_caps:
                            ensured = self._client.ensure_capability(
                                ws.id,
                                cap,
                                expected_generation=expected_gen,
                            )
                            ensured_any = True
                            if ensured.workspace_generation > 0:
                                expected_gen = ensured.workspace_generation
                            ready_caps.add(cap)
                    if ensured_any:
                        ws = self._client.inspect_workspace(ws.id)
                    return ws, True
                if not self._is_workspace_busy_error(exc) or attempt + 1 >= attempts:
                    raise
                if self._workspace_busy_backoff > 0:
                    time.sleep(self._workspace_busy_backoff * (attempt + 1))
        raise RuntimeError("unreachable")  # pragma: no cover

    @contextmanager
    def _transition(self, sid: str) -> Iterator[None]:
        # Serialize only this scope. Never hold the registry lock over remote I/O.
        if not self._idle_park_seconds:
            yield
            return
        with self._changed:
            self._changed.wait_for(lambda: sid not in self._busy)
            if self._shutdown_called:
                raise RuntimeError("DeerFlowSandboxProvider has been shut down")
            self._busy.add(sid)
        try:
            yield
        finally:
            self._finish_transition(sid)

    def _finish_transition(self, sid: str) -> None:
        with self._changed:
            self._busy.remove(sid)
            self._changed.notify_all()

    def _evict_locked(self, scope: tuple[str, str]) -> DeerFlowSandbox:
        sb = self._parked_sandboxes.pop(scope).sandbox
        self._sync_generation_locked(sb)
        self._releasing_instances[sb.instance_id] = (sb.id, scope)
        return sb

    def _destroy_evicted(self, sb: DeerFlowSandbox) -> None:
        try:
            self._destroy_instance_singleflight(
                sb.instance_id, track_as_orphan=False, raise_on_error=True
            )
        finally:
            self._finish_transition(sb.id)

    def _reap(self) -> None:
        while True:
            with self._changed:
                if self._shutdown_called:
                    return
                # Dict insertion order is LRU order because every return reinserts.
                candidate = next(
                    ((key, item) for key, item in self._parked_sandboxes.items()
                     if item.sandbox.id not in self._busy), None
                )
                if candidate is None:
                    self._changed.wait()
                    continue
                key, item = candidate
                delay = item.expires_at - time.monotonic()
                if delay > 0:
                    self._changed.wait(min(delay, threading.TIMEOUT_MAX))
                    continue
                victim = self._evict_locked(key)
                self._busy.add(victim.id)
            try:
                self._destroy_evicted(victim)
            except Exception:
                logger.warning("Expired sandbox cleanup failed, retained for shutdown retry")

    def acquire(self, thread_id: str | None = None, *, user_id: str | None = None) -> str:
        if not self._idle_park_seconds:
            return self._acquire(thread_id, user_id=user_id)
        sid = (
            derive_sandbox_scope_token(user_id=user_id or "", thread_id=thread_id)
            if thread_id else uuid.uuid4().hex
        )
        with self._transition(sid):
            if thread_id:
                scope = (user_id or "", thread_id)
                with self._lock:
                    parked = self._parked_sandboxes.get(scope)
                    if self._id_to_scope.get(sid, scope) != scope or any(
                        key != scope and item.sandbox.id == sid
                        for key, item in self._parked_sandboxes.items()
                    ):
                        raise RuntimeError("conflicting sandbox scope token")
                if parked and self._resume(scope, parked):
                    return parked.sandbox.id
            return self._acquire(thread_id, user_id=user_id)

    def _resume(self, scope: tuple[str, str], parked: _ParkedSandbox) -> bool:
        sb = parked.sandbox
        healthy = False
        if time.monotonic() < parked.expires_at:
            try:
                healthy = sb._session.exec_raw("true", cwd="/", timeout_seconds=5).exit_code == 0
            except Exception:
                pass
        if not healthy:
            with self._lock:
                self._evict_locked(scope)
            self._destroy_instance_singleflight(
                sb.instance_id, track_as_orphan=False, raise_on_error=True
            )
            return False
        if self._sync_thread_data:
            self._restore_thread_files_from_host(sb, thread_id=scope[1], user_id=scope[0], uploads_only=True)
        with self._lock:
            if self._shutdown_called:
                raise RuntimeError("DeerFlowSandboxProvider shut down during acquire")
            self._parked_sandboxes.pop(scope)
            self._sync_generation_locked(sb)
            sb._inactive = False
            self._sandboxes[sb.id] = sb
            self._scope_to_id[scope] = sb.id
            self._id_to_scope[sb.id] = scope
        return True

    def _acquire(self, thread_id: str | None, *, user_id: str | None) -> str:
        normalized_thread_id = thread_id if (thread_id is not None and thread_id != "") else None
        scope_key = (user_id or "", normalized_thread_id) if normalized_thread_id is not None else None
        # Perform all fallible identity/spec preparation BEFORE taking any capacity
        # reservation so malformed inputs or UTF-8 errors can never leak _reserved.
        if self._backend == "composable":
            sandbox_id, spec = self._prepare_composable_spec(normalized_thread_id, user_id)
        else:
            sandbox_id, spec = self._prepare_instance_spec(normalized_thread_id, user_id)

        pending: _PendingAcquire | None = None
        while True:
            victim = None
            with self._lock:
                if self._shutdown_called:
                    raise RuntimeError("DeerFlowSandboxProvider has been shut down")
                if scope_key is not None:
                    existing_id = self._scope_to_id.get(scope_key)
                    if existing_id is not None and existing_id in self._sandboxes:
                        return existing_id
                    waiter = self._pending_scopes.get(scope_key)
                else:
                    waiter = None

                if waiter is None:
                    if self._backend == "composable":
                        target_ws_id = spec["workspace_id"]
                        destroying_evt = self._destroying_events.get(target_ws_id)
                        if destroying_evt is not None:
                            waiter_destroy = destroying_evt
                        elif (
                            target_ws_id in self._releasing_instances
                            or target_ws_id in self._orphan_instances
                        ):
                            raise SandboxError(
                                409,
                                f"workspace {target_ws_id!r} still has an unfinished release pending",
                                {"code": "instance.workspace_busy"},
                            )
                        else:
                            waiter_destroy = None
                    else:
                        waiter_destroy = None

                    if waiter_destroy is None:
                        active = len(self._sandboxes)
                        reserved = self._reserved
                        transitioning = len(self._releasing_instances) + len(self._orphan_instances)
                        warm = len(self._parked_sandboxes)
                        if self._replicas is not None and active + warm + reserved + transitioning >= self._replicas:
                            for key, item in self._parked_sandboxes.items():
                                if item.sandbox.id not in self._busy:
                                    victim = self._evict_locked(key)
                                    self._busy.add(victim.id)
                                    break
                            if victim is None:
                                raise SandboxCapacityExceededError(
                                    f"All {self._replicas} sandbox capacity slots are in use",
                                    active=active,
                                    warm=warm,
                                    reserved=reserved,
                                    transitioning=transitioning,
                                    replicas=self._replicas,
                                    retry_after_seconds=30.0,
                                )
                        else:
                            self._reserved += 1
                            if scope_key is not None:
                                pending = _PendingAcquire()
                                self._pending_scopes[scope_key] = pending
                            break
                else:
                    waiter_destroy = None

            if victim is not None:
                self._destroy_evicted(victim)
                continue
            if waiter_destroy is not None:
                waiter_destroy.wait()
                continue

            # Another caller is already creating this exact (user_id, thread_id) scope.
            assert waiter is not None
            waiter.event.wait()
            if waiter.error is not None:
                raise waiter.error
            if waiter.sandbox_id is not None:
                with self._lock:
                    if waiter.sandbox_id in self._sandboxes:
                        return waiter.sandbox_id

        # From this point forward, reservation_held is strictly protected by try/finally.
        reservation_held = True
        instance_id = ""
        adopted_existing = False
        destroy_after_unlock = False
        try:
            if self._backend == "composable":
                ws, adopted_existing = self._create_or_adopt_workspace(
                    spec["workspace_id"],
                    spec["capabilities"],
                    allow_adopt=bool(spec.get("persistent", False) and self._adopt_existing_workspace),
                )
                instance_id = ws.id
                if not instance_id:
                    raise RuntimeError(f"sandbox returned no workspace id: {ws!r}")
                if ws.generation > 0:
                    with self._lock:
                        self._instance_generations[instance_id] = ws.generation
                sb = DeerFlowSandbox(
                    id=sandbox_id,
                    instance_id=instance_id,
                    client=self._client,
                    default_env=self._default_env,
                    default_timeout=self._command_timeout,
                    prefer_bash=self._prefer_bash,
                    backend="composable",
                    base_capability=spec["primary_capability"],
                    workspace_generation=ws.generation,
                    workspace_etag=ws.etag,
                    ephemeral_warm=bool(spec.get("ephemeral_warm", False)),
                )
            else:
                resp = self._create_instance_with_busy_retry(spec)
                data = resp.get("data", resp) if isinstance(resp, dict) else {}
                instance_id = str(data.get("id") or "")
                if not instance_id:
                    raise RuntimeError(f"sandbox returned no instance id: {resp!r}")

                self._client.start_instance(instance_id)
                sb = DeerFlowSandbox(
                    id=sandbox_id,
                    instance_id=instance_id,
                    client=self._client,
                    default_env=self._default_env,
                    default_timeout=self._command_timeout,
                    prefer_bash=self._prefer_bash,
                    backend="instances",
                )

            bootstrap = sb._session.exec_raw(_BOOTSTRAP_COMMAND, cwd="/", timeout_seconds=15)
            if bootstrap.exit_code != 0:
                detail = bootstrap.stderr.strip() or bootstrap.stdout.strip() or f"exit {bootstrap.exit_code}"
                raise RuntimeError(
                    f"workspace bootstrap failed ({detail}); ensure the configured Docker image pre-creates /mnt/user-data owned by runtime.docker.user"
                )

            if self._sync_thread_data and normalized_thread_id is not None:
                self._restore_thread_files_from_host(
                    sb, thread_id=normalized_thread_id, user_id=user_id or ""
                )

            self._upload_shared_skills(
                sb, thread_id=normalized_thread_id, user_id=user_id or ""
            )

            with self._lock:
                self._reserved -= 1
                reservation_held = False
                if scope_key is not None and self._pending_scopes.get(scope_key) is pending:
                    self._pending_scopes.pop(scope_key, None)
                if self._shutdown_called:
                    destroy_after_unlock = not adopted_existing
                    shutdown_err = RuntimeError("DeerFlowSandboxProvider shut down during acquire")
                    if pending is not None:
                        pending.error = shutdown_err
                        pending.event.set()
                    raise shutdown_err
                self._sandboxes[sandbox_id] = sb
                if scope_key is not None:
                    self._scope_to_id[scope_key] = sandbox_id
                    self._id_to_scope[sandbox_id] = scope_key
            if pending is not None:
                pending.sandbox_id = sandbox_id
                pending.event.set()
            return sandbox_id
        except BaseException as exc:
            if instance_id and not adopted_existing and not destroy_after_unlock:
                self._destroy_instance_singleflight(instance_id, track_as_orphan=True)
            elif instance_id and adopted_existing:
                with self._lock:
                    if (
                        instance_id not in self._releasing_instances
                        and instance_id not in self._orphan_instances
                    ):
                        self._instance_generations.pop(instance_id, None)
            if reservation_held:
                with self._lock:
                    self._reserved -= 1
                    reservation_held = False
                    if scope_key is not None and self._pending_scopes.get(scope_key) is pending:
                        self._pending_scopes.pop(scope_key, None)
                if pending is not None and not pending.event.is_set():
                    pending.error = exc
                    pending.event.set()
            raise
        finally:
            if destroy_after_unlock and instance_id and not adopted_existing:
                self._destroy_instance_singleflight(instance_id, track_as_orphan=True)

    def _destroy_instance_singleflight(
        self,
        instance_id: str,
        *,
        track_as_orphan: bool,
        raise_on_error: bool = False,
        wait_inflight: bool = False,
    ) -> bool:
        while True:
            with self._lock:
                inflight = self._destroying_events.get(instance_id)
                if inflight is not None:
                    if not wait_inflight:
                        return False
                else:
                    done_event = threading.Event()
                    self._destroying_events[instance_id] = done_event
                    expected_gen = self._instance_generations.get(instance_id)
                    break
            inflight.wait()
            with self._lock:
                still_tracked = (
                    instance_id in self._releasing_instances
                    or instance_id in self._orphan_instances
                )
            if not still_tracked:
                return True

        stop_err: Exception | None = None
        remove_err: Exception | None = None
        removed_confirmed = False
        try:
            if self._backend == "composable":
                try:
                    self._client.destroy_workspace(
                        instance_id,
                        expected_generation=expected_gen if (expected_gen and expected_gen > 0) else None,
                    )
                    removed_confirmed = True
                except SandboxError as exc:
                    if exc.status == 404:
                        removed_confirmed = True
                    elif exc.status == 409 and expected_gen and self._idle_park_seconds:
                        # The same deterministic ID may now belong to another process.
                        # Never retry destruction against its replacement generation.
                        try:
                            current = self._client.inspect_workspace(instance_id)
                            removed_confirmed = current.generation > expected_gen
                        except SandboxError as check:
                            removed_confirmed = check.status == 404
                        except Exception:
                            pass
                        remove_err = exc
                    else:
                        remove_err = exc
                except Exception as exc:
                    remove_err = exc
            else:
                try:
                    self._client.stop_instance(instance_id)
                except SandboxError as exc:
                    if exc.status not in (404, 409):
                        stop_err = exc
                except Exception as exc:
                    stop_err = exc
                try:
                    self._client.remove_instance(instance_id)
                    removed_confirmed = True
                except SandboxError as exc:
                    if exc.status == 404:
                        removed_confirmed = True
                    else:
                        remove_err = exc
                except Exception as exc:
                    remove_err = exc
        finally:
            # Only release physical capacity tracking once removal is explicitly
            # confirmed (2xx, 404, or a verified replacement generation).
            # BaseException interruptions (such as
            # KeyboardInterrupt or SystemExit) leave removed_confirmed=False so
            # physical instances/workspaces are never silently dropped from capacity accounting.
            with self._lock:
                self._destroying_events.pop(instance_id, None)
                if removed_confirmed:
                    self._releasing_instances.pop(instance_id, None)
                    self._orphan_instances.discard(instance_id)
                    self._instance_generations.pop(instance_id, None)
                elif track_as_orphan:
                    self._orphan_instances.add(instance_id)
            done_event.set()

        if removed_confirmed:
            if stop_err is not None:
                logger.warning(
                    "stop_instance failed for %s before successful remove_instance: %s",
                    instance_id,
                    stop_err,
                )
            return True

        err = remove_err or stop_err
        if err is not None and raise_on_error:
            raise err
        return False

    def get(self, sandbox_id: str) -> Sandbox | None:
        with self._lock:
            return self._sandboxes.get(sandbox_id)

    def get_scoped(self, sandbox_id: str, *, thread_id: str, user_id: str) -> Sandbox | None:
        with self._lock:
            if self._scope_to_id.get((user_id, thread_id)) != sandbox_id:
                return None
            return self._sandboxes.get(sandbox_id)

    def owns_thread_sandbox(self, sandbox_id: str, thread_id: str) -> bool:
        with self._lock:
            if sandbox_id not in self._sandboxes:
                return False
            actual_scope = self._id_to_scope.get(sandbox_id)
            return actual_scope is not None and actual_scope[1] == thread_id

    def thread_sandbox_id(self, thread_id: str) -> str | None:
        with self._lock:
            for scope, sid in self._scope_to_id.items():
                if scope[1] == thread_id and sid in self._sandboxes:
                    return sid
            return None

    def _require_composable_provider(self, action: str) -> None:
        if self._backend != "composable":
            raise RuntimeError(f"{action} requires backend='composable'")

    def _require_active_composable_sandbox(self, sandbox_id: str, action: str) -> DeerFlowSandbox:
        self._require_composable_provider(action)
        with self._lock:
            sb = self._sandboxes.get(sandbox_id)
        if sb is None:
            raise KeyError(f"sandbox {sandbox_id!r} is not active")
        return sb

    def list_capabilities(self) -> list[ComposableCapability]:
        """Discover enabled declarative capabilities when running with backend='composable'."""
        self._require_composable_provider("list_capabilities")
        return self._client.list_capabilities()

    def create_slot_grant(
        self, sandbox_id: str, capability: str, *, access_mode: str | None = None,
        auto_attach: bool = False,
    ) -> ComposableGrant:
        sb = self._require_active_composable_sandbox(sandbox_id, "create_slot_grant")
        try:
            return sb.create_slot_grant(capability, access_mode=access_mode, auto_attach=auto_attach)
        finally:
            self._refresh_generation(sb)

    def revoke_slot_grant(self, grant_id: str) -> ComposableGrantRevokeResult:
        self._require_composable_provider("revoke_slot_grant")
        return self._client.revoke_grant(grant_id)

    def _refresh_generation(self, sb: DeerFlowSandbox) -> None:
        with self._lock:
            if self._sandboxes.get(sb.id) is sb:
                self._sync_generation_locked(sb)

    def _sync_generation_locked(self, sb: DeerFlowSandbox) -> None:
        if self._backend == "composable":
            gen = sb.workspace_generation
            if gen and gen > 0:
                self._instance_generations[sb.instance_id] = gen

    def ensure_capability(
        self,
        sandbox_id: str,
        capability: str,
        *,
        access_mode: str | None = None,
    ) -> ComposableEnsureResult:
        """Idempotently attach or reuse a capability slot on an active composable sandbox."""
        sb = self._require_active_composable_sandbox(sandbox_id, "ensure_capability")
        res = sb.ensure_capability(capability, access_mode=access_mode)
        self._refresh_generation(sb)
        return res

    def detach_capability(
        self, sandbox_id: str, capability: str
    ) -> ComposableSlotDetachResult:
        """Detach and destroy a single capability slot on an active composable sandbox."""
        sb = self._require_active_composable_sandbox(sandbox_id, "detach_capability")
        result = sb.detach_capability(capability)
        self._refresh_generation(sb)
        return result

    def create_snapshot(
        self,
        sandbox_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> ComposableSnapshot:
        """Create an immutable SHA-256-verified snapshot of an active composable sandbox."""
        sb = self._require_active_composable_sandbox(sandbox_id, "create_snapshot")
        return sb.create_snapshot(name=name, description=description)

    def list_snapshots(self, sandbox_id: str | None = None) -> list[ComposableSnapshot]:
        """List snapshots for a specific active sandbox or all caller-tenant snapshots."""
        self._require_composable_provider("list_snapshots")
        if sandbox_id is None:
            return self._client.list_snapshots()
        sb = self._require_active_composable_sandbox(sandbox_id, "list_snapshots")
        return sb.list_snapshots()

    def restore_snapshot(
        self, sandbox_id: str, snapshot_id: str
    ) -> ComposableSnapshot:
        """Restore a same-tenant snapshot into an active composable sandbox."""
        sb = self._require_active_composable_sandbox(sandbox_id, "restore_snapshot")
        res = sb.restore_snapshot(snapshot_id)
        self._refresh_generation(sb)
        return res

    def delete_snapshot(self, snapshot_id: str) -> ComposableSnapshotDeleteResult:
        """Permanently delete a tenant-owned workspace snapshot."""
        self._require_composable_provider("delete_snapshot")
        return self._client.delete_snapshot(snapshot_id)

    def _upload_host_dir_to_sandbox(
        self,
        sb: DeerFlowSandbox,
        *,
        host_root: Path,
        remote_root: str,
        ignore_dirs: frozenset[str] = frozenset(),
        file_count: int = 0,
        total_bytes: int = 0,
        deadline: float,
    ) -> tuple[int, int]:
        if not host_root.exists() or not host_root.is_dir():
            return file_count, total_bytes
        if _is_link_or_junction(host_root):
            logger.warning("Skipping symlinked host directory during sandbox restore: %s", host_root)
            return file_count, total_bytes
        host_root = host_root.resolve()

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        for dirpath, dirnames, filenames in os.walk(host_root, followlinks=False):
            if time.monotonic() >= deadline:
                logger.warning("Host-to-sandbox sync reached deadline for %s", remote_root)
                break
            current = Path(dirpath)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in ignore_dirs:
                    continue
                if _is_link_or_junction(current / dname):
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if time.monotonic() >= deadline or file_count >= _MAX_SYNC_FILES or total_bytes >= _MAX_SYNC_TOTAL_BYTES:
                    logger.warning("Host-to-sandbox sync stopped at limit for %s", remote_root)
                    return file_count, total_bytes
                fpath = current / fname
                if _is_link_or_junction(fpath):
                    continue
                try:
                    st = fpath.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > _MAX_SYNC_FILE_BYTES or total_bytes + st.st_size > _MAX_SYNC_TOTAL_BYTES:
                    logger.warning(
                        "Skipping oversized host file %s (%d bytes) during sandbox restore",
                        fpath.name,
                        st.st_size,
                    )
                    continue
                rel_posix = fpath.relative_to(host_root).as_posix()
                try:
                    parts = _validate_sync_rel_parts(rel_posix)
                except ValueError:
                    continue
                try:
                    fd = os.open(fpath, open_flags)
                    with os.fdopen(fd, "rb") as fh:
                        opened_st = os.fstat(fh.fileno())
                        if not stat.S_ISREG(opened_st.st_mode):
                            continue
                        data = fh.read(_MAX_SYNC_FILE_BYTES + 1)
                    if len(data) > _MAX_SYNC_FILE_BYTES or total_bytes + len(data) > _MAX_SYNC_TOTAL_BYTES:
                        continue
                except OSError as exc:
                    logger.warning("Could not read host file %s for sandbox restore: %s", fpath, exc)
                    continue
                remote_path = posixpath.join(remote_root, *parts)
                if self._idle_park_seconds and remote_root == f"{VIRTUAL_PATH_PREFIX.rstrip('/')}/uploads":
                    digest = hashlib.sha256(data).digest()
                    if sb._upload_digests.get(remote_path) != digest:
                        sb.update_file(remote_path, data)
                        sb._upload_digests[remote_path] = digest
                else:
                    sb.update_file(remote_path, data)
                file_count += 1
                total_bytes += len(data)
        return file_count, total_bytes

    def _restore_thread_files_from_host(
        self, sb: DeerFlowSandbox, *, thread_id: str, user_id: str, uploads_only: bool = False
    ) -> None:
        paths = _get_deerflow_paths()
        if paths is None:
            return
        base_prefix = VIRTUAL_PATH_PREFIX.rstrip("/")
        mappings = (
            ("sandbox_uploads_dir", "uploads", f"{base_prefix}/uploads", frozenset()),
            ("sandbox_work_dir", "workspace", f"{base_prefix}/workspace", _WORKSPACE_SYNC_IGNORED_DIRS),
            ("sandbox_outputs_dir", "outputs", f"{base_prefix}/outputs", frozenset()),
        )
        selected = mappings[:1] if uploads_only else mappings

        if _is_native_file_path(base_prefix, allow_root=True) and sb._session._has_native_file_api("upload_archive"):
            sources: list[tuple[Path | None, str, frozenset[str]]] = []
            for method_name, arc_prefix, _remote_root, ignore_dirs in selected:
                host_dir = _resolve_host_thread_dir(paths, method_name, thread_id, user_id)
                sources.append((host_dir, arc_prefix, ignore_dirs))
            native_deadline = time.monotonic() + _NATIVE_SYNC_DEADLINE_SECONDS
            tar_bytes, file_count, _total_bytes, new_digests = _pack_trees_to_tar(
                sources,
                max_files=_NATIVE_MAX_SYNC_FILES,
                max_file_bytes=_NATIVE_MAX_SYNC_FILE_BYTES,
                max_archive_bytes=_NATIVE_MAX_SYNC_ARCHIVE_BYTES,
                deadline=native_deadline,
                dereference_intra_category_symlinks=False,
                strict=False,
                include_empty_roots=False,
                skip_unchanged_digests=sb._upload_digests if self._idle_park_seconds else None,
                digest_remote_prefix=base_prefix,
            )
            if file_count == 0:
                return
            try:
                sb._session._upload_archive_unchecked(base_prefix, tar_bytes)
                if self._idle_park_seconds and new_digests:
                    sb._upload_digests.update(new_digests)
                return
            except SandboxError as exc:
                if not _is_file_transfer_unsupported(exc):
                    raise

        deadline = time.monotonic() + _SYNC_DEADLINE_SECONDS
        file_count = 0
        total_bytes = 0
        for method_name, _arc_prefix, remote_root, ignore_dirs in selected:
            host_dir = _resolve_host_thread_dir(paths, method_name, thread_id, user_id)
            if host_dir is None:
                continue
            file_count, total_bytes = self._upload_host_dir_to_sandbox(
                sb,
                host_root=host_dir,
                remote_root=remote_root,
                ignore_dirs=ignore_dirs,
                file_count=file_count,
                total_bytes=total_bytes,
                deadline=deadline,
            )

    def _list_remote_sync_files(
        self,
        sb: DeerFlowSandbox,
        remote_root: str,
        *,
        ignore_dirs: frozenset[str],
    ) -> list[str | None]:
        q_root = shlex.quote(remote_root)
        prune_clause = ""
        if ignore_dirs:
            prune_names = " -o ".join(f"-name {shlex.quote(d)}" for d in sorted(ignore_dirs))
            prune_clause = f"\\( -type d \\( {prune_names} \\) -prune \\) -o "
        cmd = (
            f"if [ ! -d {q_root} ] || [ -L {q_root} ]; then exit 0; fi; "
            f"find {q_root} {prune_clause}-type f -print0 2>/dev/null "
            f"| head -c {_MAX_SYNC_LISTING_BYTES + 1} | base64 | tr -d '\\n'"
        )
        res = sb._session.exec_raw(cmd, cwd="/", timeout_seconds=15)
        if res.exit_code != 0:
            raise OSError(f"remote listing failed for {remote_root}: exit {res.exit_code}")
        encoded = res.stdout.strip()
        if not encoded:
            return []
        raw_listing = base64.b64decode(encoded, validate=True)
        if len(raw_listing) > _MAX_SYNC_LISTING_BYTES:
            logger.warning(
                "Remote listing for %s exceeded %d bytes; skipping mirror",
                remote_root,
                _MAX_SYNC_LISTING_BYTES,
            )
            return []
        if raw_listing and not raw_listing.endswith(b"\0"):
            raise OSError(f"remote listing for {remote_root} was truncated")
        prefix = remote_root.rstrip("/") + "/"
        rels: list[str | None] = []
        for record in filter(None, raw_listing.split(b"\0")):
            try:
                decoded = record.decode("utf-8")
            except UnicodeDecodeError:
                rels.append(None)
                continue
            if decoded.startswith(prefix):
                rels.append(decoded[len(prefix) :])
            else:
                rels.append(None)
        return rels

    def _sync_remote_dir_to_host(
        self,
        sb: DeerFlowSandbox,
        *,
        remote_root: str,
        host_root: Path,
        ignore_dirs: frozenset[str],
        file_count: int,
        total_bytes: int,
        deadline: float,
    ) -> tuple[int, int]:
        rels = self._list_remote_sync_files(sb, remote_root, ignore_dirs=ignore_dirs)
        if not rels:
            return file_count, total_bytes
        ambiguous = _ambiguous_rel_paths(rels)
        for rel in rels:
            if time.monotonic() >= deadline or file_count >= _MAX_SYNC_FILES or total_bytes >= _MAX_SYNC_TOTAL_BYTES:
                logger.warning("Sandbox-to-host sync stopped at file, byte, or time limit for %s", remote_root)
                break
            if rel is None or rel in ambiguous:
                continue
            try:
                parts = _validate_sync_rel_parts(rel)
            except ValueError:
                continue
            remaining = _MAX_SYNC_TOTAL_BYTES - total_bytes
            limit = min(_MAX_SYNC_FILE_BYTES, remaining)
            if limit <= 0:
                break
            remote_path = posixpath.join(remote_root, *parts)
            staged: Path | None = None
            try:
                target = _safe_host_destination(host_root, parts)
                data = sb.download_file(remote_path, max_bytes=limit)
                total_bytes += len(data)
                file_count += 1
                with tempfile.NamedTemporaryFile(
                    prefix=".sandbox-sync-", dir=target.parent, delete=False
                ) as tmp:
                    staged = Path(tmp.name)
                    tmp.write(data)
                _safe_host_destination(host_root, parts)
                staged.replace(target)
                staged = None
            except (OSError, ValueError) as exc:
                logger.warning("Skipping sandbox sync for %s: %s", remote_path, exc)
            finally:
                if staged is not None:
                    try:
                        staged.unlink(missing_ok=True)
                    except OSError:
                        pass
        return file_count, total_bytes

    def _sync_thread_files_to_host(
        self, sb: DeerFlowSandbox, *, thread_id: str, user_id: str
    ) -> None:
        paths = _get_deerflow_paths()
        if paths is None:
            return
        base_prefix = VIRTUAL_PATH_PREFIX.rstrip("/")
        # Mirror outputs first (always prioritized for artifact preview), then workspace.
        mappings = (
            ("sandbox_outputs_dir", f"{base_prefix}/outputs", frozenset()),
            ("sandbox_work_dir", f"{base_prefix}/workspace", _WORKSPACE_SYNC_IGNORED_DIRS),
        )

        use_native = sb._session._has_native_file_api("download_archive")
        if use_native:
            native_deadline = time.monotonic() + _NATIVE_SYNC_DEADLINE_SECONDS
            file_count = 0
            total_bytes = 0
            fell_back = False
            for idx, (method_name, remote_root, ignore_dirs) in enumerate(mappings):
                host_dir = _resolve_host_thread_dir(paths, method_name, thread_id, user_id)
                if host_dir is None:
                    continue
                remaining_files = _NATIVE_MAX_SYNC_FILES - file_count
                remaining_bytes = _NATIVE_MAX_SYNC_ARCHIVE_BYTES - total_bytes
                if remaining_files <= 0 or remaining_bytes <= 0 or time.monotonic() >= native_deadline:
                    break
                try:
                    archive_res = sb._session._download_archive_unchecked(
                        remote_root,
                        max_bytes=remaining_bytes,
                        max_files=remaining_files,
                    )
                    file_count, total_bytes = _unpack_tar_to_host(
                        archive_res.data,
                        host_root=host_dir,
                        ignore_dirs=ignore_dirs,
                        file_count=file_count,
                        total_bytes=total_bytes,
                        max_files=_NATIVE_MAX_SYNC_FILES,
                        max_file_bytes=_NATIVE_MAX_SYNC_FILE_BYTES,
                        max_total_bytes=_NATIVE_MAX_SYNC_ARCHIVE_BYTES,
                        deadline=native_deadline,
                    )
                except SandboxError as exc:
                    if _is_file_transfer_unsupported(exc):
                        # Legacy server lacks /files/archive: fall back cleanly for remaining roots.
                        legacy_deadline = time.monotonic() + _SYNC_DEADLINE_SECONDS
                        for rem_method, rem_root, rem_ignore in mappings[idx:]:
                            rem_host = _resolve_host_thread_dir(paths, rem_method, thread_id, user_id)
                            if rem_host is None:
                                continue
                            file_count, total_bytes = self._sync_remote_dir_to_host(
                                sb,
                                remote_root=rem_root,
                                host_root=rem_host,
                                ignore_dirs=rem_ignore,
                                file_count=file_count,
                                total_bytes=total_bytes,
                                deadline=legacy_deadline,
                            )
                        fell_back = True
                        break
                    if exc.status == 404 and exc.code == "instance.file_not_found":
                        continue
                    logger.warning("Skipping native archive sync for %s: %s", remote_root, exc)
            if fell_back or use_native:
                return

        deadline = time.monotonic() + _SYNC_DEADLINE_SECONDS
        file_count = 0
        total_bytes = 0
        for method_name, remote_root, ignore_dirs in mappings:
            host_dir = _resolve_host_thread_dir(paths, method_name, thread_id, user_id)
            if host_dir is None:
                continue
            file_count, total_bytes = self._sync_remote_dir_to_host(
                sb,
                remote_root=remote_root,
                host_root=host_dir,
                ignore_dirs=ignore_dirs,
                file_count=file_count,
                total_bytes=total_bytes,
                deadline=deadline,
            )

    def delete_thread_upload(
        self, thread_id: str, filename: str, *, user_id: str | None = None
    ) -> None:
        """Remove a deleted upload file from the active or parked sandbox for this scope, if any."""
        if not filename or "/" in filename or "\\" in filename or "\x00" in filename or filename in (".", ".."):
            raise ValueError(f"Invalid upload filename: {filename!r}")
        scope_key = (user_id or "", thread_id)
        sid = derive_sandbox_scope_token(user_id=scope_key[0], thread_id=thread_id)
        with self._transition(sid):
            with self._lock:
                parked = self._parked_sandboxes.get(scope_key)
                sb = parked.sandbox if parked else self._sandboxes.get(self._scope_to_id.get(scope_key, ""))
            if sb is None:
                return
            remote_path = f"{VIRTUAL_PATH_PREFIX.rstrip('/')}/uploads/{filename}"
            sb._upload_digests.pop(remote_path, None)
            try:
                sb._session._delete_file_unchecked(remote_path, ignore_missing=True)
            except BaseException:
                if parked:
                    with self._lock:
                        self._evict_locked(scope_key)
                    self._destroy_instance_singleflight(
                        sb.instance_id, track_as_orphan=False, raise_on_error=True
                    )
                raise

    def delete_thread_storage(
        self, thread_id: str, *, user_id: str | None = None
    ) -> None:
        """Destroy the scope without mirroring or taking another snapshot."""
        scope = (user_id or "", thread_id)
        sid = derive_sandbox_scope_token(user_id=scope[0], thread_id=thread_id)
        with self._transition(sid):
            with self._lock:
                if scope in self._parked_sandboxes:
                    self._evict_locked(scope)
                if self._scope_to_id.get(scope) != sid and (sid, scope) not in self._releasing_instances.values():
                    return
            self._release_internal(sid, sync_to_host=False)

    def _resolve_and_validate_skills_root(self) -> str:
        if self._skills_container_path is not None:
            return _validate_skills_root(self._skills_container_path)
        configured_root: Any = None
        try:
            app_cfg = get_app_config()
            skills_cfg = getattr(app_cfg, "skills", None)
            configured_root = getattr(skills_cfg, "container_path", None)
        except Exception:
            configured_root = None
        if configured_root is not None and str(configured_root).strip() != "":
            return _validate_skills_root(str(configured_root).strip())
        return DEFAULT_SKILLS_CONTAINER_PATH

    def _upload_skill_projection(
        self,
        sb: DeerFlowSandbox,
        projection: Any,
        *,
        strict: bool,
    ) -> None:
        skills_root = self._resolve_and_validate_skills_root()
        categories: list[str] = list(_SKILL_CATEGORIES)
        legacy_user_dir = getattr(projection, "user", None)
        if legacy_user_dir is not None:
            categories.append("user")

        sources: list[tuple[Path | None, str, frozenset[str]]] = []
        for cat in categories:
            raw_dir = getattr(projection, cat, None)
            sources.append((Path(raw_dir) if raw_dir is not None else None, cat, frozenset()))

        deadline = time.monotonic() + _NATIVE_SYNC_DEADLINE_SECONDS
        tar_bytes, _file_count, _total_bytes, _digests = _pack_trees_to_tar(
            sources,
            max_files=_NATIVE_MAX_SYNC_FILES,
            max_file_bytes=_NATIVE_MAX_SYNC_FILE_BYTES,
            max_archive_bytes=_NATIVE_MAX_SYNC_ARCHIVE_BYTES,
            deadline=deadline,
            dereference_intra_category_symlinks=True,
            strict=strict,
            include_empty_roots=True,
        )

        if _is_native_file_path(skills_root, allow_root=True) and sb._session._has_native_file_api("upload_archive"):
            try:
                sb._session._upload_archive_unchecked(
                    skills_root,
                    tar_bytes,
                    replace=tuple(categories),
                    read_only=True,
                )
                return
            except SandboxError as exc:
                if not _is_file_transfer_unsupported(exc):
                    if exc.status == 403:
                        raise RuntimeError(
                            f"failed to sync skills to {skills_root!r} (HTTP 403 {exc.code or 'forbidden'}): "
                            "ensure the container mounts a writable bounded projected tmpfs at /mnt/skills "
                            "(runtime.docker.projected_tmpfs_bytes + runtime.docker.projected_mount_path or capability tmpfs)"
                        ) from exc
                    if exc.status == 413:
                        raise RuntimeError(
                            f"failed to sync skills to {skills_root!r}: archive exceeds server size limit (HTTP 413)"
                        ) from exc
                    raise RuntimeError(
                        f"failed to sync skills to {skills_root!r}: {exc}"
                    ) from exc
            except Exception as exc:
                raise RuntimeError(f"failed to sync skills to {skills_root!r}: {exc}") from exc

        # Legacy server fallback without /files/archive: fail closed on ANY non-zero exit code.
        for cat in categories:
            remote_cat_dir = posixpath.join(skills_root, cat)
            q_cat = shlex.quote(remote_cat_dir)
            prep = sb._session.exec_raw(
                f"chmod -R u+w -- {q_cat} 2>/dev/null || true; rm -rf -- {q_cat} && mkdir -p -- {q_cat}",
                cwd="/",
                timeout_seconds=15,
            )
            if prep.exit_code != 0:
                detail = prep.stderr.strip() or prep.stdout.strip() or f"exit {prep.exit_code}"
                raise RuntimeError(
                    f"failed to prepare skill directory {remote_cat_dir!r} ({detail}); "
                    "ensure /mnt/skills is mounted writable (runtime.docker.projected_tmpfs_bytes + runtime.docker.projected_mount_path or capability tmpfs)"
                )

        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                if not member.isreg():
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                remote_path = posixpath.join(skills_root, member.name)
                try:
                    sb.update_file(remote_path, extracted.read())
                except Exception as exc:
                    raise RuntimeError(
                        f"failed to upload skill file {remote_path!r}: {exc}"
                    ) from exc

    def _upload_shared_skills(
        self,
        sb: DeerFlowSandbox,
        *,
        thread_id: str | None,
        user_id: str,
    ) -> None:
        """Best effort: upload shared enabled skills projection on acquire().

        Skips when a thread-scoped policy view directory already exists so a
        scoped agent never observes the unrestricted shared skill tree before
        ``sync_agent_skills`` runs.
        """
        paths = _get_deerflow_paths()
        if paths is None:
            return
        if thread_id is not None and user_id:
            thread_skills_fn = getattr(paths, "thread_skills_view_dir", None)
            if callable(thread_skills_fn):
                try:
                    thread_view = thread_skills_fn(thread_id, user_id=user_id)
                except Exception as exc:
                    logger.warning(
                        "Could not check thread skill view for sandbox %s; skipping shared skills upload: %s",
                        sb.id,
                        exc,
                    )
                    return
                if thread_view is not None and Path(thread_view).exists():
                    return
        try:
            from deerflow.skills.projection import ensure_skill_projections
            from deerflow.skills.storage import (
                get_or_new_skill_storage,
                get_or_new_user_skill_storage,
            )
        except ImportError:
            return

        try:
            app_cfg = get_app_config()
        except FileNotFoundError:
            return
        except Exception as exc:
            logger.warning(
                "Could not load DeerFlow config for shared skills projection on sandbox %s: %s",
                sb.id,
                exc,
            )
            return

        try:
            if user_id:
                storage = get_or_new_user_skill_storage(user_id, app_config=app_cfg)
            else:
                storage = get_or_new_skill_storage(app_config=app_cfg)
            projection = ensure_skill_projections(storage)
            self._upload_skill_projection(sb, projection, strict=False)
        except Exception as exc:
            logger.warning(
                "Could not upload shared skills projection for sandbox %s: %s",
                sb.id,
                exc,
            )

    def sync_agent_skills(
        self,
        sandbox_id: str,
        *,
        thread_id: str,
        user_id: str,
        projection: Any,
    ) -> None:
        """Atomically upload a prepared DeerFlow skill projection into the active sandbox."""
        with self._transition(sandbox_id):
            sb = self.get_scoped(sandbox_id, thread_id=thread_id, user_id=user_id)
            if sb is None:
                raise RuntimeError(
                    f"sandbox {sandbox_id!r} is not active for this skill projection scope"
                )
            self._upload_skill_projection(sb, projection, strict=True)

    def release(self, sandbox_id: str) -> None:
        with self._transition(sandbox_id):
            self._release_internal(sandbox_id, sync_to_host=True)

    def _release_internal(self, sandbox_id: str, *, sync_to_host: bool) -> None:
        targets: list[str] = []
        snapshot_target: DeerFlowSandbox | None = None
        sync_target: tuple[DeerFlowSandbox, tuple[str, str]] | None = None
        with self._lock:
            sb = self._sandboxes.pop(sandbox_id, None)
            scope = self._id_to_scope.pop(sandbox_id, None)
            if scope is not None and self._scope_to_id.get(scope) == sandbox_id:
                self._scope_to_id.pop(scope, None)
            if sb is not None:
                self._sync_generation_locked(sb)
                self._releasing_instances[sb.instance_id] = (sandbox_id, scope)
                targets.append(sb.instance_id)
                if sync_to_host and self._sync_thread_data and scope is not None and scope[1]:
                    sync_target = (sb, scope)
                if (
                    self._backend == "composable"
                    and sync_to_host
                    and self._auto_snapshot_on_release
                    and not sb._ephemeral_warm
                ):
                    snapshot_target = sb
            else:
                targets.extend(
                    iid
                    for iid, (sid, _sc) in self._releasing_instances.items()
                    if sid == sandbox_id
                )

        if sb is not None:
            with sb._mutation_lock:
                sb._inactive = True

        if sync_target is not None:
            sb_sync, (uid_sync, tid_sync) = sync_target
            try:
                self._sync_thread_files_to_host(sb_sync, thread_id=tid_sync, user_id=uid_sync)
            except Exception as exc:
                logger.warning(
                    "Failed to mirror sandbox %s thread files back to host before release: %s",
                    sandbox_id,
                    exc,
                )

        if snapshot_target is not None:
            try:
                sess = snapshot_target._require_composable_session("auto_snapshot_on_release")
                snap_gen = snapshot_target.workspace_generation
                sess.create_snapshot(
                    name=f"auto-release-{sandbox_id[:16]}",
                    description="Automatic checkpoint created before DeerFlow release()",
                    expected_generation=snap_gen if (snap_gen and snap_gen > 0) else None,
                )
            except Exception as exc:
                logger.warning(
                    "Auto-snapshot before release failed for sandbox %s (%s): %s",
                    sandbox_id,
                    snapshot_target.instance_id,
                    exc,
                )

        if sb is not None:
            with self._changed:
                self._sync_generation_locked(sb)
                if (
                    sync_to_host and scope and self._use_workspace_volume
                    and self._idle_park_seconds and not self._shutdown_called
                ):
                    if self._reaper is None:
                        reaper = threading.Thread(target=self._reap, name="deerflow-park", daemon=True)
                        reaper.start()
                        self._reaper = reaper
                    now = time.monotonic()
                    self._parked_sandboxes[scope] = _ParkedSandbox(sb, now, now + self._idle_park_seconds)
                    self._releasing_instances.pop(sb.instance_id)
                    self._changed.notify_all()
                    return

        first_err: Exception | None = None
        for iid in targets:
            try:
                self._destroy_instance_singleflight(
                    iid, track_as_orphan=False, raise_on_error=True
                )
            except Exception as exc:
                if first_err is None:
                    first_err = exc
        if first_err is not None:
            raise first_err

    def reset(self) -> None:
        self.shutdown()

    def shutdown(self) -> None:
        with self._lock:
            self._shutdown_called = True
            self._changed.notify_all()
            self._changed.wait_for(lambda: not self._busy)
            for scope in list(self._parked_sandboxes):
                self._evict_locked(scope)
            active = list(self._sandboxes.values())
            # Atomically move all active sandboxes into _releasing_instances so
            # every physical instance/workspace — including ones concurrently
            # grabbed by another thread's release() — goes through the unified
            # wait_inflight drain and retry path.
            for sid, sb in list(self._sandboxes.items()):
                self._sandboxes.pop(sid, None)
                scope = self._id_to_scope.pop(sid, None)
                if scope is not None and self._scope_to_id.get(scope) == sid:
                    self._scope_to_id.pop(scope, None)
                self._sync_generation_locked(sb)
                self._releasing_instances[sb.instance_id] = (sid, scope)
            releasing_iids = list(self._releasing_instances.keys())
            orphans = list(self._orphan_instances)
        if self._reaper is not None:
            self._reaper.join()
        for sb in active:
            with sb._mutation_lock, self._lock:
                sb._inactive = True
                if sb.instance_id in self._releasing_instances:
                    self._sync_generation_locked(sb)
        failed = 0
        for iid in releasing_iids:
            if not self._destroy_instance_singleflight(iid, track_as_orphan=False, wait_inflight=True):
                failed += 1
                logger.warning("Error cleaning up releasing instance %s during shutdown", iid)
        for iid in orphans:
            if not self._destroy_instance_singleflight(iid, track_as_orphan=True, wait_inflight=True):
                failed += 1
                logger.warning("Error cleaning up orphan instance %s during shutdown", iid)
        if failed:
            logger.warning("DeerFlowSandboxProvider shutdown completed with %d failed cleanups", failed)


class _PendingAcquire:
    def __init__(self) -> None:
        self.event = threading.Event()
        self.sandbox_id: str | None = None
        self.error: BaseException | None = None


# Friendly aliases
ShellEchoSandbox = DeerFlowSandbox
ShellEchoSandboxProvider = DeerFlowSandboxProvider

__all__ = [
    "DEFAULT_BACKEND",
    "DEFAULT_BASE_CAPABILITY",
    "DeerFlowSandbox",
    "DeerFlowSandboxProvider",
    "ShellEchoSandbox",
    "ShellEchoSandboxProvider",
    "VALID_BACKENDS",
]

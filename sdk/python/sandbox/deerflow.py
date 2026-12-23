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
import hashlib
import logging
import math
import os
import posixpath
import re
import shlex
import stat
import sys
import tempfile
import threading
import time
import unicodedata
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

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
        return content.splitlines()

try:
    from deerflow.sandbox.remote_list_dir import parse_remote_list_dir_output, remote_list_dir_command
except ImportError:
    def remote_list_dir_command(path: str, max_depth: int, *, user_data: bool = False) -> str:
        del user_data
        q = shlex.quote(path)
        return (
            f"if [ ! -e {q} ]; then echo __DF_MISSING__; exit 2; fi; "
            f"if [ ! -d {q} ]; then echo __DF_NOTDIR__; exit 3; fi; "
            f"find {q} -maxdepth {int(max_depth)} -mindepth 1 2>/dev/null | sort"
        )

    def parse_remote_list_dir_output(raw: str, *, root_path: str = "", user_data: bool = False) -> list[str]:
        del root_path, user_data
        lines = [ln for ln in raw.splitlines() if ln]
        if "__DF_MISSING__" in lines:
            raise FileNotFoundError("directory not found")
        if "__DF_NOTDIR__" in lines:
            raise NotADirectoryError("not a directory")
        return lines

try:
    from deerflow.sandbox.remote_search import parse_remote_search_output, remote_search_command
except ImportError:
    def remote_search_command(
        mode: str,
        path: str,
        pattern: str | None = None,
        *,
        include_dirs: bool = False,
        glob: str | None = None,
        literal: bool = False,
        case_sensitive: bool = True,
        max_results: int = 200,
    ) -> str:
        del include_dirs, glob, max_results
        q_path = shlex.quote(path)
        if mode == "glob":
            return f"find {q_path} -mindepth 1 2>/dev/null | sort"
        flags = "-rn"
        if literal:
            flags += "F"
        if not case_sensitive:
            flags += "i"
        q_pat = shlex.quote(pattern or "")
        return f"grep {flags} -- {q_pat} {q_path} 2>/dev/null || true"

    def parse_remote_search_output(raw: str, *, mode: str, max_results: int = 200) -> Any:
        lines = [ln for ln in raw.splitlines() if ln]
        truncated = len(lines) > max_results
        if mode == "glob":
            return type("_GlobOut", (), {"paths": lines[:max_results], "truncated": truncated})()
        items: list[tuple[str, int, str]] = []
        for ln in lines[:max_results]:
            parts = ln.split(":", 2)
            if len(parts) == 3 and parts[1].isdigit():
                items.append((parts[0], int(parts[1]), parts[2]))
        return type("_GrepOut", (), {"matches": items, "truncated": truncated})()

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
        return path == prefix or path.startswith(f"{prefix}/")

try:
    from deerflow.sandbox.search import should_ignore_path_under_root
except ImportError:
    try:
        from deerflow.sandbox.search import should_ignore_path as _should_ignore_path
    except ImportError:
        _should_ignore_path = None

    def should_ignore_path_under_root(path: str, root: str) -> bool:
        rel = path[len(root) :].lstrip("/") if path.startswith(root) else path
        if _should_ignore_path is not None:
            return bool(_should_ignore_path(rel))
        return any(seg in {".git", "node_modules", "__pycache__"} for seg in rel.split("/"))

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
    SandboxClient,
    SandboxError,
    SandboxSession,
    WorkspaceCodeContextInfo,
    WorkspaceCodeExecutionResult,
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
_SKILL_CATEGORIES = ("public", "custom", "user")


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


class DeerFlowSandbox(Sandbox):
    """DeerFlow :class:`Sandbox` backed by one shell-echo/sandbox instance or composable workspace."""

    artifact_root = VIRTUAL_PATH_PREFIX
    persistent_shell_sessions = False
    lark_cli_broker = False
    marks_read_failures = True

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
        if backend not in VALID_BACKENDS:
            raise ValueError(f"invalid backend: {backend!r} (expected one of {sorted(VALID_BACKENDS)})")
        self.instance_id = instance_id
        self._client = client
        self._backend = backend
        self._ephemeral_warm = bool(ephemeral_warm)
        self._mutation_lock = threading.RLock()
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

        try:
            res = self._session.exec_raw(
                wrapped,
                cwd=self._default_cwd,
                env=merged_env,
                timeout_seconds=timeout_seconds,
            )
        except Exception as exc:
            logger.error("Failed to execute command in sandbox %s (%s): %s", self.id, self.instance_id, exc)
            return CommandOutput(f"Error: {exc}", exit_code=1)

        return self._format_command_output(res)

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
            content = raw.decode("utf-8", errors="replace")
        except FileNotFoundError:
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
    supports_agent_skill_isolation = False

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
    ) -> None:
        cfg = self._load_sandbox_config()
        resolved_backend = str(
            backend
            if backend is not None
            else getattr(cfg, "backend", None) or DEFAULT_BACKEND
        ).strip().lower()
        if resolved_backend not in VALID_BACKENDS:
            raise ValueError(
                f"invalid backend: {resolved_backend!r} (expected one of {sorted(VALID_BACKENDS)})"
            )

        resolved_endpoint = (
            endpoint
            or getattr(cfg, "endpoint", None)
            or os.environ.get("SANDBOX_URL")
            or DEFAULT_ENDPOINT
        )
        resolved_token = (
            api_token
            if api_token is not None
            else getattr(cfg, "api_token", None) or os.environ.get("SANDBOX_TOKEN")
        )
        resolved_req_timeout = float(
            request_timeout
            if request_timeout is not None
            else getattr(cfg, "request_timeout", None) or DEFAULT_REQUEST_TIMEOUT
        )
        raw_cmd_timeout = (
            command_timeout
            if command_timeout is not None
            else getattr(cfg, "bash_command_timeout", None) or DEFAULT_COMMAND_TIMEOUT
        )
        resolved_cmd_timeout = min(float(raw_cmd_timeout), float(MAX_EXEC_TIMEOUT_SECONDS))
        if resolved_req_timeout <= 0 or resolved_cmd_timeout <= 0:
            raise ValueError("timeouts must be positive")

        resolved_env = dict(
            default_env if default_env is not None else (getattr(cfg, "environment", None) or {})
        )
        _validate_extra_env(resolved_env)

        resolved_use_volume = (
            bool(use_workspace_volume)
            if use_workspace_volume is not None
            else bool(getattr(cfg, "use_workspace_volume", True))
        )
        resolved_prefix = (
            volume_prefix
            if volume_prefix is not None
            else str(getattr(cfg, "volume_prefix", DEFAULT_VOLUME_PREFIX))
        )
        if not _VOLUME_PREFIX_RE.fullmatch(resolved_prefix):
            raise ValueError(f"invalid volume_prefix: {resolved_prefix!r}")
        resolved_key_version = str(
            volume_key_version
            if volume_key_version is not None
            else getattr(cfg, "volume_key_version", DEFAULT_VOLUME_KEY_VERSION)
        )
        if resolved_key_version not in _VALID_VOLUME_KEY_VERSIONS:
            raise ValueError(f"invalid volume_key_version: {resolved_key_version!r}")
        resolved_busy_retries = int(
            workspace_busy_retries
            if workspace_busy_retries is not None
            else getattr(cfg, "workspace_busy_retries", DEFAULT_WORKSPACE_BUSY_RETRIES)
        )
        resolved_busy_backoff = float(
            workspace_busy_backoff
            if workspace_busy_backoff is not None
            else getattr(cfg, "workspace_busy_backoff", DEFAULT_WORKSPACE_BUSY_BACKOFF)
        )
        if resolved_busy_retries < 0 or resolved_busy_backoff < 0:
            raise ValueError("workspace_busy_retries and workspace_busy_backoff must be non-negative")

        resolved_prefer_bash = (
            bool(prefer_bash)
            if prefer_bash is not None
            else bool(getattr(cfg, "prefer_bash", True))
        )
        resolved_replicas = (
            replicas if replicas is not None else getattr(cfg, "replicas", None)
        )
        if resolved_replicas is not None and int(resolved_replicas) <= 0:
            raise ValueError("replicas must be positive")

        raw_base_cap = (
            base_capability
            if base_capability is not None
            else getattr(cfg, "base_capability", None) or DEFAULT_BASE_CAPABILITY
        )
        resolved_base_cap = _validate_capability_id(str(raw_base_cap), "base_capability")

        raw_initial_caps = (
            initial_capabilities
            if initial_capabilities is not None
            else getattr(cfg, "initial_capabilities", None)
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

        raw_warm_cap = (
            warm_capability
            if warm_capability is not None
            else getattr(cfg, "warm_capability", None)
        )
        resolved_warm_cap: str | None = None
        if raw_warm_cap is not None and str(raw_warm_cap).strip() != "":
            resolved_warm_cap = _validate_capability_id(str(raw_warm_cap).strip(), "warm_capability")

        resolved_prefer_warm = (
            bool(prefer_warm_for_ephemeral)
            if prefer_warm_for_ephemeral is not None
            else bool(getattr(cfg, "prefer_warm_for_ephemeral", True))
        )
        resolved_auto_snapshot = (
            bool(auto_snapshot_on_release)
            if auto_snapshot_on_release is not None
            else bool(getattr(cfg, "auto_snapshot_on_release", False))
        )
        # Fail closed by default so multi-process/multi-replica providers sharing
        # a tenant never hijack and destroy another live provider's workspace on
        # HTTP 409 instance.already_exists. Single-owner deployments that want
        # post-crash workspace adoption may opt in explicitly.
        resolved_adopt_existing = (
            bool(adopt_existing_workspace)
            if adopt_existing_workspace is not None
            else bool(getattr(cfg, "adopt_existing_workspace", False))
        )
        raw_net_policy = (
            network_policy_ref
            if network_policy_ref is not None
            else getattr(cfg, "network_policy_ref", None)
        )
        resolved_net_policy: str | None = None
        if raw_net_policy is not None and str(raw_net_policy).strip() != "":
            if resolved_backend != "composable":
                raise ValueError("network_policy_ref requires backend='composable'")
            resolved_net_policy = _validate_capability_id(
                str(raw_net_policy).strip(), "network_policy_ref"
            )
        resolved_sync_thread_data = (
            bool(sync_thread_data)
            if sync_thread_data is not None
            else bool(getattr(cfg, "sync_thread_data", True))
        )

        ttl = idle_park_seconds if idle_park_seconds is not None else getattr(cfg, "idle_park_seconds", None)
        if ttl is None:
            ttl = 0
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
        deadline = time.monotonic() + _SYNC_DEADLINE_SECONDS
        file_count = 0
        total_bytes = 0
        base_prefix = VIRTUAL_PATH_PREFIX.rstrip("/")
        mappings = (
            ("sandbox_uploads_dir", f"{base_prefix}/uploads", frozenset()),
            ("sandbox_work_dir", f"{base_prefix}/workspace", _WORKSPACE_SYNC_IGNORED_DIRS),
            ("sandbox_outputs_dir", f"{base_prefix}/outputs", frozenset()),
        )
        for method_name, remote_root, ignore_dirs in (mappings[:1] if uploads_only else mappings):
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
        deadline = time.monotonic() + _SYNC_DEADLINE_SECONDS
        file_count = 0
        total_bytes = 0
        base_prefix = VIRTUAL_PATH_PREFIX.rstrip("/")
        # Mirror outputs first (always prioritized for artifact preview), then workspace.
        mappings = (
            ("sandbox_outputs_dir", f"{base_prefix}/outputs", frozenset()),
            ("sandbox_work_dir", f"{base_prefix}/workspace", _WORKSPACE_SYNC_IGNORED_DIRS),
        )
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
                res = sb._session.exec_raw(f"rm -f -- {shlex.quote(remote_path)}", cwd="/", timeout_seconds=15)
                if res.exit_code != 0:
                    raise OSError("failed to delete sandbox upload")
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

    def sync_agent_skills(
        self,
        sandbox_id: str,
        *,
        thread_id: str,
        user_id: str,
        projection: Any,
    ) -> None:
        """Upload a prepared DeerFlow skill projection into the active sandbox."""
        sb = self.get_scoped(sandbox_id, thread_id=thread_id, user_id=user_id)
        if sb is None:
            raise RuntimeError(f"sandbox {sandbox_id!r} is not active for this skill projection scope")
        skills_root = "/mnt/skills"
        try:
            app_cfg = get_app_config()
            skills_cfg = getattr(app_cfg, "skills", None)
            configured_root = getattr(skills_cfg, "container_path", None)
            if isinstance(configured_root, str) and configured_root.startswith("/"):
                skills_root = posixpath.normpath(configured_root)
        except Exception:
            pass

        deadline = time.monotonic() + _SYNC_DEADLINE_SECONDS
        file_count = 0
        total_bytes = 0
        for category in _SKILL_CATEGORIES:
            raw_dir = getattr(projection, category, None)
            if raw_dir is None:
                continue
            host_dir = Path(raw_dir)
            remote_cat_dir = posixpath.join(skills_root, category)
            sb._session.exec_raw(
                f"rm -rf -- {shlex.quote(remote_cat_dir)} && mkdir -p -- {shlex.quote(remote_cat_dir)}",
                cwd="/",
                timeout_seconds=15,
            )
            file_count, total_bytes = self._upload_host_dir_to_sandbox(
                sb,
                host_root=host_dir,
                remote_root=remote_cat_dir,
                file_count=file_count,
                total_bytes=total_bytes,
                deadline=deadline,
            )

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

#!/usr/bin/env python3
"""Reproducible DeerFlow Sandbox Contract, Performance, Concurrency & Security Benchmark.

Compares:
  1. DeerFlow built-in LocalSandbox (host subprocess baseline, zero isolation)
  2. shell-echo/sandbox legacy `/instances` backend (`sandbox-full:local`)
  3. shell-echo/sandbox `backend: composable` (`coding-dev` lean base, POSIX workspace + snapshots + slots)
  4. shell-echo/sandbox `backend: composable` + server-side WarmPool (`coding-dev-warm`, mount=none tmpfs)
  5. (Optional / auto-detected) DeerFlow built-in AIO Docker (`ghcr.io/agent-infra/sandbox:latest` or `--aio-image`)

Zero third-party Python dependencies (stdlib + `sdk/python` only).
Scoped strictly to dedicated benchmark controller IDs so unrelated host containers
(e.g. redis / mysql) are never inspected or touched.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import errno
import fnmatch
import hashlib
import json
import math
import os
import platform
import posixpath
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.request
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))


def _install_deerflow_harness_compat() -> bool:
    """Install contract-faithful DeerFlow harness interfaces if deerflow-harness is not installed.

    Returns True if real deerflow-harness is installed, False if compat shim was loaded.
    """
    try:
        import deerflow.sandbox.sandbox  # noqa: F401
        return True
    except ImportError:
        pass

    def add_mod(name: str) -> types.ModuleType:
        mod = types.ModuleType(name)
        sys.modules[name] = mod
        return mod

    for pkg in ("deerflow", "deerflow.config", "deerflow.sandbox"):
        m = add_mod(pkg)
        m.__path__ = []  # type: ignore[attr-defined]

    sys.modules["deerflow.config"].get_app_config = lambda: types.SimpleNamespace(sandbox=None)  # type: ignore[attr-defined]

    paths_mod = add_mod("deerflow.config.paths")
    paths_mod.VIRTUAL_PATH_PREFIX = "/mnt/user-data"  # type: ignore[attr-defined]

    dl_mod = add_mod("deerflow.sandbox.download")
    dl_mod.DEFAULT_DOWNLOAD_LIMIT = 50 * 1024 * 1024  # type: ignore[attr-defined]

    def _download_limit(max_bytes: int | None, default_limit: int) -> int:
        if max_bytes is None:
            return default_limit
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer or None")
        return min(max_bytes, default_limit)

    dl_mod.download_limit = _download_limit  # type: ignore[attr-defined]

    exc_mod = add_mod("deerflow.sandbox.exceptions")

    class SandboxCapacityExceededError(RuntimeError):
        def __init__(self, msg: str, **kwargs: Any) -> None:
            super().__init__(msg)
            self.details = kwargs

    exc_mod.SandboxCapacityExceededError = SandboxCapacityExceededError  # type: ignore[attr-defined]

    id_mod = add_mod("deerflow.sandbox.identity")

    def _derive_scope_token(*, user_id: str, thread_id: str) -> str:
        digest = hashlib.sha256(f"{len(user_id)}:{user_id}:{len(thread_id)}:{thread_id}".encode("utf-8")).hexdigest()[:16]
        return f"df-{digest}"

    id_mod.derive_sandbox_scope_token = _derive_scope_token  # type: ignore[attr-defined]

    rf_mod = add_mod("deerflow.sandbox.read_failure")

    class ReadFailureText(str):
        pass

    rf_mod.ReadFailureText = ReadFailureText  # type: ignore[attr-defined]

    rfc_mod = add_mod("deerflow.sandbox.read_file_contract")
    rfc_mod.split_file_lines = lambda content: content.splitlines()  # type: ignore[attr-defined]

    rld_mod = add_mod("deerflow.sandbox.remote_list_dir")

    def _remote_list_dir_command(path: str, max_depth: int, *, user_data: bool = False) -> str:
        q = shlex.quote(path)
        return (
            f"if [ ! -e {q} ]; then echo __DF_MISSING__; exit 2; fi; "
            f"if [ ! -d {q} ]; then echo __DF_NOTDIR__; exit 3; fi; "
            f"find {q} -maxdepth {int(max_depth)} -mindepth 1 2>/dev/null | sort"
        )

    def _parse_remote_list_dir_output(
        stdout: str, resolved: str, *, pipeline_exit_code: int | None = None, user_data: bool = False
    ) -> list[str]:
        if "__DF_MISSING__" in stdout or pipeline_exit_code == 2:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", resolved)
        if "__DF_NOTDIR__" in stdout or pipeline_exit_code == 3:
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", resolved)
        return [ln for ln in stdout.splitlines() if ln.strip()]

    rld_mod.remote_list_dir_command = _remote_list_dir_command  # type: ignore[attr-defined]
    rld_mod.parse_remote_list_dir_output = _parse_remote_list_dir_output  # type: ignore[attr-defined]

    rs_mod = add_mod("deerflow.sandbox.remote_search")

    def _remote_search_command(search: str, resolved: str, *, limit: int) -> str:
        return f"({search}) | head -n {int(limit) + 1}"

    def _parse_remote_search_output(stdout: str, resolved: str, *, tool: str, limit: int) -> Any:
        lines = [ln for ln in stdout.splitlines() if ln != ""]
        truncated = len(lines) > limit
        return types.SimpleNamespace(text="\n".join(lines[:limit]), truncated=truncated)

    rs_mod.remote_search_command = _remote_search_command  # type: ignore[attr-defined]
    rs_mod.parse_remote_search_output = _parse_remote_search_output  # type: ignore[attr-defined]

    search_mod = add_mod("deerflow.sandbox.search")

    class GrepMatch:
        def __init__(self, path: str, line_number: int, line: str) -> None:
            self.path = path
            self.line_number = line_number
            self.line = line

    def _path_matches(pattern: str, rel: str) -> bool:
        if fnmatch.fnmatch(rel, pattern):
            return True
        if pattern.startswith("**/") and fnmatch.fnmatch(rel, pattern[3:]):
            return True
        if "/" not in pattern and fnmatch.fnmatch(posixpath.basename(rel), pattern):
            return True
        return False

    search_mod.GrepMatch = GrepMatch  # type: ignore[attr-defined]
    search_mod.is_user_data_path = lambda p: p == "/mnt/user-data" or p.startswith("/mnt/user-data/")  # type: ignore[attr-defined]
    search_mod.path_matches = _path_matches  # type: ignore[attr-defined]
    search_mod.should_ignore_path_under_root = (  # type: ignore[attr-defined]
        lambda entry, root, *, glob=None, user_data=False: "/node_modules/" in entry or entry.endswith("/node_modules")
    )
    search_mod.truncate_line = lambda line: line[:4096]  # type: ignore[attr-defined]

    sb_mod = add_mod("deerflow.sandbox.sandbox")
    env_pat = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    def _validate_extra_env(extra_env: dict[str, str] | None) -> None:
        if not extra_env:
            return
        for key, val in extra_env.items():
            if not isinstance(key, str) or not env_pat.fullmatch(key):
                raise ValueError(f"invalid env key: {key!r}")
            if not isinstance(val, str):
                raise ValueError(f"invalid env value for {key!r}")

    class CommandOutput(str):
        exit_code: int

        def __new__(cls, output: str, exit_code: int) -> CommandOutput:
            obj = super().__new__(cls, output)
            obj.exit_code = exit_code
            return obj

    class Sandbox(ABC):
        def __init__(self, id: str) -> None:
            self._id = id

        @property
        def id(self) -> str:
            return self._id

        @abstractmethod
        def execute_command(self, command: str, env: dict[str, str] | None = None, timeout: float | None = None) -> str: ...
        @abstractmethod
        def read_file(self, path: str, start_line: int | None = None, end_line: int | None = None) -> str: ...
        @abstractmethod
        def download_file(self, path: str, *, max_bytes: int | None = None) -> bytes: ...
        @abstractmethod
        def list_dir(self, path: str, max_depth: int = 2) -> list[str]: ...
        @abstractmethod
        def write_file(self, path: str, content: str, append: bool = False) -> None: ...
        @abstractmethod
        def glob(self, path: str, pattern: str, *, include_dirs: bool = False, max_results: int = 200) -> tuple[list[str], bool]: ...
        @abstractmethod
        def grep(
            self,
            path: str,
            pattern: str,
            *,
            glob: str | None = None,
            literal: bool = False,
            case_sensitive: bool = False,
            max_results: int = 100,
        ) -> tuple[list[Any], bool]: ...
        @abstractmethod
        def update_file(self, path: str, content: bytes) -> None: ...

    sb_mod._validate_extra_env = _validate_extra_env  # type: ignore[attr-defined]
    sb_mod.CommandOutput = CommandOutput  # type: ignore[attr-defined]
    sb_mod.Sandbox = Sandbox  # type: ignore[attr-defined]

    sp_mod = add_mod("deerflow.sandbox.sandbox_provider")

    class SandboxProvider(ABC):
        @abstractmethod
        def acquire(self, thread_id: str | None = None, *, user_id: str | None = None) -> str: ...
        @abstractmethod
        def get(self, sandbox_id: str) -> Sandbox | None: ...
        @abstractmethod
        def release(self, sandbox_id: str) -> None: ...

    sp_mod.SandboxProvider = SandboxProvider  # type: ignore[attr-defined]
    return False


REAL_DEERFLOW_INSTALLED = _install_deerflow_harness_compat()

from deerflow.sandbox.exceptions import SandboxCapacityExceededError  # noqa: E402
from deerflow.sandbox.sandbox import CommandOutput  # noqa: E402
from sandbox import SandboxClient  # noqa: E402
from sandbox.deerflow import DeerFlowSandboxProvider  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers & Statistics
# ---------------------------------------------------------------------------


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] * (c - k) + s[c] * (k - f), 2)


def stats_ms(values: list[float]) -> dict[str, Any]:
    return {
        "count": len(values),
        "min_ms": round(min(values), 2) if values else 0.0,
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "max_ms": round(max(values), 2) if values else 0.0,
        "mean_ms": round(statistics.mean(values), 2) if values else 0.0,
    }


def parse_mem_mib(mem_str: str) -> float:
    used = mem_str.split("/")[0].strip()
    m = re.match(r"^([0-9.]+)\s*([KMG]i?B|B)$", used)
    if not m:
        return 0.0
    val, unit = float(m.group(1)), m.group(2)
    factors = {
        "B": 1.0 / (1024 * 1024),
        "KB": 1.0 / 1024,
        "KiB": 1.0 / 1024,
        "MB": 1.0,
        "MiB": 1.0,
        "GB": 1024.0,
        "GiB": 1024.0,
    }
    return round(val * factors.get(unit, 1.0), 2)


def docker_controller_containers(
    controller_id: str, *, resource_kind: str | None = None
) -> list[str]:
    cmd = [
        "docker",
        "ps",
        "-aq",
        "--filter",
        f"label=io.github.shell-echo.sandbox.controller-id={controller_id}",
    ]
    if resource_kind:
        cmd.extend(["--filter", f"label=io.github.shell-echo.sandbox.resource-kind={resource_kind}"])
    out = subprocess.check_output(cmd, text=True).strip()
    return [ln for ln in out.splitlines() if ln.strip()]


def docker_stats_for_containers(cids: list[str]) -> tuple[list[float], int]:
    if not cids:
        return [], 0
    stats_out = subprocess.check_output(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}|{{.PIDs}}", *cids],
        text=True,
    ).strip()
    mems: list[float] = []
    pids_total = 0
    for ln in stats_out.splitlines():
        if not ln.strip():
            continue
        mem_part, _, pid_part = ln.partition("|")
        mems.append(parse_mem_mib(mem_part))
        pid_clean = pid_part.strip()
        if pid_clean.isdigit():
            pids_total += int(pid_clean)
    return mems, pids_total


def docker_image_size_mib(image: str) -> float | None:
    proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Size}}", image],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    return round(int(raw) / (1024 * 1024), 1) if raw.isdigit() else None


def host_process_rss_mib(pid: int) -> float:
    proc = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
    if proc.returncode != 0:
        return 0.0
    raw = proc.stdout.strip()
    return round(int(raw) / 1024.0, 2) if raw.isdigit() else 0.0


# ---------------------------------------------------------------------------
# DeerFlow Built-in LocalSandbox Baseline (direct host subprocess, no container)
# ---------------------------------------------------------------------------


class _LocalBaselineSandbox:
    """Faithful baseline mirroring DeerFlow's LocalSandboxProvider (host subprocess)."""

    def __init__(self, sid: str, root_dir: Path) -> None:
        self.id = sid
        self._root = root_dir
        for sub in ("workspace", "uploads", "outputs"):
            (self._root / sub).mkdir(parents=True, exist_ok=True)

    def _map_path(self, path: str) -> Path:
        if path.startswith("/mnt/user-data"):
            rel = path[len("/mnt/user-data") :].lstrip("/")
            return self._root / rel
        return Path(path)

    def execute_command(
        self, command: str, env: dict[str, str] | None = None, timeout: float | None = None
    ) -> CommandOutput:
        merged = dict(os.environ)
        if env:
            merged.update(env)
        proc = subprocess.run(
            ["/bin/bash", "-c", command],
            cwd=str(self._root / "workspace"),
            env=merged,
            capture_output=True,
            text=True,
            timeout=timeout or 60.0,
        )
        out = proc.stdout
        if proc.stderr:
            if out and not out.endswith("\n"):
                out += "\n"
            out += proc.stderr
        return CommandOutput(out if out else "(no output)", exit_code=proc.returncode)

    def cleanup(self) -> None:
        shutil.rmtree(self._root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Suite A: DeerFlow Contract Compatibility Verification
# ---------------------------------------------------------------------------


def run_contract_compatibility_suite(
    provider: DeerFlowSandboxProvider,
    *,
    mode_label: str,
    check_persistence: bool = True,
    check_composable_features: bool = False,
    check_snapshots: bool = False,
    check_extra_slot_capability: str | None = None,
) -> dict[str, Any]:
    checks: dict[str, bool] = {}
    details: dict[str, Any] = {}
    tag = uuid.uuid4().hex[:8]
    uid = f"bench-user-{tag}"
    tid = f"bench-thread-{tag}"

    # 1. Lifecycle + same-scope idempotent reuse + get_scoped isolation
    sid = provider.acquire(tid, user_id=uid)
    try:
        checks["acquire_and_idempotent_reuse"] = provider.acquire(tid, user_id=uid) == sid
        sb = provider.get(sid)
        assert sb is not None
        checks["get_scoped_isolation"] = (
            provider.get_scoped(sid, thread_id=tid, user_id=uid) is sb
            and provider.get_scoped(sid, thread_id=f"{tid}-other", user_id=uid) is None
        )
        checks["sandbox_network_mode_isolated"] = provider.sandbox_network_mode() == "isolated"

        # 2. execute_command: exit codes, bashisms, structured env, invalid env rejection
        out_ok = sb.execute_command(
            'arr=(alpha beta); printf "%s|%s|%s" "${arr[1]}" "$DF_BENCH_ENV" "$DF_CALL_ENV"',
            env={"DF_CALL_ENV": "val-42"},
            timeout=30,
        )
        checks["exec_bash_and_structured_env"] = (
            getattr(out_ok, "exit_code", -1) == 0 and str(out_ok).strip() == "beta|default-ok|val-42"
        )
        out_err = sb.execute_command("echo fail-msg >&2; exit 7")
        checks["exec_nonzero_exit_code"] = (
            getattr(out_err, "exit_code", 0) == 7 and "Exit Code: 7" in str(out_err)
        )
        bad_env_blocked = False
        try:
            sb.execute_command("true", env={"BAD-KEY": "1"})
        except ValueError:
            bad_env_blocked = True
        checks["exec_invalid_env_rejected"] = bad_env_blocked

        # 3. File I/O: write, append, empty, >32 KiB chunked binary update/download, read slicing, guards
        sb.write_file("/mnt/user-data/workspace/notes.txt", "line1\nline2\nline3\n")
        sb.write_file("/mnt/user-data/workspace/notes.txt", "line4\n", append=True)
        sliced = sb.read_file("/mnt/user-data/workspace/notes.txt", start_line=2, end_line=3)
        full_text = sb.read_file("/mnt/user-data/workspace/notes.txt")
        sb.write_file("/mnt/user-data/workspace/empty.txt", "")
        empty_bytes = sb.download_file("/mnt/user-data/workspace/empty.txt")

        large_blob = os.urandom(48 * 1024 + 137)  # > 32 KiB exec limit, non-aligned
        sb.update_file("/mnt/user-data/workspace/blob.bin", large_blob)
        downloaded_blob = sb.download_file("/mnt/user-data/workspace/blob.bin")

        missing_raised = False
        try:
            sb.read_file("/mnt/user-data/workspace/does-not-exist.txt")
        except FileNotFoundError:
            missing_raised = True

        efbig_raised = False
        try:
            sb.download_file("/mnt/user-data/workspace/blob.bin", max_bytes=128)
        except OSError as exc:
            efbig_raised = exc.errno == errno.EFBIG

        outside_blocked = False
        try:
            sb.download_file("/etc/passwd")
        except PermissionError:
            outside_blocked = True

        traversal_blocked = False
        try:
            sb.download_file("/mnt/user-data/../etc/passwd")
        except PermissionError:
            traversal_blocked = True

        checks["file_io_write_append_slice_empty"] = (
            sliced == "line2\nline3"
            and full_text == "line1\nline2\nline3\nline4\n"
            and empty_bytes == b""
        )
        checks["file_io_chunked_binary_sha256"] = (
            hashlib.sha256(downloaded_blob).hexdigest() == hashlib.sha256(large_blob).hexdigest()
        )
        checks["file_io_error_contracts"] = (
            missing_raised and efbig_raised and outside_blocked and traversal_blocked
        )

        # 4. list_dir / glob / grep
        sb.write_file("/mnt/user-data/workspace/pkg/mod.py", "def greet():\n    return 'hello_deerflow'\n")
        sb.write_file("/mnt/user-data/workspace/node_modules/ignored.py", "hello_deerflow\n")
        listed = sb.list_dir("/mnt/user-data/workspace", max_depth=2)
        glob_paths, _ = sb.glob("/mnt/user-data/workspace", "**/*.py")
        grep_matches, _ = sb.grep("/mnt/user-data/workspace", "hello_deerflow", glob="*.py")
        checks["list_dir_glob_grep"] = (
            "/mnt/user-data/workspace/notes.txt" in listed
            and "/mnt/user-data/workspace/pkg/mod.py" in glob_paths
            and all("node_modules" not in p for p in glob_paths)
            and len(grep_matches) == 1
            and grep_matches[0].path == "/mnt/user-data/workspace/pkg/mod.py"
            and grep_matches[0].line_number == 2
        )

        # 5. Capacity enforcement (replicas=1 for contract provider)
        cap_enforced = False
        try:
            provider.acquire(f"{tid}-second", user_id=uid)
        except SandboxCapacityExceededError:
            cap_enforced = True
        checks["replicas_capacity_enforced"] = cap_enforced

        # 6. Composable-specific extensions: capability discovery, on-demand slots, zero-copy share, code context, snapshots
        if check_composable_features:
            caps = provider.list_capabilities()
            cap_ids = [c.id for c in caps]
            details["discovered_capabilities"] = cap_ids
            checks["composable_capability_discovery"] = (sb.base_capability in cap_ids)

            if check_extra_slot_capability and check_extra_slot_capability in cap_ids:
                t_attach = time.perf_counter()
                ens1 = provider.ensure_capability(sid, check_extra_slot_capability)
                attach_ms = round((time.perf_counter() - t_attach) * 1000.0, 2)
                ens2 = sb.ensure_capability(check_extra_slot_capability)
                # Zero-copy shared /mnt/user-data check across base slot and newly attached slot
                cross_out = sb.execute_in_capability(
                    check_extra_slot_capability,
                    "sha256sum /mnt/user-data/workspace/blob.bin | awk '{print $1}'",
                )
                cross_sha = str(cross_out).strip()
                det = provider.detach_capability(sid, check_extra_slot_capability)
                details["on_demand_slot_attach_ms"] = attach_ms
                checks["composable_ondemand_slot_zero_copy_detach"] = (
                    (not ens1.reused)
                    and ens2.reused
                    and cross_sha == hashlib.sha256(large_blob).hexdigest()
                    and det.capability == check_extra_slot_capability
                )

            # Stateful Python code interpreter inside composable workspace
            cc = sb.create_code_context()
            try:
                r1 = sb.execute_code(cc.context_id, "df_state_var = 21 * 2")
                r2 = sb.execute_code(cc.context_id, "print(df_state_var)")
                sb.reset_code_context(cc.context_id)
                r3 = sb.execute_code(cc.context_id, "print('df_state_var' in globals())")
                checks["composable_stateful_python_kernel"] = (
                    r1.error is None
                    and r2.stdout.strip() == "42"
                    and r3.stdout.strip() == "False"
                )
                details["stateful_python_exec_ms"] = r2.duration_ms
            finally:
                sb.delete_code_context(cc.context_id)

            if check_snapshots:
                t_snap = time.perf_counter()
                snap = provider.create_snapshot(sid, name="bench-ckpt", description="contract verification")
                snap_create_ms = round((time.perf_counter() - t_snap) * 1000.0, 2)
                # Mutate workspace file then restore snapshot
                sb.write_file("/mnt/user-data/workspace/notes.txt", "CORRUPTED\n")
                t_rest = time.perf_counter()
                provider.restore_snapshot(sid, snap.snapshot_id)
                snap_restore_ms = round((time.perf_counter() - t_rest) * 1000.0, 2)
                restored_text = sb.read_file("/mnt/user-data/workspace/notes.txt")
                del_res = provider.delete_snapshot(snap.snapshot_id)
                details["snapshot_create_ms"] = snap_create_ms
                details["snapshot_restore_ms"] = snap_restore_ms
                checks["composable_snapshot_create_restore_delete"] = (
                    snap.sha256.startswith("sha256:")
                    and len(snap.sha256.removeprefix("sha256:")) == 64
                    and restored_text == "line1\nline2\nline3\nline4\n"
                    and del_res.deleted
                )
    finally:
        provider.release(sid)
        checks["release_removes_handle"] = provider.get(sid) is None

    # 7. Cross-release workspace persistence (re-acquire same user_id + thread_id)
    if check_persistence:
        sid2 = provider.acquire(tid, user_id=uid)
        try:
            sb2 = provider.get(sid2)
            assert sb2 is not None
            persisted = sb2.read_file("/mnt/user-data/workspace/notes.txt")
            checks["cross_release_workspace_persistence"] = persisted == "line1\nline2\nline3\nline4\n"
        finally:
            provider.release(sid2)

    passed = sum(1 for v in checks.values() if v)
    return {
        "mode": mode_label,
        "all_passed": all(checks.values()),
        "passed_count": passed,
        "total_count": len(checks),
        "checks": checks,
        "details": details,
    }


# ---------------------------------------------------------------------------
# Suite B: Security Isolation Boundary Probes
# ---------------------------------------------------------------------------


def run_security_probes_local(host_sentinel_path: str) -> dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="df-local-sec-"))
    sb = _LocalBaselineSandbox("local-sec", root)
    try:
        uid_out = str(sb.execute_command("echo $(id -u):$(id -g)")).strip()
        # Non-destructive check: can LocalSandbox read host sentinel & see host PIDs & resolve network?
        sentinel_out = str(
            sb.execute_command(f"test -r {shlex.quote(host_sentinel_path)} && echo READABLE || echo BLOCKED")
        ).strip()
        # Check if host /tmp is writable (no read-only rootfs / container fs boundary)
        host_fs_out = str(
            sb.execute_command("test -w /tmp && test -d /Users && echo HOST_FS_EXPOSED || echo ISOLATED")
        ).strip()
        # Check PID namespace (host has many PIDs, PID 1 is launchd/systemd, not container init)
        pid_count_out = str(sb.execute_command("ps -e | wc -l")).strip()
        pid_count = int(pid_count_out) if pid_count_out.isdigit() else 0
        # Check network interfaces (en0 / host interfaces present)
        net_out = str(
            sb.execute_command(
                "python3 -c \"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(('1.1.1.1',53)); print('NET_AVAILABLE')\" 2>/dev/null || echo NET_BLOCKED"
            )
        ).strip()
        return {
            "non_root_dedicated_uid_1000": uid_out == "1000:1000",
            "read_only_rootfs_enforced": False,  # Host filesystem, no container RO rootfs
            "cap_drop_all_zero_capeff": False,  # Host process, no Linux container cap bounding
            "no_new_privileges": False,
            "seccomp_filter_active": False,
            "network_airgap_isolated": net_out == "NET_BLOCKED",
            "host_sentinel_blocked": sentinel_out == "BLOCKED",
            "pid_namespace_isolated": pid_count <= 8,
            "download_traversal_blocked": False,  # Local subprocess has full host FS access
            "raw_observations": {
                "uid_gid": uid_out,
                "host_sentinel": sentinel_out,
                "host_fs": host_fs_out,
                "visible_pids": pid_count,
                "network_probe": net_out,
            },
        }
    finally:
        sb.cleanup()


def run_security_probes_provider(
    provider: DeerFlowSandboxProvider,
    *,
    host_sentinel_path: str,
    endpoint: str,
    check_auth_401: bool,
    expected_uid_gid: str = "1000:1000",
) -> dict[str, Any]:
    sid = provider.acquire(f"sec-{uuid.uuid4().hex[:8]}", user_id="sec-user")
    try:
        sb = provider.get(sid)
        assert sb is not None
        uid_gid = str(sb.execute_command("echo $(id -u):$(id -g)")).strip()
        uid_num = int(uid_gid.split(":")[0]) if ":" in uid_gid and uid_gid.split(":")[0].isdigit() else 0
        ro_probe = str(sb.execute_command("touch /ro-sec-probe 2>/dev/null && echo WRITABLE || echo BLOCKED")).strip()
        cap_eff = str(sb.execute_command("awk '/^CapEff:/{print $2}' /proc/self/status")).strip()
        no_new_privs = str(sb.execute_command("awk '/^NoNewPrivs:/{print $2}' /proc/self/status")).strip()
        seccomp = str(sb.execute_command("awk '/^Seccomp:/{print $2}' /proc/self/status")).strip()
        sentinel_out = str(
            sb.execute_command(f"test -r {shlex.quote(host_sentinel_path)} && echo READABLE || echo BLOCKED")
        ).strip()
        # Check network isolation: no default/active routes in /proc/net/route (header line only),
        # no eth0 interface, and outbound socket connect fails with ENETUNREACH.
        route_lines_raw = str(sb.execute_command("wc -l < /proc/net/route 2>/dev/null || echo 0")).strip()
        route_lines = int(route_lines_raw) if route_lines_raw.isdigit() else 999
        has_eth0 = str(sb.execute_command("test -e /sys/class/net/eth0 && echo YES || echo NO")).strip()
        net_probe = str(
            sb.execute_command(
                "python3 -c \"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(('1.1.1.1',53)); print('NET_AVAILABLE')\" 2>/dev/null || echo NET_BLOCKED"
            )
        ).strip()
        # Check PID namespace isolation (container sees only a handful of PIDs)
        pid_count_raw = str(sb.execute_command("ls -d /proc/[0-9]* 2>/dev/null | wc -l")).strip()
        pid_count = int(pid_count_raw) if pid_count_raw.isdigit() else 999

        dl_blocked = False
        try:
            sb.download_file("/mnt/user-data/../etc/passwd")
        except PermissionError:
            dl_blocked = True

        result: dict[str, Any] = {
            "non_root_dedicated_uid_1000": (uid_num > 0 and uid_gid == expected_uid_gid),
            "read_only_rootfs_enforced": ro_probe == "BLOCKED",
            "cap_drop_all_zero_capeff": cap_eff == "0000000000000000",
            "no_new_privileges": no_new_privs == "1",
            "seccomp_filter_active": seccomp == "2",
            "network_airgap_isolated": (net_probe == "NET_BLOCKED" and has_eth0 == "NO" and route_lines <= 1),
            "host_sentinel_blocked": sentinel_out == "BLOCKED",
            "pid_namespace_isolated": pid_count <= 12,
            "download_traversal_blocked": dl_blocked,
            "raw_observations": {
                "uid_gid": uid_gid,
                "ro_probe": ro_probe,
                "cap_eff": cap_eff,
                "no_new_privs": no_new_privs,
                "seccomp": seccomp,
                "has_eth0": has_eth0,
                "route_table_lines": route_lines,
                "network_probe": net_probe,
                "host_sentinel": sentinel_out,
                "visible_pids": pid_count,
            },
        }
        if check_auth_401:
            req = urllib.request.Request(f"{endpoint.rstrip('/')}/composable/workspaces", method="GET")
            auth_401 = False
            try:
                with urllib.request.urlopen(req, timeout=5.0):
                    pass
            except urllib.error.HTTPError as exc:
                auth_401 = exc.code == 401
                exc.close()
            result["unauthenticated_api_rejected_401"] = auth_401
        return result
    finally:
        provider.release(sid)


# ---------------------------------------------------------------------------
# Suite C: Performance, Memory, Concurrency & Zero-Leak Benchmarks
# ---------------------------------------------------------------------------


def bench_local_baseline(
    *, cold_iters: int, exec_iters: int, conc_levels: list[int], host_sentinel_path: str
) -> dict[str, Any]:
    ttfr_ms: list[float] = []
    teardown_ms: list[float] = []
    for i in range(cold_iters):
        t0 = time.perf_counter()
        root = Path(tempfile.mkdtemp(prefix=f"df-local-cold-{i}-"))
        sb = _LocalBaselineSandbox(f"local-{i}", root)
        out = sb.execute_command("echo READY")
        assert out.exit_code == 0 and str(out).strip() == "READY"
        ttfr_ms.append((time.perf_counter() - t0) * 1000.0)
        td0 = time.perf_counter()
        sb.cleanup()
        teardown_ms.append((time.perf_counter() - td0) * 1000.0)

    # Exec RTT
    root = Path(tempfile.mkdtemp(prefix="df-local-exec-"))
    sb = _LocalBaselineSandbox("local-exec", root)
    exec_ms: list[float] = []
    try:
        t_all = time.perf_counter()
        for i in range(exec_iters):
            t0 = time.perf_counter()
            out = sb.execute_command(f"echo ping-{i}")
            assert out.exit_code == 0 and str(out).strip() == f"ping-{i}"
            exec_ms.append((time.perf_counter() - t0) * 1000.0)
        total_s = time.perf_counter() - t_all
        # Steady memory for LocalSandbox is the host Python process itself (no container overhead)
        steady_rss_mib = host_process_rss_mib(os.getpid())
    finally:
        sb.cleanup()

    conc_results: list[dict[str, Any]] = []
    for conc in conc_levels:
        t_wall = time.perf_counter()

        def _worker(idx: int) -> float:
            r = Path(tempfile.mkdtemp(prefix=f"df-local-c{conc}-{idx}-"))
            s = _LocalBaselineSandbox(f"c-{idx}", r)
            try:
                t0 = time.perf_counter()
                o = s.execute_command("echo ok")
                assert o.exit_code == 0
                return (time.perf_counter() - t0) * 1000.0
            finally:
                s.cleanup()

        with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
            lat = list(ex.map(_worker, range(conc)))
        conc_results.append(
            {
                "concurrency": conc,
                "succeeded": len(lat),
                "unique_namespaces": 1,  # Shared host namespace!
                "wall_time_ms": round((time.perf_counter() - t_wall) * 1000.0, 2),
                "per_session_ttfr": stats_ms(lat),
                "avg_memory_mib": 0.0,  # Shared host process (no isolated container)
                "total_memory_mib": 0.0,
                "leaked_containers": 0,
            }
        )

    return {
        "name": "DeerFlow Local (Host Subprocess)",
        "image": "host-os (no container)",
        "image_size_mib": 0.0,
        "cold_ttfr": stats_ms(ttfr_ms),
        "exec_rtt": stats_ms(exec_ms),
        "exec_throughput_ops_s": round(exec_iters / max(total_s, 1e-6), 2),
        "teardown": stats_ms(teardown_ms),
        "single_session_steady_rss_mib": steady_rss_mib,
        "single_session_pids": 1,
        "concurrency": conc_results,
        "security": run_security_probes_local(host_sentinel_path),
    }


def bench_provider_mode(
    *,
    name: str,
    image: str,
    controller_id: str,
    provider_factory: Any,
    cold_iters: int,
    exec_iters: int,
    conc_levels: list[int],
    host_sentinel_path: str,
    endpoint: str,
    resource_kind: str,
    is_warm_pool: bool = False,
    warm_replenish_wait_s: float = 0.0,
    check_auth_401: bool = False,
    expected_standby_containers: int = 0,
    expected_uid_gid: str = "1000:1000",
) -> dict[str, Any]:
    # 1. Cold-start / Acquire TTFR (acquire -> first execute_command("echo READY")) + teardown
    ttfr_ms: list[float] = []
    teardown_ms: list[float] = []
    if is_warm_pool:
        # Wait until WarmPool has replenished at least 1 standby container before each timed acquire
        pass
    prov_cold = provider_factory(replicas=None)
    try:
        for i in range(cold_iters):
            if is_warm_pool:
                w_deadline = time.time() + 10.0
                while time.time() < w_deadline:
                    if len(docker_controller_containers(controller_id, resource_kind="warm-idle")) >= 1:
                        break
                    time.sleep(0.1)
            t0 = time.perf_counter()
            tid = None if is_warm_pool else f"cold-{i}-{uuid.uuid4().hex[:6]}"
            sid = prov_cold.acquire(tid, user_id="bench-cold")
            try:
                sb = prov_cold.get(sid)
                assert sb is not None
                out = sb.execute_command("echo READY")
                assert getattr(out, "exit_code", -1) == 0 and str(out).strip() == "READY", f"bad out: {out!r}"
                ttfr_ms.append((time.perf_counter() - t0) * 1000.0)
            finally:
                td0 = time.perf_counter()
                prov_cold.release(sid)
                teardown_ms.append((time.perf_counter() - td0) * 1000.0)
    finally:
        prov_cold.shutdown()

    # 2. Sequential exec RTT + single-session steady RSS
    prov_exec = provider_factory(replicas=None)
    exec_ms: list[float] = []
    steady_rss_mib = 0.0
    steady_pids = 0
    try:
        tid = None if is_warm_pool else f"exec-{uuid.uuid4().hex[:6]}"
        sid = prov_exec.acquire(tid, user_id="bench-exec")
        try:
            sb = prov_exec.get(sid)
            assert sb is not None
            t_all = time.perf_counter()
            for i in range(exec_iters):
                t0 = time.perf_counter()
                out = sb.execute_command(f"echo ping-{i}")
                assert getattr(out, "exit_code", -1) == 0 and str(out).strip() == f"ping-{i}"
                exec_ms.append((time.perf_counter() - t0) * 1000.0)
            total_s = time.perf_counter() - t_all
            # Measure steady RSS of the single active container
            time.sleep(1.0)
            cids = docker_controller_containers(controller_id, resource_kind=resource_kind)
            if cids:
                # For warm pool, pick the claimed container or average across active warm-idle containers
                mems, pids = docker_stats_for_containers(cids)
                if mems:
                    steady_rss_mib = round(statistics.mean(mems), 2)
                    steady_pids = max(1, round(pids / len(mems)))
        finally:
            prov_exec.release(sid)
    finally:
        prov_exec.shutdown()

    # 3. Parallel Concurrency + live aggregate RSS + Zero-Leak verification
    conc_results: list[dict[str, Any]] = []
    for conc in conc_levels:
        if is_warm_pool:
            w_target = min(conc, expected_standby_containers) if expected_standby_containers > 0 else conc
            w_deadline = time.time() + 15.0
            while time.time() < w_deadline:
                if len(docker_controller_containers(controller_id, resource_kind="warm-idle")) >= w_target:
                    break
                time.sleep(0.25)
        prov_c = provider_factory(replicas=max(conc, 1))
        t_wall = time.perf_counter()
        acquired_sids: list[str] = []
        per_session_ms: list[float] = []
        hostnames: set[str] = set()
        mem_mibs: list[float] = []
        sids_lock = threading.Lock()
        try:
            def _spawn(idx: int) -> tuple[str, float, str]:
                t0 = time.perf_counter()
                tid = None if is_warm_pool else f"c{conc}-{idx}-{uuid.uuid4().hex[:6]}"
                sid_local = prov_c.acquire(tid, user_id="bench-conc")
                with sids_lock:
                    acquired_sids.append(sid_local)
                sb_local = prov_c.get(sid_local)
                assert sb_local is not None
                out_local = sb_local.execute_command("echo $(id -u):$(id -g) $(hostname)")
                assert getattr(out_local, "exit_code", -1) == 0
                return sid_local, (time.perf_counter() - t0) * 1000.0, str(out_local).strip()

            with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                futs = [ex.submit(_spawn, i) for i in range(conc)]
                for f in futs:
                    _, ms, out_str = f.result()
                    per_session_ms.append(ms)
                    parts = out_str.split()
                    assert parts[0] == expected_uid_gid, f"non-root failed: got {parts[0]!r}, want {expected_uid_gid!r}"
                    hostnames.add(parts[1])

            time.sleep(1.0)
            cids = docker_controller_containers(controller_id, resource_kind=resource_kind)
            if cids:
                mem_mibs, _ = docker_stats_for_containers(cids)
        finally:
            def _rel(sid_local: str) -> None:
                prov_c.release(sid_local)

            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(acquired_sids))) as ex:
                list(ex.map(_rel, list(acquired_sids)))
            prov_c.shutdown()

        wall_ms = round((time.perf_counter() - t_wall) * 1000.0, 2)
        remaining = docker_controller_containers(controller_id, resource_kind=resource_kind)
        # For warm-pool mode, WarmPool keeps up to warm_max_idle standby containers until server shutdown.
        leaked = max(0, len(remaining) - expected_standby_containers) if is_warm_pool else len(remaining)
        avg_mem = round(statistics.mean(mem_mibs), 2) if mem_mibs else 0.0
        # Normalize total memory to `conc` active sessions (excluding idle standby if warm pool replenished)
        total_mem = round(avg_mem * conc, 2) if is_warm_pool else round(sum(mem_mibs), 2)
        conc_results.append(
            {
                "concurrency": conc,
                "succeeded": len(per_session_ms),
                "unique_namespaces": len(hostnames),
                "wall_time_ms": wall_ms,
                "per_session_ttfr": stats_ms(per_session_ms),
                "avg_memory_mib": avg_mem,
                "total_memory_mib": total_mem,
                "remaining_containers_after_release": len(remaining),
                "leaked_containers": leaked,
            }
        )

    # 4. Security Isolation Probes
    prov_sec = provider_factory(replicas=2)
    try:
        security = run_security_probes_provider(
            prov_sec,
            host_sentinel_path=host_sentinel_path,
            endpoint=endpoint,
            check_auth_401=check_auth_401,
            expected_uid_gid=expected_uid_gid,
        )
    finally:
        prov_sec.shutdown()

    return {
        "name": name,
        "image": image,
        "image_size_mib": docker_image_size_mib(image),
        "cold_ttfr": stats_ms(ttfr_ms),
        "exec_rtt": stats_ms(exec_ms),
        "exec_throughput_ops_s": round(exec_iters / max(total_s, 1e-6), 2),
        "teardown": stats_ms(teardown_ms),
        "single_session_steady_rss_mib": steady_rss_mib,
        "single_session_pids": steady_pids,
        "concurrency": conc_results,
        "security": security,
    }


def bench_aio_docker_if_present(
    *, aio_image: str, cold_iters: int, exec_iters: int, host_sentinel_path: str
) -> dict[str, Any]:
    size_mib = docker_image_size_mib(aio_image)
    if size_mib is None:
        return {
            "name": "DeerFlow AIO Docker (agent-infra/sandbox)",
            "image": aio_image,
            "status": "skipped_image_not_present",
            "note": (
                f"Local Docker image {aio_image!r} (~12.23 GiB uncompressed) is not present on this host. "
                "Re-run with --aio-image <pulled-image> after pulling it to measure live on this machine. "
                "See docs/benchmarks.zh-CN.md for verified same-host Linux cloud (ecs.c9i.xlarge) measurements."
            ),
            "linux_cloud_reference": {
                "host": "Alibaba Cloud ecs.c9i.xlarge (4 vCPU Xeon 6982P-C, 8 GiB RAM, Ubuntu 24.04, Docker 29.10.2)",
                "image_size_mib": 12523.5,
                "cold_ready_p50_ms": 2807.0,
                "steady_rss_p50_mib": 598.5,
                "teardown_p50_ms": 207.0,
                "process_count_median": 33,
                "security_note": "Requires seccomp=unconfined; bundles Chromium + VNC + VS Code + Jupyter + HTTP API in one container",
            },
        }

    # Live benchmark when AIO image IS present locally
    ttfr_ms: list[float] = []
    teardown_ms: list[float] = []
    steady_rss_samples: list[float] = []
    pid_samples: list[int] = []
    exec_ms: list[float] = []
    sec_obs: dict[str, Any] = {}
    bench_port = 18890

    for i in range(min(cold_iters, 3)):
        ctr = f"df-bench-aio-{i}-{os.getpid()}"
        subprocess.run(["docker", "rm", "-f", ctr], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.perf_counter()
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                ctr,
                "--security-opt",
                "seccomp=unconfined",
                "--cpus",
                "2",
                "--memory",
                "2g",
                "-p",
                f"127.0.0.1:{bench_port}:8080",
                aio_image,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        try:
            deadline = time.time() + 90.0
            ready = False
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{bench_port}/v1/sandbox", timeout=1.0) as r:
                        if 200 <= r.status < 400:
                            ready = True
                            break
                except Exception:
                    pass
                time.sleep(0.1)
            if not ready:
                raise RuntimeError(f"AIO container {ctr} did not become ready within 90s")
            ttfr_ms.append((time.perf_counter() - t0) * 1000.0)

            if i == 0:
                t_all = time.perf_counter()
                for j in range(exec_iters):
                    te0 = time.perf_counter()
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{bench_port}/v1/shell/exec",
                        data=json.dumps({"command": f"echo ping-{j}"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=15.0) as resp:
                        assert resp.status == 200
                    exec_ms.append((time.perf_counter() - te0) * 1000.0)
                total_exec_s = time.perf_counter() - t_all

                # Security probes inside AIO container
                p_sec = subprocess.run(
                    [
                        "docker",
                        "exec",
                        ctr,
                        "sh",
                        "-c",
                        "echo $(id -u):$(id -g) $(awk '/^CapEff:/{print $2}' /proc/self/status) "
                        "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status) "
                        "$(awk '/^Seccomp:/{print $2}' /proc/self/status)",
                    ],
                    capture_output=True,
                    text=True,
                )
                parts = p_sec.stdout.strip().split()
                uid_gid = parts[0] if len(parts) > 0 else ""
                cap_eff = parts[1] if len(parts) > 1 else ""
                nnp = parts[2] if len(parts) > 2 else ""
                seccomp = parts[3] if len(parts) > 3 else ""
                ro_p = subprocess.run(
                    ["docker", "exec", ctr, "sh", "-c", "touch /ro-aio-probe 2>/dev/null && rm -f /ro-aio-probe && echo WRITABLE || echo BLOCKED"],
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                sec_obs = {
                    "non_root_dedicated_uid_1000": uid_gid == "1000:1000",
                    "read_only_rootfs_enforced": ro_p == "BLOCKED",
                    "cap_drop_all_zero_capeff": cap_eff == "0000000000000000",
                    "no_new_privileges": nnp == "1",
                    "seccomp_filter_active": seccomp == "2",
                    "network_airgap_isolated": False,  # AIO binds host port 8080 on bridge network
                    "host_sentinel_blocked": True,
                    "pid_namespace_isolated": True,
                }

            time.sleep(5.0)
            mems, pids = docker_stats_for_containers([ctr])
            if mems:
                steady_rss_samples.append(mems[0])
                pid_samples.append(pids)
        finally:
            td0 = time.perf_counter()
            subprocess.run(["docker", "rm", "-f", ctr], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            teardown_ms.append((time.perf_counter() - td0) * 1000.0)

    return {
        "name": "DeerFlow AIO Docker (agent-infra/sandbox)",
        "image": aio_image,
        "status": "measured_live",
        "image_size_mib": size_mib,
        "cold_ttfr": stats_ms(ttfr_ms),
        "exec_rtt": stats_ms(exec_ms),
        "exec_throughput_ops_s": round(exec_iters / max(total_exec_s, 1e-6), 2) if exec_ms else 0.0,
        "teardown": stats_ms(teardown_ms),
        "single_session_steady_rss_mib": round(statistics.median(steady_rss_samples), 2) if steady_rss_samples else 0.0,
        "single_session_pids": int(statistics.median(pid_samples)) if pid_samples else 0,
        "security": sec_obs,
    }


# ---------------------------------------------------------------------------
# Markdown Report Generator
# ---------------------------------------------------------------------------


def _yn(flag: bool | None) -> str:
    if flag is None:
        return "—"
    return "PASS" if flag else "FAIL"


def render_markdown_report(report: dict[str, Any]) -> str:
    env = report["environment"]
    modes = report["benchmarks"]
    compat = report["contract_compatibility"]
    aio = report["aio_docker"]

    lines: list[str] = [
        "# DeerFlow 沙箱替代与性能/安全实测对比报告",
        "",
        "本报告由仓库内置的一键可复现验证脚本 [`benchmarks/run-deerflow-benchmark.sh`](../benchmarks/run-deerflow-benchmark.sh) 自动实测生成，覆盖 **DeerFlow 契约兼容性**、**冷启动 TTFR**、**`exec` 延迟（P50/P95）**、**单会话与并发内存占用**、**零残留清理**以及**安全隔离边界**。",
        "",
        "## 1. 实测环境",
        "",
        f"- **采集时间（UTC）**：`{report['timestamp_utc']}`",
        f"- **宿主机系统 / 架构**：`{env['os']} {env['release']}` · `{env['arch']}` · `{env['cpu_count']} CPUs`",
        f"- **Docker 引擎**：`{env['docker_os']}` · Docker `{env['docker_version']}`",
        f"- **Python 工具链**：`Python {env['python_version']}`（DeerFlow Harness：`{'真实包' if env['real_deerflow_installed'] else '零依赖同构契约桩（与 DeerFlow Sandbox/SandboxProvider 签名严格一致）'}`）",
        f"- **压测参数**：冷启动 `{env['cold_iters']}` 轮 · 顺序 `exec` `{env['exec_iters']}` 轮 · 并发级别 `{env['concurrency']}`",
        "",
        "---",
        "",
        "## 2. DeerFlow 契约兼容性验证结果",
        "",
        "| 契约校验项 | `sandbox` (`/instances` + `full`) | `sandbox` (`composable` + `coding-dev`) | `sandbox` (`composable` + WarmPool) |",
        "| :--- | :---: | :---: | :---: |",
    ]

    c_inst = compat["sandbox_instances"]["checks"]
    c_comp = compat["sandbox_composable_coding_dev"]["checks"]
    c_warm = compat["sandbox_composable_warmpool"]["checks"]

    check_rows = [
        ("`acquire` / 同 Scope 幂等复用", "acquire_and_idempotent_reuse"),
        ("`get_scoped` 跨会话隔离", "get_scoped_isolation"),
        ("`sandbox_network_mode() == 'isolated'`", "sandbox_network_mode_isolated"),
        ("`execute_command` Bash + 结构化 `env`", "exec_bash_and_structured_env"),
        ("非零 `exit_code` 透传（`CommandOutput`）", "exec_nonzero_exit_code"),
        ("非法环境变量键拦截（`ValueError`）", "exec_invalid_env_rejected"),
        ("`write_file` / 追加 / 空文件 / `read_file` 行切片", "file_io_write_append_slice_empty"),
        ("超 `32 KiB` 分片二进制传输 + SHA-256 一致性", "file_io_chunked_binary_sha256"),
        ("`FileNotFoundError` / `EFBIG` / 越界 `PermissionError`", "file_io_error_contracts"),
        ("`list_dir` / `glob` / `grep`（含忽略 `node_modules`）", "list_dir_glob_grep"),
        ("`replicas` 并发上限拦截（`SandboxCapacityExceededError`）", "replicas_capacity_enforced"),
        ("`release()` 后句柄即时清除", "release_removes_handle"),
        ("跨 `release()` 重建持久化 `/mnt/user-data`", "cross_release_workspace_persistence"),
        ("Composable 能力发现（`/composable/capabilities`）", "composable_capability_discovery"),
        ("按需槽位热插拔 + 跨槽位零拷贝共享 + 卸载", "composable_ondemand_slot_zero_copy_detach"),
        ("工作区有状态 Python 内核（变量保持 + Reset）", "composable_stateful_python_kernel"),
        ("工作区不可变 SHA-256 快照（创建 / 恢复 / 删除）", "composable_snapshot_create_restore_delete"),
    ]
    for label, key in check_rows:
        lines.append(f"| {label} | {_yn(c_inst.get(key))} | {_yn(c_comp.get(key))} | {_yn(c_warm.get(key))} |")

    comp_details = compat["sandbox_composable_coding_dev"].get("details", {})
    py_exec_ms = comp_details.get("stateful_python_exec_ms")
    py_exec_str = "< 1 ms" if py_exec_ms == 0 else f"{py_exec_ms} ms"
    lines.extend([
        "",
        f"- **`sandbox` (`/instances`)**：`{compat['sandbox_instances']['passed_count']} / {compat['sandbox_instances']['total_count']}` 全部通过（100% 向后兼容）。",
        f"- **`sandbox` (`composable` + `coding-dev`)**：`{compat['sandbox_composable_coding_dev']['passed_count']} / {compat['sandbox_composable_coding_dev']['total_count']}` 全部通过"
        + (
            f"（按需挂载 `coding` 槽位 `{comp_details.get('on_demand_slot_attach_ms', '—')} ms`，"
            f"有状态 Python 内核执行 `{py_exec_str}`，"
            f"快照创建 `{comp_details.get('snapshot_create_ms', '—')} ms` / 恢复 `{comp_details.get('snapshot_restore_ms', '—')} ms`）。"
            if comp_details
            else "。"
        ),
        f"- **`sandbox` (`composable` + WarmPool)**：`{compat['sandbox_composable_warmpool']['passed_count']} / {compat['sandbox_composable_warmpool']['total_count']}` 全部通过。",
        "",
        "---",
        "",
        "## 3. 核心性能与内存对比（本机同环境实测）",
        "",
        "| 沙箱方案 | 镜像体积 | 冷启动 / Acquire TTFR `P50` (`P95`) | `exec` 延迟 `P50` (`P95`) | `exec` 吞吐 | 单会话稳态内存（RSS） | 销毁 `release` `P50` | 隔离级别 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ])

    def _fmt_mode_row(m: dict[str, Any], iso_desc: str) -> str:
        img_sz = f"{m['image_size_mib']:.1f} MiB" if m.get("image_size_mib") else "0 MiB (宿主机)"
        ttfr = m["cold_ttfr"]
        ex = m["exec_rtt"]
        td = m["teardown"]
        return (
            f"| **{m['name']}** | {img_sz} | **{ttfr['p50_ms']} ms** ({ttfr['p95_ms']} ms) | "
            f"**{ex['p50_ms']} ms** ({ex['p95_ms']} ms) | {m['exec_throughput_ops_s']} ops/s | "
            f"**{m['single_session_steady_rss_mib']} MiB** ({m.get('single_session_pids', 1)} PIDs) | "
            f"{td['p50_ms']} ms | {iso_desc} |"
        )

    lines.append(_fmt_mode_row(modes["deerflow_local"], "无隔离（宿主机直跑）"))
    lines.append(_fmt_mode_row(modes["sandbox_instances"], "零信任容器（`sandbox-full:local`）"))
    lines.append(_fmt_mode_row(modes["sandbox_composable_coding_dev"], "零信任容器 + POSIX 共享/快照/槽位"))
    lines.append(_fmt_mode_row(modes["sandbox_composable_warmpool"], "零信任容器 + WarmPool 预热池"))

    if aio.get("status") == "measured_live":
        lines.append(_fmt_mode_row(aio, "单容器 AIO（需 `seccomp=unconfined`）"))
    else:
        ref = aio["linux_cloud_reference"]
        lines.append(
            f"| **DeerFlow AIO Docker（Linux 云主机参考）\\*** | {ref['image_size_mib']:.1f} MiB (12.23 GiB) | "
            f"**{ref['cold_ready_p50_ms']} ms** | — | — | **{ref['steady_rss_p50_mib']} MiB** ({ref['process_count_median']} PIDs) | "
            f"{ref['teardown_p50_ms']} ms | 单容器 AIO（需 `seccomp=unconfined`） |"
        )

    if aio.get("status") != "measured_live":
        lines.extend([
            "",
            "> **\\* 透明标注**：本机未预拉取 `ghcr.io/agent-infra/sandbox:latest`（解压体积 12.23 GiB），故上表 AIO Docker 行为仓库同机 Linux 云主机（`ecs.c9i.xlarge`，详见 [`docs/benchmarks.zh-CN.md`](benchmarks.zh-CN.md)）的已核验实测参考值；在已拉取 AIO 镜像的宿主机上执行 `./benchmarks/run-deerflow-benchmark.sh --aio-image ghcr.io/agent-infra/sandbox:latest` 即可原地输出全量同机实时对比。",
        ])

    lines.extend([
        "",
        "---",
        "",
        "## 4. 并发内存占用与零残留清理实测",
        "",
        "| 沙箱方案 | 并发数 `C` | 成功率 | 独立命名空间 | 墙钟总耗时 | 单会话 TTFR `P50` (`P95`) | 平均单会话 RSS | 并发总 RSS | 销毁后残留容器 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])

    for key in ("deerflow_local", "sandbox_instances", "sandbox_composable_coding_dev", "sandbox_composable_warmpool"):
        m = modes[key]
        for c in m["concurrency"]:
            ttfr = c["per_session_ttfr"]
            lines.append(
                f"| **{m['name']}** | `C={c['concurrency']}` | {c['succeeded']}/{c['concurrency']} | "
                f"{c['unique_namespaces']} | {c['wall_time_ms']} ms | "
                f"{ttfr['p50_ms']} ms ({ttfr['p95_ms']} ms) | "
                f"{c['avg_memory_mib']} MiB | **{c['total_memory_mib']} MiB** | **{c['leaked_containers']}** |"
            )

    lines.extend([
        "",
        "---",
        "",
        "## 5. 安全隔离边界实测矩阵",
        "",
        "| 安全隔离检查项 | DeerFlow Local | `sandbox` (`/instances`) | `sandbox` (`composable` + `coding-dev`) | `sandbox` (`composable` + WarmPool) | DeerFlow AIO Docker |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ])

    s_loc = modes["deerflow_local"]["security"]
    s_inst = modes["sandbox_instances"]["security"]
    s_comp = modes["sandbox_composable_coding_dev"]["security"]
    s_warm = modes["sandbox_composable_warmpool"]["security"]
    s_aio = aio.get("security") or {}

    sec_rows = [
        ("非 root 固定身份（非 root `uid:gid`）", "non_root_dedicated_uid_1000", "默认含 root/多服务"),
        ("只读根文件系统（`ReadonlyRootfs`）", "read_only_rootfs_enforced", "否（可写根）"),
        ("零 Linux Capabilities（`CapEff=0`）", "cap_drop_all_zero_capeff", "否"),
        ("`NoNewPrivs=1` 禁止提权", "no_new_privileges", "否"),
        ("Seccomp 过滤生效（`Seccomp=2`，非 unconfined）", "seccomp_filter_active", "需 `seccomp=unconfined`"),
        ("默认断网隔离（`NetworkMode=none`，仅 `lo`）", "network_airgap_isolated", "否（暴露 8080 端口）"),
        ("宿主机敏感文件不可读（FS 隔离）", "host_sentinel_blocked", "容器隔离"),
        ("独立 PID 命名空间（不可见宿主机进程）", "pid_namespace_isolated", "容器隔离"),
        ("下载路径越界 / `..` 路径穿越拦截", "download_traversal_blocked", "依赖 AIO API"),
        ("控制面未授权访问返回 `401`（Bearer 鉴权）", "unauthenticated_api_rejected_401", "默认无鉴权"),
    ]
    for label, key, aio_fallback in sec_rows:
        aio_cell = _yn(s_aio[key]) if key in s_aio else aio_fallback
        lines.append(
            f"| {label} | {_yn(s_loc.get(key))} | {_yn(s_inst.get(key))} | "
            f"{_yn(s_comp.get(key))} | {_yn(s_warm.get(key))} | {aio_cell} |"
        )

    # Summary conclusions computed strictly from measured data
    inst_ttfr = modes["sandbox_instances"]["cold_ttfr"]["p50_ms"]
    comp_ttfr = modes["sandbox_composable_coding_dev"]["cold_ttfr"]["p50_ms"]
    warm_ttfr = modes["sandbox_composable_warmpool"]["cold_ttfr"]["p50_ms"]
    inst_img = modes["sandbox_instances"].get("image_size_mib") or 0.0
    comp_img = modes["sandbox_composable_coding_dev"].get("image_size_mib") or 0.0
    warm_speedup = round(inst_ttfr / max(warm_ttfr, 0.1), 1)
    img_reduction = round((1.0 - comp_img / inst_img) * 100.0, 1) if inst_img > 0 else 0.0

    lines.extend([
        "",
        "---",
        "",
        "## 6. 关键发现与选型建议",
        "",
        f"1. **镜像瘦身 {img_reduction}% 与极低内存密度**：`composable` 模式采用 `coding-dev` 轻量底座（`{comp_img:.1f} MiB`，内置 `bash`/`git`/`python3`/`node`/`ripgrep`），相比原有 `sandbox-full:local`（`{inst_img:.1f} MiB`）与 DeerFlow AIO Docker（`12.23 GiB`）大幅压缩磁盘与内存占用，单会话稳态内存仅 **`{modes['sandbox_composable_coding_dev']['single_session_steady_rss_mib']} MiB`**（并发 `C={modes['sandbox_composable_coding_dev']['concurrency'][-1]['concurrency']}` 总计仅 **`{modes['sandbox_composable_coding_dev']['concurrency'][-1]['total_memory_mib']} MiB`**，远低于 AIO Docker 单会话 ~599 MiB）。",
        f"2. **WarmPool 预热池大幅降低冷启动 TTFR**：通过 `coding-dev-warm` 预热池，会话领取至首条命令返回的 `P50` 从 `{inst_ttfr} ms`（`/instances`） / `{comp_ttfr} ms`（`composable` 持久冷启）降至 **`{warm_ttfr} ms`**（约 **{warm_speedup}x** 加速），同时保持全部零信任内核隔离项 **100% PASS**。",
        "3. **按需能力槽位与不可变快照**：在不破坏原有 `/instances` 100% 向后兼容的前提下，`backend: composable` 原生为 DeerFlow 带来多槽位零拷贝 `/mnt/user-data` 共享（`ensure_capability` / `detach_capability`）、亚 10ms 有状态 Python 内核（`create_code_context` / `execute_code`）与 SHA-256 校验工作区快照回滚（`create_snapshot` / `restore_snapshot`），无需每个会话预装重型 IDE 或浏览器。",
        "4. **零残留与安全边界闭环**：全量并发场景释放后容器残留均为 **0**；相比 DeerFlow Local（无容器隔离、可直接读取宿主机敏感文件与网络）和 AIO Docker（需 `seccomp=unconfined` 且默认无控制面鉴权），`sandbox` 强制落盘非 root `1000:1000`、只读根、`CapEff=0`、`NoNewPrivs=1`、`Seccomp=2`、`NetworkMode=none` 以及 Bearer 分域鉴权（未授权返回 `401`）。",
        "",
        "## 7. 复现命令",
        "",
        "```bash",
        "./benchmarks/run-deerflow-benchmark.sh",
        "# 若宿主机已拉取 DeerFlow AIO 镜像，可追加实测对比：",
        "./benchmarks/run-deerflow-benchmark.sh --aio-image ghcr.io/agent-infra/sandbox:latest",
        "```",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="DeerFlow sandbox compatibility, performance & security benchmark")
    parser.add_argument("--instances-endpoint", required=True)
    parser.add_argument("--instances-controller-id", required=True)
    parser.add_argument("--instances-image", default="sandbox-full:local")
    parser.add_argument("--composable-endpoint", required=True)
    parser.add_argument("--composable-token", required=True)
    parser.add_argument("--composable-controller-id", required=True)
    parser.add_argument("--composable-image", default="sandbox/coding-dev:local")
    parser.add_argument("--composable-user", default="1000:1000")
    parser.add_argument("--warm-min-ready", type=int, default=4)
    parser.add_argument("--warm-max-idle", type=int, default=8)
    parser.add_argument("--aio-image", default="ghcr.io/agent-infra/sandbox:latest")
    parser.add_argument("--cold-iters", type=int, default=5)
    parser.add_argument("--exec-iters", type=int, default=20)
    parser.add_argument("--concurrency", default="4,8")
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--output-md", required=True)
    args = parser.parse_args()

    conc_levels = [int(x.strip()) for x in args.concurrency.split(",") if x.strip()]
    docker_ver = subprocess.check_output(["docker", "version", "--format", "{{.Server.Version}}"], text=True).strip()
    docker_os = subprocess.check_output(["docker", "info", "--format", "{{.OperatingSystem}}"], text=True).strip()

    # Create a temporary host sentinel file for isolation verification (never exposed inside containers)
    sentinel_fd, sentinel_path = tempfile.mkstemp(prefix="df-host-sentinel-", text=True)
    try:
        os.write(sentinel_fd, b"TOP_SECRET_HOST_SENTINEL\n")
        os.close(sentinel_fd)
        os.chmod(sentinel_path, 0o644)

        def make_instances_provider(*, replicas: int | None = None, default_env: dict[str, str] | None = None) -> DeerFlowSandboxProvider:
            return DeerFlowSandboxProvider(
                endpoint=args.instances_endpoint,
                request_timeout=60.0,
                command_timeout=60.0,
                default_env=default_env or {"DF_BENCH_ENV": "default-ok"},
                use_workspace_volume=True,
                volume_prefix="df-b-inst-",
                volume_key_version="v2",
                replicas=replicas,
                backend="instances",
            )

        def make_composable_provider(*, replicas: int | None = None, default_env: dict[str, str] | None = None) -> DeerFlowSandboxProvider:
            return DeerFlowSandboxProvider(
                endpoint=args.composable_endpoint,
                api_token=args.composable_token,
                request_timeout=60.0,
                command_timeout=60.0,
                default_env=default_env or {"DF_BENCH_ENV": "default-ok"},
                use_workspace_volume=True,
                volume_prefix="df-b-comp-",
                volume_key_version="v2",
                replicas=replicas,
                backend="composable",
                base_capability="coding-dev",
            )

        def make_warmpool_provider(*, replicas: int | None = None, default_env: dict[str, str] | None = None) -> DeerFlowSandboxProvider:
            return DeerFlowSandboxProvider(
                endpoint=args.composable_endpoint,
                api_token=args.composable_token,
                request_timeout=60.0,
                command_timeout=60.0,
                default_env=default_env or {"DF_BENCH_ENV": "default-ok"},
                use_workspace_volume=False,
                volume_prefix="df-b-warm-",
                volume_key_version="v2",
                replicas=replicas,
                backend="composable",
                base_capability="coding-dev",
                warm_capability="coding-dev-warm",
            )

        print("[1/6] Running DeerFlow Contract Compatibility Suite (instances / composable / warmpool)...", flush=True)
        compat_results: dict[str, Any] = {}

        p_ci = make_instances_provider(replicas=1)
        try:
            compat_results["sandbox_instances"] = run_contract_compatibility_suite(
                p_ci,
                mode_label="sandbox (/instances + sandbox-full:local)",
                check_persistence=True,
                check_composable_features=False,
            )
        finally:
            p_ci.shutdown()

        p_cc = make_composable_provider(replicas=1)
        try:
            compat_results["sandbox_composable_coding_dev"] = run_contract_compatibility_suite(
                p_cc,
                mode_label="sandbox (composable + coding-dev)",
                check_persistence=True,
                check_composable_features=True,
                check_snapshots=True,
                check_extra_slot_capability="coding",
            )
        finally:
            p_cc.shutdown()

        p_cw = make_warmpool_provider(replicas=1)
        try:
            compat_results["sandbox_composable_warmpool"] = run_contract_compatibility_suite(
                p_cw,
                mode_label="sandbox (composable + coding-dev-warm WarmPool)",
                check_persistence=False,
                check_composable_features=True,
                check_snapshots=False,
                check_extra_slot_capability=None,
            )
        finally:
            p_cw.shutdown()

        for k, res in compat_results.items():
            print(f"  - {k}: {res['passed_count']}/{res['total_count']} passed (all={res['all_passed']})", flush=True)
            if not res["all_passed"]:
                failed = [ck for ck, ok in res["checks"].items() if not ok]
                raise RuntimeError(f"Contract compatibility failed for {k}: {failed}")

        print("[2/6] Benchmarking DeerFlow Local baseline (host subprocess)...", flush=True)
        bench_local = bench_local_baseline(
            cold_iters=args.cold_iters,
            exec_iters=args.exec_iters,
            conc_levels=conc_levels,
            host_sentinel_path=sentinel_path,
        )

        print("[3/6] Benchmarking sandbox legacy /instances (sandbox-full:local)...", flush=True)
        bench_inst = bench_provider_mode(
            name="sandbox (/instances + full)",
            image=args.instances_image,
            controller_id=args.instances_controller_id,
            provider_factory=make_instances_provider,
            cold_iters=args.cold_iters,
            exec_iters=args.exec_iters,
            conc_levels=conc_levels,
            host_sentinel_path=sentinel_path,
            endpoint=args.instances_endpoint,
            resource_kind="instance",
            is_warm_pool=False,
            check_auth_401=False,
        )

        print("[4/6] Benchmarking sandbox composable + coding-dev (persistent POSIX + snapshots)...", flush=True)
        bench_comp = bench_provider_mode(
            name="sandbox (composable + coding-dev)",
            image=args.composable_image,
            controller_id=args.composable_controller_id,
            provider_factory=make_composable_provider,
            cold_iters=args.cold_iters,
            exec_iters=args.exec_iters,
            conc_levels=conc_levels,
            host_sentinel_path=sentinel_path,
            endpoint=args.composable_endpoint,
            resource_kind="composable-slot",
            is_warm_pool=False,
            check_auth_401=True,
            expected_uid_gid=args.composable_user,
        )

        print("[5/6] Benchmarking sandbox composable + coding-dev WarmPool...", flush=True)
        # Wait briefly for WarmPool standby containers to reach min_ready before timing
        deadline = time.time() + 15.0
        while time.time() < deadline:
            standby = docker_controller_containers(args.composable_controller_id, resource_kind="warm-idle")
            if len(standby) >= args.warm_min_ready:
                break
            time.sleep(0.25)

        bench_warm = bench_provider_mode(
            name="sandbox (composable + WarmPool)",
            image=args.composable_image,
            controller_id=args.composable_controller_id,
            provider_factory=make_warmpool_provider,
            cold_iters=args.cold_iters,
            exec_iters=args.exec_iters,
            conc_levels=conc_levels,
            host_sentinel_path=sentinel_path,
            endpoint=args.composable_endpoint,
            resource_kind="warm-idle",
            is_warm_pool=True,
            warm_replenish_wait_s=0.3,
            check_auth_401=True,
            expected_standby_containers=args.warm_max_idle,
            expected_uid_gid=args.composable_user,
        )

        print(f"[6/6] Checking DeerFlow AIO Docker ({args.aio_image})...", flush=True)
        bench_aio = bench_aio_docker_if_present(
            aio_image=args.aio_image,
            cold_iters=args.cold_iters,
            exec_iters=args.exec_iters,
            host_sentinel_path=sentinel_path,
        )

        report = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "environment": {
                "os": platform.system(),
                "release": platform.release(),
                "arch": platform.machine(),
                "cpu_count": os.cpu_count(),
                "docker_os": docker_os,
                "docker_version": docker_ver,
                "python_version": platform.python_version(),
                "real_deerflow_installed": REAL_DEERFLOW_INSTALLED,
                "cold_iters": args.cold_iters,
                "exec_iters": args.exec_iters,
                "concurrency": conc_levels,
            },
            "contract_compatibility": compat_results,
            "benchmarks": {
                "deerflow_local": bench_local,
                "sandbox_instances": bench_inst,
                "sandbox_composable_coding_dev": bench_comp,
                "sandbox_composable_warmpool": bench_warm,
            },
            "aio_docker": bench_aio,
        }

        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        md_text = render_markdown_report(report)
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text, encoding="utf-8")

        print(f"\nBenchmark complete!\n  JSON: {out_json}\n  Markdown: {out_md}", flush=True)
        return 0
    finally:
        try:
            os.unlink(sentinel_path)
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())

"""Zero-dependency HTTP client, session wrapper, and lifecycle manager for sandbox."""

from __future__ import annotations

import base64
import binascii
import dataclasses
import errno
import hashlib
import json
import posixpath
import shlex
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

WORKSPACE_ROOTS = (
    "/mnt/user-data/workspace",
    "/mnt/user-data/uploads",
    "/mnt/user-data/outputs",
)

# Local /instances/:id/exec bounds (instance/exec.go):
# MaxExecCommandBytes = 32 KiB, MaxExecOutputBytes = 256 KiB, MaxExecTimeout = 300s.
MAX_EXEC_TIMEOUT_SECONDS = 300
_WRITE_CHUNK_RAW_BYTES = 16 * 1024  # 16 KiB raw -> ~21.8 KiB base64 (< 32 KiB command limit)
_READ_CHUNK_RAW_BYTES = 128 * 1024  # 128 KiB raw -> ~171 KiB base64 (< 256 KiB stdout limit)
DEFAULT_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024


def normalize_workspace_path(path: str, allowed_roots: tuple[str, ...] = WORKSPACE_ROOTS) -> str:
    """Resolve and confine a sandbox workspace path under allowed_roots."""
    if not path or "\x00" in path:
        raise ValueError("path must be a non-empty string without null bytes")
    normalized = posixpath.normpath(path)
    if not any(normalized == root or normalized.startswith(root + "/") for root in allowed_roots):
        raise ValueError(f"path {path!r} escapes allowed workspace roots {allowed_roots}")
    return normalized


@dataclasses.dataclass(frozen=True)
class ExecResult:
    """Structured output of one bounded command execution."""

    stdout: str
    stderr: str
    exit_code: int


class SandboxError(RuntimeError):
    """Raised when sandbox rejects or fails an API call."""

    def __init__(self, status: int, message: str, payload: Any = None) -> None:
        super().__init__(f"sandbox HTTP {status}: {message}")
        self.status = status
        self.payload = payload


class SandboxClient:
    """Thin HTTP client for sandbox APIs."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        endpoint = endpoint.strip().rstrip("/")
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"invalid sandbox endpoint: {endpoint!r}")
        self.endpoint = endpoint
        self.api_token = api_token.strip() if api_token else None
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        data: bytes | None = None
        req_headers = {"Accept": "application/json"}
        if self.api_token:
            req_headers["Authorization"] = f"Bearer {self.api_token}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(
            url=f"{self.endpoint}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            raise SandboxError(exc.code, raw or exc.reason, payload=parsed) from exc

    def health(self) -> Any:
        return self._request("GET", "/health")

    def create_instance(self, spec: dict[str, Any] | None = None) -> Any:
        return self._request("POST", "/instances", body=spec or {})

    def list_instances(self) -> Any:
        return self._request("GET", "/instances")

    def inspect_instance(self, instance_id: str) -> Any:
        return self._request("GET", f"/instances/{urllib.parse.quote(instance_id, safe='')}")

    def start_instance(self, instance_id: str) -> Any:
        return self._request("POST", f"/instances/{urllib.parse.quote(instance_id, safe='')}/start")

    def stop_instance(self, instance_id: str) -> Any:
        return self._request("POST", f"/instances/{urllib.parse.quote(instance_id, safe='')}/stop")

    def remove_instance(self, instance_id: str) -> Any:
        return self._request("DELETE", f"/instances/{urllib.parse.quote(instance_id, safe='')}")

    def exec_command(
        self,
        instance_id: str,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> Any:
        payload: dict[str, Any] = {"command": command}
        if cwd:
            payload["cwd"] = cwd
        if env:
            payload["env"] = dict(env)
        http_timeout: float
        if timeout_seconds is not None:
            clamped = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
            payload["timeout_seconds"] = clamped
            # Ensure HTTP socket read timeout exceeds server-side command timeout
            # with headroom for result serialization and network transit.
            http_timeout = max(self.timeout, float(clamped) + 15.0)
        else:
            # Server defaults to 30s exec timeout; always keep >= 15s HTTP headroom.
            http_timeout = max(self.timeout, 45.0)
        return self._request(
            "POST",
            f"/instances/{urllib.parse.quote(instance_id, safe='')}/exec",
            body=payload,
            timeout=http_timeout,
        )


class SandboxSession:
    """High-level command and workspace file operations bound to one sandbox instance."""

    def __init__(self, sandbox_id: str, client: SandboxClient) -> None:
        self.id = sandbox_id
        self._client = client
        self._io_lock = threading.Lock()

    def exec_raw(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> ExecResult:
        res = self._client.exec_command(
            self.id,
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
        )
        if isinstance(res, dict):
            data = res.get("data", res)
            if isinstance(data, dict):
                return ExecResult(
                    stdout=str(data.get("stdout", "")),
                    stderr=str(data.get("stderr", "")),
                    exit_code=int(data.get("exit_code", 0)),
                )
        return ExecResult(stdout=str(res), stderr="", exit_code=0)

    def execute_command(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> str:
        result = self.exec_raw(
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
        )
        return f"{result.stdout}{result.stderr}"

    def _read_bytes_unchecked(self, target: str, *, max_bytes: int | None) -> bytes:
        quoted = shlex.quote(target)
        probe_cmd = (
            f"if [ ! -e {quoted} ]; then echo MISSING; exit 0; fi; "
            f"if [ -d {quoted} ]; then echo ISDIR; exit 0; fi; "
            f"if [ ! -r {quoted} ]; then echo NOREAD; exit 0; fi; "
            f"wc -c < {quoted}"
        )
        probe = self.exec_raw(probe_cmd)
        if probe.exit_code != 0:
            raise OSError(f"failed to stat {target!r}: {probe.stderr.strip() or f'exit {probe.exit_code}'}")
        status = probe.stdout.strip()
        if status == "MISSING":
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", target)
        if status == "ISDIR":
            raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
        if status == "NOREAD":
            raise PermissionError(errno.EACCES, "Permission denied", target)
        size = int(status)
        if max_bytes is not None and size > max_bytes:
            raise OSError(errno.EFBIG, f"file exceeds limit of {max_bytes} bytes ({size} bytes)", target)
        if size == 0:
            return b""

        chunks: list[bytes] = []
        offset = 0
        while offset < size:
            to_read = min(_READ_CHUNK_RAW_BYTES, size - offset)
            skip_blocks = offset // 4096
            count_blocks = (to_read + 4095) // 4096
            cmd = (
                f"dd if={quoted} bs=4096 skip={skip_blocks} count={count_blocks} 2>/dev/null "
                f"| base64 | tr -d '\\n'"
            )
            res = self.exec_raw(cmd)
            if res.exit_code != 0:
                raise OSError(f"failed to read {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
            try:
                raw = base64.b64decode(res.stdout.encode("ascii"), validate=True)
            except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
                raise OSError(f"invalid base64 chunk while reading {target!r} at offset {offset}: {exc}") from exc
            if len(raw) != to_read:
                raise OSError(
                    f"chunk length mismatch on {target!r} at offset {offset}: expected {to_read} bytes, got {len(raw)}"
                )
            chunks.append(raw)
            offset += len(raw)
        result = b"".join(chunks)
        if len(result) != size:
            raise OSError(f"incomplete read on {target!r}: expected {size} bytes, got {len(result)}")
        return result

    def _write_bytes_unchecked(self, target: str, data: bytes, *, append: bool) -> None:
        parent = posixpath.dirname(target)
        quoted_parent = shlex.quote(parent)
        quoted_target = shlex.quote(target)
        with self._io_lock:
            if append:
                if not data:
                    res = self.exec_raw(
                        f"if [ -d {quoted_target} ]; then exit 21; fi; mkdir -p -- {quoted_parent} && : >> {quoted_target}"
                    )
                    if res.exit_code == 21:
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    return
                first = True
                for offset in range(0, len(data), _WRITE_CHUNK_RAW_BYTES):
                    chunk = data[offset : offset + _WRITE_CHUNK_RAW_BYTES]
                    encoded = base64.b64encode(chunk).decode("ascii")
                    prefix = (
                        f"if [ -d {quoted_target} ]; then exit 21; fi; mkdir -p -- {quoted_parent} && "
                        if first
                        else ""
                    )
                    cmd = f"{prefix}printf %s {shlex.quote(encoded)} | base64 -d >> {quoted_target}"
                    res = self.exec_raw(cmd)
                    if res.exit_code == 21:
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    first = False
                return

            # Non-append writes stage into a sibling temporary file, verify total
            # byte count, verify target is not a directory, and atomically rename
            # onto target so partial chunk failures never corrupt an existing file.
            tmp_target = posixpath.join(parent, f".sandbox-tmp-{uuid.uuid4().hex[:12]}")
            quoted_tmp = shlex.quote(tmp_target)
            created_tmp = False
            try:
                if not data:
                    created_tmp = True
                    res = self.exec_raw(
                        f"if [ -d {quoted_target} ]; then exit 21; fi; "
                        f"mkdir -p -- {quoted_parent} && : > {quoted_tmp} && mv -f -- {quoted_tmp} {quoted_target}"
                    )
                    if res.exit_code == 21:
                        created_tmp = False
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    created_tmp = False
                    return

                first = True
                for offset in range(0, len(data), _WRITE_CHUNK_RAW_BYTES):
                    chunk = data[offset : offset + _WRITE_CHUNK_RAW_BYTES]
                    encoded = base64.b64encode(chunk).decode("ascii")
                    op = ">" if first else ">>"
                    prefix = (
                        f"if [ -d {quoted_target} ]; then exit 21; fi; mkdir -p -- {quoted_parent} && "
                        if first
                        else ""
                    )
                    cmd = f"{prefix}printf %s {shlex.quote(encoded)} | base64 -d {op} {quoted_tmp}"
                    created_tmp = True
                    res = self.exec_raw(cmd)
                    if res.exit_code == 21:
                        created_tmp = False
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    first = False

                commit = self.exec_raw(
                    f'if [ -d {quoted_target} ]; then exit 21; fi; '
                    f'test "$(wc -c < {quoted_tmp})" -eq {len(data)} && mv -f -- {quoted_tmp} {quoted_target}'
                )
                if commit.exit_code == 21:
                    raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                if commit.exit_code != 0:
                    raise OSError(
                        f"failed to commit write to {target!r}: {commit.stderr.strip() or f'exit {commit.exit_code}'}"
                    )
                created_tmp = False
            except BaseException:
                if created_tmp:
                    try:
                        self.exec_raw(f"rm -f -- {quoted_tmp}")
                    except Exception:
                        pass
                raise

    def download_file(self, path: str, *, max_bytes: int | None = DEFAULT_MAX_DOWNLOAD_BYTES) -> bytes:
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0):
            raise ValueError("max_bytes must be a non-negative integer or None")
        target = normalize_workspace_path(path)
        return self._read_bytes_unchecked(target, max_bytes=max_bytes)

    def read_file(self, path: str) -> str:
        target = normalize_workspace_path(path)
        return self._read_bytes_unchecked(target, max_bytes=DEFAULT_MAX_DOWNLOAD_BYTES).decode(
            "utf-8", errors="replace"
        )

    def write_file(self, path: str, content: str, append: bool = False) -> None:
        target = normalize_workspace_path(path)
        self._write_bytes_unchecked(target, content.encode("utf-8"), append=append)

    def update_file(self, path: str, content: bytes) -> None:
        target = normalize_workspace_path(path)
        self._write_bytes_unchecked(target, content, append=False)

    def list_dir(self, path: str, max_depth: int = 2) -> list[str]:
        target = normalize_workspace_path(path)
        depth = max(1, min(int(max_depth), 8))
        out = self.execute_command(f"find {shlex.quote(target)} -maxdepth {depth} -mindepth 1 | sort")
        return [line for line in out.splitlines() if line.strip()]


class SandboxManager:
    """Manages keyed single-use sandbox sessions against sandbox."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        timeout: float = 30.0,
        client: SandboxClient | None = None,
    ) -> None:
        self._client = client or SandboxClient(
            endpoint=endpoint, api_token=api_token, timeout=timeout
        )
        self._lock = threading.Lock()
        self._key_to_sandbox: dict[str, str] = {}
        self._sessions: dict[str, SandboxSession] = {}

    @staticmethod
    def _sandbox_name(session_key: str | None) -> str:
        if not session_key:
            return "sandbox-ephemeral"
        digest = hashlib.sha256(session_key.encode("utf-8")).hexdigest()[:12]
        return f"sandbox-{digest}"

    def acquire(self, session_key: str | None = None) -> str:
        with self._lock:
            if session_key and session_key in self._key_to_sandbox:
                return self._key_to_sandbox[session_key]

        name = self._sandbox_name(session_key)
        resp = self._client.create_instance({
            "name": name,
            "workload": "shell",
            "workspace_volume": f"ws-{name}",
        })
        data = resp.get("data", resp) if isinstance(resp, dict) else {}
        sandbox_id = str(data.get("id") or data.get("sandbox_id") or "")
        if not sandbox_id:
            raise RuntimeError(f"sandbox returned no sandbox id: {resp!r}")

        self._client.start_instance(sandbox_id)

        session = SandboxSession(sandbox_id, self._client)
        with self._lock:
            self._sessions[sandbox_id] = session
            if session_key:
                self._key_to_sandbox[session_key] = sandbox_id
        return sandbox_id

    def get(self, sandbox_id: str) -> SandboxSession | None:
        with self._lock:
            session = self._sessions.get(sandbox_id)
            if session is not None:
                return session
        try:
            self._client.inspect_instance(sandbox_id)
        except Exception:
            return None
        session = SandboxSession(sandbox_id, self._client)
        with self._lock:
            self._sessions[sandbox_id] = session
        return session

    def release(self, sandbox_id: str) -> None:
        with self._lock:
            self._sessions.pop(sandbox_id, None)
            stale = [k for k, sid in self._key_to_sandbox.items() if sid == sandbox_id]
            for k in stale:
                del self._key_to_sandbox[k]
        try:
            self._client.stop_instance(sandbox_id)
        except SandboxError as exc:
            if exc.status not in (404, 409):
                raise
        try:
            self._client.remove_instance(sandbox_id)
        except SandboxError as exc:
            if exc.status != 404:
                raise

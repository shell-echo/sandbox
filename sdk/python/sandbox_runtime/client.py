"""Zero-dependency HTTP client, session wrapper, and lifecycle manager for sandbox-runtime."""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
import shlex
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

WORKSPACE_ROOTS = (
    "/mnt/user-data/workspace",
    "/mnt/user-data/uploads",
    "/mnt/user-data/outputs",
)


def normalize_workspace_path(path: str, allowed_roots: tuple[str, ...] = WORKSPACE_ROOTS) -> str:
    """Resolve and confine a sandbox workspace path under allowed_roots."""
    if not path or "\x00" in path:
        raise ValueError("path must be a non-empty string without null bytes")
    normalized = posixpath.normpath(path)
    if not any(normalized == root or normalized.startswith(root + "/") for root in allowed_roots):
        raise ValueError(f"path {path!r} escapes allowed workspace roots {allowed_roots}")
    return normalized


class SandboxRuntimeError(RuntimeError):
    """Raised when sandbox-runtime rejects or fails an API call."""

    def __init__(self, status: int, message: str, payload: Any = None) -> None:
        super().__init__(f"sandbox-runtime HTTP {status}: {message}")
        self.status = status
        self.payload = payload


class SandboxRuntimeClient:
    """Thin HTTP client for sandbox-runtime APIs."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        endpoint = endpoint.strip().rstrip("/")
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"invalid sandbox-runtime endpoint: {endpoint!r}")
        self.endpoint = endpoint
        self.api_token = api_token.strip() if api_token else None
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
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
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            raise SandboxRuntimeError(exc.code, raw or exc.reason, payload=parsed) from exc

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

    def exec_command(self, instance_id: str, command: str, cwd: str | None = None) -> Any:
        payload: dict[str, Any] = {"command": command}
        if cwd:
            payload["cwd"] = cwd
        return self._request(
            "POST",
            f"/instances/{urllib.parse.quote(instance_id, safe='')}/exec",
            body=payload,
        )


class SandboxSession:
    """High-level command and workspace file operations bound to one sandbox instance."""

    def __init__(self, sandbox_id: str, client: SandboxRuntimeClient) -> None:
        self.id = sandbox_id
        self._client = client

    def execute_command(self, command: str, cwd: str | None = None) -> str:
        res = self._client.exec_command(self.id, command, cwd=cwd)
        if isinstance(res, dict):
            data = res.get("data", res)
            if isinstance(data, dict):
                stdout = data.get("stdout", "")
                stderr = data.get("stderr", "")
                return f"{stdout}{stderr}"
        return str(res)

    def read_file(self, path: str) -> str:
        target = normalize_workspace_path(path)
        return self.execute_command(f"cat -- {shlex.quote(target)}")

    def write_file(self, path: str, content: str, append: bool = False) -> None:
        target = normalize_workspace_path(path)
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        op = ">>" if append else ">"
        parent = posixpath.dirname(target)
        cmd = f"mkdir -p -- {shlex.quote(parent)} && printf %s {shlex.quote(encoded)} | base64 -d {op} {shlex.quote(target)}"
        self.execute_command(cmd)

    def update_file(self, path: str, content: bytes) -> None:
        target = normalize_workspace_path(path)
        encoded = base64.b64encode(content).decode("ascii")
        parent = posixpath.dirname(target)
        cmd = f"mkdir -p -- {shlex.quote(parent)} && printf %s {shlex.quote(encoded)} | base64 -d > {shlex.quote(target)}"
        self.execute_command(cmd)

    def list_dir(self, path: str, max_depth: int = 2) -> list[str]:
        target = normalize_workspace_path(path)
        depth = max(1, min(int(max_depth), 8))
        out = self.execute_command(f"find {shlex.quote(target)} -maxdepth {depth} -mindepth 1 | sort")
        return [line for line in out.splitlines() if line.strip()]


class SandboxManager:
    """Manages keyed single-use sandbox sessions against sandbox-runtime."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        timeout: float = 30.0,
        client: SandboxRuntimeClient | None = None,
    ) -> None:
        self._client = client or SandboxRuntimeClient(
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
            raise RuntimeError(f"sandbox-runtime returned no sandbox id: {resp!r}")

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
        except SandboxRuntimeError as exc:
            if exc.status not in (404, 409):
                raise
        try:
            self._client.remove_instance(sandbox_id)
        except SandboxRuntimeError as exc:
            if exc.status != 404:
                raise

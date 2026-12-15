"""DeerFlow 2.0 drop-in SandboxProvider backed by sandbox-runtime.

Configure in DeerFlow's `config.yaml` with zero agent-code changes:

    sandbox:
      use: sandbox_runtime.deerflow:SandboxRuntimeProvider
      endpoint: http://127.0.0.1:8080
      api_token: ${SANDBOX_RUNTIME_TOKEN}
      profile: coding-shell
"""

from __future__ import annotations

import base64
import hashlib
import posixpath
import shlex
import threading
from typing import Any

from .client import SandboxRuntimeClient, SandboxRuntimeError

VIRTUAL_ROOTS = (
    "/mnt/user-data/workspace",
    "/mnt/user-data/uploads",
    "/mnt/user-data/outputs",
)


def normalize_virtual_path(path: str) -> str:
    """Resolve and confine a DeerFlow virtual path under /mnt/user-data/*."""
    if not path or "\x00" in path:
        raise ValueError("path must be a non-empty string without null bytes")
    normalized = posixpath.normpath(path)
    if not any(normalized == root or normalized.startswith(root + "/") for root in VIRTUAL_ROOTS):
        raise ValueError(f"path {path!r} escapes allowed DeerFlow roots {VIRTUAL_ROOTS}")
    return normalized


class SandboxRuntimeInstance:
    """Implements DeerFlow's Sandbox interface against a single sandbox-runtime instance."""

    def __init__(self, sandbox_id: str, client: SandboxRuntimeClient) -> None:
        self.id = sandbox_id
        self._client = client

    def execute_command(self, command: str) -> str:
        res = self._client.exec_command(self.id, command)
        if isinstance(res, dict):
            data = res.get("data", res)
            if isinstance(data, dict):
                stdout = data.get("stdout", "")
                stderr = data.get("stderr", "")
                return f"{stdout}{stderr}"
        return str(res)

    def read_file(self, path: str) -> str:
        target = normalize_virtual_path(path)
        return self.execute_command(f"cat -- {shlex.quote(target)}")

    def write_file(self, path: str, content: str, append: bool = False) -> None:
        target = normalize_virtual_path(path)
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        op = ">>" if append else ">"
        parent = posixpath.dirname(target)
        cmd = f"mkdir -p -- {shlex.quote(parent)} && printf %s {shlex.quote(encoded)} | base64 -d {op} {shlex.quote(target)}"
        self.execute_command(cmd)

    def update_file(self, path: str, content: bytes) -> None:
        target = normalize_virtual_path(path)
        encoded = base64.b64encode(content).decode("ascii")
        parent = posixpath.dirname(target)
        cmd = f"mkdir -p -- {shlex.quote(parent)} && printf %s {shlex.quote(encoded)} | base64 -d > {shlex.quote(target)}"
        self.execute_command(cmd)

    def list_dir(self, path: str, max_depth: int = 2) -> list[str]:
        target = normalize_virtual_path(path)
        depth = max(1, min(int(max_depth), 8))
        out = self.execute_command(f"find {shlex.quote(target)} -maxdepth {depth} -mindepth 1 | sort")
        return [line for line in out.splitlines() if line.strip()]


class SandboxRuntimeProvider:
    """Implements DeerFlow's SandboxProvider contract using sandbox-runtime.

    Unlike host-local container pooling, warm-pool management and strict
    single-use isolation live on the sandbox-runtime server, enabling seamless
    multi-worker and multi-pod DeerFlow deployments without cross-thread reuse.
    """

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        profile: str = "coding-shell",
        image: str | None = None,
        timeout: float = 30.0,
        client: SandboxRuntimeClient | None = None,
    ) -> None:
        self._client = client or SandboxRuntimeClient(
            endpoint=endpoint, api_token=api_token, timeout=timeout
        )
        self._profile = profile
        self._image = image
        self._lock = threading.Lock()
        self._thread_to_sandbox: dict[str, str] = {}
        self._sandboxes: dict[str, SandboxRuntimeInstance] = {}

    @staticmethod
    def _sandbox_name(thread_id: str | None) -> str:
        if not thread_id:
            return "deerflow-ephemeral"
        digest = hashlib.sha256(thread_id.encode("utf-8")).hexdigest()[:12]
        return f"deerflow-{digest}"

    def acquire(self, thread_id: str | None = None) -> str:
        with self._lock:
            if thread_id and thread_id in self._thread_to_sandbox:
                return self._thread_to_sandbox[thread_id]

        sandbox_name = self._sandbox_name(thread_id)
        spec: dict[str, Any] = {
            "name": sandbox_name,
            "workload": "shell",
            "workspace_volume": f"ws-{sandbox_name}",
        }

        resp = self._client.create_instance(spec)
        data = resp.get("data", resp) if isinstance(resp, dict) else {}
        sandbox_id = str(data.get("id") or data.get("sandbox_id") or "")
        if not sandbox_id:
            raise RuntimeError(f"sandbox-runtime returned no sandbox id: {resp!r}")

        # Ensure the newly created instance is started before returning to DeerFlow.
        self._client.start_instance(sandbox_id)

        instance = SandboxRuntimeInstance(sandbox_id, self._client)
        with self._lock:
            self._sandboxes[sandbox_id] = instance
            if thread_id:
                self._thread_to_sandbox[thread_id] = sandbox_id
        return sandbox_id

    def get(self, sandbox_id: str) -> SandboxRuntimeInstance | None:
        with self._lock:
            inst = self._sandboxes.get(sandbox_id)
            if inst is not None:
                return inst
        try:
            self._client.inspect_instance(sandbox_id)
        except Exception:
            return None
        inst = SandboxRuntimeInstance(sandbox_id, self._client)
        with self._lock:
            self._sandboxes[sandbox_id] = inst
        return inst

    def release(self, sandbox_id: str) -> None:
        with self._lock:
            self._sandboxes.pop(sandbox_id, None)
            stale = [tid for tid, sid in self._thread_to_sandbox.items() if sid == sandbox_id]
            for tid in stale:
                del self._thread_to_sandbox[tid]
        # Strict single-use policy: stop then destroy rather than recycle dirty containers.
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

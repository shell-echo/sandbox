"""Zero-dependency HTTP client for sandbox-runtime."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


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

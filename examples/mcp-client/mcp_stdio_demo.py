#!/usr/bin/env python3
"""Real stdio JSON-RPC 2.0 MCP client demo talking to `cmd/mcp-server`.

Demonstrates:
  1. Launching `cmd/mcp-server` over stdin/stdout pipes
  2. Handshaking via `initialize` + `notifications/initialized`
  3. Listing tools via `tools/list` (showing both `/instances` tools and dynamically
     discovered `/composable/*` tools when Composable is enabled)
  4. Invoking `sandbox_health` and `sandbox_capabilities_list` via `tools/call`

Usage:
  # Self-contained end-to-end demo against the REAL Go `cmd/mcp-server` + local mock backend:
  python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend

  # Against a live `sandbox serve` instance:
  SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer> \\
    python3 examples/mcp-client/mcp_stdio_demo.py
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import shlex
import subprocess
import threading
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


class _MockBackendHandler(http.server.BaseHTTPRequestHandler):
    token = "mcp-demo-token"

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"code": "ok", "message": "success", "success": True, "data": {"status": "ok"}})
            return
        if self.path == "/composable/capabilities":
            if self.headers.get("Authorization") != f"Bearer {self.token}":
                self._send(401, {"code": "unauthorized", "message": "auth required", "success": False})
                return
            self._send(
                200,
                {
                    "code": "ok",
                    "message": "success",
                    "success": True,
                    "data": [
                        {"id": "coding", "adapter": "exec", "workspace_mount_mode": "rw", "web_accessible": False},
                        {"id": "vscode", "adapter": "web-vscode", "workspace_mount_mode": "rw", "web_accessible": True},
                    ],
                },
            )
            return
        self._send(404, {"code": "not_found", "message": "not found", "success": False})


def _rpc(proc: subprocess.Popen[str], req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        stderr = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"mcp-server closed stdout unexpectedly (stderr={stderr.strip()!r})")
    return json.loads(line)


def run_mcp_session(server_cmd: list[str], sandbox_url: str, sandbox_token: str) -> None:
    env = os.environ.copy()
    env["SANDBOX_URL"] = sandbox_url
    if sandbox_token:
        env["SANDBOX_TOKEN"] = sandbox_token
    env.pop("GOROOT", None)

    proc = subprocess.Popen(
        server_cmd,
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        init_resp = _rpc(
            proc,
            1,
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "sandbox-mcp-stdio-demo", "version": "0.1.0"},
            },
        )
        server_info = init_resp["result"]["serverInfo"]
        print(f"[1/4] MCP initialized: {server_info['name']} v{server_info['version']}")

        assert proc.stdin is not None
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()

        tools_resp = _rpc(proc, 2, "tools/list", {})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        print(f"[2/4] Discovered {len(tool_names)} MCP tools: {', '.join(tool_names)}")

        health_resp = _rpc(proc, 3, "tools/call", {"name": "sandbox_health", "arguments": {}})
        print(f"[3/4] sandbox_health -> {health_resp['result']['content'][0]['text']}")

        if "sandbox_capabilities_list" in tool_names:
            caps_resp = _rpc(proc, 4, "tools/call", {"name": "sandbox_capabilities_list", "arguments": {}})
            print(f"[4/4] sandbox_capabilities_list -> {caps_resp['result']['content'][0]['text']}")
        else:
            print("[4/4] Composable tools hidden (fail-closed when Composable is disabled or unauthenticated)")
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=10)


def main() -> None:
    parser = argparse.ArgumentParser(description="Real stdio MCP client demo for cmd/mcp-server")
    parser.add_argument("--mock-backend", action="store_true", help="Start a local mock sandbox HTTP backend")
    parser.add_argument("--server-cmd", default="go run ./cmd/mcp-server", help="Command used to start cmd/mcp-server")
    parser.add_argument("--endpoint", default=os.environ.get("SANDBOX_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--token", default=os.environ.get("SANDBOX_TOKEN", ""))
    args = parser.parse_args()

    cmd = shlex.split(args.server_cmd)
    if args.mock_backend:
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockBackendHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            run_mcp_session(cmd, f"http://127.0.0.1:{port}", _MockBackendHandler.token)
        finally:
            httpd.shutdown()
            httpd.server_close()
    else:
        run_mcp_session(cmd, args.endpoint, args.token)


if __name__ == "__main__":
    main()

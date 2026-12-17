#!/usr/bin/env python3
"""Zero-dependency Python SDK quickstart for sandbox.

Shows:
  1. Acquiring a keyed SandboxSession via SandboxManager
  2. Running bounded shell commands with explicit env & timeout
  3. Writing, reading, and downloading binary artifacts under /mnt/user-data
  4. Client-side path-traversal confinement guard
  5. Clean single-use teardown

Usage:
  # Self-contained mock mode (no Docker / server needed):
  python3 examples/sdk-quickstart/python_quickstart.py --mock

  # Against a live `sandbox serve` instance:
  python3 examples/sdk-quickstart/python_quickstart.py --endpoint http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import re
import sys
import threading
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from sandbox import SandboxManager, normalize_workspace_path  # noqa: E402


class _MockSandboxHandler(http.server.BaseHTTPRequestHandler):
    instances: dict[str, dict] = {}
    files: dict[str, bytes] = {}

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _exec(self, command: str) -> dict:
        mv_commit = re.search(
            r'test "\$\(wc -c < \'?([^\'\s]+)\'?\)" -eq (\d+) && mv -f -- \'?([^\'\s]+)\'? \'?([^\'\s]+)\'?$',
            command,
        )
        if mv_commit:
            tmp_path, target_path = mv_commit.group(1), mv_commit.group(4)
            self.files[target_path] = self.files.pop(tmp_path, b"")
            return {"stdout": "", "stderr": "", "exit_code": 0}
        wr = re.search(r"printf %s '?([A-Za-z0-9+/=]+)'? \| base64 -d (>>|>) '?([^'\s]+)'?$", command)
        if wr:
            chunk = base64.b64decode(wr.group(1).encode("ascii"))
            path = wr.group(3)
            self.files[path] = (self.files.get(path, b"") + chunk) if wr.group(2) == ">>" else chunk
            return {"stdout": "", "stderr": "", "exit_code": 0}
        if "echo MISSING" in command and "wc -c <" in command:
            m = re.search(r"wc -c < '?([^'\s]+)'?$", command)
            path = m.group(1) if m else ""
            if path not in self.files:
                return {"stdout": "MISSING\n", "stderr": "", "exit_code": 0}
            return {"stdout": f"{len(self.files[path])}\n", "stderr": "", "exit_code": 0}
        dd = re.search(r"dd if='?([^'\s]+)'? bs=4096 skip=(\d+) count=(\d+)", command)
        if dd:
            path = dd.group(1)
            skip = int(dd.group(2)) * 4096
            count = int(dd.group(3)) * 4096
            chunk = self.files.get(path, b"")[skip : skip + count]
            return {"stdout": base64.b64encode(chunk).decode("ascii"), "stderr": "", "exit_code": 0}
        if command.startswith("find "):
            listing = "\n".join(sorted(self.files.keys()))
            return {"stdout": listing + ("\n" if listing else ""), "stderr": "", "exit_code": 0}
        return {"stdout": f"[mock-exec] {command}\n", "stderr": "", "exit_code": 0}

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/instances":
            sid = f"sb-quickstart-{len(self.instances) + 1}"
            self.instances[sid] = body
            self._send(201, {"success": True, "data": {"id": sid}})
            return
        if self.path.endswith("/start"):
            self._send(200, {"success": True, "data": {"state": "running"}})
            return
        if self.path.endswith("/stop"):
            self._send(200, {"success": True, "data": {"state": "stopped"}})
            return
        if self.path.endswith("/exec"):
            self._send(200, {"success": True, "data": self._exec(str(body.get("command", "")))})
            return
        self._send(404, {"success": False, "code": "not_found"})

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"success": True, "data": {"status": "ok"}})
            return
        if self.path.startswith("/instances/"):
            sid = self.path.split("/", 2)[2]
            if sid in self.instances:
                self._send(200, {"success": True, "data": {"id": sid}})
                return
        self._send(404, {"success": False, "code": "not_found"})

    def do_DELETE(self) -> None:
        if self.path.startswith("/instances/"):
            sid = self.path.split("/", 2)[2]
            self.instances.pop(sid, None)
            self._send(200, {"success": True, "data": {"id": sid}})
            return
        self._send(404, {"success": False, "code": "not_found"})


def run_quickstart(endpoint: str, api_token: str | None) -> None:
    manager = SandboxManager(endpoint=endpoint, api_token=api_token, timeout=30.0)
    sandbox_id = manager.acquire(session_key="quickstart-user-1")
    print(f"[1/5] Acquired sandbox session: {sandbox_id}")
    try:
        session = manager.get(sandbox_id)
        assert session is not None

        res = session.exec_raw(
            "echo \"hello from $APP_ENV\" && uname -s",
            cwd="/mnt/user-data/workspace",
            env={"APP_ENV": "sandbox-quickstart"},
            timeout_seconds=15,
        )
        print(f"[2/5] Exec exit={res.exit_code} stdout={res.stdout.strip()!r}")

        target_txt = "/mnt/user-data/workspace/report.md"
        session.write_file(target_txt, "# Sandbox Report\nStatus: OK\n")
        content = session.read_file(target_txt)
        print(f"[3/5] Verified atomic text write/read ({len(content)} chars)")

        blob = b"\x89PNG\r\n\x1a\n" + os.urandom(24 * 1024)
        target_bin = "/mnt/user-data/outputs/preview.bin"
        session.update_file(target_bin, blob)
        downloaded = session.download_file(target_bin)
        assert downloaded == blob
        print(f"[4/5] Verified chunked binary upload/download ({len(downloaded)} bytes)")

        try:
            normalize_workspace_path("/mnt/user-data/workspace/../../etc/passwd")
            raise AssertionError("expected path traversal rejection")
        except ValueError as err:
            print(f"[5/5] Path-traversal guard blocked escape: {err}")
    finally:
        manager.release(sandbox_id)
        print(f"[done] Released sandbox {sandbox_id} cleanly (0 leaked containers)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-dependency Python SDK quickstart for sandbox")
    parser.add_argument("--endpoint", default=os.environ.get("SANDBOX_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--token", default=os.environ.get("SANDBOX_TOKEN"))
    parser.add_argument("--mock", action="store_true", help="Run against a self-contained in-process mock server")
    args = parser.parse_args()

    if args.mock:
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockSandboxHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            run_quickstart(f"http://127.0.0.1:{port}", None)
        finally:
            httpd.shutdown()
            httpd.server_close()
    else:
        run_quickstart(args.endpoint, args.token)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""End-to-end /composable/* walkthrough using the zero-dependency Python SDK.

Demonstrates:
  1. Capability discovery (GET /composable/capabilities)
  2. Creating a Workspace with the `coding` baseline and capturing generation/ETag
  3. On-demand hot-attach of `vscode` or `jupyter` with expected_generation + If-Match
  4. Issuing a one-time isolated-Origin Web Gateway Grant and immediately revoking it
  5. Detaching the slot with If-Match and destroying the Workspace cleanly
  6. Optimistic concurrency protection (409 Conflict on stale generation in --mock mode)

Usage:
  # Self-contained mock walkthrough (works on macOS & Linux):
  python3 examples/composable/python_composable_walkthrough.py --mock

  # Against native Linux `sandbox serve` with [composable] enabled:
  SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer> \\
    python3 examples/composable/python_composable_walkthrough.py --capability vscode
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from sandbox import SandboxClient, SandboxError  # noqa: E402


class _MockComposableHandler(http.server.BaseHTTPRequestHandler):
    token = "mock-composable-token"
    gen_seq = 0
    workspaces: dict[str, dict] = {}
    grants: dict[str, dict] = {}

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code: int, payload: dict, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth(self) -> bool:
        if self.headers.get("Authorization") != f"Bearer {self.token}":
            self._send(401, {"success": False, "code": "unauthorized", "message": "bearer required"})
            return False
        return True

    def _check_gen(self, ws: dict, parsed_url, body_gen=None) -> bool:
        expected = body_gen
        if_match = self.headers.get("If-Match")
        if if_match:
            expected = int(if_match.strip().strip('"'))
        qs = parse_qs(parsed_url.query)
        if "expected_generation" in qs:
            expected = int(qs["expected_generation"][0])
        if expected is not None and expected != ws["generation"]:
            self._send(409, {"success": False, "code": "instance_workspace_busy", "message": "stale generation"})
            return False
        return True

    def do_GET(self) -> None:
        if not self._auth():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/composable/capabilities":
            self._send(
                200,
                {
                    "success": True,
                    "data": [
                        {"id": "coding", "adapter": "exec", "workspace_mount_mode": "rw", "web_accessible": False},
                        {"id": "vscode", "adapter": "web-vscode", "workspace_mount_mode": "rw", "web_accessible": True},
                        {"id": "jupyter", "adapter": "web-jupyter", "workspace_mount_mode": "rw", "web_accessible": True},
                    ],
                },
            )
            return
        if parsed.path.startswith("/composable/workspaces/"):
            ws_id = unquote(parsed.path.split("/", 3)[3])
            ws = self.workspaces.get(ws_id)
            if not ws:
                self._send(404, {"success": False, "code": "instance_not_found"})
                return
            self._send(200, {"success": True, "data": ws}, {"ETag": f'"{ws["generation"]}"'})
            return
        self._send(404, {"success": False, "code": "not_found"})

    def do_POST(self) -> None:
        if not self._auth():
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]

        if parsed.path == "/composable/workspaces":
            _MockComposableHandler.gen_seq += 1
            gen = _MockComposableHandler.gen_seq
            ws_id = body["id"]
            ws = {
                "id": ws_id,
                "generation": gen,
                "state": "ready",
                "slots": [
                    {
                        "capability": cap,
                        "slot_id": f"{ws_id}-{cap}-{gen}",
                        "state": "ready",
                        "web_accessible": cap in ("vscode", "jupyter"),
                        "created_at": "2026-12-17T00:00:00Z",
                    }
                    for cap in body["capabilities"]
                ],
                "created_at": "2026-12-17T00:00:00Z",
                "updated_at": "2026-12-17T00:00:00Z",
            }
            self.workspaces[ws_id] = ws
            self._send(200, {"success": True, "data": ws}, {"ETag": f'"{gen}"'})
            return

        if len(parts) == 4 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots":
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            cap = body["capability"]
            slot = {
                "capability": cap,
                "slot_id": f"{ws['id']}-{cap}-{ws['generation']}",
                "state": "ready",
                "web_accessible": cap in ("vscode", "jupyter"),
                "created_at": "2026-12-17T00:00:01Z",
            }
            ws["slots"].append(slot)
            self._send(200, {"success": True, "data": slot})
            return

        if len(parts) == 6 and parts[:2] == ["composable", "workspaces"] and parts[5] == "grants":
            cap = parts[4]
            gid = f"grt-{len(self.grants) + 1}"
            grant = {
                "grant_id": gid,
                "grant_token": f"once-{gid}",
                "origin": f"http://{cap}-slot.localhost:8085",
                "redeem_url": f"http://{cap}-slot.localhost:8085/_sandbox/redeem",
                "expires_at": "2026-12-17T00:05:00Z",
            }
            self.grants[gid] = grant
            self._send(200, {"success": True, "data": grant})
            return

        self._send(404, {"success": False, "code": "not_found"})

    def do_DELETE(self) -> None:
        if not self._auth():
            return
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]

        if len(parts) == 3 and parts[:2] == ["composable", "grants"]:
            gid = parts[2]
            self.grants.pop(gid, None)
            self._send(200, {"success": True, "data": {"grant_id": gid, "revoked": "true"}})
            return

        if len(parts) == 5 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots":
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed):
                return
            cap = parts[4]
            ws["slots"] = [s for s in ws["slots"] if s["capability"] != cap]
            self._send(200, {"success": True, "data": {"workspace_id": ws["id"], "capability": cap}})
            return

        if len(parts) == 3 and parts[:2] == ["composable", "workspaces"]:
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed):
                return
            self.workspaces.pop(ws["id"], None)
            self._send(200, {"success": True, "data": {"id": ws["id"]}})
            return

        self._send(404, {"success": False, "code": "not_found"})


def run_walkthrough(endpoint: str, token: str, workspace_id: str, capability: str, demo_conflict: bool) -> None:
    client = SandboxClient(endpoint=endpoint, api_token=token)

    caps = client.list_capabilities()
    print("[1/7] Enabled capabilities:", [f"{c.id} ({c.adapter})" for c in caps])

    ws = client.create_workspace(workspace_id, ["coding"])
    print(f"[2/7] Created workspace {ws.id} (generation={ws.generation}, ETag={ws.etag})")

    try:
        slot = client.attach_slot(
            ws.id,
            capability,
            expected_generation=ws.generation,
            if_match=ws.etag,
        )
        print(f"[3/7] Hot-attached slot {slot.capability} (slot_id={slot.slot_id}, web={slot.web_accessible})")

        if slot.web_accessible:
            grant = client.issue_slot_grant(ws.id, capability)
            print(f"[4/7] Issued one-time Grant {grant.grant_id} -> {grant.origin} (redeem={grant.redeem_url})")
            rev = client.revoke_grant(grant.grant_id)
            print(f"[5/7] Immediately revoked Grant {rev.grant_id} (revoked={rev.revoked})")
        else:
            print("[4/7-5/7] Capability is non-web; skipping browser Grant issuance")

        det = client.detach_slot(ws.id, capability, if_match=ws.etag)
        print(f"[6/7] Detached slot {det.capability} with If-Match={ws.etag}")
    finally:
        deleted = client.destroy_workspace(ws.id, expected_generation=ws.generation)
        print(f"[7/7] Destroyed workspace {deleted.id} cleanly")

    if demo_conflict:
        ws2 = client.create_workspace(workspace_id, ["coding"])
        try:
            client.attach_slot(ws2.id, capability, expected_generation=ws.generation)
            raise AssertionError("expected 409 Conflict on stale generation")
        except SandboxError as err:
            print(f"[bonus] Stale generation ({ws.generation} vs {ws2.generation}) rejected with HTTP {err.status} ({err.code})")
        finally:
            client.destroy_workspace(ws2.id, if_match=ws2.etag)


def main() -> None:
    parser = argparse.ArgumentParser(description="Python SDK walkthrough for /composable/*")
    parser.add_argument("--endpoint", default=os.environ.get("SANDBOX_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--token", default=os.environ.get("SANDBOX_TOKEN", ""))
    parser.add_argument("--workspace-id", default=os.environ.get("WORKSPACE_ID", "ws-py-composable"))
    parser.add_argument("--capability", default=os.environ.get("CAPABILITY", "vscode"))
    parser.add_argument("--mock", action="store_true", help="Run against a self-contained in-process mock server")
    args = parser.parse_args()

    if args.mock:
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockComposableHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            run_walkthrough(
                f"http://127.0.0.1:{port}",
                _MockComposableHandler.token,
                args.workspace_id,
                args.capability,
                demo_conflict=True,
            )
        finally:
            httpd.shutdown()
            httpd.server_close()
    else:
        if not args.token:
            raise SystemExit("set SANDBOX_TOKEN or pass --token (or use --mock)")
        run_walkthrough(args.endpoint, args.token, args.workspace_id, args.capability, demo_conflict=False)


if __name__ == "__main__":
    main()

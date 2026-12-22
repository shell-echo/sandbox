#!/usr/bin/env python3
"""End-to-end /composable/* plug-and-play walkthrough using the zero-dependency Python SDK.

Demonstrates:
  1. Capability discovery (GET /composable/capabilities)
  2. Creating a lean Workspace with the `coding` baseline and capturing generation/ETag
  3. Auto-routed command execution inside the Workspace (POST /composable/workspaces/:id/exec)
  4. Workspace-level stateful Python code interpreter (variables survive across cells)
  5. Idempotent on-demand capability ensure (POST .../capabilities/:cap/ensure — attach + reuse)
  6. One-call `auto_attach` isolated-Origin Web Gateway Grant issuance + immediate revocation
  7. Workspace checkpoint snapshot (create -> restore -> delete, skipped cleanly if disabled)
  8. Clean slot detach with If-Match, Workspace destruction, and 409 Conflict stale generation demo

Usage:
  # Self-contained mock walkthrough (works on macOS & Linux):
  python3 examples/composable/python_composable_walkthrough.py --mock

  # Against native Linux `sandbox serve` with [composable] enabled:
  SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer> \\
    python3 examples/composable/python_composable_walkthrough.py --capability vscode
"""

from __future__ import annotations

import argparse
import hashlib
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
    ctx_seq = 0
    snap_seq = 0
    workspaces: dict[str, dict] = {}
    grants: dict[str, dict] = {}
    code_contexts: dict[str, dict] = {}
    snapshots: dict[str, dict] = {}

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

    @staticmethod
    def _ensure_slot(ws: dict, cap: str) -> tuple[dict, bool]:
        for existing in ws["slots"]:
            if existing["capability"] == cap:
                return existing, True
        slot = {
            "capability": cap,
            "slot_id": f"{ws['id']}-{cap}-{ws['generation']}",
            "state": "ready",
            "web_accessible": cap in ("vscode", "jupyter"),
            "access_mode": "control" if cap in ("vscode", "jupyter") else "",
            "created_at": "2026-12-18T00:00:01Z",
        }
        ws["slots"].append(slot)
        return slot, False

    def do_GET(self) -> None:
        if not self._auth():
            return
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]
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
        if len(parts) == 3 and parts[:2] == ["composable", "workspaces"]:
            ws = self.workspaces.get(parts[2])
            if not ws:
                self._send(404, {"success": False, "code": "instance_not_found"})
                return
            self._send(200, {"success": True, "data": ws}, {"ETag": f'"{ws["generation"]}"'})
            return
        if len(parts) == 5 and parts[:2] == ["composable", "workspaces"] and parts[3:] == ["code", "contexts"]:
            ws_id = parts[2]
            items = [c["info"] for c in self.code_contexts.values() if c["info"]["workspace_id"] == ws_id]
            self._send(200, {"success": True, "data": items})
            return
        if parsed.path == "/composable/snapshots":
            self._send(200, {"success": True, "data": list(self.snapshots.values())})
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
                        "access_mode": "control" if cap in ("vscode", "jupyter") else "",
                        "created_at": "2026-12-18T00:00:00Z",
                    }
                    for cap in body["capabilities"]
                ],
                "created_at": "2026-12-18T00:00:00Z",
                "updated_at": "2026-12-18T00:00:00Z",
            }
            self.workspaces[ws_id] = ws
            self._send(200, {"success": True, "data": ws}, {"ETag": f'"{gen}"'})
            return

        if len(parts) == 4 and parts[:2] == ["composable", "workspaces"] and parts[3] == "exec":
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            cap = body.get("capability") or "coding"
            slot, reused = self._ensure_slot(ws, cap)
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "workspace_id": ws["id"],
                        "workspace_generation": ws["generation"],
                        "capability": cap,
                        "provided_by": slot["capability"],
                        "slot_id": slot["slot_id"],
                        "auto_attached": not reused,
                        "result": {"stdout": f"ok: {body.get('command', '')}\n", "stderr": "", "exit_code": 0},
                    },
                },
                {"ETag": f'"{ws["generation"]}"'},
            )
            return

        if len(parts) == 5 and parts[:2] == ["composable", "workspaces"] and parts[3:] == ["code", "contexts"]:
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            cap = body.get("capability") or "coding"
            slot, reused = self._ensure_slot(ws, cap)
            _MockComposableHandler.ctx_seq += 1
            cid = f"ctx-{_MockComposableHandler.ctx_seq}"
            info = {
                "context_id": cid,
                "workspace_id": ws["id"],
                "workspace_generation": ws["generation"],
                "capability": cap,
                "provided_by": slot["capability"],
                "slot_id": slot["slot_id"],
                "language": body.get("language") or "python",
                "auto_attached": not reused,
                "runtime_version": "3.12",
                "cwd": body.get("cwd") or "/workspace",
                "execution_count": 0,
                "created_at": "2026-12-18T00:00:01Z",
                "last_used_at": "2026-12-18T00:00:01Z",
            }
            self.code_contexts[cid] = {"info": info, "state": {}}
            self._send(200, {"success": True, "data": info}, {"ETag": f'"{ws["generation"]}"'})
            return

        if (
            len(parts) == 7
            and parts[:2] == ["composable", "workspaces"]
            and parts[3:5] == ["code", "contexts"]
            and parts[6] == "execute"
        ):
            ctx = self.code_contexts[parts[5]]
            info = ctx["info"]
            info["execution_count"] += 1
            code = str(body.get("code", ""))
            if "total =" in code:
                ctx["state"]["total"] = 42
                stdout = ""
                result = ""
            else:
                val = ctx["state"].get("total", 0)
                stdout = f"total={val}\n"
                result = str(val)
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "context_id": info["context_id"],
                        "workspace_id": info["workspace_id"],
                        "capability": info["capability"],
                        "provided_by": info["provided_by"],
                        "slot_id": info["slot_id"],
                        "execution_count": info["execution_count"],
                        "stdout": stdout,
                        "stderr": "",
                        "result": result,
                        "duration_ms": 4,
                    },
                },
            )
            return

        if (
            len(parts) == 6
            and parts[:2] == ["composable", "workspaces"]
            and parts[3] == "capabilities"
            and parts[5] == "ensure"
        ):
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            cap = parts[4]
            slot, reused = self._ensure_slot(ws, cap)
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "workspace_id": ws["id"],
                        "workspace_generation": ws["generation"],
                        "requested_capability": cap,
                        "provided_by": slot["capability"],
                        "reused": reused,
                        "slot": slot,
                    },
                },
                {"ETag": f'"{ws["generation"]}"'},
            )
            return

        if len(parts) == 4 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots":
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            cap = body["capability"]
            slot, _ = self._ensure_slot(ws, cap)
            self._send(200, {"success": True, "data": slot})
            return

        if len(parts) == 6 and parts[:2] == ["composable", "workspaces"] and parts[5] == "grants":
            ws = self.workspaces[parts[2]]
            cap = parts[4]
            if body.get("auto_attach"):
                self._ensure_slot(ws, cap)
            gid = f"grt-{len(self.grants) + 1}"
            mode = body.get("access_mode") or "control"
            grant = {
                "grant_id": gid,
                "grant_token": f"once-{gid}",
                "origin": f"http://{cap}-slot.localhost:8085",
                "redeem_url": f"http://{cap}-slot.localhost:8085/_sandbox/redeem",
                "access_mode": mode,
                "expires_at": "2026-12-18T00:05:00Z",
            }
            self.grants[gid] = grant
            self._send(200, {"success": True, "data": grant})
            return

        if len(parts) == 4 and parts[:2] == ["composable", "workspaces"] and parts[3] == "snapshots":
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            _MockComposableHandler.snap_seq += 1
            sid = f"snap-{_MockComposableHandler.snap_seq}"
            snap = {
                "snapshot_id": sid,
                "workspace_id": ws["id"],
                "workspace_generation": ws["generation"],
                "sha256": hashlib.sha256(f"{ws['id']}:{sid}".encode()).hexdigest(),
                "archive_bytes": 1024,
                "expanded_bytes": 4096,
                "entry_count": 3,
                "name": body.get("name", ""),
                "description": body.get("description", ""),
                "created_at": "2026-12-18T00:00:02Z",
            }
            self.snapshots[sid] = snap
            self._send(200, {"success": True, "data": snap})
            return

        if (
            len(parts) == 6
            and parts[:2] == ["composable", "workspaces"]
            and parts[3] == "snapshots"
            and parts[5] == "restore"
        ):
            ws = self.workspaces[parts[2]]
            if not self._check_gen(ws, parsed, body.get("expected_generation")):
                return
            snap = dict(self.snapshots[parts[4]])
            ws["generation"] += 1
            _MockComposableHandler.gen_seq = max(_MockComposableHandler.gen_seq, ws["generation"])
            snap["workspace_generation"] = ws["generation"]
            self._send(200, {"success": True, "data": snap}, {"ETag": f'"{ws["generation"]}"'})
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

        if len(parts) == 3 and parts[:2] == ["composable", "snapshots"]:
            sid = parts[2]
            self.snapshots.pop(sid, None)
            self._send(200, {"success": True, "data": {"snapshot_id": sid, "deleted": True}})
            return

        if len(parts) == 6 and parts[:2] == ["composable", "workspaces"] and parts[3:5] == ["code", "contexts"]:
            cid = parts[5]
            self.code_contexts.pop(cid, None)
            self._send(200, {"success": True, "data": {"context_id": cid, "deleted": True}})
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
    print("[1/8] Enabled capabilities:", [f"{c.id} ({c.adapter})" for c in caps])

    ws = client.create_workspace(workspace_id, ["coding"])
    print(f"[2/8] Created lean workspace {ws.id} (generation={ws.generation}, ETag={ws.etag})")

    snap_id: str | None = None
    ctx_id: str | None = None
    slot_attached = False
    try:
        exec_res = client.exec_in_workspace(
            ws.id,
            "echo hello-plug-and-play",
            expected_generation=ws.generation,
            if_match=ws.etag,
        )
        print(
            f"[3/8] Auto-routed workspace exec -> slot={exec_res.provided_by} "
            f"(auto_attached={exec_res.auto_attached}, exit={exec_res.result.exit_code}, "
            f"stdout={exec_res.result.stdout.strip()!r})"
        )

        ctx = client.create_workspace_code_context(
            ws.id,
            language="python",
            expected_generation=ws.generation,
            if_match=ws.etag,
        )
        ctx_id = ctx.context_id
        client.execute_workspace_code(ws.id, ctx_id, "total = 6 * 7")
        cell2 = client.execute_workspace_code(ws.id, ctx_id, "print(f'total={total}'); total")
        print(
            f"[4/8] Stateful Python kernel {ctx_id} on slot={ctx.provided_by} "
            f"(cell#2 stdout={cell2.stdout.strip()!r}, result={cell2.result!r})"
        )
        client.delete_workspace_code_context(ws.id, ctx_id)
        ctx_id = None

        ensured1 = client.ensure_capability(
            ws.id,
            capability,
            expected_generation=ws.generation,
            if_match=ws.etag,
        )
        slot_attached = True
        ensured2 = client.ensure_capability(
            ws.id,
            capability,
            expected_generation=ws.generation,
            if_match=ws.etag,
        )
        print(
            f"[5/8] Plug-in ensure {capability} -> provided_by={ensured1.provided_by} "
            f"(1st reused={ensured1.reused}, 2nd reused={ensured2.reused}, web={ensured1.slot.web_accessible})"
        )

        if ensured1.slot.web_accessible:
            grant = client.issue_slot_grant(ws.id, capability, auto_attach=True)
            print(f"[6/8] Issued one-call auto_attach Grant {grant.grant_id} -> {grant.origin}")
            rev = client.revoke_grant(grant.grant_id)
            print(f"      Immediately revoked Grant {rev.grant_id} (revoked={rev.revoked})")
        else:
            print("[6/8] Capability is non-web; skipping browser Grant issuance")

        try:
            snap = client.create_snapshot(
                ws.id,
                name="checkpoint-1",
                description="pre-detach workspace state",
                expected_generation=ws.generation,
                if_match=ws.etag,
            )
            snap_id = snap.snapshot_id
            restored = client.restore_snapshot(
                ws.id,
                snap_id,
                expected_generation=ws.generation,
                if_match=ws.etag,
            )
            ws = client.inspect_workspace(ws.id)
            print(
                f"[7/8] Workspace snapshot {snap.snapshot_id} (sha256={snap.sha256[:12]}..., "
                f"entries={snap.entry_count}) restored cleanly -> {restored.snapshot_id} (generation={ws.generation})"
            )
        except SandboxError as err:
            if err.status == 503 and err.code == "snapshots_unavailable":
                print("[7/8] Workspace snapshots disabled on server; skipping checkpoint step")
            else:
                raise

        if capability != "coding":
            det = client.detach_slot(ws.id, capability, if_match=ws.etag)
            slot_attached = False
            print(f"      Detached on-demand plugin slot {det.capability} with If-Match={ws.etag}")
    finally:
        if ctx_id is not None:
            try:
                client.delete_workspace_code_context(ws.id, ctx_id)
            except Exception:
                pass
        if snap_id is not None:
            try:
                client.delete_snapshot(snap_id)
            except Exception:
                pass
        if slot_attached and capability != "coding":
            try:
                client.detach_slot(ws.id, capability, if_match=ws.etag)
            except Exception:
                pass
        deleted = client.destroy_workspace(ws.id, expected_generation=ws.generation)
        print(f"[8/8] Destroyed workspace {deleted.id} cleanly")

    if demo_conflict:
        ws2 = client.create_workspace(workspace_id, ["coding"])
        try:
            client.ensure_capability(ws2.id, capability, expected_generation=ws.generation)
            raise AssertionError("expected 409 Conflict on stale generation")
        except SandboxError as err:
            print(f"[bonus] Stale generation ({ws.generation} vs {ws2.generation}) rejected with HTTP {err.status} ({err.code})")
        finally:
            client.destroy_workspace(ws2.id, if_match=ws2.etag)


def main() -> None:
    parser = argparse.ArgumentParser(description="Python SDK plug-and-play walkthrough for /composable/*")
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

import http.server
import json
import sys
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

WORKBENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = WORKBENCH_DIR.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))
sys.path.insert(0, str(WORKBENCH_DIR))

from server import ComposableBridge  # noqa: E402


class _FakeComposableServer(http.server.BaseHTTPRequestHandler):
    token = "wb-composable-token"
    workspaces: dict[str, dict] = {}
    grants: dict[str, dict] = {}
    generation_seq = 0
    seen_if_match: list[str | None] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code: int, payload: dict, extra_headers: dict[str, str] | None = None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth_ok(self) -> bool:
        if self.headers.get("Authorization") != f"Bearer {self.token}":
            self._send(401, {"code": "unauthorized", "message": "auth required", "success": False})
            return False
        return True

    def do_GET(self):
        if not self._auth_ok():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/composable/capabilities":
            self._send(
                200,
                {
                    "code": "ok",
                    "success": True,
                    "data": [
                        {"id": "coding", "adapter": "exec", "workspace_mount_mode": "rw", "web_accessible": False},
                        {"id": "vscode", "adapter": "web-vscode", "workspace_mount_mode": "rw", "web_accessible": True},
                        {"id": "linter", "adapter": "exec", "description": "Custom declarative exec linter", "workspace_mount_mode": "ro", "web_accessible": False},
                    ],
                },
            )
            return
        if parsed.path.startswith("/composable/workspaces/"):
            ws_id = unquote(parsed.path.split("/", 3)[3])
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance_not_found", "success": False})
                return
            self._send(200, {"code": "ok", "success": True, "data": ws}, {"ETag": f'"{ws["generation"]}"'})
            return
        self._send(404, {"code": "not_found", "success": False})

    def do_POST(self):
        if not self._auth_ok():
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]

        if parsed.path == "/composable/workspaces":
            _FakeComposableServer.generation_seq += 1
            gen = _FakeComposableServer.generation_seq
            ws_id = body["id"]
            ws = {
                "id": ws_id,
                "generation": gen,
                "state": "ready",
                "slots": [
                    {
                        "capability": c,
                        "slot_id": f"{ws_id}-{c}-{gen}",
                        "state": "ready",
                        "web_accessible": c == "vscode",
                        "created_at": "2026-12-17T00:00:00Z",
                    }
                    for c in sorted(body["capabilities"])
                ],
                "created_at": "2026-12-17T00:00:00Z",
                "updated_at": "2026-12-17T00:00:00Z",
            }
            self.workspaces[ws_id] = ws
            self._send(200, {"code": "ok", "success": True, "data": ws}, {"ETag": f'"{gen}"'})
            return

        if len(parts) == 4 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots":
            self.seen_if_match.append(self.headers.get("If-Match"))
            ws = self.workspaces[parts[2]]
            slot = {
                "capability": body["capability"],
                "slot_id": f"{ws['id']}-{body['capability']}-{ws['generation']}",
                "state": "ready",
                "web_accessible": body["capability"] == "vscode",
                "created_at": "2026-12-17T00:00:01Z",
            }
            ws["slots"].append(slot)
            self._send(200, {"code": "ok", "success": True, "data": slot})
            return

        if len(parts) == 6 and parts[:2] == ["composable", "workspaces"] and parts[5] == "grants":
            gid = f"grt-{len(self.grants) + 1}"
            grant = {
                "grant_id": gid,
                "grant_token": f"secret-once-{gid}",
                "origin": "http://vscode-slot.localhost:8085",
                "redeem_url": "http://vscode-slot.localhost:8085/_sandbox/redeem",
                "expires_at": "2026-12-17T00:05:00Z",
            }
            self.grants[gid] = grant
            self._send(200, {"code": "ok", "success": True, "data": grant})
            return

        self._send(404, {"code": "not_found", "success": False})

    def do_DELETE(self):
        if not self._auth_ok():
            return
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]

        if len(parts) == 3 and parts[:2] == ["composable", "grants"]:
            gid = parts[2]
            self.grants.pop(gid, None)
            self._send(200, {"code": "ok", "success": True, "data": {"grant_id": gid, "revoked": "true"}})
            return

        if len(parts) == 5 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots":
            self.seen_if_match.append(self.headers.get("If-Match"))
            ws = self.workspaces[parts[2]]
            cap = parts[4]
            qs = parse_qs(parsed.query)
            if qs.get("expected_generation") != [str(ws["generation"])]:
                self._send(409, {"code": "instance_workspace_busy", "success": False})
                return
            ws["slots"] = [s for s in ws["slots"] if s["capability"] != cap]
            self._send(200, {"code": "ok", "success": True, "data": {"workspace_id": ws["id"], "capability": cap}})
            return

        self._send(404, {"code": "not_found", "success": False})


class TestWorkbenchComposableBridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeComposableServer)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        _FakeComposableServer.workspaces.clear()
        _FakeComposableServer.grants.clear()
        _FakeComposableServer.generation_seq = 0
        _FakeComposableServer.seen_if_match.clear()

    def test_default_local_mode_works_without_composable_config(self):
        bridge = ComposableBridge(shared_volume="sandbox-wb-vol-1", coding_instance_id="sb-coding-1")
        snap = bridge.snapshot()
        self.assertEqual(snap["mode"], "workbench-local")
        self.assertFalse(snap["live_composable"])
        self.assertEqual(snap["active_count"], 3)
        self.assertEqual(snap["total_count"], 5)
        by_cap = {s["capability"]: s for s in snap["slots"]}
        self.assertTrue(by_cap["coding"]["active"])
        self.assertTrue(by_cap["browser"]["active"])
        self.assertTrue(by_cap["desktop"]["active"])
        self.assertFalse(by_cap["vscode"]["active"])
        self.assertEqual(by_cap["vscode"]["state"], "disabled")
        self.assertFalse(by_cap["jupyter"]["active"])
        with self.assertRaises(RuntimeError):
            bridge.attach("vscode")

    def test_live_composable_bridge_attach_grant_revoke_and_no_token_leak(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-wb-test",
        )

        # Before workspace creation, enabled capabilities appear as 0/0 available (including custom 'linter').
        snap0 = bridge.snapshot()
        self.assertEqual(snap0["mode"], "composable-live")
        self.assertFalse(snap0["workspace_exists"])
        by_cap = {s["capability"]: s for s in snap0["slots"]}
        self.assertEqual(by_cap["vscode"]["state"], "available")
        self.assertTrue(by_cap["vscode"]["can_attach"])
        self.assertEqual(by_cap["linter"]["state"], "available")
        self.assertEqual(by_cap["jupyter"]["state"], "disabled")

        # First attach creates workspace with coding + vscode.
        attached = bridge.attach("vscode")
        self.assertTrue(attached["ok"])
        self.assertEqual(attached["generation"], 1)

        # Second attach attaches custom 'linter' with If-Match '"1"'.
        bridge.attach("linter")
        self.assertEqual(_FakeComposableServer.seen_if_match[-1], '"1"')

        # Issue one-time grant -> response contains grant_token, but snapshot NEVER caches grant_token.
        grant = bridge.issue_grant("vscode")
        self.assertEqual(grant["grant_id"], "grt-1")
        self.assertTrue(grant["grant_token"].startswith("secret-once-"))

        snap1 = bridge.snapshot()
        self.assertEqual(snap1["generation"], 1)
        self.assertEqual(snap1["etag"], '"1"')
        self.assertEqual(len(snap1["active_grants"]), 1)
        self.assertNotIn("grant_token", snap1["active_grants"][0])

        # Global revoke terminates all tracked grants cleanly.
        revoked_ids = bridge.revoke_all_grants()
        self.assertEqual(revoked_ids, ["grt-1"])
        self.assertEqual(bridge.snapshot()["active_grants"], [])

        # Detach vscode sends If-Match '"1"' + expected_generation=1.
        detached = bridge.detach("vscode")
        self.assertTrue(detached["ok"])
        self.assertEqual(_FakeComposableServer.seen_if_match[-1], '"1"')


if __name__ == "__main__":
    unittest.main()

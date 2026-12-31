import http.server
import json
import threading
import unittest
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from sandbox import (
    ComposableCapability,
    ComposableGrant,
    ComposableGrantRevokeResult,
    ComposableSlot,
    ComposableSlotDetachResult,
    ComposableWorkspace,
    ComposableWorkspaceDeleteResult,
    SandboxClient,
    SandboxError,
)


class _ComposableMockHandler(http.server.BaseHTTPRequestHandler):
    auth_token = "tok-composable-secret"
    gateway_enabled = True
    generation_seq = 0
    workspaces: dict[str, dict] = {}
    grants: dict[str, dict] = {}
    last_requests: list[dict] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        if self.headers.get("Authorization") != f"Bearer {self.auth_token}":
            self._send(401, {"code": "unauthorized", "message": "authentication required", "success": False})
            return False
        return True

    def _parse_expected_gen(self, parsed_url, body_gen=None) -> tuple[int, str | None]:
        expected = 0
        if body_gen is not None:
            if not isinstance(body_gen, int) or isinstance(body_gen, bool) or body_gen <= 0:
                return 0, "expected_generation must be positive integer"
            expected = body_gen
        if_match = self.headers.get("If-Match")
        if if_match:
            token = if_match.strip()
            if token.startswith('"') and token.endswith('"') and len(token) >= 3:
                token = token[1:-1]
            if not token.isdigit() or int(token) <= 0:
                return 0, "malformed If-Match"
            val = int(token)
            if expected and expected != val:
                return 0, "conflicting If-Match"
            expected = val
        qs = parse_qs(parsed_url.query)
        for raw in qs.get("expected_generation", []):
            if not raw.isdigit() or int(raw) <= 0:
                return 0, "malformed expected_generation"
            val = int(raw)
            if expected and expected != val:
                return 0, "conflicting expected_generation"
            expected = val
        return expected, None

    def _record(self, method: str, body: dict | None = None) -> None:
        self.last_requests.append(
            {
                "method": method,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "if_match": self.headers.get("If-Match"),
                "body": body,
            }
        )

    def do_GET(self):
        self._record("GET")
        if not self._check_auth():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/composable/capabilities":
            self._send(
                200,
                {
                    "code": "ok",
                    "message": "success",
                    "success": True,
                    "data": [
                        {
                            "id": "coding",
                            "adapter": "exec",
                            "description": "Lightweight Linux coding baseline",
                            "workspace_mount_mode": "rw",
                            "web_accessible": False,
                        },
                        {
                            "id": "vscode",
                            "adapter": "web-vscode",
                            "description": "On-demand code-server over UDS",
                            "workspace_mount_mode": "rw",
                            "web_accessible": self.gateway_enabled,
                        },
                        {
                            "id": "full",
                            "adapter": "desktop",
                            "description": "Composite coding + browser + desktop",
                            "workspace_mount_mode": "rw",
                            "web_accessible": False,
                            "composite_provides": ["coding", "browser", "desktop"],
                        },
                    ],
                },
            )
            return
        if parsed.path == "/composable/workspaces":
            self._send(
                200,
                {
                    "code": "ok",
                    "message": "success",
                    "success": True,
                    "data": list(self.workspaces.values()),
                },
            )
            return
        if parsed.path.startswith("/composable/workspaces/"):
            ws_id = unquote(parsed.path.split("/", 3)[3])
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance_not_found", "message": "not found", "success": False})
                return
            self._send(
                200,
                {"code": "ok", "message": "success", "success": True, "data": ws},
                extra_headers={"ETag": f'"{ws["generation"]}"'},
            )
            return
        self._send(404, {"code": "not_found", "message": "not found", "success": False})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        body = json.loads(raw) if raw else {}
        self._record("POST", body if raw else None)
        if not self._check_auth():
            return
        parsed = urlparse(self.path)

        if parsed.path == "/composable/workspaces":
            ws_id = body.get("id", "")
            caps = body.get("capabilities", [])
            if ws_id in self.workspaces:
                self._send(409, {"code": "instance_already_exists", "message": "exists", "success": False})
                return
            _ComposableMockHandler.generation_seq += 1
            gen = _ComposableMockHandler.generation_seq
            slots = [
                {
                    "capability": cap,
                    "slot_id": f"{ws_id}-{cap}-{gen}",
                    "state": "ready",
                    "web_accessible": cap in ("vscode", "jupyter") and self.gateway_enabled,
                    "created_at": "2026-12-17T00:00:00Z",
                }
                for cap in sorted(caps)
            ]
            ws = {
                "id": ws_id,
                "generation": gen,
                "state": "ready",
                "slots": slots,
                "created_at": "2026-12-17T00:00:00Z",
                "updated_at": "2026-12-17T00:00:01Z",
            }
            self.workspaces[ws_id] = ws
            self._send(
                200,
                {"code": "ok", "message": "success", "success": True, "data": ws},
                extra_headers={"ETag": f'"{gen}"'},
            )
            return

        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]
        if len(parts) == 4 and parts[0] == "composable" and parts[1] == "workspaces" and parts[3] == "slots":
            ws_id = parts[2]
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance_not_found", "message": "not found", "success": False})
                return
            if "expected_generation" in body and body["expected_generation"] is None:
                self._send(400, {"code": "instance_invalid_spec", "message": "null expected_generation", "success": False})
                return
            expected, err = self._parse_expected_gen(parsed, body.get("expected_generation"))
            if err:
                self._send(400, {"code": "instance_invalid_spec", "message": err, "success": False})
                return
            if expected and expected != ws["generation"]:
                self._send(409, {"code": "instance_workspace_busy", "message": "stale generation", "success": False})
                return
            cap = body.get("capability", "")
            slot = {
                "capability": cap,
                "slot_id": f"{ws_id}-{cap}-{ws['generation']}",
                "state": "ready",
                "access_mode": body.get("access_mode") or "control",
                "web_accessible": cap in ("vscode", "jupyter") and self.gateway_enabled,
                "created_at": "2026-12-17T00:00:02Z",
            }
            ws["slots"] = sorted([s for s in ws["slots"] if s["capability"] != cap] + [slot], key=lambda s: s["capability"])
            self._send(200, {"code": "ok", "message": "success", "success": True, "data": slot})
            return

        if len(parts) == 6 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots" and parts[5] == "grants":
            if not self.gateway_enabled:
                self._send(503, {"code": "gateway_unavailable", "message": "web gateway is not enabled"})
                return
            ws_id, cap = parts[2], parts[4]
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance_not_found", "message": "not found", "success": False})
                return
            if not any(s["capability"] == cap and s["web_accessible"] for s in ws["slots"]):
                self._send(400, {"code": "instance_invalid_spec", "message": "not web accessible", "success": False})
                return
            grant_id = f"grt-{len(self.grants) + 1}"
            grant = {
                "grant_id": grant_id,
                "grant_token": f"secret-token-{grant_id}",
                "origin": f"http://{cap}-slot.localhost:8085",
                "redeem_url": f"http://{cap}-slot.localhost:8085/_sandbox/redeem",
                "access_mode": body.get("access_mode") or "control",
                "expires_at": "2026-12-17T00:05:00Z",
            }
            self.grants[grant_id] = grant
            self._send(200, {"code": "ok", "message": "success", "success": True, "data": grant})
            return

        self._send(404, {"code": "not_found", "message": "not found", "success": False})

    def do_DELETE(self):
        self._record("DELETE")
        if not self._check_auth():
            return
        parsed = urlparse(self.path)
        parts = [unquote(p) for p in parsed.path.strip("/").split("/")]

        if len(parts) == 3 and parts[:2] == ["composable", "grants"]:
            if not self.gateway_enabled:
                self._send(503, {"code": "gateway_unavailable", "message": "web gateway is not enabled"})
                return
            grant_id = parts[2]
            if grant_id not in self.grants:
                self._send(404, {"code": "instance_not_found", "message": "grant not found", "success": False})
                return
            self.grants.pop(grant_id, None)
            self._send(
                200,
                {
                    "code": "ok",
                    "message": "success",
                    "success": True,
                    "data": {"grant_id": grant_id, "revoked": "true"},
                },
            )
            return

        if len(parts) == 5 and parts[:2] == ["composable", "workspaces"] and parts[3] == "slots":
            ws_id, cap = parts[2], parts[4]
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance_not_found", "message": "not found", "success": False})
                return
            expected, err = self._parse_expected_gen(parsed)
            if err:
                self._send(400, {"code": "instance_invalid_spec", "message": err, "success": False})
                return
            if expected and expected != ws["generation"]:
                self._send(409, {"code": "instance_workspace_busy", "message": "stale generation", "success": False})
                return
            ws["slots"] = [s for s in ws["slots"] if s["capability"] != cap]
            self._send(
                200,
                {
                    "code": "ok",
                    "message": "success",
                    "success": True,
                    "data": {"workspace_id": ws_id, "capability": cap},
                },
            )
            return

        if len(parts) == 3 and parts[:2] == ["composable", "workspaces"]:
            ws_id = parts[2]
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance_not_found", "message": "not found", "success": False})
                return
            expected, err = self._parse_expected_gen(parsed)
            if err:
                self._send(400, {"code": "instance_invalid_spec", "message": err, "success": False})
                return
            if expected and expected != ws["generation"]:
                self._send(409, {"code": "instance_workspace_busy", "message": "stale generation", "success": False})
                return
            self.workspaces.pop(ws_id, None)
            self._send(200, {"code": "ok", "message": "success", "success": True, "data": {"id": ws_id}})
            return

        self._send(404, {"code": "not_found", "message": "not found", "success": False})


class TestPythonComposableSDK(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ComposableMockHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        _ComposableMockHandler.gateway_enabled = True
        _ComposableMockHandler.generation_seq = 0
        _ComposableMockHandler.workspaces.clear()
        _ComposableMockHandler.grants.clear()
        _ComposableMockHandler.last_requests.clear()
        self.client = SandboxClient(
            endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_ComposableMockHandler.auth_token,
        )

    def test_full_composable_lifecycle_with_etag_if_match_and_grants(self):
        caps = self.client.list_capabilities()
        self.assertEqual([c.id for c in caps], ["coding", "vscode", "full"])
        self.assertIsInstance(caps[0], ComposableCapability)
        self.assertTrue(caps[1].web_accessible)
        self.assertEqual(caps[2].composite_provides, ("coding", "browser", "desktop"))

        ws = self.client.create_workspace("ws-alpha", ["coding"])
        self.assertIsInstance(ws, ComposableWorkspace)
        self.assertEqual(ws.id, "ws-alpha")
        self.assertEqual(ws.generation, 1)
        self.assertEqual(ws.etag, '"1"')
        self.assertEqual([s.capability for s in ws.slots], ["coding"])

        listed = self.client.list_workspaces()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0].id, "ws-alpha")

        # Attach vscode using expected_generation in JSON body + If-Match from ETag.
        slot = self.client.attach_slot("ws-alpha", "vscode", expected_generation=ws.generation, if_match=ws.etag)
        self.assertIsInstance(slot, ComposableSlot)
        self.assertEqual(slot.capability, "vscode")
        self.assertTrue(slot.web_accessible)
        attach_req = _ComposableMockHandler.last_requests[-1]
        self.assertEqual(attach_req["body"], {"capability": "vscode", "expected_generation": 1})
        self.assertEqual(attach_req["if_match"], '"1"')

        # Inspect workspace refreshes ETag and slots.
        inspected = self.client.inspect_workspace("ws-alpha")
        self.assertEqual(inspected.etag, '"1"')
        self.assertEqual([s.capability for s in inspected.slots], ["coding", "vscode"])

        # Issue and revoke one-time browser grant.
        grant = self.client.issue_slot_grant("ws-alpha", "vscode")
        self.assertIsInstance(grant, ComposableGrant)
        self.assertTrue(grant.grant_token.startswith("secret-token-"))
        self.assertIn("/_sandbox/redeem", grant.redeem_url)

        revoked = self.client.revoke_grant(grant.grant_id)
        self.assertEqual(revoked, ComposableGrantRevokeResult(grant_id=grant.grant_id, revoked=True))

        fenced = self.client.issue_slot_grant("ws-alpha", "vscode", if_match=ws.generation)
        self.assertEqual(_ComposableMockHandler.last_requests[-1]["if_match"], '"1"')
        self.assertTrue(self.client.revoke_grant(fenced.grant_id).revoked)

        # Detach slot with query expected_generation + int if_match.
        detached = self.client.detach_slot("ws-alpha", "vscode", expected_generation=1, if_match=1)
        self.assertEqual(detached, ComposableSlotDetachResult(workspace_id="ws-alpha", capability="vscode"))
        detach_req = _ComposableMockHandler.last_requests[-1]
        self.assertEqual(detach_req["path"], "/composable/workspaces/ws-alpha/slots/vscode?expected_generation=1")
        self.assertEqual(detach_req["if_match"], '"1"')

        # Destroy workspace with ETag If-Match.
        deleted = self.client.destroy_workspace("ws-alpha", if_match=inspected.etag)
        self.assertEqual(deleted, ComposableWorkspaceDeleteResult(id="ws-alpha"))
        self.assertEqual(_ComposableMockHandler.last_requests[-1]["if_match"], '"1"')

    def test_stale_generation_conflict_and_gateway_unavailable(self):
        ws1 = self.client.create_workspace("ws-gen", ["coding"])
        self.assertEqual(ws1.generation, 1)
        self.client.destroy_workspace("ws-gen", expected_generation=1)
        ws2 = self.client.create_workspace("ws-gen", ["coding"])
        self.assertEqual(ws2.generation, 2)
        self.assertEqual(ws2.etag, '"2"')

        # Attach without expected_generation omits the JSON key completely.
        self.client.attach_slot("ws-gen", "vscode")
        self.assertEqual(_ComposableMockHandler.last_requests[-1]["body"], {"capability": "vscode"})

        # Stale generation returns 409 Conflict across attach, detach, and destroy.
        with self.assertRaises(SandboxError) as ctx_attach:
            self.client.attach_slot("ws-gen", "vscode", expected_generation=1)
        self.assertEqual(ctx_attach.exception.status, 409)

        with self.assertRaises(SandboxError) as ctx_detach:
            self.client.detach_slot("ws-gen", "vscode", if_match='"1"')
        self.assertEqual(ctx_detach.exception.status, 409)

        with self.assertRaises(SandboxError) as ctx_destroy:
            self.client.destroy_workspace("ws-gen", expected_generation=1)
        self.assertEqual(ctx_destroy.exception.status, 409)

        # Disabled gateway surfaces 503 + structured error code.
        _ComposableMockHandler.gateway_enabled = False
        with self.assertRaises(SandboxError) as ctx_gw:
            self.client.issue_slot_grant("ws-gen", "vscode")
        self.assertEqual(ctx_gw.exception.status, 503)
        self.assertEqual(ctx_gw.exception.code, "gateway_unavailable")

    def test_client_side_precondition_and_input_validation(self):
        with self.assertRaises(ValueError):
            self.client.create_workspace("", ["coding"])
        with self.assertRaises(ValueError):
            self.client.attach_slot("ws-1", "vscode", expected_generation=0)
        with self.assertRaises(ValueError):
            self.client.attach_slot("ws-1", "vscode", access_mode="admin")
        with self.assertRaises(ValueError):
            self.client.issue_slot_grant("ws-1", "vscode", access_mode="readonly")
        ws = self.client.create_workspace("ws-view-sdk", ["coding"])
        self.client.attach_slot("ws-view-sdk", "vscode", access_mode="view", expected_generation=ws.generation)
        self.assertEqual(_ComposableMockHandler.last_requests[-1]["body"]["access_mode"], "view")
        vgrant = self.client.issue_slot_grant("ws-view-sdk", "vscode", access_mode="view")
        self.assertEqual(vgrant.access_mode, "view")
        self.assertEqual(_ComposableMockHandler.last_requests[-1]["body"]["access_mode"], "view")
        with self.assertRaises(ValueError):
            self.client.attach_slot("ws-1", "vscode", expected_generation=-3)
        with self.assertRaises(ValueError):
            self.client.attach_slot("ws-1", "vscode", expected_generation=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.client.detach_slot("ws-1", "vscode", if_match=0)
        with self.assertRaises(ValueError):
            self.client.destroy_workspace("ws-1", if_match="   ")
        with self.assertRaises(ValueError):
            self.client.revoke_grant("")

        # Unauthorized client raises SandboxError(401).
        unauth = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        with self.assertRaises(SandboxError) as ctx_auth:
            unauth.list_capabilities()
        self.assertEqual(ctx_auth.exception.status, 401)
        self.assertEqual(ctx_auth.exception.code, "unauthorized")

    def test_rejects_path_traversal_segments_and_protocol_mismatches(self):
        # P1-1: Never allow '.', '..', trailing newlines, slashes, or invalid capability IDs in path segments.
        for bad_cap in ("..", ".", "a/b", "VSCode", "-bad", "bad-", "a..b", "coding\n", "vscode\r\n"):
            with self.assertRaises(ValueError):
                self.client.detach_slot("ws-1", bad_cap)
            with self.assertRaises(ValueError):
                self.client.attach_slot("ws-1", bad_cap)
            with self.assertRaises(ValueError):
                self.client.issue_slot_grant("ws-1", bad_cap)
        for bad_id in ("..", ".", "..\n", "ws-1\n", "ws/1", "ws\\1", "ws?x=1", "ws#frag", "ws 1"):
            with self.assertRaises(ValueError):
                self.client.inspect_workspace(bad_id)
            with self.assertRaises(ValueError):
                self.client.destroy_workspace(bad_id)
            with self.assertRaises(ValueError):
                self.client.revoke_grant(bad_id)

        # P2-7: HTTP 200 with success=false MUST raise SandboxError, and missing confirmation fields MUST fail.
        orig_req = self.client._request
        try:
            self.client._request = lambda *a, **kw: {"success": False, "code": "denied", "message": "nope", "data": None}  # type: ignore[method-assign]
            with self.assertRaises(SandboxError) as ctx:
                self.client.revoke_grant("grt-1")
            self.assertEqual(ctx.exception.code, "denied")

            self.client._request = lambda *a, **kw: {"success": True, "data": {"grant_id": "grt-1"}}  # type: ignore[method-assign]
            with self.assertRaises(RuntimeError):
                self.client.revoke_grant("grt-1")

            self.client._request = lambda *a, **kw: {"success": True, "data": {"grant_id": "grt-1", "revoked": False}}  # type: ignore[method-assign]
            res = self.client.revoke_grant("grt-1")
            self.assertFalse(res.revoked)

            self.client._request = lambda *a, **kw: {"success": True, "data": {"id": "other-ws"}}  # type: ignore[method-assign]
            with self.assertRaises(RuntimeError):
                self.client.destroy_workspace("ws-1")

            # H2: Explicit access_mode="view" MUST fail closed if server omits or mismatches
            # access_mode, and issue_slot_grant MUST perform compensating revocation!
            revoked_ids: list[str] = []

            def _old_server_req(method, path, **kw):
                if method == "POST" and path.endswith("/slots"):
                    return {"success": True, "data": {"capability": "vscode", "slot_id": "s1", "state": "ready"}}
                if method == "POST" and path.endswith("/grants"):
                    return {
                        "success": True,
                        "data": {
                            "grant_id": "grt-old-99",
                            "grant_token": "tok-danger",
                            "origin": "http://s1.localhost:8085",
                            "redeem_url": "http://s1.localhost:8085/_sandbox/redeem",
                            "expires_at": "2026-12-17T00:05:00Z",
                        },
                    }
                if method == "DELETE" and path.startswith("/composable/grants/"):
                    revoked_ids.append(path.rsplit("/", 1)[-1])
                    return {"success": True, "data": {"grant_id": "grt-old-99", "revoked": True}}
                raise AssertionError(f"unexpected call: {method} {path}")

            self.client._request = _old_server_req  # type: ignore[method-assign]
            with self.assertRaises(RuntimeError):
                self.client.attach_slot("ws-1", "vscode", access_mode="view")
            with self.assertRaises(RuntimeError):
                self.client.issue_slot_grant("ws-1", "vscode", access_mode="view")
            self.assertEqual(revoked_ids, ["grt-old-99"])

            # Compensating revocation failure must surface grant_id and detail in error.
            def _revoke_fail_req(method, path, **kw):
                if method == "POST" and path.endswith("/grants"):
                    return {
                        "success": True,
                        "data": {
                            "grant_id": "grt-leak-1",
                            "grant_token": "tok-danger",
                            "origin": "http://s1.localhost:8085",
                            "redeem_url": "http://s1.localhost:8085/_sandbox/redeem",
                            "access_mode": "control",
                            "expires_at": "2026-12-17T00:05:00Z",
                        },
                    }
                if method == "DELETE" and path.startswith("/composable/grants/"):
                    return {"success": True, "data": {"grant_id": "grt-leak-1", "revoked": False}}
                raise AssertionError(f"unexpected call: {method} {path}")

            self.client._request = _revoke_fail_req  # type: ignore[method-assign]
            with self.assertRaises(RuntimeError) as ctx_rev:
                self.client.issue_slot_grant("ws-1", "vscode", access_mode="view")
            self.assertIn("grt-leak-1", str(ctx_rev.exception))
            self.assertIn("revoked=False", str(ctx_rev.exception))
        finally:
            self.client._request = orig_req  # type: ignore[method-assign]

        # Instance lifecycle helpers also reject path traversal IDs.
        for bad_inst in ("..", "../x", "sb/1", "sb?a=1"):
            with self.assertRaises(ValueError):
                self.client.inspect_instance(bad_inst)
            with self.assertRaises(ValueError):
                self.client.start_instance(bad_inst)
            with self.assertRaises(ValueError):
                self.client.stop_instance(bad_inst)
            with self.assertRaises(ValueError):
                self.client.remove_instance(bad_inst)
            with self.assertRaises(ValueError):
                self.client.exec_command(bad_inst, "id")

    def test_workspace_snapshot_lifecycle_methods(self):
        calls: list[tuple[str, str, dict | None, dict | None]] = []
        orig_req = self.client._request

        def _fake_snap_req(method, path, body=None, headers=None, **kw):
            calls.append((method, path, body, headers))
            if method == "POST" and path == "/composable/workspaces/ws-1/snapshots":
                return {
                    "success": True,
                    "data": {
                        "snapshot_id": "snap-1",
                        "workspace_id": "ws-1",
                        "workspace_generation": 2,
                        "name": "v1",
                        "sha256": "sha256:abc",
                        "archive_bytes": 1024,
                        "expanded_bytes": 512,
                        "entry_count": 3,
                    },
                }
            if method == "GET" and path in ("/composable/snapshots", "/composable/workspaces/ws-1/snapshots"):
                return {
                    "success": True,
                    "data": [
                        {
                            "snapshot_id": "snap-1",
                            "workspace_id": "ws-1",
                            "workspace_generation": 2,
                            "sha256": "sha256:abc",
                            "archive_bytes": 1024,
                            "expanded_bytes": 512,
                            "entry_count": 3,
                        }
                    ],
                }
            if method == "POST" and path == "/composable/workspaces/ws-2/snapshots/snap-1/restore":
                return {
                    "success": True,
                    "data": {
                        "snapshot_id": "snap-1",
                        "workspace_id": "ws-1",
                        "workspace_generation": 2,
                        "sha256": "sha256:abc",
                        "archive_bytes": 1024,
                        "expanded_bytes": 512,
                        "entry_count": 3,
                    },
                }
            if method == "DELETE" and path == "/composable/snapshots/snap-1":
                return {"success": True, "data": {"snapshot_id": "snap-1", "deleted": True}}
            raise AssertionError(f"unexpected call: {method} {path}")

        self.client._request = _fake_snap_req  # type: ignore[method-assign]
        try:
            snap = self.client.create_snapshot("ws-1", name="v1", expected_generation=2, if_match=2)
            self.assertEqual(snap.snapshot_id, "snap-1")
            self.assertEqual(len(self.client.list_snapshots()), 1)
            self.assertEqual(len(self.client.list_snapshots("ws-1")), 1)
            restored = self.client.restore_snapshot("ws-2", "snap-1", expected_generation=1)
            self.assertEqual(restored.snapshot_id, "snap-1")
            deleted = self.client.delete_snapshot("snap-1")
            self.assertTrue(deleted.deleted)
            with self.assertRaises(ValueError):
                self.client.delete_snapshot("../bad")
        finally:
            self.client._request = orig_req  # type: ignore[method-assign]

    def test_plug_and_play_ensure_workspace_exec_and_auto_attach_grant(self):
        orig_req_hdrs = self.client._request_with_headers
        orig_req = self.client._request
        calls = []

        def _fake_with_headers(method, path, body=None, headers=None, timeout=None, allow_redirects=True):
            calls.append((method, path, body))
            if method == "POST" and path == "/composable/workspaces/ws-1/capabilities/browser/ensure":
                return (
                    {
                        "success": True,
                        "data": {
                            "workspace_id": "ws-1",
                            "workspace_generation": 1,
                            "requested_capability": "browser",
                            "provided_by": "browser",
                            "reused": False,
                            "slot": {
                                "capability": "browser",
                                "slot_id": "slot-b1",
                                "access_mode": "control",
                                "state": "ready",
                                "web_accessible": False,
                                "created_at": "2026-12-18T00:00:00Z",
                            },
                        },
                    },
                    {"etag": '"1"'},
                )
            if method == "POST" and path == "/composable/workspaces/ws-1/exec":
                return (
                    {
                        "success": True,
                        "data": {
                            "workspace_id": "ws-1",
                            "workspace_generation": 1,
                            "capability": "coding",
                            "provided_by": "coding",
                            "slot_id": "slot-c1",
                            "auto_attached": True,
                            "result": {"stdout": "ok\n", "stderr": "", "exit_code": 0},
                        },
                    },
                    {"etag": '"1"'},
                )
            raise AssertionError(f"unexpected call: {method} {path}")

        def _fake_req(method, path, body=None, headers=None, timeout=None, allow_redirects=True):
            calls.append((method, path, body))
            if method == "POST" and path == "/composable/workspaces/ws-1/slots/vscode/grants":
                self.assertEqual(body, {"access_mode": "view", "auto_attach": True})
                return {
                    "success": True,
                    "data": {
                        "grant_id": "grt-auto",
                        "grant_token": "tok-auto",
                        "origin": "http://s.localhost:8085",
                        "redeem_url": "http://s.localhost:8085/_sandbox/redeem",
                        "access_mode": "view",
                        "expires_at": "2026-12-18T01:00:00Z",
                    },
                }
            raise AssertionError(f"unexpected call: {method} {path}")

        self.client._request_with_headers = _fake_with_headers  # type: ignore[method-assign]
        self.client._request = _fake_req  # type: ignore[method-assign]
        try:
            ensured = self.client.ensure_capability("ws-1", "browser", access_mode="control", expected_generation=1)
            self.assertFalse(ensured.reused)
            self.assertEqual(ensured.provided_by, "browser")
            self.assertEqual(ensured.etag, '"1"')

            ex = self.client.exec_in_workspace("ws-1", "echo ok", timeout_seconds=15)
            self.assertTrue(ex.auto_attached)
            self.assertEqual(ex.result.stdout, "ok\n")

            grant = self.client.issue_slot_grant("ws-1", "vscode", access_mode="view", auto_attach=True)
            self.assertEqual(grant.grant_id, "grt-auto")
        finally:
            self.client._request_with_headers = orig_req_hdrs  # type: ignore[method-assign]
            self.client._request = orig_req  # type: ignore[method-assign]

    def test_workspace_code_interpreter_sdk_methods(self):
        orig_req_hdrs = self.client._request_with_headers
        orig_req = self.client._request

        def _fake_hdrs(method, path, body=None, headers=None, timeout=None, allow_redirects=True):
            if method == "POST" and path == "/composable/workspaces/ws-1/code/contexts":
                return (
                    {
                        "success": True,
                        "data": {
                            "context_id": "ctx_ws1",
                            "workspace_id": "ws-1",
                            "workspace_generation": 1,
                            "capability": "coding",
                            "provided_by": "coding",
                            "slot_id": "slot-c1",
                            "auto_attached": True,
                            "language": "python",
                            "runtime_version": "3.15.3",
                        },
                    },
                    {"etag": '"1"'},
                )
            raise AssertionError(f"unexpected call: {method} {path}")

        def _fake_req(method, path, body=None, headers=None, timeout=None, allow_redirects=True):
            if method == "GET" and path == "/composable/workspaces/ws-1/code/contexts":
                return {"success": True, "data": [{"context_id": "ctx_ws1", "workspace_id": "ws-1", "capability": "coding", "provided_by": "coding", "slot_id": "slot-c1", "language": "python"}]}
            if method == "POST" and path == "/composable/workspaces/ws-1/code/contexts/ctx_ws1/execute":
                return {"success": True, "data": {"context_id": "ctx_ws1", "workspace_id": "ws-1", "capability": "coding", "provided_by": "coding", "slot_id": "slot-c1", "execution_count": 1, "result": "42", "stdout": "", "stderr": "", "duration_ms": 2}}
            if method == "POST" and path == "/composable/workspaces/ws-1/code/contexts/ctx_ws1/reset":
                return {"success": True, "data": {"context_id": "ctx_ws1", "workspace_id": "ws-1", "capability": "coding", "provided_by": "coding", "slot_id": "slot-c1", "language": "python", "execution_count": 0}}
            if method == "DELETE" and path == "/composable/workspaces/ws-1/code/contexts/ctx_ws1":
                return {"success": True, "data": {"context_id": "ctx_ws1", "deleted": True}}
            raise AssertionError(f"unexpected call: {method} {path}")

        self.client._request_with_headers = _fake_hdrs  # type: ignore[method-assign]
        self.client._request = _fake_req  # type: ignore[method-assign]
        try:
            ctx_info = self.client.create_workspace_code_context("ws-1", expected_generation=1)
            self.assertEqual(ctx_info.context_id, "ctx_ws1")
            self.assertTrue(ctx_info.auto_attached)
            self.assertEqual(len(self.client.list_workspace_code_contexts("ws-1")), 1)
            res = self.client.execute_workspace_code("ws-1", "ctx_ws1", "40+2", timeout_seconds=10)
            self.assertEqual(res.result, "42")
            reset = self.client.reset_workspace_code_context("ws-1", "ctx_ws1")
            self.assertEqual(reset.execution_count, 0)
            deleted = self.client.delete_workspace_code_context("ws-1", "ctx_ws1")
            self.assertTrue(deleted.deleted)
        finally:
            self.client._request_with_headers = orig_req_hdrs  # type: ignore[method-assign]
            self.client._request = orig_req  # type: ignore[method-assign]

    def test_observation_features_and_capture_slot_frame(self) -> None:
        import http.server
        import socketserver
        import threading

        from sandbox import ComposableCapability, ComposableSlot, SandboxClient, SandboxError

        cap = ComposableCapability.from_dict(
            {
                "id": "desktop",
                "adapter": "desktop",
                "workspace_mount_mode": "rw",
                "web_accessible": False,
                "observation_features": {
                    "frame_capture": True,
                    "frame_formats": ["png", "webp"],
                    "frame_surfaces": ["desktop_display"],
                    "terminal_stream": False,
                    "webrtc": False,
                    "human_control": False,
                    "recording": False,
                },
            }
        )
        self.assertIsNotNone(cap.observation_features)
        assert cap.observation_features is not None
        self.assertTrue(cap.observation_features.frame_capture)
        self.assertEqual(cap.observation_features.frame_formats, ("png", "webp"))
        self.assertFalse(cap.observation_features.webrtc)

        slot = ComposableSlot.from_dict(
            {
                "capability": "desktop",
                "slot_id": "slot-d1",
                "slot_generation": 4,
                "state": "ready",
                "web_accessible": False,
                "created_at": "2026-12-21T10:00:00Z",
            }
        )
        self.assertEqual(slot.slot_generation, 4)

        png_payload = b"\x89PNG\r\n\x1a\nfake-png"
        etag = '"deadbeef"'

        class _FrameHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002, ANN001
                pass

            def do_GET(self):  # noqa: N802
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store, private")
                    self.send_header("X-Sandbox-Generation", "7")
                    self.send_header("X-Sandbox-Slot-Generation", "4")
                    self.send_header("X-Sandbox-Frame-Seq", "2")
                    self.send_header("X-Sandbox-Captured-At", "2026-12-21T10:00:01Z")
                    self.end_headers()
                    return
                if "expected_generation=999" in self.path:
                    self.send_response(409)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"code":"stale_generation","message":"conflict"}')
                    return
                self.send_response(200)
                ct = "image/webp" if "format=webp" in self.path else "image/png"
                self.send_header("Content-Type", ct)
                self.send_header("Cache-Control", "no-store, private")
                self.send_header("ETag", etag)
                self.send_header("X-Sandbox-Generation", "7")
                self.send_header("X-Sandbox-Slot-Generation", "4")
                self.send_header("X-Sandbox-Frame-Seq", "1")
                self.send_header("X-Sandbox-Captured-At", "2026-12-21T10:00:00Z")
                self.send_header("X-Sandbox-Frame-Surface", "desktop_display")
                self.send_header("X-Sandbox-Frame-Width", "1280")
                self.send_header("X-Sandbox-Frame-Height", "720")
                self.end_headers()
                self.wfile.write(png_payload)

        with socketserver.TCPServer(("127.0.0.1", 0), _FrameHandler) as httpd:
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                client = SandboxClient(endpoint=f"http://127.0.0.1:{port}", api_token="tok")
                frame = client.capture_slot_frame(
                    "ws-1",
                    "desktop",
                    expected_generation=7,
                    expected_slot_generation=4,
                    max_width=1280,
                    format="png",
                )
                self.assertEqual(frame.data, png_payload)
                self.assertEqual(frame.content_type, "image/png")
                self.assertEqual(frame.generation, 7)
                self.assertEqual(frame.slot_generation, 4)
                self.assertEqual(frame.frame_seq, 1)
                self.assertEqual(frame.etag, etag)
                self.assertFalse(frame.not_modified)
                self.assertEqual(frame.width, 1280)
                self.assertEqual(frame.height, 720)

                nm = client.capture_slot_frame("ws-1", "desktop", if_none_match=etag)
                self.assertTrue(nm.not_modified)
                self.assertEqual(nm.data, b"")
                self.assertEqual(nm.frame_seq, 2)

                with self.assertRaises(SandboxError) as cm:
                    client.capture_slot_frame("ws-1", "desktop", expected_generation=999)
                self.assertEqual(cm.exception.status, 409)

                with self.assertRaises(ValueError):
                    client.capture_slot_frame("ws-1", "desktop", max_width=4096)
                with self.assertRaises(ValueError):
                    client.capture_slot_frame("ws-1", "desktop", format="gif")
                ok_128 = client.capture_slot_frame("ws-1", "browser", target_id="a" * 128)
                self.assertEqual(ok_128.frame_seq, 1)
                with self.assertRaises(ValueError):
                    client.capture_slot_frame("ws-1", "browser", target_id="a" * 129)
            finally:
                httpd.shutdown()

    def test_composable_live_connections_and_control_leases(self) -> None:
        calls: list[tuple[str, str, Any, Any]] = []
        orig_req = self.client._request

        def fake_req(method: str, path: str, body: Any = None, headers: Any = None, **kwargs: Any) -> Any:
            calls.append((method, path, body, headers))
            if path.endswith("/control-leases") and method == "POST":
                return {
                    "code": 0,
                    "data": {
                        "control_lease_id": "ctl_1",
                        "workspace_id": "ws-1",
                        "workspace_generation": 7,
                        "slot": "coding",
                        "slot_generation": 2,
                        "holder_subject": "alice",
                        "control_fence": 1,
                        "acquired_at": "2026-12-21T12:00:00Z",
                        "expires_at": "2026-12-21T12:00:30Z",
                    },
                }
            if path.endswith("/control-leases/ctl_1/renew") and method == "POST":
                return {
                    "code": 0,
                    "data": {
                        "control_lease_id": "ctl_1",
                        "workspace_id": "ws-1",
                        "workspace_generation": 7,
                        "slot": "coding",
                        "slot_generation": 2,
                        "holder_subject": "alice",
                        "control_fence": 1,
                        "acquired_at": "2026-12-21T12:00:00Z",
                        "expires_at": "2026-12-21T12:01:00Z",
                    },
                }
            if path.endswith("/control-leases/ctl_1") and method == "DELETE":
                return {"code": 0, "data": {"control_lease_id": "ctl_1", "released": True}}
            if path.endswith("/connections") and method == "POST":
                return {
                    "code": 0,
                    "data": {
                        "connection_id": "conn_1",
                        "workspace_id": "ws-1",
                        "workspace_generation": 7,
                        "slot": "coding",
                        "slot_generation": 2,
                        "protocol_profile": "product-terminal.v1",
                        "access_mode": "control",
                        "gateway_uri": "ws://127.0.0.1:8086/live/terminal",
                        "connection_ticket": "t" * 43,
                        "expires_at": "2026-12-21T12:01:00Z",
                        "control_lease_id": "ctl_1",
                        "control_fence": 1,
                        "control_lease_expires_at": "2026-12-21T12:00:30Z",
                    },
                }
            if path.endswith("/connections/conn_1") and method == "DELETE":
                return {"code": 0, "data": {"connection_id": "conn_1", "revoked": True}}
            raise AssertionError(f"unexpected call: {method} {path}")

        self.client._request = fake_req  # type: ignore[method-assign]
        try:
            lease = self.client.acquire_composable_control_lease("ws-1", "coding", expected_generation=7, ttl_seconds=30)
            self.assertEqual(lease.control_lease_id, "ctl_1")
            self.assertEqual(lease.control_fence, 1)

            renewed = self.client.renew_composable_control_lease("ctl_1", ttl_seconds=60)
            self.assertEqual(renewed.expires_at, "2026-12-21T12:01:00Z")

            conn = self.client.issue_composable_connection(
                "ws-1",
                "coding",
                protocol_profile="product-terminal.v1",
                access_mode="control",
                expected_generation=7,
                expires_in_seconds=60,
                control_lease_id="ctl_1",
            )
            self.assertEqual(conn.connection_id, "conn_1")
            self.assertEqual(conn.gateway_uri, "ws://127.0.0.1:8086/live/terminal")
            self.assertEqual(conn.control_fence, 1)

            revoked = self.client.revoke_composable_connection("conn_1")
            self.assertTrue(revoked.revoked)

            released = self.client.release_composable_control_lease("ctl_1")
            self.assertTrue(released.released)

            with self.assertRaises(ValueError):
                self.client.issue_composable_connection("ws-1", "coding", protocol_profile="raw-vnc")
            with self.assertRaises(ValueError):
                self.client.issue_composable_connection("ws-1", "coding", protocol_profile="product-terminal.v1", expires_in_seconds=999)
        finally:
            self.client._request = orig_req  # type: ignore[method-assign]

    def test_list_network_policies(self) -> None:
        from sandbox import ComposableNetworkPolicy

        orig_req = self.client._request

        def fake_req(method: str, path: str, **kwargs):
            self.assertEqual(method, "GET")
            self.assertEqual(path, "/composable/network-policies")
            self.assertIs(kwargs.get("allow_redirects"), False)
            return {
                "code": 0,
                "data": [
                    {
                        "ref": "dev-approved-web",
                        "mode": "allowlist",
                        "allowed_hosts": ["docs.python.org", "api.github.com"],
                        "allowed_ports": [443, 8443],
                        "allow_redirects": False,
                    },
                    {
                        "ref": "public-research",
                        "mode": "public_web",
                        "allowed_hosts": [],
                        "denied_hosts": ["blocked.example.com"],
                        "allowed_ports": [80, 443],
                        "allow_redirects": True,
                    },
                ],
            }

        self.client._request = fake_req  # type: ignore[method-assign]
        try:
            policies = self.client.list_network_policies()
            self.assertEqual(len(policies), 2)
            self.assertIsInstance(policies[0], ComposableNetworkPolicy)
            self.assertEqual(policies[0].ref, "dev-approved-web")
            self.assertEqual(policies[0].mode, "allowlist")
            self.assertEqual(policies[0].allowed_hosts, ("docs.python.org", "api.github.com"))
            self.assertEqual(policies[0].allowed_ports, (443, 8443))
            self.assertFalse(policies[0].allow_redirects)
            self.assertEqual(policies[1].ref, "public-research")
            self.assertEqual(policies[1].mode, "public_web")
            self.assertEqual(policies[1].denied_hosts, ("blocked.example.com",))
            self.assertTrue(policies[1].allow_redirects)
        finally:
            self.client._request = orig_req  # type: ignore[method-assign]

    def test_composable_native_files_archive_and_async_exec_jobs(self) -> None:
        import errno
        import hashlib
        import io
        import tarfile

        from sandbox import ComposableWorkspaceSession

        store: dict[str, bytes] = {}
        gen_state = {"gen": 3}
        jobs: dict[str, dict] = {}
        seen_requests: list[tuple[str, str, dict]] = []

        class _ComposableFilesAndJobsHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict, extra_headers: dict[str, str] | None = None):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _check_gen(self, qs: dict, body_gen=None) -> bool:
                raw_q = qs.get("expected_generation", [None])[0]
                expected = int(raw_q) if raw_q is not None else body_gen
                if expected is not None and int(expected) != gen_state["gen"]:
                    self._send_json(409, {"code": "instance.stale_generation", "message": "stale"})
                    return False
                return True

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                seen_requests.append(("GET", parsed.path, qs))
                if parsed.path == "/composable/workspaces/ws-nat/files":
                    if not self._check_gen(qs):
                        return
                    target = qs.get("path", [""])[0]
                    if target == "/mnt/user-data/workspace":
                        self._send_json(409, {"code": "instance.file_is_directory", "message": "is dir"})
                        return
                    if target not in store:
                        self._send_json(404, {"code": "instance.file_not_found", "message": "missing"})
                        return
                    data = store[target]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("X-Sandbox-File-Size", str(len(data)))
                    self.send_header("X-Sandbox-File-Sha256", hashlib.sha256(data).hexdigest())
                    self.send_header("X-Sandbox-Workspace-Generation", str(gen_state["gen"]))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if parsed.path == "/composable/workspaces/ws-nat/files/archive":
                    if not self._check_gen(qs):
                        return
                    target = qs.get("path", [""])[0]
                    prefix = target.rstrip("/") + "/"
                    buf = io.BytesIO()
                    with tarfile.open(fileobj=buf, mode="w") as tf:
                        for fpath, fbytes in sorted(store.items()):
                            if fpath.startswith(prefix):
                                ti = tarfile.TarInfo(name=fpath[len(prefix) :])
                                ti.size = len(fbytes)
                                tf.addfile(ti, io.BytesIO(fbytes))
                    raw = buf.getvalue()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-tar")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("X-Sandbox-Workspace-Generation", str(gen_state["gen"]))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if parsed.path == "/composable/workspaces/ws-nat/exec/jobs":
                    call_id = qs.get("client_call_id", [None])[0]
                    items = [j for j in jobs.values() if call_id is None or j.get("client_call_id") == call_id]
                    self._send_json(200, {"success": True, "data": items})
                    return
                if parsed.path == "/composable/workspaces/ws-nat/exec/jobs/job-c1/stream":
                    sse = (
                        "id: 1\nevent: chunk\ndata: {\"seq\":1,\"stream\":\"stdout\",\"data\":\"hi composable\\n\"}\n\n"
                        "id: 1\nevent: done\ndata: {\"job_id\":\"job-c1\",\"workspace_id\":\"ws-nat\",\"workspace_generation\":3,\"capability\":\"coding-dev\",\"state\":\"exited\",\"exit_code\":0,\"next_seq\":1}\n\n"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return
                if parsed.path == "/composable/workspaces/ws-nat/exec/jobs/job-c1":
                    self._send_json(200, {"success": True, "data": jobs["job-c1"]})
                    return
                self._send_json(404, {"error": "not found"})

            def do_PUT(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                seen_requests.append(("PUT", parsed.path, qs))
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length else b""
                if not self._check_gen(qs):
                    return
                if parsed.path == "/composable/workspaces/ws-nat/files":
                    target = qs.get("path", [""])[0]
                    store[target] = raw
                    self._send_json(
                        200,
                        {
                            "success": True,
                            "data": {
                                "path": target,
                                "size_bytes": len(raw),
                                "sha256": hashlib.sha256(raw).hexdigest(),
                                "appended": qs.get("append", ["false"])[0] == "true",
                                "workspace_generation": gen_state["gen"],
                            },
                        },
                    )
                    return
                if parsed.path == "/composable/workspaces/ws-nat/files/archive":
                    dest = qs.get("dest", [""])[0]
                    replace_list = [r for r in qs.get("replace", [""])[0].split(",") if r]
                    files_ext = 0
                    bytes_ext = 0
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
                        for member in tf.getmembers():
                            if member.isreg():
                                ef = tf.extractfile(member)
                                assert ef is not None
                                data = ef.read()
                                store[f"{dest.rstrip('/')}/{member.name.lstrip('./')}"] = data
                                files_ext += 1
                                bytes_ext += len(data)
                    self._send_json(
                        200,
                        {
                            "success": True,
                            "data": {
                                "dest": dest,
                                "files_extracted": files_ext,
                                "bytes_extracted": bytes_ext,
                                "replaced": replace_list,
                                "workspace_generation": gen_state["gen"],
                            },
                        },
                    )
                    return
                self._send_json(404, {"error": "not found"})

            def do_DELETE(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                seen_requests.append(("DELETE", parsed.path, qs))
                if not self._check_gen(qs):
                    return
                if parsed.path == "/composable/workspaces/ws-nat/files":
                    target = qs.get("path", [""])[0]
                    existed = target in store
                    store.pop(target, None)
                    self._send_json(
                        200,
                        {
                            "success": True,
                            "data": {
                                "path": target,
                                "deleted": existed,
                                "workspace_generation": gen_state["gen"],
                            },
                        },
                    )
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self):
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                seen_requests.append(("POST", parsed.path, body))
                if parsed.path == "/composable/workspaces/ws-nat/exec/jobs":
                    if not self._check_gen({}, body.get("expected_generation")):
                        return
                    snap = {
                        "job_id": "job-c1",
                        "workspace_id": "ws-nat",
                        "workspace_generation": gen_state["gen"],
                        "capability": body.get("capability", "coding-dev"),
                        "provided_by": body.get("capability", "coding-dev"),
                        "slot_id": "slot-1",
                        "state": "running",
                        "client_call_id": body.get("client_call_id", ""),
                    }
                    jobs["job-c1"] = snap
                    self._send_json(200, {"success": True, "data": snap})
                    return
                if parsed.path == "/composable/workspaces/ws-nat/exec/jobs/job-c1/cancel":
                    jobs["job-c1"]["state"] = "cancelled"
                    self._send_json(200, {"success": True, "data": jobs["job-c1"]})
                    return
                self._send_json(404, {"error": "not found"})

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ComposableFilesAndJobsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = SandboxClient(endpoint=f"http://127.0.0.1:{srv.server_address[1]}", timeout=5.0)
            sess = ComposableWorkspaceSession(
                "ws-nat", client, default_capability="coding-dev", generation=3, fence_exec=True
            )

            sess.write_file("/mnt/user-data/workspace/app.py", "print(1)\n")
            self.assertEqual(sess.read_file("/mnt/user-data/workspace/app.py"), "print(1)\n")
            self.assertTrue(sess.delete_file("/mnt/user-data/workspace/app.py"))
            with self.assertRaises(FileNotFoundError):
                sess.download_file("/mnt/user-data/workspace/app.py")
            with self.assertRaises(IsADirectoryError):
                sess._read_bytes_unchecked("/mnt/user-data/workspace", max_bytes=1024)

            # Archive upload/download with capability & expected_generation
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w") as tf:
                ti = tarfile.TarInfo(name="workspace/a.txt")
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"ok"))
            up = sess.upload_archive("/mnt/user-data", tar_buf.getvalue())
            self.assertEqual(up.files_extracted, 1)
            self.assertEqual(up.workspace_generation, 3)
            dl = sess.download_archive("/mnt/user-data/workspace", max_bytes=1024, max_files=10)
            self.assertEqual(dl.workspace_generation, 3)
            with tarfile.open(fileobj=io.BytesIO(dl.data), mode="r:") as tf:
                self.assertEqual([m.name for m in tf.getmembers()], ["a.txt"])

            # Composable async exec jobs: start, list, get, stream, cancel
            started = sess.start_exec_job("echo hi", client_call_id="call-1", timeout_seconds=30)
            self.assertEqual(started.job_id, "job-c1")
            self.assertEqual(started.workspace_generation, 3)
            self.assertEqual(started.capability, "coding-dev")
            listed = sess.list_exec_jobs(client_call_id="call-1")
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].job_id, "job-c1")
            events = list(sess.stream_exec_job("job-c1"))
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0].event, "chunk")
            self.assertEqual(events[0].data.data, "hi composable\n")  # type: ignore[union-attr]
            self.assertEqual(events[1].event, "done")
            self.assertEqual(events[1].data.exit_code, 0)  # type: ignore[union-attr]
            polled = sess.get_exec_job("job-c1", after_seq=1)
            self.assertEqual(polled.job_id, "job-c1")
            cancelled = sess.cancel_exec_job("job-c1")
            self.assertEqual(cancelled.state, "cancelled")

            # Stale generation conflict propagates (NEVER silently falls back!)
            gen_state["gen"] = 4
            with self.assertRaises(SandboxError) as stale_ctx:
                sess.write_file("/mnt/user-data/workspace/stale.txt", "no")
            self.assertEqual(stale_ctx.exception.status, 409)
            self.assertEqual(stale_ctx.exception.code, "instance.stale_generation")
            self.assertNotEqual(stale_ctx.exception.status, errno.ENOENT)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()

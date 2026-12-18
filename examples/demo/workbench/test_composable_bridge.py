import http.server
import json
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

WORKBENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = WORKBENCH_DIR.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))
sys.path.insert(0, str(WORKBENCH_DIR))

from missions import SessionRevokedError  # noqa: E402
from server import ComposableBridge, WorkbenchController, make_handler  # noqa: E402


class _FakeComposableServer(http.server.BaseHTTPRequestHandler):
    token = "wb-composable-token"
    workspaces: dict[str, dict] = {}
    grants: dict[str, dict] = {}
    generation_seq = 0
    seen_if_match: list[str | None] = []
    grant_entered_event: threading.Event | None = None
    grant_release_event: threading.Event | None = None
    revoke_failures: dict[str, tuple[int, dict]] = {}
    revoke_sleep: dict[str, float] = {}
    revoked_calls: list[str] = []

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
                        "access_mode": "control",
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
                "access_mode": body.get("access_mode") or "control",
                "web_accessible": body["capability"] == "vscode",
                "created_at": "2026-12-17T00:00:01Z",
            }
            ws["slots"].append(slot)
            self._send(200, {"code": "ok", "success": True, "data": slot})
            return

        if len(parts) == 6 and parts[:2] == ["composable", "workspaces"] and parts[5] == "grants":
            if self.grant_entered_event is not None:
                self.grant_entered_event.set()
            if self.grant_release_event is not None:
                self.grant_release_event.wait(timeout=5.0)
            gid = f"grt-{len(self.grants) + 1}"
            grant = {
                "grant_id": gid,
                "grant_token": f"secret-once-{gid}",
                "origin": "http://vscode-slot.localhost:8085",
                "redeem_url": "http://vscode-slot.localhost:8085/_sandbox/redeem",
                "access_mode": body.get("access_mode") or "control",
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
            self.revoked_calls.append(gid)
            if gid in self.revoke_sleep:
                time.sleep(self.revoke_sleep[gid])
            if gid in self.revoke_failures:
                code, payload = self.revoke_failures[gid]
                self._send(code, payload)
                return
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
        _FakeComposableServer.grant_entered_event = None
        _FakeComposableServer.grant_release_event = None
        _FakeComposableServer.revoke_failures.clear()
        _FakeComposableServer.revoke_sleep.clear()
        _FakeComposableServer.revoked_calls.clear()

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
        # Token without explicit endpoint MUST NOT enable live mode (never send token to default runtime).
        token_only = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            api_token="secret-should-not-activate",
        )
        self.assertFalse(token_only.live_enabled)
        self.assertEqual(token_only.snapshot()["mode"], "workbench-local")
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
        report = bridge.revoke_all_grants()
        self.assertEqual(report["revoked"], ["grt-1"])
        self.assertEqual(report["failed"], [])
        self.assertFalse(report["partial_failure"])
        self.assertEqual(bridge.snapshot()["active_grants"], [])

        # Detach vscode sends If-Match '"1"' + expected_generation=1.
        detached = bridge.detach("vscode")
        self.assertTrue(detached["ok"])
        self.assertEqual(_FakeComposableServer.seen_if_match[-1], '"1"')

    def test_in_flight_grant_issue_compensates_on_concurrent_global_revoke(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-race",
        )
        bridge.attach("vscode")

        entered = threading.Event()
        release = threading.Event()
        _FakeComposableServer.grant_entered_event = entered
        _FakeComposableServer.grant_release_event = release

        result_holder: dict[str, object] = {}

        def _issue_worker():
            try:
                result_holder["grant"] = bridge.issue_grant("vscode")
            except Exception as exc:  # noqa: BLE001
                result_holder["error"] = exc

        t = threading.Thread(target=_issue_worker)
        t.start()
        self.assertTrue(entered.wait(timeout=3.0), "grant issuance did not enter server")

        # Global revoke happens while grant issuance is still in flight; revoke_all_grants
        # waits for in-flight issuance to finish compensating revocation before returning.
        revoke_holder: dict[str, object] = {}

        def _revoke_worker():
            revoke_holder["report"] = bridge.revoke_all_grants(timeout_seconds=3.0)

        rt = threading.Thread(target=_revoke_worker)
        rt.start()
        time.sleep(0.05)
        release.set()
        t.join(timeout=5.0)
        rt.join(timeout=5.0)

        # In-flight issuance MUST raise SessionRevokedError, NEVER return token, and compensate-revoke grt-1.
        self.assertNotIn("grant", result_holder)
        self.assertIsInstance(result_holder.get("error"), SessionRevokedError)
        self.assertIn("grt-1", _FakeComposableServer.revoked_calls)
        self.assertFalse(revoke_holder["report"]["partial_failure"])  # type: ignore[index]
        self.assertEqual(bridge.snapshot()["active_grants"], [])
        bridge.close()

    def test_in_flight_compensating_revoke_failure_surfaces_partial_failure(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-race-fail",
        )
        bridge.attach("vscode")

        entered = threading.Event()
        release = threading.Event()
        _FakeComposableServer.grant_entered_event = entered
        _FakeComposableServer.grant_release_event = release
        _FakeComposableServer.revoke_failures["grt-1"] = (503, {"code": "gateway_unavailable", "message": "down"})

        issue_holder: dict[str, object] = {}

        def _issue():
            try:
                issue_holder["grant"] = bridge.issue_grant("vscode")
            except Exception as exc:  # noqa: BLE001
                issue_holder["error"] = exc

        it = threading.Thread(target=_issue)
        it.start()
        self.assertTrue(entered.wait(timeout=3.0))

        revoke_holder: dict[str, object] = {}

        def _revoke():
            revoke_holder["report"] = bridge.revoke_all_grants(timeout_seconds=3.0)

        rt = threading.Thread(target=_revoke)
        rt.start()
        time.sleep(0.05)
        release.set()
        it.join(timeout=5.0)
        rt.join(timeout=5.0)

        self.assertIsInstance(issue_holder.get("error"), SessionRevokedError)
        report = revoke_holder["report"]
        self.assertTrue(report["partial_failure"])  # type: ignore[index]
        self.assertEqual([f["grant_id"] for f in report["failed"]], ["grt-1"])  # type: ignore[index]
        self.assertEqual([g["grant_id"] for g in bridge.snapshot()["active_grants"]], ["grt-1"])
        bridge.close()

    def test_live_snapshot_outage_preserves_active_grants_and_no_fake_ready_slots(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-outage",
        )
        bridge.attach("vscode")
        g = bridge.issue_grant("vscode")

        # Simulate remote API outage on list_capabilities().
        orig_list = bridge._client.list_capabilities  # type: ignore[union-attr]
        bridge._client.list_capabilities = lambda: (_ for _ in ()).throw(RuntimeError("connection refused"))  # type: ignore[union-attr,method-assign]
        try:
            snap = bridge.snapshot()
            self.assertEqual(snap["slots"], [])
            self.assertEqual(snap["ready_count"], 0)
            self.assertEqual(snap["total_count"], 0)
            self.assertIn("connection refused", snap["error"])
            self.assertEqual([item["grant_id"] for item in snap["active_grants"]], [g["grant_id"]])
        finally:
            bridge._client.list_capabilities = orig_list  # type: ignore[union-attr,method-assign]
            bridge.close()

    def test_concurrent_start_mission_cannot_overwrite_revoked_state(self):
        ctrl = WorkbenchController.__new__(WorkbenchController)
        ctrl._lock = threading.RLock()
        ctrl.control_mode = "AGENT"
        ctrl.control_banner = "ready"
        ctrl.lease_id = "lease-initial"
        ctrl.active_mission_id = "old"
        ctrl.mission_status = "running"
        ctrl.mission_error = ""
        ctrl.mission_steps = []
        ctrl.interactive_gate = True
        ctrl.audit_log = []
        ctrl.composable = ComposableBridge(shared_volume="vol-1", coding_instance_id="sb-1")

        # Simulate an existing mission thread that exits slightly after cancel so revoke lands during join.
        draining = threading.Event()
        finish_old = threading.Event()
        ctrl._cancel_event = threading.Event()

        def _old_worker():
            ctrl._cancel_event.wait(timeout=3.0)
            draining.set()
            finish_old.wait(timeout=3.0)

        old_thread = threading.Thread(target=_old_worker)
        old_thread.start()
        ctrl._worker_thread = old_thread

        start_holder: dict[str, object] = {}

        def _start_new():
            try:
                start_holder["res"] = ctrl.start_mission("new-mission")
            except Exception as exc:  # noqa: BLE001
                start_holder["error"] = exc

        st = threading.Thread(target=_start_new)
        st.start()
        self.assertTrue(draining.wait(timeout=3.0))

        # Revoke occurs while start_mission is waiting for old_thread.join()!
        ctrl.set_control_mode("REVOKED")
        finish_old.set()
        st.join(timeout=5.0)
        old_thread.join(timeout=5.0)

        self.assertNotIn("res", start_holder)
        self.assertIsInstance(start_holder.get("error"), SessionRevokedError)
        self.assertEqual(ctrl.control_mode, "REVOKED")
        self.assertTrue(ctrl.composable._revoked)

    def test_global_revoke_surfaces_partial_failures_and_preserves_unrevoked_grants(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-partial",
        )
        bridge.attach("vscode")
        g1 = bridge.issue_grant("vscode")["grant_id"]
        g2 = bridge.issue_grant("vscode")["grant_id"]
        g3 = bridge.issue_grant("vscode")["grant_id"]

        # g1 succeeds, g2 fails with 503, g3 returns explicit revoked=false.
        _FakeComposableServer.revoke_failures[g2] = (503, {"code": "gateway_unavailable", "message": "down"})
        _FakeComposableServer.revoke_failures[g3] = (200, {"code": "ok", "success": True, "data": {"grant_id": g3, "revoked": False}})

        report = bridge.revoke_all_grants(timeout_seconds=2.0)
        self.assertTrue(report["partial_failure"])
        self.assertEqual(report["revoked"], [g1])
        failed_ids = [item["grant_id"] for item in report["failed"]]
        self.assertEqual(failed_ids, sorted([g2, g3]))
        remaining = sorted(g["grant_id"] for g in bridge.snapshot()["active_grants"])
        self.assertEqual(remaining, sorted([g2, g3]))

    def test_non_ready_slot_state_is_not_reported_as_ready(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-creating",
        )
        bridge.attach("vscode")
        for s in _FakeComposableServer.workspaces["ws-creating"]["slots"]:
            if s["capability"] == "vscode":
                s["state"] = "creating"

        snap = bridge.snapshot()
        by_cap = {s["capability"]: s for s in snap["slots"]}
        self.assertEqual(by_cap["vscode"]["state"], "creating")
        self.assertFalse(by_cap["vscode"]["active"])
        self.assertTrue(by_cap["vscode"]["attached"])
        self.assertFalse(by_cap["vscode"]["can_grant"])
        self.assertEqual(snap["ready_count"], 1)  # only coding is ready
        self.assertEqual(snap["attached_count"], 2)

    def test_workbench_http_csrf_sandbox_headers_and_revoked_takeover_block(self):
        # Construct a lightweight controller stub around make_handler to test HTTP boundary directly.
        ctrl = WorkbenchController.__new__(WorkbenchController)
        ctrl._lock = threading.RLock()
        ctrl.control_mode = "AGENT"
        ctrl.control_banner = "ready"
        ctrl.lease_id = "lease-1"
        ctrl.mission_status = "idle"
        ctrl.mission_error = ""
        ctrl._cancel_event = None
        ctrl.audit_log = []
        ctrl.workbench_token = "wb-secret-token-123"
        ctrl.composable = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-http",
        )
        ctrl.composable.attach("vscode")
        ctrl.read_file_bytes = lambda _rel: (b"<script>fetch('/api/slots/grant')</script>", "text/html; charset=utf-8")  # type: ignore[method-assign]

        wb_httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ctrl))
        wb_port = wb_httpd.server_address[1]
        wb_thread = threading.Thread(target=wb_httpd.serve_forever, daemon=True)
        wb_thread.start()
        try:
            # 1. /api/files/raw MUST sandbox untrusted HTML artifacts into an opaque origin.
            with urllib.request.urlopen(f"http://127.0.0.1:{wb_port}/api/files/raw?path=outputs/report.html") as resp:
                self.assertEqual(resp.headers.get("Content-Security-Policy"), "sandbox allow-scripts")
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")

            # 2. ALL POST routes (/api/slots/grant, /api/coding/exec, etc.) reject missing token,
            #    cross-site/null/foreign origins (403), and non-JSON Content-Type (415).
            for endpoint, payload in (
                ("/api/slots/grant", b'{"capability":"vscode"}'),
                ("/api/coding/exec", b'{"command":"id"}'),
            ):
                for hdrs, expected_code in (
                    ({"Content-Type": "application/json"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Origin": "null"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Origin": "http://evil.example:9999"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Origin": f"http://127.0.0.1:{wb_port}/"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Origin": f"http://127.0.0.1:{wb_port}?"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Origin": f"http://127.0.0.1:{wb_port}#"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Origin": f"http://127.0.0.1:{wb_port}/;"}, 403),
                    ({"Content-Type": "application/json", "X-Workbench-Token": ctrl.workbench_token, "Sec-Fetch-Site": "cross-site"}, 403),
                    ({"Content-Type": "text/plain", "X-Workbench-Token": ctrl.workbench_token}, 415),
                    ({"Content-Type": "application/json-evil", "X-Workbench-Token": ctrl.workbench_token}, 415),
                ):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{wb_port}{endpoint}",
                        data=payload,
                        headers=hdrs,
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req)
                    self.assertEqual(ctx.exception.code, expected_code)
                    ctx.exception.close()

            # 2b. DNS-rebinding Host header attacks MUST fail closed with 403 FORBIDDEN_HOST on BOTH GET and POST.
            for bad_host in (f"evil.rebind.example:{wb_port}", "127.0.0.1:9999", "localhost"):
                req_get_bad = urllib.request.Request(
                    f"http://127.0.0.1:{wb_port}/",
                    headers={"Host": bad_host},
                    method="GET",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_get:
                    urllib.request.urlopen(req_get_bad)
                self.assertEqual(ctx_get.exception.code, 403)
                self.assertNotIn(ctrl.workbench_token, ctx_get.exception.read().decode("utf-8"))
                ctx_get.exception.close()

                req_post_bad = urllib.request.Request(
                    f"http://127.0.0.1:{wb_port}/api/slots/grant",
                    data=b'{"capability":"vscode"}',
                    headers={
                        "Host": bad_host,
                        "Origin": f"http://{bad_host}",
                        "Content-Type": "application/json",
                        "X-Workbench-Token": ctrl.workbench_token,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_post:
                    urllib.request.urlopen(req_post_bad)
                self.assertEqual(ctx_post.exception.code, 403)
                ctx_post.exception.close()

            # 3. Valid X-Workbench-Token + matching Origin + JSON charset parameter succeeds.
            valid_hdrs = {
                "Content-Type": "application/json; charset=utf-8",
                "Origin": f"http://127.0.0.1:{wb_port}",
                "X-Workbench-Token": ctrl.workbench_token,
            }
            req_grant = urllib.request.Request(
                f"http://127.0.0.1:{wb_port}/api/slots/grant",
                data=b'{"capability":"vscode"}',
                headers=valid_hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req_grant) as resp:
                self.assertEqual(resp.status, 200)

            req_rev = urllib.request.Request(
                f"http://127.0.0.1:{wb_port}/api/control/revoke",
                data=b"{}",
                headers=valid_hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req_rev) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(body["ok"])
                self.assertEqual(body["mode"], "REVOKED")

            # REVOKED -> takeover MUST return 403 SESSION_REVOKED.
            req_takeover = urllib.request.Request(
                f"http://127.0.0.1:{wb_port}/api/control/takeover",
                data=b"{}",
                headers=valid_hdrs,
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_to:
                urllib.request.urlopen(req_takeover)
            self.assertEqual(ctx_to.exception.code, 403)
            ctx_to.exception.close()

            # Explicit reset restores AGENT and allows fresh grants again.
            req_reset = urllib.request.Request(
                f"http://127.0.0.1:{wb_port}/api/control/reset",
                data=b"{}",
                headers=valid_hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req_reset) as resp:
                self.assertEqual(resp.status, 200)
            with urllib.request.urlopen(req_grant) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            wb_httpd.shutdown()
            wb_httpd.server_close()

    def test_stale_lease_revocation_never_revokes_grants_from_newer_lease(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-lease-iso",
        )
        bridge.attach("vscode")
        old_grant = bridge.issue_grant("vscode")["grant_id"]
        revoked_ver = bridge.mark_revoked()
        # Operator resets lease and issues a brand-new grant BEFORE the old revoke finishes!
        bridge.reset_lease()
        new_grant = bridge.issue_grant("vscode")["grant_id"]

        report = bridge.revoke_all_grants(mark_revoked=False, max_lease_version=revoked_ver)
        self.assertFalse(report["partial_failure"])
        self.assertEqual(report["revoked"], [old_grant])
        self.assertNotIn(new_grant, report["revoked"])
        self.assertEqual([g["grant_id"] for g in bridge.snapshot()["active_grants"]], [new_grant])
        bridge.close()

    def test_view_mode_attach_and_grant_enforces_honest_modes(self):
        bridge = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-view-honest",
        )
        # M6: Attaching base 'coding' with explicit access_mode="view" before
        # workspace creation MUST fail closed instead of fabricating a view result,
        # while explicit access_mode="control" succeeds cleanly on initial creation.
        with self.assertRaises(ValueError):
            bridge.attach("coding", access_mode="view")
        coding_res = bridge.attach("coding", access_mode="control")
        self.assertTrue(coding_res["ok"])
        self.assertEqual(coding_res["access_mode"], "control")

        # Attaching 'vscode' with access_mode="view" attaches vscode in view mode
        # and reports server-confirmed access_mode.
        res = bridge.attach("vscode", access_mode="view")
        self.assertTrue(res["ok"])
        self.assertEqual(res["access_mode"], "view")

        grant = bridge.issue_grant("vscode", access_mode="view")
        self.assertEqual(grant["access_mode"], "view")

        # Invalid access_mode MUST fail BEFORE creating any workspace on the server.
        bridge_fresh = ComposableBridge(
            shared_volume="sandbox-wb-vol-1",
            coding_instance_id="sb-coding-1",
            composable_endpoint=f"http://127.0.0.1:{self.port}",
            api_token=_FakeComposableServer.token,
            workspace_id="ws-never-created",
        )
        with self.assertRaises(ValueError):
            bridge_fresh.attach("vscode", access_mode="admin")
        self.assertNotIn("ws-never-created", _FakeComposableServer.workspaces)
        bridge_fresh.close()
        bridge.close()

    def test_revoked_coding_exec_and_files_raw_blocked_and_bad_json_rejected(self):
        ctrl = WorkbenchController.__new__(WorkbenchController)
        ctrl._lock = threading.RLock()
        ctrl.control_mode = "REVOKED"
        ctrl.control_banner = "revoked"
        ctrl.lease_id = "lease-1"
        ctrl.mission_status = "idle"
        ctrl.mission_error = ""
        ctrl._cancel_event = None
        ctrl.audit_log = []
        ctrl.workbench_token = "wb-secret-token-456"
        ctrl.composable = ComposableBridge(shared_volume="sandbox-wb-vol-1", coding_instance_id="sb-coding-1")
        ctrl.read_file_bytes = lambda _rel: (b"secret", "text/plain")  # type: ignore[method-assign]

        wb_httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ctrl))
        wb_port = wb_httpd.server_address[1]
        wb_thread = threading.Thread(target=wb_httpd.serve_forever, daemon=True)
        wb_thread.start()
        try:
            valid_hdrs = {
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{wb_port}",
                "X-Workbench-Token": ctrl.workbench_token,
            }
            # 1. /api/coding/exec MUST return 403 SESSION_REVOKED when revoked.
            req_exec = urllib.request.Request(
                f"http://127.0.0.1:{wb_port}/api/coding/exec",
                data=b'{"command":"id"}',
                headers=valid_hdrs,
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_exec:
                urllib.request.urlopen(req_exec)
            self.assertEqual(ctx_exec.exception.code, 403)
            ctx_exec.exception.close()

            # 2. /api/files/raw MUST return 403 SESSION_REVOKED when revoked.
            with self.assertRaises(urllib.error.HTTPError) as ctx_raw:
                urllib.request.urlopen(f"http://127.0.0.1:{wb_port}/api/files/raw?path=outputs/report.txt")
            self.assertEqual(ctx_raw.exception.code, 403)
            ctx_raw.exception.close()

            # 3. Non-object JSON body MUST return 400.
            req_arr = urllib.request.Request(
                f"http://127.0.0.1:{wb_port}/api/coding/exec",
                data=b'["not-an-object"]',
                headers=valid_hdrs,
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_arr:
                urllib.request.urlopen(req_arr)
            self.assertEqual(ctx_arr.exception.code, 400)
            ctx_arr.exception.close()
        finally:
            wb_httpd.shutdown()
            wb_httpd.server_close()

    def test_pty_server_token_file_revocation_and_rotation(self):
        import os
        import tempfile
        import pty_server  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmpdir:
            tok_path = os.path.join(tmpdir, "pty-token")
            old_env_tok = os.environ.get("PTY_TOKEN")
            old_env_file = os.environ.get("PTY_TOKEN_FILE")
            try:
                os.environ["PTY_TOKEN"] = "init-secret"
                os.environ["PTY_TOKEN_FILE"] = tok_path
                with open(tok_path, "w", encoding="utf-8") as fh:
                    fh.write("init-secret")
                self.assertEqual(pty_server._current_expected_token(), ("init-secret", True))

                # Removing token file revokes PTY even though PTY_TOKEN env remains set.
                os.remove(tok_path)
                self.assertEqual(pty_server._current_expected_token(), ("", True))

                # Writing rotated token activates the new secret immediately.
                with open(tok_path, "w", encoding="utf-8") as fh:
                    fh.write("rotated-secret")
                self.assertEqual(pty_server._current_expected_token(), ("rotated-secret", True))
            finally:
                if old_env_tok is None:
                    os.environ.pop("PTY_TOKEN", None)
                else:
                    os.environ["PTY_TOKEN"] = old_env_tok
                if old_env_file is None:
                    os.environ.pop("PTY_TOKEN_FILE", None)
                else:
                    os.environ["PTY_TOKEN_FILE"] = old_env_file


if __name__ == "__main__":
    unittest.main()

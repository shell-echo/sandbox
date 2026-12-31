import base64
import errno
import http.server
import json
import os
import posixpath
import re
import threading
import unittest

from sandbox import ExecResult, SandboxManager, normalize_workspace_path


class _MockHandler(http.server.BaseHTTPRequestHandler):
    instances: dict[str, dict] = {}
    exec_requests: list[dict] = []
    files: dict[str, bytes] = {}
    fail_on_write_chunk: int | None = None
    write_chunk_count: int = 0
    simulate_empty_read_for: set[str] = set()
    simulate_oversized_read_for: dict[str, bytes] = {}

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _simulate_exec(self, command: str) -> dict:
        # Simulate empty atomic write: mkdir -p -- ... && : > <tmp> && mv -f -- <tmp> <target>
        empty_mv = re.search(r": > '?([^'\s]+)'? && mv -f -- '?([^'\s]+)'? '?([^'\s]+)'?$", command)
        if empty_mv:
            self.files[empty_mv.group(3)] = b""
            return {"stdout": "", "stderr": "", "exit_code": 0}

        # Simulate atomic verify + rename: test "$(wc -c < <tmp>)" -eq <N> && mv -f -- <tmp> <target>
        commit_mv = re.search(
            r'test "\$\(wc -c < \'?([^\'\s]+)\'?\)" -eq (\d+) && mv -f -- \'?([^\'\s]+)\'? \'?([^\'\s]+)\'?$',
            command,
        )
        if commit_mv:
            tmp_path = commit_mv.group(1)
            expected_len = int(commit_mv.group(2))
            target_path = commit_mv.group(4)
            data = self.files.get(tmp_path)
            if data is None or len(data) != expected_len:
                return {"stdout": "", "stderr": "size mismatch", "exit_code": 1}
            self.files[target_path] = self.files.pop(tmp_path)
            return {"stdout": "", "stderr": "", "exit_code": 0}

        # Simulate temp file cleanup: rm -f -- <tmp>
        rm_match = re.search(r"^rm -f -- '?([^'\s]+)'?$", command)
        if rm_match:
            self.files.pop(rm_match.group(1), None)
            return {"stdout": "", "stderr": "", "exit_code": 0}

        # Simulate chunked base64 write: printf %s '<b64>' | base64 -d >|>> '<path>'
        write_match = re.search(r"printf %s '?([A-Za-z0-9+/=]+)'? \| base64 -d (>>|>) '?([^'\s]+)'?$", command)
        if write_match:
            _MockHandler.write_chunk_count += 1
            if _MockHandler.fail_on_write_chunk is not None and _MockHandler.write_chunk_count == _MockHandler.fail_on_write_chunk:
                return {"stdout": "", "stderr": "disk full", "exit_code": 1}
            chunk = base64.b64decode(write_match.group(1).encode("ascii"))
            op = write_match.group(2)
            path = write_match.group(3)
            if op == ">>":
                self.files[path] = self.files.get(path, b"") + chunk
            else:
                self.files[path] = chunk
            return {"stdout": "", "stderr": "", "exit_code": 0}

        # Simulate stat probe: wc -c < '<path>'
        if "echo MISSING" in command and "wc -c <" in command:
            path_match = re.search(r"wc -c < '?([^'\s]+)'?$", command)
            assert path_match is not None
            path = path_match.group(1)
            if path not in self.files:
                return {"stdout": "MISSING\n", "stderr": "", "exit_code": 0}
            return {"stdout": f"{len(self.files[path])}\n", "stderr": "", "exit_code": 0}

        # Simulate chunked dd | base64 read
        dd_match = re.search(r"dd if='?([^'\s]+)'? bs=4096 skip=(\d+) count=(\d+)", command)
        if dd_match:
            path = dd_match.group(1)
            if path in self.simulate_empty_read_for:
                return {"stdout": "", "stderr": "", "exit_code": 0}
            if path in self.simulate_oversized_read_for:
                return {"stdout": base64.b64encode(self.simulate_oversized_read_for[path]).decode("ascii"), "stderr": "", "exit_code": 0}
            skip = int(dd_match.group(2)) * 4096
            count = int(dd_match.group(3)) * 4096
            data = self.files[path][skip : skip + count]
            encoded = base64.b64encode(data).decode("ascii")
            return {"stdout": encoded, "stderr": "", "exit_code": 0}

        return {"stdout": "ok\n", "stderr": "", "exit_code": 0}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/instances":
            sid = f"sb-{len(self.instances) + 1}"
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
            self.exec_requests.append(body)
            result = self._simulate_exec(body.get("command", ""))
            self._send(200, {"success": True, "data": result})
            return
        self._send(404, {"error": "not found"})

    def do_GET(self):
        if self.path.startswith("/instances/"):
            sid = self.path.split("/", 2)[2]
            if sid in self.instances:
                self._send(200, {"success": True, "data": {"id": sid}})
                return
        self._send(404, {"error": "not found"})

    def do_PUT(self):
        # Legacy server without /files endpoints: drain request body before
        # replying 404 so large (>socket buffer) PUTs receive a clean HTTP 404
        # rather than racing with TCP RST/BrokenPipeError under load.
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(length)
        self._send(404, {"error": "not found"})

    def do_DELETE(self):
        if self.path.startswith("/instances/"):
            sid = self.path.split("/", 2)[2]
            self.instances.pop(sid, None)
            self._send(200, {"success": True})
            return
        self._send(404, {"error": "not found"})


class TestPythonSDK(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _MockHandler.instances.clear()
        _MockHandler.exec_requests.clear()
        _MockHandler.files.clear()
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        _MockHandler.exec_requests.clear()
        _MockHandler.files.clear()
        _MockHandler.fail_on_write_chunk = None
        _MockHandler.write_chunk_count = 0
        _MockHandler.simulate_empty_read_for.clear()
        _MockHandler.simulate_oversized_read_for.clear()

    def test_workspace_path_confinement(self):
        self.assertEqual(
            normalize_workspace_path("/mnt/user-data/workspace/app.py"),
            "/mnt/user-data/workspace/app.py",
        )
        with self.assertRaises(ValueError):
            normalize_workspace_path("/mnt/user-data/workspace/../../etc/passwd")
        with self.assertRaises(ValueError):
            normalize_workspace_path("/etc/shadow")

    def test_acquire_reuse_exec_with_env_and_release(self):
        manager = SandboxManager(endpoint=f"http://127.0.0.1:{self.port}", api_token="tok")
        sid1 = manager.acquire(session_key="session-abc")
        sid2 = manager.acquire(session_key="session-abc")
        self.assertEqual(sid1, sid2)

        session = manager.get(sid1)
        self.assertIsNotNone(session)
        assert session is not None
        res = session.exec_raw(
            "echo hi",
            cwd="/mnt/user-data/workspace",
            env={"APP_ENV": "test"},
            timeout_seconds=45,
        )
        self.assertEqual(res, ExecResult(stdout="ok\n", stderr="", exit_code=0))
        self.assertEqual(_MockHandler.exec_requests[-1]["env"], {"APP_ENV": "test"})
        self.assertEqual(_MockHandler.exec_requests[-1]["timeout_seconds"], 45)
        self.assertEqual(session.execute_command("echo hi"), "ok\n")

        session.write_file("/mnt/user-data/workspace/hello.txt", "world")
        self.assertEqual(session.read_file("/mnt/user-data/workspace/hello.txt"), "world")

        manager.release(sid1)
        self.assertIsNone(manager.get(sid1))

    def test_chunked_large_write_and_binary_download(self):
        manager = SandboxManager(endpoint=f"http://127.0.0.1:{self.port}")
        sid = manager.acquire(session_key="session-large")
        try:
            session = manager.get(sid)
            assert session is not None

            # 200 KiB binary payload (> 32 KiB command limit & > 128 KiB read chunk size)
            payload = os.urandom(200 * 1024)
            target = posixpath.join("/mnt/user-data/outputs", "blob.bin")
            session.update_file(target, payload)
            # Every exec command stayed under 32 KiB
            for req in _MockHandler.exec_requests:
                self.assertLess(len(req["command"]), 32 * 1024)

            downloaded = session.download_file(target)
            self.assertEqual(downloaded, payload)

            with self.assertRaises(OSError) as ctx:
                session.download_file(target, max_bytes=1024)
            self.assertEqual(ctx.exception.errno, errno.EFBIG)

            with self.assertRaises(FileNotFoundError):
                session.download_file("/mnt/user-data/outputs/missing.bin")
        finally:
            manager.release(sid)

    def test_short_read_raises_oserror_and_atomic_write_preserves_target_on_chunk_failure(self):
        manager = SandboxManager(endpoint=f"http://127.0.0.1:{self.port}")
        sid = manager.acquire(session_key="session-integrity")
        try:
            session = manager.get(sid)
            assert session is not None

            # P1-09: Probe reports 1024 bytes, dd returns empty -> MUST raise OSError (never silent b"").
            short_path = "/mnt/user-data/outputs/truncated.bin"
            _MockHandler.files[short_path] = b"x" * 1024
            _MockHandler.simulate_empty_read_for.add(short_path)
            with self.assertRaises(OSError):
                session.download_file(short_path)

            # N-P2-04: Probe reports 1 byte, dd returns 2 bytes -> MUST raise OSError (never silently crop).
            over_path = "/mnt/user-data/outputs/oversized.bin"
            _MockHandler.files[over_path] = b"A"
            _MockHandler.simulate_oversized_read_for[over_path] = b"AB"
            with self.assertRaises(OSError):
                session.download_file(over_path)

            # N-P2-04: Empty-file write raising transport exception still attempts temp file cleanup.
            cleanup_cmds: list[str] = []
            orig_exec = session.exec_raw
            calls = 0

            def failing_empty_exec(cmd, **kw):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise TimeoutError("transient timeout")
                cleanup_cmds.append(cmd)
                return orig_exec(cmd, **kw)

            session.exec_raw = failing_empty_exec  # type: ignore[method-assign]
            try:
                with self.assertRaises(TimeoutError):
                    session.update_file("/mnt/user-data/workspace/empty.txt", b"")
                self.assertTrue(any(c.startswith("rm -f -- ") and ".sandbox-tmp-" in c for c in cleanup_cmds))
            finally:
                session.exec_raw = orig_exec  # type: ignore[method-assign]

            # P2-07: Multi-chunk non-append write failing on chunk 2 MUST keep original target untouched
            # and clean up its temporary staging file.
            target = "/mnt/user-data/workspace/important.bin"
            original = b"original-intact-content"
            session.update_file(target, original)
            _MockHandler.write_chunk_count = 0
            _MockHandler.fail_on_write_chunk = 2
            with self.assertRaises(OSError):
                session.update_file(target, b"Z" * (48 * 1024))
            _MockHandler.fail_on_write_chunk = None
            self.assertEqual(_MockHandler.files[target], original)
            tmp_leftovers = [p for p in _MockHandler.files if ".sandbox-tmp-" in p]
            self.assertEqual(tmp_leftovers, [])
        finally:
            manager.release(sid)

    def test_exec_command_raises_http_timeout_above_command_timeout(self):
        from sandbox import SandboxClient

        captured_timeouts: list[float | None] = []
        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}", timeout=30.0)
        orig_request = client._request

        def spy_request(method, path, body=None, headers=None, timeout=None):
            captured_timeouts.append(timeout)
            return orig_request(method, path, body=body, headers=headers, timeout=timeout)

        client._request = spy_request  # type: ignore[method-assign]
        client.exec_command("sb-1", "sleep 1", timeout_seconds=120)
        self.assertIsNotNone(captured_timeouts[-1])
        self.assertGreaterEqual(captured_timeouts[-1], 135.0)
        # N-P3-01: Default server exec timeout (30s) also gets >= 15s HTTP headroom when omitted.
        client.exec_command("sb-1", "echo hi")
        self.assertIsNotNone(captured_timeouts[-1])
        self.assertGreaterEqual(captured_timeouts[-1], 45.0)

    def test_unkeyed_acquire_uses_unique_ephemeral_names_without_persistent_volume(self):
        manager = SandboxManager(endpoint=f"http://127.0.0.1:{self.port}")
        sid1 = manager.acquire()
        sid2 = manager.acquire()
        sid_keyed = manager.acquire(session_key="persistent-session-1")
        try:
            self.assertNotEqual(sid1, sid2)
            inst1 = _MockHandler.instances[sid1]
            inst2 = _MockHandler.instances[sid2]
            inst_keyed = _MockHandler.instances[sid_keyed]
            self.assertTrue(inst1["name"].startswith("sandbox-ephemeral-"))
            self.assertTrue(inst2["name"].startswith("sandbox-ephemeral-"))
            self.assertNotEqual(inst1["name"], inst2["name"])
            self.assertNotIn("workspace_volume", inst1)
            self.assertNotIn("workspace_volume", inst2)
            self.assertEqual(inst_keyed["workspace_volume"], f"ws-{inst_keyed['name']}")
        finally:
            manager.release(sid1)
            manager.release(sid2)
            manager.release(sid_keyed)

    def test_acquire_start_failure_cleans_up_created_instance_and_preserves_error(self):
        from sandbox import SandboxClient

        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        removed: list[str] = []
        stopped: list[str] = []

        def failing_start(instance_id: str):
            raise RuntimeError(f"boom starting {instance_id}")

        orig_stop = client.stop_instance
        orig_remove = client.remove_instance

        def spy_stop(instance_id: str):
            stopped.append(instance_id)
            return orig_stop(instance_id)

        def spy_remove(instance_id: str):
            removed.append(instance_id)
            return orig_remove(instance_id)

        client.start_instance = failing_start  # type: ignore[method-assign]
        client.stop_instance = spy_stop  # type: ignore[method-assign]
        client.remove_instance = spy_remove  # type: ignore[method-assign]

        manager = SandboxManager(client=client)
        with self.assertRaisesRegex(RuntimeError, "boom starting"):
            manager.acquire(session_key="fail-start-key")

        self.assertEqual(len(stopped), 1)
        self.assertEqual(len(removed), 1)
        self.assertEqual(stopped[0], removed[0])
        self.assertNotIn(removed[0], _MockHandler.instances)
        self.assertNotIn("fail-start-key", manager._key_to_sandbox)
        self.assertNotIn(removed[0], manager._sessions)

    def test_streaming_exec_job_start_poll_sse_and_cancel(self):
        from sandbox import SandboxClient

        class _SSEHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _send_json(self, payload: dict):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                _ = self.rfile.read(length) if length else b""
                if self.path == "/instances/sb-1/exec/jobs":
                    self._send_json({"success": True, "data": {"job_id": "job-42", "instance_id": "sb-1", "state": "running"}})
                    return
                if self.path == "/instances/sb-1/exec/jobs/job-42/cancel":
                    self._send_json({"success": True, "data": {"job_id": "job-42", "instance_id": "sb-1", "state": "cancelled"}})
                    return
                self.send_error(404)

            def do_GET(self):
                if self.path == "/instances/sb-1/exec/jobs/job-42/stream":
                    sse = (
                        ": keepalive\n\n"
                        "id: 1\nevent: chunk\ndata: {\"seq\":1,\"stream\":\"stdout\",\"data\":\"hello\\n\"}\n\n"
                        "id: 1\nevent: done\ndata: {\"job_id\":\"job-42\",\"instance_id\":\"sb-1\",\"state\":\"exited\",\"exit_code\":0,\"next_seq\":1}\n\n"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return
                if self.path == "/instances/sb-1/exec/jobs/job-42?after_seq=1":
                    self._send_json({"success": True, "data": {"job_id": "job-42", "instance_id": "sb-1", "state": "exited", "exit_code": 0, "next_seq": 1}})
                    return
                self.send_error(404)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SSEHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = SandboxClient(endpoint=f"http://127.0.0.1:{srv.server_address[1]}", timeout=5.0)
            started = client.start_exec_job("sb-1", "echo hello", idle_timeout_seconds=10)
            self.assertEqual(started.job_id, "job-42")
            events = list(client.stream_exec_job("sb-1", "job-42"))
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0].event, "chunk")
            self.assertEqual(events[0].data.data, "hello\n")  # type: ignore[union-attr]
            self.assertEqual(events[1].event, "done")
            self.assertEqual(events[1].data.state, "exited")  # type: ignore[union-attr]

            polled = client.poll_exec_job("sb-1", "job-42", after_seq=1)
            self.assertEqual(polled.exit_code, 0)
            cancelled = client.cancel_exec_job("sb-1", "job-42")
            self.assertEqual(cancelled.state, "cancelled")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_stateful_code_interpreter_sdk_methods(self):
        from sandbox import SandboxClient

        class _CodeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send_json(self, payload):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                _ = self.rfile.read(length) if length else b""
                if self.path == "/instances/sb-1/code/contexts":
                    self._send_json({"success": True, "data": {"context_id": "ctx_abc123", "instance_id": "sb-1", "language": "python", "runtime_version": "3.15.3"}})
                    return
                if self.path == "/instances/sb-1/code/contexts/ctx_abc123/execute":
                    self._send_json({
                        "success": True,
                        "data": {
                            "context_id": "ctx_abc123",
                            "instance_id": "sb-1",
                            "execution_count": 1,
                            "result": "42",
                            "stdout": "hi\n",
                            "stderr": "",
                            "display_data": [{"mime_type": "text/html", "data": "<b>42</b>"}],
                            "duration_ms": 5,
                        },
                    })
                    return
                if self.path == "/instances/sb-1/code/contexts/ctx_abc123/reset":
                    self._send_json({"success": True, "data": {"context_id": "ctx_abc123", "instance_id": "sb-1", "language": "python", "execution_count": 0}})
                    return
                self.send_error(404)

            def do_GET(self):
                if self.path == "/instances/sb-1/code/contexts":
                    self._send_json({"success": True, "data": [{"context_id": "ctx_abc123", "instance_id": "sb-1", "language": "python"}]})
                    return
                self.send_error(404)

            def do_DELETE(self):
                if self.path == "/instances/sb-1/code/contexts/ctx_abc123":
                    self._send_json({"success": True, "data": {"context_id": "ctx_abc123", "deleted": True}})
                    return
                self.send_error(404)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CodeHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = SandboxClient(endpoint=f"http://127.0.0.1:{srv.server_address[1]}", timeout=5.0)
            ctx_info = client.create_code_context("sb-1", env={"MODE": "demo"})
            self.assertEqual(ctx_info.context_id, "ctx_abc123")
            self.assertEqual(ctx_info.runtime_version, "3.15.3")
            self.assertEqual(len(client.list_code_contexts("sb-1")), 1)
            res = client.execute_code("sb-1", "ctx_abc123", "40 + 2", timeout_seconds=15)
            self.assertEqual(res.result, "42")
            self.assertEqual(res.display_data[0].mime_type, "text/html")
            reset_info = client.reset_code_context("sb-1", "ctx_abc123")
            self.assertEqual(reset_info.execution_count, 0)
            deleted = client.delete_code_context("sb-1", "ctx_abc123")
            self.assertTrue(deleted.deleted)
            with self.assertRaises(ValueError):
                client.delete_code_context("sb-1", "../bad")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_execution_env_grep_distinguishes_no_match_from_error(self):
        import subprocess
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from sandbox.execution_env import WorkspaceExecutionEnv

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "a.txt").write_text("alpha\nhello one\nhello two\n", encoding="utf-8")
            # Write 350 matching files (3 lines x ~300 bytes each => >300 KiB even with grep -m 3 per file)
            # so head -n 3 deterministically closes the pipe and triggers real SIGPIPE (exit 141) in grep.
            bulk = root / "bulk"
            bulk.mkdir()
            payload = ("hello match " + "x" * 280 + "\n") * 3
            for i in range(350):
                (bulk / f"f{i:03d}.txt").write_text(payload, encoding="utf-8")

            # Independently verify the raw grep -rnF -m 3 | head -n 3 pipeline actually yields exit 141.
            probe = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    f"exec 3>&1; rc=$( {{ {{ grep -rnF -m 3 -- 'hello' '{bulk}' 3>&- || printf '%s\\n' $? >&4; }} | head -n 3 >/dev/null; }} 4>&1 ); printf '%s' \"$rc\"",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(probe.stdout.strip(), "141")

            class _RealShellExecClient:
                def __init__(self):
                    self.commands = []

                def exec_in_workspace(self, workspace_id, command, **kwargs):
                    self.commands.append(command)
                    mapped = command.replace("/mnt/user-data", tmpdir)
                    proc = subprocess.run(["/bin/sh", "-c", mapped], capture_output=True, text=True)
                    return SimpleNamespace(
                        workspace_generation=1,
                        result=ExecResult(stdout=proc.stdout, stderr=proc.stderr, exit_code=proc.returncode),
                    )

            shell_client = _RealShellExecClient()
            env = WorkspaceExecutionEnv(shell_client, "ws-grep-1")

            # 1. Exit 0 (matches < cap)
            matches = env.grep("hello", rel_path="a.txt", max_matches=10)
            self.assertEqual(len(matches), 2)
            self.assertNotIn("|| true", shell_client.commands[0])
            self.assertNotIn("matched=$(", shell_client.commands[0])

            # 2. Streaming bounded truncation (verified SIGPIPE 141 handled cleanly)
            capped = env.grep("hello", rel_path="bulk", max_matches=3)
            self.assertEqual(len(capped), 3)

            # 3. Exit 1 (no matches) -> empty list without raising
            self.assertEqual(env.grep("definitely-no-match-xyz", rel_path="."), [])

            # 4. Real grep error: missing path AND unreadable file (grep exit 2) -> raises RuntimeError
            with self.assertRaises(RuntimeError):
                env.grep("hello", rel_path="does-not-exist")
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                unreadable = root / "unreadable.txt"
                unreadable.write_text("hello\n", encoding="utf-8")
                unreadable.chmod(0o000)
                try:
                    with self.assertRaisesRegex(RuntimeError, r"grep failed \(2\)"):
                        env.grep("hello", rel_path="unreadable.txt")
                finally:
                    unreadable.chmod(0o600)

    def test_native_instance_file_and_archive_transfer_and_error_mapping(self):
        import hashlib
        import io
        import tarfile
        from urllib.parse import parse_qs, urlparse

        from sandbox import SandboxClient, SandboxSession

        store: dict[str, bytes] = {}
        dirs: set[str] = {"/mnt/user-data", "/mnt/user-data/workspace", "/mnt/projected", "/mnt/assets"}
        forbidden: set[str] = {"/mnt/user-data/workspace/secret.txt"}
        symlink_blocked: set[str] = {"/mnt/user-data/workspace/link.txt"}
        oversized: set[str] = {"/mnt/user-data/workspace/huge.bin"}
        exec_calls: list[dict] = []
        archive_puts: list[dict] = []
        archive_gets: list[dict] = []

        class _NativeFilesHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                if parsed.path == "/instances/sb-nat/files":
                    target = qs.get("path", [""])[0]
                    if target in forbidden:
                        self._send_json(403, {"code": "instance.file_permission_denied", "message": "denied"})
                        return
                    if target in symlink_blocked:
                        self._send_json(403, {"code": "instance.file_symlink_blocked", "message": "symlink"})
                        return
                    if target in oversized:
                        self._send_json(413, {"code": "system.payload_too_large", "message": "too large"})
                        return
                    if target in dirs:
                        self._send_json(409, {"code": "instance.file_is_directory", "message": "is dir"})
                        return
                    if target not in store:
                        self._send_json(404, {"code": "instance.file_not_found", "message": "missing"})
                        return
                    data = store[target]
                    max_b = qs.get("max_bytes", [None])[0]
                    if max_b is not None and len(data) > int(max_b):
                        self._send_json(413, {"code": "system.payload_too_large", "message": "exceeds max_bytes"})
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("X-Sandbox-File-Size", str(len(data)))
                    self.send_header("X-Sandbox-File-Sha256", hashlib.sha256(data).hexdigest())
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if parsed.path == "/instances/sb-nat/files/archive":
                    target = qs.get("path", [""])[0]
                    archive_gets.append({"path": target, "qs": qs})
                    buf = io.BytesIO()
                    prefix = target.rstrip("/") + "/"
                    with tarfile.open(fileobj=buf, mode="w") as tf:
                        for fpath, fbytes in sorted(store.items()):
                            if fpath.startswith(prefix):
                                ti = tarfile.TarInfo(name=fpath[len(prefix) :])
                                ti.size = len(fbytes)
                                tf.addfile(ti, io.BytesIO(fbytes))
                    raw = buf.getvalue()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-tar")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self._send_json(404, {"error": "not found"})

            def do_PUT(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length else b""
                if parsed.path == "/instances/sb-nat/files":
                    target = qs.get("path", [""])[0]
                    append = qs.get("append", ["false"])[0] == "true"
                    if target in dirs:
                        self._send_json(409, {"code": "instance.file_is_directory", "message": "is dir"})
                        return
                    if append:
                        store[target] = store.get(target, b"") + raw
                    else:
                        store[target] = raw
                    self._send_json(
                        200,
                        {
                            "success": True,
                            "data": {
                                "path": target,
                                "size_bytes": len(store[target]),
                                "sha256": hashlib.sha256(store[target]).hexdigest(),
                                "appended": append,
                            },
                        },
                    )
                    return

                if parsed.path == "/instances/sb-nat/files/archive":
                    dest = qs.get("dest", [""])[0]
                    replace_raw = qs.get("replace", [""])[0]
                    replaced = [r for r in replace_raw.split(",") if r]
                    read_only = qs.get("read_only", ["false"])[0] == "true"
                    archive_puts.append(
                        {
                            "dest": dest,
                            "replace": replaced,
                            "read_only": read_only,
                            "content_type": self.headers.get("Content-Type"),
                        }
                    )
                    for rdir in replaced:
                        rprefix = f"{dest.rstrip('/')}/{rdir}/"
                        for key in list(store):
                            if key.startswith(rprefix):
                                del store[key]
                    files_ext = 0
                    bytes_ext = 0
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
                        for member in tf.getmembers():
                            if member.isreg():
                                ef = tf.extractfile(member)
                                assert ef is not None
                                data = ef.read()
                                full = f"{dest.rstrip('/')}/{member.name.lstrip('./')}"
                                store[full] = data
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
                                "replaced": replaced,
                            },
                        },
                    )
                    return
                self._send_json(404, {"error": "not found"})

            def do_DELETE(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                if parsed.path == "/instances/sb-nat/files":
                    target = qs.get("path", [""])[0]
                    ignore_missing = qs.get("ignore_missing", ["false"])[0] == "true"
                    if target not in store:
                        if ignore_missing:
                            self._send_json(200, {"success": True, "data": {"path": target, "deleted": False}})
                            return
                        self._send_json(404, {"code": "instance.file_not_found", "message": "missing"})
                        return
                    del store[target]
                    self._send_json(200, {"success": True, "data": {"path": target, "deleted": True}})
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if self.path == "/instances/sb-nat/exec":
                    exec_calls.append(body)
                    cmd = body.get("command", "")
                    if "wc -c <" in cmd:
                        self._send_json(200, {"success": True, "data": {"stdout": "3\n", "stderr": "", "exit_code": 0}})
                        return
                    if "dd if=" in cmd:
                        self._send_json(
                            200,
                            {
                                "success": True,
                                "data": {"stdout": base64.b64encode(b"tmp").decode("ascii"), "stderr": "", "exit_code": 0},
                            },
                        )
                        return
                    self._send_json(200, {"success": True, "data": {"stdout": "", "stderr": "", "exit_code": 0}})
                    return
                self._send_json(404, {"error": "not found"})

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NativeFilesHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = SandboxClient(endpoint=f"http://127.0.0.1:{srv.server_address[1]}", timeout=5.0)
            session = SandboxSession("sb-nat", client)

            # Single-request binary write + append + read + delete with ZERO /exec calls!
            w = client.write_instance_file("sb-nat", "/mnt/user-data/workspace/bin.dat", b"\x00\x01\xff", mode=0o640)
            self.assertEqual(w.size_bytes, 3)
            self.assertFalse(w.appended)
            w2 = client.write_instance_file("sb-nat", "/mnt/user-data/workspace/bin.dat", b"\xfe", append=True)
            self.assertEqual(w2.size_bytes, 4)
            self.assertTrue(w2.appended)

            r = client.read_instance_file("sb-nat", "/mnt/user-data/workspace/bin.dat")
            self.assertEqual(r.data, b"\x00\x01\xff\xfe")
            self.assertEqual(r.sha256, hashlib.sha256(b"\x00\x01\xff\xfe").hexdigest())

            # Session routes /mnt/user-data & /mnt/projected through native /files with zero /exec calls
            session.write_file("/mnt/user-data/workspace/hello.txt", "hello")
            self.assertEqual(session.read_file("/mnt/user-data/workspace/hello.txt"), "hello")
            self.assertTrue(session.delete_file("/mnt/user-data/workspace/hello.txt"))
            self.assertFalse(session.delete_file("/mnt/user-data/workspace/hello.txt", ignore_missing=True))
            self.assertEqual(exec_calls, [])

            # Error mappings: 404 -> FileNotFoundError, 409 dir -> IsADirectoryError,
            # 403 -> PermissionError, 413 -> OSError(EFBIG)
            with self.assertRaises(FileNotFoundError):
                session.download_file("/mnt/user-data/workspace/missing.txt")
            with self.assertRaises(IsADirectoryError):
                session._read_bytes_unchecked("/mnt/user-data/workspace", max_bytes=1024)
            with self.assertRaises(PermissionError):
                session.download_file("/mnt/user-data/workspace/secret.txt")
            with self.assertRaises(PermissionError):
                session.download_file("/mnt/user-data/workspace/link.txt")
            with self.assertRaises(OSError) as big_ctx:
                session.download_file("/mnt/user-data/workspace/huge.bin")
            self.assertEqual(big_ctx.exception.errno, errno.EFBIG)
            with self.assertRaises(OSError) as cap_ctx:
                session.download_file("/mnt/user-data/workspace/bin.dat", max_bytes=2)
            self.assertEqual(cap_ctx.exception.errno, errno.EFBIG)
            with self.assertRaises(OSError) as zero_ctx:
                session.download_file("/mnt/user-data/workspace/bin.dat", max_bytes=0)
            self.assertEqual(zero_ctx.exception.errno, errno.EFBIG)

            # Archive upload (with replace + read_only) & download
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w") as tf:
                ti = tarfile.TarInfo(name="public/demo/DOC.md")
                payload = b"# Demo\n"
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            up = session.upload_archive("/mnt/projected", tar_buf.getvalue(), replace=("public", "custom"), read_only=True)
            self.assertEqual(up.files_extracted, 1)
            self.assertEqual(up.replaced, ("public", "custom"))
            self.assertEqual(archive_puts[-1]["content_type"], "application/x-tar")
            self.assertTrue(archive_puts[-1]["read_only"])

            dl = session.download_archive("/mnt/projected", max_bytes=1024 * 1024, max_files=100)
            self.assertEqual(dl.content_type, "application/x-tar")
            with tarfile.open(fileobj=io.BytesIO(dl.data), mode="r:") as tf:
                names = [m.name for m in tf.getmembers()]
            self.assertIn("public/demo/DOC.md", names)
            # Custom single-segment projected mount paths (e.g. /mnt/assets) also work natively.
            up_custom = session.upload_archive("/mnt/assets", tar_buf.getvalue(), replace=("public",), read_only=True)
            self.assertEqual(up_custom.files_extracted, 1)
            self.assertEqual(exec_calls, [])

            # Paths outside /mnt/user-data and /mnt/<name> fall back directly to exec without hitting /files
            self.assertEqual(session._read_bytes_unchecked("/tmp/outside.txt", max_bytes=1024), b"tmp")
            self.assertGreaterEqual(len(exec_calls), 2)

            # Client-side input validation
            with self.assertRaises(ValueError):
                client.read_instance_file("sb-nat", "/mnt/user-data")  # root disallowed for single file
            with self.assertRaises(ValueError):
                client.read_instance_file("sb-nat", "/mnt/projected")  # root disallowed for single file
            with self.assertRaises(ValueError):
                client.read_instance_file("sb-nat", "/mnt/user-data/../etc/passwd")
            with self.assertRaises(ValueError):
                client.write_instance_file("sb-nat", "/mnt/user-data/workspace/x", b"a", mode="9999")
            with self.assertRaises(ValueError):
                client.upload_instance_archive("sb-nat", "/mnt/projected", b"", replace=["bad/slash"])
            with self.assertRaises(ValueError):
                client.upload_instance_archive("sb-nat", "/opt/outside", b"")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_tls_mtls_client_validation_and_verified_loopback_handshake(self):
        import shutil
        import ssl
        import subprocess
        import tempfile
        from pathlib import Path

        from sandbox import SandboxClient

        with self.assertRaises(ValueError):
            SandboxClient(endpoint="https://127.0.0.1:8443", client_key_file="/tmp/key.pem")
        with self.assertRaises(ValueError):
            SandboxClient(endpoint="http://127.0.0.1:8080", ca_file="/tmp/ca.pem")
        with self.assertRaises(ValueError):
            SandboxClient(endpoint="http://127.0.0.1:8080", client_cert_file="/tmp/client.pem")

        openssl = shutil.which("openssl")
        if openssl is None:
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ca_key = root / "ca.key"
            ca_crt = root / "ca.crt"
            ca_cnf = root / "ca.cnf"
            srv_key = root / "srv.key"
            srv_csr = root / "srv.csr"
            srv_crt = root / "srv.crt"
            srv_ext = root / "srv.ext"
            cli_key = root / "cli.key"
            cli_csr = root / "cli.csr"
            cli_crt = root / "cli.crt"
            cli_ext = root / "cli.ext"

            # Emit RFC 5280 v3 CA + SKI/AKI extensions required by OpenSSL 3.x /
            # Python 3.13+ default ssl.VERIFY_X509_STRICT verification.
            ca_cnf.write_text(
                "[req]\n"
                "distinguished_name=dn\n"
                "x509_extensions=v3_ca\n"
                "prompt=no\n"
                "[dn]\n"
                "CN=test-ca\n"
                "[v3_ca]\n"
                "basicConstraints=critical,CA:TRUE\n"
                "keyUsage=critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid:always,issuer\n",
                encoding="utf-8",
            )
            srv_ext.write_text(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid,issuer\n"
                "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
                encoding="utf-8",
            )
            cli_ext.write_text(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=clientAuth\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid,issuer\n",
                encoding="utf-8",
            )

            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-config", str(ca_cnf), "-extensions", "v3_ca",
                 "-keyout", str(ca_key), "-out", str(ca_crt)],
                check=True, capture_output=True,
            )
            subprocess.run(
                [openssl, "req", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"],
                check=True, capture_output=True,
            )
            subprocess.run(
                [openssl, "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                 "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(srv_ext)],
                check=True, capture_output=True,
            )
            subprocess.run(
                [openssl, "req", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(cli_key), "-out", str(cli_csr), "-subj", "/CN=sandbox-client"],
                check=True, capture_output=True,
            )
            subprocess.run(
                [openssl, "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                 "-CAcreateserial", "-out", str(cli_crt), "-days", "1", "-extfile", str(cli_ext)],
                check=True, capture_output=True,
            )

            class _TLSHealthHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):  # noqa: A002
                    return

                def do_GET(self):
                    body = json.dumps({"status": "ok"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TLSHealthHandler)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            srv_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
            srv_ctx.load_verify_locations(cafile=str(ca_crt))
            srv_ctx.verify_mode = ssl.CERT_REQUIRED
            srv.socket = srv_ctx.wrap_socket(srv.socket, server_side=True)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                endpoint = f"https://127.0.0.1:{srv.server_address[1]}"
                client = SandboxClient(
                    endpoint=endpoint,
                    api_token="mtls-tok",
                    ca_file=str(ca_crt),
                    client_cert_file=str(cli_crt),
                    client_key_file=str(cli_key),
                )
                assert client._ssl_context is not None
                self.assertEqual(client._ssl_context.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(client._ssl_context.check_hostname)
                self.assertEqual(client._ssl_context.minimum_version, ssl.TLSVersion.TLSv1_2)
                self.assertEqual(client.health(), {"status": "ok"})
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()

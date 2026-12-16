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
        # Simulate chunked base64 write: printf %s '<b64>' | base64 -d >|>> '<path>'
        write_match = re.search(r"printf %s '?([A-Za-z0-9+/=]+)'? \| base64 -d (>>|>) '?([^'\s]+)'?$", command)
        if write_match:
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


if __name__ == "__main__":
    unittest.main()

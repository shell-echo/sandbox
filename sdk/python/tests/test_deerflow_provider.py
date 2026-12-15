import http.server
import json
import threading
import unittest

from sandbox_runtime.deerflow import SandboxRuntimeProvider, normalize_virtual_path


class _MockHandler(http.server.BaseHTTPRequestHandler):
    instances = {}
    commands = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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
            self.commands.append(body.get("command", ""))
            self._send(200, {"success": True, "data": {"stdout": "ok\n", "stderr": ""}})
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


class TestDeerFlowProvider(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _MockHandler.instances.clear()
        _MockHandler.commands.clear()
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_virtual_path_confinement(self):
        self.assertEqual(
            normalize_virtual_path("/mnt/user-data/workspace/app.py"),
            "/mnt/user-data/workspace/app.py",
        )
        with self.assertRaises(ValueError):
            normalize_virtual_path("/mnt/user-data/workspace/../../etc/passwd")
        with self.assertRaises(ValueError):
            normalize_virtual_path("/etc/shadow")

    def test_acquire_reuse_exec_and_release(self):
        provider = SandboxRuntimeProvider(endpoint=f"http://127.0.0.1:{self.port}", api_token="tok")
        sid1 = provider.acquire(thread_id="thread-abc")
        sid2 = provider.acquire(thread_id="thread-abc")
        self.assertEqual(sid1, sid2)

        sandbox = provider.get(sid1)
        self.assertIsNotNone(sandbox)
        assert sandbox is not None
        self.assertEqual(sandbox.execute_command("echo hi"), "ok\n")
        sandbox.write_file("/mnt/user-data/workspace/hello.txt", "world")
        self.assertTrue(any("hello.txt" in c for c in _MockHandler.commands))

        provider.release(sid1)
        self.assertIsNone(provider.get(sid1))


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the DeerFlow SandboxProvider adapter (sandbox.deerflow).

Runs cleanly both with the real ``deerflow-harness`` installed and in a
zero-dependency environment (via minimal contract-matching stubs).
"""

from __future__ import annotations

import base64
import errno
import http.server
import importlib
import json
import re
import sys
import threading
import types
import unittest
from abc import ABC, abstractmethod


def _install_deerflow_stubs_if_missing() -> list[str]:
    """Install minimal DeerFlow contract stubs only when deerflow is absent."""
    try:
        import deerflow.sandbox.sandbox  # noqa: F401
        return []
    except ImportError:
        pass

    installed: list[str] = []

    def add_mod(name: str) -> types.ModuleType:
        mod = types.ModuleType(name)
        sys.modules[name] = mod
        installed.append(name)
        return mod

    for pkg in ("deerflow", "deerflow.config", "deerflow.sandbox"):
        m = add_mod(pkg)
        m.__path__ = []  # type: ignore[attr-defined]

    cfg_mod = sys.modules["deerflow.config"]
    cfg_mod.get_app_config = lambda: types.SimpleNamespace(sandbox=None)  # type: ignore[attr-defined]

    paths_mod = add_mod("deerflow.config.paths")
    paths_mod.VIRTUAL_PATH_PREFIX = "/mnt/user-data"  # type: ignore[attr-defined]

    dl_mod = add_mod("deerflow.sandbox.download")
    dl_mod.DEFAULT_DOWNLOAD_LIMIT = 50 * 1024 * 1024  # type: ignore[attr-defined]

    def _download_limit(max_bytes, default_limit):
        if max_bytes is None:
            return default_limit
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer or None")
        return min(max_bytes, default_limit)

    dl_mod.download_limit = _download_limit  # type: ignore[attr-defined]

    exc_mod = add_mod("deerflow.sandbox.exceptions")

    class SandboxCapacityExceededError(RuntimeError):
        def __init__(self, msg, **kwargs):
            super().__init__(msg)
            self.details = kwargs

    exc_mod.SandboxCapacityExceededError = SandboxCapacityExceededError  # type: ignore[attr-defined]

    id_mod = add_mod("deerflow.sandbox.identity")
    id_mod.derive_sandbox_scope_token = lambda *, user_id, thread_id: f"tok-{user_id}-{thread_id}"  # type: ignore[attr-defined]

    rf_mod = add_mod("deerflow.sandbox.read_failure")

    class ReadFailureText(str):
        pass

    rf_mod.ReadFailureText = ReadFailureText  # type: ignore[attr-defined]

    rfc_mod = add_mod("deerflow.sandbox.read_file_contract")
    rfc_mod.split_file_lines = lambda content: content.splitlines()  # type: ignore[attr-defined]

    rld_mod = add_mod("deerflow.sandbox.remote_list_dir")
    rld_mod.remote_list_dir_command = lambda path, depth, *, user_data=False: f"LIST_DIR {path} {depth}"  # type: ignore[attr-defined]

    def _parse_list_dir(stdout, resolved, *, pipeline_exit_code=None, user_data=False):
        if stdout.strip() == "MISSING":
            raise FileNotFoundError(resolved)
        return [line for line in stdout.splitlines() if line.strip()]

    rld_mod.parse_remote_list_dir_output = _parse_list_dir  # type: ignore[attr-defined]

    rs_mod = add_mod("deerflow.sandbox.remote_search")
    rs_mod.remote_search_command = lambda search, root, *, limit: f"SEARCH {root} {search}"  # type: ignore[attr-defined]
    rs_mod.parse_remote_search_output = lambda stdout, root, *, tool, limit: types.SimpleNamespace(text=stdout, truncated=False)  # type: ignore[attr-defined]

    search_mod = add_mod("deerflow.sandbox.search")

    class GrepMatch:
        def __init__(self, path: str, line_number: int, line: str):
            self.path = path
            self.line_number = line_number
            self.line = line

    search_mod.GrepMatch = GrepMatch  # type: ignore[attr-defined]
    search_mod.is_user_data_path = lambda p: p.startswith("/mnt/user-data")  # type: ignore[attr-defined]
    search_mod.path_matches = lambda pattern, rel: rel.endswith(".py") if "*.py" in pattern else True  # type: ignore[attr-defined]
    search_mod.should_ignore_path_under_root = lambda entry, root, *, glob=None, user_data=False: "node_modules" in entry  # type: ignore[attr-defined]
    search_mod.truncate_line = lambda line: line  # type: ignore[attr-defined]

    sb_mod = add_mod("deerflow.sandbox.sandbox")
    _env_pat = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    def _validate_extra_env(extra_env):
        if not extra_env:
            return
        for key in extra_env:
            if not isinstance(key, str) or not _env_pat.fullmatch(key):
                raise ValueError(f"invalid env key: {key!r}")

    class CommandOutput(str):
        exit_code: int

        def __new__(cls, output: str, exit_code: int):
            obj = super().__new__(cls, output)
            obj.exit_code = exit_code
            return obj

    class Sandbox(ABC):
        def __init__(self, id: str):
            self._id = id

        @property
        def id(self) -> str:
            return self._id

        @abstractmethod
        def execute_command(self, command: str, env=None, timeout=None) -> str: ...
        @abstractmethod
        def read_file(self, path: str, start_line=None, end_line=None) -> str: ...
        @abstractmethod
        def download_file(self, path: str, *, max_bytes=None) -> bytes: ...
        @abstractmethod
        def list_dir(self, path: str, max_depth=2) -> list[str]: ...
        @abstractmethod
        def write_file(self, path: str, content: str, append: bool = False) -> None: ...
        @abstractmethod
        def glob(self, path: str, pattern: str, *, include_dirs: bool = False, max_results: int = 200): ...
        @abstractmethod
        def grep(self, path: str, pattern: str, *, glob=None, literal=False, case_sensitive=False, max_results=100): ...
        @abstractmethod
        def update_file(self, path: str, content: bytes) -> None: ...

    sb_mod._validate_extra_env = _validate_extra_env  # type: ignore[attr-defined]
    sb_mod.CommandOutput = CommandOutput  # type: ignore[attr-defined]
    sb_mod.Sandbox = Sandbox  # type: ignore[attr-defined]

    sp_mod = add_mod("deerflow.sandbox.sandbox_provider")

    class SandboxProvider(ABC):
        @abstractmethod
        def acquire(self, thread_id=None, *, user_id=None) -> str: ...
        @abstractmethod
        def get(self, sandbox_id: str): ...
        @abstractmethod
        def release(self, sandbox_id: str) -> None: ...

    sp_mod.SandboxProvider = SandboxProvider  # type: ignore[attr-defined]
    return installed


class _DeerFlowMockServer(http.server.BaseHTTPRequestHandler):
    instances: dict[str, dict] = {}
    exec_calls: list[dict] = []
    files: dict[str, bytes] = {}
    bootstrap_fail = False

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_exec(self, body: dict) -> dict:
        cmd = body.get("command", "")
        if "mkdir -p /mnt/user-data/workspace" in cmd:
            if self.bootstrap_fail:
                return {"stdout": "", "stderr": "Permission denied", "exit_code": 1}
            return {"stdout": "", "stderr": "", "exit_code": 0}
        if "FAIL_CMD" in cmd:
            return {"stdout": "", "stderr": "boom\n", "exit_code": 7}
        if "ECHO_ENV" in cmd:
            env = body.get("env") or {}
            return {"stdout": f"{env.get('DEFAULT_K', '')}|{env.get('CALL_K', '')}", "stderr": "", "exit_code": 0}
        empty_mv = re.search(r": > '?([^'\s]+)'? && mv -f -- '?([^'\s]+)'? '?([^'\s]+)'?$", cmd)
        if empty_mv:
            self.files[empty_mv.group(3)] = b""
            return {"stdout": "", "stderr": "", "exit_code": 0}
        commit_mv = re.search(
            r'test "\$\(wc -c < \'?([^\'\s]+)\'?\)" -eq (\d+) && mv -f -- \'?([^\'\s]+)\'? \'?([^\'\s]+)\'?$',
            cmd,
        )
        if commit_mv:
            tmp_path, expected_len, target_path = commit_mv.group(1), int(commit_mv.group(2)), commit_mv.group(4)
            data = self.files.get(tmp_path)
            if data is None or len(data) != expected_len:
                return {"stdout": "", "stderr": "size mismatch", "exit_code": 1}
            self.files[target_path] = self.files.pop(tmp_path)
            return {"stdout": "", "stderr": "", "exit_code": 0}
        rm_match = re.search(r"^rm -f -- '?([^'\s]+)'?$", cmd)
        if rm_match:
            self.files.pop(rm_match.group(1), None)
            return {"stdout": "", "stderr": "", "exit_code": 0}
        write_match = re.search(r"printf %s '?([A-Za-z0-9+/=]+)'? \| base64 -d (>>|>) '?([^'\s]+)'?$", cmd)
        if write_match:
            chunk = base64.b64decode(write_match.group(1).encode("ascii"))
            op, path = write_match.group(2), write_match.group(3)
            self.files[path] = self.files.get(path, b"") + chunk if op == ">>" else chunk
            return {"stdout": "", "stderr": "", "exit_code": 0}
        if "echo MISSING" in cmd and "wc -c <" in cmd:
            m = re.search(r"wc -c < '?([^'\s]+)'?$", cmd)
            assert m is not None
            path = m.group(1)
            if path not in self.files:
                return {"stdout": "MISSING\n", "stderr": "", "exit_code": 0}
            return {"stdout": f"{len(self.files[path])}\n", "stderr": "", "exit_code": 0}
        dd_match = re.search(r"dd if='?([^'\s]+)'? bs=4096 skip=(\d+) count=(\d+)", cmd)
        if dd_match:
            path = dd_match.group(1)
            skip = int(dd_match.group(2)) * 4096
            count = int(dd_match.group(3)) * 4096
            encoded = base64.b64encode(self.files[path][skip : skip + count]).decode("ascii")
            return {"stdout": encoded, "stderr": "", "exit_code": 0}
        if cmd.startswith("LIST_DIR "):
            return {"stdout": "/mnt/user-data/workspace\n/mnt/user-data/workspace/a.py\n", "stderr": "", "exit_code": 0}
        if cmd.startswith("SEARCH "):
            if "grep " in cmd:
                return {"stdout": "/mnt/user-data/workspace/a.py:1:hello world\n", "stderr": "", "exit_code": 0}
            return {"stdout": "/mnt/user-data/workspace/a.py\n/mnt/user-data/workspace/node_modules/x.py\n", "stderr": "", "exit_code": 0}
        return {"stdout": "ok\n", "stderr": "", "exit_code": 0}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/instances":
            iid = f"inst-{len(self.instances) + 1}"
            self.instances[iid] = body
            self._send(200, {"success": True, "data": {"id": iid}})
            return
        if self.path.endswith("/start"):
            self._send(200, {"success": True, "data": {"state": "running"}})
            return
        if self.path.endswith("/stop"):
            self._send(200, {"success": True, "data": {"state": "stopped"}})
            return
        if self.path.endswith("/exec"):
            self.exec_calls.append(body)
            self._send(200, {"success": True, "data": self._handle_exec(body)})
            return
        self._send(404, {"error": "not found"})

    def do_DELETE(self):
        if self.path.startswith("/instances/"):
            iid = self.path.split("/", 2)[2]
            self.instances.pop(iid, None)
            self._send(200, {"success": True, "data": {"id": iid}})
            return
        self._send(404, {"error": "not found"})


class TestDeerFlowProvider(unittest.TestCase):
    _stubbed_modules: list[str] = []

    @classmethod
    def setUpClass(cls):
        cls._stubbed_modules = _install_deerflow_stubs_if_missing()
        sys.modules.pop("sandbox.deerflow", None)
        cls.df_mod = importlib.import_module("sandbox.deerflow")
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DeerFlowMockServer)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        sys.modules.pop("sandbox.deerflow", None)
        for name in cls._stubbed_modules:
            sys.modules.pop(name, None)

    def setUp(self):
        _DeerFlowMockServer.instances.clear()
        _DeerFlowMockServer.exec_calls.clear()
        _DeerFlowMockServer.files.clear()
        _DeerFlowMockServer.bootstrap_fail = False

    def test_lifecycle_exec_env_files_and_capacity(self):
        provider = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            default_env={"DEFAULT_K": "dval"},
            replicas=1,
        )
        try:
            self.assertEqual(provider.sandbox_network_mode(), "isolated")
            sid = provider.acquire("t-1", user_id="u-1")
            # Reuses existing sandbox for same (user, thread)
            self.assertEqual(provider.acquire("t-1", user_id="u-1"), sid)

            # Enforces replicas capacity on a second scope
            with self.assertRaises(Exception) as cap_ctx:
                provider.acquire("t-2", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx.exception).lower())

            sb = provider.get(sid)
            self.assertIsNotNone(sb)
            assert sb is not None
            self.assertIs(provider.get_scoped(sid, thread_id="t-1", user_id="u-1"), sb)
            self.assertIsNone(provider.get_scoped(sid, thread_id="t-2", user_id="u-1"))
            self.assertFalse(sb.persistent_shell_sessions)
            self.assertTrue(sb.marks_read_failures)

            # Structured env forwarding + invalid key rejection
            out = sb.execute_command("ECHO_ENV", env={"CALL_K": "cval"}, timeout=30)
            self.assertEqual(str(out), "dval|cval")
            self.assertEqual(out.exit_code, 0)
            with self.assertRaises(ValueError):
                sb.execute_command("true", env={"BAD-KEY": "1"})

            # Non-zero exit code preserved on CommandOutput
            err_out = sb.execute_command("FAIL_CMD")
            self.assertEqual(err_out.exit_code, 7)
            self.assertIn("Exit Code: 7", err_out)

            # File read/write/slice/download guards
            sb.write_file("/mnt/user-data/workspace/note.txt", "l1\nl2\nl3\n")
            self.assertEqual(sb.read_file("/mnt/user-data/workspace/note.txt", start_line=2, end_line=2), "l2")
            with self.assertRaises(FileNotFoundError):
                sb.read_file("/mnt/user-data/workspace/missing.txt")
            with self.assertRaises(PermissionError):
                sb.download_file("/etc/passwd")
            with self.assertRaises(PermissionError):
                sb.download_file("/mnt/user-data/../etc/passwd")
            with self.assertRaises(OSError) as big_ctx:
                sb.download_file("/mnt/user-data/workspace/note.txt", max_bytes=2)
            self.assertEqual(big_ctx.exception.errno, errno.EFBIG)

            # Search hooks (when using stubs, exercises wiring cleanly)
            if self._stubbed_modules:
                self.assertIn("/mnt/user-data/workspace/a.py", sb.list_dir("/mnt/user-data/workspace"))
                paths, trunc = sb.glob("/mnt/user-data/workspace", "**/*.py")
                self.assertFalse(trunc)
                self.assertEqual(paths, ["/mnt/user-data/workspace/a.py"])
                matches, gtrunc = sb.grep("/mnt/user-data/workspace", "hello")
                self.assertFalse(gtrunc)
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].line_number, 1)

            provider.release(sid)
            self.assertIsNone(provider.get(sid))
            self.assertEqual(_DeerFlowMockServer.instances, {})
        finally:
            provider.shutdown()

    def test_bootstrap_failure_rolls_back_instance(self):
        _DeerFlowMockServer.bootstrap_fail = True
        provider = self.df_mod.DeerFlowSandboxProvider(endpoint=f"http://127.0.0.1:{self.port}")
        try:
            with self.assertRaises(RuntimeError) as ctx:
                provider.acquire("t-fail", user_id="u-1")
            self.assertIn("workspace bootstrap failed", str(ctx.exception))
            self.assertEqual(_DeerFlowMockServer.instances, {})
        finally:
            provider.shutdown()

    def test_concurrent_acquire_enforces_replicas_and_deduplicates_same_scope(self):
        from sandbox import SandboxClient

        entered_create = threading.Event()
        allow_create = threading.Event()
        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_create = client.create_instance
        create_calls = 0
        create_lock = threading.Lock()

        def slow_create(spec=None):
            nonlocal create_calls
            with create_lock:
                create_calls += 1
            entered_create.set()
            allow_create.wait(timeout=5.0)
            return orig_create(spec)

        client.create_instance = slow_create  # type: ignore[method-assign]
        provider = self.df_mod.DeerFlowSandboxProvider(client=client, replicas=1)
        try:
            results: list[str] = []
            errors: list[BaseException] = []

            def worker(tid: str) -> None:
                try:
                    results.append(provider.acquire(tid, user_id="u-1"))
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            # Thread 1 starts creating t-1 and pauses inside create_instance.
            t1 = threading.Thread(target=worker, args=("t-1",))
            t1.start()
            self.assertTrue(entered_create.wait(timeout=5.0))

            # Thread 2 asks for DIFFERENT scope t-2 while replicas=1 is reserved -> must fail immediately!
            t2 = threading.Thread(target=worker, args=("t-2",))
            t2.start()
            t2.join(timeout=5.0)
            self.assertEqual(len(errors), 1)
            self.assertIn("capacity", str(errors[0]).lower())

            # Thread 3 asks for SAME scope t-1 -> waits on in-flight creation and reuses the single instance!
            t3 = threading.Thread(target=worker, args=("t-1",))
            t3.start()
            allow_create.set()
            t1.join(timeout=5.0)
            t3.join(timeout=5.0)

            self.assertEqual(len(results), 2)
            self.assertEqual(results[0], results[1])
            self.assertEqual(create_calls, 1)
            self.assertEqual(len(_DeerFlowMockServer.instances), 1)
        finally:
            allow_create.set()
            provider.shutdown()

    def test_release_failure_retains_tracking_for_shutdown_retry(self):
        from sandbox import SandboxClient, SandboxError

        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove = client.remove_instance
        fail_remove = True

        def flaky_remove(iid: str):
            if fail_remove:
                raise SandboxError(500, "transient delete error")
            return orig_remove(iid)

        client.remove_instance = flaky_remove  # type: ignore[method-assign]
        provider = self.df_mod.DeerFlowSandboxProvider(client=client, replicas=1)
        try:
            sid = provider.acquire("t-rel", user_id="u-1")
            with self.assertRaises(SandboxError):
                provider.release(sid)
            # Capacity slot remains occupied while release is incomplete!
            with self.assertRaises(Exception) as cap_ctx:
                provider.acquire("t-other", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx.exception).lower())
            self.assertEqual(len(_DeerFlowMockServer.instances), 1)

            # Once server recovers, shutdown() retries releasing and deletes the instance!
            fail_remove = False
            provider.shutdown()
            self.assertEqual(_DeerFlowMockServer.instances, {})
        finally:
            fail_remove = False
            provider.shutdown()

    def test_spec_preparation_error_never_leaks_reservation(self):
        provider = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            replicas=1,
        )
        try:
            # Unencodable UTF-8 surrogate must fail BEFORE reserving capacity or pending scope.
            with self.assertRaises(UnicodeEncodeError):
                provider.acquire("\ud800", user_id="u-1")
            self.assertEqual(provider._reserved, 0)
            self.assertEqual(provider._pending_scopes, {})
            # Subsequent normal acquire still succeeds with replicas=1.
            sid = provider.acquire("t-clean", user_id="u-1")
            self.assertIsNotNone(provider.get(sid))
        finally:
            provider.shutdown()

    def test_failed_releases_and_orphans_conserve_physical_replicas_capacity(self):
        from sandbox import SandboxClient, SandboxError

        # Part A (N-P1-04): Same-scope repeated failed releases keep BOTH physical instance_ids
        # tracked without overwriting, block capacity at replicas=2, and clean up both on shutdown.
        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove = client.remove_instance
        fail_remove = True

        def flaky_remove(iid: str):
            if fail_remove:
                raise SandboxError(500, "delete down")
            return orig_remove(iid)

        client.remove_instance = flaky_remove  # type: ignore[method-assign]
        provider = self.df_mod.DeerFlowSandboxProvider(client=client, replicas=2)
        try:
            sid1 = provider.acquire("t-same", user_id="u-1")
            with self.assertRaises(SandboxError):
                provider.release(sid1)
            sid2 = provider.acquire("t-same", user_id="u-1")
            self.assertEqual(sid1, sid2)
            with self.assertRaises(SandboxError):
                provider.release(sid2)
            # Two unreleased physical instances now occupy all 2 replicas!
            self.assertEqual(len(provider._releasing_instances), 2)
            with self.assertRaises(Exception) as cap_ctx:
                provider.acquire("t-same", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx.exception).lower())

            fail_remove = False
            provider.shutdown()
            self.assertEqual(_DeerFlowMockServer.instances, {})
            self.assertEqual(provider._releasing_instances, {})
        finally:
            fail_remove = False
            provider.shutdown()

        # Part B (N-P1-04): Start failure + remove failure produces orphan that STILL counts toward replicas=1.
        _DeerFlowMockServer.instances.clear()
        client2 = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove2 = client2.remove_instance
        fail_remove2 = True

        def fail_start(_iid: str):
            raise SandboxError(500, "start down")

        def flaky_remove2(iid: str):
            if fail_remove2:
                raise SandboxError(500, "delete down")
            return orig_remove2(iid)

        client2.start_instance = fail_start  # type: ignore[method-assign]
        client2.remove_instance = flaky_remove2  # type: ignore[method-assign]
        provider2 = self.df_mod.DeerFlowSandboxProvider(client=client2, replicas=1)
        try:
            with self.assertRaises(SandboxError):
                provider2.acquire("t-orphan-1", user_id="u-1")
            self.assertEqual(len(provider2._orphan_instances), 1)
            self.assertEqual(provider2._reserved, 0)
            # Second acquire MUST be blocked by capacity because the orphan still consumes the 1 replica!
            with self.assertRaises(Exception) as cap_ctx2:
                provider2.acquire("t-orphan-2", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx2.exception).lower())
            self.assertEqual(len(_DeerFlowMockServer.instances), 1)

            fail_remove2 = False
            provider2.shutdown()
            self.assertEqual(_DeerFlowMockServer.instances, {})
            self.assertEqual(provider2._orphan_instances, set())
        finally:
            fail_remove2 = False
            provider2.shutdown()

    def test_release_interrupt_stop_timeout_and_shutdown_wait_conserve_capacity(self):
        from sandbox import SandboxClient, SandboxError

        # 1. P1-01: KeyboardInterrupt during remove_instance MUST keep physical instance tracked.
        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove = client.remove_instance
        interrupt_once = True

        def interrupting_remove(iid: str):
            nonlocal interrupt_once
            if interrupt_once:
                interrupt_once = False
                raise KeyboardInterrupt("simulated interrupt during remove")
            return orig_remove(iid)

        client.remove_instance = interrupting_remove  # type: ignore[method-assign]
        provider = self.df_mod.DeerFlowSandboxProvider(client=client, replicas=1)
        try:
            sid = provider.acquire("t-int", user_id="u-1")
            with self.assertRaises(KeyboardInterrupt):
                provider.release(sid)
            self.assertEqual(len(provider._releasing_instances), 1)
            self.assertEqual(len(_DeerFlowMockServer.instances), 1)
            with self.assertRaises(Exception) as cap_ctx:
                provider.acquire("t-int-2", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx.exception).lower())
            provider.shutdown()
            self.assertEqual(_DeerFlowMockServer.instances, {})
            self.assertEqual(provider._releasing_instances, {})
        finally:
            provider.shutdown()

        # 2. P2-05: stop_instance timeout followed by successful remove_instance releases capacity immediately.
        _DeerFlowMockServer.instances.clear()
        client2 = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")

        def timeout_stop(_iid: str):
            raise TimeoutError("stop response timeout")

        client2.stop_instance = timeout_stop  # type: ignore[method-assign]
        provider2 = self.df_mod.DeerFlowSandboxProvider(client=client2, replicas=1)
        try:
            sid1 = provider2.acquire("t-stop-to", user_id="u-1")
            provider2.release(sid1)
            self.assertEqual(_DeerFlowMockServer.instances, {})
            self.assertEqual(provider2._releasing_instances, {})
            # Capacity MUST be free now for a new acquire!
            sid2 = provider2.acquire("t-stop-to-2", user_id="u-1")
            self.assertIsNotNone(provider2.get(sid2))
        finally:
            provider2.shutdown()

        # 3. P3-02: Concurrent shutdown() waits for in-flight release to complete before returning.
        _DeerFlowMockServer.instances.clear()
        client3 = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove3 = client3.remove_instance
        entered_remove = threading.Event()
        allow_remove = threading.Event()

        def blocking_remove(iid: str):
            entered_remove.set()
            allow_remove.wait(timeout=5.0)
            return orig_remove3(iid)

        client3.remove_instance = blocking_remove  # type: ignore[method-assign]
        provider3 = self.df_mod.DeerFlowSandboxProvider(client=client3, replicas=1)
        try:
            sid = provider3.acquire("t-drain", user_id="u-1")
            rel_thread = threading.Thread(target=provider3.release, args=(sid,))
            rel_thread.start()
            self.assertTrue(entered_remove.wait(timeout=5.0))

            shutdown_done = threading.Event()

            def run_shutdown():
                provider3.shutdown()
                shutdown_done.set()

            sd_thread = threading.Thread(target=run_shutdown)
            sd_thread.start()
            # shutdown() must NOT return while in-flight remove is still blocked.
            self.assertFalse(shutdown_done.wait(timeout=0.05))
            allow_remove.set()
            rel_thread.join(timeout=5.0)
            sd_thread.join(timeout=5.0)
            self.assertTrue(shutdown_done.is_set())
            self.assertEqual(_DeerFlowMockServer.instances, {})
            self.assertEqual(provider3._releasing_instances, {})
        finally:
            allow_remove.set()
            provider3.shutdown()

        # 4. N-P3-02: shutdown() snapshots A & B while active; while A is blocked, another
        #    thread calls release(B) which blocks and fails once. shutdown() MUST wait for
        #    B's in-flight release AND retry B before returning!
        _DeerFlowMockServer.instances.clear()
        client4 = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove4 = client4.remove_instance
        a_entered = threading.Event()
        a_release = threading.Event()
        b_entered = threading.Event()
        b_release = threading.Event()
        b_attempts = 0
        b_lock = threading.Lock()
        iids_seen: dict[str, str] = {}

        def coordinated_remove(iid: str):
            nonlocal b_attempts
            if iid == iids_seen["A"]:
                a_entered.set()
                a_release.wait(timeout=5.0)
                return orig_remove4(iid)
            if iid == iids_seen["B"]:
                with b_lock:
                    b_attempts += 1
                    attempt = b_attempts
                if attempt == 1:
                    b_entered.set()
                    b_release.wait(timeout=5.0)
                    raise SandboxError(500, "first B remove failed")
                return orig_remove4(iid)
            return orig_remove4(iid)

        client4.remove_instance = coordinated_remove  # type: ignore[method-assign]
        provider4 = self.df_mod.DeerFlowSandboxProvider(client=client4, replicas=2)
        try:
            sid_a = provider4.acquire("t-a", user_id="u-1")
            sid_b = provider4.acquire("t-b", user_id="u-1")
            sb_a = provider4.get(sid_a)
            sb_b = provider4.get(sid_b)
            assert sb_a is not None and sb_b is not None
            iids_seen["A"] = sb_a.instance_id
            iids_seen["B"] = sb_b.instance_id

            sd4_done = threading.Event()

            def run_sd4():
                provider4.shutdown()
                sd4_done.set()

            t_sd4 = threading.Thread(target=run_sd4)
            t_sd4.start()
            self.assertTrue(a_entered.wait(timeout=5.0))

            # Concurrently release B while shutdown is blocked on A.
            b_errors: list[BaseException] = []

            def run_rel_b():
                try:
                    provider4.release(sid_b)
                except BaseException as exc:  # noqa: BLE001
                    b_errors.append(exc)

            t_rel_b = threading.Thread(target=run_rel_b)
            t_rel_b.start()
            self.assertTrue(b_entered.wait(timeout=5.0))

            # Let A finish while B is still blocked: shutdown MUST stay blocked waiting on B!
            a_release.set()
            self.assertFalse(sd4_done.wait(timeout=0.05))

            # Unblock B (attempt 1 fails): shutdown MUST retry B (attempt 2 succeeds)!
            b_release.set()
            t_rel_b.join(timeout=5.0)
            t_sd4.join(timeout=5.0)
            self.assertTrue(sd4_done.is_set())
            self.assertEqual(len(b_errors), 1)
            self.assertEqual(b_attempts, 2)
            self.assertEqual(_DeerFlowMockServer.instances, {})
            self.assertEqual(provider4._releasing_instances, {})
        finally:
            a_release.set()
            b_release.set()
            provider4.shutdown()

    def test_workspace_key_v2_empty_thread_busy_retry_and_protected_remove(self):
        from sandbox.client import SandboxClient, SandboxError

        # 1. v2 volume key encoding eliminates ':' delimiter ambiguity, and anonymous
        #    sessions derive workspace identity from full UUIDv4 rather than the 6-char display suffix
        #    (verified with deterministic UUIDs sharing identical first 6 hex chars for both v1 and v2).
        import uuid as _uuid_mod
        from unittest.mock import patch

        for key_ver in ("v1", "v2"):
            p_ver = self.df_mod.DeerFlowSandboxProvider(
                client=SandboxClient(endpoint=f"http://127.0.0.1:{self.port}"),
                volume_key_version=key_ver,
            )
            try:
                if key_ver == "v2":
                    _, spec_a = p_ver._prepare_instance_spec("c", "a:b")
                    _, spec_b = p_ver._prepare_instance_spec("b:c", "a")
                    self.assertNotEqual(spec_a["workspace_volume"], spec_b["workspace_volume"])
                    self.assertEqual(len(spec_a["workspace_volume"]), len("df-ws-") + 32)

                # Two anonymous calls whose UUIDs have identical 6-char prefix ("deadbe")
                # must produce identical display suffix yet distinct workspace_volume!
                u_id1 = _uuid_mod.UUID("11111111-1111-4111-8111-111111111111")
                u_ws1 = _uuid_mod.UUID("deadbe00-0000-4000-8000-000000000001")
                u_id2 = _uuid_mod.UUID("22222222-2222-4222-8222-222222222222")
                u_ws2 = _uuid_mod.UUID("deadbeff-ffff-4fff-8fff-ffffffffffff")
                with patch.object(self.df_mod.uuid, "uuid4", side_effect=[u_id1, u_ws1, u_id2, u_ws2]):
                    _, anon1 = p_ver._prepare_instance_spec(None, "u1")
                    _, anon2 = p_ver._prepare_instance_spec(None, "u1")
                self.assertEqual(anon1["name"].rsplit("-", 1)[-1], "deadbe")
                self.assertEqual(anon2["name"].rsplit("-", 1)[-1], "deadbe")
                self.assertNotEqual(anon1["workspace_volume"], anon2["workspace_volume"])
            finally:
                p_ver.shutdown()

        # 2. Empty thread_id="" behaves consistently as unscoped (not colliding with scope_key).
        p_empty = self.df_mod.DeerFlowSandboxProvider(
            client=SandboxClient(endpoint=f"http://127.0.0.1:{self.port}"),
        )
        try:
            sid1 = p_empty.acquire("", user_id="u-1")
            sid2 = p_empty.acquire("", user_id="u-1")
            self.assertNotEqual(sid1, sid2)
            p_empty.release(sid1)
            p_empty.release(sid2)
        finally:
            p_empty.shutdown()

        # 3. Transient 409 instance.workspace_busy is retried with bounded backoff.
        _DeerFlowMockServer.instances.clear()
        client_busy = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_create = client_busy.create_instance
        busy_remaining = {"n": 2}

        def flaky_create(spec):
            if busy_remaining["n"] > 0:
                busy_remaining["n"] -= 1
                raise SandboxError(
                    409,
                    "workspace busy",
                    {"code": "instance.workspace_busy", "message": "workspace is attached to another instance"},
                )
            return orig_create(spec)

        client_busy.create_instance = flaky_create  # type: ignore[method-assign]
        p_busy = self.df_mod.DeerFlowSandboxProvider(
            client=client_busy,
            workspace_busy_retries=3,
            workspace_busy_backoff=0.01,
        )
        try:
            sid = p_busy.acquire("t-busy", user_id="u-1")
            self.assertIsNotNone(p_busy.get(sid))
            self.assertEqual(busy_remaining["n"], 0)
            p_busy.release(sid)
        finally:
            p_busy.shutdown()

        # 4. 409 instance.workspace_protected on remove preserves unreleased tracking and surfaces error.
        _DeerFlowMockServer.instances.clear()
        client_prot = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_remove = client_prot.remove_instance
        protect_flag = {"on": True}

        def protected_remove(iid: str):
            if protect_flag["on"]:
                raise SandboxError(
                    409,
                    "workspace protected",
                    {"code": "instance.workspace_protected", "message": "uncommitted data"},
                )
            return orig_remove(iid)

        client_prot.remove_instance = protected_remove  # type: ignore[method-assign]
        p_prot = self.df_mod.DeerFlowSandboxProvider(client=client_prot, replicas=1)
        try:
            sid = p_prot.acquire("t-prot", user_id="u-1")
            with self.assertRaises(SandboxError) as ctx_err:
                p_prot.release(sid)
            self.assertEqual(ctx_err.exception.status, 409)
            self.assertEqual(len(p_prot._releasing_instances), 1)
            # Once protection clears, shutdown cleans it up.
            protect_flag["on"] = False
            p_prot.shutdown()
            self.assertEqual(p_prot._releasing_instances, {})
        finally:
            protect_flag["on"] = False
            p_prot.shutdown()


if __name__ == "__main__":
    unittest.main()

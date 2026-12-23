"""Unit tests for the DeerFlow SandboxProvider adapter (sandbox.deerflow).

Runs cleanly both with the real ``deerflow-harness`` installed and in a
zero-dependency environment (via minimal contract-matching stubs).
"""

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
from unittest import mock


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
    workspaces: dict[str, dict] = {}
    workspace_generations: dict[str, int] = {}
    snapshots: dict[str, dict] = {}
    code_contexts: dict[str, dict] = {}
    exec_calls: list[dict] = []
    destroy_queries: list[str] = []
    files: dict[str, bytes] = {}
    bootstrap_fail = False
    snapshot_fail = False

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code, payload, *, headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _ws_dto(self, ws_id: str) -> dict:
        ws = self.workspaces[ws_id]
        slots = [
            {
                "capability": cap,
                "slot_id": info["slot_id"],
                "access_mode": info.get("access_mode", "control"),
                "state": "ready",
                "web_accessible": False,
                "created_at": "2026-12-18T00:00:00Z",
            }
            for cap, info in sorted(ws["slots"].items())
        ]
        return {
            "id": ws_id,
            "generation": ws["generation"],
            "state": "ready",
            "slots": slots,
            "created_at": "2026-12-18T00:00:00Z",
            "updated_at": "2026-12-18T00:00:00Z",
        }

    def _handle_exec(self, body: dict) -> dict:
        cmd = body.get("command", "")
        if "mkdir -p /mnt/user-data/workspace" in cmd:
            if self.bootstrap_fail:
                return {"stdout": "", "stderr": "Permission denied", "exit_code": 1}
            return {"stdout": "", "stderr": "", "exit_code": 0}
        if "FAIL_CMD" in cmd:
            return {"stdout": "", "stderr": "boom\n", "exit_code": 7}
        if "ECHO_CAP" in cmd:
            return {"stdout": f"cap={body.get('capability', '')}", "stderr": "", "exit_code": 0}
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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/composable/capabilities":
            self._send(
                200,
                {
                    "success": True,
                    "data": [
                        {
                            "id": "coding-dev",
                            "adapter": "exec",
                            "workspace_mount_mode": "rw",
                            "web_accessible": False,
                            "description": "Lean CLI base",
                            "supported_access_modes": ["control"],
                            "default_access_mode": "control",
                        },
                        {
                            "id": "coding-dev-warm",
                            "adapter": "exec",
                            "workspace_mount_mode": "none",
                            "web_accessible": False,
                            "description": "Pre-warmed stateless CLI slot",
                            "supported_access_modes": ["control"],
                            "default_access_mode": "control",
                        },
                        {
                            "id": "coding",
                            "adapter": "exec",
                            "workspace_mount_mode": "rw",
                            "web_accessible": False,
                            "description": "Minimal Alpine coding slot",
                            "supported_access_modes": ["control"],
                            "default_access_mode": "control",
                        },
                    ],
                },
            )
            return
        if path == "/composable/snapshots":
            self._send(200, {"success": True, "data": list(self.snapshots.values())})
            return
        m_ws_snaps = re.fullmatch(r"/composable/workspaces/([^/]+)/snapshots", path)
        if m_ws_snaps:
            ws_id = m_ws_snaps.group(1)
            items = [s for s in self.snapshots.values() if s["workspace_id"] == ws_id]
            self._send(200, {"success": True, "data": items})
            return
        m_ws_cc = re.fullmatch(r"/composable/workspaces/([^/]+)/code/contexts", path)
        if m_ws_cc:
            ws_id = m_ws_cc.group(1)
            items = [c for c in self.code_contexts.values() if c["workspace_id"] == ws_id]
            self._send(200, {"success": True, "data": items})
            return
        m_ws = re.fullmatch(r"/composable/workspaces/([^/]+)", path)
        if m_ws:
            ws_id = m_ws.group(1)
            if ws_id not in self.workspaces:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            dto = self._ws_dto(ws_id)
            self._send(200, {"success": True, "data": dto}, headers={"ETag": f'"{dto["generation"]}"'})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if path == "/instances":
            iid = f"inst-{len(self.instances) + 1}"
            self.instances[iid] = body
            self._send(200, {"success": True, "data": {"id": iid}})
            return
        if path.startswith("/instances/") and path.endswith("/start"):
            self._send(200, {"success": True, "data": {"state": "running"}})
            return
        if path.startswith("/instances/") and path.endswith("/stop"):
            self._send(200, {"success": True, "data": {"state": "stopped"}})
            return
        if path.startswith("/instances/") and path.endswith("/exec"):
            self.exec_calls.append(body)
            self._send(200, {"success": True, "data": self._handle_exec(body)})
            return
        if path == "/composable/workspaces":
            ws_id = body["id"]
            if ws_id in self.workspaces:
                self._send(409, {"code": "instance.already_exists", "message": "workspace already exists"})
                return
            gen = self.workspace_generations.get(ws_id, 0) + 1
            self.workspace_generations[ws_id] = gen
            slots = {}
            for cap in body.get("capabilities", []):
                slots[cap] = {"slot_id": f"slot-{ws_id}-{cap}-{gen}", "access_mode": "control"}
            self.workspaces[ws_id] = {"generation": gen, "slots": slots}
            dto = self._ws_dto(ws_id)
            self._send(200, {"success": True, "data": dto}, headers={"ETag": f'"{gen}"'})
            return
        m_exec = re.fullmatch(r"/composable/workspaces/([^/]+)/exec", path)
        if m_exec:
            ws_id = m_exec.group(1)
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            if body.get("expected_generation", ws["generation"]) != ws["generation"]:
                self._send(409, {"code": "instance.stale_generation"})
                return
            cap = body.get("capability") or "coding"
            auto_attached = cap not in ws["slots"]
            if auto_attached:
                ws["slots"][cap] = {"slot_id": f"slot-{ws_id}-{cap}-{ws['generation']}", "access_mode": "control"}
            self.exec_calls.append(body)
            exec_res = self._handle_exec(body)
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "workspace_id": ws_id,
                        "workspace_generation": ws["generation"],
                        "capability": cap,
                        "provided_by": cap,
                        "slot_id": ws["slots"][cap]["slot_id"],
                        "auto_attached": auto_attached,
                        "result": exec_res,
                    },
                },
                headers={"ETag": f'"{ws["generation"]}"'},
            )
            return
        m_ensure = re.fullmatch(r"/composable/workspaces/([^/]+)/capabilities/([^/]+)/ensure", path)
        if m_ensure:
            ws_id, cap = m_ensure.group(1), m_ensure.group(2)
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            reused = cap in ws["slots"]
            if not reused:
                ws["slots"][cap] = {
                    "slot_id": f"slot-{ws_id}-{cap}-{ws['generation']}",
                    "access_mode": body.get("access_mode") or "control",
                }
            slot = {
                "capability": cap,
                "slot_id": ws["slots"][cap]["slot_id"],
                "access_mode": ws["slots"][cap]["access_mode"],
                "state": "ready",
                "web_accessible": False,
                "created_at": "2026-12-18T00:00:00Z",
            }
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "workspace_id": ws_id,
                        "workspace_generation": ws["generation"],
                        "requested_capability": cap,
                        "provided_by": cap,
                        "reused": reused,
                        "slot": slot,
                    },
                },
                headers={"ETag": f'"{ws["generation"]}"'},
            )
            return
        m_slots = re.fullmatch(r"/composable/workspaces/([^/]+)/slots", path)
        if m_slots:
            ws_id = m_slots.group(1)
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            cap = body["capability"]
            mode = body.get("access_mode") or "control"
            ws["slots"][cap] = {"slot_id": f"slot-{ws_id}-{cap}-{ws['generation']}", "access_mode": mode}
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "capability": cap,
                        "slot_id": ws["slots"][cap]["slot_id"],
                        "access_mode": mode,
                        "state": "ready",
                        "web_accessible": False,
                        "created_at": "2026-12-18T00:00:00Z",
                    },
                },
            )
            return
        m_snap_create = re.fullmatch(r"/composable/workspaces/([^/]+)/snapshots", path)
        if m_snap_create:
            ws_id = m_snap_create.group(1)
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            if self.snapshot_fail:
                self._send(400, {"code": "instance.unsupported", "message": "snapshots unsupported"})
                return
            snap_id = f"snap-{len(self.snapshots) + 1}"
            snap = {
                "snapshot_id": snap_id,
                "workspace_id": ws_id,
                "workspace_generation": ws["generation"],
                "name": body.get("name", ""),
                "description": body.get("description", ""),
                "sha256": "sha256:" + "a" * 64,
                "archive_bytes": 512,
                "expanded_bytes": 1024,
                "entry_count": len(self.files),
                "created_at": "2026-12-18T00:00:00Z",
            }
            self.snapshots[snap_id] = snap
            self._send(200, {"success": True, "data": snap})
            return
        m_snap_restore = re.fullmatch(r"/composable/workspaces/([^/]+)/snapshots/([^/]+)/restore", path)
        if m_snap_restore:
            ws_id, snap_id = m_snap_restore.group(1), m_snap_restore.group(2)
            if ws_id not in self.workspaces or snap_id not in self.snapshots:
                self._send(404, {"code": "instance.not_found", "message": "not found"})
                return
            self._send(200, {"success": True, "data": self.snapshots[snap_id]})
            return
        m_cc_create = re.fullmatch(r"/composable/workspaces/([^/]+)/code/contexts", path)
        if m_cc_create:
            ws_id = m_cc_create.group(1)
            ws = self.workspaces.get(ws_id)
            if ws is None:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            cid = f"ctx-{len(self.code_contexts) + 1}"
            cap = body.get("capability") or "coding-dev"
            info = {
                "context_id": cid,
                "workspace_id": ws_id,
                "workspace_generation": ws["generation"],
                "capability": cap,
                "provided_by": cap,
                "slot_id": ws["slots"].get(cap, {}).get("slot_id", f"slot-{ws_id}-{cap}"),
                "language": body.get("language", "python"),
                "auto_attached": False,
                "cwd": body.get("cwd", "/mnt/user-data/workspace"),
                "execution_count": 0,
            }
            self.code_contexts[cid] = info
            self._send(200, {"success": True, "data": info}, headers={"ETag": f'"{ws["generation"]}"'})
            return
        m_cc_exec = re.fullmatch(r"/composable/workspaces/([^/]+)/code/contexts/([^/]+)/execute", path)
        if m_cc_exec:
            ws_id, cid = m_cc_exec.group(1), m_cc_exec.group(2)
            ctx = self.code_contexts.get(cid)
            if ctx is None or ctx["workspace_id"] != ws_id:
                self._send(404, {"code": "instance.not_found", "message": "context not found"})
                return
            ctx["execution_count"] += 1
            self._send(
                200,
                {
                    "success": True,
                    "data": {
                        "context_id": cid,
                        "workspace_id": ws_id,
                        "capability": ctx["capability"],
                        "provided_by": ctx["provided_by"],
                        "slot_id": ctx["slot_id"],
                        "execution_count": ctx["execution_count"],
                        "stdout": f"executed:{body.get('code', '')}",
                        "stderr": "",
                        "result": "42",
                        "duration_ms": 2,
                    },
                },
            )
            return
        m_cc_reset = re.fullmatch(r"/composable/workspaces/([^/]+)/code/contexts/([^/]+)/reset", path)
        if m_cc_reset:
            ws_id, cid = m_cc_reset.group(1), m_cc_reset.group(2)
            ctx = self.code_contexts.get(cid)
            if ctx is None or ctx["workspace_id"] != ws_id:
                self._send(404, {"code": "instance.not_found", "message": "context not found"})
                return
            ctx["execution_count"] = 0
            self._send(200, {"success": True, "data": ctx})
            return
        self._send(404, {"error": "not found"})

    def do_DELETE(self):
        path, _, query = self.path.partition("?")
        if path.startswith("/instances/"):
            iid = path.split("/", 2)[2]
            self.instances.pop(iid, None)
            self._send(200, {"success": True, "data": {"id": iid}})
            return
        m_slot = re.fullmatch(r"/composable/workspaces/([^/]+)/slots/([^/]+)", path)
        if m_slot:
            ws_id, cap = m_slot.group(1), m_slot.group(2)
            ws = self.workspaces.get(ws_id)
            if ws is None or cap not in ws["slots"]:
                self._send(404, {"code": "instance.not_found", "message": "slot not found"})
                return
            ws["slots"].pop(cap, None)
            self._send(200, {"success": True, "data": {"workspace_id": ws_id, "capability": cap}})
            return
        m_cc_del = re.fullmatch(r"/composable/workspaces/([^/]+)/code/contexts/([^/]+)", path)
        if m_cc_del:
            cid = m_cc_del.group(2)
            self.code_contexts.pop(cid, None)
            self._send(200, {"success": True, "data": {"context_id": cid, "deleted": True}})
            return
        m_snap_del = re.fullmatch(r"/composable/snapshots/([^/]+)", path)
        if m_snap_del:
            snap_id = m_snap_del.group(1)
            self.snapshots.pop(snap_id, None)
            self._send(200, {"success": True, "data": {"snapshot_id": snap_id, "deleted": True}})
            return
        m_ws = re.fullmatch(r"/composable/workspaces/([^/]+)", path)
        if m_ws:
            ws_id = m_ws.group(1)
            self.destroy_queries.append(query)
            if ws_id not in self.workspaces:
                self._send(404, {"code": "instance.not_found", "message": "workspace not found"})
                return
            if query and query != f"expected_generation={self.workspaces[ws_id]['generation']}":
                self._send(409, {"code": "instance.stale_generation"})
                return
            self.workspaces.pop(ws_id, None)
            self._send(200, {"success": True, "data": {"id": ws_id}})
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
        _DeerFlowMockServer.workspaces.clear()
        _DeerFlowMockServer.workspace_generations.clear()
        _DeerFlowMockServer.snapshots.clear()
        _DeerFlowMockServer.code_contexts.clear()
        _DeerFlowMockServer.exec_calls.clear()
        _DeerFlowMockServer.destroy_queries.clear()
        _DeerFlowMockServer.files.clear()
        _DeerFlowMockServer.bootstrap_fail = False
        _DeerFlowMockServer.snapshot_fail = False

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

    def test_composable_backend_lifecycle_slots_snapshots_code_and_warm_routing(self):
        provider = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            api_token="test-token",
            default_env={"DEFAULT_K": "dval"},
            replicas=2,
            backend="composable",
            base_capability="coding-dev",
            warm_capability="coding-dev-warm",
            volume_key_version="v2",
        )
        try:
            self.assertEqual(provider.backend, "composable")
            self.assertEqual(provider.sandbox_network_mode(), "isolated")

            caps = provider.list_capabilities()
            self.assertEqual([c.id for c in caps], ["coding-dev", "coding-dev-warm", "coding"])

            # 1. Scoped persistent workspace uses base_capability="coding-dev" and deterministic workspace_id
            sid = provider.acquire("t-comp-1", user_id="u-1")
            self.assertEqual(provider.acquire("t-comp-1", user_id="u-1"), sid)
            sb = provider.get(sid)
            self.assertIsNotNone(sb)
            assert sb is not None
            self.assertEqual(sb.backend, "composable")
            self.assertEqual(sb.base_capability, "coding-dev")
            self.assertEqual(sb.workspace_id, sb.instance_id)
            self.assertEqual(sb.workspace_generation, 1)
            self.assertEqual(sb.workspace_etag, '"1"')
            self.assertIs(provider.get_scoped(sid, thread_id="t-comp-1", user_id="u-1"), sb)
            self.assertIsNone(provider.get_scoped(sid, thread_id="other", user_id="u-1"))

            # Standard DeerFlow Sandbox methods work transparently over /composable/workspaces/:id/exec
            out = sb.execute_command("ECHO_ENV", env={"CALL_K": "cval"}, timeout=30)
            self.assertEqual(str(out), "dval|cval")
            self.assertEqual(out.exit_code, 0)
            err_out = sb.execute_command("FAIL_CMD")
            self.assertEqual(err_out.exit_code, 7)

            sb.write_file("/mnt/user-data/workspace/note.txt", "a\nb\nc\n")
            self.assertEqual(sb.read_file("/mnt/user-data/workspace/note.txt", start_line=2, end_line=2), "b")
            self.assertEqual(sb.download_file("/mnt/user-data/workspace/note.txt"), b"a\nb\nc\n")
            with self.assertRaises(PermissionError):
                sb.download_file("/etc/passwd")

            # 2. On-demand capability slot ensure / execute / detach
            ens1 = provider.ensure_capability(sid, "coding")
            self.assertFalse(ens1.reused)
            self.assertEqual(ens1.provided_by, "coding")
            ens2 = sb.ensure_capability("coding")
            self.assertTrue(ens2.reused)
            cap_out = sb.execute_in_capability("coding", "ECHO_CAP")
            self.assertEqual(str(cap_out), "cap=coding")
            self.assertEqual(cap_out.exit_code, 0)
            det = provider.detach_capability(sid, "coding")
            self.assertEqual(det.capability, "coding")

            # 3. Stateful Python code context inside composable workspace
            cc = sb.create_code_context()
            self.assertEqual(cc.capability, "coding-dev")
            res = sb.execute_code(cc.context_id, "x = 42")
            self.assertEqual(res.result, "42")
            self.assertEqual(res.execution_count, 1)
            reset = sb.reset_code_context(cc.context_id)
            self.assertEqual(reset.execution_count, 0)
            deleted_cc = sb.delete_code_context(cc.context_id)
            self.assertTrue(deleted_cc.deleted)

            # 4. Workspace snapshot create / list / restore / delete
            snap = provider.create_snapshot(sid, name="ckpt-1", description="before edit")
            self.assertEqual(snap.workspace_id, sb.workspace_id)
            self.assertEqual(len(provider.list_snapshots(sid)), 1)
            restored = provider.restore_snapshot(sid, snap.snapshot_id)
            self.assertEqual(restored.snapshot_id, snap.snapshot_id)
            del_snap = provider.delete_snapshot(snap.snapshot_id)
            self.assertTrue(del_snap.deleted)
            self.assertEqual(provider.list_snapshots(sid), [])

            # 5. Ephemeral/anonymous acquire routes automatically to warm_capability ("coding-dev-warm")
            anon_sid = provider.acquire(None, user_id="u-1")
            anon_sb = provider.get(anon_sid)
            assert anon_sb is not None
            self.assertEqual(anon_sb.base_capability, "coding-dev-warm")
            self.assertIn("coding-dev-warm", _DeerFlowMockServer.workspaces[anon_sb.workspace_id]["slots"])

            # Capacity limit enforced across persistent + warm workspaces (replicas=2)
            with self.assertRaises(Exception) as cap_ctx:
                provider.acquire("t-comp-3", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx.exception).lower())

            # Release destroys workspace with expected_generation fencing and frees capacity
            ws_id_before = sb.workspace_id
            provider.release(sid)
            provider.release(anon_sid)
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
            self.assertIn("expected_generation=1", _DeerFlowMockServer.destroy_queries)

            # Re-acquiring the same (user_id, thread_id) maps to the exact same deterministic workspace_id
            sid_re = provider.acquire("t-comp-1", user_id="u-1")
            sb_re = provider.get(sid_re)
            assert sb_re is not None
            self.assertEqual(sb_re.workspace_id, ws_id_before)
            self.assertEqual(sb_re.workspace_generation, 2)
            provider.release(sid_re)
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
        finally:
            provider.shutdown()

    def test_composable_rollback_busy_retry_release_failure_and_auto_snapshot(self):
        from sandbox.client import SandboxClient, SandboxError

        # 1. Bootstrap failure destroys created composable workspace immediately
        _DeerFlowMockServer.bootstrap_fail = True
        p_boot = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            backend="composable",
        )
        try:
            with self.assertRaises(RuntimeError) as ctx:
                p_boot.acquire("t-boot-fail", user_id="u-1")
            self.assertIn("workspace bootstrap failed", str(ctx.exception))
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
        finally:
            _DeerFlowMockServer.bootstrap_fail = False
            p_boot.shutdown()

        # 2. 409 workspace_busy retry + destroy_workspace failure conservation + shutdown retry
        client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_create_ws = client.create_workspace
        orig_destroy_ws = client.destroy_workspace
        busy_left = {"n": 2}
        fail_destroy = {"on": True}

        def flaky_create_ws(ws_id, caps):
            if busy_left["n"] > 0:
                busy_left["n"] -= 1
                raise SandboxError(409, "busy", {"code": "instance.workspace_busy"})
            return orig_create_ws(ws_id, caps)

        def flaky_destroy_ws(ws_id, **kwargs):
            if fail_destroy["on"]:
                raise SandboxError(500, "destroy transient failure")
            return orig_destroy_ws(ws_id, **kwargs)

        client.create_workspace = flaky_create_ws  # type: ignore[method-assign]
        client.destroy_workspace = flaky_destroy_ws  # type: ignore[method-assign]
        p_comp = self.df_mod.DeerFlowSandboxProvider(
            client=client,
            backend="composable",
            replicas=1,
            workspace_busy_retries=3,
            workspace_busy_backoff=0.01,
            auto_snapshot_on_release=True,
        )
        try:
            sid = p_comp.acquire("t-retry", user_id="u-1")
            self.assertEqual(busy_left["n"], 0)
            # Even if snapshot fails on release, destroy is still attempted; when destroy fails, capacity stays held
            _DeerFlowMockServer.snapshot_fail = True
            with self.assertRaises(SandboxError):
                p_comp.release(sid)
            self.assertEqual(len(p_comp._releasing_instances), 1)
            with self.assertRaises(Exception) as cap_ctx:
                p_comp.acquire("t-other", user_id="u-1")
            self.assertIn("capacity", str(cap_ctx.exception).lower())

            fail_destroy["on"] = False
            p_comp.shutdown()
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
            self.assertEqual(p_comp._releasing_instances, {})
        finally:
            fail_destroy["on"] = False
            _DeerFlowMockServer.snapshot_fail = False
            p_comp.shutdown()

        # 3. Auto-snapshot on release succeeds when supported and still destroys workspace
        p_snap = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            backend="composable",
            auto_snapshot_on_release=True,
        )
        try:
            sid = p_snap.acquire("t-autosnap", user_id="u-1")
            p_snap.release(sid)
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
            self.assertEqual(len(_DeerFlowMockServer.snapshots), 1)
        finally:
            p_snap.shutdown()

    def test_composable_validation_and_instances_guard(self):
        with self.assertRaises(ValueError):
            self.df_mod.DeerFlowSandboxProvider(
                endpoint=f"http://127.0.0.1:{self.port}",
                backend="invalid",
            )
        with self.assertRaises(ValueError):
            self.df_mod.DeerFlowSandboxProvider(
                endpoint=f"http://127.0.0.1:{self.port}",
                backend="composable",
                initial_capabilities="coding-dev",  # type: ignore[arg-type]
            )
        p_inst = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            backend="instances",
        )
        try:
            with self.assertRaises(RuntimeError):
                p_inst.list_capabilities()
            sid = p_inst.acquire("t-inst-only", user_id="u-1")
            sb = p_inst.get(sid)
            assert sb is not None
            self.assertIsNone(sb.workspace_id)
            with self.assertRaises(RuntimeError):
                sb.ensure_capability("coding")
            with self.assertRaises(RuntimeError):
                sb.create_snapshot()
        finally:
            p_inst.shutdown()

    def test_composable_adopts_existing_persistent_workspace_after_restart(self):
        from sandbox.client import SandboxClient, SandboxError

        # 1. Pre-create a durable workspace directly on server (simulating an earlier
        #    provider process that exited/crashed without calling release()).
        raw_client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        p_probe = self.df_mod.DeerFlowSandboxProvider(
            client=raw_client,
            backend="composable",
            base_capability="coding-dev",
            initial_capabilities=["coding-dev", "coding"],
            volume_key_version="v2",
        )
        try:
            _, prep_spec = p_probe._prepare_composable_spec("t-recover", "u-1")
            ws_id = prep_spec["workspace_id"]
        finally:
            p_probe.shutdown()

        # Create workspace with only "coding-dev" initially (missing "coding" slot).
        created = raw_client.create_workspace(ws_id, ["coding-dev"])
        self.assertEqual(created.generation, 1)

        # 1b. By default (adopt_existing_workspace=False), another provider fails closed
        #     with 409 already_exists instead of hijacking a live peer's workspace.
        p_fail_closed = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            backend="composable",
            base_capability="coding-dev",
            volume_key_version="v2",
        )
        try:
            with self.assertRaises(SandboxError) as conflict_ctx:
                p_fail_closed.acquire("t-recover", user_id="u-1")
            self.assertEqual(conflict_ctx.exception.status, 409)
            self.assertIn(ws_id, _DeerFlowMockServer.workspaces)
        finally:
            p_fail_closed.shutdown()

        # 2. With adopt_existing_workspace=True, if bootstrap fails during adoption,
        #    the pre-existing workspace MUST NOT be destroyed!
        _DeerFlowMockServer.bootstrap_fail = True
        p_boot_adopt = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            backend="composable",
            base_capability="coding-dev",
            volume_key_version="v2",
            adopt_existing_workspace=True,
        )
        try:
            with self.assertRaises(RuntimeError):
                p_boot_adopt.acquire("t-recover", user_id="u-1")
            # Pre-existing workspace must still exist on the server and not be orphaned.
            self.assertIn(ws_id, _DeerFlowMockServer.workspaces)
            self.assertEqual(p_boot_adopt._orphan_instances, set())
            self.assertEqual(p_boot_adopt._instance_generations, {})
        finally:
            _DeerFlowMockServer.bootstrap_fail = False
            p_boot_adopt.shutdown()

        # 3. Fresh restarted single-owner provider with adopt_existing_workspace=True adopts
        #    existing workspace, ensures missing initial capabilities ("coding"), executes
        #    commands, and cleanly releases it.
        p_restarted = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}",
            backend="composable",
            base_capability="coding-dev",
            initial_capabilities=["coding-dev", "coding"],
            volume_key_version="v2",
            replicas=1,
            adopt_existing_workspace=True,
        )
        try:
            sid = p_restarted.acquire("t-recover", user_id="u-1")
            sb = p_restarted.get(sid)
            assert sb is not None
            self.assertEqual(sb.workspace_id, ws_id)
            self.assertEqual(sb.workspace_generation, 1)
            # Missing initial capability ("coding") was ensured onto the adopted workspace.
            self.assertIn("coding", _DeerFlowMockServer.workspaces[ws_id]["slots"])
            out = sb.execute_command("ECHO_CAP")
            self.assertEqual(str(out), "cap=coding-dev")
            p_restarted.release(sid)
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
        finally:
            p_restarted.shutdown()

        # 4. Concurrent delete race: create_workspace gets 409 already_exists, then
        #    inspect_workspace returns 404 -> retries create_workspace and succeeds.
        race_client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_create_ws = race_client.create_workspace
        orig_inspect_ws = race_client.inspect_workspace
        race_fired = {"done": False}

        def racy_create(wid, caps):
            if not race_fired["done"]:
                race_fired["done"] = True
                raise SandboxError(409, "exists", {"code": "instance.already_exists"})
            return orig_create_ws(wid, caps)

        def racy_inspect(wid):
            return orig_inspect_ws(wid)  # 404 because mock server doesn't have wid

        race_client.create_workspace = racy_create  # type: ignore[method-assign]
        race_client.inspect_workspace = racy_inspect  # type: ignore[method-assign]
        p_race = self.df_mod.DeerFlowSandboxProvider(
            client=race_client,
            backend="composable",
            workspace_busy_retries=2,
            workspace_busy_backoff=0.01,
            adopt_existing_workspace=True,
        )
        try:
            sid_r = p_race.acquire("t-race-del", user_id="u-1")
            self.assertIsNotNone(p_race.get(sid_r))
            p_race.release(sid_r)
        finally:
            p_race.shutdown()

        # 5. Unfinished release for same deterministic workspace_id prevents clobbering
        #    _releasing_instances / _instance_generations during concurrent/subsequent acquire.
        stuck_client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}")
        orig_destroy = stuck_client.destroy_workspace
        fail_dest = {"on": True}

        def stuck_destroy(wid, **kwargs):
            if fail_dest["on"]:
                raise SandboxError(500, "stuck destroy")
            return orig_destroy(wid, **kwargs)

        stuck_client.destroy_workspace = stuck_destroy  # type: ignore[method-assign]
        p_stuck = self.df_mod.DeerFlowSandboxProvider(
            client=stuck_client,
            backend="composable",
            replicas=2,
        )
        try:
            sid_s = p_stuck.acquire("t-stuck", user_id="u-1")
            with self.assertRaises(SandboxError):
                p_stuck.release(sid_s)
            # Re-acquiring the exact same scope while its release is unfinished must fail 409 busy.
            with self.assertRaises(SandboxError) as busy_ctx:
                p_stuck.acquire("t-stuck", user_id="u-1")
            self.assertEqual(busy_ctx.exception.status, 409)
            fail_dest["on"] = False
            p_stuck.shutdown()
            self.assertEqual(_DeerFlowMockServer.workspaces, {})
        finally:
            fail_dest["on"] = False
            p_stuck.shutdown()

    def test_composable_adopt_multi_capability_tracks_generation_and_refreshes_etag(self) -> None:
        """Adopting an existing workspace that lacks >=2 capabilities must advance
        expected_generation across each ensure_capability call and refresh ws generation/etag
        so subsequent release(expected_generation=...) succeeds."""
        from sandbox.client import (
            ComposableEnsureResult,
            ComposableSlot,
            ComposableWorkspace,
            SandboxError,
        )

        state = {
            "generation": 1,
            "slots": {
                "coding-dev": ComposableSlot(
                    capability="coding-dev",
                    slot_id="slot-ws-coding-dev-1",
                    state="ready",
                    web_accessible=False,
                    created_at="2026-12-21T00:00:00Z",
                )
            },
            "destroyed": False,
        }
        ensure_gens: list[int | None] = []
        destroy_gens: list[int | None] = []

        class _StrictGenClient:
            def create_workspace(self, wid: str, caps):
                raise SandboxError(409, "exists", {"code": "instance.already_exists"})

            def inspect_workspace(self, wid: str) -> ComposableWorkspace:
                gen = state["generation"]
                return ComposableWorkspace(
                    id=wid,
                    state="ready",
                    generation=gen,
                    slots=tuple(state["slots"].values()),
                    created_at="2026-12-21T00:00:00Z",
                    updated_at="2026-12-21T00:00:00Z",
                    etag=f'"{gen}"',
                )

            def ensure_capability(self, wid: str, cap: str, *, expected_generation: int | None = None, **kwargs):
                ensure_gens.append(expected_generation)
                if expected_generation is not None and expected_generation != state["generation"]:
                    raise SandboxError(409, "stale generation", {"code": "instance.stale_generation"})
                state["generation"] += 1
                slot = ComposableSlot(
                    capability=cap,
                    slot_id=f"slot-{wid}-{cap}-{state['generation']}",
                    state="ready",
                    web_accessible=False,
                    created_at="2026-12-21T00:00:00Z",
                )
                state["slots"][cap] = slot
                return ComposableEnsureResult(
                    workspace_id=wid,
                    workspace_generation=state["generation"],
                    requested_capability=cap,
                    provided_by=cap,
                    reused=False,
                    slot=slot,
                    etag=f'"{state["generation"]}"',
                )

            def exec_in_workspace(self, wid: str, command: str, **kwargs):
                return self._exec_result()

            def _exec_result(self):
                from sandbox.client import ComposableWorkspaceExecResult, ExecResult
                return ComposableWorkspaceExecResult(
                    workspace_id="ws",
                    workspace_generation=state["generation"],
                    capability="coding-dev",
                    provided_by="coding-dev",
                    slot_id="slot-ws-coding-dev-1",
                    auto_attached=False,
                    result=ExecResult(stdout="ok", stderr="", exit_code=0),
                )

            def destroy_workspace(self, wid: str, *, expected_generation: int | None = None, **kwargs):
                destroy_gens.append(expected_generation)
                if expected_generation is not None and expected_generation != state["generation"]:
                    raise SandboxError(409, "stale generation", {"code": "instance.stale_generation"})
                state["destroyed"] = True

        provider = self.df_mod.DeerFlowSandboxProvider(
            client=_StrictGenClient(),
            backend="composable",
            base_capability="coding-dev",
            initial_capabilities=["coding-dev", "coding", "browser"],
            volume_key_version="v2",
            replicas=1,
            adopt_existing_workspace=True,
        )
        try:
            sid = provider.acquire("t-multi-adopt", user_id="u-1")
            sb = provider.get(sid)
            assert sb is not None
            # Two missing capabilities ensured sequentially with advancing expected_generation 1 -> 2.
            self.assertEqual(ensure_gens, [1, 2])
            self.assertEqual(sb.workspace_generation, 3)
            self.assertEqual(sb.workspace_etag, '"3"')
            provider.release(sid)
            self.assertEqual(destroy_gens, [3])
            self.assertTrue(state["destroyed"])
        finally:
            provider.shutdown()

    def test_composable_network_policy_ref_and_adopt_guard(self):
        from sandbox.client import (
            ComposableSlot,
            ComposableWorkspace,
            ComposableWorkspaceExecResult,
            ExecResult,
            SandboxError,
        )

        # Reject network_policy_ref on legacy /instances backend (fail closed).
        with self.assertRaises(ValueError):
            self.df_mod.DeerFlowSandboxProvider(
                endpoint=f"http://127.0.0.1:{self.port}",
                backend="instances",
                network_policy_ref="public-web",
            )

        recorded_refs: list[str | None] = []

        class _PolicyClient:
            def create_workspace(self, wid: str, capabilities, *, network_policy_ref=None):
                recorded_refs.append(network_policy_ref)
                if wid.endswith("mismatch"):
                    raise SandboxError(409, "already exists", {"code": "instance.already_exists"})
                return ComposableWorkspace(
                    id=wid,
                    generation=1,
                    state="ready",
                    network_policy_ref=network_policy_ref,
                    slots=(
                        ComposableSlot(
                            capability=capabilities[0],
                            slot_id=f"slot-{wid}-1",
                            state="ready",
                            web_accessible=False,
                            created_at="2026-12-22T00:00:00Z",
                        ),
                    ),
                    created_at="2026-12-22T00:00:00Z",
                    updated_at="2026-12-22T00:00:00Z",
                    etag='"1"',
                )

            def inspect_workspace(self, wid: str):
                return ComposableWorkspace(
                    id=wid,
                    generation=1,
                    state="ready",
                    network_policy_ref="other-policy",
                    slots=(),
                    created_at="2026-12-22T00:00:00Z",
                    updated_at="2026-12-22T00:00:00Z",
                    etag='"1"',
                )

            def exec_in_workspace(self, wid: str, command: str, **kwargs):
                return ComposableWorkspaceExecResult(
                    workspace_id=wid,
                    workspace_generation=1,
                    capability="coding-dev",
                    provided_by="coding-dev",
                    slot_id=f"slot-{wid}-1",
                    auto_attached=False,
                    result=ExecResult(stdout="ok", stderr="", exit_code=0),
                )

            def destroy_workspace(self, wid: str, **kwargs):
                return None

        provider = self.df_mod.DeerFlowSandboxProvider(
            client=_PolicyClient(),
            backend="composable",
            base_capability="coding-dev",
            network_policy_ref="public-web",
            adopt_existing_workspace=True,
            replicas=2,
        )
        try:
            self.assertEqual(provider.sandbox_network_mode(), "restricted")
            sid = provider.acquire("t-net-ok", user_id="u-1")
            self.assertEqual(recorded_refs, ["public-web"])
            provider.release(sid)

            # Adopting an existing workspace with a different network_policy_ref must fail closed.
            with self.assertRaises(SandboxError) as err_ctx:
                provider._create_or_adopt_workspace("ws-mismatch", ["coding-dev"], allow_adopt=True)
            self.assertEqual(err_ctx.exception.status, 409)
        finally:
            provider.shutdown()

    def test_composable_release_uses_refreshed_generation_after_restore_snapshot(self):
        from sandbox.client import (
            ComposableSlot,
            ComposableSnapshot,
            ComposableWorkspace,
            ComposableWorkspaceExecResult,
            ExecResult,
            SandboxError,
        )

        destroy_gens: list[int | None] = []
        state = {"generation": 1}

        class _SnapGenClient:
            def create_workspace(self, wid: str, capabilities):
                return ComposableWorkspace(
                    id=wid,
                    generation=1,
                    state="ready",
                    slots=(
                        ComposableSlot(
                            capability=capabilities[0],
                            slot_id=f"slot-{wid}-1",
                            state="ready",
                            web_accessible=False,
                            created_at="2026-12-22T00:00:00Z",
                        ),
                    ),
                    created_at="2026-12-22T00:00:00Z",
                    updated_at="2026-12-22T00:00:00Z",
                    etag='"1"',
                )

            def exec_in_workspace(self, wid: str, command: str, **kwargs):
                return ComposableWorkspaceExecResult(
                    workspace_id=wid,
                    workspace_generation=state["generation"],
                    capability="coding-dev",
                    provided_by="coding-dev",
                    slot_id=f"slot-{wid}-1",
                    auto_attached=False,
                    result=ExecResult(stdout="ok", stderr="", exit_code=0),
                )

            def restore_snapshot(self, wid: str, snapshot_id: str, **kwargs):
                state["generation"] += 1
                return ComposableSnapshot(
                    snapshot_id=snapshot_id,
                    workspace_id=wid,
                    workspace_generation=state["generation"],
                    sha256="sha256:" + "a" * 64,
                    archive_bytes=128,
                    expanded_bytes=256,
                    entry_count=1,
                    created_at="2026-12-22T00:00:00Z",
                )

            def destroy_workspace(self, wid: str, *, expected_generation: int | None = None, **kwargs):
                destroy_gens.append(expected_generation)
                if expected_generation != state["generation"]:
                    raise SandboxError(409, "stale generation", {"code": "instance.workspace_busy"})

        provider = self.df_mod.DeerFlowSandboxProvider(
            client=_SnapGenClient(),
            backend="composable",
            base_capability="coding-dev",
            replicas=1,
        )
        try:
            sid = provider.acquire("t-snap-gen", user_id="u-1")
            provider.restore_snapshot(sid, "snap-1")
            provider.release(sid)
            self.assertEqual(destroy_gens, [2])
        finally:
            provider.shutdown()

    def parked_provider(self, ttl=60, **options):
        provider = self.df_mod.DeerFlowSandboxProvider(
            endpoint=f"http://127.0.0.1:{self.port}", backend="composable",
            idle_park_seconds=ttl, **options,
        )
        self.addCleanup(provider.shutdown)
        return provider

    def test_parking_config_ttl_and_nonpersistent(self):
        for bad in (-1, float("inf"), float("nan"), True, "10"):
            with self.assertRaises(ValueError):
                self.parked_provider(bad)
        with mock.patch.object(self.df_mod.DeerFlowSandboxProvider, "_load_sandbox_config",
                               return_value=types.SimpleNamespace(idle_park_seconds=0.05)):
            p = self.parked_provider(None)
        p.release(p.acquire())
        self.assertIsNone(p._reaper)
        self.assertFalse(_DeerFlowMockServer.workspaces)
        done = threading.Event()
        destroy = p._client.destroy_workspace

        def observed(*args, **kwargs):
            result = destroy(*args, **kwargs)
            done.set()
            return result

        with mock.patch.object(p._client, "destroy_workspace", observed):
            p.release(p.acquire("ttl"))
            self.assertTrue(done.wait(3))
        self.assertFalse(_DeerFlowMockServer.workspaces)
        p.reset()
        self.assertFalse(p._reaper.is_alive())
        p = self.parked_provider(use_workspace_volume=False)
        p.release(p.acquire("temporary"))
        self.assertFalse(_DeerFlowMockServer.workspaces)

    def test_park_lru_scope_probe_and_drain(self):
        p = self.parked_provider(replicas=2)
        first = p.acquire("same", user_id="a")
        a = p.get(first)
        p.release(first)
        self.assertIsNone(p.get(first))
        second = p.acquire("same", user_id="b")
        b = p.get(second)
        p.release(second)
        self.assertIs(p.get(p.acquire("same", user_id="a")), a)
        p.release(first)
        p.acquire("third")
        self.assertNotIn(b.workspace_id, _DeerFlowMockServer.workspaces)
        self.assertEqual(len(_DeerFlowMockServer.workspaces), 2)
        with mock.patch.object(a._session, "exec_raw", side_effect=OSError):
            self.assertEqual(p.acquire("same", user_id="a"), first)
        self.assertIsNot(p.get(first), a)
        self.assertEqual(p.get(first).workspace_generation, 2)
        p.release(first)
        p.shutdown()
        self.assertFalse(_DeerFlowMockServer.workspaces)
        self.assertFalse(p._instance_generations)
        self.assertFalse(p._parked_sandboxes)

    def test_park_delete_failure_and_capacity_conservation(self):
        p = self.parked_provider(replicas=1)
        sid = p.acquire("thread")
        sb = p.get(sid)
        p.release(sid)
        with mock.patch.object(sb._session, "exec_raw", side_effect=OSError):
            with self.assertRaises(OSError):
                p.delete_thread_upload("thread", "secret")
        self.assertFalse(_DeerFlowMockServer.workspaces)
        p.release(p.acquire("thread"))
        with mock.patch.object(p._client, "destroy_workspace", side_effect=OSError):
            with self.assertRaises(OSError):
                p.acquire("other")
        with self.assertRaises(self.df_mod.SandboxCapacityExceededError):
            p.acquire("other")
        self.assertEqual(len(_DeerFlowMockServer.workspaces), 1)
        p.delete_thread_storage("thread")
        self.assertFalse(_DeerFlowMockServer.workspaces)

    def test_park_concurrent_release_acquire_and_shutdown(self):
        from concurrent.futures import ThreadPoolExecutor

        p = self.parked_provider(replicas=1, auto_snapshot_on_release=True)
        sid = p.acquire("thread")
        sb = p.get(sid)
        entered, resume = threading.Event(), threading.Event()

        def block(*args, **kwargs):
            entered.set()
            self.assertTrue(resume.wait(3))

        with ThreadPoolExecutor(5) as pool, mock.patch.object(p, "_sync_thread_files_to_host", block):
            release = pool.submit(p.release, sid)
            self.assertTrue(entered.wait(2))
            pending = [pool.submit(p.acquire, "thread") for _ in range(4)]
            self.assertFalse(any(f.done() for f in pending))
            resume.set()
            release.result(3)
            self.assertEqual([f.result(3) for f in pending], [sid] * 4)
            self.assertIs(p.get(sid), sb)
            self.assertEqual(len(_DeerFlowMockServer.snapshots), 1)
            self.assertEqual(sum(c.get("command") == "true" for c in _DeerFlowMockServer.exec_calls), 1)
            resume.clear()
            entered.clear()
            release = pool.submit(p.release, sid)
            self.assertTrue(entered.wait(2))
            shutdown = pool.submit(p.shutdown)
            resume.set()
            release.result(3)
            shutdown.result(3)
        self.assertFalse(_DeerFlowMockServer.workspaces)

    def test_park_never_claims_replacement_generation(self):
        for action in ("probe", "delete"):
            p = self.parked_provider()
            sid = p.acquire(action)
            sb = p.get(sid)
            p.release(sid)
            # A different controller has recreated the same deterministic ID.
            _DeerFlowMockServer.workspaces[sb.workspace_id]["generation"] = 2
            start = len(_DeerFlowMockServer.exec_calls)
            with self.assertRaises(self.df_mod.SandboxError):
                if action == "probe":
                    p.acquire(action)
                else:
                    p.delete_thread_upload(action, "private")
            p.shutdown()
            self.assertEqual(len(_DeerFlowMockServer.exec_calls), start)
            self.assertEqual(sb.workspace_generation, 1)
            self.assertEqual(_DeerFlowMockServer.workspaces[sb.workspace_id]["generation"], 2)
            self.assertNotIn(sb.workspace_id, p._instance_generations)

    def test_park_late_exec_after_snapshot_restore(self):
        from concurrent.futures import ThreadPoolExecutor

        p = self.parked_provider()
        sid = p.acquire("restore")
        sb = p.get(sid)
        snap = p.create_snapshot(sid)
        sb._upload_digests["file"] = b"before"
        entered, resume = threading.Event(), threading.Event()
        original = p._client.exec_in_workspace

        def delayed(*args, **kwargs):
            result = original(*args, **kwargs)
            entered.set()
            self.assertTrue(resume.wait(3))
            return result

        with ThreadPoolExecutor(1) as pool, mock.patch.object(p._client, "exec_in_workspace", delayed):
            late = pool.submit(sb._session.exec_raw, "true")
            self.assertTrue(entered.wait(2))
            _DeerFlowMockServer.workspaces[sb.workspace_id]["generation"] = 2
            _DeerFlowMockServer.snapshots[snap.snapshot_id]["workspace_generation"] = 2
            p.restore_snapshot(sid, snap.snapshot_id)
            resume.set()
            late.result(3)
        self.assertFalse(sb._upload_digests)
        self.assertEqual((sb.workspace_generation, sb.workspace_etag), (2, '"2"'))
        p.release(sid)
        p.shutdown()
        self.assertEqual(_DeerFlowMockServer.destroy_queries, ["expected_generation=2"])

    def test_park_grants_and_generation(self):
        p = self.parked_provider()
        sid = p.acquire("web")
        sb = p.get(sid)
        ws = _DeerFlowMockServer.workspaces[sb.workspace_id]
        client = p._client
        with (
            mock.patch.object(client, "issue_slot_grant") as issue,
            mock.patch.object(client, "revoke_grant") as revoke,
            mock.patch.object(client, "ensure_capability", wraps=client.ensure_capability) as ensure,
            mock.patch.object(client, "detach_slot", wraps=client.detach_slot) as detach,
        ):
            for cap in ("vscode", "jupyter"):
                gen = ws["generation"]
                p.create_slot_grant(sid, cap, access_mode="control", auto_attach=True)
                ensure.assert_called_with(sb.workspace_id, cap, access_mode="control", expected_generation=gen, if_match=None)
                issue.assert_called_with(sb.workspace_id, cap, access_mode="control", if_match=gen)
                sb.revoke_slot_grant("one")
                p.revoke_slot_grant("two")
                self.assertEqual(revoke.call_args_list[-2:], [mock.call("one"), mock.call("two")])
                ws["generation"] += 1
                p.detach_capability(sid, cap)
                detach.assert_called_with(sb.workspace_id, cap, expected_generation=gen, if_match=None)
                self.assertEqual(p._instance_generations[sb.workspace_id], gen + 1)
                p.release(sid)
                self.assertIs(p.get(p.acquire("web")), sb)
        p.delete_thread_storage("web")
        self.assertIn("expected_generation=3", _DeerFlowMockServer.destroy_queries)

    def test_deerflow_23_thread_sync_hooks_and_isolated_bash_declaration(self):
        import base64
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock

        from sandbox.client import (
            ComposableSlot,
            ComposableWorkspace,
            ComposableWorkspaceExecResult,
            ExecResult,
        )

        # In-memory virtual filesystem backing one simulated sandbox container.
        remote_fs: dict[str, bytes] = {}
        exec_commands: list[str] = []

        class _SyncClient:
            def create_workspace(self, wid: str, capabilities):
                return ComposableWorkspace(
                    id=wid,
                    generation=1,
                    state="ready",
                    slots=(
                        ComposableSlot(
                            capability=capabilities[0],
                            slot_id=f"slot-{wid}-1",
                            state="ready",
                            web_accessible=False,
                            created_at="2026-12-23T00:00:00Z",
                        ),
                    ),
                    created_at="2026-12-23T00:00:00Z",
                    updated_at="2026-12-23T00:00:00Z",
                    etag='"1"',
                )

            def exec_in_workspace(self, wid: str, command: str, **kwargs):
                exec_commands.append(command)
                if "find /mnt/user-data/outputs" in command:
                    paths = sorted(p for p in remote_fs if p.startswith("/mnt/user-data/outputs/"))
                    raw = b"".join(p.encode("utf-8") + b"\x00" for p in paths)
                    out = base64.b64encode(raw).decode("ascii") if raw else ""
                    return ComposableWorkspaceExecResult(
                        workspace_id=wid,
                        workspace_generation=1,
                        capability="coding-dev",
                        provided_by="coding-dev",
                        slot_id=f"slot-{wid}-1",
                        auto_attached=False,
                        result=ExecResult(stdout=out, stderr="", exit_code=0),
                    )
                if "find /mnt/user-data/workspace" in command:
                    paths = sorted(p for p in remote_fs if p.startswith("/mnt/user-data/workspace/"))
                    raw = b"".join(p.encode("utf-8") + b"\x00" for p in paths)
                    out = base64.b64encode(raw).decode("ascii") if raw else ""
                    return ComposableWorkspaceExecResult(
                        workspace_id=wid,
                        workspace_generation=1,
                        capability="coding-dev",
                        provided_by="coding-dev",
                        slot_id=f"slot-{wid}-1",
                        auto_attached=False,
                        result=ExecResult(stdout=out, stderr="", exit_code=0),
                    )
                if command.startswith("rm -f -- "):
                    target = command[len("rm -f -- ") :].strip().strip("'")
                    remote_fs.pop(target, None)
                return ComposableWorkspaceExecResult(
                    workspace_id=wid,
                    workspace_generation=1,
                    capability="coding-dev",
                    provided_by="coding-dev",
                    slot_id=f"slot-{wid}-1",
                    auto_attached=False,
                    result=ExecResult(stdout="", stderr="", exit_code=0),
                )

            def destroy_workspace(self, wid: str, **kwargs):
                return None

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            uploads_dir = root / "uploads"
            work_dir = root / "workspace"
            outputs_dir = root / "outputs"
            skills_pub = root / "skills_pub"
            uploads_dir.mkdir()
            work_dir.mkdir()
            outputs_dir.mkdir()
            (work_dir / ".git").mkdir()
            (skills_pub / "demo-skill").mkdir(parents=True)

            # Seed host files (including a .git file and symlink that must be ignored).
            (uploads_dir / "input.csv").write_bytes(b"a,b\n1,2\n")
            (work_dir / "app.py").write_text("print('hi')\n", encoding="utf-8")
            (work_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (uploads_dir / "escape.txt").symlink_to(root / "outside.txt")
            (skills_pub / "demo-skill" / "SKILL.md").write_text("# Demo Skill\n", encoding="utf-8")

            fake_paths = SimpleNamespace(
                sandbox_uploads_dir=lambda tid, user_id=None: uploads_dir,
                sandbox_work_dir=lambda tid, user_id=None: work_dir,
                sandbox_outputs_dir=lambda tid, user_id=None: outputs_dir,
            )

            provider = self.df_mod.DeerFlowSandboxProvider(
                client=_SyncClient(),
                backend="composable",
                base_capability="coding-dev",
                replicas=2,
                idle_park_seconds=60,
            )
            self.assertTrue(provider.supports_isolated_bash)

            def fake_write(self_sb, path: str, content: bytes) -> None:
                remote_fs[path] = bytes(content)

            def fake_download(self_sb, path: str, *, max_bytes=None) -> bytes:
                if path not in remote_fs:
                    raise FileNotFoundError(path)
                data = remote_fs[path]
                if max_bytes is not None and len(data) > max_bytes:
                    raise OSError("EFBIG")
                return data

            try:
                with (
                    mock.patch.object(self.df_mod, "_get_deerflow_paths", return_value=fake_paths),
                    mock.patch.object(self.df_mod.DeerFlowSandbox, "update_file", fake_write),
                    mock.patch.object(self.df_mod.DeerFlowSandbox, "download_file", fake_download),
                ):
                    sid = provider.acquire("t-sync", user_id="u-1")
                    # Host uploads + workspace restored; .git and symlinks skipped.
                    self.assertEqual(remote_fs.get("/mnt/user-data/uploads/input.csv"), b"a,b\n1,2\n")
                    self.assertEqual(remote_fs.get("/mnt/user-data/workspace/app.py"), b"print('hi')\n")
                    self.assertNotIn("/mnt/user-data/workspace/.git/HEAD", remote_fs)
                    self.assertNotIn("/mnt/user-data/uploads/escape.txt", remote_fs)

                    # sync_agent_skills uploads regular skill files under /mnt/skills.
                    projection = SimpleNamespace(public=skills_pub, custom=None, user=None)
                    provider.sync_agent_skills(sid, thread_id="t-sync", user_id="u-1", projection=projection)
                    self.assertEqual(
                        remote_fs.get("/mnt/skills/public/demo-skill/SKILL.md"),
                        b"# Demo Skill\n",
                    )

                    # delete_thread_upload removes file inside active sandbox and rejects traversal.
                    provider.delete_thread_upload("t-sync", "input.csv", user_id="u-1")
                    self.assertNotIn("/mnt/user-data/uploads/input.csv", remote_fs)
                    with self.assertRaises(ValueError):
                        provider.delete_thread_upload("t-sync", "../etc/passwd", user_id="u-1")

                    # Simulate Agent creating outputs (including nested PNG) + new workspace file.
                    remote_fs["/mnt/user-data/outputs/shot.png"] = b"\x89PNG\r\n\x1a\nfake"
                    remote_fs["/mnt/user-data/outputs/sub/report.md"] = b"# Report\n"
                    remote_fs["/mnt/user-data/workspace/result.py"] = b"x = 42\n"
                    # Case-colliding outputs must both be skipped safely.
                    remote_fs["/mnt/user-data/outputs/Dup.txt"] = b"one"
                    remote_fs["/mnt/user-data/outputs/dup.txt"] = b"two"

                    # release() mirrors outputs & workspace back to host BEFORE parking.
                    provider.release(sid)
                    self.assertEqual((outputs_dir / "shot.png").read_bytes(), b"\x89PNG\r\n\x1a\nfake")
                    self.assertEqual((outputs_dir / "sub" / "report.md").read_bytes(), b"# Report\n")
                    self.assertEqual((work_dir / "result.py").read_text(encoding="utf-8"), "x = 42\n")
                    self.assertFalse((outputs_dir / "Dup.txt").exists())
                    self.assertFalse((outputs_dir / "dup.txt").exists())

                    (uploads_dir / "input.csv").unlink()
                    (uploads_dir / "later.csv").write_bytes(b"new")
                    remote_fs["/mnt/user-data/workspace/app.py"] = b"keep"
                    self.assertEqual(provider.acquire("t-sync", user_id="u-1"), sid)
                    self.assertEqual(remote_fs["/mnt/user-data/uploads/later.csv"], b"new")
                    self.assertEqual(remote_fs["/mnt/user-data/workspace/app.py"], b"keep")
                    provider.release(sid)
                    provider.delete_thread_upload("t-sync", "later.csv", user_id="u-1")
                    self.assertNotIn("/mnt/user-data/uploads/later.csv", remote_fs)
                    remote_fs["/mnt/user-data/outputs/parked.txt"] = b"deleted"
                    provider.delete_thread_storage("t-sync", user_id="u-1")
                    self.assertFalse((outputs_dir / "parked.txt").exists())

                    # delete_thread_storage destroys active sandbox WITHOUT mirroring files back.
                    remote_fs.clear()
                    sid2 = provider.acquire("t-del", user_id="u-1")
                    remote_fs["/mnt/user-data/outputs/should_not_sync.txt"] = b"deleted"
                    provider.delete_thread_storage("t-del", user_id="u-1")
                    self.assertIsNone(provider.get(sid2))
                    self.assertFalse((outputs_dir / "should_not_sync.txt").exists())
            finally:
                provider.shutdown()


if __name__ == "__main__":
    unittest.main()

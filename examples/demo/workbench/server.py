#!/usr/bin/env python3
"""Sandbox Runtime Interactive Live Workbench Server (Python stdlib only).

Bridges:
  - Real `sandbox-runtime serve` (Docker driver, non-root read-only Coding slot)
  - Hardened `sandbox-runtime-workbench:local` container running:
      * TigerVNC (Xvnc 30-60fps) + noVNC/websockify (native desktop + full GUI Chromium)
      * Real Linux PTY WebSocket server (`xterm.js` interactive TTY)
      * Simultaneous Chromium CDP (so Agent and Human share the EXACT same browser!)
      * Shared `/mnt/user-data` Docker volume (zero-copy across slots)
  - Clean shadcn/ui Workbench frontend with instant mission cancel/switch,
    live Human Takeover, and 403 Session Revocation fencing.
"""

from __future__ import annotations

import json
import mimetypes
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

WORKBENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = WORKBENCH_DIR.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))
sys.path.insert(0, str(WORKBENCH_DIR))

from cdp_session import CDPSession  # noqa: E402
from missions import (  # noqa: E402
    MISSIONS_META,
    MissionCancelledError,
    MissionRunner,
    SessionRevokedError,
)
from sandbox_runtime import SandboxRuntimeClient, SandboxSession  # noqa: E402

XTERM_ASSETS = {
    "/assets/xterm/xterm.js": (
        "/opt/workbench-assets/xterm/node_modules/@xterm/xterm/lib/xterm.js",
        "application/javascript; charset=utf-8",
    ),
    "/assets/xterm/xterm.css": (
        "/opt/workbench-assets/xterm/node_modules/@xterm/xterm/css/xterm.css",
        "text/css; charset=utf-8",
    ),
    "/assets/xterm/addon-fit.js": (
        "/opt/workbench-assets/xterm/node_modules/@xterm/addon-fit/lib/addon-fit.js",
        "application/javascript; charset=utf-8",
    ),
}


class WorkbenchController:
    """Coordinates Coding, 30fps Desktop/Chrome, PTY, Files, and Governance."""

    def __init__(
        self,
        runtime_endpoint: str,
        coding_instance_id: str,
        workbench_container: str,
        cdp_url: str,
        vnc_embed_url: str,
        pty_ws_url: str,
        shared_volume: str,
    ) -> None:
        self.runtime_endpoint = runtime_endpoint
        self.coding_instance_id = coding_instance_id
        self.workbench_container = workbench_container
        self.vnc_embed_url = vnc_embed_url
        self.pty_ws_url = pty_ws_url
        self.shared_volume = shared_volume

        self.client = SandboxRuntimeClient(endpoint=runtime_endpoint, timeout=30.0)
        self.coding_session = SandboxSession(coding_instance_id, self.client)
        self.cdp = CDPSession(cdp_url, width=1280, height=720)
        self.cdp.connect(deadline=30.0)

        self._lock = threading.RLock()
        self.control_mode = "AGENT"  # AGENT | HUMAN | REVOKED
        self.control_banner = "实时 30fps 云桌面与图形 Chrome 已就绪 — 可直接点击操控，或一键触发左侧完整任务"
        self.lease_id = f"lease-{int(time.time())}"
        self.inspect_tier = "browser.inspect.readonly"  # Tier 1 default | Tier 2: browser.devtools.full
        self.interactive_gate = True

        self.active_mission_id: str | None = None
        self.mission_status = "idle"  # idle | running | done | failed | revoked | cancelled
        self.mission_error = ""
        self.mission_steps: list[dict[str, Any]] = []
        self._cancel_event: threading.Event | None = None
        self._worker_thread: threading.Thread | None = None
        self._asset_cache: dict[str, bytes] = {}
        self.audit_log: list[dict[str, str]] = []

        self._runner = MissionRunner(self)
        self.audit(
            "session.ready",
            f"Coding={coding_instance_id}, Browser={self.cdp.browser_version}, VNC=30fps RFB, PTY=WebSocket",
        )

    def get_xterm_asset(self, url_path: str) -> tuple[bytes, str] | None:
        entry = XTERM_ASSETS.get(url_path)
        if entry is None:
            return None
        container_path, mime = entry
        if url_path not in self._asset_cache:
            proc = subprocess.run(
                ["docker", "exec", self.workbench_container, "cat", container_path],
                capture_output=True,
                timeout=10,
            )
            if proc.returncode != 0:
                raise FileNotFoundError(container_path)
            self._asset_cache[url_path] = proc.stdout
        return self._asset_cache[url_path], mime

    def audit(self, event: str, message: str) -> None:
        with self._lock:
            self.audit_log.insert(
                0,
                {
                    "ts": time.strftime("%H:%M:%S"),
                    "event": event,
                    "mode": self.control_mode,
                    "lease": self.lease_id,
                    "message": message,
                },
            )
            if len(self.audit_log) > 80:
                self.audit_log = self.audit_log[:80]

    def set_control_mode(self, mode: str, reason: str = "") -> None:
        with self._lock:
            self.control_mode = mode
            if mode == "HUMAN":
                self.control_banner = reason or "人工接管模式：Agent 已暂停，请直接在 30fps 桌面 / Chrome 中操作"
            elif mode == "AGENT":
                self.control_banner = reason or "控制权已交还 Agent — 自动化步骤继续执行"
            elif mode == "REVOKED":
                if self._cancel_event is not None:
                    self._cancel_event.set()
                self.control_banner = reason or "会话租约已实时吊销（403 SESSION_REVOKED）— 桌面已锁定只读，Agent 动作立即阻断"
        self.audit(f"control.{mode.lower()}", self.control_banner)

    def reset_session(self) -> None:
        with self._lock:
            self.lease_id = f"lease-{int(time.time())}"
            self.control_mode = "AGENT"
            self.control_banner = f"已签发新租约 {self.lease_id} — 30fps 云桌面与 Agent 恢复就绪"
            if self.mission_status in ("revoked", "cancelled", "failed"):
                self.mission_status = "idle"
                self.mission_error = ""
        self.audit("session.reset", f"Issued fresh session lease {self.lease_id}")

    # ------------------------------------------------------------------
    # Real container execution helpers
    # ------------------------------------------------------------------
    def exec_coding(self, command: str) -> str:
        return self.coding_session.execute_command(command)

    def exec_workbench(self, bash_cmd: str, timeout: int = 30) -> str:
        proc = subprocess.run(
            ["docker", "exec", self.workbench_container, "bash", "-lc", bash_cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            raise RuntimeError(f"workbench exec failed (rc={proc.returncode}): {out.strip()}")
        return out

    def write_shared_bytes(self, rel_path: str, data: bytes) -> None:
        rel_clean = rel_path.lstrip("/")
        if ".." in Path(rel_clean).parts:
            raise ValueError("path traversal blocked")
        target = f"/mnt/user-data/{rel_clean}"
        parent = os.path.dirname(target)
        proc = subprocess.run(
            ["docker", "exec", "-i", self.workbench_container, "bash", "-lc", f"mkdir -p '{parent}' && cat > '{target}'"],
            input=data,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))

    # ------------------------------------------------------------------
    # Desktop App & Live GUI Chrome quick controls
    # ------------------------------------------------------------------
    def launch_desktop_app(self, app: str) -> dict[str, Any]:
        if self.control_mode == "REVOKED":
            raise SessionRevokedError("Session is revoked; click Reset first")
        if app == "chromium":
            self.exec_workbench(
                "DISPLAY=:99 bash -c 'WIN=$(xdotool search --onlyvisible --class chromium | head -n 1); "
                "if [ -n \"$WIN\" ]; then xdotool windowactivate \"$WIN\"; "
                "else nohup chromium --user-data-dir=/tmp/chrome-profile --no-first-run --no-default-browser-check "
                "--disable-gpu --disable-software-rasterizer --disable-dev-shm-usage --remote-debugging-port=9223 "
                "--remote-allow-origins=* --start-maximized http://127.0.0.1:18090/portal >/tmp/chromium.log 2>&1 & fi'"
            )
        elif app == "terminal":
            self.exec_workbench(
                "DISPLAY=:99 nohup xfce4-terminal --title='Sandbox Terminal' --working-directory=/mnt/user-data/workspace >/tmp/xfceterm_u.log 2>&1 &"
            )
        elif app == "files":
            self.exec_workbench("DISPLAY=:99 nohup thunar /mnt/user-data >/tmp/thunar_u.log 2>&1 &")
        elif app == "editor":
            self.exec_workbench(
                "DISPLAY=:99 bash -c 'F=/mnt/user-data/workspace/analyze.py; [ -f \"$F\" ] || F=/mnt/user-data/workspace/hello_sandbox.py; "
                "touch \"$F\"; nohup mousepad \"$F\" >/tmp/mousepad_u.log 2>&1 &'"
            )
        else:
            raise ValueError(f"Unknown app: {app}")
        self.audit("desktop.launch", f"Focused/launched '{app}' on live XFCE4 desktop")
        return {"ok": True}

    def ensure_chromium_ready(self, timeout: float = 15.0) -> None:
        """Ensure Chromium GUI is running and CDP is connected (auto-launches if closed)."""
        self._ensure_not_revoked("browser.ensure")
        if not self.cdp.get_local_devtools_url():
            self.launch_desktop_app("chromium")
            end = time.time() + timeout
            while time.time() < end:
                if self.cdp.get_local_devtools_url():
                    break
                time.sleep(0.3)
            self.cdp.connect(deadline=10.0)
        else:
            self.launch_desktop_app("chromium")

    def browser_navigate(self, url: str) -> dict[str, Any]:
        self._ensure_not_revoked("browser.navigate")
        self.ensure_chromium_ready()
        self.cdp.navigate(url)
        self.audit("browser.navigate", f"Live GUI Chromium navigated to {self.cdp.current_url}")
        return {"ok": True, "url": self.cdp.current_url, "title": self.cdp.current_title}

    # ------------------------------------------------------------------
    # Tiered Browser Inspection (Elements / Console / Sources / Network) + Native F12
    # ------------------------------------------------------------------
    def _ensure_not_revoked(self, action: str) -> None:
        if self.control_mode == "REVOKED":
            self.audit("fencing.blocked", f"Blocked {action}: 403 SESSION_REVOKED")
            raise SessionRevokedError("会话已实时吊销（403 SESSION_REVOKED），请先点击「重置会话」")

    def set_inspect_tier(self, tier: str) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.tier")
        if tier not in ("browser.inspect.readonly", "browser.devtools.full"):
            raise ValueError(f"Unsupported inspection tier: {tier}")
        with self._lock:
            self.inspect_tier = tier
        self.audit("inspect.tier", f"Inspection tier set to {tier}")
        return {"ok": True, "inspect_tier": tier}

    def toggle_native_devtools(self) -> dict[str, Any]:
        self._ensure_not_revoked("desktop.devtools")
        with self._lock:
            if self.inspect_tier != "browser.devtools.full":
                self.inspect_tier = "browser.devtools.full"
        self.launch_desktop_app("chromium")
        self.exec_workbench(
            "DISPLAY=:99 bash -c 'WIN=$(xdotool search --onlyvisible --class chromium | head -n 1); "
            "if [ -n \"$WIN\" ]; then xdotool windowactivate --sync \"$WIN\" && sleep 0.15 && xdotool key --window \"$WIN\" F12; fi'"
        )
        self.audit("devtools.f12", "Toggled native Chrome DevTools (Tier 2: browser.devtools.full)")
        return {"ok": True, "inspect_tier": self.inspect_tier}

    def inspect_summary(self) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.summary")
        data = self.cdp.inspect_summary()
        data["inspect_tier"] = self.inspect_tier
        return data

    def inspect_dom(self, selector: str = "") -> dict[str, Any]:
        self._ensure_not_revoked("inspect.dom")
        data = self.cdp.inspect_dom(selector)
        data["inspect_tier"] = self.inspect_tier
        return data

    def inspect_source(self, script_id: str) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.source")
        data = self.cdp.get_script_source(script_id)
        data["inspect_tier"] = self.inspect_tier
        return data

    def clear_inspect(self) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.clear")
        self.cdp.clear_inspect()
        return {"ok": True}

    # ------------------------------------------------------------------
    # Shared /mnt/user-data File Explorer
    # ------------------------------------------------------------------
    def list_files(self) -> list[dict[str, Any]]:
        script = r"""python3 - <<'PY'
import json, os
root = "/mnt/user-data"
items = []
for sub in ("outputs", "workspace", "uploads"):
    base = os.path.join(root, sub)
    if not os.path.isdir(base):
        continue
    for dirpath, _, filenames in os.walk(base):
        if "__pycache__" in dirpath:
            continue
        for name in sorted(filenames):
            if name.endswith(".pyc"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            st = os.stat(full)
            items.append({
                "path": rel,
                "folder": sub,
                "name": name,
                "size": st.st_size,
                "mtime": int(st.st_mtime),
            })
items.sort(key=lambda x: (0 if x["folder"] == "outputs" else 1, -x["mtime"], x["path"]))
print(json.dumps(items, ensure_ascii=False))
PY"""
        out = self.exec_workbench(script)
        return json.loads(out)

    def read_file_bytes(self, rel_path: str) -> tuple[bytes, str]:
        clean = rel_path.lstrip("/")
        if not clean or ".." in Path(clean).parts:
            raise ValueError("invalid file path")
        proc = subprocess.run(
            ["docker", "exec", self.workbench_container, "cat", f"/mnt/user-data/{clean}"],
            capture_output=True,
            timeout=10,
        )
        if proc.returncode != 0:
            raise FileNotFoundError(clean)
        mime, _ = mimetypes.guess_type(clean)
        return proc.stdout, mime or "application/octet-stream"

    # ------------------------------------------------------------------
    # Mission orchestration (with instant cancel & seamless switching!)
    # ------------------------------------------------------------------
    def stop_mission(self) -> dict[str, Any]:
        old_thread: threading.Thread | None = None
        with self._lock:
            if self._cancel_event is not None:
                self._cancel_event.set()
            old_thread = self._worker_thread
            if self.control_mode == "HUMAN":
                self.control_mode = "AGENT"
        if old_thread is not None and old_thread.is_alive():
            old_thread.join(timeout=3.0)
        with self._lock:
            if self.mission_status == "running":
                self.mission_status = "cancelled"
            if self.control_mode != "REVOKED":
                self.control_banner = "当前任务已中止 — 你可以直接操控桌面或随时启动其他任务"
        self.audit("mission.stop", "Operator stopped active mission")
        return {"ok": True}

    def start_mission(
        self,
        mission_id: str,
        interactive_gate: bool = True,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self.control_mode == "REVOKED":
                self.audit("fencing.blocked", f"Rejected start_mission({mission_id}): 403 SESSION_REVOKED")
                raise SessionRevokedError("会话已被实时吊销（403 SESSION_REVOKED），请先点击右上角「重置会话」")

            # Seamlessly cancel any previously running or paused mission!
            prev_cancel = self._cancel_event
            prev_thread = self._worker_thread
            if prev_cancel is not None:
                prev_cancel.set()

        if prev_thread is not None and prev_thread.is_alive():
            prev_thread.join(timeout=3.0)

        cancel_ev = threading.Event()
        with self._lock:
            self._cancel_event = cancel_ev
            self.active_mission_id = mission_id
            self.mission_status = "running"
            self.mission_error = ""
            self.mission_steps = []
            self.interactive_gate = interactive_gate
            self.control_mode = "AGENT"
            self.control_banner = f"Agent 正在实时 30fps 云桌面中执行任务 — 随时可点击「接管控制」「中止」或切换其他任务"

        self.audit("mission.start", f"Started real end-to-end mission '{mission_id}'")

        def _worker() -> None:
            try:
                self._runner.run(mission_id, self.mission_steps, cancel_ev, params=params)
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "done"
                        self.control_banner = "任务全部完成！现在可以直接在右侧 30fps 云桌面 / Chrome / PTY 终端中自由体验"
                self.audit("mission.done", f"Mission '{mission_id}' completed")
            except MissionCancelledError:
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "cancelled"
            except SessionRevokedError as err:
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "revoked"
                        self.mission_error = str(err)
            except Exception as err:
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "failed"
                        self.mission_error = str(err)
                self.audit("mission.failed", f"Mission '{mission_id}' failed: {err}")

        t = threading.Thread(target=_worker, daemon=True)
        with self._lock:
            self._worker_thread = t
        t.start()
        return {"ok": True, "mission_id": mission_id}

    def state_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "runtime_endpoint": self.runtime_endpoint,
                "coding_instance_id": self.coding_instance_id,
                "workbench_container": self.workbench_container,
                "shared_volume": self.shared_volume,
                "vnc_embed_url": self.vnc_embed_url,
                "pty_ws_url": self.pty_ws_url,
                "devtools_embed_url": "" if self.control_mode == "REVOKED" else self.cdp.get_local_devtools_url(),
                "browser_version": self.cdp.browser_version,
                "browser_url": self.cdp.current_url,
                "control_mode": self.control_mode,
                "control_banner": self.control_banner,
                "lease_id": self.lease_id,
                "inspect_tier": self.inspect_tier,
                "inspect_counts": self.cdp.inspect_summary()["counts"],
                "missions": MISSIONS_META,
                "active_mission_id": self.active_mission_id,
                "mission_status": self.mission_status,
                "mission_error": self.mission_error,
                "mission_steps": list(self.mission_steps),
                "audit_log": list(self.audit_log[:30]),
            }


def make_handler(ctrl: WorkbenchController):
    index_path = WORKBENCH_DIR / "index.html"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                if path in ("/", "/index.html"):
                    data = index_path.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path in XTERM_ASSETS:
                    asset = ctrl.get_xterm_asset(path)
                    if asset is None:
                        self.send_error(404)
                        return
                    data, mime = asset
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Cache-Control", "public, max-age=3600")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path == "/api/state":
                    self._send_json(200, ctrl.state_snapshot())
                    return

                if path == "/api/inspect/summary":
                    self._send_json(200, ctrl.inspect_summary())
                    return

                if path == "/api/inspect/dom":
                    qs = parse_qs(parsed.query)
                    sel = (qs.get("selector") or [""])[0]
                    self._send_json(200, ctrl.inspect_dom(sel))
                    return

                if path == "/api/inspect/source":
                    qs = parse_qs(parsed.query)
                    sid = (qs.get("script_id") or [""])[0]
                    if not sid:
                        self._send_json(400, {"ok": False, "error": "script_id required"})
                        return
                    self._send_json(200, ctrl.inspect_source(sid))
                    return

                if path == "/api/files":
                    self._send_json(200, {"files": ctrl.list_files()})
                    return

                if path == "/api/files/raw":
                    qs = parse_qs(parsed.query)
                    rel = (qs.get("path") or [""])[0]
                    data, mime = ctrl.read_file_bytes(rel)
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                self.send_error(404, "Not found")
            except SessionRevokedError as err:
                self._send_json(403, {"ok": False, "code": "SESSION_REVOKED", "error": str(err)})
            except Exception as err:
                self._send_json(500, {"ok": False, "error": str(err)})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json()

                if path == "/api/mission/start":
                    mid = str(body.get("mission_id", ""))
                    gate = bool(body.get("interactive_gate", True))
                    params = body.get("params") if isinstance(body.get("params"), dict) else {}
                    self._send_json(200, ctrl.start_mission(mid, interactive_gate=gate, params=params))
                    return

                if path == "/api/mission/stop":
                    self._send_json(200, ctrl.stop_mission())
                    return

                if path == "/api/control/takeover":
                    ctrl.set_control_mode("HUMAN")
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode})
                    return

                if path == "/api/control/handback":
                    if ctrl.control_mode == "REVOKED":
                        self._send_json(403, {"ok": False, "code": "SESSION_REVOKED", "error": "会话已吊销，请先点击「重置会话」"})
                        return
                    ctrl.set_control_mode("AGENT")
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode})
                    return

                if path == "/api/control/revoke":
                    ctrl.set_control_mode("REVOKED")
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode})
                    return

                if path == "/api/control/reset":
                    ctrl.reset_session()
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode, "lease_id": ctrl.lease_id})
                    return

                if path == "/api/desktop/launch":
                    self._send_json(200, ctrl.launch_desktop_app(str(body.get("app", "chromium"))))
                    return

                if path == "/api/desktop/devtools":
                    self._send_json(200, ctrl.toggle_native_devtools())
                    return

                if path == "/api/inspect/clear":
                    self._send_json(200, ctrl.clear_inspect())
                    return

                if path == "/api/inspect/tier":
                    self._send_json(200, ctrl.set_inspect_tier(str(body.get("tier", "browser.inspect.readonly"))))
                    return

                if path == "/api/browser/navigate":
                    self._send_json(200, ctrl.browser_navigate(str(body.get("url", ""))))
                    return

                if path == "/api/coding/exec":
                    cmd = str(body.get("command", "")).strip()
                    if not cmd:
                        self._send_json(400, {"ok": False, "error": "empty command"})
                        return
                    t0 = time.time()
                    out = ctrl.exec_coding(cmd)
                    ms = int((time.time() - t0) * 1000)
                    ctrl.audit("coding.exec", f"[ro-rootfs] $ {cmd} ({ms}ms)")
                    self._send_json(200, {"ok": True, "output": out, "duration_ms": ms})
                    return

                self.send_error(404, "Not found")
            except SessionRevokedError as err:
                self._send_json(403, {"ok": False, "code": "SESSION_REVOKED", "error": str(err)})
            except Exception as err:
                self._send_json(500, {"ok": False, "error": str(err)})

    return Handler


def main() -> None:
    port = int(os.environ.get("WORKBENCH_PORT", "18888"))
    ctrl = WorkbenchController(
        runtime_endpoint=os.environ["SANDBOX_RUNTIME_ENDPOINT"],
        coding_instance_id=os.environ["CODING_INSTANCE_ID"],
        workbench_container=os.environ["WORKBENCH_CONTAINER"],
        cdp_url=os.environ["BROWSER_CDP_URL"],
        vnc_embed_url=os.environ["VNC_EMBED_URL"],
        pty_ws_url=os.environ["PTY_WS_URL"],
        shared_volume=os.environ["SHARED_VOLUME"],
    )
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctrl))
    print(f"WORKBENCH_READY http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ctrl.cdp.close()


if __name__ == "__main__":
    main()

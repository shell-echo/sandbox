#!/usr/bin/env python3
"""Sandbox Runtime Interactive Live Workbench Server (Python stdlib only).

Connects real `sandbox-runtime serve` (Docker driver Coding instance) and a
hardened `sandbox-runtime-workbench:local` container (Chromium CDP + Xvfb/Openbox
Desktop + shared `/mnt/user-data` Docker volume) to a live interactive Web UI.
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
from missions import MISSIONS_META, MissionRunner, SessionRevokedError  # noqa: E402
from sandbox_runtime import SandboxRuntimeClient, SandboxSession  # noqa: E402


class WorkbenchController:
    """Coordinates live Coding, Browser CDP, Desktop X11, Files, and Governance."""

    def __init__(
        self,
        runtime_endpoint: str,
        coding_instance_id: str,
        workbench_container: str,
        cdp_url: str,
        shared_volume: str,
    ) -> None:
        self.runtime_endpoint = runtime_endpoint
        self.coding_instance_id = coding_instance_id
        self.workbench_container = workbench_container
        self.shared_volume = shared_volume

        self.client = SandboxRuntimeClient(endpoint=runtime_endpoint, timeout=30.0)
        self.coding_session = SandboxSession(coding_instance_id, self.client)
        self.cdp = CDPSession(cdp_url, width=1280, height=720)
        self.cdp.connect(deadline=25.0)

        self._lock = threading.RLock()
        self.control_mode = "AGENT"  # AGENT | HUMAN | REVOKED
        self.control_banner = "Agent 自主运行中 — 随时可点击右上角「接管控制」或「实时吊销」"
        self.lease_id = f"lease-{int(time.time())}"
        self.interactive_gate = True

        self.active_mission_id: str | None = None
        self.mission_status = "idle"  # idle | running | done | failed | revoked
        self.mission_error = ""
        self.mission_steps: list[dict[str, Any]] = []
        self.audit_log: list[dict[str, str]] = []

        self._desktop_lock = threading.Lock()
        self._runner = MissionRunner(self)
        self.audit("session.ready", f"Coding instance={coding_instance_id}, Browser={self.cdp.browser_version}, Volume={shared_volume}")

        # Navigate Browser to the Ops Portal on startup so Live Browser tab has immediate real content!
        try:
            self.cdp.navigate("http://127.0.0.1:18090/portal")
        except Exception as err:
            self.audit("browser.warn", f"Initial portal navigation skipped: {err}")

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
                self.control_banner = reason or "人工接管模式已激活 — Agent 已暂停，你可以直接操控实时浏览器/桌面"
            elif mode == "AGENT":
                self.control_banner = reason or "控制权已交还 Agent — 自动任务继续执行"
            elif mode == "REVOKED":
                self.control_banner = reason or "会话租约已实时吊销（403 SESSION_REVOKED）— 所有 Agent 动作立即被围栏阻断"
        self.audit(f"control.{mode.lower()}", self.control_banner)

    def reset_session(self) -> None:
        with self._lock:
            self.lease_id = f"lease-{int(time.time())}"
            self.control_mode = "AGENT"
            self.control_banner = f"已签发新租约 {self.lease_id} — Agent 恢复就绪"
            if self.mission_status == "revoked":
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
    # Live Desktop capture & real X11 input injection (xdotool)
    # ------------------------------------------------------------------
    def capture_desktop_jpeg(self) -> bytes:
        with self._desktop_lock:
            proc = subprocess.run(
                [
                    "docker",
                    "exec",
                    self.workbench_container,
                    "ffmpeg",
                    "-loglevel",
                    "error",
                    "-f",
                    "x11grab",
                    "-video_size",
                    "1280x720",
                    "-i",
                    ":99",
                    "-frames:v",
                    "1",
                    "-f",
                    "image2pipe",
                    "-vcodec",
                    "mjpeg",
                    "-q:v",
                    "6",
                    "-",
                ],
                capture_output=True,
                timeout=8,
            )
            if proc.returncode != 0 or not proc.stdout:
                raise RuntimeError(proc.stderr.decode("utf-8", errors="replace") or "empty desktop frame")
            return proc.stdout

    def desktop_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        act = payload.get("action")
        if act == "click":
            x = int(float(payload.get("x", 0)))
            y = int(float(payload.get("y", 0)))
            btn = int(payload.get("button", 1))
            self.exec_workbench(f"DISPLAY=:99 xdotool mousemove {x} {y} click {btn}")
            self.audit("desktop.click", f"Human clicked X11 ({x}, {y}) btn={btn}")
        elif act == "type":
            text = str(payload.get("text", ""))
            if text:
                proc = subprocess.run(
                    [
                        "docker",
                        "exec",
                        "-e",
                        "DISPLAY=:99",
                        self.workbench_container,
                        "xdotool",
                        "type",
                        "--delay",
                        "20",
                        "--",
                        text,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode != 0:
                    raise RuntimeError(proc.stderr)
                self.audit("desktop.type", f"Typed into active X11 window ({len(text)} chars)")
        elif act == "key":
            key = str(payload.get("key", "Return"))
            allowed = {
                "Return": "Return",
                "Enter": "Return",
                "BackSpace": "BackSpace",
                "Backspace": "BackSpace",
                "Tab": "Tab",
                "Escape": "Escape",
                "Up": "Up",
                "Down": "Down",
                "Left": "Left",
                "Right": "Right",
                "ctrl+c": "ctrl+c",
                "ctrl+l": "ctrl+l",
            }
            xkey = allowed.get(key, "Return")
            self.exec_workbench(f"DISPLAY=:99 xdotool key {xkey}")
            self.audit("desktop.key", f"Pressed X11 key {xkey}")
        elif act == "launch_app":
            app = str(payload.get("app", "xterm"))
            if app == "xterm":
                self.exec_workbench(
                    "DISPLAY=:99 nohup xterm -fa 'DejaVu Sans Mono' -fs 12 -bg '#111827' -fg '#e2e8f0' "
                    "-title 'Sandbox XTerm' -geometry 72x22+380+120 >/tmp/xterm_user.log 2>&1 &"
                )
            elif app == "xcalc":
                self.exec_workbench("DISPLAY=:99 nohup xcalc -geometry 300x380+70+80 >/tmp/xcalc_user.log 2>&1 &")
            elif app == "xclock":
                self.exec_workbench(
                    "DISPLAY=:99 nohup xclock -digital -update 1 -bg '#1e293b' -fg '#38bdf8' "
                    "-geometry 260x64+980+24 >/tmp/xclock_user.log 2>&1 &"
                )
            else:
                raise ValueError(f"Unsupported desktop app: {app}")
            self.audit("desktop.launch", f"Launched GUI app '{app}' on DISPLAY=:99")
        else:
            raise ValueError(f"Unknown desktop action: {act}")
        return {"ok": True}

    # ------------------------------------------------------------------
    # Live Browser actions
    # ------------------------------------------------------------------
    def browser_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        act = payload.get("action")
        if act == "navigate":
            url = str(payload.get("url", "")).strip()
            self.cdp.navigate(url)
            self.audit("browser.navigate", f"Navigated live Chromium to {self.cdp.current_url}")
        elif act == "click":
            x, y = float(payload.get("x", 0)), float(payload.get("y", 0))
            self.cdp.click(x, y)
            self.audit("browser.click", f"Clicked live Browser at ({int(x)}, {int(y)})")
        elif act == "wheel":
            x, y = float(payload.get("x", 640)), float(payload.get("y", 360))
            dy = float(payload.get("deltaY", 180))
            self.cdp.wheel(x, y, 0, dy)
        elif act == "type":
            text = str(payload.get("text", ""))
            if text:
                self.cdp.insert_text(text)
                self.audit("browser.type", f"Inserted text into Browser ({len(text)} chars)")
        elif act == "key":
            key = str(payload.get("key", "Enter"))
            self.cdp.press_key(key)
        elif act == "back":
            self.cdp.back()
        elif act == "reload":
            self.cdp.reload()
        else:
            raise ValueError(f"Unknown browser action: {act}")
        return {"ok": True, "url": self.cdp.current_url, "title": self.cdp.current_title}

    # ------------------------------------------------------------------
    # Shared /mnt/user-data File Explorer
    # ------------------------------------------------------------------
    def list_files(self) -> list[dict[str, Any]]:
        script = r"""python3 - <<'PY'
import json, os
root = "/mnt/user-data"
items = []
for sub in ("workspace", "outputs", "uploads"):
    base = os.path.join(root, sub)
    if not os.path.isdir(base):
        continue
    for dirpath, _, filenames in os.walk(base):
        for name in sorted(filenames):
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
    # Mission orchestration
    # ------------------------------------------------------------------
    def start_mission(self, mission_id: str, interactive_gate: bool = True) -> dict[str, Any]:
        with self._lock:
            if self.mission_status == "running":
                raise RuntimeError("A mission is already running")
            if self.control_mode == "REVOKED":
                self.audit("fencing.blocked", f"Rejected start_mission({mission_id}): 403 SESSION_REVOKED")
                raise SessionRevokedError("Session lease is REVOKED — click 「重置会话」 first")
            self.active_mission_id = mission_id
            self.mission_status = "running"
            self.mission_error = ""
            self.mission_steps = []
            self.interactive_gate = interactive_gate
            self.control_mode = "AGENT"
            self.control_banner = f"正在执行任务：{mission_id} — 随时可点击「接管控制」或「实时吊销」"

        self.audit("mission.start", f"Started real end-to-end mission '{mission_id}'")

        def _worker() -> None:
            try:
                self._runner.run(mission_id, self.mission_steps)
                with self._lock:
                    self.mission_status = "done"
                    self.control_banner = f"任务 {mission_id} 全部步骤执行完成！可在上方切换画布/文件浏览器查看产物"
                self.audit("mission.done", f"Mission '{mission_id}' completed successfully")
            except SessionRevokedError as err:
                with self._lock:
                    self.mission_status = "revoked"
                    self.mission_error = str(err)
            except Exception as err:
                with self._lock:
                    self.mission_status = "failed"
                    self.mission_error = str(err)
                self.audit("mission.failed", f"Mission '{mission_id}' failed: {err}")

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "mission_id": mission_id}

    def state_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "runtime_endpoint": self.runtime_endpoint,
                "coding_instance_id": self.coding_instance_id,
                "workbench_container": self.workbench_container,
                "shared_volume": self.shared_volume,
                "browser_version": self.cdp.browser_version,
                "browser_url": self.cdp.current_url,
                "browser_title": self.cdp.current_title,
                "control_mode": self.control_mode,
                "control_banner": self.control_banner,
                "lease_id": self.lease_id,
                "missions": MISSIONS_META,
                "active_mission_id": self.active_mission_id,
                "mission_status": self.mission_status,
                "mission_error": self.mission_error,
                "mission_steps": list(self.mission_steps),
                "audit_log": list(self.audit_log[:30]),
            }


def make_handler(ctrl: WorkbenchController):
    index_html = (WORKBENCH_DIR / "index.html").read_bytes()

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
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(index_html)))
                    self.end_headers()
                    self.wfile.write(index_html)
                    return

                if path == "/api/state":
                    self._send_json(200, ctrl.state_snapshot())
                    return

                if path == "/api/browser/frame":
                    data = ctrl.cdp.screenshot(fmt="jpeg", quality=74)
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path == "/api/desktop/frame":
                    data = ctrl.capture_desktop_jpeg()
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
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
                    self._send_json(200, ctrl.start_mission(mid, interactive_gate=gate))
                    return

                if path == "/api/control/takeover":
                    ctrl.set_control_mode("HUMAN")
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode})
                    return

                if path == "/api/control/handback":
                    if ctrl.control_mode == "REVOKED":
                        self._send_json(403, {"ok": False, "error": "Session is revoked; click Reset first"})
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

                if path == "/api/browser/action":
                    self._send_json(200, ctrl.browser_action(body))
                    return

                if path == "/api/desktop/action":
                    self._send_json(200, ctrl.desktop_action(body))
                    return

                if path == "/api/terminal/exec":
                    cmd = str(body.get("command", "")).strip()
                    target = str(body.get("target", "coding"))
                    if not cmd:
                        self._send_json(400, {"ok": False, "error": "empty command"})
                        return
                    t0 = time.time()
                    if target == "coding":
                        out = ctrl.exec_coding(cmd)
                    else:
                        out = ctrl.exec_workbench(cmd)
                    ms = int((time.time() - t0) * 1000)
                    ctrl.audit("terminal.exec", f"[{target}] $ {cmd} ({ms}ms)")
                    self._send_json(200, {"ok": True, "output": out, "duration_ms": ms, "target": target})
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

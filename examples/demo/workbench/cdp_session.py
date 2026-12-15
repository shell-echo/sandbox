#!/usr/bin/env python3
"""Persistent thread-safe Chrome DevTools Protocol (CDP) session + Live Inspector (stdlib only).

Features a background WebSocket reader thread so live Chromium events
(Console, Network with sensitive-header redaction, and Sources script discovery)
are captured continuously in bounded ring buffers even while the user interacts
freely inside the 30fps desktop Chrome window.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import queue
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request
from typing import Any

REDACTED = "[REDACTED]"
SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-access-token",
    "api-key",
    "apikey",
}


def is_sensitive_header(name: str) -> bool:
    k = name.strip().lower()
    if k in SENSITIVE_HEADER_KEYS:
        return True
    return ("token" in k) or ("secret" in k) or ("cookie" in k)


def redact_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k)
        out[ks] = REDACTED if is_sensitive_header(ks) else str(v)
    return out


class _WSClient:
    """Minimal RFC 6455 WebSocket client using Python standard library only."""

    def __init__(self, url: str, timeout: float = 15.0) -> None:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._send_lock = threading.Lock()

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed unexpectedly")
            buf += chunk
        header, self._buf = buf.split(b"\r\n\r\n", 1)
        first_line = header.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        if "101" not in first_line:
            raise RuntimeError(f"WebSocket upgrade failed: {first_line}")

        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected.encode("ascii") not in header:
            raise RuntimeError("WebSocket Sec-WebSocket-Accept mismatch")

        # Switch to streaming mode with periodic timeout for clean shutdown
        self.sock.settimeout(1.0)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                raise RuntimeError("WebSocket closed while reading frame")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self._send_lock:
            self.sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            data = self._read_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise RuntimeError("WebSocket closed by remote peer")
            if opcode == 0x9:
                self._send_pong(data)
                continue
            if opcode == 0xA:
                continue
            fragments.append(data)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def _send_pong(self, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x8A, 0x80 | len(payload)]) + mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self._send_lock:
            self.sock.sendall(bytes(header) + masked)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _fetch_json(url: str, timeout: float = 3.0) -> Any:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class CDPSession:
    """Thread-safe persistent CDP controller + real-time redacted Inspector."""

    def __init__(
        self,
        base_url: str,
        width: int = 1280,
        height: int = 720,
        emulate_viewport: bool = False,
        buffer_limit: int = 200,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.width = width
        self.height = height
        self.emulate_viewport = emulate_viewport
        self.buffer_limit = buffer_limit

        self._conn_lock = threading.RLock()
        self._pending_lock = threading.Lock()
        self._inspect_lock = threading.RLock()

        self._ws: _WSClient | None = None
        self._reader_thread: threading.Thread | None = None
        self._stop_ev = threading.Event()
        self._req_id = 0
        self._pending: dict[int, queue.Queue[dict[str, Any]]] = {}

        self.browser_version = "connecting..."
        self.current_url = "about:blank"
        self.current_title = ""
        self.page_id = ""

        # Real-time bounded Inspector ring buffers (all headers redacted)
        self._console: list[dict[str, Any]] = []
        self._network: list[dict[str, Any]] = []
        self._network_by_id: dict[str, dict[str, Any]] = {}
        self._sources: list[dict[str, Any]] = []
        self._source_ids: set[str] = set()

    def connect(self, deadline: float = 25.0) -> dict[str, Any]:
        with self._conn_lock:
            return self._connect_locked(deadline=deadline)

    def _connect_locked(self, deadline: float = 15.0) -> dict[str, Any]:
        end = time.time() + deadline
        last_err: Exception | None = None
        version: dict[str, Any] | None = None
        while time.time() < end:
            try:
                version = _fetch_json(f"{self.base_url}/json/version", timeout=2.0)
                break
            except Exception as err:
                last_err = err
                time.sleep(0.25)
        if version is None:
            raise RuntimeError(f"CDP endpoint {self.base_url} not ready: {last_err}")

        self.browser_version = version.get("Browser", "Chromium")
        targets = _fetch_json(f"{self.base_url}/json/list", timeout=3.0)
        page = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
        if page is None:
            raise RuntimeError(f"No CDP page target found: {targets}")

        self.page_id = str(page.get("id", ""))
        parsed_base = urllib.parse.urlparse(self.base_url)
        parsed_ws = urllib.parse.urlparse(page["webSocketDebuggerUrl"])
        ws_url = parsed_ws._replace(netloc=parsed_base.netloc).geturl()

        self._close_ws_locked()
        self._stop_ev.clear()
        ws = _WSClient(ws_url, timeout=15.0)
        self._ws = ws
        self._reader_thread = threading.Thread(target=self._read_loop, args=(ws,), daemon=True)
        self._reader_thread.start()

        # Enable live read-only inspection domains alongside Page
        for domain in ("Page.enable", "Runtime.enable", "Log.enable", "Network.enable", "Debugger.enable", "DOM.enable"):
            try:
                self._call_locked(domain)
            except Exception:
                pass
        if self.emulate_viewport:
            self._call_locked(
                "Emulation.setDeviceMetricsOverride",
                {"width": self.width, "height": self.height, "deviceScaleFactor": 1, "mobile": False},
            )
        return version

    def _close_ws_locked(self) -> None:
        self._stop_ev.set()
        if self._ws is not None:
            self._ws.close()
            self._ws = None
        with self._pending_lock:
            for q in self._pending.values():
                q.put({"error": {"message": "WebSocket reconnecting"}})
            self._pending.clear()

    def _read_loop(self, ws: _WSClient) -> None:
        while not self._stop_ev.is_set():
            try:
                raw = ws.recv_text()
            except Exception:
                break
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if "id" in msg:
                req_id = msg["id"]
                with self._pending_lock:
                    q = self._pending.pop(req_id, None)
                if q is not None:
                    q.put(msg)
            elif "method" in msg:
                self._handle_event(msg["method"], msg.get("params") or {})

    # ------------------------------------------------------------------
    # Real-time CDP Inspector Event Handlers (always redacted & bounded)
    # ------------------------------------------------------------------
    def _handle_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Runtime.consoleAPICalled":
            level = str(params.get("type", "log")).lower()
            if level == "warning":
                level = "warn"
            args = params.get("args") or []
            parts: list[str] = []
            for a in args:
                if "value" in a:
                    parts.append(str(a["value"]))
                elif a.get("description"):
                    parts.append(str(a["description"]))
                else:
                    parts.append(str(a.get("type", "")))
            text = " ".join(parts).strip()
            stack = params.get("stackTrace", {}).get("callFrames") or []
            src = ""
            if stack:
                f0 = stack[0]
                src = f"{f0.get('url', '')}:{int(f0.get('lineNumber', 0)) + 1}"
            self._append_console(level, text or "(empty)", src)

        elif method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails") or {}
            exc = details.get("exception") or {}
            text = str(exc.get("description") or details.get("text") or "Uncaught exception")
            src = f"{details.get('url', '')}:{int(details.get('lineNumber', 0)) + 1}"
            self._append_console("error", text, src)

        elif method == "Log.entryAdded":
            entry = params.get("entry") or {}
            level = str(entry.get("level", "info")).lower()
            if level == "warning":
                level = "warn"
            self._append_console(level, str(entry.get("text", "")), str(entry.get("url", "")))

        elif method == "Network.requestWillBeSent":
            req_id = str(params.get("requestId", ""))
            req = params.get("request") or {}
            url = str(req.get("url", ""))
            if not req_id or url.startswith("data:"):
                return
            rec = {
                "request_id": req_id,
                "ts": time.strftime("%H:%M:%S"),
                "start_t": float(params.get("timestamp", time.time())),
                "method": str(req.get("method", "GET")),
                "url": url,
                "type": str(params.get("type", "Other")),
                "status": 0,
                "mime": "",
                "duration_ms": 0,
                "size": 0,
                "failed": False,
                "error": "",
                "request_headers": redact_headers(req.get("headers")),
                "response_headers": {},
            }
            with self._inspect_lock:
                self._network.append(rec)
                self._network_by_id[req_id] = rec
                if len(self._network) > self.buffer_limit:
                    evicted = self._network.pop(0)
                    self._network_by_id.pop(evicted["request_id"], None)

        elif method == "Network.responseReceived":
            req_id = str(params.get("requestId", ""))
            resp = params.get("response") or {}
            with self._inspect_lock:
                rec = self._network_by_id.get(req_id)
                if rec is not None:
                    rec["status"] = int(resp.get("status", 0))
                    rec["mime"] = str(resp.get("mimeType", ""))
                    rec["response_headers"] = redact_headers(resp.get("headers"))
                    t_now = float(params.get("timestamp", rec["start_t"]))
                    rec["duration_ms"] = max(0, int((t_now - rec["start_t"]) * 1000))

        elif method == "Network.loadingFinished":
            req_id = str(params.get("requestId", ""))
            with self._inspect_lock:
                rec = self._network_by_id.get(req_id)
                if rec is not None:
                    rec["size"] = int(params.get("encodedDataLength", 0) or 0)
                    t_now = float(params.get("timestamp", rec["start_t"]))
                    rec["duration_ms"] = max(rec["duration_ms"], int((t_now - rec["start_t"]) * 1000))

        elif method == "Network.loadingFailed":
            req_id = str(params.get("requestId", ""))
            with self._inspect_lock:
                rec = self._network_by_id.get(req_id)
                if rec is not None:
                    rec["failed"] = True
                    rec["error"] = str(params.get("errorText", "failed"))

        elif method == "Debugger.scriptParsed":
            sid = str(params.get("scriptId", ""))
            url = str(params.get("url", "")).strip()
            if not sid or not url or url.startswith(("extensions::", "chrome-extension://")):
                return
            with self._inspect_lock:
                if sid in self._source_ids:
                    return
                self._source_ids.add(sid)
                self._sources.insert(
                    0,
                    {
                        "script_id": sid,
                        "url": url,
                        "length": int(params.get("length", 0) or 0),
                    },
                )
                if len(self._sources) > 120:
                    evicted = self._sources.pop()
                    self._source_ids.discard(evicted["script_id"])

        elif method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            if not frame.get("parentId") and frame.get("url"):
                self.current_url = str(frame["url"])

    def _append_console(self, level: str, text: str, source: str) -> None:
        if len(text) > 2000:
            text = text[:2000] + "…[truncated]"
        with self._inspect_lock:
            self._console.append(
                {
                    "ts": time.strftime("%H:%M:%S"),
                    "level": level,
                    "text": text,
                    "source": source,
                }
            )
            if len(self._console) > self.buffer_limit:
                self._console.pop(0)

    def get_local_devtools_url(self) -> str:
        """Return Chromium's locally bundled official DevTools Frontend URL (all 10 panels, zero CDN)."""
        try:
            targets = _fetch_json(f"{self.base_url}/json/list", timeout=1.2)
            page = next((t for t in targets if t.get("type") == "page" and t.get("id")), None)
            if not page:
                self.page_id = ""
                return ""
            self.page_id = str(page["id"])
        except Exception:
            self.page_id = ""
            return ""
        netloc = urllib.parse.urlparse(self.base_url).netloc
        return f"{self.base_url}/devtools/devtools_app.html?ws={netloc}/devtools/page/{self.page_id}"

    def inspect_summary(self) -> dict[str, Any]:
        with self._inspect_lock:
            console_copy = list(reversed(self._console[-100:]))
            network_copy = [
                {k: v for k, v in n.items() if k != "start_t"}
                for n in reversed(self._network[-120:])
            ]
            sources_copy = list(self._sources[:80])
            err_count = sum(1 for c in self._console if c["level"] == "error")
            net_err = sum(1 for n in self._network if n["failed"] or n["status"] >= 400)
            return {
                "console": console_copy,
                "network": network_copy,
                "sources": sources_copy,
                "counts": {
                    "console": len(self._console),
                    "console_errors": err_count,
                    "network": len(self._network),
                    "network_errors": net_err,
                    "sources": len(self._sources),
                },
            }

    def clear_inspect(self) -> None:
        with self._inspect_lock:
            self._console.clear()
            self._network.clear()
            self._network_by_id.clear()

    def get_script_source(self, script_id: str) -> dict[str, Any]:
        res = self.call("Debugger.getScriptSource", {"scriptId": script_id})
        src = str(res.get("scriptSource", ""))
        truncated = len(src) > 120000
        if truncated:
            src = src[:120000] + "\n/* ... truncated at 120 KB ... */"
        return {"script_id": script_id, "source": src, "truncated": truncated}

    def inspect_dom(self, selector: str = "") -> dict[str, Any]:
        """Read-only Elements / DOM + Computed Style snapshot."""
        sel = selector.strip()
        if not sel:
            sel = "h1, h2, nav, header, button, a, input, table, .card, .kpi, .vid, .item"
        js = (
            "((sel) => {"
            "  const nodes = [];"
            "  let matched = [];"
            "  try { matched = Array.from(document.querySelectorAll(sel)); } catch (e) { return {error: String(e), url: location.href, title: document.title, nodes: []}; }"
            "  for (const el of matched.slice(0, 35)) {"
            "    const cs = window.getComputedStyle(el);"
            "    const attrs = {};"
            "    for (const a of Array.from(el.attributes || []).slice(0, 8)) attrs[a.name] = a.value.slice(0, 120);"
            "    nodes.push({"
            "      tag: el.tagName.toLowerCase(),"
            "      id: el.id || '',"
            "      classes: typeof el.className === 'string' ? el.className.trim().slice(0, 80) : '',"
            "      text: (el.innerText || el.value || '').trim().replace(/\\s+/g, ' ').slice(0, 120),"
            "      attrs,"
            "      outerHTML: (el.outerHTML || '').slice(0, 420),"
            "      styles: { display: cs.display, color: cs.color, background: cs.backgroundColor, fontSize: cs.fontSize, width: cs.width, height: cs.height }"
            "    });"
            "  }"
            "  return { url: location.href, title: document.title || '', total_elements: document.querySelectorAll('*').length, matched_count: matched.length, selector: sel, nodes };"
            f"}})({json.dumps(sel)})"
        )
        data = self.evaluate(js)
        return data if isinstance(data, dict) else {"url": self.current_url, "title": self.current_title, "nodes": []}

    # ------------------------------------------------------------------
    # Thread-safe RPC call mechanism
    # ------------------------------------------------------------------
    def _call_locked(self, method: str, params: dict[str, Any] | None = None, timeout: float = 15.0) -> dict[str, Any]:
        if self._ws is None:
            self._connect_locked()
        assert self._ws is not None
        with self._pending_lock:
            self._req_id += 1
            req_id = self._req_id
            q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
            self._pending[req_id] = q
        try:
            self._ws.send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
            msg = q.get(timeout=timeout)
        except queue.Empty as err:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise TimeoutError(f"CDP {method} timed out") from err
        if "error" in msg:
            raise RuntimeError(f"CDP {method} failed: {msg['error']}")
        return msg.get("result", {})

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._conn_lock:
            try:
                return self._call_locked(method, params)
            except Exception:
                self._connect_locked(deadline=8.0)
                return self._call_locked(method, params)

    def navigate(self, url: str, wait_ready: bool = True) -> dict[str, Any]:
        if not url.startswith(("http://", "https://", "file://", "about:", "data:")):
            url = "http://" + url
        res = self.call("Page.navigate", {"url": url})
        if wait_ready:
            for _ in range(40):
                state = self.evaluate("document.readyState")
                loc = self.evaluate("location.href")
                if state == "complete" and (url == "about:blank" or loc != "about:blank"):
                    break
                time.sleep(0.1)
            time.sleep(0.15)
        self.refresh_meta()
        return res

    def reload(self) -> None:
        self.call("Page.reload", {"ignoreCache": True})
        time.sleep(0.3)
        self.refresh_meta()

    def back(self) -> None:
        self.evaluate("window.history.back()")
        time.sleep(0.25)
        self.refresh_meta()

    def evaluate(self, expression: str) -> Any:
        res = self.call("Runtime.evaluate", {"expression": expression, "returnByValue": True})
        return res.get("result", {}).get("value")

    def refresh_meta(self) -> dict[str, str]:
        try:
            meta = self.evaluate("({url: location.href, title: document.title || ''})")
            if isinstance(meta, dict):
                self.current_url = str(meta.get("url", self.current_url))
                self.current_title = str(meta.get("title", self.current_title))
        except Exception:
            pass
        return {"url": self.current_url, "title": self.current_title}

    def click(self, x: float, y: float, button: str = "left") -> None:
        self.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
        self.call(
            "Input.dispatchMouseEvent",
            {"type": "mousePressed", "x": x, "y": y, "button": button, "clickCount": 1},
        )
        self.call(
            "Input.dispatchMouseEvent",
            {"type": "mouseReleased", "x": x, "y": y, "button": button, "clickCount": 1},
        )
        time.sleep(0.08)
        self.refresh_meta()

    def wheel(self, x: float, y: float, delta_x: float = 0, delta_y: float = 120) -> None:
        self.call(
            "Input.dispatchMouseEvent",
            {"type": "mouseWheel", "x": x, "y": y, "deltaX": delta_x, "deltaY": delta_y},
        )

    def insert_text(self, text: str) -> None:
        self.call("Input.insertText", {"text": text})

    def press_key(self, key: str) -> None:
        key_map = {
            "Enter": ("Enter", "Enter", 13, "\r"),
            "Backspace": ("Backspace", "Backspace", 8, ""),
            "Tab": ("Tab", "Tab", 9, ""),
            "Escape": ("Escape", "Escape", 27, ""),
            "ArrowDown": ("ArrowDown", "ArrowDown", 40, ""),
            "ArrowUp": ("ArrowUp", "ArrowUp", 38, ""),
        }
        k, code, vk, txt = key_map.get(key, (key, key, ord(key[0]) if key else 0, key if len(key) == 1 else ""))
        self.call(
            "Input.dispatchKeyEvent",
            {
                "type": "rawKeyDown" if not txt else "keyDown",
                "key": k,
                "code": code,
                "windowsVirtualKeyCode": vk,
                "nativeVirtualKeyCode": vk,
                "text": txt,
            },
        )
        self.call(
            "Input.dispatchKeyEvent",
            {
                "type": "keyUp",
                "key": k,
                "code": code,
                "windowsVirtualKeyCode": vk,
                "nativeVirtualKeyCode": vk,
            },
        )

    def screenshot(self, fmt: str = "jpeg", quality: int = 75) -> bytes:
        params: dict[str, Any] = {"format": fmt}
        if fmt == "jpeg":
            params["quality"] = quality
        res = self.call("Page.captureScreenshot", params)
        return base64.b64decode(res["data"])

    def close(self) -> None:
        with self._conn_lock:
            self._close_ws_locked()

#!/usr/bin/env python3
"""Persistent thread-safe Chrome DevTools Protocol (CDP) session client (stdlib only).

Provides live JPEG screencast frames, real mouse/wheel/keyboard input dispatch,
navigation, and JS DOM evaluation against a running Chromium headless-shell.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request
from typing import Any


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

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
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
                return b"".join(fragments).decode("utf-8")

    def _send_pong(self, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x8A, 0x80 | len(payload)]) + mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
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
    """Thread-safe persistent CDP page controller with auto-reconnect."""

    def __init__(
        self,
        base_url: str,
        width: int = 1280,
        height: int = 720,
        emulate_viewport: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.width = width
        self.height = height
        self.emulate_viewport = emulate_viewport
        self._lock = threading.Lock()
        self._ws: _WSClient | None = None
        self._req_id = 0
        self.browser_version = "connecting..."
        self.current_url = "about:blank"
        self.current_title = ""

    def connect(self, deadline: float = 20.0) -> dict[str, Any]:
        with self._lock:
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

        parsed_base = urllib.parse.urlparse(self.base_url)
        parsed_ws = urllib.parse.urlparse(page["webSocketDebuggerUrl"])
        ws_url = parsed_ws._replace(netloc=parsed_base.netloc).geturl()

        if self._ws is not None:
            self._ws.close()
        self._ws = _WSClient(ws_url, timeout=15.0)
        self._call_locked("Page.enable")
        if self.emulate_viewport:
            self._call_locked(
                "Emulation.setDeviceMetricsOverride",
                {"width": self.width, "height": self.height, "deviceScaleFactor": 1, "mobile": False},
            )
        return version

    def _call_locked(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._ws is None:
            self._connect_locked()
        assert self._ws is not None
        self._req_id += 1
        req_id = self._req_id
        self._ws.send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
        while True:
            raw = self._ws.recv_text()
            msg = json.loads(raw)
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result", {})

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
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
        with self._lock:
            if self._ws is not None:
                self._ws.close()
                self._ws = None

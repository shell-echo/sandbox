#!/usr/bin/env python3
"""Zero-dependency Chrome DevTools Protocol (CDP) client for real Browser/Full demos.

Connects to a live Chromium headless-shell /json/version + WebSocket target,
navigates to a URL, evaluates live DOM state via Runtime.evaluate, and captures
a 1280x720 PNG screenshot via Page.captureScreenshot.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request


class SimpleWS:
    """Minimal RFC 6455 WebSocket client using Python stdlib only."""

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
            if opcode == 0x8:  # close
                raise RuntimeError("WebSocket closed by remote peer")
            if opcode == 0x9:  # ping -> pong
                self._send_pong(data)
                continue
            if opcode == 0xA:  # pong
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


def fetch_json(url: str, timeout: float = 3.0):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for_cdp(base_url: str, deadline: float = 15.0) -> dict:
    end = time.time() + deadline
    last_err: Exception | None = None
    while time.time() < end:
        try:
            return fetch_json(f"{base_url}/json/version", timeout=2.0)
        except Exception as err:
            last_err = err
            time.sleep(0.2)
    raise RuntimeError(f"CDP endpoint {base_url} not ready: {last_err}")


def cdp_call(ws: SimpleWS, req_id: int, method: str, params: dict | None = None) -> dict:
    ws.send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
    while True:
        msg = json.loads(ws.recv_text())
        if msg.get("id") == req_id:
            if "error" in msg:
                raise RuntimeError(f"CDP {method} failed: {msg['error']}")
            return msg.get("result", {})


def main() -> int:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <cdp-http-url> <target-url> <output-png>", file=sys.stderr)
        return 2

    base_url, target_url, output_png = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
    version = wait_for_cdp(base_url)
    print(f"    [cdp:version] {version.get('Browser', 'unknown')} (protocol {version.get('Protocol-Version', '?')})")

    targets = fetch_json(f"{base_url}/json/list", timeout=3.0)
    page_target = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
    if page_target is None:
        raise RuntimeError(f"No page target found in /json/list: {targets}")

    ws_url = page_target["webSocketDebuggerUrl"]
    # Rewrite container-local host/port to caller-supplied base_url host/port
    parsed_base = urllib.parse.urlparse(base_url)
    parsed_ws = urllib.parse.urlparse(ws_url)
    ws_url = parsed_ws._replace(netloc=parsed_base.netloc).geturl()

    ws = SimpleWS(ws_url)
    try:
        cdp_call(ws, 1, "Page.enable")
        cdp_call(
            ws,
            2,
            "Emulation.setDeviceMetricsOverride",
            {"width": 1280, "height": 720, "deviceScaleFactor": 1, "mobile": False},
        )
        cdp_call(ws, 3, "Page.navigate", {"url": target_url})

        # Wait for the target page (not about:blank) to finish loading
        for idx in range(50):
            res = cdp_call(
                ws,
                10 + idx,
                "Runtime.evaluate",
                {
                    "expression": "location.href !== 'about:blank' && document.readyState === 'complete'",
                    "returnByValue": True,
                },
            )
            if res.get("result", {}).get("value") is True:
                break
            time.sleep(0.1)
        time.sleep(0.2)

        dom = cdp_call(
            ws,
            100,
            "Runtime.evaluate",
            {
                "expression": "(document.title || 'untitled') + ' :: ' + (document.querySelector('h1')?.innerText || '')",
                "returnByValue": True,
            },
        )
        print(f"    [cdp:dom] {dom.get('result', {}).get('value', '')}")

        shot = cdp_call(ws, 101, "Page.captureScreenshot", {"format": "png"})
        png_bytes = base64.b64decode(shot["data"])
        os.makedirs(os.path.dirname(os.path.abspath(output_png)), exist_ok=True)
        with open(output_png, "wb") as fh:
            fh.write(png_bytes)
        print(f"    [cdp:screenshot] saved {output_png} ({len(png_bytes)} bytes)")
    finally:
        ws.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

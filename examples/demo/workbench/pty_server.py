#!/usr/bin/env python3
"""Zero-dependency real Linux PTY over RFC 6455 WebSocket (Python stdlib only).

Runs inside the hardened workbench container on 0.0.0.0:7681 (exposed to host
loopback only). Each browser xterm.js connection receives a real interactive
Linux pseudo-terminal (`/bin/bash -i`, TERM=xterm-256color) supporting ANSI
colors, Tab completion, Ctrl+C, vim, python3 REPL, and dynamic TIOCSWINSZ resize.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import json
import os
import pty
import re
import select
import signal
import socket
import struct
import termios
import threading
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HANDSHAKE_BYTES = 16 * 1024
DEFAULT_LOOPBACK_ORIGIN_RE = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$", re.IGNORECASE)
PTY_TOKEN_FILE = os.environ.get("PTY_TOKEN_FILE", "/tmp/pty-token")
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_CONNS: set[socket.socket] = set()


def _current_expected_token() -> tuple[str, bool]:
    """Return (expected_token, enforced). Empty token while enforced means revoked."""
    env_token = os.environ.get("PTY_TOKEN", "").strip()
    token_file = os.environ.get("PTY_TOKEN_FILE", PTY_TOKEN_FILE).strip()
    enforced = bool(env_token) or bool(os.environ.get("PTY_TOKEN_FILE", "").strip())
    if not enforced:
        return "", False
    if token_file:
        try:
            with open(token_file, "r", encoding="utf-8") as fh:
                return fh.read().strip(), True
        except OSError:
            return "", True
    return env_token, True


def _revoke_active_connections(_signum: int = 0, _frame=None) -> None:
    with _ACTIVE_LOCK:
        conns = list(_ACTIVE_CONNS)
    for conn in conns:
        # Only shutdown here; let each _handle_client thread own conn.close()
        # in its finally block so the fd cannot be reused while select() is active.
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _origin_allowed(origin: str) -> bool:
    if not origin:
        return False
    raw_allow = os.environ.get("PTY_ALLOWED_ORIGINS", "").strip()
    if raw_allow:
        allowed = {item.strip().lower() for item in raw_allow.split(",") if item.strip()}
        return origin.lower() in allowed
    return bool(DEFAULT_LOOPBACK_ORIGIN_RE.match(origin))


def _ws_handshake(conn: socket.socket) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("closed during handshake")
        buf += chunk
        if len(buf) > MAX_HANDSHAKE_BYTES:
            conn.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
            raise ConnectionError("handshake header too large")
    header_bytes, rest = buf.split(b"\r\n\r\n", 1)
    lines = header_bytes.decode("latin1").split("\r\n")
    if not lines:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        raise ConnectionError("empty handshake")
    req_parts = lines[0].split(" ")
    if len(req_parts) < 2 or req_parts[0] != "GET":
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        raise ConnectionError("invalid request line")
    target = req_parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    origin = headers.get("origin", "").strip()
    if not _origin_allowed(origin):
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        raise ConnectionError("forbidden websocket origin")
    expected_token, token_enforced = _current_expected_token()
    if token_enforced:
        qs = parse_qs(urlsplit(target).query)
        provided = (qs.get("token") or [""])[0]
        if not expected_token or not provided or not hmac.compare_digest(provided, expected_token):
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            raise ConnectionError("invalid or revoked pty token")
    key = headers.get("sec-websocket-key", "")
    if not key:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        raise ConnectionError("missing Sec-WebSocket-Key")
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    conn.sendall(resp.encode("ascii"))
    return rest


def _ws_send(conn: socket.socket, payload: bytes, opcode: int = 0x1) -> None:
    length = len(payload)
    header = bytearray([0x80 | opcode])
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    conn.sendall(bytes(header) + payload)


class _FrameReader:
    def __init__(self, initial: bytes) -> None:
        self.buf = bytearray(initial)

    def feed(self, data: bytes) -> None:
        self.buf.extend(data)

    def next_frame(self) -> tuple[int, bytes] | None:
        if len(self.buf) < 2:
            return None
        b1, b2 = self.buf[0], self.buf[1]
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        idx = 2
        if length == 126:
            if len(self.buf) < 4:
                return None
            length = struct.unpack("!H", self.buf[2:4])[0]
            idx = 4
        elif length == 127:
            if len(self.buf) < 10:
                return None
            length = struct.unpack("!Q", self.buf[2:10])[0]
            idx = 10
        mask_len = 4 if masked else 0
        if len(self.buf) < idx + mask_len + length:
            return None
        mask = bytes(self.buf[idx : idx + mask_len])
        payload = bytes(self.buf[idx + mask_len : idx + mask_len + length])
        del self.buf[: idx + mask_len + length]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    rows = max(5, min(200, rows))
    cols = max(20, min(400, cols))
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def _handle_client(conn: socket.socket) -> None:
    master_fd: int | None = None
    child_pid: int | None = None
    try:
        conn.settimeout(10.0)
        rest = _ws_handshake(conn)
        conn.settimeout(None)
        with _ACTIVE_LOCK:
            _ACTIVE_CONNS.add(conn)
        reader = _FrameReader(rest)

        pid, fd = pty.fork()
        if pid == 0:
            os.chdir("/mnt/user-data/workspace")
            env = dict(os.environ)
            env["TERM"] = "xterm-256color"
            env["COLORTERM"] = "truecolor"
            env["PS1"] = r"\[\e[1;32m\]sandbox\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ "
            os.execvpe("/bin/bash", ["/bin/bash", "-i"], env)
            os._exit(1)

        child_pid = pid
        master_fd = fd
        _set_winsize(master_fd, 28, 100)

        while True:
            rlist, _, _ = select.select([conn, master_fd], [], [], 30.0)
            if not rlist:
                _ws_send(conn, b"", opcode=0x9)
                continue

            if master_fd in rlist:
                try:
                    out = os.read(master_fd, 8192)
                except OSError:
                    break
                if not out:
                    break
                _ws_send(conn, out, opcode=0x1)

            if conn in rlist:
                chunk = conn.recv(8192)
                if not chunk:
                    break
                reader.feed(chunk)
                while True:
                    frame = reader.next_frame()
                    if frame is None:
                        break
                    opcode, payload = frame
                    if opcode == 0x8:
                        return
                    if opcode == 0x9:
                        _ws_send(conn, payload, opcode=0xA)
                        continue
                    if opcode in (0x1, 0x2):
                        # Support JSON control message for terminal resize
                        if payload.startswith(b'{"type":"resize"'):
                            try:
                                msg = json.loads(payload.decode("utf-8"))
                                _set_winsize(master_fd, int(msg.get("rows", 28)), int(msg.get("cols", 100)))
                                continue
                            except Exception:
                                pass
                        os.write(master_fd, payload)
    except Exception:
        pass
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE_CONNS.discard(conn)
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGHUP)
                os.waitpid(child_pid, os.WNOHANG)
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    init_token = os.environ.get("PTY_TOKEN", "").strip()
    token_file = os.environ.get("PTY_TOKEN_FILE", PTY_TOKEN_FILE).strip()
    if init_token and token_file and not os.path.exists(token_file):
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(init_token)
    signal.signal(signal.SIGUSR1, _revoke_active_connections)
    port = int(os.environ.get("PTY_PORT", "7681"))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(32)
    print(f"PTY_WS_READY ws://0.0.0.0:{port}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=_handle_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()

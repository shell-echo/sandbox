#!/usr/bin/env python3
"""Minimal loopback static server exposing ONLY the Streaming Viewer HTML and compiled SDK modules.

Never serves the repository root, `.git`, or local configuration files.
"""

from __future__ import annotations

import argparse
import http.server
from pathlib import Path
from urllib.parse import urlparse

VIEWER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VIEWER_DIR.parent.parent
SDK_DIST_DIR = REPO_ROOT / "sdk" / "typescript" / "dist"

ALLOWED_FILES: dict[str, tuple[Path, str]] = {
    "/": (VIEWER_DIR / "index.html", "text/html; charset=utf-8"),
    "/index.html": (VIEWER_DIR / "index.html", "text/html; charset=utf-8"),
    "/sdk/index.js": (SDK_DIST_DIR / "index.js", "application/javascript; charset=utf-8"),
    "/sdk/client.js": (SDK_DIST_DIR / "client.js", "application/javascript; charset=utf-8"),
    "/sdk/viewer.js": (SDK_DIST_DIR / "viewer.js", "application/javascript; charset=utf-8"),
}


class _AllowlistHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        entry = ALLOWED_FILES.get(path)
        if entry is None:
            self.send_error(404, "Not Found")
            return
        file_path, content_type = entry
        if not file_path.is_file():
            self.send_error(404, "Not Found")
            return
        data = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(description="Allowlist loopback server for examples/streaming-viewer")
    parser.add_argument("--port", type=int, default=18088)
    args = parser.parse_args()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), _AllowlistHandler)
    print(f"Open http://127.0.0.1:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Minimal loopback server for the viewer, local SDK modules and two live control routes.

Never serves the repository root, `.git`, or local configuration files.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import re
from pathlib import Path
from urllib.parse import urlparse

VIEWER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VIEWER_DIR.parent.parent
SDK_DIST_DIR = REPO_ROOT / "sdk" / "typescript" / "dist"

ALLOWED_FILES: dict[str, tuple[Path, str]] = {
    "/": (VIEWER_DIR / "index.html", "text/html; charset=utf-8"),
    "/index.html": (VIEWER_DIR / "index.html", "text/html; charset=utf-8"),
    "/logo.png": (REPO_ROOT / "docs" / "assets" / "logo.png", "image/png"),
    "/sdk/index.js": (SDK_DIST_DIR / "index.js", "application/javascript; charset=utf-8"),
    "/sdk/client.js": (SDK_DIST_DIR / "client.js", "application/javascript; charset=utf-8"),
    "/sdk/viewer.js": (SDK_DIST_DIR / "viewer.js", "application/javascript; charset=utf-8"),
}


VIEWER_DIST = REPO_ROOT / "sdk" / "viewer" / "dist"
ALLOWED_FILES["/viewer/index.js"] = (VIEWER_DIST / "index.js", "application/javascript")
for chunk in (VIEWER_DIST / "chunks").glob("rfb-*.js"):
    ALLOWED_FILES[f"/viewer/chunks/{chunk.name}"] = (chunk, "application/javascript")


class _AllowlistHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self) -> None:
        # Only relay explicit user credentials to the configured loopback API.
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != host or self.headers.get("Origin") != f"http://{host}":
            self.send_error(403)
            return
        auth = self.headers.get("Authorization", "")
        if not re.fullmatch(r"Bearer [!-~]{1,4096}", auth):
            self.send_error(401)
            return
        if re.fullmatch(r"/composable/workspaces/[a-zA-Z0-9_-]+/slots/full/connections", self.path):
            path = self.path
            payload = {"protocol_profile": "product-rfb.v1", "access_mode": "view"}
        elif match := re.fullmatch(r"(/composable/connections/[a-zA-Z0-9_-]+/mode)/(view|control)", self.path):
            path, mode = match.groups()
            payload = {"access_mode": mode, "release_lease": mode == "view"}
        else:
            self.send_error(404)
            return
        api = http.client.HTTPConnection("127.0.0.1", self.server.api_port, timeout=10)
        try:
            api.request("POST", path, json.dumps(payload), {
                "Authorization": auth, "Content-Type": "application/json",
            })
            response = api.getresponse()
            data = response.read(65537)
            if response.status != 200 or len(data) > 65536:
                self.send_error(response.status if 400 <= response.status < 600 else 502)
                return
        except (OSError, http.client.HTTPException):
            self.send_error(502)
            return
        finally:
            api.close()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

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
    parser.add_argument("--api-port", type=int, default=8080)
    args = parser.parse_args()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), _AllowlistHandler)
    server.api_port = args.api_port
    print(f"Open http://127.0.0.1:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

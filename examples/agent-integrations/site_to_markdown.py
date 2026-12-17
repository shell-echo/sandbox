#!/usr/bin/env python3
"""Browser (CDP) + Coding sandbox Site-to-Markdown pipeline.

Demonstrates combining a Chromium CDP browser endpoint with a hardened `coding`
sandbox container:
  1. Browser endpoint renders a web page via Chrome DevTools Protocol (CDP) and
     returns HTML (or uses a built-in sample HTML page in `--demo`).
  2. This script converts the HTML into clean Markdown + structured JSON metadata
     and persists both artifacts into an isolated `coding` sandbox under
     `/mnt/user-data/outputs/` via `SandboxManager` / `SandboxSession`.

Usage:
  # Self-contained offline demo:
  python3 examples/agent-integrations/site_to_markdown.py --demo

  # Live run against a CDP browser endpoint + local `sandbox serve`:
  python3 examples/agent-integrations/site_to_markdown.py \\
    --url https://example.com \\
    --cdp-url http://127.0.0.1:19226 \\
    --endpoint http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import html.parser
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))
sys.path.insert(0, str(REPO_ROOT / "examples" / "demo" / "workbench"))

from sandbox import SandboxManager, normalize_workspace_path  # noqa: E402

_SAMPLE_HTML = """<!doctype html>
<html>
<head><title>Sandbox Composable Architecture Notes</title></head>
<body>
  <h1>Composable AI Agent Infrastructure</h1>
  <p>Sandbox separates the locked Provider Contract from the local Composable capability layer.</p>
  <h2>Key Highlights</h2>
  <ul>
    <li>Coding baseline: 13 MiB, 169 ms cold start, non-root RO rootfs</li>
    <li>Peer on-demand slots: browser, desktop, vscode, jupyter, and custom exec</li>
    <li>Artifacts persisted safely under /mnt/user-data/outputs</li>
  </ul>
  <p>Reference: <a href="https://github.com/shell-echo/sandbox">shell-echo/sandbox</a></p>
</body>
</html>
"""


class _SimpleMarkdownExtractor(html.parser.HTMLParser):
    """Dependency-free HTML-to-Markdown converter."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.links: list[dict[str, str]] = []
        self._lines: list[str] = []
        self._buf: list[str] = []
        self._in_title = False
        self._in_skip = 0
        self._active_href: str | None = None
        self._active_link_text: list[str] = []

    def _flush(self, prefix: str = "") -> None:
        text = re.sub(r"\s+", " ", "".join(self._buf)).strip()
        self._buf.clear()
        if text:
            self._lines.append(f"{prefix}{text}")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "noscript"):
            self._in_skip += 1
            return
        if self._in_skip:
            return
        if tag == "title":
            self._in_title = True
        elif tag in ("h1", "h2", "h3", "p", "li"):
            self._flush()
            self._buf.clear()
            if tag == "h1":
                self._buf.append("# ")
            elif tag == "h2":
                self._buf.append("## ")
            elif tag == "h3":
                self._buf.append("### ")
            elif tag == "li":
                self._buf.append("- ")
        elif tag == "a":
            href = dict(attrs).get("href") or ""
            if href.startswith(("http://", "https://")):
                self._active_href = href
                self._active_link_text = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "noscript") and self._in_skip:
            self._in_skip -= 1
            return
        if self._in_skip:
            return
        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._active_href:
            label = re.sub(r"\s+", " ", "".join(self._active_link_text)).strip() or self._active_href
            self.links.append({"label": label, "href": self._active_href})
            self._buf.append(f"[{label}]({self._active_href})")
            self._active_href = None
            self._active_link_text = []
        elif tag in ("h1", "h2", "h3", "p", "li"):
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._in_skip:
            return
        if self._in_title:
            self.title += data
            return
        if self._active_href is not None:
            self._active_link_text.append(data)
            return
        self._buf.append(data)

    def to_markdown(self) -> str:
        self._flush()
        return "\n\n".join(self._lines) + "\n"


def html_to_markdown(raw_html: str) -> tuple[str, dict[str, Any]]:
    parser = _SimpleMarkdownExtractor()
    parser.feed(raw_html)
    md = parser.to_markdown()
    meta = {
        "title": parser.title.strip(),
        "link_count": len(parser.links),
        "links": parser.links,
        "markdown_bytes": len(md.encode("utf-8")),
    }
    return md, meta


def capture_html_via_cdp(cdp_url: str, target_url: str) -> str:
    from cdp_session import CDPSession  # noqa: E402

    cdp = CDPSession(cdp_url, width=1280, height=720)
    cdp.connect(deadline=20.0)
    try:
        cdp.navigate(target_url)
        html_doc = cdp.evaluate("document.documentElement.outerHTML")
        return str(html_doc or "")
    finally:
        cdp.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Browser (CDP) + Coding sandbox Site-to-Markdown pipeline")
    parser.add_argument("--demo", action="store_true", help="Run self-contained offline demo")
    parser.add_argument("--url", default="https://example.com")
    parser.add_argument("--cdp-url", default=os.environ.get("BROWSER_CDP_URL", "http://127.0.0.1:19226"))
    parser.add_argument("--endpoint", default=os.environ.get("SANDBOX_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--token", default=os.environ.get("SANDBOX_TOKEN"))
    parser.add_argument("--out-name", default="site_snapshot")
    args = parser.parse_args()

    if not re.fullmatch(r"\A[A-Za-z0-9._-]{1,64}\Z", args.out_name) or args.out_name in (".", ".."):
        raise SystemExit("--out-name must match ^[A-Za-z0-9._-]{1,64}$ (not '.' or '..')")

    out_md_path = normalize_workspace_path(f"/mnt/user-data/outputs/{args.out_name}.md")
    out_meta_path = normalize_workspace_path(f"/mnt/user-data/outputs/{args.out_name}.meta.json")

    if args.demo:
        md, meta = html_to_markdown(_SAMPLE_HTML)
        print(f"[1/2] Converted sample HTML -> Markdown ({meta['markdown_bytes']} bytes, {meta['link_count']} links)")
        print(f"[2/2] Target sandbox output paths: {out_md_path}, {out_meta_path}")
        print("--- Markdown Preview ---")
        print(md.strip())
        return

    raw_html = capture_html_via_cdp(args.cdp_url, args.url)
    md, meta = html_to_markdown(raw_html)
    meta["source_url"] = args.url

    mgr = SandboxManager(endpoint=args.endpoint, api_token=args.token)
    sid = mgr.acquire(session_key="site-to-markdown")
    try:
        session = mgr.get(sid)
        assert session is not None
        session.write_file(out_md_path, md)
        session.write_file(out_meta_path, json.dumps(meta, indent=2))
        verify = session.exec_raw(f"wc -c -- {shlex.quote(out_md_path)} {shlex.quote(out_meta_path)}")
        print(f"[done] Wrote artifacts into sandbox /mnt/user-data/outputs:\n{verify.stdout.strip()}")
    finally:
        mgr.release(sid)


if __name__ == "__main__":
    main()

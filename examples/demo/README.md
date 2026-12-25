# Sandbox Demos

English | [简体中文](README.zh-CN.md)

## 1. Interactive Live Workbench (Recommended · 30fps Cloud Desktop + Full Chrome + Real PTY)

Launch a real Docker sandbox paired with a clean shadcn/ui Interactive Workbench (`http://127.0.0.1:18888`, supporting Light/Dark themes and one-click `EN / 中文` switching via the header toggle or `?lang=en` / `?lang=zh`). Experience:

- **30–60fps Native Cloud Desktop & Full GUI Chromium (`TigerVNC` + `noVNC` RFB)**: Real XFCE4 desktop (top panel, dock, Mousepad editor, Thunar file manager, XFCE terminal) running **full GUI Chromium 156** with simultaneous CDP — AI Agents and humans share the **exact same live browser window** with native mouse hover/drag/right-click/scroll and direct keyboard input.
- **Real Interactive Linux PTY Terminal (`xterm.js 5.5` + WebSocket PTY)**: Genuine `/bin/bash -i` TTY with ANSI colors, Tab completion, `vim`, `python3` REPL, `Ctrl+C`, and dynamic window fit (assets bundled locally, zero external CDN).
- **Docked 10-Panel Official Chrome DevTools + Tier 1 Redacted Security Audit**:
  - **Official Full DevTools (`devtools_app.html`)**: Docked right or bottom alongside the live 30fps browser viewport (`Elements`, `Console`, `Sources`, `Network`, `Performance`, `Memory`, `Application`, `Security`, `Lighthouse`, `Recorder`), with instant `403 SESSION_REVOKED` fencing on revoke and graceful on-demand Chrome relaunch if the user closes Chrome.
  - **Tier 1 (`browser.inspect.readonly`)**: Switchable Gateway-redacted audit panel capturing Console logs/exceptions, Network waterfall with automatic redaction (`Authorization`, `Cookie`, `X-API-Key` → `[REDACTED]`), read-only DOM/CSS inspection, and `Debugger.getScriptSource` viewing (backed by the core Go policy & redactor in `gateway/cdpfence/inspect_policy.go`).
- **Zero-Copy Shared `/mnt/user-data` File Explorer**: Browse and preview HTML dashboards, PNG screenshots, JSON reports, and source code shared across Coding and Full/Desktop slots.
- **Unified Capability Slots Panel (with Opt-in Live `/composable/*` Bridge)**: Inspect the shared workspace slots uniformly (`coding` base + `browser` + `desktop` active, `vscode`/`jupyter` `0/0` disabled by default so macOS & Linux stay zero-config out of the box). Because `run-workbench.sh` boots a standalone non-composable `runtime.toml` by default, enabling the live bridge requires starting a separate `[composable]`-enabled `sandbox serve` on native Linux (see `examples/composable/config.example.toml`) and passing **both** `SANDBOX_COMPOSABLE_ENDPOINT` and `SANDBOX_COMPOSABLE_TOKEN` (plus optional `SANDBOX_COMPOSABLE_WORKSPACE_ID`) to attach/detach slots with `ETag`/`If-Match`, issue one-time Web Gateway Grants, and revoke active streams live. Note that the live Composable Workspace manages its own `WorkspaceSession` storage (`sbx-ws-*` / `posix`) independently from the local demo volume created by `run-workbench.sh`.
- **Human Takeover & 403 Live Revocation Fencing**: Pause any running Agent step to take over the live Chrome/desktop directly, seamlessly switch/cancel tasks at any moment, or click **Revoke** to block Agent calls with `403 SESSION_REVOKED`, lock the live desktop to view-only mode, and immediately revoke any active Composable Web Gateway Grants.

```bash
./examples/demo/run-workbench.sh
# Open http://127.0.0.1:18888 in your browser
# Optional: customize virtual display resolution (default 1920x1080, bounds 800..3840 x 600..2160):
# SANDBOX_WB_GEOMETRY=1280x720 ./examples/demo/run-workbench.sh
```

### Live Preview (6-Scene Interactive Workbench Walkthrough, Capability Slots, Real VS Code & Task Outputs)

![Live 6-Scene Interactive Workbench & On-Demand VS Code Walkthrough](../../docs/assets/demos/workbench-demo.gif)

| Unified Capability Slots (`vscode` live Grant · `jupyter` `0/0`) | Real On-Demand VS Code Web IDE (`code-server`) |
| :---: | :---: |
| ![Unified Composable Capability Slots Panel](../../docs/assets/demos/capability-slots.png) | ![Real On-Demand VS Code Web IDE (code-server)](../../docs/assets/demos/vscode-live.png) |

| Real On-Demand JupyterLab (`jupyter` UDS Slot · UID 1000) | Zero-Dependency WebRTC Live Control (`1920×1080` Native CDP) |
| :---: | :---: |
| ![Real On-Demand JupyterLab over Isolated UDS](../../docs/assets/demos/jupyter-live.png) | ![Zero-Dependency WebRTC Live Control (SandboxViewer)](../../docs/assets/demos/webrtc-live-viewer.png) |

| Live YouTube Collection (Real Chromium) | Auto-Generated YouTube + GitHub Briefing |
| :---: | :---: |
| ![Live YouTube Capture](../../docs/assets/demos/youtube-live-capture.png) | ![YouTube Research Briefing](../../docs/assets/demos/youtube-briefing.png) |

| Full-Stack SQLite Microservice E2E | Real Chrome Q4 Analytics QA |
| :---: | :---: |
| ![Full-Stack SQLite E2E](../../docs/assets/demos/fullstack-e2e.png) | ![Q4 Analytics Chrome](../../docs/assets/demos/analytics-chrome.png) |

Built-in one-click end-to-end tasks (clicking any new task automatically cancels the previous one):

1. **Real Public-Web Research: YouTube Video Collection · GitHub Trending · Auto Briefing** (`browser` + `coding` + `full`, supports custom topic input): Live GUI Chrome 156 navigates to real `youtube.com`, scrolls and extracts top 12 videos (titles, channels, views, durations, thumbnails, URLs) → joins with live GitHub top repositories via API and verifies zero-copy CSV read in the read-only Coding container → generates an interactive HTML + Markdown + CSV research briefing (`youtube_research_briefing.html`) and opens it live in Chrome (if a region consent/verification wall appears, pauses cleanly in **Human Takeover** without bypassing checks).
2. **Complex Task: Full-Stack SQLite Microservice · Live E2E · Parallel Multi-Sandbox Stress** (`coding` + `full` + `browser` + `concurrency`): Read-only Coding slot scaffolds a real SQLite REST API + web frontend → runs unit tests and boots the live microservice → real GUI Chromium 156 creates tasks, toggles state, hard-reloads to verify SQLite persistence → spawns **3 concurrent isolated Docker sandboxes** in parallel, verifies 3 isolated namespaces + non-root `1000:1000` + RO rootfs, and tears down cleanly with **0 leaked containers**.
3. **Full-Stack Data Analytics · Unit Tests · Live Chrome QA** (`coding` + `full` + `browser`): Read-only Coding slot generates Q4 sales CSV → Python analysis script & `unittest` pass via zero-copy shared volume → generates an interactive analytics dashboard → real GUI Chromium 156 clicks regional filter buttons live at 30fps and asserts dynamic KPI updates.
4. **Production Change Portal · Same-Screen Human Takeover** (`browser` + `governance`): Real GUI Chrome opens the CloudOps Change Portal, filters `Production` tickets, extracts structured JSON, fills review notes, and pauses at the high-risk `CHG-2026-409` approval gate so you can click the green **Approve & Release Change** button directly inside Chrome (or hand control back to the Agent).
5. **Modern Linux Desktop Workspace** (`desktop` + `full`): Launches **Mousepad** code editor, **Thunar** file manager, and **XFCE Terminal** on the 30fps XFCE4 desktop so you can drag windows, edit code, and browse `/mnt/user-data` directly.

---

## 2. Real Docker 4-Profile CLI Demo (`coding` · `browser` · `desktop` · `full`)

Runs all 4 runtime profiles sequentially in real hardened Docker containers, exports genuine screenshots and artifacts to `demo-artifacts/`, proves cross-slot zero-copy sharing on `/mnt/user-data`, and cleans up temporary containers and volumes automatically on exit:

```bash
# Run all 4 profiles + cross-slot shared volume proof
./examples/demo/run-real-demo.sh all

# Or run a single profile
./examples/demo/run-real-demo.sh coding
./examples/demo/run-real-demo.sh browser
./examples/demo/run-real-demo.sh desktop
./examples/demo/run-real-demo.sh full
```

What each profile demonstrates:

- **`coding`**: Builds and runs real `sandbox serve` (`runtime.driver = "docker"`), creates and starts a non-root (`1000:1000`) read-only-rootfs container via the Python SDK, verifies read-only rootfs enforcement, and reads/writes `/mnt/user-data/workspace`.
- **`browser`**: Runs hardened `chromedp/headless-shell` as non-root `1000:1000` with `--cap-drop ALL` and custom `profiles/browser/image/chromium-seccomp.json`, drives real CDP (`Page.navigate`, `Runtime.evaluate`, `Page.captureScreenshot`) via the zero-dependency [cdp_capture.py](cdp_capture.py) client, and outputs `demo-artifacts/browser-demo.png`.
- **`desktop`**: Starts `Xvfb :99` + `Openbox` inside a non-root read-only container and captures a live 1280×720 X11 framebuffer frame via `FFmpeg x11grab` to `demo-artifacts/desktop-demo.png`.
- **`full`**: Builds and runs [profiles/full/Dockerfile](../../profiles/full/Dockerfile) in a single hardened container (`--network none`, `1000:1000`, custom seccomp) executing Python 3 + Node.js, local Chromium CDP rendering (`full-browser.png`), and Xvfb/Openbox capture (`full-desktop.png`).

---

## 3. 5-Second Zero-Docker Quick Demo

Try the control-plane API, Python SDK, path-traversal blocking, W3C `traceparent` propagation, and `/metrics` without a Docker daemon:

```bash
./examples/demo/run-demo.sh
```

---

## 4. Composable Workspace Slots & Warm Pool Demo (Go)

Demonstrates the declarative `internal/composable` Capability Registry (`0/0` on-demand `vscode` attach/detach, default-disabled `jupyter` fail-closed zero-resident check) alongside `internal/warmpool` pre-warmed `coding` / `browser` checkout:

```bash
go run ./examples/demo/go_composable_demo.go
```

---

## 5. Composable Capability Layer Walkthrough (Native Linux Docker)

For a ready-to-use `config.toml`, `curl` end-to-end walkthrough, and Python/TypeScript SDK examples covering `bearer_file` auth, on-demand `vscode` (`code-server`) and `jupyter` (`JupyterLab`) attach/detach, `If-Match` generation checks, and one-time Web Gateway Grants with instant revocation, see:

- [`examples/composable/config.example.toml`](../composable/config.example.toml)
- [`examples/composable/walkthrough.sh`](../composable/walkthrough.sh)
- [Composable Capability Layer Guide](../../docs/composable-capabilities.md)

---

## 6. Optional Sandbox Fleet Console Demo (Solo & Enterprise)

Explore the strictly optional, zero-CDN `shadcn/ui` Zinc Neutral Fleet Console (read-only sanitized inventory by default, plus opt-in fenced Ops, on-demand Frame Preview, Live Terminal & native RFB 3.8 `<canvas>` takeover, and Seekable WebM playback; or run Enterprise HTTPS `sandbox fleet serve`):

![Sandbox Fleet Console Live Preview](../../docs/assets/demos/fleet-console-live.png)

```bash
# Zero-Docker Solo demo (read-only sanitized metadata)
./examples/fleet-console/run-solo-fleet-demo.sh

# Solo demo with fenced emergency Ops & hash-chained audit ledger
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh
```

See [`examples/fleet-console/README.md`](../fleet-console/README.md), [`examples/fleet-console/enterprise.example.toml`](../fleet-console/enterprise.example.toml), and [Fleet Console Guide](../../docs/fleet-console.md).

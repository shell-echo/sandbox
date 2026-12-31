# Sandbox Demos

English | [简体中文](README.zh-CN.md)

Runnable demos covering the 30fps Interactive Live Workbench, all 4 hardened Docker profiles, a 5-second zero-Docker smoke test, Go composable slots, and the optional Fleet Console.

## Quick Run

```bash
# Recommended: 30fps Interactive Live Workbench (requires Docker)
./examples/demo/run-workbench.sh
# Open http://127.0.0.1:18888

# Optional custom virtual display resolution (default 1920x1080, bounds 800..3840 x 600..2160):
# SANDBOX_WB_GEOMETRY=1280x720 ./examples/demo/run-workbench.sh

# Fastest zero-Docker API/SDK smoke demo (5 seconds):
./examples/demo/run-demo.sh
```

---

## 1. Interactive Live Workbench (30fps Cloud Desktop + Full Chrome + Real PTY)

Launches a real Docker sandbox paired with a zero-CDN `shadcn/ui` workbench at `http://127.0.0.1:18888` (Light/Dark themes and `EN / 中文` switching via the header toggle or `?lang=en` / `?lang=zh`).

### Key Features

- **30–60fps Native Cloud Desktop & Full GUI Chromium (`TigerVNC` + `noVNC` RFB)**: Real XFCE4 desktop (Mousepad, Thunar, XFCE terminal) running **full GUI Chromium 156** with simultaneous CDP—agents and humans share the same live browser window with native mouse and keyboard input.
- **Real Interactive Linux PTY (`xterm.js 5.5` + WebSocket PTY)**: Live `/bin/bash -i` TTY supporting ANSI colors, Tab completion, `vim`, `python3` REPL, `Ctrl+C`, and dynamic resize (local assets, zero CDN).
- **Docked Chrome DevTools + Tier 1 Security Audit**:
  - **Official Full DevTools (`devtools_app.html`)**: Dock right or bottom alongside the 30fps viewport (`Elements`, `Console`, `Sources`, `Network`, `Performance`, `Memory`, `Application`, `Security`, `Lighthouse`, `Recorder`). Triggers `403 SESSION_REVOKED` immediately on revoke and supports on-demand Chrome relaunch if closed.
  - **Tier 1 (`browser.inspect.readonly`)**: Switchable Gateway-redacted audit panel for Console logs/exceptions, Network waterfall (`Authorization`, `Cookie`, `X-API-Key` → `[REDACTED]`), read-only DOM/CSS inspection, and `Debugger.getScriptSource` (backed by `gateway/cdpfence/inspect_policy.go`).
- **Zero-Copy `/mnt/user-data` File Explorer**: Browse and preview HTML dashboards, PNG screenshots, JSON reports, and source files shared across Coding and Full/Desktop slots.
- **Unified Capability Slots Panel**:
  - Shows active `coding` + `browser` + `desktop` slots alongside default `0/0` disabled `vscode`/`jupyter` (keeping macOS & Linux zero-config out of the box).
  - **Opt-in live `/composable/*` bridge**: `run-workbench.sh` starts a standalone non-composable `runtime.toml` by default. To enable the live bridge:
    1. Run a separate `[composable]`-enabled `sandbox serve` on native Linux (see [`examples/composable/config.example.toml`](../composable/config.example.toml)).
    2. Pass **both** `SANDBOX_COMPOSABLE_ENDPOINT` and `SANDBOX_COMPOSABLE_TOKEN` (plus optional `SANDBOX_COMPOSABLE_WORKSPACE_ID`).
    3. Use the panel to attach/detach slots with `ETag`/`If-Match`, issue one-time Web Gateway Grants, and revoke streams live.
  - Note: The live Composable Workspace manages its own `WorkspaceSession` storage (`sbx-ws-*` / `posix`) independently from the demo volume created by `run-workbench.sh`.
- **Human Takeover & `403` Live Revocation**: Pause any agent step to take over Chrome/desktop directly, switch or cancel tasks at any time, or click **Revoke** to block agent calls with `403 SESSION_REVOKED`, lock the desktop view-only, and revoke active Composable Web Gateway Grants.

### Live Preview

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

### Built-In One-Click E2E Tasks

Clicking any new task automatically cancels the previous one:

1. **Public-Web Research (`browser` + `coding` + `full`)** *(supports custom topic input)*:
   - Live Chrome 156 visits `youtube.com` and extracts the top 12 videos (titles, channels, views, durations, thumbnails, URLs).
   - Joins live GitHub top repos via API, verifies zero-copy CSV read in the read-only Coding container, and opens `youtube_research_briefing.html` (+ Markdown/CSV) in Chrome.
   - Pauses cleanly in **Human Takeover** if a region consent or verification page appears.
2. **Full-Stack SQLite Microservice & Concurrency Stress (`coding` + `full` + `browser` + `concurrency`)**:
   - Scaffolds a SQLite REST API + web frontend in the read-only Coding slot, runs unit tests, and boots the service.
   - Live Chromium 156 runs create/toggle/hard-reload persistence E2E, then spawns **3 concurrent isolated Docker sandboxes** (3 namespaces, non-root `1000:1000`, RO rootfs, **0 leaked containers**).
3. **Full-Stack Data Analytics & Live Chrome QA (`coding` + `full` + `browser`)**:
   - Generates Q4 sales CSV, passes Python analysis + `unittest` over the zero-copy shared volume, builds an interactive dashboard, and drives 30fps regional filter clicks in Chromium 156 to assert KPI updates.
4. **Production Change Portal & Human Takeover (`browser` + `governance`)**:
   - Opens CloudOps Change Portal in Chrome, filters `Production` tickets, extracts JSON, fills review notes, and pauses at high-risk `CHG-2026-409` so you can click **Approve & Release Change** directly (or hand control back).
5. **Modern Linux Desktop Workspace (`desktop` + `full`)**:
   - Launches **Mousepad**, **Thunar**, and **XFCE Terminal** on the 30fps XFCE4 desktop for direct window interaction and `/mnt/user-data` browsing.

---

## 2. Real Docker 4-Profile CLI Demo (`coding` · `browser` · `desktop` · `full`)

Runs all 4 hardened runtime profiles sequentially, exports screenshots/artifacts to `demo-artifacts/`, proves cross-slot zero-copy `/mnt/user-data` sharing, and cleans up all temporary containers and volumes on exit:

```bash
# Run all 4 profiles + cross-slot shared volume proof
./examples/demo/run-real-demo.sh all

# Or run one profile at a time
./examples/demo/run-real-demo.sh coding
./examples/demo/run-real-demo.sh browser
./examples/demo/run-real-demo.sh desktop
./examples/demo/run-real-demo.sh full
```

- **`coding`**: Runs `sandbox serve` (`runtime.driver = "docker"`), starts a non-root (`1000:1000`) read-only container via the Python SDK, verifies rootfs protection, and exercises `/mnt/user-data/workspace`.
- **`browser`**: Runs `chromedp/headless-shell` (`1000:1000`, `--cap-drop ALL`, `profiles/browser/image/chromium-seccomp.json`), drives CDP (`Page.navigate`, `Runtime.evaluate`, `Page.captureScreenshot`) via [cdp_capture.py](cdp_capture.py), and writes `demo-artifacts/browser-demo.png`.
- **`desktop`**: Starts `Xvfb :99` + `Openbox` in a non-root read-only container and captures a `1280×720` frame via `FFmpeg x11grab` to `demo-artifacts/desktop-demo.png`.
- **`full`**: Builds and runs [profiles/full/Dockerfile](../../profiles/full/Dockerfile) (`--network none`, `1000:1000`, custom seccomp), executing Python 3 + Node.js, local Chromium CDP (`full-browser.png`), and Xvfb/Openbox capture (`full-desktop.png`).

---

## 3. 5-Second Zero-Docker Quick Demo

Exercises the control-plane API, Python SDK, path-traversal blocking, W3C `traceparent` propagation, and `/metrics` with no Docker daemon:

```bash
./examples/demo/run-demo.sh
```

---

## 4. Composable Workspace Slots & Warm Pool Demo (Go)

Demonstrates `internal/composable` (`0/0` on-demand `vscode` attach/detach, default-disabled `jupyter` fail-closed check) paired with `internal/warmpool` pre-warmed `coding` / `browser` checkouts:

```bash
go run ./examples/demo/go_composable_demo.go
```

---

## 5. Composable Capability Layer Walkthrough (Native Linux Docker)

See these files for a ready-to-adapt `config.toml`, `curl` script, and Python/TypeScript SDK walkthroughs (`bearer_file` auth, on-demand `vscode`/`jupyter`, `If-Match` fencing, Grants & revocation):

- [`examples/composable/config.example.toml`](../composable/config.example.toml)
- [`examples/composable/walkthrough.sh`](../composable/walkthrough.sh)
- [Composable Capability Layer Guide](../../docs/composable-capabilities.md)

---

## 6. Optional Sandbox Fleet Console Demo (Solo & Enterprise)

Explore the opt-in, zero-CDN `shadcn/ui` Zinc Neutral Fleet Console (read-only sanitized inventory by default; opt-in fenced Ops, Frame Preview, Live Terminal & RFB 3.8 takeover, WebM playback; or Enterprise HTTPS `sandbox fleet serve`):

![Sandbox Fleet Console Live Preview](../../docs/assets/demos/fleet-console-live.png)

```bash
# Zero-Docker Solo demo (read-only sanitized metadata)
./examples/fleet-console/run-solo-fleet-demo.sh

# Solo demo with fenced emergency Ops & hash-chained audit ledger
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh
```

See [`examples/fleet-console/README.md`](../fleet-console/README.md), [`examples/fleet-console/enterprise.example.toml`](../fleet-console/enterprise.example.toml), and [Fleet Console Guide](../../docs/fleet-console.md).

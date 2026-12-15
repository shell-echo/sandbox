# Sandbox Runtime Demos

English | [简体中文](README.zh-CN.md)

## 1. Interactive Live Workbench (Recommended · 30fps Cloud Desktop + Full Chrome + Real PTY)

Launch a real Docker sandbox paired with a clean shadcn/ui Interactive Workbench (`http://127.0.0.1:18888`, supporting Light and True-Neutral Dark themes). Experience:

- **30–60fps Native Cloud Desktop & Full GUI Chromium (`TigerVNC` + `noVNC` RFB)**: Real XFCE4 desktop (top panel, dock, Mousepad editor, Thunar file manager, XFCE terminal) running **full GUI Chromium 156** with simultaneous CDP — AI Agents and humans share the **exact same live browser window** with native mouse hover/drag/right-click/scroll and direct keyboard input.
- **Real Interactive Linux PTY Terminal (`xterm.js 5.5` + WebSocket PTY)**: Genuine `/bin/bash -i` TTY with ANSI colors, Tab completion, `vim`, `python3` REPL, `Ctrl+C`, and dynamic window fit (assets bundled locally, zero external CDN).
- **Zero-Copy Shared `/mnt/user-data` File Explorer**: Browse and preview HTML dashboards, PNG screenshots, JSON reports, and source code shared across Coding and Full/Desktop slots.
- **Human Takeover & 403 Live Revocation Fencing**: Pause any running Agent step to take over the live Chrome/desktop directly, seamlessly switch/cancel tasks at any moment, or click **Revoke** to block Agent calls with `403 SESSION_REVOKED` and lock the live desktop to view-only mode.

```bash
./examples/demo/run-workbench.sh
# Open http://127.0.0.1:18888 in your browser
```

Built-in one-click end-to-end tasks (clicking any new task automatically cancels the previous one):

1. **Full-Stack Data Analytics · Unit Tests · Live Chrome QA** (`coding` + `full` + `browser`): Read-only Coding slot generates Q4 sales CSV → Python analysis script & `unittest` pass via zero-copy shared volume → generates an interactive analytics dashboard → real GUI Chromium 156 clicks regional filter buttons live at 30fps and asserts dynamic KPI updates.
2. **Production Change Portal · Same-Screen Human Takeover** (`browser` + `governance`): Real GUI Chrome opens the CloudOps Change Portal, filters `Production` tickets, extracts structured JSON, fills review notes, and pauses at the high-risk `CHG-2026-409` approval gate so you can click the green **Approve & Release Change** button directly inside Chrome (or hand control back to the Agent).
3. **Modern Linux Desktop Workspace** (`desktop` + `full`): Launches **Mousepad** code editor, **Thunar** file manager, and **XFCE Terminal** on the 30fps XFCE4 desktop so you can drag windows, edit code, and browse `/mnt/user-data` directly.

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

- **`coding`**: Builds and runs real `sandbox-runtime serve` (`runtime.driver = "docker"`), creates and starts a non-root (`1000:1000`) read-only-rootfs container via the Python SDK, verifies read-only rootfs enforcement, and reads/writes `/mnt/user-data/workspace`.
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

Demonstrates `internal/warmpool` pre-warmed container checkout and `internal/composable` lazy `browser` slot attachment/detachment:

```bash
go run ./examples/demo/go_composable_demo.go
```

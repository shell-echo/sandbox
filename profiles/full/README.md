# Full Composite Runtime Profile (`profiles/full`)

English | [简体中文](README.zh-CN.md)

Optional single-container profile combining **Coding (Python 3, Node.js, Git, Bash)**, **Browser (`chromedp/headless-shell` CDP)**, and **Desktop X11 (`Xvfb`, `Openbox`, `xdotool`, `x11-xserver-utils`, `FFmpeg`, `fonts-wqy-zenhei`)** with shared `/mnt/user-data/{workspace,uploads,outputs}` directories.

## Design Differences vs. All-in-One Sandbox Images

- **Leaner footprint**: Intentionally omits VS Code Server and Jupyter to avoid multi-gigabyte image and idle RAM overhead.
- **Hardened runtime**: Runs as non-root `1000:1000`, remains compatible with a read-only root filesystem (writable `/tmp` XDG cache/config/runtime dirs), and pairs with `profiles/browser/image/chromium-seccomp.json` instead of `seccomp=unconfined`.
- **Out-of-the-box live viewing & control**: Preinstalls `xdotool` (persistent stdin event dispatch for `product-desktop.v1`), `x11-xserver-utils` (`xsetroot` standard arrow cursor + dark root background, `xrandr` display size query), `socat` + `ffmpeg` (native CDP screencast & X11 capture), and `fonts-wqy-zenhei` for CJK text rendering.
- **When to use**: Ideal for single-host development and simplified single-container workflows. For high-density multi-tenant production clusters, prefer the **Composable Workspace Slot** mode (`coding` + lazy-attached `browser`/`desktop` sharing a Workspace volume).

## Runtime Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `FULL_ENABLE_X11` | `0` | Set to `1` to start `Xvfb :99`, `xsetroot` (`left_ptr` cursor + `#1e1e2e` background), and `openbox`. |
| `FULL_SCREEN` | `1280x720x24` | `Xvfb` virtual display resolution and color depth (e.g., `1920x1080x24`). |
| `FULL_ENABLE_CDP` | `0` | Set to `1` to start `headless-shell` on `127.0.0.1:9222` with an initial `about:blank` page target. |
| `FULL_BROWSER_WINDOW_SIZE` | `1280,720` | Initial browser viewport passed to `--window-size` (e.g., `1920,1080`). |

## Build Locally

```bash
docker build -t sandbox/full:local profiles/full
```

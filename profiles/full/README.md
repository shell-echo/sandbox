# Full Composite Runtime Profile (`profiles/full`)

English | [简体中文](README.zh-CN.md)

Optional single-container profile combining **Coding (Python 3 (Pillow, Matplotlib, pandas, openpyxl, pypdf, `uv`), Node.js, Git, Bash, `ripgrep`, `jq`, `unzip`)**, **Browser (`Chromium` CDP)**, and **Desktop X11 (`Xvnc`, `XFCE`, `xdotool`, `x11-xserver-utils`, `FFmpeg`, `fonts-wqy-zenhei`)** with shared `/mnt/user-data/{workspace,uploads,outputs}` and `/mnt/projected` directories.

## Design Differences vs. All-in-One Sandbox Images

- **Leaner footprint**: Intentionally omits VS Code Server and Jupyter to avoid multi-gigabyte image and idle RAM overhead. If you do not need GUI Chromium or X11/RFB desktop viewing, use [`profiles/coding-data/`](../coding-data/image/README.md) (Debian/glibc data/document toolchain) or [`profiles/coding-dev/`](../coding-dev/image/README.md) (Alpine CLI base).
- **Hardened runtime**: Runs as non-root `1000:1000`, remains compatible with a read-only root filesystem (writable `512 MiB` `/tmp` for XDG/XFCE/VNC/Chrome state plus `64 MiB` `/mnt/projected` tmpfs), and pairs with `profiles/browser/image/chromium-seccomp.json` instead of `seccomp=unconfined`.
- **Out-of-the-box live viewing & control**: Preinstalls `xdotool` (persistent stdin event dispatch for `product-desktop.v1`), `x11-xserver-utils` (`xsetroot` standard arrow cursor + dark root background, `xrandr` display size query), `socat` + `ffmpeg` (native CDP screencast & X11 capture), and `fonts-wqy-zenhei` for CJK text rendering.
- **When to use**: Ideal for single-host development and simplified single-container workflows. For high-density multi-tenant production clusters, prefer the **Composable Workspace Slot** mode (`coding` + lazy-attached `browser`/`desktop` sharing a Workspace volume).

## Runtime Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `FULL_ENABLE_X11` | `0` | Start Xvnc :99 and XFCE. Use native RFB for low-CPU viewing. |
| `FULL_SCREEN` | `1920x1080` | Xvnc geometry. Also accepts a legacy depth suffix, e.g. `1920x1080x24`. |
| `FULL_ENABLE_CDP` | `0` | Start CDP on container loopback port 9222. With X11, Chromium is visible on the shared desktop. Otherwise use headless-shell. |
| `FULL_BROWSER_WINDOW_SIZE` | `1280,720` | Headless-only initial viewport passed to `--window-size`. |

## Build Locally

```bash
docker build -t sandbox/full:local profiles/full
```

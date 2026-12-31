# Full Composite Runtime Profile (`profiles/full`)

English | [简体中文](README.zh-CN.md)

An optional single-container profile combining **Coding**, **Browser (`Chromium` CDP)**, and **Desktop X11 (`Xvnc` + `XFCE`)** with shared `/mnt/user-data/{workspace,uploads,outputs}` and `/mnt/projected` mounts.

## Quick Build

```bash
docker build -t sandbox/full:local profiles/full
```

## What's Included

- **Coding stack**: Python 3 (`Pillow`, `Matplotlib`, `pandas`, `openpyxl`, `pypdf`, `uv`), Node.js, Git, Bash, `ripgrep`, `jq`, `unzip`
- **Browser stack**: Hardened `Chromium` with loopback CDP (`9222`)
- **Desktop & live viewing**: `Xvnc`, `XFCE`, `xdotool` (persistent stdin input for `product-desktop.v1`), `x11-xserver-utils` (`xsetroot`, `xrandr`), `socat` + `FFmpeg` (CDP screencast & X11 capture), and `fonts-wqy-zenhei` (CJK fonts)

## Design Differences vs. All-in-One Images

- **Leaner footprint**: Omits VS Code Server and Jupyter to avoid multi-gigabyte image bloat and idle RAM overhead.
  - If you do not need GUI Chromium or X11/RFB viewing, use [`profiles/coding-data/`](../coding-data/image/README.md) (Debian/glibc data/doc stack) or [`profiles/coding-dev/`](../coding-dev/image/README.md) (Alpine CLI base).
- **Hardened baseline**: Runs as non-root `1000:1000` with a read-only root filesystem (`512 MiB` writable `/tmp` + `64 MiB` `/mnt/projected` tmpfs) and pairs with `profiles/browser/image/chromium-seccomp.json` instead of `seccomp=unconfined`.
- **When to use**: Best for single-host development and interactive GUI workflows. For high-density multi-tenant production clusters, prefer **Composable Workspace Slots** (`coding` + lazy-attached `browser`/`desktop` sharing a Workspace volume).

## Runtime Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `FULL_ENABLE_X11` | `0` | Start `Xvnc :99` and `XFCE`. Use native RFB for low-CPU viewing. |
| `FULL_SCREEN` | `1920x1080` | `Xvnc` geometry (also accepts legacy depth suffix like `1920x1080x24`). |
| `FULL_ENABLE_CDP` | `0` | Start CDP on container loopback port `9222` (visible Chromium with X11; `headless-shell` without X11). |
| `FULL_BROWSER_WINDOW_SIZE` | `1280,720` | Headless-only initial viewport passed to `--window-size`. |

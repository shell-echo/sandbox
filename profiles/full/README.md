# Full Composite Runtime Profile (`profiles/full`)

English | [简体中文](README.zh-CN.md)

Optional single-container profile combining **Coding (Python 3, Node.js, Git, Bash)**, **Browser (`chromedp/headless-shell` CDP)**, and **Desktop X11 (`Xvfb`, `Openbox`, `FFmpeg`)** with shared `/mnt/user-data/{workspace,uploads,outputs}` directories.

## Design Differences vs. All-in-One Sandbox Images

- **Leaner footprint**: Intentionally omits VS Code Server and Jupyter to avoid multi-gigabyte image and idle RAM overhead.
- **Hardened runtime**: Runs as non-root `1000:1000` and pairs with `profiles/browser/image/chromium-seccomp.json` instead of `seccomp=unconfined`.
- **When to use**: Ideal for single-host development and simplified single-container workflows. For high-density multi-tenant production clusters, prefer the **Composable Workspace Slot** mode (`coding` + lazy-attached `browser`/`desktop` sharing a Workspace volume).

## Build Locally

```bash
docker build -t sandbox-runtime-full:local profiles/full
```

# Optional `vscode` (code-server) Capability Image

This image provides an isolated, on-demand VS Code Web IDE (`code-server`) capability slot for the Local Composable framework. It is **disabled by default** (`enabled = false`, `warm_min_ready = 0`, `warm_max_idle = 0`) and never pulled or started unless explicitly enabled.

## Security & Runtime Baseline

- **User**: non-root numeric `1000:1000` (refuses startup if UID is 0).
- **Filesystem**: read-only rootfs; runtime state/caches live on bounded allowlisted tmpfs mounts (`/tmp`, `/home/sandbox/.config`, `/home/sandbox/.local`, `/home/sandbox/.cache`).
- **Network**: `NetworkMode=none` (zero published TCP ports); listens exclusively on `/run/sandbox-cap/cap.sock` (`0660`).
- **Seccomp**: compatible with Docker's default seccomp profile (do not use `seccomp=unconfined` or Chromium's seccomp exceptions).
- **Proxy Isolation**: `--disable-proxy` disables code-server's built-in port-forwarding proxy. `--auth none` is strictly permitted only behind the authenticated, origin-isolated, `SO_PEERCRED` + PID-namespace verified host UDS Gateway on native Linux local Docker.

## Build & Pin Digest

```bash
docker build -t sandbox/vscode:local profiles/vscode/image
# For strict digest pinning (`composable.require_pinned_images = true`):
docker inspect --format='{{index .RepoDigests 0}}' sandbox/vscode:local
```

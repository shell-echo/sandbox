# Optional `vscode` (`code-server`) Capability Image

An isolated, on-demand VS Code Web IDE (`code-server`) capability slot for the Local Composable framework.
Disabled by default (`enabled = false`, `warm_min_ready = 0`, `warm_max_idle = 0`)—never pulled or started unless explicitly enabled.

## Quick Build & Digest Pinning

```bash
docker build -t sandbox/vscode:local profiles/vscode/image

# For strict digest pinning (`composable.require_pinned_images = true`):
docker inspect --format='{{index .RepoDigests 0}}' sandbox/vscode:local
```

## Security & Runtime Baseline

- **User**: Non-root numeric `1000:1000` (refuses to start if UID is `0`).
- **Filesystem**: Read-only rootfs; runtime state and caches live on bounded tmpfs mounts (`/tmp`, `/home/sandbox/.config`, `/home/sandbox/.local`, `/home/sandbox/.cache`).
- **Network**: `NetworkMode=none` (zero published TCP ports); listens only on `/run/sandbox-cap/cap.sock` (`0660`).
- **Seccomp**: Runs under Docker's default seccomp profile (never `seccomp=unconfined` or Chromium exceptions).
- **Proxy isolation**: `--disable-proxy` disables `code-server`'s built-in port-forwarding proxy.
- **Auth boundary**: `--auth none` is safe only because traffic enters exclusively through the authenticated, origin-isolated, `SO_PEERCRED` + PID-namespace verified host UDS Gateway on native Linux local Docker.

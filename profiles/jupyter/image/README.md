# Optional `jupyter` (JupyterLab) Capability Image

This image provides an isolated, on-demand JupyterLab capability slot for the Local Composable framework. It is **disabled by default** (`enabled = false`, `warm_min_ready = 0`, `warm_max_idle = 0`) and never pulled or started unless explicitly enabled.

## Security & Runtime Baseline

- **User**: non-root numeric `1000:1000` (refuses startup if UID is 0).
- **Filesystem**: read-only rootfs; config, IPython history, caches, and runtime dirs live on bounded allowlisted tmpfs mounts (`/tmp`, `/home/sandbox/.jupyter`, `/home/sandbox/.ipython`, `/home/sandbox/.local`, `/home/sandbox/.cache`).
- **Network**: `NetworkMode=none` (zero published TCP ports); listens exclusively on `/run/sandbox-cap/cap.sock` (`0660`).
- **Seccomp**: compatible with Docker's default seccomp profile (never `seccomp=unconfined`).
- **Auth & XSRF**: `IdentityProvider.token=''` is permitted strictly because the container is unreachable except via `/run/sandbox-cap/cap.sock` behind the authenticated, origin-isolated, `SO_PEERCRED` + PID-namespace verified host UDS Gateway. Upstream XSRF protection remains enabled (`--ServerApp.disable_check_xsrf=False`).

## Build & Pin Digest

```bash
docker build -t sandbox/jupyter:local profiles/jupyter/image
# For strict digest pinning (`composable.require_pinned_images = true`):
docker inspect --format='{{index .RepoDigests 0}}' sandbox/jupyter:local
```

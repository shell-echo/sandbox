# Optional `jupyter` (`JupyterLab`) Capability Image

An isolated, on-demand JupyterLab capability slot for the Local Composable framework.
Disabled by default (`enabled = false`, `warm_min_ready = 0`, `warm_max_idle = 0`)—never pulled or started unless explicitly enabled.

## Quick Build & Digest Pinning

```bash
docker build -t sandbox/jupyter:local profiles/jupyter/image

# For strict digest pinning (`composable.require_pinned_images = true`):
docker inspect --format='{{index .RepoDigests 0}}' sandbox/jupyter:local
```

## Security & Runtime Baseline

- **User**: Non-root numeric `1000:1000` (refuses to start if UID is `0`).
- **Filesystem**: Read-only rootfs; config, IPython history, caches, and runtime dirs live on bounded tmpfs mounts (`/tmp`, `/home/sandbox/.jupyter`, `/home/sandbox/.ipython`, `/home/sandbox/.local`, `/home/sandbox/.cache`).
- **Network**: `NetworkMode=none` (zero published TCP ports); listens only on `/run/sandbox-cap/cap.sock` (`0660`).
- **Seccomp**: Runs under Docker's default seccomp profile (never `seccomp=unconfined`).
- **Auth & XSRF**: `IdentityProvider.token=''` is allowed strictly because `/run/sandbox-cap/cap.sock` sits behind the authenticated, origin-isolated, `SO_PEERCRED` + PID-namespace verified host UDS Gateway. Upstream XSRF protection stays enabled (`--ServerApp.disable_check_xsrf=False`).

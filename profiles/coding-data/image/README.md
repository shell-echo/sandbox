# `coding-data` Debian/glibc Data & Document Runtime Image

A lean Debian Bookworm (`python:3.12-slim-bookworm`) runtime built for headless data analysis, document generation, and Python/Node agent workloads on both Local Composable Workspaces (`/composable`) and hardened production `/instances` deployments.

## What's Included

- **CLI & JS/DB tools**: `bash`, `curl`, `git`, `jq`, `ripgrep`, `unzip`, `zip`, `ca-certificates`, `sqlite3`, `nodejs`, `npm`
- **Python 3.12 data & document stack (native glibc / `manylinux` wheels)**: `uv`, `pandas`, `matplotlib`, `openpyxl`, `pillow`, `pypdf`, `python-docx`, `python-pptx`, `duckdb`, `pdfplumber`
- **Hardened baseline**: non-root `1000:1000` (`sandbox`), `ReadonlyRootfs`-compatible (`HOME=/home/sandbox`, `TMPDIR=/tmp`, caches routed to `/home/sandbox/.cache`), pre-created `/mnt/user-data/{workspace,uploads,outputs}` and `/mnt/projected` mountpoints

## Comparison vs. `coding-dev` and `full`

| Profile | Base OS / libc | Approximate Footprint | Strengths | Best Fit |
| :--- | :--- | :--- | :--- | :--- |
| `coding` | Alpine 3.24 (`musl`) | ~13 MiB | Ultra-minimal POSIX shell baseline (untouched contract baseline) | Minimal shell slots & fast smoke tests |
| `coding-dev` | Alpine 3.24 (`musl`) | ~226 MiB | Lean CLI (`bash`, `git`, `python3`, `node`, `ripgrep`, `jq`) | Light coding tasks that do not need glibc `manylinux` wheels |
| **`coding-data`** | **Debian Bookworm (`glibc`)** | **~350–450 MiB** | Native `manylinux` wheels, preinstalled data/document stack (`pandas`, `duckdb`, `openpyxl`, `python-docx`, `python-pptx`, `pdfplumber`, `matplotlib`, `uv`), zero GUI/Chrome RAM overhead | **Recommended headless data/document default & production `/instances` image** |
| `full` | Debian Bookworm (`glibc`) | ~1.7–1.8 GiB | Adds GUI Chromium CDP + TigerVNC (`Xvnc`) + XFCE4 desktop | Interactive browser automation & live RFB/WebRTC viewing |

## Build

```bash
# Local development build:
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Reproducible digest-pinned build (recommended for production):
docker build \
  --build-arg BASE_IMAGE=docker.io/library/python:3.12-slim-bookworm \
  --build-arg BASE_IMAGE_DIGEST=sha256:<python-3.12-slim-bookworm-digest> \
  -t registry.example.com/sandbox/coding-data:1.0.0 \
  profiles/coding-data/image

# Push and inspect the immutable @sha256: digest for application.mode = "production":
docker push registry.example.com/sandbox/coding-data:1.0.0
docker inspect --format='{{index .RepoDigests 0}}' registry.example.com/sandbox/coding-data:1.0.0
```

## Example Configuration

### Composable Mode

```toml
[capabilities.coding-data]
enabled = true
image = "sandbox/coding-data:local"
workspace_mount_mode = "rw"
warm_min_ready = 0
warm_max_idle = 0
```

### Hardened Production `/instances` Mode

```toml
[application]
mode = "production"

[runtime.docker]
image = "registry.example.com/sandbox/coding-data@sha256:<64-hex-digest>"
projected_tmpfs_bytes = 67108864 # 64 MiB bounded nosuid,nodev tmpfs at /mnt/projected (or custom projected_mount_path)
user = "1000:1000"
```

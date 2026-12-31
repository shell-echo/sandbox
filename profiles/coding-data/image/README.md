# `coding-data` Debian/glibc Data & Document Runtime Image

A lean Debian Bookworm (`python:3.12-slim-bookworm`, ~350–450 MiB) runtime for headless data analysis, document generation, and Python/Node agent workloads.
Supports both Local Composable Workspaces (`/composable`) and hardened production `/instances` deployments with zero GUI/Chrome RAM overhead.

## Quick Build

```bash
# Local development build:
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Reproducible digest-pinned build (recommended for production):
docker build \
  --build-arg BASE_IMAGE=docker.io/library/python:3.12-slim-bookworm \
  --build-arg BASE_IMAGE_DIGEST=sha256:<python-3.12-slim-bookworm-digest> \
  -t registry.example.com/sandbox/coding-data:1.0.0 \
  profiles/coding-data/image

# Push and get the immutable @sha256: digest for application.mode = "production":
docker push registry.example.com/sandbox/coding-data:1.0.0
docker inspect --format='{{index .RepoDigests 0}}' registry.example.com/sandbox/coding-data:1.0.0
```

## What's Included

- **CLI & JS/DB tools**: `bash`, `curl`, `git`, `jq`, `ripgrep`, `unzip`, `zip`, `ca-certificates`, `sqlite3`, `nodejs`, `npm`
- **Python 3.12 stack (native glibc / `manylinux` wheels)**: `uv`, `pandas`, `matplotlib`, `openpyxl`, `pillow`, `pypdf`, `python-docx`, `python-pptx`, `duckdb`, `pdfplumber`
- **Hardened baseline**: Non-root `1000:1000` (`sandbox`), `ReadonlyRootfs`-compatible (`HOME=/home/sandbox`, `TMPDIR=/tmp`, caches under `/home/sandbox/.cache`), with `/mnt/user-data/{workspace,uploads,outputs}` and `/mnt/projected` pre-created

## Comparison vs. `coding-dev` and `full`

| Profile | Base OS / libc | Footprint | Strengths | Best Fit |
| :--- | :--- | :--- | :--- | :--- |
| `coding` | Alpine 3.24 (`musl`) | ~13 MiB | Ultra-minimal POSIX shell baseline (untouched contract baseline) | Minimal shell slots & smoke tests |
| `coding-dev` | Alpine 3.24 (`musl`) | ~226 MiB | Lean CLI (`bash`, `git`, `python3`, `node`, `ripgrep`, `jq`) | Light coding without `manylinux` wheels |
| **`coding-data`** | **Debian Bookworm (`glibc`)** | **~350–450 MiB** | Native `manylinux` wheels, preinstalled data/doc stack, zero GUI overhead | **Default headless data/doc & production `/instances`** |
| `full` | Debian Bookworm (`glibc`) | ~1.7–1.8 GiB | Adds GUI Chromium CDP + TigerVNC (`Xvnc`) + XFCE4 desktop | Interactive browser & live RFB/WebRTC viewing |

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

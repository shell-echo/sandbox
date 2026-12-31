# `coding-dev` Lightweight CLI Base Image

A lean Alpine 3.24 non-root (`1000:1000`, ~226 MiB) developer CLI image for Local Composable Workspaces.
Start an agent with this lightweight base, then attach heavier capabilities (`browser`, `desktop`, `vscode`, `jupyter`) on demand over the shared `/mnt/user-data` workspace.

## Quick Build

```bash
# Local development build:
docker build -t sandbox/coding-dev:local profiles/coding-dev/image

# Reproducible digest-pinned build (recommended):
docker build \
  --build-arg BASE_IMAGE=docker.io/library/alpine:3.24 \
  --build-arg BASE_IMAGE_DIGEST=sha256:<alpine-3.24-manifest-digest> \
  -t sandbox/coding-dev:pinned \
  profiles/coding-dev/image
```

## What's Included

- **Tools**: `bash`, `git`, `curl`, `jq`, `ripgrep`, `python3`, `nodejs`/`npm`
- **Hardened layout**: Non-root `1000:1000`, `ReadonlyRootfs`-compatible, with `/mnt/projected` pre-created for bounded projected tmpfs mounts.

> [!NOTE]
> - The contract-locked Provider baseline image (`profiles/coding-shell/image/`, ~13 MiB) remains untouched.
> - Need Debian `glibc` / `manylinux` Python wheels and preinstalled data/document libraries (`pandas`, `matplotlib`, `openpyxl`, `python-docx`, `python-pptx`, `duckdb`, `pdfplumber`, `uv`)? Use [`profiles/coding-data/image/`](../../coding-data/image/README.md).

## Example Composable Configuration

```toml
[composable]
enabled = true
default_workload_user = "1000:1000"

[capabilities.coding-dev]
enabled = true
image = "sandbox/coding-dev:local"

# Heavy plug-in capabilities stay 0/0 zero-resident until attached:
[capabilities.browser]
enabled = true
warm_min_ready = 0
warm_max_idle = 0

[capabilities.vscode]
enabled = true
warm_min_ready = 0
warm_max_idle = 0
```

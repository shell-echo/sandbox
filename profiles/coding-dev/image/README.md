# `coding-dev` Lightweight CLI Base Image

A lean Alpine 3.24 developer CLI base image (`bash`, `git`, `curl`, `jq`, `ripgrep`, `python3`, `nodejs`/`npm`, non-root `1000:1000`, ~226 MiB) designed for Local Composable Workspaces where an AI agent starts with one lightweight container and plugs in heavy capabilities (`browser`, `desktop`, `vscode`, `jupyter`) on demand over the shared `/mnt/user-data` workspace. It pre-creates `/mnt/projected` for bounded `ReadonlyRootfs`-compatible projected mounts.

> The contract-locked Provider baseline image remains `profiles/coding-shell/image/` (13 MiB) and is untouched.
> For glibc / manylinux Python wheels and preinstalled data/document libraries (`pandas`, `matplotlib`, `openpyxl`, `python-docx`, `python-pptx`, `duckdb`, `pdfplumber`, `uv`), see [`profiles/coding-data/image/`](../../coding-data/image/README.md).

## Build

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

## Example Composable Configuration

```toml
[composable]
enabled = true
default_workload_user = "1000:1000"

[capabilities.coding-dev]
enabled = true
image = "sandbox/coding-dev:local"

# Heavy plug-in capabilities remain 0/0 zero-resident until ensured/used:
[capabilities.browser]
enabled = true
warm_min_ready = 0
warm_max_idle = 0

[capabilities.vscode]
enabled = true
warm_min_ready = 0
warm_max_idle = 0
```

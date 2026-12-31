# General-Purpose Pod Runtime Image (`profiles/podruntime/`)

[简体中文](README.zh-CN.md)

Multi-stage, non-root (`1000:1000`) container image recipe for [`cmd/sandbox-pod-runtime/`](../../cmd/sandbox-pod-runtime/).
A single image supports `supervisor`, `worker`, and `browser` roles with zero downstream framework coupling.

## Quick Build

Run from the repository root:

```bash
# 1. Lean coding/execution runtime image (without Chromium)
docker build -f profiles/podruntime/Dockerfile -t shell-echo/sandbox-pod-runtime:latest .

# 2. Browser-enabled runtime image (includes headless Chromium)
docker build -f profiles/podruntime/Dockerfile \
  --build-arg INSTALL_BROWSER=true \
  -t shell-echo/sandbox-pod-runtime:browser .
```

## Deriving Custom Images

Layer custom packages, toolchains, or preinstalled scripts directly onto this base image (full template in [`examples/pod-runtime/Dockerfile.custom-example`](../../examples/pod-runtime/Dockerfile.custom-example)):

```dockerfile
FROM shell-echo/sandbox-pod-runtime:latest
USER 0
RUN apt-get update && apt-get install -y --no-install-recommends python3 jq ripgrep \
    && rm -rf /var/lib/apt/lists/*
COPY ./my-scripts/ /extensions/builtin-tools/
RUN chmod -R a+rX,go-w /extensions/builtin-tools
USER 1000:1000
```

See the [Multi-Container Pod Runtime & Extension Guide](../../docs/pod-runtime.md) for full details.

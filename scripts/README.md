# Operational & Verification Scripts (`scripts/`)

[简体中文](README.zh-CN.md)

Standalone shell scripts for smoke verification, cold-start benchmarking, image release checks, and `linux/arm64` role image builds.

## Quick Run

```bash
# Quick Docker HTTP API smoke check (in-memory runtime)
./scripts/docker-smoke.sh

# Render and validate the Kubernetes development overlay
./scripts/kubernetes-smoke.sh
```

## Scripts

| Script | Purpose |
| :--- | :--- |
| [`check-dockerhub-image.sh`](check-dockerhub-image.sh) | Checks platform, runtime user, and basic tools of a local image before Docker Hub publication ([release guide (Chinese)](../docs/dockerhub.zh-CN.md)). |
| [`docker-smoke.sh`](docker-smoke.sh) | Builds and runs `sandbox` in Docker with the in-memory runtime for HTTP API smoke verification. |
| [`apple-container-smoke.sh`](apple-container-smoke.sh) | Builds and runs `sandbox` in macOS Apple Container with the in-memory runtime for HTTP API smoke verification. |
| [`kubernetes-smoke.sh`](kubernetes-smoke.sh) | Renders and validates the Kubernetes `development/` Kustomize overlay. |
| [`bench-startup.sh`](bench-startup.sh) | Quick container cold-start latency helper (for the full 6-dimension suite, see [`benchmarks/`](../benchmarks/README.md)). |
| [`build-role-arm64-images.sh`](build-role-arm64-images.sh) | Builds hardened `linux/arm64` role container images. |
| [`run-formal-arm64-gate.sh`](run-formal-arm64-gate.sh) | Executes the formal `arm64` verification gate against built role images. |

See [`docs/development.md`](../docs/development.md) for full test and smoke usage.

# Operational & Verification Scripts (`scripts/`)

[简体中文](README.zh-CN.md)

Standalone shell scripts for smoke verification, startup benchmarking, and `linux/arm64` role image builds.

## Scripts

| Script | Purpose |
| :--- | :--- |
| [`check-dockerhub-image.sh`](check-dockerhub-image.sh) | Checks the platform, runtime user and basic tools of one local image before Docker Hub publication. [Release guide (Chinese)](../docs/dockerhub.zh-CN.md) |
| [`docker-smoke.sh`](docker-smoke.sh) | Builds and runs `sandbox` inside Docker using the in-memory runtime driver for quick HTTP API smoke verification. |
| [`apple-container-smoke.sh`](apple-container-smoke.sh) | Builds and runs `sandbox` inside macOS Apple Container using the in-memory runtime driver for quick HTTP API smoke verification. |
| [`kubernetes-smoke.sh`](kubernetes-smoke.sh) | Renders and validates the Kubernetes `development/` Kustomize overlay. |
| [`bench-startup.sh`](bench-startup.sh) | Quick container cold-start latency helper (for the full 6-dimension benchmark suite, see [`benchmarks/`](../benchmarks/README.md)). |
| [`build-role-arm64-images.sh`](build-role-arm64-images.sh) | Builds hardened `linux/arm64` role container images. |
| [`run-formal-arm64-gate.sh`](run-formal-arm64-gate.sh) | Executes the formal `arm64` verification gate against built role images. |

See [`docs/development.md`](../docs/development.md) for full test and smoke usage.

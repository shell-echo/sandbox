# Documentation Index

[简体中文](README.zh-CN.md)

## Core Documentation

- [5-Minute Quickstart](quickstart.md) — Zero-dependency local start, Docker Compose, `init`/`doctor`, MCP, and SDKs.
- [Interactive Workbench & Demos](../examples/demo/README.md) — 30fps live XFCE + full Chrome + PTY workbench, real 4-profile Docker demo, and Go composable slot demo.
- [Infrastructure Benchmarks](benchmarks.md) · [Benchmark Suite](../benchmarks/README.md) — Reproducible 6-dimension performance, concurrency, zero-leak, and governance benchmarks.
- [Architecture](architecture.md) — System boundaries, package layout, unified capability layer, and lifecycle model.
- [Multi-Container Pod Runtime & Extensions](pod-runtime.md) ([中文](pod-runtime.zh-CN.md)) — Same-image 3-container Pod runtime (`podruntime/` + `cmd/sandbox-pod-runtime`), Ed25519 mutual auth, FD-confined files, cross-node incremental sync, K8s multi-container specs, and 4 ways to inject custom scripts/tools/software.
- [Composable Capability Layer](composable-capabilities.md) ([中文](composable-capabilities.zh-CN.md)) — Declarative Capability Registry (`coding` base + peer `browser`/`desktop`/`vscode`/`jupyter`/custom capabilities), Workspace Sessions, hardened Linux UDS Web Gateway, real-time revocation, slot-level Seekable WebM bypass recording, and Go/Python/TS SDK examples.
- [Full Composite Profile](../profiles/full/README.md) — Optional single-container Coding + Browser + Desktop X11 runtime image.
- [Security](security.md) — Isolation baseline, mTLS/PKI, egress policy, secret management, and explicit non-claims.
- [Roles & Processes](roles-and-processes.md) — CLI roles, operational controllers, and process responsibilities.
- [Operations](operations.md) — Startup/drain order, backup & PITR, observability, rollout/DR, and supported scope.
- [Development](development.md) — Toolchain, testing, contract verification, and engineering conventions.

## Integration & Contracts

- [DeerFlow Sandbox Integration](deerflow-integration.md) ([中文](deerflow-integration.zh-CN.md)) — Drop-in `DeerFlowSandboxProvider` adapter (`sandbox.deerflow`) and starter configs.
- [Live Video Streaming & Seekable Recording](streaming-and-recording.md) ([中文](streaming-and-recording.zh-CN.md)) — Zero-dependency `SandboxViewer` WebRTC/RFB player, Product `.webm` export, and Composable slot-level bypass recording with Seekable VP8 WebM (`SeekHead`/`Cues`) and HTTP `206` Range streaming.
- [Provider Integration Profile](platform-integration-profile.md) ([中文](platform-integration-profile.zh-CN.md)) — Non-normative guide for external services integrating with the Provider Contract.
- [End-to-End Verification Module](../e2e/README.md) ([中文](../e2e/README.zh-CN.md)) — E2E harness suites for Provider, Gateway, and Browser profiles.
- [External Caller Qualification](qualification/external-caller-coding-shell-v1.md) — External caller qualification protocol for Coding/Shell.
- [Provider Contract Compatibility](../compatibility/sandbox/README.md) — Contract lock and conformance runner usage.
- [Product Contract](../product-contract/README.md) — Product API contract lock and specification reference.

## Deployment Guides

- [Deployment Overview](deployment.md) ([中文](deployment.zh-CN.md))
- [Local Workspace Storage](workspace-storage.md) ([中文](workspace-storage.zh-CN.md)) — Pluggable `docker_volume`, pre-mounted `posix` (CFS/NAS/EFS/JuiceFS/NFS), and `s3` snapshot storage with HEAD CAS and S3 `addressing_style`.
- [Docker](docker.md) ([中文](docker.zh-CN.md))
- [Kubernetes](kubernetes.md) ([中文](kubernetes.zh-CN.md)) · [Kubernetes Manifests](../deploy/kubernetes/README.md)
- [Apple Container (macOS)](apple-container.md) ([中文](apple-container.zh-CN.md))

## Architecture Decision Records

- [`docs/adr/`](adr/) — Architectural decision records (`0001`–`0058`).

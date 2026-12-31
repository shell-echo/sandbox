# Documentation Index

[简体中文](README.zh-CN.md)

Use this index to find the right guide for your workflow—whether you are trying `sandbox` locally, building custom capability plugins, integrating an AI agent framework, or deploying a hardened production cluster.

## Start Here

- [5-Minute Quickstart](quickstart.md) — Local `sandbox quickstart`, `init`/`doctor`, Docker Compose, MCP Server, and Python/TypeScript SDKs.
- [Solo & Small-Team Quickstart](solo-quickstart.md) — Single-host desktop, browser, RFB streaming, and egress with zero external databases.
- [Interactive Workbench & Demos](../examples/demo/README.md) — Live 30fps XFCE + Chrome + PTY workbench, 4-profile Docker demo, and Go walkthroughs.
- [Infrastructure Benchmarks](benchmarks.md) · [Benchmark Suite](../benchmarks/README.md) — Reproducible 6-dimension startup, density, zero-leak, and governance benchmarks.

## Core Concepts

- [Architecture](architecture.md) — System surfaces, current runtime wiring, composable capability layer, and Core/Enterprise/Addons boundaries.
- [Security Model](security.md) — Container isolation baseline, mTLS/PKI, egress policy, secret management, and explicit non-claims.
- [Roles & Processes](roles-and-processes.md) — Primary CLI commands, operational daemons, and contract verification tools.

## Features

- [Composable Capability Layer](composable-capabilities.md) ([中文](composable-capabilities.zh-CN.md)) — Attach `browser`, `desktop`, `vscode`, `jupyter`, and custom slots on demand over shared workspace storage.
- [Capability Plugin Standard (`sandbox.capability/v1`)](capability-plugin-standard.md) ([中文](capability-plugin-standard.zh-CN.md)) — Manifest schema, security ceilings, `SIGHUP` hot reload, HTTP contract, and CI validation for custom plugins.
- [Multi-Container Pod Runtime & Extensions](pod-runtime.md) ([中文](pod-runtime.zh-CN.md)) — 3-container Pod runtime (`supervisor`/`worker`/`browser`), Ed25519 + mTLS RPC, cross-node sync, and extension paths.
- [Live Video Streaming & Seekable Recording](streaming-and-recording.md) ([中文](streaming-and-recording.zh-CN.md)) — `SandboxViewer` WebRTC/RFB player, Product `.webm` export, and slot-level Seekable VP8 WebM (`206` Range) recording.
- [Fleet Console (Optional Operations Console)](fleet-console.md) ([中文](fleet-console.zh-CN.md)) — Default-off Solo and Enterprise HTTPS console (OIDC/mTLS, Break-Glass, audit ledger, `/metrics`), strippable via `-tags nofleet`.
- [Runtime Container Profiles](../profiles/README.md) ([中文](../profiles/README.zh-CN.md)) — Overview of all built-in images (`coding`, `coding-dev`, `coding-data`, `browser`, `desktop`, `vscode`, `jupyter`, `full`, `podruntime`).
- [Full Composite Profile](../profiles/full/README.md) ([中文](../profiles/full/README.zh-CN.md)) — Optional single-container Coding + Browser + Desktop X11 runtime image.

## Deployment

- [Deployment Overview](deployment.md) ([中文](deployment.zh-CN.md)) — Choosing between local, Compact Production, Strict multi-role, and Kubernetes topologies.
- [Operations & Supported Scope](operations.md) ([中文](operations.zh-CN.md)) — Validated environments, startup/drain order, PostgreSQL PITR backups, observability, and rollouts.
- [Local Workspace Storage](workspace-storage.md) ([中文](workspace-storage.zh-CN.md)) — Pluggable `docker_volume`, pre-mounted `posix` (NFS/NAS/JuiceFS), and S3 snapshot backends.
- [Docker Guide](docker.md) ([中文](docker.zh-CN.md)) — Docker Engine runtime configuration, security options, and explicit OCI runtimes.
- [Kubernetes Guide](kubernetes.md) ([中文](kubernetes.zh-CN.md)) · [Kubernetes Manifests](../deploy/kubernetes/README.md) — Kustomize overlays (`development`, `production`, `enterprise`) and `RuntimeClass` hardening.
- [Enterprise Cluster Blueprint](enterprise-cluster-blueprint.md) — Multi-tenant Kubernetes reference topology, quotas, hibernation, and capacity planning.
- [Apple Container (macOS)](apple-container.md) ([中文](apple-container.zh-CN.md)) — Local macOS microVM driver and app-image smoke workflow (development only).

## Integrations & Contracts

- [DeerFlow Sandbox Integration](deerflow-integration.md) ([中文](deerflow-integration.zh-CN.md)) — Drop-in `DeerFlowSandboxProvider` adapter (`sandbox.deerflow`), `coding-data` profile, and `projected_mount_path` setup.
- [Provider Integration Profile](platform-integration-profile.md) ([中文](platform-integration-profile.zh-CN.md)) — Non-normative integration guide for external services calling the Provider Contract.
- [Provider Contract Compatibility](../compatibility/sandbox/README.md) — Locked Provider Contract manifest and conformance runner usage.
- [Product Contract](../product-contract/README.md) — Locked Product API contract specification, schemas, and fixtures.
- [External Caller Qualification](qualification/external-caller-coding-shell-v1.md) — External caller qualification protocol for Coding/Shell v1.
- [End-to-End Verification Module](../e2e/README.md) ([中文](../e2e/README.zh-CN.md)) — Standalone E2E harness suites for Provider, Gateway, and Browser profiles.

## Development & ADRs

- [Development Guide](development.md) ([中文](development.zh-CN.md)) — Toolchain, unit/integration test commands, contract verifiers, and `shadcn/ui` Web UI standards.
- [Architecture Decision Records (`docs/adr/`)](adr/) — Full ADR archive (`0001`–`0066`); recent milestones include:
  - [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md) — Core/Addons dependency boundaries and Solo read-only Fleet Console.
  - [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md) — Optional Fleet modules (Ops, Frame Preview, Live/RFB Takeover, WebM Playback).
  - [ADR 0061](adr/0061-authoritative-quotas-and-durable-metering.md) — Authoritative four-tier quotas and durable WAL metering.
  - [ADR 0062](adr/0062-single-generation-hibernation-and-verifiable-erasure.md) — Single-generation cold/warm hibernation and verifiable physical erasure.
  - [ADR 0063](adr/0063-kubernetes-single-execution-model-closure.md) — Kubernetes single execution model and sanitized cluster observation.
  - [ADR 0064](adr/0064-enterprise-production-fleet-console.md) — Enterprise production HTTPS Fleet Console (`sandbox fleet serve`).
  - [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md) — Multi-cluster Fleet federation (`sandbox fleet peer`) and HA shared sessions.
  - [ADR 0066](adr/0066-composable-hot-mount-evolution.md) — Composable hot-mount evolution (Local `docker_exec_mux`, L7 PreviewBroker, K8s runtime, and HA PostgreSQL assembly).

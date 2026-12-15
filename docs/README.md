# Documentation Index

## Core Documentation

- [5-Minute Quickstart](quickstart.md) — Zero-dependency local start, Docker Compose, `init`/`doctor`, MCP, and SDKs.
- [Architecture](architecture.md) — System boundaries, package layout, execution profiles, and lifecycle model.
- [Security](security.md) — Isolation baseline, mTLS/PKI, egress policy, secret management, and explicit non-claims.
- [Roles & Processes](roles-and-processes.md) — CLI roles, operational controllers, and process responsibilities.
- [Operations](operations.md) — Startup/drain order, backup & PITR, observability, rollout/DR, and supported scope.
- [Development](development.md) — Toolchain, testing, contract verification, and engineering conventions.

## Integration & Contracts

- [DeerFlow 2.0 Migration Guide](integrations/deerflow.md) — Drop-in `SandboxRuntimeProvider` replacing `agent-infra/sandbox`.

- [Provider Integration Profile](platform-integration-profile.md) — Non-normative guide for external services integrating with the Provider Contract.
- [External Caller Qualification](qualification/external-caller-coding-shell-v1.md) — External caller qualification protocol for Coding/Shell.
- [Provider Contract Compatibility](../compatibility/sandbox-runtime/README.md) — Contract lock and conformance runner usage.
- [Product Contract](../product-contract/README.md) — Product API contract lock and specification reference.

## Deployment Guides

- [Deployment Overview](deployment.md) ([中文](deployment.zh-CN.md))
- [Docker](docker.md) ([中文](docker.zh-CN.md))
- [Kubernetes](kubernetes.md) ([中文](kubernetes.zh-CN.md)) · [Kubernetes Manifests](../deploy/kubernetes/README.md)
- [Apple Container (macOS)](apple-container.md) ([中文](apple-container.zh-CN.md))

## Architecture Decision Records

- [`docs/adr/`](adr/) — Architectural decision records (`0001`–`0055`).

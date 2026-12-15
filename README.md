# Sandbox Runtime

[中文文档](README.zh-CN.md) · [Documentation Index](docs/README.md) · [Examples & Demos](examples/demo/README.md) · [Benchmarks](docs/benchmarks.md) · [Architecture](docs/architecture.md) · [Deployment](docs/deployment.md) · [Development](docs/development.md)

`sandbox-runtime` is a Go service for managing isolated container-backed sandboxes with strict separation between:

- **Provider API** — a repository-owned, contract-locked execution surface for callers that own business truth, desired state, and end-user authorization.
- **Product Surface** — an integrated workspace, terminal, file, transfer, browser, desktop, and development control plane that composes the Provider and Gateway roles.
- **Local `/instances` Management API** — a standalone container lifecycle API for local development and single-host operation (Docker and macOS Apple Container).

---

## Architecture Overview

![Sandbox Runtime System Architecture](docs/assets/architecture.svg)

See [Architecture](docs/architecture.md) for the detailed component and lifecycle diagrams.

---

## Key Capabilities

- **Contract-Locked Provider Surface**: OpenAPI, JSON Schemas, semantic rules, fixtures, and a Conformance Suite pinned under `contract/` and `compatibility/sandbox-runtime/contract.lock.json`.
- **Execution Profiles**:
  - **Coding & Remote Shell** — container lifecycle, bounded exec, interactive PTY terminal, and artifact transfer.
  - **Browser Runtime** — Chromium runtime with egress gateway, CDP fencing, shared capacity/revocation controls, and PostgreSQL action-history witness.
  - **Desktop Runtime** — isolated desktop environment with brokered session handoff and recording support.
- **Security & Isolation Baseline**: Non-root execution (`1000:1000`), read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, seccomp profiles, internal mTLS/PKI with witness/CRL revocation guards, scoped secret/KMS registries, and fail-closed startup validation.
- **Production Operations Tooling**: PostgreSQL 16 and Redis/Valkey 8 adapters, S3-compatible object storage, backup/PITR verification, low-cardinality telemetry/SLO modeling, rollout/canary/DR planning, hardened multi-platform container builds (`linux/amd64`, `linux/arm64/v8`), and Kubernetes Kustomize overlays.

> **Supported Scope & Non-Claims**  
> `sandbox-runtime` targets authenticated, trusted multi-tenant Linux deployments (Docker and Kubernetes) and bounded single-host macOS Apple Container development. Shared-kernel container isolation does **not** claim VM/microVM-grade hostile-workload kernel isolation (`hostile_workload_isolation`). See [Operations & Supported Scope](docs/operations.md) and [Security](docs/security.md) for details.

---

## Quick Start

### Prerequisites

- Go 1.26+ (see `go.mod`)
- Docker (for container runtime and integration tests) or Apple Container CLI (macOS single-host development)

### Run Locally (10-Second Quickstart)

```bash
go build -o sandbox-runtime .
./sandbox-runtime init --profile dev --out ./local-dev
./sandbox-runtime doctor --config ./local-dev/config.toml
./sandbox-runtime serve --config ./local-dev/config.toml
```

Or launch the **interactive 30fps workbench** or real 4-profile Docker demo (full guide & screenshots in [`examples/demo/README.md`](examples/demo/README.md)):

```bash
./examples/demo/run-workbench.sh            # Live interactive Web UI (30fps XFCE + full GUI Chrome + PTY + Human Takeover)
./examples/demo/run-real-demo.sh all        # or: coding | browser | desktop | full
./examples/demo/run-demo.sh                 # 5-second zero-Docker quick demo
go run ./examples/demo/go_composable_demo.go
```

> **Interactive Workbench Walkthrough (4 Scenes):** `1/4` Live 30fps Cloud Desktop + Full GUI Chrome + Docked 10-Panel Official DevTools → `2/4` Tier 1 Security Audit (`Authorization` / `X-API-Key` auto-redacted) → `3/4` Same-Browser Human-in-the-Loop Approval Takeover → `4/4` Real Linux PTY Terminal (`xterm.js`) & Shared `/mnt/user-data` Volume.

![Sandbox Runtime 4-Scene Interactive Workbench Walkthrough](docs/assets/demos/workbench-demo.gif)

<details>
<summary>View 16:9 Interactive Workbench HD screenshot &amp; Benchmark highlights</summary>

![Sandbox Runtime Interactive Workbench UI (16:9)](docs/assets/demos/workbench-ui.png)

**Measured Infrastructure Baseline** ([`./benchmarks/run-benchmark.sh`](benchmarks/README.md) · [Full Report](docs/benchmarks.md)):
- **Cold Start → 1st `/exec`**: p50 **156 ms** · **Warm Pool Checkout**: p50 **24 ms** · **Exec RTT**: p50 **17 ms** (**58 ops/s**)
- **Concurrency (`C=10`)**: 10/10 isolated namespaces, **1.46 MiB** avg RSS/sandbox, **0 leaked containers**
- **Cross-Slot Shared Volume (`32 MiB`)**: **258 MiB/s** zero-copy read with 100% SHA-256 match
- **Security & Governance Gate**: Non-root `1000:1000`, RO rootfs, path-traversal guard, `--cap-drop ALL` + custom `chromium-seccomp.json`, and Gateway revocation fencing **100% PASS**

</details>

Or launch the full stack with Docker Compose:

```bash
docker compose -f deploy/docker-compose.yml up -d
./examples/curl-quickstart.sh
```

See the [5-Minute Quickstart](docs/quickstart.md) (including native MCP Server `cmd/mcp-server` and Python/TypeScript SDKs).

---

## Primary CLI Roles

| Command | Role |
| :--- | :--- |
| `sandbox-runtime serve` | Local standalone `/instances` management API |
| `sandbox-runtime product serve` | Product API & Web BFF process |
| `sandbox-runtime product migrate` | Apply Product PostgreSQL schema migrations |
| `sandbox-runtime provider serve` | Contract-locked Provider execution process |
| `sandbox-runtime gateway serve` | Public/private streaming gateway (terminal, browser, desktop) |
| `sandbox-runtime guest serve` | In-sandbox guest agent (files, development) |

Additional operational daemons (PKI/certificate controller, workload credential controller, egress policy authority, break-glass controller, ingress relay) are documented in [Roles & Processes](docs/roles-and-processes.md).

---

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `cmd/` | CLI entrypoints, role servers, and verification tools |
| `contract/`, `compatibility/` | Locked Provider Contract specification, schemas, fixtures, and conformance suite |
| `product-contract/` | Locked Product Contract specification, schemas, and fixtures |
| `provider/`, `providerapi/` | Provider domain, admission, lifecycle, network, browser, and desktop implementations |
| `product/`, `productapi/`, `productweb/` | Product control plane, HTTP API, web BFF, and PostgreSQL/S3 adapters |
| `gateway/` | Streaming gateway, CDP fencing, capacity, and revocation |
| `guestagent/` | Guest agent protocol, file operations, and development handlers |
| `roleprocess/` | Process composition for Product, Provider, Gateway, and Guest roles |
| `driver/` | Container runtime drivers (Docker, Apple Container) |
| `internal/` | Internal security, TLS/PKI, egress, backup, telemetry, rollout, and supply-chain packages |
| `deploy/kubernetes/` | Kubernetes `development/` and `production/` Kustomize overlays |
| `profiles/` | Runtime container image build contexts (`coding-shell`, `browser`, `desktop`, `full`) |
| `examples/` | Interactive 30fps Live Workbench, real 4-profile Docker demos, MCP config, and quickstart scripts ([Examples & Demos](examples/demo/README.md)) |
| `benchmarks/` | Reproducible 6-dimension infrastructure benchmark suite ([Benchmarks](docs/benchmarks.md)) |
| `sdk/` | Zero-dependency Python (`sdk/python/`) and TypeScript (`sdk/typescript/`) SDKs |
| `docs/` | Architecture, security, deployment, operations, development, and ADRs |

---

## Validation

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
```

See [Development Guide](docs/development.md) for tagged Docker, PostgreSQL, Valkey, and E2E test commands.

---

## Referenced Projects & Upstream Attributions

`sandbox-runtime` is designed around unified control-plane governance across Terminal, Browser, Desktop, Files, and Development—emphasizing human takeover, mid-session permission revocation, and fault-safe resource cleanup. Its architectural boundaries were shaped in comparison with related open-source projects operating at adjacent layers:

- **[Neko](https://github.com/m1k1o/neko)** — WebRTC browser and Linux desktop streaming with multi-user collaboration and member authentication.
- **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** — Unified browser, shell, file, and development sandbox environment with cloud deployment guidance.
- **[Microsoft NVX](https://github.com/microsoft/nvx)** — OpenVMM hardware-isolated microVM execution layer and sandbox lifecycle service (informing our explicit separation between container hardening and hardware-virtualized hostile-workload isolation).

See [Architecture](docs/architecture.md#referenced-projects--positioning) for the layer comparison.

**Derived upstream configuration**:

- **[Microsoft Playwright](https://github.com/microsoft/playwright)** — `profiles/browser/image/chromium-seccomp.json` is derived from Playwright's Chromium Docker seccomp profile under the Apache License 2.0 (see `profiles/browser/image/NOTICE.chromium-seccomp` and `profiles/browser/image/LICENSE.chromium-seccomp`).


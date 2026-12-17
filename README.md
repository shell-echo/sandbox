<p align="center">
  <img src="docs/assets/logo.png" alt="Sandbox — Composable AI Agent Infrastructure" width="116" />
</p>

<h1 align="center">Sandbox</h1>

<p align="center">
  <strong>Composable AI Agent Infrastructure — zero-trust Linux sandboxes for coding, browsers, and 30fps cloud desktops.</strong><br/>
  Contract-locked Provider API · On-demand hot-attach capability layers · Same-screen human takeover &amp; instant 403 revocation
</p>

<p align="center">
  <a href="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml"><img src="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Runtime-Docker%20%7C%20K8s%20%7C%20Apple%20Container-2496ED" alt="Runtime" />
  <img src="https://img.shields.io/badge/MCP-Native-7C3AED" alt="MCP Native" />
</p>

<p align="center">
  <a href="README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <a href="docs/quickstart.md">Quickstart</a> &nbsp;·&nbsp;
  <a href="examples/demo/README.md">Examples &amp; Workbench</a> &nbsp;·&nbsp;
  <a href="docs/benchmarks.md">Benchmarks</a> &nbsp;·&nbsp;
  <a href="docs/architecture.md">Architecture</a> &nbsp;·&nbsp;
  <a href="docs/README.md">Docs</a>
</p>

<br/>

<p align="center">
  <img src="docs/assets/demos/workbench-demo.gif" alt="Sandbox 4-Scene Interactive Workbench Walkthrough" width="100%" />
</p>

> **Interactive Workbench Walkthrough (4 Scenes):** `1/4` Live 30fps Cloud Desktop + Full GUI Chrome + Docked 10-Panel Official DevTools → `2/4` Tier 1 Security Audit (`Authorization` / `X-API-Key` auto-redacted) → `3/4` Same-Browser Human-in-the-Loop Approval Takeover → `4/4` Real Linux PTY Terminal (`xterm.js`) & Shared `/mnt/user-data` Volume.

`sandbox` is a Go service for managing isolated container-backed sandboxes with strict separation between:

- **Provider API** — a repository-owned, contract-locked execution surface for callers that own business truth, desired state, and end-user authorization.
- **Product Surface** — an integrated workspace, terminal, file, transfer, browser, desktop, and development control plane that composes the Provider and Gateway roles.
- **Local `/instances` Management API** — a standalone container lifecycle API for local development and single-host operation (Docker and macOS Apple Container).

---

## Architecture Overview

![Sandbox System Architecture](docs/assets/architecture.svg)

See [Architecture](docs/architecture.md) for the detailed component and lifecycle diagrams.

---

## Key Capabilities

- **Contract-Locked Provider Surface**: OpenAPI, JSON Schemas, semantic rules, fixtures, and a Conformance Suite pinned under `contract/` and `compatibility/sandbox/contract.lock.json`.
- **Execution Profiles**:
  - **Coding & Remote Shell** — container lifecycle, bounded exec, interactive PTY terminal, and artifact transfer.
  - **Browser Runtime** — Chromium runtime with egress gateway, CDP fencing, shared capacity/revocation controls, and PostgreSQL action-history witness.
  - **Desktop Runtime** — isolated desktop environment with brokered session handoff and recording support.
  - **Composable Optional Capabilities (`vscode` & `jupyter`)** — startup-compiled declarative Capability Registry, default-disabled `code-server` and `JupyterLab` profiles (`0/0` zero-resident on-demand attach/detach), multi-slot `WorkspaceSession` sharing (`docker_volume` / `posix`), and an origin-isolated Linux UDS Web Gateway with instant WebSocket and HTTP stream revocation ([Composable Capabilities Guide](docs/composable-capabilities.md)).
- **Security & Isolation Baseline**: Non-root execution (`1000:1000`), read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, seccomp profiles, internal mTLS/PKI with witness/CRL revocation guards, scoped secret/KMS registries, and fail-closed startup validation.
- **Agent Framework Ready (MCP & DeerFlow)**: Built-in stdio MCP Server (`cmd/mcp-server`), zero-dependency Python/TypeScript SDKs (`sdk/`, including the `SandboxViewer` WebRTC live player and zero-transcode `.webm` recording export — see [Streaming & Recording](docs/streaming-and-recording.md)), and a drop-in **[DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`** (`sandbox.deerflow:DeerFlowSandboxProvider`) so `sandbox` can serve directly as DeerFlow's isolated container sandbox without modifying DeerFlow ([DeerFlow Integration Guide](docs/deerflow-integration.md)).
- **Production Operations Tooling**: PostgreSQL 16 and Redis/Valkey 8 adapters, S3-compatible object storage, backup/PITR verification, low-cardinality telemetry/SLO modeling, rollout/canary/DR planning, hardened multi-platform container builds (`linux/amd64`, `linux/arm64/v8`), and Kubernetes Kustomize overlays.

> **Supported Scope & Non-Claims**  
> `sandbox` targets authenticated, trusted multi-tenant Linux deployments (Docker and Kubernetes) and bounded single-host macOS Apple Container development. Shared-kernel container isolation does **not** claim VM/microVM-grade hostile-workload kernel isolation (`hostile_workload_isolation`). See [Operations & Supported Scope](docs/operations.md) and [Security](docs/security.md) for details.

---

## Quick Start

### Prerequisites

- Go 1.26+ (see `go.mod`)
- Docker (for container runtime and integration tests) or Apple Container CLI (macOS single-host development)

### Run Locally (10-Second Quickstart)

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

Or launch the **interactive 30fps workbench** or real 4-profile Docker demo (full guide & screenshots in [`examples/demo/README.md`](examples/demo/README.md)):

```bash
./examples/demo/run-workbench.sh            # Live interactive Web UI (30fps XFCE + full GUI Chrome + PTY + Human Takeover)
./examples/demo/run-real-demo.sh all        # or: coding | browser | desktop | full
./examples/demo/run-demo.sh                 # 5-second zero-Docker quick demo
go run ./examples/demo/go_composable_demo.go
```

#### Measured Infrastructure Baseline (Same-Host Cloud Linux Benchmark)

Reproducible benchmarks ([`./benchmarks/run-benchmark.sh`](benchmarks/README.md) · [`./benchmarks/run-peer-benchmark.sh`](benchmarks/run-peer-benchmark.sh) · [Full Report & Peer Comparison](docs/benchmarks.md)).  
*Testbed: Alibaba Cloud `ecs.c9i.xlarge` (`Intel Xeon 6982P-C`, 4 vCPU / 8 GiB RAM, `80 GiB` NVMe, Ubuntu 24.04.5 LTS, Linux `6.8.0`, native Docker Engine `29.10.2`, cached images).*

| Profile / Tier | Unpacked Image | Cold Start → Ready (`p50`) | Steady-State RAM (`p50`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **`sandbox` · `coding` (Tier A)** | **13 MiB** | **169 ms** cold / **39 ms** warm | **0.63 MiB** avg (`C=10`) | Non-root `1000:1000`, RO rootfs, `0` leaked containers, `177 MiB/s` zero-copy shared volume read |
| **`sandbox` · `browser` (Tier B)** | **795 MiB** | **244 ms** | **49.8 MiB** (`t+10s`) | Headless Chromium CDP, `--cap-drop ALL` + custom `chromium-seccomp.json` |
| **`sandbox` · `full` (Tier C)** | **2.50 GiB** | **614 ms** | **250.9 MiB** (`t+10s`) | TigerVNC + XFCE4 + noVNC + Full GUI Chrome (CDP) + PTY WS *(no VS Code / Jupyter)* |
| **Security & Governance Gate** | — | — | — | Non-root, RO rootfs, path-traversal guard, custom seccomp & `403` revocation suite **100% PASS** |

See [Benchmarks & Peer Comparison](docs/benchmarks.md) for the full same-host Tier C comparison against `agent-infra/sandbox` (All-in-One with VS Code + Jupyter) and `m1k1o/neko` (WebRTC Chromium).

Or launch the full stack with Docker Compose:

```bash
docker compose -f deploy/docker-compose.yml up -d
./examples/curl-quickstart.sh
```

See the [5-Minute Quickstart](docs/quickstart.md) (including native MCP Server `cmd/mcp-server` and Python/TypeScript SDKs), the [Composable Optional Capabilities Guide (`vscode` & `jupyter`)](docs/composable-capabilities.md) (with ready-to-use config and `curl` walkthrough under [`examples/composable/`](examples/composable/)), and the [DeerFlow Sandbox Integration Guide](docs/deerflow-integration.md) (ready-to-run configs under [`examples/deerflow/`](examples/deerflow/)).

---

## Primary CLI Roles

| Command | Role |
| :--- | :--- |
| `sandbox serve` | Local standalone `/instances` management API |
| `sandbox product serve` | Product API & Web BFF process |
| `sandbox product migrate` | Apply Product PostgreSQL schema migrations |
| `sandbox provider serve` | Contract-locked Provider execution process |
| `sandbox gateway serve` | Public/private streaming gateway (terminal, browser, desktop) |
| `sandbox guest serve` | In-sandbox guest agent (files, development) |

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
| `profiles/` | Runtime container image build contexts (`coding-shell`, `browser`, `desktop`, `full`, and default-disabled `vscode` & `jupyter`) |
| `examples/` | Interactive 30fps Live Workbench, real 4-profile Docker demos, `composable/` (`vscode` & `jupyter`) config/walkthrough, MCP config, and quickstart scripts ([Examples & Demos](examples/demo/README.md)) |
| `benchmarks/` | Reproducible 6-dimension infrastructure benchmark suite ([Benchmarks](docs/benchmarks.md)) |
| `sdk/` | Zero-dependency Python (`sdk/python/`, including `sandbox.deerflow` for DeerFlow) and TypeScript (`sdk/typescript/`) SDKs |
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

`sandbox` is designed around unified control-plane governance across Terminal, Browser, Desktop, Files, and Development—emphasizing human takeover, mid-session permission revocation, and fault-safe resource cleanup. Its architectural boundaries were shaped in comparison with related open-source projects operating at adjacent layers:

- **[Neko](https://github.com/m1k1o/neko)** — WebRTC browser and Linux desktop streaming with multi-user collaboration and member authentication.
- **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** — Unified browser, shell, file, and development sandbox environment with cloud deployment guidance.
- **[Microsoft NVX](https://github.com/microsoft/nvx)** — OpenVMM hardware-isolated microVM execution layer and sandbox lifecycle service (informing our explicit separation between container hardening and hardware-virtualized hostile-workload isolation).

See [Architecture](docs/architecture.md#referenced-projects--positioning) for the layer comparison.

**Derived upstream configuration**:

- **[Microsoft Playwright](https://github.com/microsoft/playwright)** — `profiles/browser/image/chromium-seccomp.json` is derived from Playwright's Chromium Docker seccomp profile under the Apache License 2.0 (see `profiles/browser/image/NOTICE.chromium-seccomp` and `profiles/browser/image/LICENSE.chromium-seccomp`).


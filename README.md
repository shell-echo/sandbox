<p align="center">
  <img src="docs/assets/logo.png" alt="Sandbox — Composable AI Agent Infrastructure" width="116" />
</p>

<h1 align="center">Sandbox</h1>

<p align="center">
  <strong>Composable AI Agent Infrastructure — zero-trust Linux sandboxes for coding, browsers, 30fps cloud desktops, and on-demand VS Code / Jupyter.</strong><br/>
  Contract-locked Provider API · Unified on-demand capability slots (<code>0/0</code> zero-resident) · Same-screen human takeover &amp; instant 403 revocation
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
  <img src="docs/assets/demos/workbench-demo.gif" alt="Sandbox 6-Scene Interactive Workbench & On-Demand VS Code Walkthrough" width="100%" />
</p>

> **6-Scene Live Walkthrough:** `1/6` Live 30fps Cloud Desktop + Full GUI Chrome + Docked 10-Panel Official DevTools → `2/6` Tier 1 Security Audit (`Authorization` / `X-API-Key` auto-redacted) → `3/6` Same-Browser Human-in-the-Loop Approval Takeover → `4/6` Real Linux PTY Terminal (`xterm.js`) & Shared `/mnt/user-data` → `5/6` **Unified Capability Slots** (`coding` base + peer `browser`/`desktop`/`vscode`/`jupyter` with `ETag`/`If-Match` & one-time Grants) → `6/6` **Real On-Demand VS Code Web IDE (`code-server`)** mounted zero-copy on `/mnt/user-data/workspace`.

| Unified Capability Slots (`vscode` live Grant · `jupyter` `0/0`) | Real On-Demand VS Code Web IDE (`code-server`) |
| :---: | :---: |
| ![Unified Composable Capability Slots Panel](docs/assets/demos/capability-slots.png) | ![Real On-Demand VS Code Web IDE (code-server)](docs/assets/demos/vscode-live.png) |

| Real On-Demand JupyterLab (`jupyter` UDS Slot · UID 1000) | Zero-Dependency WebRTC Live Control (`1920×1080` Native CDP) |
| :---: | :---: |
| ![Real On-Demand JupyterLab over Isolated UDS](docs/assets/demos/jupyter-live.png) | ![Zero-Dependency WebRTC Live Control (SandboxViewer)](docs/assets/demos/webrtc-live-viewer.png) |

`sandbox` is a Go service for managing isolated container-backed sandboxes with strict separation between three control-plane surfaces:

- **Provider API (`contract/`)** — a repository-owned, contract-locked execution surface for callers that own business truth, desired state, and end-user authorization (`coding`, `browser`, `desktop`).
- **Product Surface (`product-contract/`)** — an integrated multi-tenant workspace, terminal, file, transfer, browser, desktop, and development control plane that composes the Provider and Gateway roles.
- **Local Management & Composable Surface (`sandbox serve`)** — a single-host control plane offering `/instances` lifecycle management plus the declarative `/composable/*` capability registry, multi-slot `WorkspaceSession` sharing (`docker_volume` / `posix`), and origin-isolated Linux UDS Web Gateway (fail-closed in `application.mode = "production"`).

---

## Architecture Overview

![Sandbox System Architecture](docs/assets/architecture.svg)

See [Architecture](docs/architecture.md) for the detailed component and lifecycle diagrams.

---

## Key Capabilities

- **Contract-Locked Production Surfaces**: Provider (`contract/`, `compatibility/sandbox/contract.lock.json`) and Product (`product-contract/`) OpenAPI, JSON Schemas, semantic rules, fixtures, and conformance suites remain independently locked and decoupled from Local Composable endpoints.
- **Unified Composable Capability Layer** ([Composable Capabilities Guide](docs/composable-capabilities.md)):
  - **`coding` Baseline & `coding-dev` CLI Base** — ultra-lightweight Linux coding & remote shell base (`13 MiB`, `169 ms` cold / `39 ms` warm, non-root RO rootfs; plus optional Alpine 3.23 `profiles/coding-dev/` with `bash`/`git`/`python3`/`node`/`jq`/`ripgrep`) providing bounded sync exec, **asynchronous streaming exec jobs** (live SSE `/exec/jobs/:job_id/stream`, incremental polling, `idle_timeout_seconds` hang watchdog), **lightweight sub-5ms stateful Python code interpreter contexts** (both `/instances/:id/code/contexts` and auto-routed `/composable/workspaces/:id/code/contexts` — persistent variables/imports, rich `_repr_html_`/`_repr_png_` outputs, `SIGALRM` timeout isolation, zero Jupyter overhead), interactive PTY terminal, and artifact transfer.
  - **Plug-and-Play On-Demand Capabilities, Idle Reaper, Snapshots & Bypass Recording** — start from one lightweight Workspace and plug in capabilities on demand via idempotent **`EnsureCapability`** (`/composable/workspaces/:id/capabilities/:capability/ensure`, auto-reusing direct or composite slots), **auto-routed Workspace `exec`** (`/composable/workspaces/:id/exec`), and `auto_attach: true` Grants across **`browser`** (Chromium + egress gateway + CDP fencing + PG action-history witness), **`desktop`** (isolated desktop + brokered session handoff + recording), **`vscode`** (`code-server`, default-disabled `0/0` over isolated Linux UDS), **`jupyter`** (`JupyterLab`, default-disabled `0/0` over isolated Linux UDS), and **custom declarative capabilities** (`[capabilities.<id>]`, `adapter = "exec"` or `adapter = "web-http"`), with **configurable idle slot auto-reclamation** (`slot_idle_ttl_seconds`, pin- & Gateway-aware), **first-class workspace snapshots** (`/composable/workspaces/:id/snapshots` — SHA-256-verified atomic rollback & same-tenant cross-workspace clone), **opt-in slot-level bypass continuous recording** (viewer-independent `desktop_display` VP8 capture, crash-safe segmented persistence, verified Seekable WebM with `SeekHead`/`Info.Duration`/`Cues`, monotonic `/clock` sampling, and bounded-memory HTTP `206` Range streaming), and the optional single-container `full` composite image.
  - **Open Capability Plugin Standard (`sandbox.capability/v1`)** ([Plugin Standard](docs/capability-plugin-standard.md)) — every built-in capability (`profiles/*/capability.yaml`) and any third-party plugin (e.g. [`examples/plugins/flutter/`](examples/plugins/flutter/README.md)) compiles through one unified parser, policy ceiling enforcer, and driver, with `sandbox capability init|validate|list`, `composable.plugins_dir`, and atomic hot reload (`SIGHUP` / `POST /composable/capabilities/reload`).
  - **Surface Boundary**: `coding`, `browser`, and `desktop` run across both the contract-locked Provider/Product production roles and Local single-host workflows; declarative `/composable/*` slot orchestration and UDS Web Gateway (`vscode`/`jupyter`) belong exclusively to the Local `sandbox serve` surface (`fail-closed` in production mode).
- **Security & Isolation Baseline**: Non-root execution (`1000:1000`), read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, seccomp profiles, internal mTLS/PKI with witness/CRL revocation guards, scoped secret/KMS registries, and fail-closed startup validation.
- **Agent Framework Ready (MCP, SDKs & DeerFlow)**: Built-in stdio MCP Server (`cmd/mcp-server`, with automatic `/composable/capabilities` discovery), zero-dependency Go, Python & TypeScript SDKs (`sdk/`, covering `/instances`, `/composable/*` with `ETag`/`If-Match`, Grant revocation, slot-level Seekable VP8 WebM recording & HTTP `206` Range export, plus the `SandboxViewer` WebRTC/RFB live player — see [Streaming & Recording](docs/streaming-and-recording.md)), and a drop-in **[DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`** (`sandbox.deerflow:DeerFlowSandboxProvider`) so `sandbox` can serve directly as DeerFlow's isolated container sandbox without modifying DeerFlow ([DeerFlow Integration Guide](docs/deerflow-integration.md)).
- **Production Lifecycle & Enterprise Operations Tooling**: Authoritative four-tier resource quotas & durable infrastructure WAL metering ([ADR 0061](docs/adr/0061-authoritative-quotas-and-durable-metering.md)), single-generation cold/warm hibernation & verifiable physical compliance erasure with SHA-256 receipts ([ADR 0062](docs/adr/0062-single-generation-hibernation-and-verifiable-erasure.md)), Kubernetes multi-container `RuntimePod` driver, RuntimeClass handler verification & Pod-UID-pinned Ed25519 `RuntimePodExecutor` building blocks ([ADR 0063](docs/adr/0063-kubernetes-single-execution-model-closure.md)), optional Enterprise HTTPS Fleet Console `sandbox fleet serve` with OIDC/mTLS, dual-approval Break-Glass, hash-chained audit ledger, and low-cardinality Prometheus `/metrics` ([ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md)), PostgreSQL 16 and Redis/Valkey 8 adapters, S3-compatible object storage, backup/PITR verification, and Kubernetes Kustomize overlays.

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

Or launch the **interactive 30fps workbench** or real 4-profile Docker demo (full gallery in [`examples/README.md`](examples/README.md)):

```bash
./examples/demo/run-workbench.sh                                          # Live interactive Web UI (Desktop + Chrome + PTY + Capability Slots)
./examples/demo/run-real-demo.sh all                                      # Real Docker 4-profile demo: coding | browser | desktop | full
./examples/fleet-console/run-solo-fleet-demo.sh                           # Optional read-only sanitized Solo Fleet Console (zero-Docker demo)
python3 examples/sdk-quickstart/python_quickstart.py --mock               # Zero-Docker Python SDK quickstart
node examples/composable/ts_composable_walkthrough.mjs --mock             # Zero-Docker TypeScript /composable/* walkthrough
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend              # Real Go cmd/mcp-server stdio discovery demo
```

#### Zero-Dependency SDK Preview (Python & TypeScript)

```python
from sandbox import SandboxClient

client = SandboxClient(endpoint="http://127.0.0.1:8080", api_token="<bearer-token>")
ws = client.create_workspace("ws-agent-1", ["coding"])
res = client.exec_in_workspace(ws.id, "python3 --version")          # auto-routes / reuses slot
client.ensure_capability(ws.id, "browser", if_match=ws.etag)        # idempotent plug-in on shared /mnt/user-data
grant = client.issue_slot_grant(ws.id, "vscode", auto_attach=True)  # lazy-attach + isolated loopback origin
client.revoke_grant(grant.grant_id)                                 # immediately closes active WS/HTTP streams
client.destroy_workspace(ws.id, if_match=ws.etag)
```

#### Examples Gallery

| Example | What It Showcases | Quick Command |
| :--- | :--- | :--- |
| [`examples/demo/`](examples/demo/README.md) | 30fps Interactive Workbench (Desktop + Chrome + DevTools + PTY + Capability Slots), 4-profile Docker demo, Go composable demo | `./examples/demo/run-workbench.sh` |
| [`examples/sdk-quickstart/`](examples/sdk-quickstart/README.md) | Minimal Python & TypeScript SDK quickstarts (exec, chunked file I/O, path-traversal guard) | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`examples/composable/`](examples/composable/README.md) | Python, TypeScript & `curl` `/composable/*` walkthroughs (`ETag`/`If-Match`, `409` conflict, Grant revoke) | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`examples/agent-integrations/`](examples/agent-integrations/README.md) | OpenAI tool-calling agent, LangChain `BaseTool` adapter, and Browser+Coding `site_to_markdown` | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`examples/streaming-viewer/`](examples/streaming-viewer/README.md) | Zero-dependency `SandboxViewer` WebRTC live player (pointer/wheel/keyboard & UTF-8 takeover, `403` revocation, `.webm` playback) | `python3 examples/streaming-viewer/serve.py` |
| [`examples/mcp-client/`](examples/mcp-client/README.md) | Native stdio MCP client exercising `cmd/mcp-server` dynamic `/composable/capabilities` discovery | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`examples/fleet-console/`](examples/fleet-console/README.md) | Optional Solo Fleet Console (`fleet.enabled = true`, optional Ops/Live/RFB/Playback), Enterprise HTTPS `sandbox fleet serve` config & pure Core (`-tags nofleet`) walkthrough | `./examples/fleet-console/run-solo-fleet-demo.sh` |
| [`examples/deerflow/`](examples/deerflow/) | Drop-in DeerFlow `SandboxProvider` starter configs ([Guide](docs/deerflow-integration.md)) | See [`docs/deerflow-integration.md`](docs/deerflow-integration.md) |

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

See the [5-Minute Quickstart](docs/quickstart.md) (including native MCP Server `cmd/mcp-server` and Python/TypeScript SDKs), the [Composable Capabilities Guide](docs/composable-capabilities.md) (unified `coding` base + peer on-demand capabilities, Python/TS SDK examples, and `examples/composable/` config & `curl` walkthrough), and the [DeerFlow Sandbox Integration Guide](docs/deerflow-integration.md) (ready-to-run configs under [`examples/deerflow/`](examples/deerflow/)).

---

## Primary CLI Roles

| Command | Role |
| :--- | :--- |
| `sandbox serve` | Local standalone `/instances` & declarative `/composable/*` management API |
| `sandbox product serve` | Product API & Web BFF process |
| `sandbox product migrate` | Apply Product PostgreSQL schema migrations |
| `sandbox provider serve` | Contract-locked Provider execution process |
| `sandbox gateway serve` | Public/private streaming gateway (terminal, browser, desktop) |
| `sandbox guest serve` | In-sandbox guest agent (files, development) |
| `sandbox fleet serve` | Independent Enterprise production HTTPS Fleet Console & low-cardinality `/metrics` process ([ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md)) |

Additional operational daemons (PKI/certificate controller, workload credential controller, egress policy authority, break-glass controller, ingress relay) are documented in [Roles & Processes](docs/roles-and-processes.md).

---

## Layered Repository Navigation (Core vs Enterprise vs Addons vs Gates)

`sandbox` keeps **Sandbox Core** standalone and independently usable without mandatory consoles, enforcing unidirectional dependency boundaries via CI import-guard tests (`internal/archguard`) and [ADR 0059](docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md):

| Layer | Paths | How to Use |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `driver/`, `podruntime/`, `guestagent/`, `storage/`, `capabilities/`, `blocks/`, `instance/`, `internal/composable/`, `internal/egresscore/`, `internal/warmpool/`, `server/api/` | Run standalone via `sandbox serve` (default `fleet.enabled = false`, zero Fleet listeners/routes/goroutines) or strip Fleet Console packages and Fleet UI assets at compile time with `go build -tags nofleet .`. |
| **Shared Foundation** | `config/`, `logger/`, `option/`, `profiles/`, `internal/secretfile/`, `internal/telemetry/` | Cross-cutting configuration, logging, low-cardinality metrics, and profile specs shared by Core and Enterprise entrypoints (never imports Optional Addons). |
| **2. Enterprise Control Plane** | `provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`, `internal/workloadpki/`, `internal/secretref/`, `internal/breakglass/` | Run contract-locked multi-tenant roles (`sandbox provider serve`, `sandbox product serve`, `sandbox gateway serve`, `sandbox guest serve`). |
| **3. Optional Addons** | `productweb/` (Enterprise Product BFF), `internal/fleet/`, `server/fleet/` ([Fleet Console Guide](docs/fleet-console.md)) | Strictly opt-in, default-off modules following unified `shadcn/ui` Zinc Neutral design. Enable Solo Fleet Console (`fleet.enabled = true`, optional Ops/Frame/Live-RFB/Playback), run Enterprise HTTPS `sandbox fleet serve` (`fleet.mode = "enterprise"`), or strip completely with `-tags nofleet`. |
| **4. Verification & Gates** | `contract/`, `product-contract/`, `compatibility/`, `internal/archguard/`, `internal/contractlock/`, `internal/conformance/`, `productphase*gate/`, `benchmarks/`, `e2e/` | Locked contracts, conformance runners, CI import-guard tests, and reproducible benchmarks. |

<details>
<summary><strong>Preview: Optional Read-Only Solo Fleet Console (default off, <code>fleet.enabled = true</code>)</strong></summary>

<p align="center">
  <img src="docs/assets/demos/fleet-console-live.png" alt="Optional Read-Only Sanitized Sandbox Fleet Console" width="96%" />
</p>

Run `./examples/fleet-console/run-solo-fleet-demo.sh` to launch this zero-CDN, session-authenticated read-only console locally, or build pure Core without Fleet via `go build -tags nofleet .` (see [Fleet Console Guide](docs/fleet-console.md)).

</details>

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
| `driver/` | Container & Kubernetes runtime drivers (`driver/docker/`, `driver/kubernetes/`, `driver/fake/`; Apple Container is supported via app-image packaging & smoke workflows) |
| `internal/` | Internal security, TLS/PKI, egress, backup, telemetry, rollout, and supply-chain packages |
| `deploy/kubernetes/` | Kubernetes `development/` and `production/` Kustomize overlays |
| `profiles/` | Runtime container image build contexts (`coding-shell`, `browser`, `desktop`, `vscode`, `jupyter`, and optional `full` composite) |
| `examples/` | Interactive 30fps Live Workbench (with Capability Slots panel), real 4-profile Docker demos, `composable/` config/walkthrough, MCP config, and quickstart scripts ([Examples & Demos](examples/demo/README.md)) |
| `benchmarks/` | Reproducible 6-dimension infrastructure benchmark suite ([Benchmarks](docs/benchmarks.md)) |
| `sdk/` | Zero-dependency Python (`sdk/python/`, covering `/instances`, `/composable/*`, and `sandbox.deerflow`) and TypeScript (`sdk/typescript/`, covering `/instances`, `/composable/*`, and `SandboxViewer`) SDKs |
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


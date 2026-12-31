<p align="center">
  <img src="docs/assets/logo.png" alt="Sandbox — Zero-Trust Composable Linux Sandboxes for AI Agents" width="116" />
</p>

<h1 align="center">Sandbox</h1>

<p align="center">
  <strong>Zero-trust composable Linux sandboxes for AI Agents — run code, cloud browsers, interactive desktops, VS Code, and Jupyter on demand.</strong><br/>
  <code>13 MiB</code> coding base · <code>0</code> idle slot footprint · Same-screen human takeover &amp; mid-session revocation · Contract-locked Go / Python / TS / MCP surfaces
</p>

<p align="center">
  <a href="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml"><img src="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+" />
  <img src="https://img.shields.io/badge/Runtime-Docker%20%7C%20K8s%20%7C%20Apple%20Container-2496ED" alt="Runtime" />
  <img src="https://img.shields.io/badge/MCP-Native-7C3AED" alt="MCP Native" />
  <img src="https://img.shields.io/badge/SDKs-Go%20%7C%20Python%20%7C%20TypeScript-18181B" alt="SDKs: Go, Python, TypeScript" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT" /></a>
</p>

<p align="center">
  <a href="README.zh-CN.md">简体中文</a> &nbsp;·&nbsp;
  <a href="#why-sandbox">Why Sandbox</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quickstart</a> &nbsp;·&nbsp;
  <a href="#sdk-preview">SDK Preview</a> &nbsp;·&nbsp;
  <a href="examples/demo/README.md">Examples &amp; Workbench</a> &nbsp;·&nbsp;
  <a href="docs/benchmarks.md">Benchmarks</a> &nbsp;·&nbsp;
  <a href="docs/architecture.md">Architecture</a> &nbsp;·&nbsp;
  <a href="docs/security.md">Security</a> &nbsp;·&nbsp;
  <a href="docs/README.md">Docs</a> &nbsp;·&nbsp;
  <a href="https://shell-echo.github.io/sandbox">Docs Site</a>
</p>

---

## Why Sandbox?

Most AI agent sandboxes force a trade-off between heavyweight multi-gigabyte all-in-one containers that waste memory while idle, or thin host-process wrappers that lack browser/desktop isolation, egress governance, and clean revocation. `sandbox` solves both at the infrastructure boundary:

- **`13 MiB` Composable Core, `0` Idle Footprint**: Start every agent workspace from a `13 MiB` hardened `alpine:3.24` coding base (`169 ms` cold start, `0.63 MiB` avg Docker memory), then plug in `browser`, `desktop`, `vscode`, `jupyter`, or custom `sandbox.capability/v1` plugins on demand sharing `/mnt/user-data` — idle slots auto-reclaim and disabled IDEs consume zero RAM.
- **Same-Screen Human Takeover & Mid-Session Revocation**: Watch and take over live agent browsers or desktops via zero-dependency WebRTC/RFB (`SandboxViewer`), issue isolated-origin single-use grants for VS Code/Jupyter, and revoke active grants mid-session to drop live HTTP/WS/CDP streams immediately.
- **Zero-Trust Defense in Depth & Secretless Egress**: Non-root (`1000:1000` / `65532:65532`), read-only rootfs, `--cap-drop ALL`, Seccomp, `O_NOFOLLOW` file confinement, default-deny DNS/HTTP/TLS SNI egress gateway blocking private/IMDS IPs, and out-of-container secret relays so upstream API keys never enter sandbox containers.
- **Strict Local-vs-Production Contract Separation**: Fast local iteration (`sandbox serve`) stays strictly walled off from contract-locked production roles (`sandbox provider serve`, `sandbox product serve`, `sandbox gateway serve`, `sandbox guest serve`) with fail-closed production gates, mTLS / Ed25519 RPC, and compile-time `-tags nofleet` core stripping.
- **Agent-Framework Ready Out of the Box**: Ships a native stdio MCP Server with dynamic capability discovery, zero-dependency Python and TypeScript SDKs, seekable VP8 WebM recording, and a drop-in [DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`.

### How Sandbox Compares

| Capability | **Sandbox** | **Monolithic All-in-One Sandboxes** | **Streaming-Only Desktops** | **OS-Level Process Sandboxes** |
| :--- | :--- | :--- | :--- | :--- |
| **Idle Footprint & Modularity** | `13 MiB` coding base + on-demand slots (`browser`, `desktop`, `vscode`, `jupyter`, plugins); `0` idle slot cost | Multi-GB single image boots shell, browser & IDEs together | Browser/desktop container only; no composable coding/IDE slots | ~`0 ms` host process wrap; no isolated browser, desktop, or IDE |
| **Human Takeover & Revocation** | Unified WebRTC/RFB takeover, isolated-origin IDE grants & instant mid-session WS/CDP revocation | Separate tool endpoints; revocation rarely fences live CDP/WS | Multi-user browser/desktop control; no workspace/API control plane | None |
| **Egress & Secret Isolation** | Built-in DNS/HTTP/SNI egress gateway, IMDS/private IP block & secret-injecting relay | Relies on external cloud firewall / container env vars | External network policy only | Host network or coarse firewall |
| **Production Governance** | Contract-locked Provider/Product APIs, mTLS/Ed25519, fail-closed prod gates, K8s `RuntimeClass` | Single-tier deployment model | Single-container / room model | Local host confinement only |

See [Architecture — Referenced Projects & Positioning](docs/architecture.md#referenced-projects--positioning) for the detailed layer comparison.

---

## Live Interactive Preview

<p align="center">
  <img src="docs/assets/demos/workbench-demo.gif" alt="Sandbox 6-Scene Interactive Workbench & On-Demand VS Code Walkthrough" width="100%" />
</p>

**6-Scene Live Walkthrough:**
1. Interactive Cloud Desktop (configurable target FPS) + Full Chrome + Docked 10-Panel DevTools
2. Automatic header redaction (`Authorization`, `X-API-Key`, and other secrets masked in audit logs)
3. Same-browser human approval and takeover (Human-in-the-Loop)
4. Real Linux PTY terminal sharing `/mnt/user-data`
5. On-demand capability slots (attach/detach `browser`, `desktop`, `vscode`, `jupyter` around `coding`)
6. On-demand VS Code Web IDE editing the exact same `/mnt/user-data/workspace` files with shared volume storage

| Unified Capability Slots (`vscode` live Grant · `jupyter` `0/0`) | Real On-Demand VS Code Web IDE (`code-server`) |
| :---: | :---: |
| ![Unified Composable Capability Slots Panel](docs/assets/demos/capability-slots.png) | ![Real On-Demand VS Code Web IDE (code-server)](docs/assets/demos/vscode-live.png) |

| Real On-Demand JupyterLab (UDS · UID 1000) | Zero-Dependency WebRTC Live Control (`1920×1080` CDP) |
| :---: | :---: |
| ![Real On-Demand JupyterLab over Isolated UDS](docs/assets/demos/jupyter-live.png) | ![Zero-Dependency WebRTC Live Control (SandboxViewer)](docs/assets/demos/webrtc-live-viewer.png) |

---

## Start Here: Choose Your Adoption Path

Pick the surface that matches your deployment stage—do **not** assume Local development convenience features exist on the production APIs:

| Adoption Path | Entrypoint & Contract | What It Is For | Current Runtime & Fail-Closed Boundaries |
| :--- | :--- | :--- | :--- |
| **1. Local & Single-Host Dev** | `sandbox serve` (`/instances`, `/composable/*`) | Fast local iteration, declarative capability slots (`coding`, `browser`, `desktop`, `vscode`, `jupyter`), Linux UDS Web IDE Gateway, and optional Solo Fleet Console. | Docker (or `fake`) driver. In `application.mode = "production"`, `sandbox serve` allows compliant `@sha256:`-pinned Docker `/instances` setups while **refusing fail-closed** `fake` runtime, `/composable/*`, UDS Web Gateway, Local Live, Solo Fleet, and leftover local composable state/containers. |
| **2. Provider Execution API** | `sandbox provider serve` (`contract/`) | Platforms that already own business truth, end-user auth, and billing; `sandbox` owns only isolated `coding` / `browser` / `desktop` execution and verifiable evidence. | Locked OpenAPI/conformance contract (`compatibility/`). Runs in production mode (`cmd/provider_serve.go`) on Docker lifecycle drivers; requires mTLS + signed JWS admission. |
| **3. Multi-Tenant Product Control Plane** | `sandbox product serve` + `gateway serve` + `guest serve` (`product-contract/`) | Integrated multi-tenant control plane composing Provider, Gateway, PostgreSQL, and S3-compatible object storage (workspaces, sessions, grants, human takeover, revocation). | `product-contract/` is an interface spec, not a blanket availability claim: `sandbox product serve` defaults to fail-closed uncomposed capabilities (`product.workspace = unavailable`); Production Schema v2 offers an explicit opt-in `[product_process.provider_execution]` path paired with `sandbox provider serve` (v2 `coding_shell`) for Create, Reconcile, and Safe Terminate; uncomposed `development` or `recording` capabilities fail closed at startup, and `files` requires V3 Guest Hub + object storage. |

> **First-Run Success Check**: Run `./sandbox init --profile dev --out ./local-dev && ./sandbox doctor --config ./local-dev/config.toml` (or `python3 examples/sdk-quickstart/python_quickstart.py --mock` with zero Docker) to verify your local environment before touching production roles.

---

## Quick Start

### Prerequisites

- **Go 1.26+** (see `go.mod`; CI runs `1.26.8`)
- **Docker** (for container runtime and integration tests) or **Apple Container CLI** (macOS single-host development)
- **Python 3.14+** / **Node.js 24 LTS+** (optional, for the zero-dependency Python and TypeScript SDKs)

### Run Locally (10-Second Quickstart)

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

Or launch the **interactive desktop workbench**, zero-Docker SDK walkthroughs, or Docker Compose stack (full gallery in [`examples/README.md`](examples/README.md)):

```bash
./examples/demo/run-workbench.sh                                          # Live interactive Web UI (Desktop + Chrome + PTY + Capability Slots)
./examples/demo/run-real-demo.sh all                                      # Real Docker 4-profile demo: coding | browser | desktop | full
./examples/fleet-console/run-solo-fleet-demo.sh                           # Optional read-only sanitized Solo Fleet Console (zero-Docker demo)
python3 examples/sdk-quickstart/python_quickstart.py --mock               # Zero-Docker Python SDK quickstart
node examples/composable/ts_composable_walkthrough.mjs --mock             # Zero-Docker TypeScript /composable/* walkthrough
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend              # Real Go cmd/mcp-server stdio discovery demo
```

Or start the full Docker Compose stack:

```bash
docker compose -f deploy/docker-compose.yml up -d
./examples/curl-quickstart.sh
```

### SDK Preview

Zero-dependency Python (`sdk/python/`) and TypeScript (`sdk/typescript/`) SDKs share identical composable workspace, optimistic-locking (`If-Match` / generation), and mid-session grant revocation semantics:

**Python (`sdk/python/`)**:

```python
from sandbox import SandboxClient

client = SandboxClient(endpoint="http://127.0.0.1:8080", api_token="<bearer-token>")
ws = client.create_workspace("ws-agent-1", ["coding"])
res = client.exec_in_workspace(ws.id, "python3 --version")          # auto-routes / reuses slot
client.ensure_capability(ws.id, "browser", if_match=ws.etag)        # idempotent plug-in on shared /mnt/user-data
grant = client.issue_slot_grant(ws.id, "vscode", auto_attach=True)  # lazy-attach + isolated loopback origin
client.revoke_grant(grant.grant_id)                                 # revokes grant and closes active WS/HTTP streams
client.destroy_workspace(ws.id, if_match=ws.etag)
```

**TypeScript (`sdk/typescript/`)**:

```ts
import { SandboxClient } from "./sdk/typescript/dist/index.js";

const client = new SandboxClient({ endpoint: "http://127.0.0.1:8080", apiToken: "<bearer-token>" });
const ws = await client.createWorkspace({ id: "ws-agent-1", capabilities: ["coding"] });
await client.execInWorkspace(ws.id, { command: "python3 --version", ifMatch: ws.etag });
await client.ensureCapability(ws.id, "browser", { ifMatch: ws.etag });
const grant = await client.issueSlotGrant(ws.id, "vscode", { autoAttach: true });
await client.revokeGrant(grant.grant_id);
await client.destroyWorkspace(ws.id, { ifMatch: ws.etag });
```

### Examples Gallery

| Example | What It Showcases | Quick Command |
| :--- | :--- | :--- |
| [`demo`](examples/demo/README.md) | Interactive Workbench (Desktop + Chrome + DevTools + PTY + Slots) & 4-profile Docker demo | `./examples/demo/run-workbench.sh` |
| [`pod-runtime`](examples/pod-runtime/README.md) | Zero-Docker Go walkthrough of multi-container Pod runtime, hot extensions & cross-node sync | `go run ./examples/pod-runtime` |
| [`sdk-quickstart`](examples/sdk-quickstart/README.md) | Minimal Python & TypeScript SDK quickstarts (exec, file I/O & path-escape guard) | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`composable`](examples/composable/README.md) | Python, TypeScript & `curl` on-demand slot orchestration, conflict fencing & mid-session revocation | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](examples/agent-integrations/README.md) | OpenAI tool-calling agent, LangChain adapter & browser-to-Markdown pipeline | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](examples/streaming-viewer/README.md) | Zero-dependency WebRTC live player (keyboard/mouse & UTF-8 takeover, mid-session revocation, `.webm` playback) | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](examples/mcp-client/README.md) | Native stdio MCP client demonstrating dynamic discovery of enabled capabilities | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](examples/fleet-console/README.md) | Optional Solo / Enterprise Fleet Console (live takeover, playback & `-tags nofleet` stripping) | `./examples/fleet-console/run-solo-fleet-demo.sh` |
| [`production-coding`](examples/production-coding/README.md) | Turnkey 4-role production Coding onboarding (`prod-coding`, role-aware `doctor` & `--live` E2E) | `./examples/production-coding/run.sh --check` |
| [`deerflow`](examples/deerflow/) | Drop-in DeerFlow `SandboxProvider` starter configs ([Guide](docs/deerflow-integration.md)) | See [Guide](docs/deerflow-integration.md) |

Further reading:
- [5-Minute Quickstart](docs/quickstart.md) — MCP Server, Python / TypeScript SDKs, and full setup steps
- [Composable Capabilities Guide](docs/composable-capabilities.md) — on-demand slot orchestration, hot reload, and [`examples/composable/`](examples/composable/) scripts
- [DeerFlow Sandbox Integration Guide](docs/deerflow-integration.md) — ready-to-run configs under [`examples/deerflow/`](examples/deerflow/)

---

## Architecture Overview

![Sandbox System Architecture](docs/assets/architecture.svg)

See [Architecture](docs/architecture.md) for the detailed component and lifecycle diagrams.

### Key Capabilities

| Area | What It Gives You | Docs |
| :--- | :--- | :--- |
| **Lightweight Coding Base** | `13 MiB` default `coding` image (`alpine:3.24`) with sync/streaming exec, PTY terminal, and server-side Warm Pool support (`composable` / DeerFlow); pair with `coding-dev` (or any Python-equipped image) for stateful Python interpreter contexts. | [Quickstart](docs/quickstart.md) |
| **On-Demand Capability Slots** | Local `sandbox serve` starts from one tiny Workspace and plugs in `browser`, `desktop`, `vscode`, `jupyter`, or custom tools sharing `/mnt/user-data`; idle slots auto-reclaim and disabled IDEs keep `0` footprint. | [Composable Guide](docs/composable-capabilities.md) |
| **Open Plugin Standard** | Built-in and third-party capabilities share one `sandbox.capability/v1` schema, policy ceiling compiler, CLI scaffolding, and atomic `SIGHUP` hot reload. | [Plugin Standard](docs/capability-plugin-standard.md) |
| **Snapshots & Seekable Recording** | Local SHA-256-verified workspace rollback/cloning, plus optional viewer-independent continuous recording into crash-safe, seekable VP8 WebM with HTTP `206` Range streaming. | [Streaming & Recording](docs/streaming-and-recording.md) |
| **Zero-Trust Defense in Depth** | Non-root, read-only rootfs, `--cap-drop ALL`, Seccomp, default-deny egress, secrets kept out of containers, mTLS / mutual Ed25519 RPC, and mid-session revocation. | [Security Model](docs/security.md) |
| **Agent Framework Ready** | Native stdio MCP Server, zero-dependency Go / Python / TypeScript SDKs, `SandboxViewer` WebRTC/RFB live player, and drop-in [DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`. | [DeerFlow Guide](docs/deerflow-integration.md) |
| **Governance, K8s Driver & Ops** | Four-tier quotas & WAL metering, hibernation & verifiable erasure, Kubernetes `RuntimePod` driver with `RuntimeClass` verification (wired in Enterprise Fleet), and optional HTTPS `sandbox fleet serve`. | [Fleet Console](docs/fleet-console.md) · [Pod Runtime](docs/pod-runtime.md) |

> **Supported Scope & Isolation Tiers**
>
> - **Docker (default & explicit OCI runtimes)**: Defaults to hardened shared-kernel Linux containers (`1000:1000`, read-only rootfs, `--cap-drop ALL`, Seccomp). Also supports explicit registered OCI runtimes (`runsc`, `kata`, `kata-clh`, `kata-qemu`, `kata-fc`, `sysbox-runc`) verified against Docker Engine at startup.
> - **Kubernetes `RuntimePod` & `RuntimeClass`**: `driver/kubernetes/` implements multi-container Pod specs and live `RuntimeClass` handler allowlist verification (`standard` / `hardened` (`gvisor`) / `microvm` (`kata-clh`)) and is currently wired in Enterprise Fleet (`sandbox fleet serve` / `sandbox fleet peer`). Meanwhile `sandbox serve` wires Docker/`fake`, `sandbox provider serve` wires Docker lifecycle drivers in production mode, and `sandbox product serve` composes Provider + Gateway + PostgreSQL + S3.
> - **Hostile Workload Boundary**: Shared-kernel containers do **not** equal hardware VM/microVM isolation against hostile kernel-exploit payloads; pair them with gVisor or Kata / Firecracker on verified nodes when running untrusted hostile workloads. See [Operations](docs/operations.md) and [Security](docs/security.md).

---

## Measured Infrastructure Reference

Reproducible benchmarks ([`./benchmarks/run-benchmark.sh`](benchmarks/README.md) · [`./benchmarks/run-deerflow-benchmark.sh`](benchmarks/README.md) · [`./benchmarks/run-peer-benchmark.sh`](benchmarks/run-peer-benchmark.sh) · [Full Report & Methodology Limits](docs/benchmarks.md)).

*Historical single-host reference summary from Alibaba Cloud `ecs.c9i.xlarge` (`Intel Xeon 6982P-C`, 4 vCPU / 8 GiB RAM, `80 GiB` NVMe, Ubuntu 24.04.5 LTS, Linux `6.8.0`, native Docker Engine `29.10.2`, cached images). Container memory values are `docker stats` `MemUsage` only (excluding Docker daemon, host page cache, and control plane).*

| Profile / Tier | Unpacked Image | Cold Start → Ready (`p50`) | Docker `MemUsage` | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **`sandbox` · `coding` (Tier A)** | **13 MiB** | **169 ms** cold (`n=8`) / **39 ms** pre-started* (`n=5`) | **0.63 MiB** avg (`C=10`) | Non-root `1000:1000`, RO rootfs, `0` residual controller containers, `177 MiB/s` shared-volume read (SHA-256 verified) |
| **`sandbox` · `browser` (Tier B)** | **795 MiB** | **244 ms** (`n=3`) | **49.8 MiB** `p50` (`t+10s`) | Headless Chromium CDP, `--cap-drop ALL` + custom `chromium-seccomp.json` |
| **`sandbox` · `full` (Tier C)** | **2.50 GiB** | **614 ms** (`n=3`) | **250.9 MiB** `p50` (`t+10s`) | TigerVNC + XFCE4 + noVNC + Full GUI Chrome (CDP) + PTY WS *(no VS Code / Jupyter)* |
| **Security & Governance Gate** | — | — | — | Historical snapshot passed non-root, RO write-denied, SDK path guard, `CapEff=0` & `./gateway` revocation exit `0`; current v2 runner adds `/proc/mounts` `ro`, `Seccomp: 2`, matched `--- PASS:` & non-zero gate exit *(pending fresh Linux publish)* |

*\*`39 ms` measures first `/exec` against an already-running `/instances` container (not server-side Warm Pool checkout); see `./benchmarks/run-deerflow-benchmark.sh` for real server-side Composable Warm Pool measurements.*

See [Benchmarks & Same-Host Comparison](docs/benchmarks.md) for methodology limits and same-host Tier C comparison against `agent-infra/sandbox` (All-in-One with VS Code + Jupyter) and `m1k1o/neko` (WebRTC Chromium).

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
| `sandbox fleet serve` | Independent Enterprise production HTTPS Fleet Console & low-cardinality `/metrics` process ([ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md), [ADR 0065](docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)) |
| `sandbox fleet peer` | Regional Spoke mTLS Peer exposing sanitized cluster inventory and Ed25519-delegated remote control to a central Fleet Hub ([ADR 0065](docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)) |

Additional operational daemons (PKI/certificate controller, workload credential controller, egress policy authority, break-glass controller, ingress relay) are documented in [Roles & Processes](docs/roles-and-processes.md).

---

## Layered Repository Navigation (Core vs Enterprise vs Addons vs Gates)

`sandbox` keeps **Sandbox Core** standalone and independently usable without mandatory consoles, enforcing unidirectional dependency boundaries via CI import-guard tests (`internal/archguard`) and [ADR 0059](docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md):

| Layer | Paths | How to Use |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `driver/`, `podruntime/`, `guestagent/`, `storage/`, `capabilities/`, `blocks/`, `instance/`, `internal/composable/`, `internal/egresscore/`, `internal/warmpool/`, `server/api/` | Run standalone via `sandbox serve` (default `fleet.enabled = false`, zero Fleet listeners/routes/goroutines) or strip Fleet Console packages and Fleet UI assets at compile time with `go build -tags nofleet .`. |
| **Shared Foundation** | `config/`, `logger/`, `option/`, `profiles/`, `internal/secretfile/`, `internal/telemetry/` | Cross-cutting configuration, logging, low-cardinality metrics, and profile specs shared by Core and Enterprise entrypoints (never imports Optional Addons). |
| **2. Enterprise Control Plane** | `provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`, `internal/workloadpki/`, `internal/secretref/`, `internal/breakglass/` | Run contract-locked multi-tenant roles (`sandbox provider serve`, `sandbox product serve`, `sandbox gateway serve`, `sandbox guest serve`). |
| **3. Optional Addons** | `productweb/` (Enterprise Product BFF), `internal/fleet/`, `server/fleet/` ([Fleet Console Guide](docs/fleet-console.md)) | Strictly opt-in, default-off modules following unified `shadcn/ui` Zinc Neutral design. Enable Solo Fleet Console (`fleet.enabled = true`, optional Ops/Frame/Live-RFB/Playback), deploy multi-cluster Enterprise Hub + Spoke federation & HA Redis sessions (`sandbox fleet serve` / `sandbox fleet peer`), or strip completely with `-tags nofleet`. |
| **4. Verification & Gates** | `contract/`, `product-contract/`, `compatibility/`, `internal/archguard/`, `internal/contractlock/`, `internal/conformance/`, `productphase*gate/`, `benchmarks/`, `e2e/` | Locked contracts, conformance runners, CI import-guard tests, and reproducible benchmarks. |

### Live Preview: Optional Fleet Console

<p align="center">
  <img src="docs/assets/demos/fleet-console-live.png" alt="Optional Read-Only Sanitized Sandbox Fleet Console" width="96%" />
</p>

Disabled by default (`fleet.enabled = true` to enable). Run `./examples/fleet-console/run-solo-fleet-demo.sh` to preview this zero-CDN, `shadcn/ui` `sidebar-08` console locally (with live English/Chinese switching and System/Light/Dark themes), or build pure Core without Fleet via `go build -tags nofleet .` (see [Fleet Console Guide](docs/fleet-console.md)).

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
| `examples/` | Interactive Live Workbench (with Capability Slots panel), real 4-profile Docker demos, `composable/` config/walkthrough, MCP config, and quickstart scripts ([Examples & Demos](examples/demo/README.md)) |
| `benchmarks/` | Reproducible 6-dimension infrastructure benchmark suite ([Benchmarks](docs/benchmarks.md)) |
| `sdk/` | Zero-dependency Python (`sdk/python/`, covering `/instances`, `/composable/*`, and `sandbox.deerflow`) and TypeScript (`sdk/typescript/`, covering `/instances`, `/composable/*`, and `SandboxViewer`) SDKs |
| `docs/` | Architecture, security, deployment, operations, development, and ADRs |

---

## Validation

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go build -tags nofleet -o /dev/null .
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
go run ./cmd/verify-posture -root .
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

---

## Security, Contributing & License

- **Security Policy**: Report vulnerabilities privately per [SECURITY.md](SECURITY.md) — see [docs/security.md](docs/security.md) for the full zero-trust threat model and L1–L4 verification matrix.
- **Contributing**: Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
- **License**: Released under the [MIT License](LICENSE).

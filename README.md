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
  <a href="#why-shell-echosandbox">Why shell-echo/sandbox</a> &nbsp;·&nbsp;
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

## Why shell-echo/sandbox?

Most AI agent sandboxes force a trade-off. Multi-gigabyte all-in-one containers waste memory while idle, whereas thin host-process wrappers lack browser/desktop isolation, egress controls, and clean revocation.

`shell-echo/sandbox` solves both at the infrastructure boundary:

- **`13 MiB` Composable Core, `0` Idle Footprint**
  Start from a hardened `13 MiB` `alpine:3.24` coding base (`169 ms` cold start, `0.63 MiB` avg Docker memory), or pick `coding-dev` (Alpine CLI) or `coding-data` (Debian `glibc` Python/data).
  Attach `browser`, `desktop`, `vscode`, `jupyter`, or custom `sandbox.capability/v1` plugins on demand over shared `/mnt/user-data`—idle slots auto-reclaim and disabled IDEs use zero RAM.
- **Same-Screen Human Takeover & Mid-Session Revocation**
  Watch and take over live agent browsers or desktops via zero-dependency WebRTC/RFB (`SandboxViewer`). Issue isolated-origin single-use grants for VS Code and Jupyter, and revoke active grants mid-session to drop live HTTP, WebSocket, and CDP streams immediately.
- **Zero-Trust Defense in Depth & Secretless Egress**
  Every workload runs non-root (`1000:1000` or `65532:65532`) with a read-only rootfs, `--cap-drop ALL`, Seccomp, and `O_NOFOLLOW` confinement.
  A default-deny DNS/HTTP/TLS SNI egress gateway blocks private and IMDS IPs, while out-of-container secret relays keep upstream API keys out of containers.
- **Strict Local-vs-Production Contract Separation**
  Fast local workflows (`sandbox serve`) stay walled off from contract-locked production roles (`provider serve`, `product serve`, `gateway serve`, `guest serve`, `composable serve`).
  Production roles enforce fail-closed gates, mTLS / Ed25519 RPC, and optional compile-time `-tags nofleet` stripping.
- **Agent-Framework Ready Out of the Box**
  Ships a native MCP Server (`stdio` and `streamable-http`) with dynamic capability discovery, zero-dependency Python and TypeScript SDKs, seekable VP8 WebM recording, and a drop-in [DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`.

### How shell-echo/sandbox Compares

| Capability | **shell-echo/sandbox** | **All-in-One Sandboxes** | **Streaming Desktops** | **OS Process Sandboxes** |
| :--- | :--- | :--- | :--- | :--- |
| **Idle Footprint & Modularity** | `13 MiB` base + on-demand slots (`browser`, `desktop`, `vscode`, `jupyter`, plugins); `0` idle cost | Multi-GB single image boots shell, browser & IDEs together | Browser/desktop container only; no composable slots | ~`0 ms` host wrap; no isolated browser, desktop, or IDE |
| **Takeover & Revocation** | Unified WebRTC/RFB takeover, isolated IDE grants & instant WS/CDP revocation | Separate endpoints; revocation rarely fences live CDP/WS | Multi-user stream control; no API/workspace control plane | None |
| **Egress & Secrets** | Built-in DNS/HTTP/SNI gateway, private/IMDS block & out-of-container secret relay | External cloud firewall or container env vars | External network policy only | Host network or coarse firewall |
| **Production Governance** | Contract-locked Provider/Product APIs, mTLS/Ed25519, fail-closed gates & K8s `RuntimeClass` | Single-tier deployment model | Single-container / room model | Local host confinement only |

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

Pick the surface that matches your deployment stage. Local development conveniences are intentionally **not** exposed on contract-locked production APIs.

| Adoption Path | Entrypoint & Contract | Best For | Wired Runtime |
| :--- | :--- | :--- | :--- |
| **1. Local & Single-Host Dev** | `sandbox serve` (`/instances`, `/composable/*`) | Fast iteration, on-demand slots (`coding`, `coding-dev`, `coding-data`, `browser`, `desktop`, `vscode`, `jupyter`), UDS Web IDE Gateway & optional Solo Fleet | Docker, Apple Container (macOS dev), or `fake` |
| **2. Provider Execution API** | `sandbox provider serve` (`contract/`) | Platforms that own business truth, auth & billing; `sandbox` owns isolated `coding` / `browser` / `desktop` execution and evidence | Docker lifecycle drivers (mTLS + JWS admission) |
| **3. Multi-Tenant Product Control Plane** | `sandbox product serve` + `gateway serve` + `guest serve` (`product-contract/`) | Integrated multi-tenant workspaces, sessions, grants, human takeover & mid-session revocation | Composes Provider, Gateway, PostgreSQL & S3 |
| **4. HA Composable Control Plane** | `sandbox composable serve` (`ADR 0066`) | Multi-replica production Composable workspaces over Kubernetes + PostgreSQL | Kubernetes (`RuntimeClass` verified) |

> **Production Fail-Closed Boundaries**
>
> - **`sandbox serve` in `application.mode = "production"`**: Allows compliant `@sha256:`-pinned Docker `/instances` setups, while refusing fail-closed `fake` or `apple_container` drivers, `/composable/*`, UDS Web Gateway, Local Live, Solo Fleet, and leftover local composable state/containers.
> - **`sandbox provider serve`**: Runs only in production mode against the locked `contract/` spec (`compatibility/`) and requires mTLS + signed JWS admission.
> - **`sandbox product serve`**: `product-contract/` is an interface spec, not a blanket availability claim.
>   - Defaults fail-closed to `product.workspace = unavailable`; Production Schema v2 offers an opt-in `[product_process.provider_execution]` path paired with `sandbox provider serve` (v2 `coding_shell`) for Create, Reconcile, and Safe Terminate.
>   - Uncomposed `development` or `recording` capabilities fail closed at startup; `files` requires V3 Guest Hub + object storage.

> **First-Run Check**: Verify your local setup first with `./sandbox quickstart --profile coding-dev --out ./local-sandbox` (or `init --profile dev` + `doctor`), or run `python3 examples/sdk-quickstart/python_quickstart.py --mock` with zero Docker.

---

## Quick Start

### Prerequisites

- **Go 1.26+** (see `go.mod`; CI runs `1.26.8`)
- **Docker** (container runtime and integration tests) or **Apple Container CLI** (macOS single-host development)
- **Python 3.14+** / **Node.js 24 LTS+** (optional, for the zero-dependency Python and TypeScript SDKs)

### Run Locally (10-Second Quickstart)

Scaffold a hardened local config with auto-detected Docker or Apple Container runtime and hashed Bearer auth:

```bash
go build -o sandbox .
./sandbox quickstart --profile coding-dev --out ./local-sandbox
./sandbox serve --config ./local-sandbox/config.toml
```

Use `--profile coding-data` for the Debian `glibc` Python data/document stack, `--profile coding` for the `13 MiB` Alpine base, or `--mode instances` for standalone `/instances` mode.

For the classic minimal `init` + `doctor` flow:

```bash
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

Or launch the **interactive desktop workbench**, zero-Docker SDK walkthroughs, or MCP demo (full gallery in [`examples/README.md`](examples/README.md)):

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

Zero-dependency Python (`sdk/python/`) and TypeScript (`sdk/typescript/`) SDKs share identical composable workspace, optimistic-locking (`If-Match` / generation), and mid-session grant revocation semantics.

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
| [`composable`](examples/composable/README.md) | Python, TypeScript & `curl` slot orchestration, conflict fencing & mid-session revocation | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](examples/agent-integrations/README.md) | OpenAI tool-calling agent, LangChain adapter & browser-to-Markdown pipeline | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](examples/streaming-viewer/README.md) | Zero-dependency WebRTC live player (keyboard/mouse & UTF-8 takeover, revocation, `.webm` playback) | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](examples/mcp-client/README.md) | Native stdio MCP client demonstrating dynamic discovery of enabled capabilities | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](examples/fleet-console/README.md) | Optional Solo / Enterprise Fleet Console (takeover, playback & `-tags nofleet` stripping) | `./examples/fleet-console/run-solo-fleet-demo.sh` |
| [`production-coding`](examples/production-coding/README.md) | Turnkey 4-role production Coding onboarding (`prod-coding`, role-aware `doctor` & `--live` E2E) | `./examples/production-coding/run.sh --check` |
| [`deerflow`](examples/deerflow/) | Drop-in DeerFlow `SandboxProvider` starter configs ([Guide](docs/deerflow-integration.md)) | See [Guide](docs/deerflow-integration.md) |

Further reading:
- [5-Minute Quickstart](docs/quickstart.md) — `sandbox quickstart`, Docker Compose, MCP Server, and Python / TypeScript SDKs
- [Composable Capabilities Guide](docs/composable-capabilities.md) — on-demand slot orchestration, hot reload, and [`examples/composable/`](examples/composable/)
- [DeerFlow Sandbox Integration Guide](docs/deerflow-integration.md) — drop-in configs using `coding-data` and `projected_mount_path`

---

## Architecture Overview

![Sandbox System Architecture](docs/assets/architecture.svg)

See [Architecture](docs/architecture.md) for component boundaries and lifecycle diagrams.

### Key Capabilities

| Area | What It Gives You | Docs |
| :--- | :--- | :--- |
| **Lightweight Coding Bases** | `13 MiB` `coding` (`alpine:3.24`), `coding-dev` (Alpine CLI), and `coding-data` (Debian `glibc` Python/data stack) with exec, PTY, native file/archive I/O, Warm Pool & configurable `projected_mount_path`. | [Quickstart](docs/quickstart.md) |
| **On-Demand Capability Slots** | Start from one tiny Workspace and plug in `browser`, `desktop`, `vscode`, `jupyter`, or custom plugins over shared `/mnt/user-data`; idle slots auto-reclaim (`0` idle RAM). | [Composable Guide](docs/composable-capabilities.md) |
| **Open Plugin Standard** | Built-in and third-party capabilities share one `sandbox.capability/v1` manifest, policy ceiling compiler, CLI scaffolding, and atomic `SIGHUP` hot reload. | [Plugin Standard](docs/capability-plugin-standard.md) |
| **Snapshots & Seekable Recording** | SHA-256-verified workspace snapshots/cloning plus viewer-independent crash-safe VP8 WebM recording with HTTP `206` Range streaming. | [Streaming & Recording](docs/streaming-and-recording.md) |
| **Zero-Trust Defense in Depth** | Non-root, RO rootfs, `--cap-drop ALL`, Seccomp, default-deny egress, out-of-container secrets, mTLS / Ed25519 RPC, and mid-session revocation. | [Security Model](docs/security.md) |
| **Agent Framework Ready** | Native MCP Server (`stdio` & `streamable-http`), zero-dependency Go / Python / TS SDKs, `SandboxViewer` WebRTC/RFB player, and drop-in [DeerFlow](https://github.com/bytedance/deer-flow) adapter. | [DeerFlow Guide](docs/deerflow-integration.md) |
| **Governance, K8s & Fleet Ops** | Four-tier quotas & WAL metering, hibernation & verifiable erasure, Kubernetes `RuntimePod` + `RuntimeClass` verification, and optional HTTPS `sandbox fleet serve`. | [Fleet Console](docs/fleet-console.md) · [Pod Runtime](docs/pod-runtime.md) |

> **Supported Scope & Isolation Tiers**
>
> - **Docker (default & explicit OCI runtimes)**: Defaults to hardened shared-kernel Linux containers (`1000:1000`, read-only rootfs, `--cap-drop ALL`, Seccomp). Also supports explicit registered OCI runtimes (`runsc`, `kata`, `kata-clh`, `kata-qemu`, `kata-fc`, `sysbox-runc`) verified at startup.
> - **Apple Container (macOS dev-only)**: `driver/applecontainer/` provides lightweight macOS microVM containers for local `sandbox serve` development and is rejected fail-closed in production mode (ADR 0047).
> - **Kubernetes `RuntimePod` & `RuntimeClass`**: `driver/kubernetes/` implements multi-container Pod specs with live `RuntimeClass` handler allowlists (`standard`, `hardened`/`gvisor`, `microvm`/`kata-clh`).
>   - Wired into `sandbox composable serve` (HA mode) and Enterprise Fleet (`sandbox fleet serve` / `fleet peer`).
>   - `sandbox provider serve` uses Docker lifecycle drivers; `sandbox product serve` composes Provider + Gateway + PostgreSQL + S3.
> - **Hostile Workload Boundary**: Shared-kernel containers do **not** equal hardware VM/microVM isolation against hostile kernel exploits. Pair with gVisor or Kata / Firecracker on verified nodes for untrusted hostile code. See [Operations](docs/operations.md) and [Security](docs/security.md).

---

## Measured Infrastructure Reference

Reproducible benchmarks: [`run-benchmark.sh`](benchmarks/README.md) · [`run-deerflow-benchmark.sh`](benchmarks/README.md) · [`run-peer-benchmark.sh`](benchmarks/run-peer-benchmark.sh) · [Full Report & Methodology Limits](docs/benchmarks.md).

*Historical single-host reference summary from Alibaba Cloud `ecs.c9i.xlarge` (`Intel Xeon 6982P-C`, 4 vCPU / 8 GiB RAM, `80 GiB` NVMe, Ubuntu 24.04.5 LTS, Linux `6.8.0`, native Docker Engine `29.10.2`, cached images).*
*Memory values reflect `docker stats` `MemUsage` only (excluding Docker daemon, host page cache, and control plane).*

| Profile / Tier | Unpacked Image | Cold Start → Ready (`p50`) | Docker `MemUsage` | Highlights |
| :--- | :---: | :---: | :---: | :--- |
| **`sandbox` · `coding` (Tier A)** | **13 MiB** | **169 ms** cold (`n=8`) / **39 ms** pre-started* (`n=5`) | **0.63 MiB** avg (`C=10`) | Non-root `1000:1000`, RO rootfs, `0` leaked containers, `177 MiB/s` shared-volume read (SHA-256 verified) |
| **`sandbox` · `browser` (Tier B)** | **795 MiB** | **244 ms** (`n=3`) | **49.8 MiB** `p50` (`t+10s`) | Headless Chromium CDP, `--cap-drop ALL` + custom `chromium-seccomp.json` |
| **`sandbox` · `full` (Tier C)** | **2.50 GiB** | **614 ms** (`n=3`) | **250.9 MiB** `p50` (`t+10s`) | TigerVNC + XFCE4 + noVNC + GUI Chrome (CDP) + PTY WS *(no VS Code / Jupyter)* |
| **Security & Governance Gate** | — | — | — | Historical snapshot passed non-root, RO write-denied, SDK path guard, `CapEff=0` & `./gateway` revocation exit `0`† |

- *\*`39 ms` measures first `/exec` against an already-running `/instances` container (not server-side Warm Pool checkout); run `./benchmarks/run-deerflow-benchmark.sh` for real server-side Composable Warm Pool measurements.*
- *†The current v2 runner adds `/proc/mounts` `ro`, `Seccomp: 2`, matched `--- PASS:`, and non-zero gate exit (pending fresh Linux publish).*

See [Benchmarks & Same-Host Comparison](docs/benchmarks.md) for methodology limits and same-host Tier C comparison against `agent-infra/sandbox` (All-in-One with VS Code + Jupyter) and `m1k1o/neko` (WebRTC Chromium).

---

## Primary CLI Roles

| Command | Role |
| :--- | :--- |
| `sandbox quickstart` | Scaffold local config, OS-aware storage & hashed Bearer auth (`coding`, `coding-dev`, `coding-data`, `full`) |
| `sandbox serve` | Local standalone `/instances` & declarative `/composable/*` management API |
| `sandbox composable serve` | Multi-replica production HA Composable control plane on Kubernetes + PostgreSQL ([ADR 0066](docs/adr/0066-composable-hot-mount-evolution.md)) |
| `sandbox product serve` | Multi-tenant Product API & Web BFF process |
| `sandbox product migrate` | Apply Product PostgreSQL schema migrations |
| `sandbox provider serve` | Contract-locked Provider execution process |
| `sandbox gateway serve` | Public/private streaming gateway (terminal, browser, desktop) |
| `sandbox guest serve` | In-sandbox guest agent (confined files, development) |
| `sandbox fleet serve` | Enterprise production HTTPS Fleet Console & low-cardinality `/metrics` ([ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md), [ADR 0065](docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)) |
| `sandbox fleet peer` | Regional Spoke mTLS Peer exposing sanitized inventory & Ed25519 remote control to a Fleet Hub ([ADR 0065](docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)) |

Additional operational daemons (PKI/certificate controller, workload credential controller, egress policy authority, break-glass controller, ingress relay) are listed in [Roles & Processes](docs/roles-and-processes.md).

---

## Layered Repository Navigation (Core vs Enterprise vs Addons vs Gates)

`sandbox` keeps **Sandbox Core** standalone without mandatory consoles. Unidirectional dependency boundaries are enforced by CI import-guard tests (`internal/archguard`) and [ADR 0059](docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md):

| Layer | Paths | Purpose |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `driver/`, `podruntime/`, `guestagent/`, `storage/`, `capabilities/`, `blocks/`, `instance/`, `internal/composable/`, `internal/egresscore/`, `internal/warmpool/`, `server/api/` | Standalone runtime, workspace storage, capability slots & Local `/instances` + `/composable/*` API |
| **Shared Foundation** | `config/`, `logger/`, `option/`, `profiles/`, `internal/secretfile/`, `internal/telemetry/` | Shared config, logging, low-cardinality metrics & runtime profiles (never imports Optional Addons) |
| **2. Enterprise Control Plane** | `provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`, `internal/workloadpki/`, `internal/secretref/`, `internal/breakglass/` | Contract-locked multi-tenant roles (`provider serve`, `product serve`, `gateway serve`, `guest serve`) |
| **3. Optional Addons** | `productweb/`, `internal/fleet/`, `server/fleet/` ([Fleet Console Guide](docs/fleet-console.md)) | Opt-in, default-off `shadcn/ui` Zinc Neutral consoles (Product BFF, Solo Fleet & Enterprise Hub/Spoke federation) |
| **4. Verification & Gates** | `contract/`, `product-contract/`, `compatibility/`, `internal/archguard/`, `internal/contractlock/`, `internal/conformance/`, `productphase*gate/`, `benchmarks/`, `e2e/` | Locked contracts, conformance runners, import-guard tests & reproducible benchmarks |

- **Zero-Console Default**: `sandbox serve` defaults to `fleet.enabled = false` with zero Fleet listeners, routes, or goroutines.
- **Compile-Time Stripping**: Build pure Core without any Fleet packages or embedded UI assets via `go build -tags nofleet .`.
- **Optional Fleet Modes**: Enable Solo Fleet (`fleet.enabled = true`, optional Ops/Frame/Live-RFB/Playback) or deploy multi-cluster Enterprise Hub + Spoke federation with HA Redis sessions (`sandbox fleet serve` / `sandbox fleet peer`).

### Live Preview: Optional Fleet Console

<p align="center">
  <img src="docs/assets/demos/fleet-console-live.png" alt="Optional Read-Only Sanitized Sandbox Fleet Console" width="96%" />
</p>

Disabled by default (`fleet.enabled = true` to enable). Run `./examples/fleet-console/run-solo-fleet-demo.sh` to preview this zero-CDN, `shadcn/ui` `sidebar-08` console locally (EN/ZH + System/Light/Dark themes), or strip it with `go build -tags nofleet .`. See [Fleet Console Guide](docs/fleet-console.md).

---

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `cmd/` | CLI entrypoints, role servers, and verification tools |
| `contract/`, `compatibility/` | Locked Provider Contract spec, schemas, fixtures, and conformance suite |
| `product-contract/` | Locked Product Contract spec, schemas, and fixtures |
| `provider/`, `providerapi/` | Provider domain, admission, lifecycle, network, browser, and desktop implementations |
| `product/`, `productapi/`, `productweb/` | Product control plane, HTTP API, web BFF, and PostgreSQL/S3 adapters |
| `gateway/` | Streaming gateway, CDP fencing, capacity, and revocation |
| `guestagent/` | Guest agent protocol, file operations, and development handlers |
| `roleprocess/` | Process composition for Product, Provider, Gateway, and Guest roles |
| `driver/` | Runtime drivers (`docker/`, `kubernetes/`, `applecontainer/`, `fake/`) |
| `internal/` | Security, TLS/PKI, egress, backup, telemetry, rollout, and supply-chain packages |
| `deploy/kubernetes/` | Kubernetes `development/`, `production/`, and `enterprise/` manifests |
| `profiles/` | Runtime container image contexts (`coding`, `coding-shell`, `coding-dev`, `coding-data`, `browser`, `desktop`, `vscode`, `jupyter`, `full`, `podruntime`) |
| `examples/` | Interactive Live Workbench, 4-profile Docker demos, `composable/` scripts, MCP config, and quickstarts ([Demo Guide](examples/demo/README.md)) |
| `benchmarks/` | Reproducible 6-dimension infrastructure benchmark suite ([Benchmarks](docs/benchmarks.md)) |
| `sdk/` | Zero-dependency Python (`sdk/python/`, including `sandbox.deerflow`) and TypeScript (`sdk/typescript/`, including `SandboxViewer`) SDKs |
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

`sandbox` focuses on unified control-plane governance across Terminal, Browser, Desktop, Files, and Development—emphasizing human takeover, mid-session permission revocation, and fault-safe resource cleanup. Its boundaries were shaped in comparison with adjacent open-source projects:

- **[Neko](https://github.com/m1k1o/neko)** — WebRTC browser and Linux desktop streaming with multi-user collaboration and member authentication.
- **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** — Unified browser, shell, file, and development sandbox environment with cloud deployment guidance.
- **[Microsoft NVX](https://github.com/microsoft/nvx)** — OpenVMM hardware-isolated microVM execution layer and sandbox lifecycle service (informing our boundary between container hardening and hardware-virtualized hostile-workload isolation).

See [Architecture](docs/architecture.md#referenced-projects--positioning) for the layer comparison.

**Derived upstream configuration**:

- **[Microsoft Playwright](https://github.com/microsoft/playwright)** — `profiles/browser/image/chromium-seccomp.json` is derived from Playwright's Chromium Docker seccomp profile under Apache-2.0 (see `profiles/browser/image/NOTICE.chromium-seccomp` and `profiles/browser/image/LICENSE.chromium-seccomp`).

---

## Security, Contributing & License

- **Security Policy**: Report vulnerabilities privately per [SECURITY.md](SECURITY.md). See [docs/security.md](docs/security.md) for the zero-trust threat model and L1–L4 verification matrix.
- **Contributing**: Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
- **License**: Released under the [MIT License](LICENSE).

# Architecture

[简体中文](architecture.zh-CN.md)

This document explains how `sandbox` separates its API surfaces, what each CLI binary actually wires today, how capability slots compose around a workspace, and how unidirectional package boundaries protect Sandbox Core.

## System Boundaries

`sandbox` strictly separates three API surfaces with inward-pointing dependencies:

1. **Provider Surface (`providerapi/`, `provider/`)**
   - Implements the repository-owned, contract-locked Provider API (`contract/`).
   - Owns provider-local execution, container lifecycle, sandbox network isolation, exec/terminal/artifact execution, and provider-local evidence.
   - Never owns caller business truth, desired state, end-user auth, or aggregate caller ledgers.
   - Wire DTOs never reuse local `/instances` or Docker engine structs.
2. **Product Surface (`productapi/`, `productweb/`, `product/`)**
   - Implements the multi-tenant workspace control plane against `product-contract/` (workspaces, sandboxes, sessions, grants, files, transfers, development, and recordings).
   - Persists control-plane state in PostgreSQL (`product/adapter/postgres`) and object payloads in S3-compatible storage (`product/adapter/blob/s3`).
   - Composes Provider and Gateway roles across explicit adapter boundaries.
3. **Local Management & Composable Surface (`server/`, `instance/`, `internal/composable/`, `driver/`)**
   - Exposes standalone `/instances` and declarative `/composable/*` APIs via `sandbox serve`.
   - Real container slots run on Docker or macOS Apple Container (non-Docker/non-container dev drivers fall back to the in-memory slot allocator); the UDS Web IDE Gateway is restricted to native Linux local Docker.
   - Stays fully decoupled from locked Provider and Product wire contracts.

### Current Surface Wiring & Runtime Boundaries

To avoid confusing interface specs or standalone driver packages with end-to-end production assembly, here is what each CLI role wires today:

| Role | Wired Driver(s) | Scope |
| :--- | :--- | :--- |
| **`sandbox serve`** | `driver/docker` (plus optional OCI runtime: `runsc`, `kata*`, `sysbox-runc`), `driver/applecontainer` (macOS dev), `driver/fake` | Local `/instances` and `/composable/*` |
| **`sandbox composable serve`** | `driver/kubernetes` (`verify_runtime_classes=true`) + PostgreSQL | Production HA multi-replica Composable control plane ([ADR 0066](adr/0066-composable-hot-mount-evolution.md)) |
| **`sandbox provider serve`** | `provider/lifecycle/driver/docker` | Contract-locked `contract/` execution (`coding`, `browser`, `desktop`) |
| **`sandbox product serve`** | Composes Provider, Gateway, PostgreSQL, and S3-compatible blob store | Multi-tenant `product-contract/` control plane & Web BFF |
| **`sandbox fleet serve` / `fleet peer`** | `driver/kubernetes` (`RuntimePod` + live `RuntimeClass` verification) and Solo local source | Optional Enterprise observability & Break-Glass ops ([ADR 0064](adr/0064-enterprise-production-fleet-console.md), [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)) |

> **Fail-Closed Composition Boundaries**
>
> - **`sandbox serve` in `application.mode = "production"`**:
>   - Permits compliant `@sha256:`-pinned Docker `/instances` setups.
>   - Rejects fail-closed `fake` and `apple_container` (ADR 0047) drivers, `/composable/*`, UDS Web Gateway, Local Live, Solo Fleet, and leftover local composable state or containers.
> - **`sandbox provider serve`**: Runs exclusively in production mode and requires mTLS plus signed JWS admission.
> - **`sandbox product serve`**: `product-contract/` is an interface spec, not a blanket availability claim.
>   - Uncomposed `development` or `recording` capabilities fail closed at startup; `files` requires V3 Guest Hub + object storage.
>   - The public HTTP/TLS listener applies a shared in-process connection cap (`256` default across `/api/`, Web BFF, `/livez`, and `/readyz`), while `PrivateGuestServer` stays on a physically separate bounded mTLS socket.
> - **Kubernetes driver scope**: `driver/kubernetes/` is wired into `sandbox composable serve` and Enterprise Fleet/Peer roles today, not yet into generic `sandbox serve`, Provider, or Product scheduling.

![Sandbox System Architecture](assets/architecture.svg)

### Composable Workspace & Warm Pool Lifecycle

![Composable Workspace & Warm Pool Lifecycle](assets/workspace-lifecycle.svg)

---

## Unified Composable Capability Layer

Capabilities compose around a shared Workspace using a lightweight coding baseline plus peer on-demand slots:

- **`coding` Baselines (`profiles/coding/`, `profiles/coding-shell/`, `profiles/coding-dev/`, `profiles/coding-data/`)**
  - Start from `13 MiB` `alpine:3.24` (`coding`), locked `65532:65532` (`coding-shell`), Alpine CLI (`coding-dev`), or Debian Bookworm `glibc` Python/data (`coding-data`).
  - Provide bounded exec, interactive PTY streaming, artifact transfer with optional malware scanning, and configurable `projected_mount_path` (default `/mnt/projected`) over a read-only rootfs.
- **`browser` (`profiles/browser/`, `provider/browser/`, `gateway/cdpfence/`)**
  - Chromium runtime behind an egress gateway and CDP fencing proxy, backed by Redis/Valkey capacity & revocation stores and a least-privilege PostgreSQL action-history witness.
- **`desktop` (`profiles/desktop/`, `provider/desktop/`, `internal/desktopbroker/`)**
  - Isolated Xvfb/Openbox/FFmpeg desktop sandbox with brokered WebRTC/RFB handoff and optional encrypted session recording.
- **`vscode`, `jupyter`, and Custom Capabilities (`profiles/vscode/`, `profiles/jupyter/`, `internal/composable/`)**
  - Disabled by default (`0` idle footprint) and attached on demand in Local `sandbox serve` behind an origin-isolated Linux UDS Web Gateway with instant mid-session HTTP/WebSocket revocation. See [Composable Capabilities Guide](composable-capabilities.md).
- **Optional `full` Composite Image (`profiles/full/`)**
  - Bundles Python 3, Node.js, Chromium, and Xvfb/Openbox (deliberately omitting heavy VS Code Server and Jupyter) with non-root execution and custom seccomp for single-host deployments.

> **Contract Surface Boundary**: `coding`, `browser`, and `desktop` span both contract-locked Provider/Product roles (`contract/`, `product-contract/`) and Local workflows.
> Declarative `/composable/*` orchestration and UDS Web Gateway belong to Local `sandbox serve` (and Kubernetes HA via `sandbox composable serve`).

---

## Package Structure & Layered Core / Addon Boundaries

`sandbox` preserves stable package paths while enforcing four unidirectional architectural layers through automated CI import-guard tests (`internal/archguard/import_guard_test.go`, [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)):

![Sandbox Fleet Console and Core/Addons Layered Architecture](assets/fleet-architecture.svg)

| Layer | Responsibility | Unidirectional Guard |
| :--- | :--- | :--- |
| **1. Sandbox Core** | Runtime drivers, workspace storage, quotas/hibernation/erasure, capability slots, and Local `/instances` + `/composable/*` API | **Never** imports Optional Addons |
| **Shared Foundation** | Cross-cutting config, logging, durable WAL metering, telemetry, and runtime profiles | **Never** imports Optional Addons |
| **2. Enterprise Control Plane** | Contract-locked Provider/Product control planes, streaming gateway, process wiring, and Phase-6 security/ops libraries | Isolated from `instance/`, `driver/`, `internal/composable/`, and Fleet |
| **3. Optional Addons** | Default-off browser BFFs and [Fleet Console](fleet-console.md) (Solo HTTP + Enterprise HTTPS, Break-Glass, audit ledger, `/metrics`) | Opt-in only; Fleet UI strippable via `-tags nofleet` |
| **4. Verification & Gates** | Locked OpenAPI/JSON schemas, conformance runners, import-guard tests, qualification gates, and benchmarks | Verification only |
| **Entrypoints** | CLI parsing, fail-closed startup prechecks, Kubernetes driver/source wiring, and build-tag conditional Fleet assembly | Top-level composition (`cmd/`) |

**Package Mapping by Layer:**
- **1. Sandbox Core**: `blocks/`, `capabilities/`, `driver/` (`docker/`, `kubernetes/`, `applecontainer/`, `fake/`), `podruntime/`, `guestagent/`, `storage/`, `instance/`, `internal/composable/`, `internal/quota/`, `internal/hibernation/`, `internal/erasure/`, `internal/egress*`, `internal/netpolicy/`, `internal/warmpool/`, `internal/recordingwebm/`, `server/`, `server/api/`.
- **Shared Foundation**: `config/`, `logger/`, `option/`, `profiles/`, `internal/secretfile/`, `internal/telemetry/`.
- **2. Enterprise Control Plane**: `provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`, `internal/workloadpki/`, `internal/workloadtlsagent/`, `internal/secretref/`, `internal/breakglass/`, `internal/artifactverify/`, `internal/backup/`, `internal/rollout/`.
- **3. Optional Addons**: `productweb/`, `internal/fleet/` (`solosource/`, `solocontrol/`, `k8ssource/`), `server/fleet/`.
- **4. Verification & Gates**: `contract/`, `product-contract/`, `compatibility/`, `internal/archguard/`, `internal/contractlock/`, `internal/conformance/`, `productphase3gate/`–`productphase6gate/`, `qualification/`, `benchmarks/`, `e2e/`.

- **Zero-Addon Core Builds**: All Fleet UI assets live exclusively under `server/fleet/` and are stripped completely at compile time via `go build -tags nofleet .`.
- **Automated Enforcement**: CI import-guard tests fail the build if Sandbox Core or Shared Foundation ever imports `productweb/`, `internal/fleet/`, or `server/fleet/`.

---

## Key Architectural Invariants

- **Fail-Closed Startup**: Uncomposed production capabilities, unsafe defaults, missing TLS/auth material, or invalid artifact verification refuse startup rather than silently degrading.
- **No Sensitive Leakage**: Stable APIs never expose backend container IDs, host paths, raw internal endpoints, daemon diagnostics, or secret material.
- **Context Discipline**: Every external I/O operation (Docker, PostgreSQL, Valkey, S3, HTTP, gRPC, Unix sockets) honors `context.Context` deadlines and cancellation.
- **Focused Optional Capabilities**: Drivers implement small optional interfaces rather than stubbing unsupported features.
- **Explicit Production Composition Status**:
  - Requested capabilities with incomplete production wiring (such as `development`, `recording`, or `files` without V3 Guest Hub + object storage in `product serve`) fail closed **at startup**.
  - Once running, optional or degraded backing dependencies return explicit `unavailable` / `503` responses and never fail open.

---

## Referenced Projects & Positioning

`sandbox` targets teams delivering AI agent capabilities to end users where humans can take over anytime, permissions stay revocable mid-session, and faults leave no silent side effects or orphaned resources across Terminal, Browser, Desktop, Files, and Development.

The projects below operate at adjacent layers and informed these design boundaries:

| Project | Layer & Strengths | Architectural Implication |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC browser/desktop streaming, multi-user collaboration, and member auth | Streaming alone is not enough; control-plane governance must unify handoff, fencing, and revocation. |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | All-in-one browser, shell, files, IDEs, and SDKs with cloud guides | Tool breadth does not define production posture; quick-start convenience must stay isolated from production roles. |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | OpenVMM microVM execution and lifecycle service (`aci_edge_sandboxes`) | Hardware isolation is a distinct layer; container hardening must never be equated with microVM hostile-workload isolation. |
| **OS Process Sandboxes** *(Seatbelt / Bubblewrap / Landlock)* | In-place host confinement (Seatbelt, `bubblewrap`/Landlock+seccomp, Windows Restricted Token/MXC), ~0 ms startup | Host permission narrowing lacks reproducible images, cgroup quotas, atomic snapshots, multi-tenancy, and browser/desktop/IDE isolation. |

> **Why container/VM isolation matters for IDE & MCP security**:
> Host-level wrappers still execute inside the host filesystem and IDE context (where malicious `node_modules` can poison host IDEs).
> `sandbox` confines compute, browser/desktop, and Web IDEs inside container/VM boundaries, and can also isolate third-party MCP servers in dedicated capability slots.

### Upstream Attributions

- **[Microsoft Playwright](https://github.com/microsoft/playwright)**: `profiles/browser/image/chromium-seccomp.json` is derived from Playwright's Chromium Docker seccomp profile under Apache-2.0 (see `profiles/browser/image/NOTICE.chromium-seccomp`).
- **Runtime Foundations**: Built on **chromedp/headless-shell**, **Alpine Linux**, **Debian Bookworm**, **Xvfb/Openbox/FFmpeg**, **ClamAV**, **PostgreSQL**, **Valkey**, **HashiCorp Vault**, and **CoreDNS**.

For detailed design rationale, see the Architecture Decision Records in [`docs/adr/`](adr/).

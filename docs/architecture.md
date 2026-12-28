# Architecture

[简体中文](architecture.zh-CN.md)

## System Boundaries

`sandbox` strictly separates three surfaces with inward-pointing dependencies:

1. **Provider Surface (`providerapi/`, `provider/`)**
   - Implements the repository-owned, contract-locked Provider API (`contract/`).
   - Owns provider-local execution, container lifecycle, sandbox network isolation, exec/terminal/artifact execution, and provider-local evidence.
   - Does **not** own caller business truth, desired state, end-user authentication, or aggregate caller ledgers.
   - Wire DTOs never reuse local `/instances` or Docker engine structs.
2. **Product Surface (`productapi/`, `productweb/`, `product/`)**
   - Defines and implements the multi-tenant workspace control plane against `product-contract/` (contract domains cover workspaces, sandboxes, sessions, grants, files, transfers, development, and recordings; `cmd/product_storage.go` refuses startup fail-closed if uncomposed capabilities such as `development` or `recording` are requested, and `files` requires V3 Guest Hub + object storage).
   - Persists state in PostgreSQL (`product/adapter/postgres`) and object payloads in S3-compatible storage (`product/adapter/blob/s3`).
   - Composes Provider and Gateway roles through clean adapter boundaries.
3. **Local Management & Composable Surface (`server/`, `instance/`, `internal/composable/`, `driver/`)**
   - Exposes the standalone `/instances` HTTP API (Docker and in-memory fake drivers) and the declarative `/composable/*` capability surface (`sandbox serve`, real container slots backed by Docker, and UDS Web Gateway restricted to native Linux local Docker; non-Docker local drivers use the in-memory slot allocator).
   - Remains completely decoupled from the locked Provider and Product wire contracts; Local Composable / UDS Web Gateway stays fail-closed in `application.mode = "production"` (`cmd/composable.go` also rejects startup if leftover persisted local composable state or containers are detected).

### Current Surface Wiring & Runtime Boundaries

To avoid confusing interface contracts or standalone driver packages with end-to-end production assembly, the table below summarizes what is wired in each binary role today:

| Surface / Role | Wired Runtime Driver(s) | Key Composition & Fail-Closed Boundaries |
| :--- | :--- | :--- |
| **`sandbox serve` (Local / Standalone)** | `driver/docker` (optional explicit OCI runtime override: `runsc`, `kata*`, `sysbox-runc`) or `driver/fake` | In `application.mode = "production"`, compliant `@sha256:`-pinned Docker `/instances` setups are permitted, while `fake` driver, `/composable/*`, UDS Web Gateway, Local Live, Solo Fleet, and leftover local composable state/containers are rejected fail-closed (`cmd/serve.go`, `cmd/composable.go`). |
| **`sandbox provider serve`** | `provider/lifecycle/driver/docker` | Contract-locked `contract/` execution (`coding`, `browser`, `desktop`); requires `production` mode (`cmd/provider_serve.go`) and mTLS + signed JWS admission. |
| **`sandbox product serve`** | Composes Provider, Gateway, PostgreSQL, and S3-compatible blob store | `product-contract/` is an interface spec, not a blanket availability claim (`cmd/product_storage.go`): `development` and `recording` fail closed as uncomposed; `files` requires V3 Guest Hub + object storage. Public HTTP/TLS listener applies an in-process connection cap (`256` default) shared across `/api/`, Web BFF, and `/livez` / `/readyz`, while `PrivateGuestServer` stays on a physically separate bounded mTLS listener. |
| **`sandbox fleet serve` / `fleet peer`** | `driver/kubernetes` (`RuntimePod` + live `RuntimeClass` handler allowlist verification) and Solo local source | Optional Enterprise observability & break-glass operations (`ADR 0064` / `ADR 0065`). Note: `driver/kubernetes/` is wired into Enterprise Fleet / Peer roles today, not yet into generic `sandbox serve` / Provider / Product scheduling. |

![Sandbox System Architecture](assets/architecture.svg)

### Composable Workspace & Warm Pool Lifecycle

![Composable Workspace & Warm Pool Lifecycle](assets/workspace-lifecycle.svg)

---

## Unified Composable Capability Layer

Capabilities compose around a shared Workspace using a lightweight `coding` baseline plus peer on-demand slots:

- **`coding` Baseline (`profiles/coding-shell/`, `provider/exec/`, `provider/terminal/`, `provider/artifact/`)**
  - Containerized development workspace with bounded command execution, interactive PTY streaming, and artifact upload/download with optional malware scanning.
- **`browser` (`profiles/browser/`, `provider/browser/`, `gateway/cdpfence/`)**
  - Chromium runtime behind an egress gateway and CDP fencing proxy, backed by Redis/Valkey capacity & revocation stores and a least-privilege PostgreSQL action-history witness.
- **`desktop` (`profiles/desktop/`, `provider/desktop/`, `internal/desktopbroker/`)**
  - Isolated desktop sandbox with brokered session handoff and optional encrypted session recording.
- **`vscode`, `jupyter`, and Custom Capabilities (`profiles/vscode/`, `profiles/jupyter/`, `internal/composable/`)**
  - Disabled by default (`0` idle footprint) and attached on demand through the Local `sandbox serve` registry, served behind an origin-isolated Linux UDS Web Gateway with mid-session WebSocket/HTTP revocation ([Composable Capabilities Guide](composable-capabilities.md)).
- **Optional `full` Composite Image (`profiles/full/`)**
  - Bundles Python 3, Node.js, Chromium, and Xvfb/Openbox (deliberately omitting heavy VS Code Server and Jupyter) while keeping non-root execution and custom seccomp for lightweight single-host deployment.

> **Contract Surface Boundary**: `coding`, `browser`, and `desktop` are wired across both the contract-locked Provider/Product production roles (`contract/`, `product-contract/`) and Local single-host workflows. Declarative `/composable/*` slot orchestration and UDS Web Gateway capabilities belong exclusively to the Local `sandbox serve` surface.

---

## Package Structure & Layered Core / Addon Boundaries

`sandbox` preserves all existing package paths while enforcing four unidirectional architectural layers via automated CI import-guard tests (`internal/archguard/import_guard_test.go`, [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)):

![Sandbox Fleet Console and Core/Addons Layered Architecture](assets/fleet-architecture.svg)

| Architectural Layer | Packages | Responsibility & Unidirectional Guard |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `blocks/`, `capabilities/`, `driver/` (`docker/`, `kubernetes/`, `fake/`), `podruntime/`, `guestagent/`, `storage/`, `instance/`, `internal/composable/`, `internal/quota/`, `internal/hibernation/`, `internal/erasure/`, `internal/egresscore/`, `internal/egressgateway/`, `internal/egressrelay/`, `internal/netpolicy/`, `internal/warmpool/`, `internal/recordingwebm/`, `server`, `server/api/` | Standalone sandbox runtime, multi-backend Docker/Kubernetes `RuntimePod` execution, workspace storage, quotas/hibernation/verifiable erasure, capability orchestration, and Local `/instances` + `/composable/*` transport. **Never** imports `productweb/`, `internal/fleet/`, or `server/fleet/`. |
| **Shared Foundation** | `config/`, `logger/`, `option/`, `profiles/`, `internal/secretfile/`, `internal/telemetry/` | Cross-cutting config, logging, durable WAL metering & low-cardinality telemetry, and runtime profiles. **Never** imports Optional Addons. |
| **2. Enterprise Control Plane** | `provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`, `internal/workloadpki/`, `internal/workloadtlsagent/`, `internal/secretref/`, `internal/breakglass/`, `internal/artifactverify/`, `internal/backup/`, `internal/rollout/` | Contract-locked Provider/Product control planes, streaming gateway, process wiring, and Phase-6 security/ops libraries. Isolated from `instance/`, `driver/`, `internal/composable/`, and Fleet addons. |
| **3. Optional Addons** | `productweb/`, `internal/fleet/`, `internal/fleet/solosource/`, `internal/fleet/solocontrol/`, `internal/fleet/k8ssource/`, `server/fleet/` | Strictly optional, default-off browser BFFs and the [Fleet Console](fleet-console.md) (Solo loopback HTTP + Enterprise HTTPS `sandbox fleet serve`, opt-in Ops/Frame/Live/RFB/Playback, Dual-Approval Break-Glass, hash-chained audit ledger, and Prometheus `/metrics`). Fleet UI assets are embedded exclusively inside `server/fleet/` and stripped at compile time with `go build -tags nofleet .`. |
| **4. Verification, Contracts & Gates** | `contract/`, `product-contract/`, `compatibility/`, `internal/archguard/`, `internal/contractlock/`, `internal/conformance/`, `productphase3gate/`–`productphase6gate/`, `qualification/`, `benchmarks/`, `e2e/` | Locked OpenAPI/JSON schemas, conformance runners, import-guard tests, qualification gates, and benchmarks. |
| **Entrypoints & Composition** | `cmd/` (`cmd/fleet_enabled.go`, `cmd/fleet_disabled.go`, `cmd/fleet_enterprise.go`, `cmd/fleet_serve.go`, `cmd/k8s_driver.go`, `cmd/k8s_source.go`) | CLI parsing, fail-closed startup prechecks, Kubernetes driver/source wiring, and build-tag conditional Fleet assembly. |

---

## Key Architectural Invariants

- **Fail-Closed Startup**: Uncomposed production capabilities, unsafe defaults, missing TLS/auth material, or invalid artifact verification refuse startup rather than silently degrading.
- **No Sensitive Leakage**: Stable APIs never expose backend container IDs, host paths, raw internal endpoints, daemon diagnostics, or secret material.
- **Context Discipline**: Every external I/O operation (Docker, PostgreSQL, Valkey, S3, HTTP, gRPC/Unix sockets) honors `context.Context` cancellation and deadlines.
- **Optional Capabilities**: Drivers implement focused optional interfaces instead of stubbing unsupported features.
- **Production Composition Status**: Requested capabilities whose production dependency graph is not yet composed (for example `development`, `recording`, or `files` without V3 Guest Hub + object storage in `product serve`) are rejected fail-closed **at startup** (`cmd/product_storage.go`) rather than starting partially; once running, optional or degraded backing dependencies report explicit `unavailable` / `503` responses instead of failing open.

---

## Referenced Projects & Positioning

`sandbox` targets teams delivering Agent capabilities to end users where a human must be able to take over at any time, permissions must remain revocable mid-session, and faults must not leave hidden duplicate side effects or orphaned resources across Terminal, Browser, Desktop, Files, and Development.

The projects below operate at adjacent layers and informed these design boundaries:

| Project | Layer & Strengths | Architectural Implication |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC browser and Linux desktop streaming, multi-user collaboration, and built-in member authentication/permissions | Streaming and remote input alone are not sufficient differentiation; control-plane governance must unify session handoff, fencing, and revocation across all workload types |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | All-in-one integrated browser, shell, files, development tools, and SDKs with cloud TLS/auth deployment guidance | Tool breadth alone does not establish production operational boundaries; quick-start convenience must stay strictly separated from hardened production posture |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | OpenVMM hardware-isolated microVM execution and sandbox lifecycle service (`aci_edge_sandboxes`) | Hardware isolation infrastructure is a distinct layer from Product/Provider governance; container hardening must never be equated with microVM-grade hostile-workload isolation |
| **OS-Level Process Sandboxes (Seatbelt / Bubblewrap / Landlock)** | In-place host process-tree confinement via macOS Seatbelt, Linux `bubblewrap`/Landlock+seccomp, or Windows Restricted Token/MXC with ~0 ms startup and native host toolchains | Host permission narrowing does not provide reproducible environments, cgroup quotas, atomic workspace snapshots/rollback, multi-tenant isolation, browser/desktop isolation, or IDE containment (e.g., workspace `node_modules` poisoning host IDEs); `sandbox` isolates both compute and IDE inside container/VM boundaries and can also sandbox third-party MCP servers inside dedicated capability slots |

Additionally, the Browser seccomp policy (`profiles/browser/image/chromium-seccomp.json`) is derived from **[Microsoft Playwright](https://github.com/microsoft/playwright)** under Apache-2.0 (see `profiles/browser/image/NOTICE.chromium-seccomp`), and runtime profiles build upon upstream **chromedp/headless-shell**, **Alpine Linux**, **Xvfb/Openbox/FFmpeg**, **ClamAV**, **PostgreSQL**, **Valkey**, **HashiCorp Vault**, and **CoreDNS**.

For detailed design rationale, see the Architecture Decision Records in [`docs/adr/`](adr/).

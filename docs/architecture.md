# Architecture

[简体中文](architecture.zh-CN.md)

## System Boundaries

`sandbox-runtime` strictly separates three surfaces with inward-pointing dependencies:

1. **Provider Surface (`providerapi/`, `provider/`)**
   - Implements the repository-owned, contract-locked Provider API (`contract/`).
   - Owns provider-local execution, container lifecycle, sandbox network isolation, exec/terminal/artifact execution, and provider-local evidence.
   - Does **not** own caller business truth, desired state, end-user authentication, or aggregate caller ledgers.
   - Wire DTOs never reuse local `/instances` or Docker engine structs.
2. **Product Surface (`productapi/`, `productweb/`, `product/`)**
   - Implements the integrated workspace control plane (workspaces, sandboxes, sessions, grants, files, transfers, development, recordings).
   - Persists state in PostgreSQL (`product/adapter/postgres`) and object payloads in S3-compatible storage (`product/adapter/blob/s3`).
   - Composes Provider and Gateway roles through clean adapter boundaries.
3. **Local Management Surface (`server/`, `instance/`, `driver/`)**
   - Exposes the standalone `/instances` HTTP API (`sandbox-runtime serve`) for local single-host development using Docker or macOS Apple Container.
   - Remains completely decoupled from the Provider wire contract.

```mermaid
flowchart TB
    subgraph Clients["🌐 Clients & Agent Ecosystem"]
        direction LR
        WebUI["🖥️ Web Browser UI\n(productweb)"]:::client
        ExtCaller["🔗 External Platform Caller\n(Provider Caller)"]:::client
        MCP["🤖 MCP Server\n(cmd/mcp-server)"]:::client
        SDK["📦 Python / TS SDK\n(sdk/)"]:::client
    end

    subgraph ControlPlane["🧭 Three Decoupled Control Surfaces"]
        direction LR
        Product["🏛️ Product Surface\nproductapi / productweb / product\nWorkspaces · Grants · Files · Recordings"]:::surface
        Provider["📜 Provider Surface\nproviderapi / provider / contract\nContract-Locked Execution & Lifecycle"]:::surface
        LocalAPI["🛠️ Local Management API\nserver/api / instance\n/instances · /exec · /metrics · traceparent"]:::surface
    end

    subgraph Orchestration["⚡ Composable Orchestration & Streaming Gateway"]
        direction LR
        Composable["🧩 Composable Workspace Manager\ninternal/composable\nHot-Attach · Lazy-Attach"]:::core
        WarmPool["🔥 Warm Pool\ninternal/warmpool\nSingle-Use · Network-Isolated"]:::core
        Gateway["📡 Streaming Gateway\ngateway / cdpfence\nTerminal PTY · WebRTC BrowserLive & DesktopLive"]:::core
    end

    subgraph SecurityStorage["🔐 Security, Persistence & Observability"]
        direction LR
        Sec["🛡️ Internal Security\ninternaltls / workloadpki / secretref\negress / breakglass"]:::infra
        PG[("🐘 PostgreSQL 16\nState + Least-Privilege Witness")]:::infra
        Valkey[("⚡ Valkey / Redis 8\nCapacity · Real-Time Revocation")]:::infra
        ObjStore[("☁️ S3 / MinIO\nVault / KMS")]:::infra
        Obs["📊 Observability & Ops\ntelemetry / backup / rollout"]:::infra
    end

    subgraph Runtime["📦 Hardened Container Runtime · Docker / Apple Container"]
        direction LR
        Coding["💻 Coding Slot\nAlpine · Shell · Guest Agent"]:::runtime
        Browser["🌍 Browser Slot\nChromium CDP · Custom Seccomp · Egress Proxy"]:::runtime
        Desktop["🖼️ Desktop Slot\nXvfb · Openbox · FFmpeg · Broker"]:::runtime
        Full["🧰 Optional Full Slot\nprofiles/full"]:::runtime
        Vol[("💾 Shared Workspace Volume\n/mnt/user-data")]:::volume
    end

    WebUI --> Product
    ExtCaller --> Provider
    MCP --> LocalAPI
    SDK --> LocalAPI
    SDK --> Product

    Product --> Provider
    Product --> Gateway
    Product --> PG
    Product --> ObjStore
    Provider --> Composable
    Provider --> WarmPool
    Provider --> PG
    LocalAPI --> WarmPool

    Gateway --> Valkey
    Gateway --> PG
    Gateway --> Coding
    Gateway --> Browser
    Gateway --> Desktop

    ControlPlane -. mTLS / CRL / Scoped Secrets .-> Sec
    ControlPlane -. Metrics / W3C Trace .-> Obs

    Composable --> Coding
    Composable --> Browser
    Composable --> Desktop
    Composable --> Full
    WarmPool --> Coding
    WarmPool --> Browser
    WarmPool --> Desktop

    Coding --- Vol
    Browser --- Vol
    Desktop --- Vol
    Full --- Vol

    classDef client fill:#EEF2FF,stroke:#4F46E5,stroke-width:1.5px,color:#1E1B4B
    classDef surface fill:#E0F2FE,stroke:#0284C7,stroke-width:1.5px,color:#0C4A6E
    classDef core fill:#F3E8FF,stroke:#7C3AED,stroke-width:1.5px,color:#3B0764
    classDef infra fill:#FEF3C7,stroke:#D97706,stroke-width:1.5px,color:#78350F
    classDef runtime fill:#DCFCE7,stroke:#16A34A,stroke-width:1.5px,color:#14532D
    classDef volume fill:#CCFBF1,stroke:#0D9488,stroke-width:2px,color:#134E4A

    style Clients fill:#F8FAFF,stroke:#818CF8,stroke-width:1.5px,color:#312E81
    style ControlPlane fill:#F0F9FF,stroke:#38BDF8,stroke-width:1.5px,color:#075985
    style Orchestration fill:#FAF5FF,stroke:#A78BFA,stroke-width:1.5px,color:#5B21B6
    style SecurityStorage fill:#FFFBEB,stroke:#FBBF24,stroke-width:1.5px,color:#92400E
    style Runtime fill:#F0FDF4,stroke:#4ADE80,stroke-width:1.5px,color:#166534
```

### Composable Workspace & Warm Pool Lifecycle

```mermaid
sequenceDiagram
    participant Caller as Agent / Caller
    participant WS as Workspace Manager
    participant Pool as Warm Pool (network=none)
    participant Vol as Shared Volume (/mnt/user-data)

    Caller->>WS: CreateWorkspace (capabilities: [coding])
    WS->>Pool: Claim(coding, tenantBinding)
    Pool-->>WS: Pre-warmed Coding Slot (~100-300ms)
    WS->>Vol: Mount /mnt/user-data on Coding Slot

    Caller->>WS: Browser Action (lazyAttach=true)
    WS->>Pool: Claim(browser, tenantBinding)
    Pool-->>WS: Pre-warmed Browser Slot
    WS->>Vol: Mount same /mnt/user-data on Browser Slot
    Note over WS,Vol: Files downloaded in Browser are immediately readable by Coding

    Caller->>WS: DetachSlot(browser)
    WS->>Pool: Destroy(browserSlot)
    Note over Pool: Strictly single-use; RAM reclaimed, Coding stays alive

    Caller->>WS: DestroyWorkspace
    WS->>Pool: Destroy(codingSlot)
```

---

## Execution Profiles

- **Coding & Remote Shell (`profiles/coding-shell/`, `provider/coding/`, `provider/terminal/`, `provider/artifact/`)**
  - Containerized development workspace with bounded command execution, interactive PTY streaming, and artifact upload/download with optional malware scanning.
- **Browser Runtime (`profiles/browser/`, `provider/browser/`, `gateway/cdpfence/`)**
  - Chromium runtime behind an egress gateway and CDP fencing proxy, backed by Redis/Valkey capacity & revocation stores and a least-privilege PostgreSQL action-history witness.
- **Desktop Runtime (`profiles/desktop/`, `provider/desktop/`, `internal/desktopbroker/`)**
  - Isolated desktop sandbox with brokered session handoff and optional encrypted session recording.

---

## Package Structure

| Layer | Packages | Responsibility |
| :--- | :--- | :--- |
| Entrypoints & Composition | `cmd/`, `roleprocess/`, `config/` | CLI parsing, config loading, fail-closed startup validation, process wiring |
| Contracts & Conformance | `contract/`, `product-contract/`, `compatibility/`, `internal/contractlock/`, `internal/conformance/` | Locked OpenAPI/JSON schemas, semantic rules, fixtures, and conformance runners |
| Provider | `providerapi/`, `provider/` | Admission, capability discovery, async lifecycle, restricted networking, coding/browser/desktop execution |
| Product | `productapi/`, `productweb/`, `product/` | Workspace domain, HTTP API, web BFF, PostgreSQL/S3/guest/recording adapters |
| Gateway & Guest | `gateway/`, `guestagent/` | Streaming proxy, CDP fencing, shared capacity/revocation, in-sandbox file & development handlers |
| Runtime Drivers | `driver/docker/`, `driver/applecontainer/` | Container engine adapters with focused optional capability interfaces |
| Security & Infrastructure | `internal/workloadpki/`, `internal/workloadtlsagent/`, `internal/secretref/`, `internal/breakglass/`, `internal/artifactverify/` | Internal mTLS/PKI, CRL/witness guards, scoped secrets/KMS, break-glass, startup artifact verification |
| Operations Libraries | `internal/backup/`, `internal/telemetry/`, `internal/rollout/` | Backup/PITR verification, low-cardinality metrics/SLO/W3C trace continuity, rollout/canary/DR planning |

---

## Key Architectural Invariants

- **Fail-Closed Startup**: Uncomposed production capabilities, unsafe defaults, missing TLS/auth material, or invalid artifact verification refuse startup rather than silently degrading.
- **No Sensitive Leakage**: Stable APIs never expose backend container IDs, host paths, raw internal endpoints, daemon diagnostics, or secret material.
- **Context Discipline**: Every external I/O operation (Docker, PostgreSQL, Valkey, S3, HTTP, gRPC/Unix sockets) honors `context.Context` cancellation and deadlines.
- **Optional Capabilities**: Drivers implement focused optional interfaces instead of stubbing unsupported features.
- **Production Composition Status**: In `product serve`, `provider serve`, and `gateway serve`, capabilities that are not fully wired for a given deployment profile fail closed with explicit `unavailable` / `503` responses until their full production dependency graph is configured.

---

## Referenced Projects & Positioning

`sandbox-runtime` targets teams delivering Agent capabilities to end users where a human must be able to take over at any time, permissions must remain revocable mid-session, and faults must not leave hidden duplicate side effects or orphaned resources across Terminal, Browser, Desktop, Files, and Development.

The projects below operate at adjacent layers and informed these design boundaries:

| Project | Layer & Strengths | Architectural Implication |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC browser and Linux desktop streaming, multi-user collaboration, and built-in member authentication/permissions | Streaming and remote input alone are not sufficient differentiation; control-plane governance must unify session handoff, fencing, and revocation across all workload types |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | All-in-one integrated browser, shell, files, development tools, and SDKs with cloud TLS/auth deployment guidance | Tool breadth alone does not establish production operational boundaries; quick-start convenience must stay strictly separated from hardened production posture |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | OpenVMM hardware-isolated microVM execution and sandbox lifecycle service (`aci_edge_sandboxes`) | Hardware isolation infrastructure is a distinct layer from Product/Provider governance; container hardening must never be equated with microVM-grade hostile-workload isolation |

Additionally, the Browser seccomp policy (`profiles/browser/image/chromium-seccomp.json`) is derived from **[Microsoft Playwright](https://github.com/microsoft/playwright)** under Apache-2.0 (see `profiles/browser/image/NOTICE.chromium-seccomp`), and runtime profiles build upon upstream **chromedp/headless-shell**, **Alpine Linux**, **Xvfb/Openbox/FFmpeg**, **ClamAV**, **PostgreSQL**, **Valkey**, **HashiCorp Vault**, and **CoreDNS**.

For detailed design rationale, see the Architecture Decision Records in [`docs/adr/`](adr/).

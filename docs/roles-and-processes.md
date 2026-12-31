# Roles & Processes

[简体中文](roles-and-processes.zh-CN.md)

`sandbox` splits processes into three groups: the main `sandbox` CLI for application roles, dedicated operational daemons under `cmd/`, and contract/posture verifiers.
Use this reference to see which binary owns each responsibility in local and production topologies.

## Primary Application Roles (`sandbox`)

| Command | Purpose |
| :--- | :--- |
| `sandbox quickstart` | Scaffolds a ready-to-run local config with auto-detected runtime (`docker` / `apple_container`), OS-aware storage, and hashed Bearer auth (`coding`, `coding-dev`, `coding-data`, `full`). |
| `sandbox init` | Generates mode-`0600` configs, `.env`, and mode-`0700` secret directories for `dev`, `compose`, `compact-prod`, or 4-role `prod-coding` profiles. |
| `sandbox doctor` | Runs role-aware preflight diagnostics and `--strict` launch gating across application and migration configs. |
| `sandbox serve` | Local single-host `/instances` and declarative `/composable/*` API (including `/instances/:id/exec`, UDS Web Gateway, and `/metrics`). |
| `sandbox composable serve` | Multi-replica production HA Composable control plane on Kubernetes (`verify_runtime_classes=true`) + PostgreSQL ([ADR 0066](adr/0066-composable-hot-mount-evolution.md)). |
| `sandbox capability` | Authors, lists, and validates `sandbox.capability/v1` plugin manifests (`init`, `list`, `validate`). |
| `sandbox product serve` | Multi-tenant Product API and Web BFF server (workspaces, sandboxes, grants, and composed capabilities). |
| `sandbox product migrate` | Applies versioned PostgreSQL schema migrations for the Product store. |
| `sandbox provider serve` | Contract-locked Provider execution server (`coding`, `browser`, or `desktop` profile). |
| `sandbox provider migrate` | Applies versioned PostgreSQL schema migrations for the Provider store. |
| `sandbox gateway serve` | Streaming gateway for terminal, browser, and desktop sessions with fencing and mid-session revocation. |
| `sandbox guest serve` | In-sandbox guest agent providing `O_NOFOLLOW`-confined file operations and development handlers. |
| `sandbox fleet serve` | Standalone Enterprise production HTTPS Fleet Console and low-cardinality `/metrics` server ([ADR 0064](adr/0064-enterprise-production-fleet-console.md), [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)). |
| `sandbox fleet peer` | Regional Spoke mTLS Peer exposing sanitized cluster inventory and Ed25519-delegated remote control to a Fleet Hub ([ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)). |

> **What `sandbox doctor` checks**
>
> - **Supported roles**: `serve`, `product_serve`, `product_migrate`, `provider_serve`, and `provider_migrate`.
> - **Preflight coverage**: Shared startup preconditions, per-role `workload-material-agent` socket layouts, static artifact-scanner executable admission (rejecting no-ops like `true`), Provider SDK Docker daemon/image architecture probing, and `--strict` launch gating.

---

## Dedicated Operational Daemons (`cmd/`)

| Binary | Responsibility |
| :--- | :--- |
| `mcp-server` | JSON-RPC 2.0 **MCP Server** (`stdio` and `streamable-http`) exposing `/instances`, `sandbox_exec`, native `/files`, and dynamically discovered `/composable/*` tools. |
| `certificate-controller` | Issues and rotates internal workload TLS certificates and CRLs. |
| `workload-credential-controller` | Manages scoped workload credential issuance and revocation. |
| `workload-tls-agent` | Local sidecar/daemon serving workload mTLS identities over Unix sockets with clean quiesce shutdown. |
| `workload-material-agent` | Serves scoped secret material to authorized local roles. |
| `egress-policy-state-authority` | Manages, serves, and reloads (`SIGUSR1`) egress policy state. |
| `egress-policy-broker` | Mediates egress policy checks for sandboxed workloads. |
| `browser-action-ingress` | Authenticated ingress front-end for browser automation actions with witness and revocation guards. |
| `browser-executor-backend` | Isolated backend process executing browser runtime actions. |
| `desktop-executor-backend` | Isolated backend process executing desktop runtime actions. |
| `break-glass-controller` / `break-glass-operator` | Controlled emergency Break-Glass authorization controller and operator CLI. |
| `ingress-relay` / `fd-loader` / `terminal-cleanup` | Operational helpers for ingress relay, file-descriptor handoff, and terminal session cleanup. |

---

## Verification & Conformance CLIs (`cmd/`)

| Binary | Purpose |
| :--- | :--- |
| `verify-contract` | Verifies the locked Provider Contract tree, manifest, and schemas (`compatibility/sandbox/contract.lock.json`). |
| `verify-product-contract` | Verifies the locked Product Contract manifest and resources (`product-contract/compatibility/contract.lock.json`). |
| `verify-posture` | Verifies plugin manifests and Kubernetes security policies (Kyverno, Tetragon, default-deny NetworkPolicy) against OWASP Agentic Top 10 posture checks. |
| `run-conformance` | Executes the Provider Contract conformance suite against the local implementation. |
| `run-remote-conformance` | Executes the remote Provider Contract conformance suite against a live endpoint. |

# Roles & Processes

[简体中文](roles-and-processes.zh-CN.md)

## Primary Application Roles (`sandbox-runtime`)

| Command | Purpose |
| :--- | :--- |
| `sandbox-runtime serve` | Local standalone `/instances` management API for Docker or Apple Container development. |
| `sandbox-runtime product serve` | Product API and Web BFF server (workspaces, sandboxes, grants, and composed capabilities). |
| `sandbox-runtime product migrate` | Applies versioned PostgreSQL schema migrations for the Product store. |
| `sandbox-runtime provider serve` | Contract-locked Provider execution server (Coding, Browser, or Desktop profile). |
| `sandbox-runtime gateway serve` | Streaming gateway for terminal, browser, and desktop sessions with fencing and revocation. |
| `sandbox-runtime guest serve` | In-sandbox guest agent providing confined file operations (`O_NOFOLLOW`) and development handlers. |

---

## Dedicated Operational Daemons (`cmd/`)

| Binary | Responsibility |
| :--- | :--- |
| `certificate-controller` | Issues and rotates internal workload TLS certificates and CRLs. |
| `workload-credential-controller` | Manages scoped workload credential issuance and revocation. |
| `workload-tls-agent` | Local sidecar/daemon serving workload mTLS identities over Unix sockets with clean quiesce shutdown. |
| `workload-material-agent` | Serves scoped secret material to authorized local roles. |
| `egress-policy-state-authority` | Manages, serves, and reloads (`SIGUSR1`) egress policy state. |
| `egress-policy-broker` | Mediates egress policy checks for sandboxed workloads. |
| `browser-action-ingress` | Authenticated ingress front-end for browser automation actions with witness/revocation guards. |
| `browser-executor-backend` | Isolated backend process executing browser runtime actions. |
| `desktop-executor-backend` | Isolated backend process executing desktop runtime actions. |
| `break-glass-controller` / `break-glass-operator` | Controlled emergency break-glass authorization and operator CLI. |
| `ingress-relay` / `fd-loader` / `terminal-cleanup` | Operational helpers for ingress relay, file-descriptor handoff, and terminal session cleanup. |

---

## Verification & Conformance CLIs (`cmd/`)

| Binary | Purpose |
| :--- | :--- |
| `verify-contract` | Verifies the locked Provider Contract tree, manifest, and schemas (`compatibility/sandbox-runtime/contract.lock.json`). |
| `verify-product-contract` | Verifies the locked Product Contract manifest and resources (`product-contract/compatibility/contract.lock.json`). |
| `run-conformance` | Executes the Provider Contract conformance suite against the local implementation. |
| `run-remote-conformance` | Executes the remote Provider Contract conformance suite against a live endpoint. |

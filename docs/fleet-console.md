# Sandbox Fleet Console (Optional Infrastructure Operational Addon)

[简体中文](fleet-console.zh-CN.md)

The **Sandbox Fleet Console** (`internal/fleet/`, `server/fleet/`) is a **strictly optional, default-off, pure-infrastructure** UI and API addon for observing and governing sandbox fleets. Core `sandbox serve` users never need to configure, run, or compile it. Operators can scale it from a read-only local dev view to an Enterprise multi-cluster HA hub with cryptographic Break-Glass controls.

Defined in [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md), [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md), [ADR 0064](adr/0064-enterprise-production-fleet-console.md), and [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md).

**On this page:**
- [Core Independence & Compile-Time Stripping](#core-independence--compile-time-stripping)
- [Architecture & Pure Infrastructure Scope](#architecture--pure-infrastructure-scope)
- [Security Boundaries & Authentication Model](#security-boundaries--authentication-model)
- [Enabling Fleet Console in Solo Development Mode](#enabling-fleet-console-in-solo-development-mode)
- [Read-Only Baseline API Reference (Phase 1)](#read-only-baseline-api-reference-phase-1)
- [Optional Modular Capabilities (Phase 2 — All Default `false`, ADR 0060)](#optional-modular-capabilities-phase-2--all-default-false-adr-0060)
- [Enterprise Production Mode (`sandbox fleet serve`, ADR 0064)](#enterprise-production-mode-sandbox-fleet-serve-adr-0064)
- [Distributed Multi-Cluster Federation & HA Hub (`ADR 0065`)](#distributed-multi-cluster-federation--ha-hub-adr-0065)

---

## Core Independence & Compile-Time Stripping

- **Sandbox Core stays independent**: Developers who only want `sandbox serve` or Go runtime packages never need to configure, run, or link Fleet Console.
- **Zero runtime overhead when disabled (`fleet.enabled = false` by default)**: Zero HTTP listeners, routes, projection state, background goroutines, or Fleet auth fields.
- **Compile-time stripping (`-tags nofleet`)**: Build a binary with zero Fleet Go packages and zero embedded Fleet static UI assets (`productweb/` remains part of the Enterprise Product role):

```bash
go build -tags nofleet -o sandbox .
```

A `-tags nofleet` binary starts normally when `fleet.enabled = false`, and fails closed at startup if `fleet.enabled = true`.

![Sandbox Fleet Console — Optional Read-Only Sanitized Solo View](assets/demos/fleet-console-live.png)

*Live capture from `./examples/fleet-console/run-solo-fleet-demo.sh`: `shadcn/ui` `sidebar-08` inset navigation with collapsible filters, live English/Chinese switching, System/Light/Dark theme toggle, KPI cards, privacy-safe `ws_*` / `tenant-*` workspace table, and sanitized slot detail drawer (zero CDN requests, zero browser storage, zero tenant content, zero lifecycle write controls).*

---

## Architecture & Pure Infrastructure Scope

![Sandbox Fleet Console Optional Addon & Security Boundary](assets/fleet-architecture.svg)

### What Baseline Read-Only Mode Observes

When `fleet.enabled = true` and all `[fleet.capabilities.*]` toggles remain `false`, Fleet Console exposes **generic infrastructure metadata only**:

- **Runtime & isolation posture**: Engine kind (`docker`, `kubernetes`, `apple_container`, `fake`), honest isolation profile (`standard`, `hardened`, `microvm`, `unknown`), sanitized semantic versions, and closed feature flags.
- **Workspaces, standalone `/instances`, storage & projected mounts**: Operational state, health, storage/cloud-sync backend (`docker_volume`, `posix`, `s3`, `pvc`, `ephemeral`), projected mount (`/mnt/projected`) posture (`disabled`, `ro`, `rw`), and closed-enum egress decision counts (never raw hosts, SNIs, or IPs).
- **Capability slots & provenance**: Slot distribution plus provenance (`builtin` vs external `sandbox.capability/v1` `plugin`/`block`/`config`, version, adapter, workspace mount mode, short spec digest).
- **Live telemetry, leases, exec jobs & file-security counters**:
  - CPU %, memory used/limit, PIDs used/limit, uptime, idle duration/TTL, and warm-hit/pinned/active-stream flags.
  - Active `ControlLease` status (HMAC-redacted `holder-<16-hex>`, fence, TTL).
  - Recent sanitized async exec jobs (`job_<24-hex>`, state, exit code, output bytes, duration — zero command or output text).
  - File-security block counters (`symlink_blocked`, `path_traversal_blocked`, `permission_denied`, `size_limit_blocked`, `archive_rejected`).
- **Capacity, catalog & projection health**: Capability catalog & `SIGHUP` reload revision, Warm Pool watermarks, quota utilization, snapshot totals, hibernation/erasure posture, quarantined slot counts, and projection metadata (`as_of`, `revision`, `freshness`, `completeness`, `coverage`).

### Strictly Excluded by Architecture

- **No business domain logic**: Zero business tasks/threads, user/org directories, billing/pricing rules, or consumer-specific platform adapters.
- **No unsolicited tenant content**: Zero background thumbnail walls. On-demand frame preview, live observation/takeover, and playback are individually opt-in under `[fleet.capabilities.*]` with explicit scopes and Break-Glass governance.
- **No baseline writes**: Baseline `/api/v1/*` permits `GET` and `HEAD` only. Lifecycle writes require both `[fleet.capabilities.ops]` and `fleet:ops`.

---

## Security Boundaries & Authentication Model

### 1. Dedicated Admin Credentials Domain (`[fleet.auth]`)

- Uses a dedicated mode-`0600` JSON credentials file (`version = 1`, `admins` array with `role = "fleet_admin"`, `scopes = ["fleet:read"]`, lowercase `token_sha256`). Unknown fields, duplicate JSON keys, and case-folded key variants fail closed.
- **Strict isolation from Local `/instances` auth**: Never reuses `RequireScope` / `RequireAnyScope`, and rejects sharing `fleet.auth.credentials_file` or any `token_sha256` digest with `server.api_auth.credentials_file` (verified via path equality, `EvalSymlinks`, `os.SameFile`, and startup digest disjointness).
- **Solo mode prerequisites & reload rules**:
  - Solo mode requires `server.api_auth.mode = "bearer_file"` before runtime initialization. External domains (Product/Provider) must also use independently generated tokens.
  - In Phase 1 Solo mode, rotating or revoking entries in `fleet-admins.json` requires restarting `sandbox serve`.
  - While Solo Fleet is active, `SIGHUP` Local API auth reloads enforce a pre-commit disjointness validator so rotated Local credentials cannot collide with active Fleet admin digests (preserving prior Local credentials on rejection).

### 2. Uniform Session Gate (Pages, Static Assets & API)

- **Minimal login shell**: `GET /login` (plus `/auth/login.js`, `/auth/login.css`, `/auth/logo.png`) contains zero console code and zero inventory data. The password input omits `name`, the submit button defaults to `disabled` until `login.js` binds `fetch`, and CSP enforces `form-action 'none'` so tokens can never fall back to a GET query string.
- **Session exchange**: `POST /auth/session` exchanges `Authorization: Bearer <token>` (or a verified mTLS client cert in Enterprise mode) for a short-lived, server-revocable `HttpOnly; SameSite=Strict` cookie (`sandbox_fleet_session` on Solo loopback HTTP; `__Host-sandbox_fleet_session` with `Secure` + HSTS on Enterprise HTTPS).
- **Unified enforcement**: `GET /`, `GET /assets/*`, and `GET`/`HEAD /api/v1/*` all enforce the same fail-closed gate (`401` unauthenticated, `403` lacking `fleet_admin` or `fleet:read`).
- **Zero token leakage**: Admin tokens never appear in URLs, query parameters, browser storage, HTML, logs, or error responses.

### 3. Browser Hardening, Loopback Boundary & Anti-DNS-Rebinding

- **Exact `Host` allowlist**: Defaults to literal loopback `<host>:<port>`, blocking DNS rebinding, non-loopback bindings, and default HTTP port `80` in Solo HTTP mode.
- **Request hygiene**: Rejects `OPTIONS *`, absolute-form request targets, and duplicate or malformed session cookies (cookie-tossing) fail-closed on both login and protected routes.
- **Origin & Fetch Metadata**: Enforces an exact `Origin` allowlist and `Sec-Fetch-Site: same-origin` on `/api/v1/*`, `/assets/*`, and `/auth/session` (blocking both `cross-site` and sibling-port `same-site` browser fetches), plus constant-time `X-CSRF-Token` checks on `DELETE /auth/session`.
- **Mandatory security headers**: Every route sends `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and strict CSP:
  `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`.
- **Zero CDN & zero `innerHTML`**: Embedded UI loads no external assets and performs zero `innerHTML` writes.

> [!WARNING]
> **Loopback Same-Host Cookie Trust Boundary**
>
> - Browsers scope cookies by host rather than port (`__Host-`, `HttpOnly`, and `Sec-Fetch-Site` do not prevent a browser from sending a `127.0.0.1` cookie to another HTTP server on `127.0.0.1:<other_port>`).
> - Never run untrusted HTTP apps on the same loopback IP as Fleet Console—bind Fleet to a dedicated loopback IP (e.g., `127.0.0.2` on Linux while `composable.gateway` uses `*.localhost`), and use a dedicated domain with HTTPS + `__Host-` in Enterprise/Production deployments.

### 4. Sanitized Wire Boundary

- Replaces internal workspace/tenant/slot IDs with opaque process-scoped HMAC references (`ws_<32-hex>`, `slot_<32-hex>`, `tenant-<16-hex>`).
- Never exposes backend container IDs, `pod_uid`, `runtime_uid`, host paths, raw internal IPs/subnets, raw node names, daemon diagnostics, credentials, or tenant content.

### 5. Bypass Isolation (Zero Lifecycle Interference)

- Reads exclusively from a bounded, rebuildable in-memory projection fed by a read-only Solo inventory observer.
- High-frequency console refreshes never call `TouchSlotActivity`, never pin slots, never trigger `ensure`/`attach`/`hydrate`, and never delay idle-slot reclamation.
- Overload returns local `429` concurrency limits without backpressuring the sandbox control plane.

### 6. Production Fail-Closed Boundary

- Under `application.mode = "production"`, Local Solo `[fleet]` configuration (including `mode = ""` / `"solo"` or stray `SANDBOX_FLEET_*` overrides) fails closed at startup.
- Production deployments must use the independent `sandbox fleet serve` command with `fleet.mode = "enterprise"`, mandatory TLS, Enterprise auth (`oidc_jwt` / `mtls` / `bearer_file`), and independent Enterprise read-only sources (see [Enterprise Production Mode](#enterprise-production-mode-sandbox-fleet-serve-adr-0064)).

---

## Enabling Fleet Console in Solo Development Mode

### 1. Create a Dedicated Mode-`0600` Credentials File

Keep Local API credentials (`local-auth.json`) and Fleet admin credentials (`fleet-admins.json`) in separate mode-`0600` files:

```bash
FLEET_TOKEN="$(openssl rand -hex 24)"
FLEET_HASH="$(printf '%s' "$FLEET_TOKEN" | shasum -a 256 | awk '{print $1}')"

cat > ./fleet-admins.json <<EOF
{
  "version": 1,
  "admins": [
    {
      "subject": "solo-ops",
      "role": "fleet_admin",
      "token_sha256": "${FLEET_HASH}",
      "scopes": ["fleet:read"]
    }
  ]
}
EOF
chmod 600 ./fleet-admins.json
```

### 2. Enable `[fleet]` in Your Solo Config

```toml
[application]
mode = "development"

[server.api_auth]
mode = "bearer_file"
credentials_file = "/absolute/path/to/local-auth.json"

[composable]
enabled = true

[fleet]
enabled = true
host = "127.0.0.1"
port = 8088
# Optional explicit loopback origins (defaults to ["http://127.0.0.1:8088"])
# allowed_origins = ["http://127.0.0.1:8088"]
session_ttl_seconds = 1800
idle_ttl_seconds = 900
max_sessions = 64
sync_interval_seconds = 5
min_sync_interval_ms = 1000
stale_after_seconds = 15
max_workspaces = 512
max_quarantined = 256
max_event_queue = 256
max_concurrent_requests = 32

[fleet.auth]
mode = "bearer_file"
credentials_file = "/absolute/path/to/fleet-admins.json"
```

### 3. Sign In and Observe

Open `http://127.0.0.1:8088/login` in a local browser and submit your dedicated `fleet_admin` token, or run the ready-to-use demo in [`examples/fleet-console/`](../examples/fleet-console/README.md).

---

## Read-Only Baseline API Reference (Phase 1)

Baseline metadata routes accept **`GET` and `HEAD` only** and require an active Fleet session cookie (`sandbox_fleet_session`). Inventory endpoints (`/api/v1/overview`, `/api/v1/workspaces`, `/api/v1/workspaces/{resource_ref}`) include a `projection` envelope (`as_of`, `revision`, `freshness`, `completeness`, `truncated`, `coverage`).

| Method & Path | Query Parameters | Purpose |
| :--- | :--- | :--- |
| `POST /auth/session` | *(none)* | Exchange `Authorization: Bearer <fleet-admin-token>` + exact `Origin` for an `HttpOnly` session cookie + `csrf_token`. |
| `GET /auth/session` | *(none)* | Return authenticated admin principal metadata, session expiry, and `csrf_token`. |
| `DELETE /auth/session` | *(none)* | Revoke active session (requires exact `Origin` + `X-CSRF-Token`). |
| `GET /api/v1/overview` | *(none)* | Aggregated fleet posture, slot provenance, storage/projected mounts, exec jobs, sessions, security blocks, snapshots, quarantine, warm pools, and projection coverage. |
| `GET /api/v1/workspaces` | `cluster_alias`, `state`, `isolation_profile`, `runtime_kind`, `storage_backend`, `capability`, `quarantined`, `anomaly`, `limit` (`1..200`), `cursor` | Filtered, cursor-paginated sanitized workspace list (includes `cluster_alias`, runtime, storage, projected-mount, active exec, and security-block indicators). |
| `GET /api/v1/workspaces/{resource_ref}` | *(none)* | Single-workspace detail: storage/cloud-sync/snapshots, `/mnt/projected`, closed-enum egress & file-security counts, recent async exec jobs (<= 8), per-slot provenance, live telemetry, and `ControlLease`. |
| `GET /api/v1/instances` | `cluster_alias`, `runtime_kind`, `state`, `isolation_profile`, `storage_backend`, `limit` (`1..200`), `cursor` | Filtered, cursor-paginated list of sanitized standalone `/instances` sandboxes (`inst_<32-hex>`). |
| `GET /api/v1/instances/{instance_ref}` | *(none)* | Standalone instance detail with live resource telemetry, `/mnt/projected`, file-security counters, and recent sanitized async exec jobs (<= 8). |
| `GET /api/v1/runtimes` | *(none)* | Sanitized runtime engine health/version/feature summaries across sources plus compiled Capability Catalog & `SIGHUP` reload revision. |
| `GET /api/v1/capabilities` | *(none)* | Effective intersection of enabled server capabilities, runtime availability, and authenticated admin scopes. |
| `GET /api/v1/operations` | `limit` (`1..200`) | Newest-first sanitized Operations & Break-Glass Audit Ledger. |

---

## Optional Modular Capabilities (Phase 2 — All Default `false`, ADR 0060)

Every extended capability is **independently opt-in** under `[fleet.capabilities.*]` (default `false`) and requires **both** the server toggle and an explicit admin scope in `fleet-admins.json` (`fleet:read` never escalates privileges).

| Config Toggle | Required Scope(s) | Runtime Dependency | Summary |
| :--- | :--- | :--- | :--- |
| `[fleet.capabilities.ops]` (`enabled = true`) | `fleet:ops` | *(none)* | Generation-fenced emergency revoke/detach/destroy actions (zero tenant content) |
| `[fleet.capabilities.frame_preview]` (`enabled = true`) | `fleet:frame` (+ `fleet:breakglass` if ticket required) | `composable.frame_capture.enabled = true` | On-demand single-slot `png`/`webp` keyframe capture (zero thumbnail walls) |
| `[fleet.capabilities.live]` (`enabled = true`, `allow_takeover = true`) | `fleet:live` (view); + `fleet:takeover` (control); + `fleet:breakglass` if required | `composable.live.enabled = true` | On-demand live view & fenced human takeover over same-origin WebSocket bridge |
| `[fleet.capabilities.playback]` (`enabled = true`, `allow_control = true`) | `fleet:playback` (+ `fleet:ops` start/finalize; + `fleet:breakglass` if required) | `composable.recording.enabled = true` | Audited Seekable WebM recording listing, control, and HTTP `206` Range playback |

### Endpoint & Governance Details

- **Emergency Ops (`[fleet.capabilities.ops]`)**:
  - Endpoints: `POST /api/v1/workspaces/{ref}/actions/revoke-access`, `POST .../actions/destroy` (requires exact `confirm_resource_ref`), `POST .../slots/{slot_ref}/actions/revoke-access`, and `POST .../slots/{slot_ref}/actions/detach`.
  - Every action enforces CSRF, exact `Origin`, and a mandatory `reason` (`8..256` chars), and logs to `GET /api/v1/operations` (plus optional mode-`0600` `fleet.audit_log_file`).
- **Frame Preview (`[fleet.capabilities.frame_preview]`)**:
  - Endpoint: `POST /api/v1/workspaces/{ref}/slots/{slot_ref}/frame-preview` (`png`/`webp`). Requires `fleet:breakglass` when `require_breakglass_ticket = true`.
- **Live Observation & Takeover (`[fleet.capabilities.live]`)**:
  - Endpoints: `POST .../live-sessions`, session-bound same-origin WebSocket bridge `GET /api/v1/live-sessions/{id}/ws` (with server-held Local Live tickets), `POST /api/v1/live-sessions/{id}/mode` (RFB mode switch), and `DELETE /api/v1/live-sessions/{id}`.
  - Bridged protocols: `product-terminal.v1` and `product-rfb.v1`, enforcing per-slot `ObservationFeatures`.
  - All active Live sessions and `ControlLease`s are revoked automatically on Fleet logout, expiry, credential reload, or shutdown.
- **Recording & Playback (`[fleet.capabilities.playback]`)**:
  - Endpoints: `GET .../recordings` (sanitized per-slot list), optional `POST .../recordings/start` and `POST /api/v1/recordings/{rec_ref}/finalize`, audited `POST /api/v1/recordings/{rec_ref}/playback-grants`, and cancelable same-origin HTTP `206 Partial Content` Range streaming at `GET /api/v1/recordings/{rec_ref}/video`.

See [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md) for the full modular capability threat model and CSP boundaries.

### Real Docker Live View, Human Takeover & Seekable WebM Playback Captures

Run `./examples/fleet-console/run-docker-fleet-live-demo.sh` against a real `sandbox/full` Docker container to try every opt-in Phase 2 capability end-to-end:

![Fleet Console — Live RFB 3.8 Observation & Fenced Human Takeover](assets/demos/fleet-live-takeover.png)

*Live RFB 3.8 `<canvas>` streaming a real Docker `DISPLAY=:99` desktop over a same-origin session-bound WebSocket, upgraded to `Control Active` for direct mouse/keyboard takeover inside the container.*

![Fleet Console — On-Demand Single-Slot Frame Preview](assets/demos/fleet-frame-preview.png)

*Audited on-demand `1280×720` PNG screenshot capture (`desktop_display`, zero background thumbnail walls).*

![Fleet Console — Grant-Gated Seekable VP8 WebM Playback](assets/demos/fleet-webm-playback.png)

*Explicitly authorized HTTP `206 Partial Content` Range playback of a finalized Seekable VP8 WebM slot recording.*

---

## Enterprise Production Mode (`sandbox fleet serve`, ADR 0064)

Under `application.mode = "production"`, Local Solo Fleet (`fleet.mode = ""` or `"solo"`) fails closed. Enterprise production deployments run the standalone `sandbox fleet serve` process with `fleet.mode = "enterprise"`, which **never** initializes Local Composable, Local Live Authority, or the UDS Gateway.

### Deployment Support Matrix

| Entrypoint / Mode | Capabilities & Sources | Startup Guardrails |
| :--- | :--- | :--- |
| `sandbox serve` (`fleet.mode = "solo"`) | Dev-only read-only + optional Phase 2 over Local Composable | Fails closed under `application.mode = "production"` |
| `sandbox fleet serve` (`fleet.mode = "enterprise"`) | Read-only Kubernetes inventory (`fleet.enterprise_source.kubernetes_enabled = true`) + HTTPS + OIDC/mTLS + Prometheus `/metrics` | Fails closed if `[fleet.capabilities.*]` toggles are enabled without injected Enterprise controllers |
| Custom composition root (`cmd.NewEnterpriseFleetAssembly`) | Injects Enterprise `OpsController` / `FramePreviewer` / `LiveController` / `RecordingController`, custom `SessionStore` (e.g. Valkey/Redis), and ADR 0054 `BreakGlassVerifier` | Enforces full Enterprise TLS, audit ledger, and Break-Glass invariants |

### Enterprise Security, Governance & Observability Controls

- **Mandatory HTTPS & secure cookies (`[fleet.tls]`)**: Enforces TLS 1.2+ AEAD cipher suites, strict `https://` `allowed_origins`, `Strict-Transport-Security`, and `__Host-sandbox_fleet_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`).
- **Enterprise admin auth (`[fleet.auth]`)**: Supports `SIGHUP` hot-reload in `sandbox fleet serve` (purging revoked sessions immediately and preserving prior valid keys on error; TLS cert/key rotation uses rolling restart):
  - `oidc_jwt`: Offline compact JWS verification (`RS256` / `ES256` / `EdDSA`) against pinned `oidc_issuer`, `oidc_audience`, and mode-`0600` `oidc_jwks_file`; browser session expiry is capped at `min(session_ttl_seconds, jwt.exp)`.
  - `mtls`: Requires `fleet.tls.client_ca_file` (`RequireAndVerifyClientCert`) mapped via a mode-`0600` policy pinning SPIFFE URI SAN or Subject CN + optional leaf SHA-256 fingerprint, with direct browser cert sign-in on `/login`.
  - `bearer_file`: Mode-`0600` SHA-256 digest credentials file.
- **Independent read-only sources (`[fleet.enterprise_source]`)**: Wires sanitized Kubernetes cluster observation (`kubernetes_enabled = true`, ADR 0063) or custom Enterprise sources.
- **Tamper-evident durable audit ledger (`fleet.audit_log_file`)**: Mandatory when any optional capability is enabled in Enterprise mode. Every entry carries a monotonic `sequence` and SHA-256 hash chain (`prev_hash` -> `entry_hash`), flushed with `fsync` and verified end-to-end at startup.
- **Cryptographic dual-approval Break-Glass (`[fleet.breakglass]`)**: Mandatory whenever `frame_preview`, `live`, or `playback` is enabled in Enterprise mode. Supports built-in Ed25519 dual approval (`ed25519_dual_approval` with requester != approver separation of duties and fsynced single-use replay ledger) or ADR 0054 `break-glass-controller` integration (`cmd.NewADR0054BreakGlassAdapter`).
- **Dedicated low-cardinality Prometheus listener (`[fleet.metrics]`)**:
  - Optional standalone `GET`/`HEAD /metrics` listener emitting strictly closed-enum gauges and counters—zero tenant, workspace, instance, slot, job, IP, or UID labels.
  - Covers multi-runtime health, standalone instances, slot provenance, storage/sync posture, projected mounts (`sandbox_fleet_projected_mounts`), projected syncs (`sandbox_projected_sync_total`), active exec jobs, active sessions, observed security blocks, snapshot totals, plus optional `ExtraWriters`.
  - Local API `GET /metrics` also composes extra `telemetry.PrometheusWriter` collectors via `api.WithExtraMetrics(...)`.

See [ADR 0064](adr/0064-enterprise-production-fleet-console.md) for full Enterprise production invariants.

---

## Distributed Multi-Cluster Federation & HA Hub (`ADR 0065`)

Enterprise Fleet Console scales across multiple Kubernetes clusters and edge nodes with **multi-cluster state aggregation**, **cross-node remote management**, and **multi-replica HA browser sessions**, while keeping Sandbox Core (`-tags nofleet`) 100% unchanged.

### 1. Multi-Cluster State Aggregation

- **Multi-cluster read-only Kubernetes (`[[fleet.enterprise_source.kubernetes_clusters]]`)**:
  - Observe up to 32 clusters from one central Hub (mutually exclusive with single-cluster `kubernetes_enabled = true`).
  - Each workspace and slot gets a cluster-scoped opaque HMAC ref (`ws_*`, `slot_*`) and a human-readable `cluster_alias` filterable via `GET /api/v1/workspaces?cluster_alias=<alias>`.
- **Hub-Spoke remote peers (`[[fleet.enterprise_source.peers]]`)**:
  - Connect up to 32 regional Spoke Peers running `sandbox fleet peer` (or `cmd.NewEnterpriseFleetPeerAssembly`) over mTLS (TLS 1.2+ AEAD, pinned CA, Hub client cert, optional mode-`0600` bearer token).
  - Peers expose sanitized inventory and optional remote execution strictly to the authorized Hub; peer-to-peer chaining fails closed.

### 2. Cross-Node Remote Management & Two-Layer Security

When enabled per peer (`enable_ops`, `enable_frame_preview`, `enable_live`, `enable_playback`), the Hub transparently routes emergency ops, frame previews, live Terminal/RFB WebSocket bridges, and Seekable WebM HTTP `206` Range playback to the owning Peer:

- **Layer 1 — Central Hub**:
  - Enforces HTTPS, OIDC/mTLS/Bearer auth, RBAC scopes, CSRF, exact `Origin`, and Break-Glass verification.
  - Writes durable intent-before-dispatch and outcome-after-dispatch `AuditLedger` records linked by a shared `op_id`.
  - Browser cookies, OIDC JWTs, raw Break-Glass tickets, peer URLs, and peer connect tokens **never** cross boundaries.
- **Layer 2 — Spoke Peer**:
  - Verifies mTLS plus short-lived (`<= 60s`) Hub-signed **Ed25519 target-bound delegation tokens** pinned to `peer_id`, `source_epoch`, `operation_id`, `workspace_handle`, `slot_handle`, `peer_session_id`, `recording_handle`/`recording_version`, and generation fences.
  - Atomically deduplicates mutating and session-minting calls (`>= 120s` window), version-checks recording finalization, enforces `If-Match` version pinning on WebM playback chunks, and caps control takeover leases at `<= 60s`.

### 3. Multi-Replica HA Hub (`fleet.ha_replica_mode = true`)

To run multiple Enterprise Hub replicas behind a session-affinity load balancer:

- **Shared Redis/Valkey sessions (`[fleet.session_store]`)**: Set `mode = "redis"` with mandatory TLS (`redis_tls_required = true`). Atomic Lua scripts enforce global `max_sessions` and sliding idle expiry via Redis server `TIME`, while Pub/Sub broadcasts revocations across all Hub replicas (with reconnect re-verification and `<= 500ms` OS-socket WebSocket teardown).
- **Consistent multi-replica identity**: Configure a shared 32-byte `fleet.redaction_key_file`, explicit `fleet.replica_id` (tagged on every durable audit entry), and a shared monotonic `fleet.policy_revision >= 1` so credential generations stay consistent without resurrecting revoked credentials.
- **Distributed Break-Glass gate**: When `ha_replica_mode = true` and sensitive capabilities (`frame_preview`, `live`, `playback`) are enabled, node-local file replay ledgers fail closed; inject a `fleet.DistributedBreakGlassVerifier` (such as ADR 0054's `break-glass-controller` adapter).

Verify multi-replica Lua scripts, server `TIME` expiry, and Pub/Sub revocation against a real TLS Redis/Valkey cluster (`SANDBOX_TEST_REDIS_ADDR`, plus optional `SANDBOX_TEST_REDIS_CA`, `SANDBOX_TEST_REDIS_CERT`, `SANDBOX_TEST_REDIS_KEY`, and `SANDBOX_TEST_REDIS_PASSWORD_FILE`):

```bash
go test -v -race -tags redisintegration ./server/fleet/redissession
```

See [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md) and [`examples/fleet-console/enterprise.example.toml`](../examples/fleet-console/enterprise.example.toml) for the complete architecture and configuration template.

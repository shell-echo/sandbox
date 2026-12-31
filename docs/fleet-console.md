# Sandbox Fleet Console (Optional Infrastructure Operational Addon)

[简体中文](fleet-console.zh-CN.md)

The **Sandbox Fleet Console** (`internal/fleet/`, `server/fleet/`) is a **strictly optional, default-off, pure-infrastructure** operational observation and governance addon defined in [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md), [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md), [ADR 0064](adr/0064-enterprise-production-fleet-console.md), and [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md).

- **Sandbox Core stays independent**: Developers who only want `sandbox serve` or the Go runtime packages never need to configure, run, or even compile Fleet Console.
- **Zero runtime overhead when disabled (default `fleet.enabled = false`)**: Zero HTTP listeners, zero routes, zero projection state, zero background goroutines, and zero Fleet authentication fields required.
- **Compile-time Fleet stripping (`-tags nofleet`)**: Build a binary with zero Fleet Go packages and zero embedded Fleet static UI assets (note that `productweb/` remains part of the Enterprise Product role):

```bash
go build -tags nofleet -o sandbox .
```

If a `-tags nofleet` binary is started with `fleet.enabled = false` (default), it starts normally. If started with `fleet.enabled = true`, it fails closed at startup.

![Sandbox Fleet Console — Optional Read-Only Sanitized Solo View](assets/demos/fleet-console-live.png)

*Live capture from `./examples/fleet-console/run-solo-fleet-demo.sh`: `shadcn/ui` `sidebar-08` inset navigation with collapsible filters, live English/Chinese switching, System/Light/Dark theme toggle, KPI cards, privacy-safe `ws_*` / `tenant-*` workspace table, and sanitized slot detail drawer (zero CDN requests, zero browser storage, zero tenant content, zero lifecycle write controls).*

---

## Architecture & Security Boundaries

![Sandbox Fleet Console Optional Addon & Security Boundary](assets/fleet-architecture.svg)

## Pure Infrastructure Positioning & Baseline Scope

By default (when `fleet.enabled = true` and all `[fleet.capabilities.*]` toggles remain `false`), Fleet Console observes **generic sandbox infrastructure metadata only**:

- Multi-runtime engine posture (`docker`, `kubernetes`, `apple_container`, `fake`), honest isolation profiles (`standard`, `hardened`, `microvm`, `unknown`), sanitized semantic versions, and closed feature flags;
- Workspace and standalone `/instances` operational states, health posture, storage backend/cloud-sync state (`docker_volume`, `posix`, `s3`, `pvc`, `ephemeral`), projected mount (`/mnt/projected`) posture (`disabled`, `ro`, `rw`), and sanitized egress decision counts (closed-enum reasons only — never raw hosts, SNIs, or IPs);
- Capability slot distribution, capability provenance (`builtin` vs external `sandbox.capability/v1` `plugin`/`block`/`config`, version, adapter, workspace mount mode, short spec digest), live resource utilization (CPU %, memory used/limit, PIDs used/limit), uptime, idle duration/TTL, warm-hit/pinned/active-stream flags, active `ControlLease` status (HMAC-redacted `holder-<16-hex>`, fence, TTL), recent sanitized async exec jobs (`job_<24-hex>`, state, exit code, output bytes, duration — zero command/output text), and file-security block counters (`symlink_blocked`, `path_traversal_blocked`, `permission_denied`, `size_limit_blocked`, `archive_rejected`);
- Capability catalog & SIGHUP reload revision tracking, Warm Pool watermarks, quota utilization, snapshot totals, hibernation/erasure posture, and quarantined runtime slot counts;
- Projection freshness, completeness, and source coverage (`as_of`, `revision`, `freshness`, `completeness`, `coverage`).

**Strictly excluded by architecture**:

- Zero business tasks/threads, user/org directories, billing/pricing rules, or consumer-specific platform adapters;
- Zero background thumbnail walls or unsolicited tenant content access (on-demand frame preview, live observation/takeover, and playback are individually opt-in under `[fleet.capabilities.*]` with explicit scopes and Break-Glass governance);
- Zero lifecycle write operations unless `[fleet.capabilities.ops]` is explicitly enabled and the caller holds `fleet:ops` (baseline `/api/v1/*` permits `GET` and `HEAD` only).

---

## Security Boundaries & Authentication Model

1. **Dedicated Admin Credentials Domain (`[fleet.auth]`)**:
   - Fleet uses its own mode-`0600` JSON credentials file (`version = 1`, `admins` array with `role = "fleet_admin"`, `scopes = ["fleet:read"]`, and lowercase `token_sha256`; unknown fields, duplicate JSON keys, and case-folded key variants are rejected fail-closed).
   - Fleet **never** reuses Local `/instances` middleware (`RequireScope` / `RequireAnyScope`) and **rejects** sharing `fleet.auth.credentials_file` or any `token_sha256` digest with `server.api_auth.credentials_file` (checked via path equality, `EvalSymlinks`, `os.SameFile`, and startup digest disjointness; Solo mode also requires `server.api_auth.mode = "bearer_file"` upfront before runtime initialization). External auth domains (Product/Provider) must likewise use independently generated tokens.
   - In Phase 1 Solo mode, Fleet credentials are loaded at startup; rotating or revoking entries in `fleet-admins.json` requires restarting `sandbox serve`. While Solo Fleet is active, `SIGHUP` Local API auth reloads enforce a pre-commit disjointness validator so a rotated Local credentials file cannot introduce any `token_sha256` colliding with active Fleet admin credentials (preserving the prior Local credentials on rejection).
2. **Uniform Session Gate for Pages, Static Assets & API**:
   - `GET /login` (plus `/auth/login.js`, `/auth/login.css`, and `/auth/logo.png`) is a minimal CSP-clean sign-in shell containing zero console code and zero inventory data. The password input omits `name`, the submit button defaults to `disabled` until `login.js` binds its `fetch` handler, and CSP enforces `form-action 'none'` so tokens can never fall back to a GET query string.
   - `POST /auth/session` exchanges dedicated Fleet admin credentials (`Authorization: Bearer <token>` or verified mTLS client certificate in Enterprise mode) for a short-lived, server-revocable `HttpOnly; SameSite=Strict` session cookie (`sandbox_fleet_session` on Solo loopback HTTP; `__Host-sandbox_fleet_session` with `Secure` + HSTS on Enterprise HTTPS).
   - Protected page (`GET /`), console static assets (`GET /assets/*`), and all read-only APIs (`GET`/`HEAD /api/v1/*`) enforce the same fail-closed session gate (`401` unauthenticated, `403` lacking `fleet_admin` or `fleet:read`).
   - Admin tokens never appear in URLs, query parameters, browser storage, HTML, logs, or error responses.
3. **Browser Hardening, Loopback Trust Boundary & Anti-DNS-Rebinding**:
   - Exact `Host` allowlist (defaulting to literal loopback `<host>:<port>`, blocking DNS rebinding, non-loopback bindings, and default HTTP port `80` in Solo HTTP mode);
   - Strict HTTP request hygiene: `OPTIONS *`, absolute-form request targets, and duplicate or malformed session cookies (cookie-tossing) are rejected fail-closed across both login and protected routes;
   - Exact `Origin` allowlist and `Sec-Fetch-Site` enforcement (`same-origin` required on `/api/v1/*`, `/assets/*`, and `/auth/session`, rejecting both `cross-site` and sibling-port `same-site` browser fetches);
   - Constant-time `X-CSRF-Token` verification on `DELETE /auth/session`;
   - Mandatory response headers on every route: strict `Content-Security-Policy` (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`), `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
   - Zero CDN requests and zero `innerHTML` usage in the embedded UI.
   - **Loopback Same-Host Cookie Trust Boundary**: Browsers scope cookies by host rather than port (`__Host-`, `HttpOnly`, and `Sec-Fetch-Site` do not stop a browser from sending a `127.0.0.1` cookie to another HTTP server running on `127.0.0.1:<other_port>`). Never run untrusted HTTP apps on the same loopback IP as Fleet Console—bind Fleet to a dedicated trusted loopback IP (such as `127.0.0.2` on Linux or keep untrusted local apps off `127.0.0.1` while `composable.gateway` uses `*.localhost`), and use a dedicated domain with HTTPS + `__Host-` in Enterprise/Production deployments.
4. **Sanitized Wire Boundary**:
   - Opaque process-scoped HMAC references (`ws_<32-hex>`, `slot_<32-hex>`, `tenant-<16-hex>`) replace internal workspace/tenant/slot IDs.
   - Never exposes backend container IDs, `pod_uid`, `runtime_uid`, host paths, raw internal IPs/subnets, raw node names, daemon diagnostics, credentials, or tenant content.
5. **Bypass Isolation (Zero Lifecycle Interference)**:
   - Fleet reads exclusively from a bounded, rebuildable in-memory projection fed by a strictly read-only Solo inventory observer.
   - High-frequency console refreshes never call `TouchSlotActivity`, never pin slots, never trigger `ensure`/`attach`/`hydrate`, and never delay idle-slot reclamation.
   - Overload triggers local console concurrency limiting (`429`) without backpressuring the main sandbox control plane.
6. **Production Fail-Closed Boundary**:
   - In `application.mode = "production"`, Local Solo `[fleet]` configuration (including `mode = ""` / `"solo"` or stray `SANDBOX_FLEET_*` overrides) is rejected fail-closed at startup. Production deployments must use the independent `sandbox fleet serve` command with `fleet.mode = "enterprise"`, mandatory TLS, Enterprise auth (`oidc_jwt` / `mtls` / `bearer_file`), and independent Enterprise read-only sources (see [Enterprise Production Mode](#enterprise-production-mode-sandbox-fleet-serve-adr-0064)).

---

## Enabling Fleet Console in Solo Development Mode

### 1. Create Dedicated Mode-`0600` Credentials Files

Keep Local API credentials (`local-auth.json`) and Fleet administrator credentials (`fleet-admins.json`) in **separate** mode-`0600` files:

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

Open `http://127.0.0.1:8088/login` in a local browser and submit your dedicated `fleet_admin` token, or run the ready-to-use runnable demo in [`examples/fleet-console/`](../examples/fleet-console/README.md).

---

## Read-Only Baseline API Reference (Phase 1)

Baseline metadata routes below accept **`GET` and `HEAD` only** and require an active Fleet session cookie (`sandbox_fleet_session`). Inventory responses (`/api/v1/overview`, `/api/v1/workspaces`, `/api/v1/workspaces/{resource_ref}`) include a `projection` envelope (`as_of`, `revision`, `freshness`, `completeness`, `truncated`, `coverage`).

| Method & Path | Query Parameters | Purpose |
| :--- | :--- | :--- |
| `POST /auth/session` | *(none)* | Exchange `Authorization: Bearer <fleet-admin-token>` + exact `Origin` for an `HttpOnly` session cookie + `csrf_token`. |
| `GET /auth/session` | *(none)* | Return authenticated admin principal metadata, session expiry, and `csrf_token`. |
| `DELETE /auth/session` | *(none)* | Revoke active session (requires exact `Origin` + `X-CSRF-Token`). |
| `GET /api/v1/overview` | *(none)* | Aggregated workspace, standalone instance, slot provenance, runtime/storage posture, projected mount (`/mnt/projected`), exec job, active session, security block, snapshot, quarantine, and warm-pool metrics plus projection freshness/coverage. |
| `GET /api/v1/workspaces` | `cluster_alias`, `state`, `isolation_profile`, `runtime_kind`, `storage_backend`, `capability`, `quarantined`, `anomaly`, `limit` (`1..200`), `cursor` | Filtered, cursor-paginated list of sanitized workspace summaries (with optional `cluster_alias`, runtime, storage, projected-mount, active exec, and security-block indicators). |
| `GET /api/v1/workspaces/{resource_ref}` | *(none)* | Sanitized single-workspace detail including storage/cloud-sync/snapshots, projected mount (`/mnt/projected`), closed-enum egress counts, file-security counters, recent sanitized async exec jobs (<= 8), and per-slot provenance, live resource telemetry, and `ControlLease` status. |
| `GET /api/v1/instances` | `cluster_alias`, `runtime_kind`, `state`, `isolation_profile`, `storage_backend`, `limit` (`1..200`), `cursor` | Filtered, cursor-paginated list of sanitized standalone `/instances` sandboxes (`inst_<32-hex>`). |
| `GET /api/v1/instances/{instance_ref}` | *(none)* | Sanitized single standalone instance detail with live resource telemetry, projected mount (`/mnt/projected`), file-security counters, and recent sanitized async exec jobs (<= 8). |
| `GET /api/v1/runtimes` | *(none)* | Sanitized runtime engine health/version/feature summaries across all sources plus the compiled Capability Catalog & SIGHUP reload revision. |
| `GET /api/v1/capabilities` | *(none)* | Effective intersection of enabled server capabilities, runtime availability, and authenticated admin scopes. |
| `GET /api/v1/operations` | `limit` (`1..200`) | Newest-first sanitized Operations & Break-Glass Audit Ledger. |

---

## Optional Modular Capabilities (Phase 2 — All Default `false`, ADR 0060)

All extended capabilities are **independently opt-in** under `[fleet.capabilities.*]` (default `false`) and require **both** the server toggle and an explicit administrator scope in `fleet-admins.json` (holding `fleet:read` never escalates privileges):

| Config Toggle | Required Scope(s) | Endpoints & Behavior |
| :--- | :--- | :--- |
| `[fleet.capabilities.ops]` (`enabled = true`) | `fleet:ops` | Generation-fenced emergency infrastructure actions (zero tenant content): `POST /api/v1/workspaces/{ref}/actions/revoke-access`, `POST .../actions/destroy` (requires exact `confirm_resource_ref`), `POST .../slots/{slot_ref}/actions/revoke-access`, `POST .../slots/{slot_ref}/actions/detach`. Every action enforces CSRF, exact `Origin`, mandatory `reason` (`8..256` chars), and writes to `GET /api/v1/operations` (plus optional mode-`0600` `fleet.audit_log_file`). |
| `[fleet.capabilities.frame_preview]` (`enabled = true`) | `fleet:frame` (+ `fleet:breakglass` when `require_breakglass_ticket = true`) | On-demand single-slot keyframe capture (`POST /api/v1/workspaces/{ref}/slots/{slot_ref}/frame-preview`, `png`/`webp`, zero background thumbnail wall). Requires `composable.frame_capture.enabled = true`. |
| `[fleet.capabilities.live]` (`enabled = true`, optional `allow_takeover = true`) | `fleet:live` (view); `fleet:takeover` additionally for `control` (+ `fleet:breakglass` if ticket required) | On-demand live view & fenced human takeover (`POST .../live-sessions`, session-bound same-origin WebSocket bridge `GET /api/v1/live-sessions/{id}/ws` with server-held Local Live tickets, `POST /api/v1/live-sessions/{id}/mode` for RFB, `DELETE /api/v1/live-sessions/{id}`). Bridged protocols: `product-terminal.v1` and `product-rfb.v1` (enforcing per-slot `ObservationFeatures`). Requires `composable.live.enabled = true`. All active Live sessions and ControlLeases are revoked automatically on Fleet logout, expiry, credential reload, or shutdown. |
| `[fleet.capabilities.playback]` (`enabled = true`, optional `allow_control = true`) | `fleet:playback` (+ `fleet:ops` for start/finalize; + `fleet:breakglass` if ticket required) | Sanitized slot recording listing (`GET .../recordings`), optional operator start/finalize (`POST .../recordings/start`, `POST /api/v1/recordings/{rec_ref}/finalize`), explicit audited playback grant (`POST /api/v1/recordings/{rec_ref}/playback-grants`), and cancelable same-origin HTTP `206 Partial Content` Range streaming (`GET /api/v1/recordings/{rec_ref}/video`). Requires `composable.recording.enabled = true`. |

See [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md) for the complete modular capability threat model and CSP boundaries.

### Real Docker Live View, Human Takeover & Seekable WebM Playback Captures

Run `./examples/fleet-console/run-docker-fleet-live-demo.sh` against a real `sandbox/full` Docker container to experience every opt-in Phase 2 capability end-to-end:

![Fleet Console — Live RFB 3.8 Observation & Fenced Human Takeover](assets/demos/fleet-live-takeover.png)

*Live RFB 3.8 `<canvas>` streaming a real Docker `DISPLAY=:99` desktop over a same-origin session-bound WebSocket, upgraded to `Control Active` for direct mouse/keyboard takeover inside the container.*

![Fleet Console — On-Demand Single-Slot Frame Preview](assets/demos/fleet-frame-preview.png)

*Audited on-demand `1280×720` PNG screenshot capture (`desktop_display`, zero background thumbnail walls).*

![Fleet Console — Grant-Gated Seekable VP8 WebM Playback](assets/demos/fleet-webm-playback.png)

*Explicitly authorized HTTP `206 Partial Content` Range playback of a finalized Seekable VP8 WebM slot recording.*

---

## Enterprise Production Mode (`sandbox fleet serve`, ADR 0064)

Under `application.mode = "production"`, Local Solo Fleet (`fleet.mode = ""` or `"solo"`) continues to fail closed. Enterprise production deployments run the independent `sandbox fleet serve` process with `fleet.mode = "enterprise"`, which NEVER initializes Local Composable, Local Live Authority, or UDS Gateway:

- **Mandatory HTTPS & Secure Cookies (`[fleet.tls]`)**: TLS 1.2+ AEAD cipher suites, strict `https://` `allowed_origins`, `Strict-Transport-Security`, and `__Host-sandbox_fleet_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`).
- **Enterprise Admin Auth (`[fleet.auth]`)** (supports `SIGHUP` hot-reload in `sandbox fleet serve`, purging revoked sessions immediately while preserving prior valid keys on error; TLS cert/key rotation uses rolling restart):
  - `oidc_jwt`: offline compact JWS verification (`RS256` / `ES256` / `EdDSA`) against pinned `oidc_issuer`, `oidc_audience`, and mode-`0600` `oidc_jwks_file`; browser session expiry is capped at `min(session_ttl_seconds, jwt.exp)`.
  - `mtls`: mandatory `fleet.tls.client_ca_file` (`RequireAndVerifyClientCert`) mapped via a mode-`0600` policy pinning SPIFFE URI SAN or Subject CN + optional leaf SHA-256 fingerprint, with direct browser certificate sign-in via `/login`.
  - `bearer_file`: mode-`0600` SHA-256 digest credentials file.
- **Deployment Support Matrix**:
  - `sandbox serve` (Solo dev): read-only + optional Phase 2 capabilities over Local Composable (`fleet.mode = "solo"`).
  - `sandbox fleet serve` (Enterprise prod CLI): read-only Kubernetes inventory (`fleet.enterprise_source.kubernetes_enabled = true`) + HTTPS + OIDC/mTLS + Prometheus `/metrics`; fails closed if `[fleet.capabilities.*]` toggles are set without injected Enterprise controllers.
  - Custom Enterprise composition root (`cmd.NewEnterpriseFleetAssembly`): injects Enterprise `OpsController` / `FramePreviewer` / `LiveController` / `RecordingController`, custom `SessionStore` (e.g. Valkey/Redis), and optional ADR 0054 `BreakGlassVerifier`.
- **Independent Enterprise Read-Only Sources (`[fleet.enterprise_source]`)**: wires sanitized Kubernetes cluster observation (`kubernetes_enabled = true`, ADR 0063) or custom Enterprise sources.
- **Tamper-Evident Durable Operation Ledger (`fleet.audit_log_file`)**: mandatory when any optional capability is enabled in Enterprise mode; every record carries a monotonic `sequence` and SHA-256 hash chain (`prev_hash` -> `entry_hash`) flushed with `fsync` and verified end-to-end on startup.
- **Cryptographic Dual-Approval Break-Glass (`[fleet.breakglass]`)**: mandatory whenever any sensitive capability (`frame_preview`, `live`, `playback`) is enabled in Enterprise mode; supports built-in Ed25519 dual-approval verification (`ed25519_dual_approval`, strict requester != approver separation of duties + fsynced single-use replay ledger) as well as composition-root integration with ADR 0054's operator-owned `break-glass-controller` (`cmd.NewADR0054BreakGlassAdapter`).
- **Dedicated Low-Cardinality Prometheus Listener (`[fleet.metrics]`)**: optional standalone `GET`/`HEAD /metrics` listener emitting strictly closed-enum operational gauges and counters (including multi-runtime health, standalone instances, slot provenance, storage/sync posture, projected mounts (`sandbox_fleet_projected_mounts`), projected syncs (`sandbox_projected_sync_total`), active exec jobs, active sessions, observed security blocks, snapshot totals, plus optional composed `ExtraWriters` — zero tenant, workspace, instance, slot, job, IP, or UID labels). Local API `GET /metrics` also supports composing extra `telemetry.PrometheusWriter` collectors via `api.WithExtraMetrics(...)`.

See [ADR 0064](adr/0064-enterprise-production-fleet-console.md) for full Enterprise production invariants.

---

## Distributed Multi-Cluster Federation & HA Hub (`ADR 0065`)

For production deployments spanning multiple Kubernetes clusters or edge nodes, Enterprise Fleet Console supports **multi-cluster state aggregation**, **cross-node remote management**, and **multi-replica HA browser sessions** while keeping Sandbox Core (`-tags nofleet`) 100% unchanged:

### 1. Multi-Cluster State Aggregation

- **Multiple Read-Only Kubernetes Clusters (`[[fleet.enterprise_source.kubernetes_clusters]]`)**: Observe up to 32 clusters from one central Hub (mutually exclusive with single-cluster `kubernetes_enabled = true`). Each workspace and slot receives a cluster-scoped opaque HMAC reference (`ws_*`, `slot_*`) and a human-readable `cluster_alias` shown in the Fleet Console UI and filterable via `GET /api/v1/workspaces?cluster_alias=<alias>`.
- **Hub-Spoke Remote Peers (`[[fleet.enterprise_source.peers]]`)**: Connect up to 32 regional Spoke Peers running `sandbox fleet peer` (or `cmd.NewEnterpriseFleetPeerAssembly`) over mutual TLS (TLS 1.2+ AEAD, pinned CA, Hub client certificate, plus optional mode-`0600` bearer token). Peers expose sanitized inventory snapshots and optional remote execution strictly to the authorized Hub; peer-to-peer chaining is rejected fail-closed.

### 2. Cross-Node Remote Management & Two-Layer Security

When enabled per peer (`enable_ops`, `enable_frame_preview`, `enable_live`, `enable_playback`), the central Hub routes emergency ops, on-demand frame previews, live Terminal/RFB WebSocket bridges, and Seekable WebM HTTP `206` Range playback transparently to the owning Peer:

- **Layer 1 (Central Hub)**: Enforces HTTPS, OIDC/mTLS/Bearer authentication, RBAC scopes, CSRF, exact `Origin`, Break-Glass verification, and durable intent-before-dispatch + outcome-after-dispatch `AuditLedger` records linked by a shared `op_id`. Browser cookies, OIDC JWTs, raw Break-Glass tickets, peer URLs, and peer connect tokens **never** cross boundaries.
- **Layer 2 (Spoke Peer)**: Verifies mTLS + short-lived (`<= 60s`) Hub-signed **Ed25519 target-bound delegation tokens** bound to exact `peer_id`, `source_epoch`, `operation_id`, `workspace_handle`, `slot_handle`, `peer_session_id`, `recording_handle`/`recording_version`, and generation fences. Mutating and session-minting calls are atomically deduplicated (`>= 120s` window), recording finalization is atomically version-checked, WebM playback chunks enforce `If-Match` version pinning, and Peers independently enforce a hard `<= 60s` control takeover lease ceiling.

### 3. Multi-Replica HA Hub (`fleet.ha_replica_mode = true`)

To run multiple Enterprise Hub replicas behind a session-affinity load balancer:

- **Shared Redis/Valkey Browser Sessions (`[fleet.session_store]`)**: Set `mode = "redis"` with mandatory TLS (`redis_tls_required = true`). Atomic Lua scripts enforce global `max_sessions` and sliding idle expiry using Redis server `TIME`, while Redis Pub/Sub immediately broadcasts session revocations across all Hub replicas (with bounded reconnection re-verification and `<= 500ms` OS-socket WebSocket teardown).
- **Consistent Multi-Replica Identity**: Configure a shared 32-byte `fleet.redaction_key_file`, explicit `fleet.replica_id` (tagged on every durable audit entry), and a shared monotonic `fleet.policy_revision >= 1` so credential generations stay identical across replicas without resurrecting revoked credentials.
- **Distributed Break-Glass Gate**: When `ha_replica_mode = true` and sensitive capabilities (`frame_preview`, `live`, `playback`) are enabled, node-local file replay ledgers fail closed; inject a `fleet.DistributedBreakGlassVerifier` (such as ADR 0054's `break-glass-controller` adapter).
- **Real Redis/Valkey TLS Integration Verification**: Run `go test -v -race -tags redisintegration ./server/fleet/redissession` with `SANDBOX_TEST_REDIS_ADDR` (plus optional `SANDBOX_TEST_REDIS_CA`, `SANDBOX_TEST_REDIS_CERT`, `SANDBOX_TEST_REDIS_KEY`, and `SANDBOX_TEST_REDIS_PASSWORD_FILE`) to verify multi-replica Lua scripts, server `TIME` expiry, and Pub/Sub revocation directly against your target TLS Redis/Valkey cluster.

See [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md) and [`examples/fleet-console/enterprise.example.toml`](../examples/fleet-console/enterprise.example.toml) for the complete architecture and configuration template.

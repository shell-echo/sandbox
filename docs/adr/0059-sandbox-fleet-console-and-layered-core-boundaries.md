# ADR 0059: Sandbox Fleet Console and Layered Core / Addon Architecture Boundaries

- Status: Accepted (Phase 1: Core/Addon layering guard + Solo optional read-only sanitized Fleet Console; Phases 2–6 deferred to independent gates)
- Date: 2026-12-24

## Context

`sandbox` encompasses a lean container/pod runtime core, contract-locked
multi-tenant Enterprise control planes, and optional browser-facing operator
tools. Operators running multiple composable workspaces need an optional,
read-only, sanitized operational overview of sandbox resource inventory, health
posture, isolation profile, warm-pool watermarks, idle duration, and
quarantined runtime records.

Without strict structural and security boundaries, adding an operational
console risks:

- **Core Bloat & Coupling**: Developers who only want Sandbox Core (`sandbox
  serve` or the Go runtime packages) should never have to configure, run, or
  even link console code or static web assets.
- **Business-Logic Leakage**: Introducing business task/thread models, user or
  org directories, billing/pricing rules, caller aggregate operation ledgers,
  or consumer-specific platform adapters violates the repository's pure
  infrastructure scope.
- **Control-Plane Contamination & Production Bypass**: Reusing Local
  `/composable/*` middleware (notably `middleware.RequireScope` /
  `RequireAnyScope`, which intentionally fail open when no Principal is
  installed for legacy `/instances` dev mode) or initializing Local
  Composable/Live/UDS components in `application.mode = "production"` would
  create authentication bypasses and violate fail-closed production invariants.
- **Sensitive Data Exposure & Lifecycle Interference**: Reusing `instance`,
  Docker engine, or internal persistence structs on the wire risks leaking
  container IDs, host paths, internal IPs/subnets, daemon diagnostics, or
  secrets. Calling runtime drivers synchronously on HTTP requests or refreshing
  `LastActivity` during observation would couple console availability to
  workload health and defeat idle-slot reclamation.

## Decision

### 1. Repository Layering Map & Unidirectional Dependency Rules

Preserve all existing Go package paths and locked contract directories (zero
package moves or renames to protect contract locks and downstream Go imports).
Codify the repository's layered architecture and enforce unidirectional
dependencies via automated CI import-guard tests
(`internal/archguard/import_guard_test.go`, covering direct `Imports`,
transitive `Deps`, `TestImports`, and `XTestImports`):

| Layer | Packages / Directories | Responsibility & Boundary |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `blocks/`, `capabilities/`, `driver/`, `podruntime/`, `guestagent/`, `storage/`, `instance/`, `internal/composable/`, `internal/egresscore/`, `internal/egressgateway/`, `internal/egressrelay/`, `internal/netpolicy/`, `internal/warmpool/`, `internal/recordingwebm/`, `server` (root lifecycle), `server/api/` | Standalone sandbox execution engine, workspace storage, capability orchestration, controlled egress, warm pool, and Local `/instances` + `/composable/*` transport. Must stay independently usable with zero addon dependencies. |
| **Shared Foundation Primitives** | `config/`, `logger/`, `option/`, `profiles/`, `internal/secretfile/`, `internal/telemetry/` | Cross-cutting configuration, logging, low-cardinality metrics, and runtime profile definitions shared by Core and Enterprise entrypoints. Must never import Optional Addons. *(Note: `config/` retains its pre-existing `provider/admission` validation dependency under the zero-move rule; `internal/fleet` core and `server/fleet` therefore accept typed options and MUST NOT import `config/`.)* |
| **2. Enterprise Control Plane** | `provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`, `internal/workloadpki/`, `internal/workloadtlsagent/`, `internal/secretref/`, `internal/breakglass/`, `internal/artifactverify/`, `internal/backup/`, `internal/rollout/` | Contract-locked Provider and Product APIs, streaming gateway, process wiring, and Phase-6 security/operations primitives. Provider, Product, and RoleProcess stay isolated from Local `instance/`, `driver/`, `internal/composable/`, and Optional Addons. |
| **3. Optional Addons** | `productweb/`, `internal/fleet/`, `internal/fleet/solosource/`, `server/fleet/` | Strictly optional, default-off browser BFFs and operational consoles. Fleet static UI assets are embedded solely inside `server/fleet/` and are completely omitted from the binary when compiled with `-tags nofleet`. |
| **4. Verification, Contracts & Gates** | `contract/`, `product-contract/`, `compatibility/`, `internal/contractlock/`, `internal/conformance/`, `productphase3gate/`–`productphase6gate/`, `qualification/`, `benchmarks/`, `e2e/` | Immutable contract definitions, lock verifiers, conformance runners, release qualification gates, and benchmarks. |

#### Enforced Unidirectional Import Invariants (CI Guard)

`internal/archguard` runs under both `go test ./...` and
`go test -tags nofleet ./...` (checking `Imports`, `Deps`, `TestImports`, and
`XTestImports` against the dynamic module path from `go list -m`) and fails CI
on any violation of:

1. **Core, Shared Foundation, Layer 2 & Layer 4 Never Import Addons**:
   Sandbox Core packages (`blocks`, `capabilities`, `driver`, `podruntime`,
   `guestagent`, `storage`, `instance`, `internal/composable`,
   `internal/egresscore`, `internal/egressgateway`, `internal/egressrelay`,
   `internal/netpolicy`, `internal/warmpool`, `internal/recordingwebm`, root
   `server`, `server/api`), Shared Foundation (`config`, `logger`, `option`,
   `profiles`, `internal/secretfile`, `internal/telemetry`), Layer 2
   (`gateway`, `internal/workloadpki`, `internal/workloadtlsagent`,
   `internal/secretref`, `internal/breakglass`, `internal/artifactverify`,
   `internal/backup`, `internal/rollout`), and Layer 4 Go packages
   (`internal/contractlock`, `internal/conformance`, `internal/productcontract`)
   MUST NOT import (directly
   or transitively) `productweb/...`, `internal/fleet/...`, or
   `server/fleet/...`.
2. **Locked Provider Isolation**: `provider/...` and `providerapi/...` MUST NOT
   import `instance/...`, `driver/...`, `internal/composable/...`,
   `product/...`, `productapi/...`, `productweb/...`, `internal/fleet/...`,
   `server/fleet/...`, or `server/...`.
3. **Locked Product Isolation**: `product/...` and `productapi/...` MUST NOT
   import `instance/...`, `driver/...`, `internal/composable/...`,
   `productweb/...`, `internal/fleet/...`, `server/fleet/...`, or `server/...`.
4. **RoleProcess & ProductWeb Isolation**: `roleprocess/...` MUST NOT import
   `instance/...`, `driver/...`, `internal/composable/...`, `server/api/...`,
   `productweb/...`, `internal/fleet/...`, or `server/fleet/...`.
   `productweb/...` MUST NOT import `internal/fleet/...`, `server/fleet/...`,
   `internal/composable/...`, `instance/...`, `driver/...`, or `server/...`.
5. **Fleet Core Purity (`internal/fleet` excluding `solosource`)**: MUST accept
   typed Go options/ports only and MUST NOT import (directly or transitively)
   `config/...`, `driver/...`, `instance/...`, `internal/composable/...`,
   `internal/fleet/solosource/...`, `provider/...`, `providerapi/...`,
   `product/...`, `productapi/...`, `productweb/...`, `gateway/...`,
   `server/...`, or deferred/sensitive packages (`internal/quota`,
   `internal/hibernation`, `internal/erasure`, `internal/governance`,
   `internal/breakglass`, `internal/secretref`, `internal/recordingwebm`).
6. **Fleet Server Isolation (`server/fleet`)**: MUST NOT import (directly or
   transitively) `server/api/...` (structurally preventing reuse of fail-open
   `middleware.RequireScope`/`RequireAnyScope`), `config/...`, `driver/...`,
   `instance/...`, `internal/composable/...`, `internal/fleet/solosource/...`,
   `provider/...`, `providerapi/...`, `product/...`, `productapi/...`,
   `productweb/...`, `gateway/...`, or deferred/sensitive packages
   (`internal/quota`, `internal/hibernation`, `internal/erasure`,
   `internal/governance`, `internal/breakglass`, `internal/secretref`,
   `internal/recordingwebm`). Root `server` (for the `server.Server` interface)
   and `internal/fleet` are permitted.
7. **Thin Solo Adapter Containment (`internal/fleet/solosource`)**: Bridges
   read-only `internal/composable` inventory and `internal/warmpool` stats into
   `internal/fleet` ports. MUST NOT directly import `driver/...`,
   `instance/...`, `config/...`, `provider/...`, `providerapi/...`,
   `product/...`, `productapi/...`, `productweb/...`, `gateway/...`, or
   `server/...`, and MUST NOT transitively depend on `driver/...`,
   `providerapi/...`, `product/...`, `productapi/...`, `productweb/...`,
   `server/...`, `internal/composable/live`, `internal/composable/recording`,
   `internal/composable/gateway`, `internal/composable/egress`,
   `internal/breakglass`, `internal/quota`, `internal/hibernation`,
   `internal/erasure`, `internal/governance`, or `internal/recordingwebm`.
8. **Build-Tag Stripping (`-tags nofleet`)**: Under `-tags nofleet`, neither `.`
   nor any package under `./cmd/...` (including test imports) may import
   (directly or transitively) `internal/fleet/...` or `server/fleet/...`.

---

### 2. Pure Infrastructure Positioning & Contract Immobility

- **Infrastructure-Only Domain**: Fleet observes generic sandbox infrastructure
  only: workspace lifecycle state, capability slot distribution, warm-pool
  watermarks, isolation posture, idle duration, quarantine/anomaly counts, and
  projection health.
- **Explicit Exclusions**: Fleet MUST NEVER introduce business task/thread
  models, end-user or organization directories, billing/pricing/invoice rules,
  caller aggregate operation ledgers, or consumer-specific platform adapters.
- **Non-Conflicting Port Naming**: Internal read-only data ports use
  `InventorySource`, `SourceDescriptor`, and `WarmPoolObserver` rather than
  `Provider` so they are never confused with the locked Provider Contract role.
- **Zero Contract & SDK Churn**: `contract/`, `product-contract/`,
  `compatibility/`, and ordinary Python/TypeScript `SandboxClient` SDKs remain
  untouched in Phase 1.

---

### 3. Deployment Matrix, Optional Assembly, Production Prechecks & Fault Isolation

| Deployment Mode | `[fleet]` Default | Assembly & Runtime Behavior |
| :--- | :--- | :--- |
| **Solo Development (`fleet.enabled = false`, default)** | Disabled | **Zero runtime Fleet overhead**: zero listeners, zero routes, zero projection state, zero background goroutines, zero required `[fleet]` auth fields. `sandbox serve` works identically to before. |
| **Solo Development (`fleet.enabled = true`)** | Opt-in | Starts an independent loopback-only HTTP listener (default `127.0.0.1:8088`, valid port `1..65535` excluding default HTTP port `80` so explicit host:port matching cannot collide with implicit browser `Host` omission; non-loopback cleartext addresses are rejected fail-closed). Requires valid `[fleet.auth]` admin credentials file (mode `0600`, distinct from `server.api_auth.credentials_file` with disjoint `token_sha256` sets) and an enabled Solo `InventorySource` (`composable.enabled = true`, with `server.api_auth.mode = "bearer_file"`). Fails closed at startup if any prerequisite is missing, if ports collide with API/Provider/Gateway/Live, or if compiled with `-tags nofleet`. |
| **Local Production (`application.mode = "production"`)** | Strictly Rejected | Both `config.loadViperWithRaw` (pre-commit) and `cmd` pre-mutation startup precheck **reject** `fleet.enabled = true` AND **any non-zero `[fleet]` / `[fleet.auth]` / `SANDBOX_FLEET_*` configuration** on the Local `sandbox serve` path. All existing fail-closed production rejections for Local Composable, Live, UDS Gateway, Egress, and plugins remain 100% intact. Production mode never initializes Local Manager, Live Authority, UDS Gateway, or an in-memory stub for Fleet, and never proxies `/composable/*`. |
| **Independent Role Commands (`product serve`, `provider serve`, `gateway serve`, `guest serve`) & Phase 6 Core Startup** | Rejected | Role commands reject `fleet.enabled = true`; `config.LoadPhase6CoreBytes` continues to reject any unknown/non-role `[fleet]` section. |
| **Enterprise Production (Future Phase)** | Independent Role | Will consume an independent read-only projection source (e.g., PostgreSQL read-replica / Valkey metadata snapshot) behind mandatory TLS (`https://`) and enterprise admin authentication. Not assembled in Phase 1. |
| **Unassembled / Incomplete Runtime** | Fail-Closed | Constructing `server/fleet` without a valid `AdminAuthenticator` or `Projection` fails immediately; handlers fail closed (`401`/`503`) if dependencies are nil. |
| **Stripped Core Binary (`go build -tags nofleet .`)** | Stripped at compile time | `cmd/fleet_disabled.go` compiles in place of `cmd/fleet_enabled.go`. Zero `internal/fleet` or `server/fleet` packages or embedded UI assets enter the binary. Starting with `fleet.enabled = false` succeeds normally; starting with `fleet.enabled = true` fails closed before any runtime/state mutation. |

#### Pre-Mutation Validation Order & Panic Isolation

- **Strict `[fleet]` TOML Parsing**: `[fleet]` is parsed with strict unknown-key
  rejection (matching `config/composable.go` raw-TOML validation) so typos or
  unsupported keys fail closed at config load time.
- **Pre-Mutation Startup Guard**: In `cmd/serve.go`, Fleet production precheck,
  `-tags nofleet` check, port-collision checks (`server.api.port`,
  `server.provider`, `composable.gateway.port` when Gateway or web capabilities
  are enabled, `composable.live.port`), and Fleet credentials validation run
  **before** `newRuntimeDriver`, `instances.Recover`, or `newComposableRuntime`
  so a misconfigured Fleet section never mutates containers or disk state.
- **Process Crash Isolation (`server.RunE`)**: Because `server.RunE` tears down
  all sibling listeners if any server stops unexpectedly, Fleet HTTP handlers
  and background projection goroutines MUST wrap execution in panic recovery
  (logging a sanitized error and marking projection `stale` or returning `500`
  without ever crashing the host process or terminating `api`).

---

### 4. Dedicated Authentication Domain & Hardened Browser Session Model

#### Independent Admin Auth Domain (Zero Fail-Open Reuse)

- Fleet owns a dedicated `[fleet]` configuration section (`[fleet.auth]` with
  `mode = "bearer_file"` and `credentials_file`). When `fleet.enabled = true`,
  missing, empty, relative, symlinked, non-`0600`, or malformed credentials
  refuse startup (fail-closed).
- Fleet **MUST NOT** import or call `server/api/middleware.RequireScope` or
  `RequireAnyScope` (enforced by CI import-guard rule #6).
- Credentials file schema (`version = 1`, max `64 KiB`, `DisallowUnknownFields`,
  trailing-data rejected):
  - `admins`: `1..64` entries; each entry requires:
    - `subject`: unique non-empty ASCII identifier (`1..128` chars, no
      whitespace/control chars);
    - `role`: strictly `"fleet_admin"`;
    - `token_sha256`: unique 64-char lowercase hex SHA-256 digest of the admin
      token (verified via `subtle.ConstantTimeCompare`);
    - `scopes`: non-empty slice (`len >= 1`), subset of `{"fleet:read"}`.
- **Credential-Domain Separation**: Local (`server.api_auth`), Product,
  Provider, and regular tenant tokens cannot authenticate to Fleet. Startup
  validation rejects sharing `fleet.auth.credentials_file` with
  `server.api_auth.credentials_file` via **both** cleaned/resolved path
  comparison AND `os.SameFile` (blocking hardlinks and case-insensitive APFS
  aliasing), and rejects any overlapping `token_sha256` digest across the two
  files. When Solo Fleet is active, the Local authenticator also installs a
  pre-commit reload validator so `SIGHUP` Local Auth rotations cannot introduce
  a `token_sha256` colliding with active Fleet admin credentials.
- **Credential Reload & Session Invalidation**: In Phase 1 Solo mode, Fleet
  credentials are loaded at startup; if reloaded (e.g., via `Reload()`), any
  active session whose backing `token_sha256` is removed or modified is
  immediately invalidated.

#### Minimal Login / Session Exchange & Uniform Protected Surface

- **Public Auth-Exchange Entrypoint (Minimal Shell Only)**:
  - `GET /login`, `GET /auth/login.js`, `GET /auth/login.css`, `GET /auth/logo.png`: minimal static
    sign-in form and brand icon with zero inline `<script>` or `<style>` (strict CSP
    compliant), zero Fleet console application code, and zero inventory data.
  - `POST /auth/session`: exchanges a valid Fleet admin token supplied in a
    single `Authorization: Bearer <token>` header (`1..4096` bytes, no
    whitespace/control chars; header cleared immediately after read; request
    body must be empty or `{}` with `Content-Type: application/json`, bounded
    to `<= 1024` bytes with `DisallowUnknownFields`, blocking form-encoded
    CSRF). Enforces per-listener login rate limiting (default `10/min`, burst
    `5`, returning `429`). On success, revokes any previously presented session
    cookie (anti-session-fixation), mints a fresh 256-bit random opaque session
    ID + 256-bit CSRF token, stores SHA-256 digests in a bounded server-side
    session table (`session_ttl`: default `30m`, range `1m..4h`; `idle_ttl`:
    default `15m`, range `1m..session_ttl`; `max_sessions`: default `64`, range
    `1..1024`, returning `503` if full after purging expired), sets the session
    cookie, and returns `201` `{principal, csrf_token, expires_at}`.
  - `GET /auth/session`: requires valid session cookie; returns sanitized admin
    subject, role, scopes, expiry, and the session's stable `csrf_token`
    (keeping multi-tab logout consistent without invalidating sibling tabs).
  - `DELETE /auth/session`: requires valid session cookie, exact `Origin`, and
    constant-time verified `X-CSRF-Token`; revokes the session immediately and
    expires the cookie (`204 No Content`).
- **Uniform Mandatory Session Gate (Pages + Static Assets + API)**:
  - Protected console page (`GET /`), all console static assets
    (`GET /assets/*`), and all read-only Fleet APIs (`GET`/`HEAD /api/v1/*`)
    share one mandatory session-verification boundary.
  - Unauthenticated requests to `/assets/*` and `/api/v1/*` always return
    `401 Unauthorized` JSON (`Cache-Control: no-store`). Unauthenticated
    requests to `GET /` return `401 Unauthorized` (CSP-clean minimal HTML with
    a plain `<a href="/login">` link when `Accept` negotiates `text/html`, JSON
    otherwise) — never serving console UI markup or JS/CSS to unauthenticated
    callers.
  - Requests to `/api/v1/*` with any HTTP method other than `GET` or `HEAD`
    return `405 Method Not Allowed` (evaluated **after** session verification so
    unauthenticated callers cannot enumerate endpoints/methods).
  - `Authorization` headers are **rejected** (`400`/`401`) on ALL routes other
    than `POST /auth/session` (including `/api/v1/*`, `/assets/*`, `/`, `/login`,
    `GET`/`DELETE /auth/session`).
  - Unknown or duplicate query parameters on any route are rejected with `400`.
  - **Zero Unauthenticated `/health` or `/metrics` Routes**: The Fleet browser
    listener exposes NO unauthenticated `/health` or `/metrics` endpoints in
    Phase 1. Tier 3 Prometheus metrics live in-process in `internal/fleet`; a
    dedicated authenticated/internal metrics listener belongs to the future
    Enterprise phase.
- **Exact Middleware Evaluation Order**:
  `PanicRecovery -> SecurityHeaders -> ConcurrencyCap -> HostAllowlist -> OriginAndSecFetchSite -> AuthHeaderHygiene -> SessionGate (401) -> RoleAndScopeCheck (403) -> MethodCheck (405) -> RouteAndQueryValidation (400/404)`.
- **Token & Cookie Hygiene**:
  - Admin tokens MUST NEVER appear in URLs, query strings, `localStorage`,
    `sessionStorage`, HTML markup, structured logs, metrics, or error
    responses. The login script clears the input value immediately on submit.
  - Session cookies are extracted via strict `singleCookie` validation:
    duplicate session cookies (cookie-tossing) are rejected fail-closed (`401`).
- **Anti-DNS-Rebinding (`Host`), `Origin`, `Sec-Fetch-Site` & `allowed_origins` Validation**:
  - `fleet.allowed_origins` entries MUST be exact `<scheme>://<host>:<port>`
    (no path, query, fragment, userinfo, trailing slash, or wildcard):
    - In Solo cleartext HTTP mode: ONLY literal loopback IPs
      (`http://127.0.0.1:<port>` or `http://[::1]:<port>`) matching the
      configured `fleet.port` are permitted. Non-loopback IPs, `0.0.0.0`, `::`,
      `localhost` DNS names, and `https://` are rejected fail-closed. Defaults
      to `["http://" + net.JoinHostPort(fleet.host, port)]`.
    - In TLS/Production mode: ONLY `https://` origins are permitted.
  - **Exact Single `Host` Allowlist**: Every request must carry a single valid
    `Host` header exactly matching `net.JoinHostPort(fleet.host, port)` or the
    canonical host:port of an entry in `fleet.allowed_origins` (rejecting
    missing, duplicate, malformed, or trailing-dot `Host` headers with `403`).
  - **Exact `Origin` & `Sec-Fetch-Site`**:
    - If `Origin` is present (or multiple `Origin` headers exist), it must be a
      single exact match in `fleet.allowed_origins` (`null` is always rejected).
      `POST /auth/session` and `DELETE /auth/session` require `Origin`.
    - If `Sec-Fetch-Site` is present:
      - `/api/v1/*`, `/assets/*`, `/auth/session`: MUST equal `"same-origin"`
        (rejects BOTH `"cross-site"` AND `"same-site"` sibling-port attacks
        with `403`).
      - `GET /`, `GET /login`, `GET /auth/login.js`, `GET /auth/login.css`, `GET /auth/logo.png`:
        MUST equal `"same-origin"` or `"none"` (rejects `"cross-site"` and
        `"same-site"` with `403`).
  - **Mandatory Security Headers on Every Response**:
    - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`
    - `Cache-Control: no-store`
    - `Pragma: no-cache`
    - `X-Content-Type-Options: nosniff`
    - `X-Frame-Options: DENY`
    - `Referrer-Policy: no-referrer`
    - `Cross-Origin-Opener-Policy: same-origin`
    - `Cross-Origin-Resource-Policy: same-origin`
    - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
    - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (when TLS
      is active).
  - **HTTP Server Hardening Bounds**: `ReadHeaderTimeout: 5s`,
    `ReadTimeout: 10s`, `WriteTimeout: 15s`, `IdleTimeout: 60s`,
    `MaxHeaderBytes: 16 KiB`.
- **Solo Loopback vs Production HTTPS / Secure Cookie Boundary**:
  - Solo development strictly restricts cleartext HTTP to literal loopback
    hosts (`127.0.0.1`, `127.0.0.2`, or `::1`) and issues
    `sandbox_fleet_session` with `HttpOnly; SameSite=Strict; Path=/`. Phase 1
    explicitly rejects `TLSMode = true` fail-closed until a real TLS listener
    is wired in the Enterprise phase.
  - *Loopback Same-Host Cookie Trust Boundary*: Browser cookies are scoped by
    host regardless of port; neither `HttpOnly`, `SameSite=Strict`,
    `Sec-Fetch-Site`, nor `__Host-` prevents a browser from attaching a
    `127.0.0.1` cookie when navigating to another HTTP server running on
    `127.0.0.1:<other_port>`. Therefore, Solo operators MUST NOT host
    untrusted HTTP web apps on the same loopback IP as Fleet Console (bind
    Fleet to a dedicated trusted loopback IP or keep untrusted apps off
    `127.0.0.1` while `composable.gateway` uses `*.localhost`). Production /
    Enterprise deployments MUST use a dedicated hostname with HTTPS and
    `__Host-sandbox_fleet_session` (`Secure; HttpOnly; SameSite=Strict;
    Path=/`).

---

### 5. Data Classification & Three-Tier Isolation

| Tier | Scope | Allowed Data | Strictly Forbidden |
| :--- | :--- | :--- | :--- |
| **Tier 1: Runtime-Internal Reconciliation** | `internal/composable/store.go`, Docker labels, UDS/egress attachments | Raw `slot_id`, container IDs, `shared_volume`, `socket_rel_dir`, `egress_socket_rel_dir`, `egress_gateway.*` (internal IPs/subnets/container names/lease IDs), `owner_subject`, `session_id`, `network_id`, `workspace_key_hash`, host paths, daemon diagnostics | Never serialized directly onto Fleet wire responses or metrics. |
| **Tier 2: Fleet Sanitized Wire DTO** | `internal/fleet` DTOs served by `server/fleet` | Process-scoped HMAC-SHA256 opaque refs derived with a startup `crypto/rand` 256-bit key and domain separation: `ws_<32-hex>` over `(tenant_id, workspace_id)`, `slot_<32-hex>` over `(slot_id)`, `qslot_<32-hex>` over `(quarantined_slot_id)`, `tenant-<16-hex>` over `(tenant_id)`; `workspace_generation`; monotonic projection `revision`; closed enums (`state`, `isolation_profile`, `health_status`, `access_mode`, `error_category`); sanitized `capability_type` & `egress_policy_alias`; `idle_seconds` (`>= 0`, relative to `as_of`), `memory_limit_bytes`, `warm_hit`, `pinned`, `active_stream`, `created_at`, `updated_at`, warm-pool counters | `backend container ID`, `pod_uid`, `runtime_uid`, host filesystem paths, raw internal endpoints/IPs/subnets, raw node names, `owner_subject`, `session_id`, `shared_volume`, `network_id`, `socket_rel_dir`, `egress_socket_rel_dir`, `egress_gateway.*`, `workspace_key_hash`, raw daemon diagnostics, credentials/tokens/secrets, and any tenant content (files, terminal text, screenshots, frames, browser state). |
| **Tier 3: Low-Cardinality Prometheus Metrics** | `internal/fleet` in-process metrics collector (closed vocabulary) | Fixed counters/gauges with strictly bounded enum labels: `freshness` (`fresh`\|`stale`), `completeness` (`complete`\|`partial`), `source_status` (`available`\|`degraded`\|`unavailable`), `workspace_state`, `isolation_profile` (`standard`\|`hardened`\|`microvm`\|`unknown`), `capability_kind` (`coding`\|`browser`\|`desktop`\|`web_ide`\|`full`\|`custom`\|`unknown`) | `tenant_id`, `tenant_hash`, `workspace_id`, `workspace_hash`, `slot_id`, `operation_id`, free-text error strings, arbitrary custom capability names. |

#### Closed Field Normalization Rules (Honest `unknown`, Zero Guessing)

- **`isolation_profile`**:
  - Docker with `oci_runtime` `""` or `"runc"` -> `"standard"`
  - Docker with `oci_runtime` `"runsc"` -> `"hardened"`
  - Docker with `oci_runtime` `"kata"`, `"kata-runtime"`, `"kata-qemu"`,
    `"kata-clh"`, `"kata-fc"` -> `"microvm"`
  - Docker with `"sysbox-runc"`, Fake driver, or any unrecognized runtime ->
    `"unknown"`
- **`error_category`**: Closed enum (`"none"`, `"runtime_error"`,
  `"capacity_exceeded"`, `"network_error"`, `"recovery_required"`, `"unknown"`).
  Raw `LastErrorCode` strings are mapped through a closed classifier and never
  passed through verbatim.
- **`capability_type`**: Built-in preset IDs (`coding`, `coding-dev`,
  `browser`, `desktop`, `full`, `vscode`, `jupyter`) or validated lowercase
  alphanumeric plugin IDs (`^[a-z0-9][a-z0-9_-]{0,62}$`); anything else maps
  to `"unknown"`. In Tier 3 Prometheus metrics, all non-built-in plugin IDs
  collapse into `capability_kind="custom"`.
- **`egress_policy_alias`**: `"none"` when no policy is attached; otherwise
  validated policy ref identifier (`^[a-z0-9][a-z0-9_-]{0,62}$`) or
  `"restricted"` — never raw hostnames, IPs, subnets, or upstream proxy URLs.

---

### 6. Read-Only Projection Consistency, Freshness, API Contract & Bypass Isolation

#### Zero Lifecycle Interference (Bypass Isolation)

- Fleet HTTP handlers **never** invoke container/runtime drivers directly; they
  read exclusively from a bounded, rebuildable in-memory `Projection`.
- `composable.Manager` exposes a narrow read-only `ObserveInventory()` method
  (containing no Fleet imports):
  1. Reads `store.ListWorkspaces()`, `store.ListQuarantined()`, and
     `store.NeedsRecovery()` under `Store.RLock` (never calling
     `TouchSlotActivity`, `PinSlot`, `Ensure`, `Attach`, `Hydrate`, or drivers).
  2. Copies `slotActivity`, `slotPins`, and the `slotActiveProbe` function
     reference under a brief `Manager.mu` lock, then **releases `Manager.mu`
     before invoking `slotActiveProbe`** to guarantee zero lock-order inversion
     with Gateway/Live/Recording subsystems.
- Optional state-change notifications from `Manager` use a non-blocking
  callback/channel (`drop-on-full` sets `rebuildNeeded = true`). When
  `fleet.enabled = false`, no hook is registered (`nil` -> zero overhead).
- Fleet enforces independent hard bounds: `max_workspaces` (default `512`, max
  `4096`), `max_quarantined` (default `256`, max `2048`), `max_tombstones`
  (default `1024`, TTL `5m`), `max_event_queue` (default `256`),
  `min_sync_interval` (default `1s`), `sync_interval` (default `5s`),
  `stale_after` (default `15s`), and `max_concurrent_requests` (default `32`,
  returning `429` on overload without ever affecting the main control plane).

#### Projection Consistency, Ordering & Pagination

- **Known Source Inventory**: `expected_sources` is fixed at startup from the
  registered `InventorySource` list.
- **Per-Source Single-Flight Serialization**: Each source executes at most one
  in-flight fetch at a time, stamped with a monotonic per-source attempt
  sequence, eliminating out-of-order overwrite races between event-triggered
  syncs and periodic full rebuilds.
- **Deterministic Sort-Before-Truncate**: Before applying `max_workspaces`,
  records are sorted deterministically by `(state_rank, resource_ref)` where
  `state_rank` orders anomalies first (`outcome_unknown=0, failed=1,
  destroying=2, creating=3, ready=4, destroyed=5, unknown=6`). If truncated,
  `truncated = true` and `completeness = "partial"`.
- **Tombstones**: When a full rebuild observes that a previously known
  `resource_ref` has disappeared, it removes it from the active inventory and
  records a bounded tombstone (evicted after `tombstone_ttl` or oldest-first
  above `max_tombstones`); detail lookups return `404`.
- **Freshness & Completeness Envelope**: Every `/api/v1/*` response includes:
  `projection: { as_of, revision, freshness ("fresh"|"stale"), completeness ("complete"|"partial"), truncated, coverage: { expected_sources, available_sources, sources: [...] } }`.
  `idle_seconds` on every slot is computed deterministically as
  `max(0, int64(as_of.Sub(last_activity).Seconds()))`.
- **Stable Multi-Key Cursor Pagination**: Cursor encodes
  `(state_rank, resource_ref, filter_digest)` in base64url (bounded `<= 256`
  bytes). Resumption selects items with
  `(item.state_rank, item.resource_ref) > (cursor.state_rank, cursor.resource_ref)`.
  Malformed, oversized, or filter-mismatched cursors return `400`.

#### Read-Only Fleet API Contract (`GET` / `HEAD` Only)

| Endpoint | Allowed Query Parameters | Response Summary |
| :--- | :--- | :--- |
| `GET /api/v1/overview` | *(none)* | `projection`, workspace counts by state/isolation/health, slot counts by state/capability, warm-pool watermarks (ready/claim hits/cold fallbacks/create errors, or `available: false` when unconfigured), quarantined summary counts. |
| `GET /api/v1/workspaces` | `state`, `isolation_profile`, `capability`, `quarantined` (`true`\|`false`), `anomaly` (`true`\|`false`), `limit` (`1..200`, default `50`), `cursor` | `projection`, `items` (sanitized workspace summaries), `next_cursor`, `total_matched` (count within the projected snapshot; UI pairs with `completeness`/`truncated` banner). |
| `GET /api/v1/workspaces/{resource_ref}` | *(none)* | `projection`, sanitized single-workspace detail (`resource_ref`, `tenant_alias`, `workspace_generation`, `revision`, `state`, `isolation_profile`, `health_status`, `egress_policy_alias`, `anomaly`, `created_at`, `updated_at`, and sanitized `slots[]` with `slot_ref`, `capability_type`, `slot_generation`, `state`, `access_mode`, `idle_seconds`, `memory_limit_bytes`, `warm_hit`, `pinned`, `active_stream`, `egress_policy_alias`, `error_category`, `created_at`, `updated_at`). |

---

### 7. Deferred Evolution Boundaries (Strictly Out of Phase 1)

Each capability below is strictly excluded from Phase 1 and requires its own
ADR, threat model, and qualification gate:

1. **Distributed Quotas & Durable Metering**: `internal/quota` and
   `internal/telemetry.UsageMeter` are NOT wired into core lifecycle or
   represented as cross-restart distributed truth in Phase 1.
2. **Single-Generation Cold/Warm Hibernation & Verifiable Erasure**:
   `internal/hibernation` and `internal/erasure` are NOT wired into core
   lifecycle or Fleet in Phase 1.
3. **Enterprise K8s Execution Closure & Production Fleet Sources**: Multi-node
   Kubernetes execution closure and Enterprise PG/Valkey read-only Fleet
   sources belong to a separate Enterprise phase.
4. **Independent Break-Glass Sensitive Content Access**: Thumbnails,
   screenshots, `frame_capture`, terminal transcripts, live RFB/WebRTC viewing,
   and recording playback are categorically forbidden in Fleet Phase 1. Even
   `internal/fleet/solosource` MUST NEVER bind or invoke `SlotFrameCapturer`,
   `RecordingSource`, `SlotExecutor`, `SlotPTYOpener`, `SlotRFBOpener`,
   `SlotLiveMediaDriver`, or `SnapshotStore` archive readers (reinforced by
   CI import-guard rule #7). Any future Break-Glass content access MUST remain
   an independent audited plane and MUST NEVER weaken, bypass, or duplicate the
   ADR 0054 secret and break-glass controllers.
5. **Fenced Emergency Write Operations**: Destroy, compliance erasure,
   hibernate, wake, emergency network cut, and grant revocation are strictly
   absent in Phase 1 (`GET`/`HEAD` read-only API only). Any future emergency
   write surface requires authoritative generation fencing, dual approval where
   applicable, and a durable infrastructure operation ledger.

## Consequences

- Sandbox Core remains lean, standalone, and provably free of console/addon
  imports across both production and test code via CI import-guard tests and
  `-tags nofleet` compilation.
- Solo developers experience zero behavioral or configuration change by default
  (`fleet.enabled = false`), while operators who opt in gain a hardened,
  sanitized, zero-CDN read-only operational console that cannot leak internal
  runtime identifiers or interfere with workload idle reclamation.
- Locked Provider and Product contracts, production fail-closed gates, and
  existing SDK clients remain 100% untouched.

# ADR 0064: Enterprise Production Fleet Console (HTTPS, OIDC/mTLS, Dual-Approval Break-Glass, Immutable Ledger & Low-Cardinality Metrics)

- **Status**: Accepted
- **Date**: 2026-12-25
- **Supersedes / Extends**: Extends ADR 0054 (Break-Glass Controller), ADR 0059 (Core/Addons & Fleet Boundaries), ADR 0060 (Optional Fleet Capabilities), ADR 0063 (Kubernetes Single Execution Model)

## Context

ADR 0059 and ADR 0060 intentionally restricted the Fleet Console to Solo
development mode (`application.mode = "development"`, loopback cleartext HTTP,
in-process `solosource`/`solocontrol`) and rejected `[fleet]` fail-closed under
`application.mode = "production"`.

With Track 3 completed (authoritative quotas & durable WAL metering in ADR 0061,
cold/warm hibernation & verifiable physical erasure in ADR 0062, and the
Kubernetes single execution model + sanitized `k8ssource` in ADR 0063),
Enterprise production deployments now require a production-hardened, strictly
optional Fleet Console that unlocks `application.mode = "production"` without
ever initializing Local Composable, Local Live Authority, or UDS Gateway in
production and without touching Sandbox Core (`-tags nofleet`) or locked
Provider/Product contracts.

## Decision

### 1. Explicit Deployment Mode Boundary (`fleet.mode`)

- Add `fleet.mode` (`""` / `"solo"` default vs `"enterprise"`).
- Default `fleet.enabled = false` remains **100% inert** (zero listeners, zero
  routes, zero background goroutines, zero required auth configuration).
- Under `application.mode = "production"`:
  - Any `fleet.mode = "solo"` (or unset) configuration, stray `[fleet]` table,
    or `SANDBOX_FLEET_*` environment variable continues to fail closed with an
    explicit rejection.
  - `fleet.mode = "enterprise"` with `fleet.enabled = true` is unlocked ONLY
    when ALL production security gates pass:
    1. **Mandatory TLS (`[fleet.tls]`)**: clean absolute `cert_file` and
       `key_file`, TLS 1.2+ with AEAD cipher suites (TLS 1.3 preferred),
       `https://` canonical exact `allowed_origins` (zero wildcards, zero
       cleartext HTTP), `__Host-sandbox_fleet_session` (`Secure; HttpOnly;
       SameSite=Strict; Path=/`) session cookies, and
       `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
    2. **Enterprise Admin Authentication (`[fleet.auth]`)**:
       - `oidc_jwt`: offline compact JWS verification (`RS256` / `ES256` /
         `EdDSA` using Go stdlib crypto; strictly rejects `alg=none`, `HS*`,
         unknown `kid`, expired/future claims, or missing `sub`/`jti`) against
         pinned `oidc_issuer`, `oidc_audience`, mode-0600 `oidc_jwks_file`,
         `role=fleet_admin`, and closed Fleet scopes.
       - `mtls`: mandatory `tls.client_ca_file` (`RequireAndVerifyClientCert`)
         mapped via a mode-0600 `credentials_file` policy pinning SPIFFE URI SAN
         or exact Subject CN (and optional leaf SHA-256 certificate pin) to
         `fleet_admin` + closed scopes.
       - `bearer_file`: strict mode-0600 SHA-256 digest file (disjoint from any
         other API credential file).
    3. **Independent Enterprise Read-Only Sources (`[fleet.enterprise_source]`)**:
       assembles ONLY independent Enterprise sources (e.g., `internal/fleet/k8ssource`
       wired to `[runtime.kubernetes]`). Production Fleet NEVER constructs a
       Local Composable Manager, Local Live Authority, or UDS Gateway.
    4. **Mandatory Durable Hash-Chained Audit Ledger (`fleet.audit_log_file`)**:
       required whenever any optional capability (`ops`, `frame_preview`,
       `live`, `playback`) is enabled in Enterprise mode. Every entry carries a
       monotonic `sequence`, `prev_hash`, and `entry_hash` (SHA-256 chain),
       enforces **write-before-publish** (`RecordStrict`: write + `fsync` +
       atomic mode-`0600` `.head` checkpoint sidecar before advancing in-memory
       state; any I/O failure faults the ledger fail-closed), acquires an
       exclusive local `flock`, and verifies both full hash chain and `.head`
       checkpoint on startup (detecting in-place tampering AND silent tail
       truncation).
    5. **Cryptographic Dual-Approval Break-Glass (`[fleet.breakglass]`)**:
       when any sensitive capability (`frame_preview`, `live`, `playback`) is
       enabled in Enterprise mode, `require_breakglass_ticket = true` is
       mandatory AND a cryptographic `BreakGlassVerifier` must be wired:
       - `ed25519_dual_approval`: verifies signed tickets carrying distinct
         `requester_id` and `approver_id` Ed25519 signatures (strict separation
         of duties — self-approval fails closed), exact `actor_subject`,
         `capability`, `resource_ref` (and `slot_ref` when scoped),
         `reason_sha256`, bounded TTL, and atomic single-use replay consumption
         persisted to a mode-0600 `O_NOFOLLOW` + exclusive `flock` + `fsync`
         single-writer ledger file (multi-replica deployments inject a shared
         transactional `BreakGlassVerifier` or ADR 0054 controller adapter).
       - Composition-root ADR 0054 bridge (`cmd/fleet_breakglass_adapter.go`,
         `//go:build !nofleet`): adapts `fleet.BreakGlassVerifier` to the
         separate operator-owned `internal/breakglass.Controller` without
         `internal/fleet` or `server/fleet` ever importing `internal/breakglass`
         and without weakening ADR 0054's single-use consumption guarantees.
    6. **Session Lifetime & Hot Reload**:
       - OIDC JWT sessions cap browser session & cookie expiry strictly to
         `min(sessionTTL, jwt.exp)` without extending via auth clock skew.
       - `sandbox fleet serve` watches `SIGHUP` to hot-reload OIDC JWKS, mTLS
         policies, or bearer credential files atomically (preserving the prior
         active set on error and immediately purging revoked sessions and bound
         resources on success). Server TLS cert/key rotation uses standard
         rolling pod restart.
       - Standard `sandbox fleet serve` runs read-only Kubernetes inventory out
         of the box and fails closed if `[fleet.capabilities.*]` toggles are
         enabled without injected Enterprise capability controllers (custom
         Enterprise composition roots pass controllers via `EnterpriseFleetOptions`).

### 2. Dedicated Low-Cardinality Prometheus Metrics Listener (`[fleet.metrics]`)

- Optional independent listener (`server/fleet.MetricsServer`) serving ONLY
  `GET`/`HEAD /metrics` via `internal/fleet.Metrics.WritePrometheus`.
- Enforces closed-enum labels exclusively (zero `tenant_id`/`hash`,
  `workspace_id`/`hash`, `slot_id`, `PodIP`, `PodUID`, `NodeName`, or raw error
  strings), `Cache-Control: no-store`, strict Host allowlist, concurrency cap,
  and loopback-only HTTP or explicit TLS binding.

### 3. Strict Layer Isolation & `-tags nofleet` Preservation

- `internal/fleet` and `server/fleet` depend only on Go standard library +
  `internal/fleet` / `internal/secretfile` / `server`; they NEVER import
  `internal/breakglass`, `config`, `driver`, `instance`, `internal/composable`,
  `provider`, `product`, or `productweb`.
- All Enterprise Fleet assembly (`cmd/fleet_enterprise.go`,
  `cmd/fleet_breakglass_adapter.go`) is guarded by `//go:build !nofleet` so
  `go build -tags nofleet` continues producing a zero-console pure Core binary.
- Locked contracts (`contract/`, `product-contract/`, `compatibility/`, `sdk/`)
  remain 100% untouched.

## Consequences

- Enterprise operators can run a production-grade HTTPS Fleet Console with
  OIDC/mTLS admin authentication, cryptographic dual-approval Break-Glass
  governance, tamper-evident durable operation ledgers, Kubernetes multi-node
  inventory visibility, and low-cardinality Prometheus scraping under
  `application.mode = "production"`.
- Solo development mode, pure Sandbox Core (`-tags nofleet`), and existing
  Provider/Product control planes retain full backward compatibility and zero
  added runtime overhead when Fleet is disabled.

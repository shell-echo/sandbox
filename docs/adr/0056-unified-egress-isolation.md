# ADR 0056: Unified Network Isolation and Controlled Egress Architecture

- Status: Accepted (P0–P3 core, unified transparent gateway, telemetry/quotas/K8s sidecar, and Scoped API Relay implemented; concrete MicroVM driver deferred pending first runnable MicroVM backend)
- Date: 2026-12-21

## Context

`sandbox` currently maintains two distinct outbound network enforcement paths:

1. **Local Composable UDS Egress** (`internal/composable/egress/`): keeps slot
   containers in `NetworkMode="none"` and proxies HTTP/HTTPS over a per-slot
   host Unix Domain Socket (with optional `sandbox-egress-bridge` loopback
   forwarder and `HTTP_PROXY`/`HTTPS_PROXY`). It provides `allowlist` and
   `public_web` modes, `denied_hosts`, single-resolution DNS via
   `internal/netpolicy`, mandatory TLS ClientHello SNI verification, redirect
   re-validation, active tunnel teardown on detach/destroy, and optional
   host-side `upstream_proxy`. However, it is non-transparent (workloads that
   ignore proxy environment variables—including the locked `profiles/browser`
   image—cannot reach the proxy), relies on same-kernel Linux host UDS mounts
   (failing on macOS Docker Desktop/VirtioFS and multi-node Kubernetes), and
   lacks raw-tunnel byte/rate quotas, DNS/connection QPS caps, and structured
   egress audit events.
2. **Provider Restricted-Egress Gateway** (`provider/network/restricted/`,
   `provider/browser/network/gateway/`, ADR 0022): provisions a dedicated
   `internal=true` Docker bridge and an unprivileged `scratch` gateway
   container (`USER 65532:65532`, `net.ipv4.ip_unprivileged_port_start=0`,
   `--cap-drop ALL`, read-only rootfs) serving synthetic authoritative DNS
   (`:53`), HTTP (`:80`), and TLS SNI (`:443`) over an explicit operator uplink.
   It is 100% transparent to workloads (zero proxy env vars, zero `iptables`,
   zero `CAP_NET_ADMIN`) and portable across Linux Docker, macOS Docker Desktop,
   and Kubernetes, but currently supports only `allowlist` on fixed ports
   80/443 without active tunnel drain on revocation, byte/rate quotas, or
   structured audit events.

Maintaining two divergent policy engines causes drift between local
development and production, prevents transparent cross-platform egress, and
leaves production observability and abuse controls incomplete.

## Decision

### 1. Canonical Shared Policy & Enforcement Core (`internal/netpolicy` + `internal/egresscore`)

Keep `internal/netpolicy` as the low-level hostname/IP/CIDR safety library
(no leases, quotas, audit, or container runtime dependencies).

Introduce `internal/egresscore` as the single shared policy and enforcement
core with strict inward-pointing dependencies (importing only the Go standard
library and `internal/netpolicy`; never importing `config`, Docker, HTTP
routers, or Provider/Product wire DTOs):

- **Concrete core primitives** (avoiding interface soup):
  `CompiledPolicy`, `TunnelRegistry`, `MeteredConn`, `TokenBucket`,
  `QPSLimiter`, and `BoundedAuditQueue`.
- **Focused narrow interfaces**:
  `Resolver`, `Dialer`, `AuditSink`, `MetricsRecorder`, and `Revoker`.
- **Versioned canonical `PolicyDigest`**: computed over deterministic sorted
  UTF-8 JSON including schema version, `mode` (`allowlist` | `public_web`),
  normalized `allowed_hosts`, `denied_hosts`, `allowed_ports`,
  `allow_redirects`, `upstream` placement and `upstream_resolve_dns`, and
  effective quota limits.
- **Provider compatibility invariant**: existing
  `provider/network/restricted.Policy.Digest()` remains untouched so locked
  Provider labels, fixtures, and state snapshots do not drift; Provider
  adapters carry both legacy and unified digests during migration.

### 2. Explicit Transport Selection (Zero Silent Fallback)

All runtimes select one explicit transport mode:

- `none` (default): `NetworkMode="none"`, zero egress containers, zero bridges,
  zero egress readiness latency, preserving the lean `coding` cold-start and
  RAM baseline.
- `restricted_gateway` (primary cross-platform & production restricted-egress
  transport): per-slot / per-allocation dedicated `internal=true` network +
  unprivileged transparent gateway sidecar/container.
- `uds_proxy` (Local Composable Linux-only optional transport): same-kernel
  host UDS + explicit proxy semantics, continuing to fail fast on macOS Docker
  Desktop and non-local/cross-VM Docker engines.

The Provider (`contract/`) and Product (`product-contract/`) wire contracts
remain unchanged: callers continue to pass only opaque policy references.

### 3. Per-Slot Isolation & Protocol Boundaries for `restricted_gateway`

- **Per-slot default granularity**: each slot/allocation receives its own
  `internal=true` bridge and dedicated gateway container so peer slots in the
  same workspace cannot communicate laterally, revocation of one slot never
  disrupts another, and quotas/audits map unambiguously to one slot.
- **Transparent protocol enforcement**:
  - **DNS (`:53` UDP/TCP)**: synthetic authoritative responses returning the
    gateway's internal IP for allowed A queries only, empty/no-bypass for AAAA,
    `REFUSED` for disallowed names, strict RFC 6891 OPT validation, never
    forwarding arbitrary recursive queries from workloads.
  - **HTTP (`:80`)**: validates `Host` against policy, single-resolution DNS on
    gateway, rejects bare IPs and non-public answers; redirects are returned to
    the client so subsequent hops re-enter DNS/Host/SNI enforcement.
  - **HTTPS (`:443`)**: bounded `ClientHello` SNI peek (<= 64 KiB) validated
    against policy, single-resolution DNS, end-to-end TLS passthrough (no
    default MITM).
  - **Explicit port discipline**: P1 listens strictly on `[80, 443]` and
    rejects unlisted ports; future non-standard ports require explicit per-port
    gateway listeners (synthetic DNS is never misrepresented as arbitrary L4
    forwarding).
  - **QUIC / DoH / IPv6**: P0/P1 do not route UDP 443 (HTTP/3) or unmanaged
    browser DoH; all IPv4 and IPv6 DNS answers (including Happy Eyeballs) must
    pass the full blocked-CIDR set (RFC1918, loopback, link-local,
    `169.254.169.254`, CGNAT, ULA, NAT64 `64:ff9b::/96`, IPv4-mapped IPv6)
    before dialing verified IP literals only.

### 4. Cross-Platform Revocation, Lifecycle State Machine & Recovery

Unify revocation behind one `Revoker` interface (`Revoke(ctx, Target, Reason)
(Receipt, error)`) bound to `(lease_id, generation, fence)`:

- **Docker (Linux & macOS Docker Desktop)**: mark lease revoked in controller ->
  optionally disconnect gateway `uplink` -> `ContainerStop` (`SIGTERM`,
  triggering gateway in-process bounded drain: reject new connections, close
  active tunnels, flush final audit events) -> forced stop on drain deadline ->
  `ContainerRemove` -> `NetworkRemove` -> `Absent` inspection confirmation.
  Never expose insecure host ports or use `docker exec` as a control channel.
  Timeouts or ambiguous Docker API outcomes fail closed with
  `ErrOutcomeUnknown`.
- **Kubernetes / multi-workload control planes**: control-plane-only mTLS
  management endpoint (unreachable from workload NetworkPolicy), idempotent
  fence-checked drain returning zero active tunnels, with Pod deletion as hard
  fallback.
- **Release state machine**:
  `ACTIVE -> REVOKING -> DRAINED -> WORKLOAD_STOPPED -> GATEWAY_REMOVED ->
  NETWORK_REMOVED -> ABSENT` (with `OWNERSHIP_CONFLICT` halting deletion on
  label/endpoint drift).
- **Gateway crash**: fail closed (never fall back to default Docker bridge);
  mark allocation unavailable until cleanly rebuilt.

### 5. Docker IPAM, Uplink Hardening & Fast Readiness

- **Dedicated supernet & `/29` per-slot subnets**: replace hash-only `/28`
  allocation with an operator-configured dedicated RFC1918 supernet carving
  `/29` subnets (network, bridge gateway, egress gateway, workload, reserved).
  Allocation checks existing Docker networks and visible host routes, enforces
  in-process locking and cross-process lease tracking, performs bounded
  deterministic collision retry, verifies post-create IPAM, and applies short
  post-release quarantine before reuse.
- **Dedicated `uplink` hardening**: operator-owned uplink network must forbid
  workload attachment and arbitrary non-sandbox containers, disable unneeded
  ICC and IPv6, publish no host ports, and pair host firewall blocks for cloud
  metadata (`169.254.169.254`), Docker socket, and management subnets with
  in-gateway `netpolicy` checks (defense in depth against Docker `127.0.0.11`
  internal name resolution).
- **Explicit `upstream_proxy` placement**: model upstream placement explicitly
  as `host_uds` (valid only for `uds_proxy`), `control_plane`, or `network`.
  `restricted_gateway` rejects container-local loopback (`127.0.0.1`) and
  undeclared host gateways; `upstream_resolve_dns` is included in `PolicyDigest`
  and permitted only for trusted proxy placements.
- **Readiness vs liveness separation**: keep legacy Provider
  `profiles/browser/gateway` image healthcheck untouched to preserve locked
  Provider tests; new unified gateway images use immediate readiness probing
  (`start-period=0`, short interval) without `docker exec` or host-to-container
  UDS so slot startup stays fast while remaining fail-closed.

### 6. Production Quotas, Structured Audit & P3 Scoped API Relay

- **Layered quotas (`MeteredConn`)**: enforce per-tunnel TX/RX/total byte caps,
  idle/max lifetimes, and context-aware token-bucket bandwidth limits across
  raw HTTP, TLS, CONNECT, and WebSocket streams, plus per-slot/workspace DNS
  QPS, connection QPS, and concurrency caps.
- **Structured audit & low-cardinality telemetry**: emit bounded, sanitized
  audit events (never logging URL paths/queries, headers, cookies, or secrets;
  prioritizing critical `deny`/`revoke`/`quota`/`error` events over sampled
  `allow` events) alongside strictly low-cardinality Prometheus metrics (no
  `tenant_id`, `workspace_id`, `slot_id`, or full `host` labels).
- **P3 Secret-Free Credential Injection (Scoped API Relay)**: keep ordinary web
  browsing end-to-end TLS with zero MITM. Inject credentials only through a
  dedicated Scoped API Relay bound by `PolicyDigest` to fixed upstream
  hostnames and `method`/`path` allowlists, sourcing secrets from role-owned
  registries/KMS. Zero-custom-CA HTTPS relays require an operator-owned public
  DNS suffix with publicly trusted certificates (`.internal` HTTPS cannot claim
  public CA trust without installing a platform CA).

## Phased Rollout

- **P0**: Land `internal/egresscore` (`PolicySpec`, `CompiledPolicy`,
  versioned `PolicyDigest`, `UpstreamPlacement`, `DialContext`, `MeteredConn`,
  `TokenBucket`, `QPSLimiter`, `TunnelRegistry`, `Revoker`, `BoundedAuditQueue`)
  with race-tested unit coverage and zero breaking changes to existing surfaces.
- **P1**: Unify shared gateway runtime on `internal/egresscore`, add Docker
  `/29` IPAM allocator + `ContainerStop` bounded drain + fast readiness, and
  wire `restricted_gateway` into Local Composable and Provider adapters
  (verified on both Linux Docker and macOS Docker Desktop).
- **P2**: Enable full layered byte/bandwidth/DNS quotas, structured audit sink
  export, low-cardinality metrics, crash/recovery fault-injection gates, and
  Kubernetes Sidecar + NetworkPolicy reference manifests.
- **P3**: Implemented dedicated Scoped API Relay (`internal/egressrelay`,
  `cmd/sandbox-egress-relay`, `profiles/egress-relay/Dockerfile`, and
  `deploy/kubernetes/egress-relay/`) for secret-free fixed-origin HTTPS API
  access. `internal/egresscore` remains transport-neutral; concrete
  Firecracker/Kata MicroVM runtime adapters are intentionally deferred until
  the repository ships a runnable, testable MicroVM execution backend (no
  speculative stubs).

## Explicit Non-Goals

1. P1 transparent gateway covers only explicitly listened policy ports
   (`[80, 443]`), not arbitrary L4 transparent forwarding.
2. `.internal` HTTPS API relays cannot offer zero-CA-config public TLS trust.
3. Container-level network isolation does not claim MicroVM-grade
   `hostile_workload_isolation` on a shared Linux kernel.

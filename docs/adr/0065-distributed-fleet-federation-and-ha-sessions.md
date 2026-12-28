# ADR 0065: Distributed Multi-Cluster Fleet Aggregation, Federated Cross-Node Management & HA Shared Sessions

- **Status**: Accepted
- **Date**: 2026-12-28
- **Extends**: ADR 0059 (Core/Addons & Fleet Boundaries), ADR 0060 (Optional Fleet Capabilities), ADR 0063 (Kubernetes Single Execution Model), ADR 0064 (Enterprise Production Fleet Console)

## Context

ADR 0064 delivered the standalone Enterprise HTTPS Fleet Console (`sandbox fleet serve`) with single-cluster read-only Kubernetes inventory (`k8ssource`), OIDC/mTLS auth, Ed25519 dual-approval Break-Glass, hash-chained durable `AuditLedger`, and low-cardinality `/metrics`.

Operators running distributed production fleets need three additional capabilities without compromising Sandbox Core (`-tags nofleet`), Solo simplicity, or locked Provider/Product contracts:

1. **Multi-Cluster & Multi-Node Inventory Aggregation**: Observe workspaces across multiple Kubernetes clusters and/or multiple remote Sandbox clusters/nodes from one central Fleet Console without opaque-reference collisions or raw host/cluster-URL leakage.
2. **Federated Cross-Node Remote Management**: Execute optional generation-fenced emergency operations (`revoke-access`, `detach`, `destroy`), on-demand frame previews, live RFB/terminal viewing & takeover, and Seekable WebM recording playback across remote clusters/nodes through a hardened, target-bound Hub→Peer protocol.
3. **Multi-Replica HA Browser Sessions**: Share administrator browser sessions across multiple Fleet Console Hub replicas behind a session-affinity load balancer via Redis/Valkey with atomic global capacity, sliding idle expiry, and reliable cross-replica revocation.

## Decision

### 1. Atomic Inventory + Route Publication & Stable Scoped Identity

- **`Projection` as Single Publication Point (`internal/fleet/routing.go`)**:
  - `Projection` atomically publishes both visible sanitized workspaces (`workspaces`, `byRef`) and an internal-only routing map (`routes`) in the same immutable `projectedSnapshot`.
  - Internal `ResourceBinding{SourceID, SourceEpoch, ClusterAlias, WorkspaceHandle, SlotHandle, WorkspaceGen, SlotGen, ObservedAt}` NEVER enters browser DTOs.
  - Narrow `TargetResolver` interface (`ResolveWorkspaceTarget`, `ResolveSlotTarget`) resolves workspace, slot, source ownership, and source health in one atomic read lock and returns an immutable value copy (never holding locks across I/O).
  - Duplicate or contradictory bindings within or across sources are rejected fail-closed; future-skewed `ObservedAt > now + 30s` marks the source degraded rather than poisoning `prevAsOf`.
- **Collision-Free Scoped HMAC Refs (`internal/fleet/redact.go`)**:
  - Single-source Solo mode retains exact v1 derivation (`fleet-ws-v1`, `fleet-slot-v1`, `fleet-rec-v1`, `fleet-tenant-v1`) for 100% backward compatibility.
  - Multi-source / federated sources (`SourceDescriptor.ScopedRefs = true`) derive collision-free length-prefixed v2 refs bound to Hub-configured `SourceID` (which must be unique and never reused across different peers):
    - `WorkspaceRefScoped(sourceID, tenantHandle, wsHandle)` (`ws_<32-hex>`)
    - `SlotRefScoped(sourceID, wsHandle, slotHandle)` (`slot_<32-hex>`)
    - `RecordingRefScoped(sourceID, recHandle)` (`rec_<32-hex>`)
    - `TenantAliasScoped(sourceID, tenantHandle)` (`tenant-<16-hex>`)
  - Enterprise supports an optional mode-`0600` `fleet.redaction_key_file` (32-byte raw or 64-char hex key) so multi-replica Hubs share deterministic refs across restarts/replicas.
  - `ClusterAlias` is strictly an explicit Hub-configured display slug (`^[a-z0-9][a-z0-9-]{0,31}$`), never derived from Peer payloads, hostnames, kubeconfigs, or NodeNames, and never used as a Prometheus metric label.
  - Peer restarts with a new `SourceEpoch` automatically invalidate prior bindings, delegations, and grants without heuristic rebinding.

### 2. Multi-Cluster Kubernetes & Federated Peer Sources

- **Multi-Cluster Native Kubernetes (`[[fleet.enterprise_source.kubernetes_clusters]]`)**:
  - Supports up to 32 named Kubernetes clusters (mutually exclusive with legacy single-cluster `kubernetes_enabled = true` to avoid ambiguous double-collection).
  - Each cluster wires a distinct `k8ssource.Source` with unique `Name: "k8s-" + cluster.ID`, `SourceID: "k8s-" + cluster.ID`, `ClusterAlias: cluster.ID` (or configured `cluster_alias`), and `ScopedRefs: true`.
  - Native `k8ssource` remains **strictly read-only** (Pod `SlotGeneration` is never misused as an authoritative workspace write fence).
- **Federated Remote Peers (`[[fleet.enterprise_source.peers]]`)**:
  - Static Hub-Spoke topology (up to 32 peers). No dynamic peer self-registration and no peer-to-peer chaining (production `PeerServer` rejects recursive `federation.Router` wiring).
  - Every peer provides a `fleet.InventorySource` AND optional focused capability interfaces (`PeerOpsClient`, `PeerFrameClient`, `PeerLiveClient`, `PeerRecordingClient`).
  - **Production Agent Boundary (ADR 0064 preserved)**: Enterprise `PeerServer` (deployed via `sandbox fleet peer` or `cmd.NewEnterpriseFleetPeerAssembly`) wraps ONLY independent Enterprise sources and explicitly injected Enterprise controllers; in `application.mode = "production"`, it NEVER constructs Local Composable Manager, Local Live Authority, or UDS Gateway.

### 3. Two-Layer Governance, Target-Bound Ed25519 Delegation & Replay Protection

- **Layer 1 (Central Hub)**: Enforces HTTPS, OIDC/mTLS, RBAC scopes, CSRF, exact Origin, Break-Glass verification & single-use consumption, and durable `AuditLedger` **intent-before-dispatch + outcome-after-dispatch** linked by a shared `operation_id` (timeouts record `outcome_unknown`; destructive mutations are never blindly retried).
- **Immutable Execution Context**: Hub resolves the immutable `ResourceBinding` once and propagates `fleet.ExecutionContext` (`OperationID`, `ActorSubject`, `ApprovalDigest`, `Action`, `ResourceBinding`) via `context.Context` without breaking existing controller interfaces.
- **Layer 2 (Peer Enforcement)**:
  - Mutual TLS (pinned CA + peer service identity + Hub client certificate) plus optional mode-`0600` peer bearer token (when both are configured, BOTH are enforced — zero downgrade).
  - Every mutating or sensitive Hub→Peer call carries a short-lived (`<= 60s`) Ed25519-signed `DelegationToken` (`internal/fleet/federation/delegation.go`) binding `Version`, `Issuer`, `Audience` (`peerID`), `OperationID`, `Action`, `ActorSubject`, `SourceEpoch`, `WorkspaceHandle`, `SlotHandle`, `PeerSessionID`, `RecordingHandle`, `RecordingVersion`, `ExpectedWSGen`, `ExpectedSlotGen`, `AccessMode`, `ApprovalDigest`, `IssuedAt`, and `ExpiresAt`.
  - Hub never forwards browser cookies, OIDC JWTs, or raw Break-Glass tickets to Peers.
  - **Peer Atomic Deduplication**: `PeerServer` deduplicates `(Issuer, OperationID)` atomically across a bounded TTL window (`>= 120s`, max 4096 entries) for all mutating and session/catalog control calls (`ops/*`, `frame`, `live-sessions/*`, `recordings/list|start|finalize`): concurrent or repeated calls return `409 Conflict`, preventing replay within the 60s token validity window. Idempotent read-only `GET /recordings/{handle}/video` Range chunk requests carry fresh short-lived (`<= 30s`) `RecordingVersion`-bound Ed25519 delegations plus `If-Match` version pinning and intentionally bypass the mutating deduplication ring so high-frequency playback seeks can never evict or starve emergency ops or live revocations.

### 4. Immutable `RecordingBinding` & Hardened Streaming Transport

- `RecordingBinding{SourceID, SourceEpoch, RecordingHandle, RecordingVersion, WorkspaceRef, SlotRef, ContentType, SizeBytes}` is stored immutably in a pin-aware bounded LRU catalog keyed by Hub-scoped `hubRecRef`. Workspace migration or deletion never rebinds an existing recording; peer removal immediately revokes active grants/streams.
- **`internal/fleet/federation/httptransport` (leaf adapter)**:
  - `Proxy: nil` (ignores env proxies), `CheckRedirect` always returns `http.ErrUseLastResponse` (including on `coder/websocket` Dial), strict response byte limits, closed error mapping (zero peer URLs/IPs/TLS details leak to browsers).
  - Hub reconstructs all browser-facing wire DTOs (`ResourceRef`, `SlotRef`, `RecordingRef`, `SessionID`, `WebSocketPath`, `ConnectSubprotocol`, `VideoPath`) — peer URLs and peer connect tokens never reach the browser.
  - Frame previews enforce strict MIME allowlist (`image/png`, `image/webp`) and header/dimension validation (`<= 1920×1920`).
  - Seekable WebM playback (`httpRangeReadSeeker`) enforces `video/webm` allowlist, `Accept-Encoding: identity`, exact `206 Partial Content` + `Content-Range` consistency, `If-Match` version pinning (aborting on `412` if the recording changes mid-stream), bounded chunk reads, and bounded upstream range requests.

### 5. Honest HA Deployment Contract (Model A) & `server/fleet/redissession`

- **Model A — Session Affinity + Shared Browser Sessions**:
  - Browser sessions & CSRF tokens live in shared Redis/Valkey (`server/fleet/redissession`, a leaf package keeping `server/fleet` free of third-party dependencies).
  - Live WebSocket sessions and Playback Grants remain replica-local under load-balancer session affinity; on replica crash, browser login survives while in-flight Live/Playback grants expire cleanly and require re-issuance.
  - `fleet.ha_replica_mode = true` requires an explicit `fleet.replica_id`, `fleet.policy_revision >= 1`, shared `fleet.redaction_key_file`, tags every replica-local `AuditLedger` entry with `replica_id` + `op_id` (external log aggregation provides global query), and **fails closed** if sensitive capabilities are enabled without an injected `DistributedBreakGlassVerifier` (rejecting single-writer local file replay ledgers).
- **Context-Aware `SessionRepository` & Safe Locking**:
  - Context-aware `SessionRepository` (`Create`, `GetAndTouch`, `IsActive`, `Revoke`, `Count`) returns explicit errors; `DELETE /auth/session` returns `503` if `Revoke` fails (never fake `204`, and preserves the browser cookie on `503` so the operator can retry logout).
  - `Server` NEVER holds `playbackMu` across `IsActive` / Redis I/O; uses per-session revoke sequence tracking under `playbackMu` to prevent Grant-registration vs logout races without cross-admin interference.
  - Hashed `SessionKey` (`sha256(sessionID)` hex) is never double-hashed. Atomic Redis Lua scripts on hash-tagged keys (`fleet:{<prefix>}:sessions`, `fleet:{<prefix>}:deadlines`) enforce global `max_sessions` and monotonic sliding `min(ExpiresAt, LastSeenAt + IdleTTL)` expiry (`now >= deadline` expired; `IsActive` never refreshes `LastSeenAt`).
- **Three-Layer Revocation & Bounded Partition Residual**:
  1. Authoritative Redis `IsActive` check before WS upgrade, before Playback grant issue, and periodically (`<= 10s`) on active Live streams & upstream Range fetches.
  2. Fast-path Redis Pub/Sub revocation fan-out wired to `Server.revokeSessionBoundResources` via optional `SessionRevocationNotifier`.
  3. On Pub/Sub disconnect/reconnect or Redis liveness failure, Hub immediately re-verifies or fail-closed terminates active sensitive streams within `<= 15s`; Peers enforce a hard control lease ceiling (`<= 60s`).
- **Credential Identity Without Resurrection**:
  - Solo `AdminAuthenticator` retains exact process-local delete-and-re-add revocation semantics.
  - Enterprise multi-replica sessions bind `(CredentialFingerprint, PolicyRevision)` where `PolicyRevision` is a shared monotonic revocation epoch so deleting and re-adding a credential never resurrects prior sessions: Bearer and mTLS derive `CredentialFingerprint` deterministically from credential identity + scopes (with `role` enforced as the fixed `fleet_admin` invariant during policy parsing), while OIDC derives it deterministically from `(issuer, audience, kid, alg, SPKI)` while keeping the signed JWT's `role`, `scopes`, and `exp` immutable inside the session record.

### 6. Layer Containment & `-tags nofleet` Purity

- `internal/fleet` and `internal/fleet/federation` retain zero external third-party dependencies (placing `github.com/coder/websocket` strictly in leaf package `internal/fleet/federation/httptransport` and `github.com/redis/go-redis/v9` strictly in leaf package `server/fleet/redissession`; `server/fleet` retains zero `websocket` or `go-redis` dependencies).
- `internal/archguard` enforces containment rules for `internal/fleet/federation`, `internal/fleet/federation/httptransport`, and `server/fleet/redissession`, and `go build -tags nofleet` strips all Fleet, Federation, and Redis session packages completely.

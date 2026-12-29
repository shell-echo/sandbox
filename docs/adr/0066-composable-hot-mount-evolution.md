# ADR 0066: Composable Capability Hot-Mount Evolution (Cross-Kernel Transport, Preview Broker, Non-Disruptive K8s Attachment, and Single-Authority HA)

- **Status**: Accepted — Phase 0–5 implemented & verified; Phase 6 optional on-demand
- **Date**: 2026-12-29
- **Extends**: ADR 0056 (Unified Egress Isolation), ADR 0057 (Dual-Mode Architecture), ADR 0058 (Agent Sandbox Evolution), ADR 0059 (Core/Addons Boundaries), ADR 0061 (Quotas & Metering), ADR 0062 (Hibernation & Verifiable Erasure), ADR 0063 (Kubernetes Single Execution Model Closure)

## Context

The Local Composable capability layer (`internal/composable/`) successfully
decoupled heavyweight Agent capabilities (`browser`, `desktop`, `vscode`,
`jupyter`, custom plugins) from the lightweight `coding` base (`13 MiB` Alpine),
enforcing zero idle footprint (`0/0`), `WorkspaceSession` shared ownership,
per-slot UDS origin isolation, and instant mid-session revocation.

However, architectural review across runtime isolation, Kubernetes convergence,
and multi-replica operations exposed five structural limitations plus two
immediate security gaps:

1. **Immediate Security Gaps**:
   - `profiles/browser/capability.yaml` defaulted to `workspace.mount_mode: rw`
     on Docker, diverging from `driver/kubernetes/podruntime_spec.go` (`ro`) and
     exposing `/mnt/user-data` (`Makefile`, `.git/hooks`, source files) to a
     compromised Chromium renderer.
   - In `driver/kubernetes/podruntime_spec.go`, when `EnableBrowser: true`,
     `browser` listened for `/cdp/*` proxy traffic on Pod loopback TCP
     (`127.0.0.1:9223`) inside the shared Pod network namespace alongside
     untrusted `worker` code.
2. **File-Only Sibling Sharing**: Sibling containers share `/mnt/user-data` but
   cannot preview a `coding` dev server (`localhost:3000`) from `browser`
   without weakening `NetworkMode=none`, and lack a clean separation between
   user workspace files, read-only toolchains/extensions, and dependency caches.
3. **Mounted-Slot Cold-Start Latency**: `CanWarmPool()` rightly excludes mounted,
   UDS, and egress-policy slots to preserve tenant-free isolation, while Docker
   allocation still suffers avoidable serialization (`pullToken` around local
   `ImageInspect`, global `volPrepMu`, sequential gateway setup) and K8s lacks
   workspace-bound pre-warming.
4. **Linux-Only UDS Transport Coupling**: `SO_PEERCRED` + `/proc/<pid>/ns/pid`
   fails closed on macOS Docker Desktop, remote Docker engines, gVisor
   (`runsc`), Kata microVMs, and multi-node Kubernetes.
5. **Local vs. Production Split & Control-Plane Complexity**:
   `internal/composable/workspace.go` (~2600 LOC) intertwines state transitions,
   5 duplicated teardown pipelines, Docker-specific fields in `RichSlotAllocator`,
   9 in-memory concurrency maps, and single-host JSON+`flock` storage.

## Decision

Keep the locked Provider (`contract/`) and Product (`product-contract/`) v1 wire
contracts and `internal/archguard` unidirectional boundaries strictly intact.
Evolve capability hot-mounting from "spawn a sibling container" to
**"activate a scoped, revocable, isolation-bounded capability within a
Workspace"** governed by six non-negotiable invariants:

### Six Architectural Invariants

1. **Single Authoritative Write Domain per Workspace**: Concurrent writers must
   either belong to an explicitly declared shared trust domain (`dev-rw`) or use
   an explicitly opted-in, verified RWX storage profile. Untrusted domains
   (`browser`, `desktop`, third-party MCP, `view` viewers) never share a network
   namespace or writable workspace mount with `coding`.
2. **Non-Disruptive Attach by Default**: `AttachSlot` / `EnsureCapability` must
   never silently terminate running PTY sessions, stateful Python kernels, or
   background dev servers. Any topology change requiring recreation fails with
   explicit `409 Conflict (requires_workspace_recreate)` unless the caller opts
   in (`allow_recreate=true`).
3. **Transport Auth Is Not an In-Container Trust Root**: Never treat TLS keys
   placed inside the same UID/PID namespace as untrusted workload code as an
   independent cryptographic trust anchor. Enforce SPKI-pinned TLS 1.3 mTLS only
   across physically isolated key domains (K8s separate `supervisor` container
   with `ShareProcessNamespace=false`, or MicroVM isolated non-workload UID).
4. **Identity Before Workspace Data**: Preserve `CanWarmPool()` exclusions for
   mounted slots. Any execution unit that has received tenant or workspace data
   is single-use and never returned to a shared pool.
5. **PostgreSQL Single Coordination Authority + Runtime Fencing**: In
   multi-replica HA deployments, all correctness-critical state (leases,
   single-flight operation uniqueness, in-flight allocation barriers, active
   slot pins, transactional compensation outbox) resides in PostgreSQL paired
   with runtime-side identity fencing (immutable Docker `container.ID`, K8s
   `preconditions.uid`, `SlotGeneration`). Valkey is strictly optional
   soft-state acceleration (fast Pub/Sub revocation fan-out, activity coalescing)
   whose total loss never compromises correctness.
6. **Core Package Purity**: `internal/composable` root packages never directly
   or transitively import `driver/...`, `github.com/jackc/pgx/v5`,
   `github.com/redis/go-redis/v9`, or Optional Addons (`internal/fleet`,
   `server/fleet`, `productweb`). Concrete runtime and store implementations
   live in leaf adapter packages wired exclusively from `cmd/`.

### Five Converged Technical Pillars

1. **Cross-Slot Preview (`PreviewGrant` + L7 Broker) & 3-Tier Storage**:
   - Model cross-slot local preview as an explicit, non-read-only privileged
     `PreviewGrant` (`control` scope only) bound to
     `(WorkspaceID+Gen, SourceSlot+Gen, TargetSlot+Gen, TargetPort, Protocol, PolicyRevision, ExpiresAt)`
     with a hardcoded reserved-port denylist (`5900-5999`, `9222-9223`, `18080`,
     `8443-8444`), synthetic preview domain
     `p<port>-<lease8>.preview.sandbox.internal` (never `*.localhost` due to RFC
     6761), L7 `Origin`/`Sec-Fetch-Site` anti-DNS-Rebinding checks, and dual-end
     instant revocation via `ActiveConnRegistry`.
   - On Docker Alpine `coding`, inject a static read-only `/run/sandbox-shim`
     binary (0 RAM / 0 process when idle; spawned on demand only during active
     `PreviewGrant` via fixed `argv` and torn down immediately on EOF).
   - Separate storage into three tiers excluded from `/mnt/user-data` snapshots:
     Tier 1 immutable RO toolchains (`/opt/sandbox-toolchains/<id>`), Tier 2
     content-addressed immutable RO extensions (`/extensions/<digest>` with
     provenance verification), Tier 3 workspace-private dependency cache
     (`/var/cache/sandbox`, excluded from `browser` and `view` slots).

2. **Cross-Kernel Zero-Trust `SlotTransport` (`internal/slottransport`)**:
   - `linux_uds`: retain native Linux `runc` fast path (`openat(O_PATH|O_NOFOLLOW)`
     + `/proc/self/fd` + `SO_PEERCRED` + dual `/proc/<pid>/ns/pid`).
   - `docker_exec_mux`: universal cross-kernel Docker transport for macOS Docker
     Desktop, remote Docker, gVisor (`runsc`), and Kata-on-Docker using one
     persistent non-TTY `ContainerExecAttach(immutable_container_ID)` + strict
     8-byte Docker `stdcopy` framing (stderr isolated to audit logs) + `yamux`
     multiplexing + per-stream generation checks, keeping `NetworkMode=none` and
     zero ambient host TCP ports (without fake in-container TLS trust roots).
   - `pod_mtls`: multi-node K8s SPKI-pinned TLS 1.3 mTLS terminated by the
     physically isolated `supervisor` container + `X-Sandbox-Pod-UID` +
     `SlotGeneration`, forwarding to memory-backed `emptyDir` UDS.
   - `virtio_vsock_mtls`: native MicroVM `AF_VSOCK` + SPKI-pinned TLS 1.3 mTLS
     with guest shim isolated in a non-workload UID to defeat CID reuse.

3. **Tiered Low-Latency Activation (`Reuse -> Bundle -> Process -> Prepared -> Cold`)**:
   - Eliminate Docker serialization bottlenecks (`ImageInspect` fast path outside
     `pullToken`, per-volume ref-counted cancellable `volPrep` locks, parallel
     `errgroup` allocation, stateless `/29` egress gateway pre-warming).
   - On K8s, introduce workspace-bound `SlotPrepared` first (reusing ADR 0063
     `StateRestoreReady` with zero cross-tenant risk and zero CNI label-patch
     races). Any future tenant-free `WarmPodClaimer` must stay externalized
     with immutable dual-track `NetworkPolicy` (airgapped pool +
     egress-gateway-only pool with synchronous `<1ms` gateway policy binding),
     PG-first claim tracking, one-time irreversible `POST /v1/claim`, and strict
     never-return-to-pool destruction on failure.

4. **Non-Disruptive K8s Multi-Capability Placement**:
   - `vscode(view)` read-only: stateless external viewer calling `supervisor`
     `/v1/files/*` over mTLS+Ed25519 (0 extra containers).
   - `coding` + `vscode(control)` / `jupyter(control)`: co-located in the
     explicit `dev-rw` Pod trust domain with on-demand `supervisor`-managed
     backends listening only on container-private UDS (zero Pod Roll, zero RWX
     NFS); explicit RWX CSI remains opt-in for independent multi-Pod writers.
   - `browser` / `desktop` / untrusted MCP: isolated Peer `RuntimePod` in
     separate NetNS (default). When `EnableBrowser: true` is used in an explicit
     co-located `RuntimePod`, `CDPProxyHandler` binds exclusively to a
     `supervisor`+`browser`-only memory `emptyDir` UDS (`/run/sandbox-browser/cdp.sock`,
     never mounted in `worker` or `ExtraContainers`), with `supervisor` exposing
     authenticated `/v1/ext/cdp/*`; full removal of Chromium's internal loopback
     `:9222` listener in co-located Pods remains tracked behind Peer-Pod
     separation or a future `--remote-debugging-pipe` multiplexer.

5. **Incremental `internal/composable` Decomposition**:
   - Refactor in place first without introducing a generic `[]Effect` runtime
     framework: extract pure zero-I/O `lifecycle/` and `planner/` subpackages,
     intent-based CAS `StateStore`, single `SlotTeardownPipeline`,
     `RecoveryEngine`, and runtime-neutral `SlotRuntime` with opaque versioned
     `RuntimeRef`.
   - Place `dockerruntime/`, `k8sruntime/`, `pgstore/`, and optional
     `valkeynotify/` in leaf adapter packages assembled only by `cmd/`, backed
     by explicit `internal/archguard` root-purity assertions.

## Explicitly Rejected Alternatives

- Sharing container NetNS (`--network container:<pause>`) across untrusted
  sibling slots (`coding` + `browser` / `desktop`).
- Docker `rslave` bind-mount hot-injection into running WarmPool containers.
- Unprivileged in-Pod OverlayFS / FUSE lazy hydration.
- Mutating K8s Pod labels at Claim time to switch CNI `NetworkPolicy`.
- Synthetic `*.localhost` preview hostnames (bypassed by Chromium RFC 6761).
- Dual-authority PostgreSQL + Valkey lifecycle/pin coordination.
- Implicit destructive Pod Roll on `AttachSlot`.
- Relaxing Local `/composable/*` fail-closed production guards or mutating
  locked `contract/` / `product-contract/` v1 surfaces.

## Phased Rollout

- **Phase 0**: Security fixes (`profiles/browser` `ro` default, K8s private
  `browser-uds` CDP proxy + authenticated `supervisor` route) and low-risk
  Docker concurrency fixes (`ImageInspect` fast path, per-volume `volPrep`
  locking, followed by `allocator.go` `errgroup` parallelization and stateless
  `/29` gateway pre-warming).
- **Phase 1**: In-place `internal/composable` decomposition (`lifecycle/`,
  `planner/`, `StateStore`, `SlotTeardownPipeline`, `RuntimeRef`) + explicit
  `archguard` root purity check.
- **Phase 2**: Cross-kernel `internal/slottransport` (`linux_uds`,
  `docker_exec_mux`, `pod_mtls`).
- **Phase 3**: `PreviewGrant` + L7 `PreviewBroker` + Alpine `:ro`
  `/run/sandbox-shim`, 3-tier storage (`chunkstore` S3 multi-slot + persisted
  `/volumes` + immutable versioned extensions).
- **Phase 4**: `internal/composable/k8sruntime` + `SlotPrepared` + `dev-rw`
  non-disruptive IDE backend + external read-only `view` viewer.
- **Phase 5**: `internal/composable/pgstore` single-authority HA + optional
  `valkeynotify` in a dedicated production composition entrypoint.
- **Phase 6 (Optional)**: Externalized static-policy `WarmPodClaimer`,
  MicroVM `virtio_vsock_mtls` + `VMGenID`, and versioned `product-contract`
  evolution if required.

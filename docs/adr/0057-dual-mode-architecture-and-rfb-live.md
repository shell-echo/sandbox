# ADR 0057: Dual-Mode Sandbox Architecture (Solo & Enterprise Cluster) and Native RFB Live Protocol (`product-rfb.v1`)

- Status: Accepted for P0 implementation; P1–P2 phased roadmap
- Date: 2026-12-22

## Context

`sandbox` serves two operational footprints that share the exact same security
invariants (non-root `1000:1000`, zero exposed host/container ports, read-only
root filesystem compatibility, custom `chromium-seccomp.json`, fail-closed
configuration, and strict contract compatibility):

1. **Solo / Small-Team Single-Host Footprint**: A single laptop (macOS Docker
   Desktop or Linux) or single VPS running `sandbox serve` with **zero external
   infrastructure dependencies** (no mandatory PostgreSQL, Valkey, S3, or
   Kubernetes), backed by local file state and local Docker volumes, while
   delivering the full core experience (`coding`, `full`/`desktop`, 60fps RFB
   remote desktop, `<sandbox-viewer>`, controlled egress, and bounded resource
   quotas).
2. **Enterprise Multi-Tenant Cluster Footprint**: Horizontally scalable,
   stateless control-plane replicas backed by PostgreSQL + Valkey + S3 object
   storage + multi-node / Kubernetes execution pools + hardware/kernel-hardened
   runtimes (`gVisor` / `Kata` microVM), without requiring callers or Agent
   frameworks to rewrite their integration code.

The existing WebRTC VP8 desktop streaming path (`ffmpeg` software encoding +
`xdotool` / CDP screencast transcoding) exhibits blurred text, 300–600 ms
drag/cursor latency, dual-cursor artifacts, and black-screen reconnect on
`view <-> control` handoff. Native TigerVNC (`Xvnc`) + noVNC RFB provides crisp
pixel-exact text, 60fps incremental rectangle updates, hardware-scaled single
cursors, and 0ms view/control handoff.

## Architectural Principle: Dual-Mode Unified Semantics & Explicit Surface Boundaries

### Strict Control-Plane Surface Separation

Both deployment footprints share unified logical primitives, protocol profiles,
SDK clients, and `<sandbox-viewer>`, while strictly preserving the repository's
wire-contract boundaries:

- **Local Composable Surface (`sandbox serve`)** and **Locked Product/Provider
  Contracts (`contract/`, `product-contract/`)** are distinct wire surfaces:
  - Provider and Product wire DTOs never reuse Local `/instances` or
    `/composable/*` DTOs (e.g. Local `IssuedConnection` uses `slot`; Product
    Contract `ConnectionGrant` uses `session_id` and `capability_id`).
  - Loopback cleartext (`ws://127.0.0.1:...`, `http://127.0.0.1:...`) is
    permitted **only** on the Local development surface; Enterprise Production
    endpoints require TLS (`wss://`, `https://`) unconditionally.
  - **Contract Lock Governance**: P0 delivers `product-rfb.v1` on the Local Live
    Connection Authority, TypeScript/Python SDKs, and `<sandbox-viewer>` without
    modifying locked `contract/` or `product-contract/` files. Promoting
    `product-rfb.v1` into the locked Product Contract is an explicit versioned
    Product Contract change (updating OpenAPI, JSON Schemas, semantic rules,
    fixtures, lockfile, and conformance suite) in the Enterprise rollout phase.
    JSON Schema string permissiveness is never treated as contract parity.

### Pluggable Infrastructure Ports (Inward-Pointing Dependencies)

| Concern | Solo / Small-Team Adapter (Zero External Deps) | Enterprise Cluster Adapter (Stateless Multi-Replica) |
| :--- | :--- | :--- |
| **Control-Plane State & Leases** | Local atomic file store + in-process `live.Authority` | PostgreSQL 16 (durable authority) + Valkey 8 (shared leases, tickets, revocation fan-out, capacity) |
| **Execution Runtime** | Local Docker Engine (`driver/docker`) | Kubernetes Pod Driver / Multi-Node Provider Worker Pool |
| **Isolation Profile Routing** | `standard` (runc hardened), optional local `hardened` (`runsc` + Directfs) | `standard` (`runc`), `hardened` (`RuntimeClass: gvisor` with `systrap` + `Directfs`), `microvm` (`RuntimeClass: kata-clh-runtime-rs` / `kata-dragonball`, or `kata-qemu-runtime-rs` for GPU/CoCo) |
| **Workspace & Snapshot Storage** | Local Docker volume / POSIX directory + encrypted verified snapshots | `<tenant_id>/<workspace_id>` content-addressed `4 MiB` chunked S3 storage + per-tenant KMS envelope encryption (dedicated snapshot key domain) + `pin`-aware node cache + independent `/volumes` |
| **Outbound Egress** | `[composable.egress_gateway]` per-slot transparent gateway (`ADR 0056`) | CNI default-deny east-west `NetworkPolicy` + per-tenant egress policy catalog + controlled egress gateway with quotas & audit |
| **Live Streaming Gateway** | Embedded `live.Server` (`ws://127.0.0.1:8086/live/*`, dev-only) | Horizontally scalable stateless `gateway serve` (`wss://.../live/*`, mandatory TLS) routing to target execution node |
| **Client & UI Surface** | `SandboxClient` (TS/Python) + `<sandbox-viewer>` Web Component | Identical `SandboxClient` + `<sandbox-viewer>` Web Component (zero caller rewrite) |

---

## Phased Rollout Plan

### Phase P0 (Immediate Delivery): Native RFB Protocol, Interactive Desktop Image & `<sandbox-viewer>`

#### 1. Native Realtime Protocol: `product-rfb.v1`

- **Transport & Subprotocol Negotiation**:
  - Endpoint: `/live/rfb` (e.g. `ws://127.0.0.1:8086/live/rfb` on Local Live
    Server; `wss://.../live/rfb` on Production Gateway).
  - Browser clients pass `Sec-WebSocket-Protocol: product-rfb.v1, product-ticket.<ticket>`
    (never in query strings or cookies). The gateway extracts and clears the
    ticket before upgrade and replies with `Sec-WebSocket-Protocol: product-rfb.v1`,
    fully compatible with noVNC's `wsProtocols` negotiation.
  - Non-browser clients may pass `Sec-WebSocket-Protocol: product-rfb.v1` plus
    `Authorization: Ticket <ticket>`.
  - Enforces strict `Origin` checks, `Cache-Control: no-store`,
    `CompressionDisabled`, and never logs or reflects tickets in errors, close
    reasons, or telemetry.
  - Wire frames are strictly RFC 6143 binary RFB frames so both
    `<sandbox-viewer>` and standard noVNC clients interoperate without protocol
    hacks.

- **Full-Scope Authority Isolation & Explicit Authorization**:
  - `live.Authority` scopes all internal state (`activeLeases`, `nextFence`,
    `inputGates`, `revokedSlots`, `connsBySlot`) by the full 6-tuple
    `(tenant_id, workspace_id, workspace_generation, capability, slot_id, slot_generation)`
    so slot ID collisions across tenants or workspaces are impossible.
  - `ConsumeTicket` strictly verifies that every field of the `SlotBinding`
    returned by `SlotVerifier.VerifyLiveSlot` equals the immutable ticket
    snapshot before admission (failing closed with `ErrSlotUnavailable` on any
    mismatch).
  - `IssueConnectionRequest` and `UpdateConnectionModeRequest` require an
    explicit `AllowControl: true` authorization assertion from the admission
    layer (default `false`, fail-closed) so no internal caller can bypass
    view-only RBAC boundaries.

- **Zero Container Port Exposure (`SlotRFBOpener`)**:
  - Optional driver interface in `internal/composable`:
    ```go
    type SlotRFBOptions struct {
        Display string // default ":99"
        Port    int    // container-local Xvnc loopback port (5900..5999, default 5900)
        Socket  string // optional validated container-local UDS path
    }
    type SlotRFBStream interface {
        io.ReadWriteCloser
    }
    type SlotRFBOpener interface {
        OpenSlotRFB(ctx context.Context, slotID, resourceKind string, opts SlotRFBOptions) (SlotRFBStream, error)
    }
    ```
  - Docker implementation (`driver/docker/live_rfb.go`): invokes `/usr/bin/socat`
    directly with fixed argv (`STDIO`, `TCP4:127.0.0.1:<port>` or validated
    `UNIX-CONNECT:<socket>`, zero shell interpolation) via
    `startDirectInteractiveExec` and tags the process environment with a
    per-stream cryptographic `SANDBOX_RFB_TAG=<random-hex>`.
  - `Close()` closes stdin (`CloseWrite()`), closes the attach connection,
    waits briefly (150 ms) for clean `socat` exit, and performs a targeted
    `SANDBOX_RFB_TAG` kill sweep (`TERM` -> `KILL`) scoped strictly to that
    container and tag before awaiting termination, guaranteeing zero lingering
    forwarder processes on normal close, client disconnect, or revocation.

- **Incremental RFB 3.8 Framing Parser & DoS Bounds (`internal/composable/live/rfb_parser.go`)**:
  - Uses an incremental byte-stream reader layered over WebSocket binary frames
    so fragmented WebSocket frames and coalesced multi-message frames never
    desynchronize RFB message boundaries.
  - Strict bounded handshake validation:
    - ProtocolVersion: exact 12-byte `RFB 003.008\n` (rejects malformed or
      unsupported versions).
    - SecurityTypes: `1 <= numTypes <= 32`; requires `SecurityTypeNone (1)` on
      the container-local Xvnc hop; verifies 4-byte `SecurityResult == 0`.
    - `ClientInit`: 1 byte, gateway forces `shared-flag = 1` before forwarding.
    - `ServerInit`: validates framebuffer dimensions (`1..8192 x 1..8192`),
      validates `nameLength <= 4096` before reading.
  - Strict bounded normal-phase client->server message parsing (all counts/
    lengths checked as unsigned bounds BEFORE multiplication or allocation;
    any violation or unknown type immediately closes WebSocket with `1008`):
    - `0` `SetPixelFormat` (20 B): **Display** — forward.
    - `2` `SetEncodings` (`4 + 4*N`, `N <= 256`): **Display** — forward.
    - `3` `FramebufferUpdateRequest` (10 B): **Display** — forward.
    - `4` `KeyEvent` (8 B): **Input** — gated by `ExecuteFencedControl`;
      silently dropped in `view` mode. Tracks held keysyms (cap 64).
    - `5` `PointerEvent` (6 B): **Input** — gated by `ExecuteFencedControl`;
      silently dropped in `view` mode. Tracks active button mask + last `(x, y)`.
    - `6` `ClientCutText` (`8 + len`): handles both standard `uint32` length
      (`<= 256 KiB`) and Extended Clipboard negative signed `int32` length
      (explicitly rejecting `0x80000000` signed overflow and validating
      `uint64(-int64(signed)) <= 256 KiB`). **Input** — gated by
      `ExecuteFencedControl`; silently dropped in `view` mode.
    - `150` `EnableContinuousUpdates` (10 B): **Display** — forward.
    - `248` `ClientFence` (`9 + len`, `len <= 64`, 3-byte pad + 4-byte flags +
      1-byte length + payload): **Display/Sync** — forward.
    - `251` `SetDesktopSize` (`8 + 16*numScreens`, `numScreens <= 16`):
      parsed to exact boundary and dropped (matching `-AcceptSetDesktopSize=0`).
    - `252` `xvpClientMessage` (4 B): parsed and dropped (forbids remote power
      actions).
    - `255` `QEMUClientMessage`: reads submessage byte first; submessage `0`
      (Extended Key Event, 12 B total) is **Input** (gated by
      `ExecuteFencedControl`, dropped in `view` mode, tracks held keycodes up to
      64); any other submessage immediately closes with `1008` (unknown length).
    - Any other message type: immediately closes with `1008 Policy Violation`.

- **Zero-TOCTOU Dynamic `view <-> control` Switching & Ordered Stuck-Input Release**:
  - Strict lock hierarchy across `live.Authority`: **`gate.mu` -> `a.mu`**
    (never inverted), preventing deadlocks while guaranteeing linearizable
    ordering between control handover and input dispatch.
  - Whenever a `ControlLease` is **preempted (takeover)**, **released**, or
    **downgraded**, `Authority` holds the slot's `gate.mu` across:
    1. Invalidating the old lease/fence (blocking any further input from the old
       controller),
    2. Synchronously flushing the old controller's held keysyms, QEMU keycodes,
       and mouse buttons (writing synthetic `KeyEvent(down=0)` /
       `QEMUExtKey(down=0)` / `PointerEvent(buttonMask=0)` to the Xvnc stream
       with a bounded 250 ms write timeout; closing the stale stream on write
       error),
    3. Publishing the new lease/fence (for takeover) and releasing `gate.mu`.
    This proves that every synthetic key-up / button-up from the old controller
    reaches Xvnc **strictly before** the new controller can dispatch its first
    key-down or click.
  - On lease expiry (watchdog or synchronous input check) or client disconnect,
    the RFB connection likewise flushes held keys/buttons under `gate.mu` and
    downgrades to server-enforced `view` mode with zero black-screen disconnect.
  - Control-plane endpoint:
    `POST /composable/connections/:connection_id/mode`
    Body: `{ "access_mode": "view" | "control", "control_lease_id"?: "...", "control_lease_ttl_seconds"?: 30, "takeover"?: false, "release_lease"?: false }`.
    Re-verifies caller authentication, tenant + subject ownership,
    `composable:grant` scope for `"control"`, live slot readiness & generation
    via `SlotVerifier`, and performs the transition atomically inside
    `Authority.UpdateConnectionMode`.
  - Explicit connection revocation (`DELETE /composable/connections/:id`),
    slot/workspace revocation, or generation change immediately closes the RFB
    WebSocket with `1008 Policy Violation` and terminates the container `socat`
    forwarder.
  - Connection lifetime vs ticket lifetime: `ticket.expiresAt` bounds single-use
    ticket redemption; active connections enforce `ControlLease.ExpiresAt`
    (downgrading RFB to `view` or closing terminal/WebRTC control streams) plus
    slot-generation watchdogs and idle timeouts.

- **Honest Capability Discovery (`observation_features`)**:
  - Additively extends `ObservationFeatures` with:
    - `rfb: bool` (`true` only when `live.enabled`, `rfb_enabled`, a live
      `SlotRFBOpener` is wired, and the capability has an active X11 display),
    - `live_protocols: []string` (exact ordered protocols genuinely wired for
      this capability on the active host, e.g. `["product-rfb.v1", "product-terminal.v1"]`).

#### 2. Official Interactive Desktop Images (`profiles/full/` & `profiles/desktop/rfb/`)

- Preserves locked `profiles/desktop/image/Dockerfile` (Phase 5/6 reproducible
  Alpine manifest) untouched.
- Upgrades `profiles/full/` and adds `profiles/desktop/rfb/` with:
  - TigerVNC `Xvnc :99 -geometry "${DESKTOP_GEOMETRY:-1920x1080}" -depth 24 -rfbport 5900 -SecurityTypes None -localhost yes -AlwaysShared=1 -AcceptSetDesktopSize=0 -nolisten tcp`
  - Lightweight XFCE4 (`xfwm4` with compositing disabled, `xfce4-panel`,
    `xfce4-terminal`, `thunar`, `mousepad`, `adwaita-icon-theme`, `dbus-x11`,
    `fonts-dejavu-core`, `fonts-wqy-zenhei`)
  - Full GUI Chromium launched on `DISPLAY=:99` with
    `--remote-debugging-address=127.0.0.1 --remote-debugging-port=9222` (sharing
    the exact live browser window between Agent CDP and Human RFB desktop;
    supervised non-PID-1 so closing Chrome never kills Xvnc). Headless-only CDP
    (`FULL_ENABLE_X11=0, FULL_ENABLE_CDP=1`) retains headless Chromium.
  - Strict proxy env validation in entrypoint: accepts only `http://` or
    `https://` URLs with no embedded credentials (`@`), whitespace, or control
    characters before forwarding `--proxy-server`.
  - Note on CDP loopback scope: container-local `127.0.0.1:9222` is isolated to
    the container network namespace; for untrusted-code isolation, operators
    keep `coding` and `browser`/`desktop` in separate composable peer slots
    sharing only `/mnt/user-data` (and apply `isolation_profile = hardened/microvm`
    in P1).
  - Non-root `1000:1000`, zero `EXPOSE`, full `--read-only` rootfs compatibility
    (all XDG/XFCE/VNC/D-Bus/Chromium runtime dirs placed under `/tmp`),
    compatible with `profiles/browser/image/chromium-seccomp.json`, `frame_capture`,
    `product-desktop.v1`, and `product-terminal.v1`.

#### 3. Official Zero-CDN Framework-Agnostic Web Component (`<sandbox-viewer>`)

- Independent ESM package `sdk/viewer/` (`@shell-echo/sandbox-viewer`) bundling
  `@novnc/novnc`, `@xterm/xterm`, and `@xterm/addon-fit` locally (zero runtime
  CDN requests; Shadow DOM encapsulated styles).
- Framework-agnostic Custom Element with SSR/Node import safety
  (`typeof HTMLElement !== "undefined"` guards + explicit `defineSandboxViewer`).
- Routes standard `ConnectionGrant` (`element.grant = grant` / `element.connect(grant)`):
  - `product-rfb.v1` -> bundled noVNC `RFB` (`wsProtocols: ["product-rfb.v1", "product-ticket.<ticket>"]`,
    `scaleViewport = true`, `resizeSession = false`, <= 32x32 hardware-scaled
    single cursor, CJK/IME input, 0ms `readOnly -> viewOnly` toggle).
  - `product-desktop.v1` / `product-browser-live.v1` -> WebRTC VP8 + DataChannel.
  - `product-terminal.v1` -> bundled xterm.js + FitAddon.
- Public API: `grant`, `readOnly`, `theme`, `requireTLS`, `clipboardSync`
  (default `false`, opt-in + gated by `!readOnly`); methods `connect`,
  `disconnect`, `sendText`, `requestResync`, `enterFullscreen`,
  `exitFullscreen`, `focusInput`; events `sandbox-state`, `sandbox-revoked`,
  `sandbox-metrics` (`protocol`, `resolution`, `rttMs`), `sandbox-clipboard`.
- Security hygiene: ticket kept only in memory and wiped immediately on connect
  attempt; non-loopback TLS required unconditionally; all overlay strings set
  via `textContent` (no `innerHTML`); sanitized/truncated error and close reason
  strings; full teardown in `disconnectedCallback()`.

---

### Phase P1: Multi-Tenant Security Isolation (Shared Model Across Solo & Enterprise)

#### 3. Unified Tenant/Principal Boundary & Isolation Profile Routing

- First-class `(tenant_id, principal_id, scopes)` across workspaces, slots,
  volumes, snapshots, network policies, ControlLeases, live connections, and
  audit logs (Solo defaults cleanly to one local tenant; multi-tenant enforces
  strict owner/tenant authorization with `404` anti-enumeration).
- `isolation_profile` admission & routing (`standard` | `hardened` | `microvm`):
  - Docker `oci_runtime` (`runc` / `runsc` / `kata`) and Kubernetes
    `RuntimeClassName` (`gvisor` / `kata-clh-runtime-rs` / `kata-dragonball` /
    `kata-qemu-runtime-rs`), verified at startup; missing runtime support fails
    closed with zero silent downgrade to `standard`.
  - **Why NOT `kata-fc` for composable workspaces**: upstream Firecracker
    deliberately omits `virtio-fs`, `virtio-pmem`, and hotplug, which breaks
    shared `/mnt/user-data` directory mounting across peer slots and standard
    K8s PVC workflows. Use `kata-clh-runtime-rs` (Cloud Hypervisor: native
    `virtio-fs` + `virtio-pmem` DAX) or `kata-dragonball` (`inline-virtio-fs`,
    single-process ~15–20 MiB overhead) for general `microvm` workspaces, and
    `kata-qemu-runtime-rs` when GPU passthrough or Confidential Computing is
    required; reserve bare Firecracker (+ `OverlayBD`/`ublk` block images) for
    dedicated ephemeral/RL pools without shared directory volumes.
  - **`gVisor` (`hardened`) qualification**: configure `systrap` + `Directfs`
    to preserve small-file I/O throughput (`npm`/`go`/`git`), and gate
    GUI/Browser profiles (`desktop`, `browser`, `full`) on an explicit
    integration qualification check (verifying `/dev/shm`, `epoll`, `inotify`,
    Xvnc UDS, and Chromium launch); capabilities failing `gVisor` qualification
    route explicitly to `standard` or `microvm` without silent downgrade.
  - **Mandatory Kata production constraints**: every `microvm` Pod MUST declare
    explicit `limits.cpu` and `limits.memory` (avoiding Kata's inverted
    `1 vCPU / 2 GiB` default VM), include `RuntimeClass.overhead.podFixed` in
    quota accounting, forbid `subPath` volume mounts, lock down
    `io.katacontainers.config.*` Pod annotations via admission policy
    (Kyverno/Gatekeeper) + containerd shim allowlists, and deploy
    `kata-monitor` DaemonSet for VM-internal telemetry.

#### 4. Filesystem Isolation, Disk Hard Quotas & Verifiable Erasure

- Runtime disk hard quotas (Docker `storage-opt` / overlayfs pquota + tmpfs
  caps; K8s `ephemeral-storage` + PVC capacity limits).
- Physical storage isolation under `<tenant_id>/<workspace_id>/`: Solo local
  Docker volumes/POSIX with `O_NOFOLLOW`/root-confined path guards blocking
  symlink escape, cross-boundary hardlinks, device nodes, and SUID/SGID;
  Enterprise S3 + per-tenant KMS envelope encryption (`internal/secretref`).
- Idempotent, retryable Verifiable Erasure state machine:
  `DELETING -> COMPUTE_STOPPED -> VOLUMES_REMOVED -> SNAPSHOTS_PURGED -> KMS_DEK_SHREDDED -> ERASED`,
  emitting an immutable audit receipt only after post-delete verification
  confirms zero orphan volumes or snapshots.

#### 5. Multi-Tenant Network Isolation & Egress Governance

- Solo retains `[composable.egress_gateway]` (`ADR 0056`).
- Multi-tenant binds per-tenant authorized network policy refs (`air-gapped`,
  `allowlist`, `public_web`, tenant-dedicated `upstream_proxy`); callers can
  never inject arbitrary IPs/CIDRs/domains.
- Enterprise K8s enforces CNI default-deny east-west `NetworkPolicy` and routes
  all egress through the controlled gateway with tenant + slot bandwidth,
  connection, and DNS QPS quotas plus redacted audit logs.

---

### Phase P2: Cluster Scale, Elastic Scheduling & Cost Governance

#### 6. Pluggable Execution Backends & Horizontally Scalable Live Gateway

- Solo `driver/docker` remains first-class with zero K8s dependency.
- Enterprise Kubernetes Pod backend (`driver/kubernetes/`) implements the same
  focused optional slot/streaming interfaces with pool scheduling (`coding`
  high-density CPU pool, `gui` high-memory pool, `microvm` strong-isolation
  pool via `NodeSelector` / `Taints` / `Tolerations` / `RuntimeClassName`),
  mandatory `automountServiceAccountToken: false`, zero `kubectl exec` on the
  data plane (routing execution/file streaming through `guestagent`), and a
  startup crash reconciler converging DB truth against live Pods/networks.
- **Zero-Mutation WarmPool & Scheduling Discipline**: standby WarmPool Pods
  are 100% tenant-free and spec-identical; per-claim tenant bindings, env vars,
  and workspace hydration are injected strictly post-claim (never mutating
  PodSpec before scheduling, which would bypass warm pools into 10–90 s cold
  starts). Hydrating workspaces prefer source-node / cache-affinity placement;
  fresh placements use best-of-K sampling.
- Stateless multi-replica `gateway serve` validates tickets/leases via
  PostgreSQL/Valkey and routes live streams to target execution nodes over
  internal mTLS, with optional first-packet lazy auto-wake guarded by
  single-flight lease + `workspace_generation`.

#### 7. Four-Tier Atomic Quotas, Fenced Hibernation & Usage Metering

- **Four-Tier Atomic Quota Reservation Ledger** (`Global/Cluster -> Tenant -> Principal -> Workspace`):
  - Unified reserve/commit/rollback interface covering `max_workspaces`,
    `max_cpu`, `max_memory`, `max_gui_slots`, `max_storage`, and `max_egress`
    across create, attach, hydrate, and takeover operations (with sane Solo
    defaults).
- **Generation-Fenced Workspace-Persistent Cold Hibernation State Machine**:
  - `READY -> HIBERNATING -> HIBERNATED -> HYDRATING -> READY` guarded by
    monotonic `workspace_generation` and a distributed single-flight lease in
    PG/Valkey so stale writers are rejected and concurrent requests never
    double-hydrate.
  - **Honest Semantics**: P2 hibernation is **Tier 1 Workspace-Persistent Cold
    Hibernation** (preserving `/mnt/user-data` durably while releasing compute;
    in-memory processes/REPLs/browser tabs do not survive). Future Tier 3
    memory-snapshot hibernation plugs into the same generation-fenced state
    machine while keeping persistent `/volumes` strictly external references.
  - **Zero Policy-Gap Resume Gate**: `HYDRATING -> READY` MUST synchronously
    re-verify tenant/workspace/grant revocations and re-apply `restricted_gateway`
    + `egressrelay` policies **before** exposing the slot as `READY` (fail closed
    on any error).
  - Compute is destroyed **only after** snapshot archive SHA-256 digest, byte
    size, and entry count are verified in durable storage (local volume/archive
    on Solo; `4 MiB` content-addressed S3 chunks on Cluster); failed hydrate
    cleans up partial compute and reverts cleanly to `HIBERNATED`.
  - Single-use stateless Warm Pool containers are permanently bound on claim
    and never returned to the pool.
- **Low-Cardinality Telemetry vs Tenant Usage Metering**:
  - Prometheus metrics keep strictly fixed low-cardinality labels (never
    injecting `tenant_id`, `workspace_id`, or `slot_id` into metric labels or
    names).
  - Tenant billing/chargeback uses an independent append-only structured usage
    metering sink with idempotent `event_id`, time window, `tenant_id`, and
    source generation.
- **Cross-Mode Conformance Matrix & Negative Acceptance Gates**:
  - Shared conformance test suite verifying identical semantics across Solo and
    Enterprise backends for RFB fragmentation, control takeover ordering, lease
    expiry, revocation, hydrate races, quota rollback, missing runtime
    fail-closed, cross-tenant isolation, plus four mandatory negative security
    gates: (1) same-path cross-tenant isolation with zero inherited FD residue,
    (2) mismatched volume/snapshot bind rejection prior to runtime launch,
    (3) cross-tenant object-ID swap denial + audit under valid credentials, and
    (4) mid-download/mid-exec cancellation verifying zero surviving processes
    (`cgroup.events` `populated=0`), immediate revocation, and unified byte
    budget across retries.
  - Benchmarks across `runc` / `runsc` / `kata-*` report three timestamps
    (`restore/claim return`, `first file read`, `first compute completion`)
    alongside cgroup v2 `cpu.stat` throttling metrics.

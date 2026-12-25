# ADR 0061: Authoritative Four-Tier Quotas & Durable Infrastructure Metering (Phase 3A)

- Status: Accepted — Implementing Phase 3A
- Date: 2026-12-25
- Supersedes / Extends: [ADR 0057](0057-dual-mode-architecture-and-rfb-live.md) (P2 Quota & Metering foundations), [ADR 0059](0059-sandbox-fleet-console-and-layered-core-boundaries.md) (§7 Deferred Evolution #1)

## Context

`internal/quota` and `internal/telemetry.UsageMeter` were introduced as in-memory
building blocks in ADR 0057, and explicitly excluded from Phase 1 Fleet Console
assembly (ADR 0059 §7) until they could act as **crash-recoverable,
authoritative infrastructure primitives** rather than volatile counters.

Three concrete production gaps remained:

1. **Volatile Quota State & Drift**: `quota.Ledger` stored reservations only in
   process memory with unbounded retention of released entries and no startup
   reconciliation against live recovered workloads. A restart cleared all
   capacity accounting, while crashes between runtime teardown and quota release
   could permanently leak capacity.
2. **Volatile Metering Sink & Backpressure**: `telemetry.UsageMeter` stored
   deduplicated `UsageEvent` records only in memory without crash-safe
   write-ahead logging, cursor-based downstream export, or safe post-ack
   compaction. Once `maxSize` was reached, all new usage events failed closed
   with `ErrMeterBufferFull` with no durable drain path.
3. **Unwired Core Lifecycle Enforcement**: `internal/composable.Manager`
   enforced only coarse global/workspace slot and memory ceilings without
   four-tier (`Cluster -> Tenant -> Principal -> Workspace`) atomic
   reserve/commit/release fencing, deterministic slot runtime metering, or
   sanitized aggregate quota watermark reporting.

## Decision

Keep the locked Provider (`contract/`) and Product (`product-contract/`)
contracts untouched, keep `Sandbox Core` strictly pure infrastructure (zero
pricing, currency, billing plans, or consumer business logic), and preserve
unidirectional layering via dependency inversion.

### 1. Authoritative Four-Tier Quota Store & Reconciliation (`internal/quota`)

- **Pluggable Persistence Port (`quota.Store`)**:
  - `Load(ctx) (PersistedState, error)`
  - `Save(ctx, expectedRevision uint64, next PersistedState) error`
  - `Close() error`
  - `FileStore` provides crash-safe, mode-`0600` atomic temp-file + `fsync` +
    rename + directory `fsync` persistence for Solo/single-node deployments,
    enforcing an exclusive cross-process `flock` (`<path>.lock`), owner/nlink==1
    verification, `O_NOFOLLOW` symlink rejection, oversized state ceilings
    (`> 16 MiB`), and optimistic `expectedRevision` fencing. Enterprise
    deployments can supply a transactional PostgreSQL/Valkey `Store` without
    changing `Ledger` semantics.
- **Durable Write-Before-Commit & Deterministic Usage Recomputation**:
  - `OpenLedger(ctx, cfg)` loads persisted state, reaps expired uncommitted
    `StateReserved` holds, and recomputes all four tier usage aggregates
    (`Cluster`, `Tenant`, `Principal`, `Workspace`) deterministically from
    active reservations so persisted counters can never drift.
  - Every state mutation (`Reserve`, `Commit`, `Release`, `ReapExpired`,
    `Reconcile`) increments monotonic `Revision` and persists via `Store.Save`
    before updating in-memory state (fail-closed on I/O or revision conflict).
- **Bounded Terminal Retention**:
  - Released tombstones are capped by `MaxRetainedReleased` (default `4096`),
    evicting oldest released records first while never evicting active
    `StateReserved` or `StateCommitted` reservations.
- **Crash-Recovery Reconciliation (`Ledger.Reconcile`)**:
  - Reconciles persisted committed reservations against the authoritative list
    of live recovered workspaces and slots: releases orphaned committed holds
    whose runtime workloads no longer exist, and adopts untracked live
    workloads as committed reservations so restarted processes immediately
    enforce accurate four-tier ceilings.

### 2. Durable Append-Only Infrastructure Metering (`internal/telemetry`)

- **Crash-Safe JSONL WAL (`OpenUsageMeter(UsageMeterConfig)`)**:
  - Pure infrastructure consumption facts only (`cpu_core_seconds`,
    `memory_gib_seconds`, `gui_slot_seconds`, `storage_bytes`, `egress_bytes`)
    keyed by `(tenant_id, workspace_id, workspace_generation, idempotency_key)`.
  - Optional `FilePath` acquires an exclusive cross-process `flock`, opens with
    `O_NOFOLLOW | O_CREATE | O_RDWR`, verifies regular mode-`0600` + owner +
    `nlink==1` via `f.Stat()` + `os.Lstat()` + `os.SameFile`, enforces a unified
    `32 MiB` ceiling on both append/compaction and replay, writes a mandatory
    line-1 magic header (`sandbox-usage-wal/v1`) so non-WAL files (e.g., JSON
    credentials) can NEVER be truncated, poisons the WAL fail-closed on write,
    sync, or post-rename reopen errors, and `Sync()`s each appended
    `MeteredRecord` before acknowledging acceptance.
  - Startup replay validates every record strictly (including EOF per line); an
    incomplete trailing tail is truncated ONLY when line 1 matches the WAL magic
    header and `AllowPartialTailRecovery` is explicitly enabled (default `false`).
- **Cursor-Based Export & Safe Compaction**:
  - `ReadAfter(afterSeq uint64, limit int)` serves monotonic batches to
    external consumption/chargeback collectors, exposed via Local API
    `GET /composable/metering/events` and `POST /composable/metering/ack`
    behind the dedicated `composable:metering` scope.
  - `AcknowledgeUpTo(seq uint64)` durably checkpoints the acknowledged sequence
    and compacts acknowledged events to a fresh mode-`0600` WAL via atomic
    rename + directory `fsync`, preventing `ErrMeterBufferFull` while preserving
    bounded recent idempotency deduplication (`MaxDedupeKeys`) against duplicate
    replays.

### 3. Dependency-Inverted Core Lifecycle Wiring (`internal/composable` + `cmd`)

- **Zero Core-to-Addon or Core-to-Quota Tight Coupling**:
  - `internal/composable` defines focused optional port interfaces
    (`QuotaController`, `UsageSink`, `LifecycleMetrics`) using only
    `internal/composable` value types, keeping `internal/composable`,
    `internal/fleet/solosource`, and `internal/fleet/solocontrol` cleanly
    isolated under `internal/archguard`.
  - The composition root (`cmd/composable.go`) wires thin adapters backed by
    `*quota.Ledger`, `*telemetry.UsageMeter`, and
    `*telemetry.PlatformMetricsRecorder` only when explicitly enabled via
    `[composable.quota]` / `[composable.metering]` (both default `enabled = false`
    so zero-config Solo remains frictionless).
- **Exact Lifecycle Enforcement & Deterministic Idempotency Keys**:
  - `CreateWorkspace`: reserves `ws:<tenant>:<wsID>:g<wsGen>` (`Workspaces: 1`),
    commits BEFORE publishing `WorkspaceReady` (fail-closed rollback on expired
    TTL or persistence failure), and releases on rollback/destroy.
  - `allocateSlotForWorkspace`: reserves `slot:<tenant>:<wsID>:g<wsGen>:<capID>:sg<slotGen>`
    (`NanoCPUs`, `MemoryBytes`, `GUISlots`) before runtime allocation, commits
    BEFORE publishing `SlotReady` (or commits on compensation failure so
    `OutcomeUnknown` slots cannot expire out of quota), and releases on
    failure/compensation/detach/destroy. *(Note: `StorageBytes` and
    `EgressBytesPerSec` limits are carried in `quota.Ledger` and enforced once
    volume-storage and egress-bandwidth accounting hooks land in subsequent
    slices; current slot metering emits active-window `[ReadyAt, teardownStart]`
    `CPUCoreSeconds`, `MemoryGiBSeconds`, and `GUISlotSeconds` strictly for
    slots that reached `SlotReady`.)*
  - Slot teardown (`DetachSlotExactForTenant`, `DestroyWorkspaceForTenant`):
    persists one deterministic idempotent `UsageRecord` BEFORE deleting the
    slot record (failing visibly into `SlotOutcomeUnknown` if metering storage
    fails so usage is never silently lost), and releases quota exactly once via
    tracked deletion.
  - `Recover(ctx)`: reconciles live recovered workspaces, active/unknown slots,
    AND running quarantined containers into `QuotaController.Reconcile(ctx, active)`
    before opening traffic.
  - Quota rejections surface as `ErrCapacityExceeded` (HTTP `429`/`409` per
    existing composable error mapping) and increment strictly low-cardinality
    Prometheus counters (`tier`, `resource` only — never tenant/workspace IDs).

### 4. Sanitized Aggregate Quota Watermarks in Fleet Console

- `composable.ObservedInventory` optionally carries a sanitized, aggregate
  `Quota` watermark (`available`, `healthy`, `revision`, `active_reservations`,
  `cluster_usage`, `cluster_limits`) with zero tenant/principal/workspace
  identifiers.
- `solosource` projects this aggregate watermark into `fleet.OverviewResponse`
  so Fleet Console operators can monitor host/cluster quota headroom alongside
  Warm Pool watermarks without crossing any data-classification boundary.

## Consequences

- `internal/quota` and `internal/telemetry.UsageMeter` become crash-safe,
  reconcilable, bounded-memory authoritative primitives ready for both Solo
  single-host persistence and future Enterprise PostgreSQL/Valkey backends.
- Existing zero-config `sandbox serve` and `-tags nofleet` builds remain 100%
  unchanged when `[composable.quota]` and `[composable.metering]` remain off.
- All `internal/archguard` boundaries and locked Provider/Product contracts
  remain completely intact.

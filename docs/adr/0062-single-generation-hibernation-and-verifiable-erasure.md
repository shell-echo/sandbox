# ADR 0062: Single-Generation Cold/Warm Hibernation and Verifiable Compliance Erasure

- **Status**: Accepted
- **Date**: 2026-12-25
- **Supersedes / Extends**: Extends ADR 0057 (Dual-Mode Architecture), ADR 0059 (Core/Addons Boundaries), ADR 0061 (Authoritative Quotas and Durable Metering)

## Context

ADR 0057 introduced two foundational Sandbox Core lifecycle state machines in
`internal/hibernation` and `internal/erasure`, while ADR 0059 deferred wiring
them into the Solo control plane until they met crash-recovery, durability,
generation-fencing, and architectural isolation requirements:

1. **Hibernation durability & crash recovery**: `internal/hibernation` previously
   shipped only `MemoryStateStore`. A process restart while a workspace was
   `HIBERNATED`, `HIBERNATING`, or `HYDRATING` lost all record state, snapshot
   proofs, network policy metadata, and monotonic fence/generation counters.
2. **Verifiable erasure durability & generation fencing**: `internal/erasure`
   previously kept `records` only in memory, leaked per-target mutexes in
   `inFlight`, silently bypassed KMS shredding when `target.KMSKeyID != ""`
   and `KMS == nil`, and called `StopAndRemoveWorkspaceCompute` without
   fencing against `target.WorkspaceGeneration` (creating a hazard where a
   retried erasure for generation $N$ could terminate a recreated workspace at
   generation $N+1$).
3. **Optionality & layering**: Pure Sandbox Core deployments with default
   configuration MUST remain zero-overhead (`enabled = false`), and
   `internal/composable`, `internal/fleet`, `server/fleet`,
   `internal/fleet/solosource`, and `internal/fleet/solocontrol` MUST NOT
   directly or transitively import `internal/hibernation` or `internal/erasure`.

## Decision

### 1. Durable, Fence-Guarded Hibernation (`internal/hibernation`)

- **Pluggable durable `FileStateStore`** (`internal/hibernation/store.go`):
  - Single-file atomic mode-`0600` JSON store with an exclusive non-blocking
    cross-process `flock` (`<path>.lock`), `O_NOFOLLOW`, `uid == euid`,
    `nlink == 1`, temp-file `fsync`, atomic `rename`, and checked parent
    directory `fsync`.
  - Strict JSON decoding (`DisallowUnknownFields`, trailing-token rejection,
    `16 MiB` hard ceiling, duplicate-prefix rejection).
  - Enforces CAS `expectedGen` and monotonic `LastFence` persisted across
    restarts, plus `math.MaxUint64` overflow protection on both `Generation`
    and `fence`.
  - Preserves durable workspace resume attributes (`OwnerSubject`,
    `NetworkPolicyRef`, `WorkspaceGeneration`) alongside `LastSnapshot` so
    post-restart hydration restores the exact original egress policy and
    ownership posture without downgrade.
- **Durable `SNAPSHOT_VERIFIED` Checkpoint & Safe Snapshot Reuse**:
  - Before tearing down compute, `Hibernate` pins the newly verified archive
    against ordinary deletion/expiry (`LifecyclePinned`) and durably commits
    `HIBERNATING -> SNAPSHOT_VERIFIED` with `ActiveSnapshot` (strictly separate
    from historical `LastSnapshot`).
  - A fresh `READY -> HIBERNATING` transition clears `ActiveSnapshot` so a
    failed new archive can never fall back to a stale pre-hydration snapshot.
  - Once `HIBERNATED` commits durably, any superseded historical lifecycle
    snapshot is unpinned and reclaimed so repeated cycles stay bounded.
- **Staged Hydration, Access-Mode Preservation & Lease Heartbeat**:
  - `Hydrate` provisions compute in non-ready `WorkspaceCreating` state
    (`CreateWorkspaceStaged`), restores `/mnt/user-data` (`RestoreSnapshotStaged`),
    synchronously verifies resume policy (`VerifyResumeAllowed`), and ONLY THEN
    attaches persisted `SlotSpecs` with their exact original `AccessMode`
    (`view` stays `view`) and publishes `WorkspaceReady` (`PublishHydratedWorkspace`).
  - Continuous lease-renewal heartbeats cancel long-running archive/restore
    contexts immediately if lease renewal fails.
- **Startup Interrupted-Transition Recovery**:
  - `Coordinator.RecoverInterrupted(ctx)` scans persisted records under lease
    fencing at startup:
    - Interrupted `HIBERNATING` transitions deterministically to
      `HIBERNATE_FAILED` or `RECOVERY_REQUIRED`.
    - Interrupted `SNAPSHOT_VERIFIED` verifies `ActiveSnapshot`, destroys any
      remaining compute for the exact recorded `WorkspaceGen`, and completes
      `HIBERNATED` (or marks `RECOVERY_REQUIRED`).
    - Interrupted `HYDRATING` requires BOTH confirmed compute teardown for
      `HydratedWSGen` AND actual snapshot verification before reverting to
      `HIBERNATED`, otherwise marks `RECOVERY_REQUIRED`.
- **Snapshot Preservation on Hibernation Teardown**:
  - `composable.Manager` exposes `DestroyWorkspaceWithOptions(..., DestroyWorkspaceOptions{PreserveSnapshots: true})`
    and `VerifySnapshotForTenant(tenantID, snapshotID)` so Solo hibernation
    tears down all compute slots (releasing CPU/RAM/GUI/workspace quotas and
    emitting final usage metering) while preserving the SHA-256 verified
    hibernation snapshot even when `CascadeDeleteOnWorkspaceDestroy` is enabled.

### 2. Durable, Generation-Fenced Verifiable Erasure (`internal/erasure`)

- **Durable `RecordStore` & `FileRecordStore`** (`internal/erasure/store.go`):
  - Persists every erasure phase (`DELETING -> COMPUTE_STOPPED -> VOLUMES_REMOVED -> SNAPSHOTS_PURGED -> KMS_DEK_SHREDDED -> ERASED`)
    before returning, using the same `flock` + `O_NOFOLLOW` + `0600` + `uid == euid`
    + `nlink == 1` + atomic rename + directory `fsync` discipline.
  - Enforces bounded retention (`MaxRetainedErased`) for terminal `StateErased`
    records while never evicting in-progress (non-`ERASED`) records.
- **Physical Storage Purge & Independent Orphan Verification**:
  - `storage/workspace` defines focused optional capability `WorkspacePurger`
    (`PurgeWorkspace`, `VerifyWorkspaceAbsent`), implemented by
    `storage/workspace/posix.Backend` using kernel-confined `os.OpenRoot`
    removal + parent-directory `fsync` and direct filesystem absence verification.
  - Enabling `[composable.erasure]` fails closed at startup unless the active
    workspace storage backend supports verifiable physical purge.
  - Snapshot purging (`PurgeWorkspaceSnapshotsStrict`) deletes physical archive
    files with `fsync` before updating the snapshot index and propagates all
    unlink/sync/persist errors.
- **Crash-Idempotent Receipts & Integrity Threat Model**:
  - `Coordinator.Erase` deterministically constructs and durably persists
    `PendingReceipt` on the erasure `Record` BEFORE appending to
    `FileReceiptSink`, ensuring retries after a crash between receipt append
    and terminal-state save replay identical receipt bytes and digests.
  - `FileReceiptSink` distinguishes brand-new creation (`O_CREAT|O_EXCL` +
    header + parent-directory `fsync`) from unexpectedly empty/truncated
    existing files (rejected fail-closed), validates live descriptor inode and
    size before every append, and unconditionally poisons fail-closed on any
    write or `fsync` error.
  - At startup, `OpenCoordinator` reconciles `RecordStore` against
    `FileReceiptSink`: any `ERASED` record missing its receipt fails closed
    (`ErrStoreCorrupted`), while an interrupted record whose `PendingReceipt`
    is already in the ledger completes sealing deterministically.
  - Unkeyed `DigestSHA256` proves structural integrity against accidental
    corruption or inconsistent edits; deployments requiring cryptographic
    issuer non-repudiation or external audit attestation must pair the ledger
    with an external signing key / KMS-backed audit sink.
- **Hard Safety Fixes**:
  - **Immutable Persisted Target & Fail-Closed KMS**: Once persisted, a record's
    `Target.KMSKeyID` cannot be omitted or altered on retry; `Target.KMSKeyID != ""`
    with `c.kms == nil` fails closed with `ErrKMSUnavailable`, and `ERASED`
    records requiring KMS must carry `KMSShredded == true`.
  - **Full Generation Fencing & Shared Lifecycle Admission**: All erasure phases
    (`Compute`, `Volumes`, `Snapshots`, `OrphanVerifier`) are fenced to the
    authoritative `WorkspaceGeneration`, `RequireGenerationFencing: true`
    enforces fenced compute termination fail-closed, and
    `composable.Manager.AcquireLifecycleOwner` serializes `Hibernate`,
    `Hydrate`, `Erase`, `CreateWorkspace`, `DestroyWorkspace`, and `AttachSlot`
    per `(tenant_id, workspace_id)`.
  - **Stable Quota Reservation IDs & Usage Crash Recovery**: `PersistedWorkspace`
    and `PersistedSlot` persist their `QuotaReservationID` across in-place
    generation increments, and `Manager.Recover` replays final active-window
    usage idempotently before deleting `SlotOutcomeUnknown` records.

### 3. Configuration, Fail-Closed Boundaries & Local APIs

- **Default-Off Configuration** (`[composable.hibernation]` and
  `[composable.erasure]` in `config.tpl.toml`):
  - Both default to `enabled = false` with zero listeners, zero files, zero
    background goroutines, and zero overhead.
  - `application.mode = "production"` continues to reject any enabled Local
    Composable lifecycle feature fail-closed until Enterprise multi-node
    persistence and release gates complete.
  - Enabling hibernation or erasure requires an explicit clean absolute path
    (or `repository.driver = "file"` derivation) and fails closed if any store
    path aliases `repository.file.path`, `composable-state.json`, credentials
    files, quota state, usage WAL, audit log, or each other.
  - Enabling hibernation requires workspace snapshot support (snapshotter +
    snapshot store); enabling erasure requires durable state and receipt paths.
- **Local Composable API Routes** (`server/api/router`, conditionally
  registered ONLY when their respective capability is enabled):
  - `POST /composable/workspaces/:id/hibernate` (`composable:rw`)
  - `POST /composable/workspaces/:id/hydrate` (`composable:rw`)
  - `GET /composable/workspaces/:id/hibernation` (`composable:read`)
  - `POST /composable/workspaces/:id/erase` (`composable:rw`) — returns the
    verifiable SHA-256 compliance `Receipt`
  - `GET /composable/workspaces/:id/erasure` (`composable:read`) — returns the
    tenant-scoped erasure status and receipt (with optional `generation` query)
  - Strict JSON body decoding (`DisallowUnknownFields`, duplicate-key rejection,
    explicit-null generation rejection) and strict endpoint query-key allowlists.

### 4. Architecture Layering & Sanitized Fleet Observation

- **Zero Forbidden Imports**: `internal/composable` defines focused value-type
  read-only summary ports (`LifecycleSummaryProvider` returning
  `ObservedHibernationSummary` and `ObservedErasureSummary`). Concrete
  `hibernation.Coordinator` and `erasure.Coordinator` wiring lives exclusively
  in `cmd/composable_lifecycle.go`. `internal/archguard` continues to prove
  that `internal/composable`, `internal/fleet`, `server/fleet`,
  `internal/fleet/solosource`, and `internal/fleet/solocontrol` never import
  `internal/hibernation` or `internal/erasure`.
- **Sanitized Tier 2 Fleet Overview**: When enabled, Fleet `GET /api/v1/overview`
  includes optional aggregate `hibernation` and `erasure` watermarks
  (healthy flag + counts by closed state enum + completed receipt count). Zero
  tenant IDs, workspace IDs, subjects, snapshot IDs, host paths, or KMS key IDs
  appear on the Fleet surface.

## Consequences

- Solo operators gain crash-safe, generation-fenced cold/warm workspace
  hibernation and cryptographically verifiable compliance erasure on an opt-in
  basis, while pure Core deployments remain untouched and `-tags nofleet` builds
  remain cleanly isolated.
- Enterprise multi-node deployments can swap `FileStateStore` /
  `MemoryLeaseLocker` / `FileRecordStore` / `FileReceiptSink` for PostgreSQL +
  Valkey + S3 + KMS implementations against the exact same `StateStore`,
  `LeaseLocker`, `RecordStore`, and `ReceiptSink` interfaces.

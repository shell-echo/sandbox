// Package hibernation implements the generation- and fence-token-guarded,
// single-flight automated cold/hot workspace hibernation state machine
// (ADR 0057 P2):
//
//	READY -> HIBERNATING -> HIBERNATED -> HYDRATING -> READY
//
// Invariants:
//  1. Concurrent hibernate/hydrate operations across nodes serialize behind a
//     distributed single-flight LeaseLocker keyed by "<tenant_id>/<workspace_id>".
//     The monotonic fence token returned by Acquire is propagated into every
//     StateStore CAS, ComputeController, SnapshotBackend, and ResumePolicyVerifier
//     operation so slow or stale writers cannot cause split-brain.
//  2. Compute is NEVER destroyed until a snapshot archive upload completes AND
//     its SHA-256 digest, archive size, and entry count are verified in durable
//     storage (local archive on Solo; S3 on Enterprise clusters). Unverified
//     archives are purged immediately so orphan snapshots do not accumulate.
//  3. Failed hydration or resume-policy denial cleans up partial compute and
//     reverts cleanly to HIBERNATED so retry is idempotent; unrecoverable final
//     CAS failures persist RECOVERY_REQUIRED for deterministic reconciliation.
//  4. Every state transition carries a strictly monotonic workspace_generation
//     and fence token, rejecting stale writers via CAS.
package hibernation

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

type State string

const (
	StateReady            State = "READY"
	StateHibernating      State = "HIBERNATING"
	StateHibernated       State = "HIBERNATED"
	StateHydrating        State = "HYDRATING"
	StateHibernateFailed  State = "HIBERNATE_FAILED"
	StateRecoveryRequired State = "RECOVERY_REQUIRED"
)

var (
	ErrWorkspaceMissing   = errors.New("workspace hibernation record not found")
	ErrStaleGeneration    = errors.New("workspace generation superseded by concurrent writer")
	ErrFenceExpired       = errors.New("workspace hibernation lease fence expired or superseded")
	ErrLockBusy           = errors.New("workspace hibernation/hydration lock is currently held")
	ErrInvalidTransition  = errors.New("invalid workspace hibernation state transition")
	ErrSnapshotUnverified = errors.New("snapshot proof failed integrity verification")
	ErrResumePolicyDenied = errors.New("workspace resume denied by admission/revocation policy")
)

// SnapshotProof is the verified immutable digest metadata required before
// destroying compute during hibernation and before restoring during hydration.
type SnapshotProof struct {
	SnapshotID    string
	StoragePrefix string
	SHA256        string
	ArchiveBytes  int64
	EntryCount    int
	CreatedAt     time.Time
}

func (p SnapshotProof) Validate(expectedPrefix string) error {
	if p.SnapshotID == "" || p.StoragePrefix != expectedPrefix {
		return fmt.Errorf("%w: snapshot_id or storage_prefix mismatch", ErrSnapshotUnverified)
	}
	if len(p.SHA256) != 64 {
		return fmt.Errorf("%w: sha256 must be 64 hex chars", ErrSnapshotUnverified)
	}
	if _, err := hex.DecodeString(p.SHA256); err != nil {
		return fmt.Errorf("%w: invalid sha256 hex", ErrSnapshotUnverified)
	}
	if p.ArchiveBytes <= 0 || p.EntryCount < 0 {
		return fmt.Errorf("%w: invalid archive size or entry count", ErrSnapshotUnverified)
	}
	return nil
}

// WorkspaceRecord is the durable, generation- and fence-guarded hibernation
// state of one workspace.
type WorkspaceRecord struct {
	TenantID      string
	WorkspaceID   string
	StoragePrefix string
	Generation    uint64
	LastFence     uint64
	State         State
	NodeID        string
	LastSnapshot  *SnapshotProof
	UpdatedAt     time.Time
}

// LeaseLocker serializes cross-node hibernate/hydrate transitions (in-memory on
// Solo; PostgreSQL/Valkey lease lock on Enterprise clusters).
type LeaseLocker interface {
	Acquire(ctx context.Context, key string, ttl time.Duration) (fence uint64, release func(), err error)
}

// LeaseRenewer is an optional extension implemented by distributed lease
// lockers to renew an active lease before long-running phases and fail fast if
// the fence has been lost.
type LeaseRenewer interface {
	Renew(ctx context.Context, key string, fence uint64, ttl time.Duration) error
}

// StateStore persists WorkspaceRecord transitions with strict CAS generation
// and monotonic fence-token validation.
type StateStore interface {
	Get(ctx context.Context, storagePrefix string) (WorkspaceRecord, bool, error)
	PutIfAbsent(ctx context.Context, rec WorkspaceRecord) error
	CompareAndSwap(ctx context.Context, storagePrefix string, expectedGen, fence uint64, next WorkspaceRecord) error
}

// ComputeController manages slot quiescing, teardown, and fresh node provisioning.
// Every mutating call receives both wsGen and fence so backends can reject stale
// writers atomically.
type ComputeController interface {
	QuiesceWorkspace(ctx context.Context, tenantID, workspaceID string, wsGen, fence uint64) error
	DestroyWorkspaceCompute(ctx context.Context, tenantID, workspaceID string, wsGen, fence uint64) error
	ProvisionWorkspaceCompute(ctx context.Context, tenantID, workspaceID string, wsGen, fence uint64) (nodeID string, err error)
}

// SnapshotBackend archives, verifies, restores, and purges /mnt/user-data under
// storagePrefix, carrying monotonic fence tokens to reject stale uploads.
type SnapshotBackend interface {
	ArchiveWorkspace(ctx context.Context, tenantID, workspaceID, storagePrefix string, wsGen, fence uint64) (SnapshotProof, error)
	VerifySnapshot(ctx context.Context, proof SnapshotProof, fence uint64) error
	RestoreWorkspace(ctx context.Context, tenantID, workspaceID, storagePrefix string, wsGen, fence uint64, proof SnapshotProof) error
	DeleteSnapshot(ctx context.Context, proof SnapshotProof, fence uint64) error
}

// ResumePolicyVerifier synchronously re-verifies tenant policy, workspace/grant
// revocations, and egress bindings before HYDRATING -> READY completes (ADR 0057).
type ResumePolicyVerifier interface {
	VerifyResumeAllowed(ctx context.Context, tenantID, workspaceID string, wsGen, fence uint64) error
}

// SoloAllowAllResumeVerifier is an explicit opt-in verifier for single-tenant
// Solo deployments that have no external multi-tenant revocation store.
type SoloAllowAllResumeVerifier struct{}

func (SoloAllowAllResumeVerifier) VerifyResumeAllowed(context.Context, string, string, uint64, uint64) error {
	return nil
}

// Config configures the Hibernation Coordinator.
type Config struct {
	Locker         LeaseLocker
	Store          StateStore
	Compute        ComputeController
	Snapshots      SnapshotBackend
	ResumeVerifier ResumePolicyVerifier
	LockTTL        time.Duration
	Clock          func() time.Time
}

// Coordinator orchestrates safe cross-node Hibernate and Hydrate transitions.
type Coordinator struct {
	locker         LeaseLocker
	store          StateStore
	compute        ComputeController
	snapshots      SnapshotBackend
	resumeVerifier ResumePolicyVerifier
	lockTTL        time.Duration
	clock          func() time.Time
}

func NewCoordinator(cfg Config) (*Coordinator, error) {
	if cfg.Locker == nil || cfg.Store == nil || cfg.Compute == nil || cfg.Snapshots == nil {
		return nil, errors.New("hibernation coordinator requires locker, store, compute, and snapshots")
	}
	if cfg.ResumeVerifier == nil {
		return nil, errors.New("hibernation coordinator requires resume_verifier (fail-closed; pass SoloAllowAllResumeVerifier explicitly for single-tenant Solo mode)")
	}
	ttl := cfg.LockTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Coordinator{
		locker:         cfg.Locker,
		store:          cfg.Store,
		compute:        cfg.Compute,
		snapshots:      cfg.Snapshots,
		resumeVerifier: cfg.ResumeVerifier,
		lockTTL:        ttl,
		clock:          clk,
	}, nil
}

func (c *Coordinator) renewLease(ctx context.Context, key string, fence uint64) error {
	if renewer, ok := c.locker.(LeaseRenewer); ok {
		if err := renewer.Renew(ctx, key, fence, c.lockTTL); err != nil {
			return fmt.Errorf("%w: %v", ErrFenceExpired, err)
		}
	}
	return nil
}

// RegisterReady registers a newly provisioned READY workspace at generation 1.
func (c *Coordinator) RegisterReady(ctx context.Context, tenantID, workspaceID, nodeID string) (WorkspaceRecord, error) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	rec := WorkspaceRecord{
		TenantID:      tenantID,
		WorkspaceID:   workspaceID,
		StoragePrefix: prefix,
		Generation:    1,
		State:         StateReady,
		NodeID:        strings.TrimSpace(nodeID),
		UpdatedAt:     c.clock().UTC(),
	}
	if err := c.store.PutIfAbsent(ctx, rec); err != nil {
		return WorkspaceRecord{}, err
	}
	return rec, nil
}

// Hibernate quiesces compute, uploads & verifies a SHA-256 snapshot of
// /mnt/user-data (reusing an already-verified snapshot on HIBERNATE_FAILED retry),
// and ONLY THEN destroys compute instances to release CPU/RAM.
func (c *Coordinator) Hibernate(ctx context.Context, tenantID, workspaceID string, expectedGen uint64) (WorkspaceRecord, error) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	fence, release, err := c.locker.Acquire(ctx, prefix, c.lockTTL)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	defer release()
	if fence == 0 {
		return WorkspaceRecord{}, fmt.Errorf("%w: locker returned zero fence", ErrFenceExpired)
	}

	cur, ok, err := c.store.Get(ctx, prefix)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	if !ok {
		return WorkspaceRecord{}, ErrWorkspaceMissing
	}
	if cur.State == StateHibernated {
		return cur, nil
	}
	if expectedGen != 0 && cur.Generation != expectedGen {
		return WorkspaceRecord{}, ErrStaleGeneration
	}
	if cur.State != StateReady && cur.State != StateHibernateFailed {
		return WorkspaceRecord{}, fmt.Errorf("%w: cannot hibernate from state %s", ErrInvalidTransition, cur.State)
	}

	// Step 1: CAS READY|HIBERNATE_FAILED -> HIBERNATING (generation + 1, fenced).
	hibernating := cur
	hibernating.Generation = cur.Generation + 1
	hibernating.LastFence = fence
	hibernating.State = StateHibernating
	hibernating.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(ctx, prefix, cur.Generation, fence, hibernating); err != nil {
		return WorkspaceRecord{}, err
	}

	// Step 2: Quiesce active slots & revoke live connections.
	if err := c.compute.QuiesceWorkspace(ctx, tenantID, workspaceID, hibernating.Generation, fence); err != nil {
		c.markHibernateFailed(ctx, prefix, hibernating, fence, hibernating.LastSnapshot)
		return WorkspaceRecord{}, fmt.Errorf("hibernate quiesce: %w", err)
	}

	// Step 3: Reuse already-verified snapshot on HIBERNATE_FAILED retry when
	// still valid; otherwise archive /mnt/user-data and verify SHA-256 digest
	// BEFORE destroying compute.
	var proof SnapshotProof
	reused := false
	if cur.State == StateHibernateFailed && cur.LastSnapshot != nil {
		cand := *cur.LastSnapshot
		if cand.Validate(prefix) == nil && c.snapshots.VerifySnapshot(ctx, cand, fence) == nil {
			proof = cand
			reused = true
		}
	}
	if !reused {
		if err := c.renewLease(ctx, prefix, fence); err != nil {
			c.markHibernateFailed(ctx, prefix, hibernating, fence, hibernating.LastSnapshot)
			return WorkspaceRecord{}, err
		}
		var archiveErr error
		proof, archiveErr = c.snapshots.ArchiveWorkspace(ctx, tenantID, workspaceID, prefix, hibernating.Generation, fence)
		if archiveErr != nil {
			// Safety invariant: compute is NOT destroyed when archiving fails.
			c.markHibernateFailed(ctx, prefix, hibernating, fence, hibernating.LastSnapshot)
			return WorkspaceRecord{}, fmt.Errorf("hibernate snapshot archive: %w", archiveErr)
		}
		if proof.Validate(prefix) != nil || c.snapshots.VerifySnapshot(ctx, proof, fence) != nil {
			// Purge unverified archive best-effort so zero orphan snapshots accumulate.
			if proof.SnapshotID != "" {
				_ = c.snapshots.DeleteSnapshot(context.WithoutCancel(ctx), proof, fence)
			}
			c.markHibernateFailed(ctx, prefix, hibernating, fence, hibernating.LastSnapshot)
			return WorkspaceRecord{}, ErrSnapshotUnverified
		}
	}

	// Renew lease immediately prior to destructive compute teardown.
	if err := c.renewLease(ctx, prefix, fence); err != nil {
		proofCopy := proof
		c.markHibernateFailed(ctx, prefix, hibernating, fence, &proofCopy)
		return WorkspaceRecord{}, err
	}

	// Step 4: Snapshot verified! Now safely destroy compute to reclaim CPU/RAM.
	if err := c.compute.DestroyWorkspaceCompute(ctx, tenantID, workspaceID, hibernating.Generation, fence); err != nil {
		proofCopy := proof
		c.markHibernateFailed(ctx, prefix, hibernating, fence, &proofCopy)
		return WorkspaceRecord{}, fmt.Errorf("hibernate destroy compute: %w", err)
	}

	// Step 5: Seal HIBERNATED with verified snapshot proof.
	proofCopy := proof
	hibernated := hibernating
	hibernated.Generation = hibernating.Generation + 1
	hibernated.LastFence = fence
	hibernated.State = StateHibernated
	hibernated.NodeID = ""
	hibernated.LastSnapshot = &proofCopy
	hibernated.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(ctx, prefix, hibernating.Generation, fence, hibernated); err != nil {
		// Compute has already been destroyed; attempt fenced compensation to
		// RECOVERY_REQUIRED so the reconciler never sees a permanently stuck HIBERNATING record.
		c.markRecoveryRequired(prefix, hibernating, fence, &proofCopy)
		return WorkspaceRecord{}, err
	}
	return hibernated, nil
}

// Hydrate restores a HIBERNATED workspace onto any healthy node under single-
// flight fencing, verifying snapshot digest before restoring /mnt/user-data and
// synchronously verifying resume admission/revocation policy before sealing READY.
// Partial failures clean up newly provisioned compute and revert to HIBERNATED.
func (c *Coordinator) Hydrate(ctx context.Context, tenantID, workspaceID string, expectedGen uint64) (WorkspaceRecord, error) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	fence, release, err := c.locker.Acquire(ctx, prefix, c.lockTTL)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	defer release()
	if fence == 0 {
		return WorkspaceRecord{}, fmt.Errorf("%w: locker returned zero fence", ErrFenceExpired)
	}

	cur, ok, err := c.store.Get(ctx, prefix)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	if !ok {
		return WorkspaceRecord{}, ErrWorkspaceMissing
	}
	if cur.State == StateReady {
		return cur, nil
	}
	if expectedGen != 0 && cur.Generation != expectedGen {
		return WorkspaceRecord{}, ErrStaleGeneration
	}
	if cur.State != StateHibernated || cur.LastSnapshot == nil {
		return WorkspaceRecord{}, fmt.Errorf("%w: cannot hydrate from state %s", ErrInvalidTransition, cur.State)
	}
	proof := *cur.LastSnapshot
	if err := proof.Validate(prefix); err != nil {
		return WorkspaceRecord{}, err
	}
	if err := c.snapshots.VerifySnapshot(ctx, proof, fence); err != nil {
		return WorkspaceRecord{}, fmt.Errorf("%w: %v", ErrSnapshotUnverified, err)
	}

	// Step 1: CAS HIBERNATED -> HYDRATING (generation + 1, fenced).
	hydrating := cur
	hydrating.Generation = cur.Generation + 1
	hydrating.LastFence = fence
	hydrating.State = StateHydrating
	hydrating.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(ctx, prefix, cur.Generation, fence, hydrating); err != nil {
		return WorkspaceRecord{}, err
	}

	// Step 2: Provision fresh compute on any healthy node.
	nodeID, err := c.compute.ProvisionWorkspaceCompute(ctx, tenantID, workspaceID, hydrating.Generation, fence)
	if err != nil {
		c.revertHydrateToHibernated(prefix, hydrating, fence)
		return WorkspaceRecord{}, fmt.Errorf("hydrate provision compute: %w", err)
	}

	// Step 3: Restore verified /mnt/user-data archive onto the new compute slot.
	if err := c.snapshots.RestoreWorkspace(ctx, tenantID, workspaceID, prefix, hydrating.Generation, fence, proof); err != nil {
		_ = c.compute.DestroyWorkspaceCompute(context.WithoutCancel(ctx), tenantID, workspaceID, hydrating.Generation, fence)
		c.revertHydrateToHibernated(prefix, hydrating, fence)
		return WorkspaceRecord{}, fmt.Errorf("hydrate restore workspace: %w", err)
	}

	// Step 4: Zero policy-gap resume gate — renew lease and synchronously
	// re-verify tenant/workspace/grant revocations and egress bindings before
	// exposing the workspace as READY.
	if err := c.renewLease(ctx, prefix, fence); err != nil {
		_ = c.compute.DestroyWorkspaceCompute(context.WithoutCancel(ctx), tenantID, workspaceID, hydrating.Generation, fence)
		c.revertHydrateToHibernated(prefix, hydrating, fence)
		return WorkspaceRecord{}, err
	}
	if err := c.resumeVerifier.VerifyResumeAllowed(ctx, tenantID, workspaceID, hydrating.Generation, fence); err != nil {
		_ = c.compute.DestroyWorkspaceCompute(context.WithoutCancel(ctx), tenantID, workspaceID, hydrating.Generation, fence)
		c.revertHydrateToHibernated(prefix, hydrating, fence)
		return WorkspaceRecord{}, fmt.Errorf("%w: %v", ErrResumePolicyDenied, err)
	}

	// Step 5: Seal READY on the hydrated node.
	ready := hydrating
	ready.Generation = hydrating.Generation + 1
	ready.LastFence = fence
	ready.State = StateReady
	ready.NodeID = nodeID
	ready.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(ctx, prefix, hydrating.Generation, fence, ready); err != nil {
		_ = c.compute.DestroyWorkspaceCompute(context.WithoutCancel(ctx), tenantID, workspaceID, hydrating.Generation, fence)
		c.revertHydrateToHibernated(prefix, hydrating, fence)
		return WorkspaceRecord{}, err
	}
	return ready, nil
}

func (c *Coordinator) markHibernateFailed(ctx context.Context, prefix string, base WorkspaceRecord, fence uint64, snap *SnapshotProof) {
	failed := base
	failed.Generation = base.Generation + 1
	failed.LastFence = fence
	failed.State = StateHibernateFailed
	failed.LastSnapshot = snap
	failed.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(context.WithoutCancel(ctx), prefix, base.Generation, fence, failed); err != nil {
		c.markRecoveryRequired(prefix, base, fence, snap)
	}
}

func (c *Coordinator) revertHydrateToHibernated(prefix string, base WorkspaceRecord, fence uint64) {
	reverted := base
	reverted.Generation = base.Generation + 1
	reverted.LastFence = fence
	reverted.State = StateHibernated
	reverted.NodeID = ""
	reverted.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(context.WithoutCancel(context.Background()), prefix, base.Generation, fence, reverted); err != nil {
		c.markRecoveryRequired(prefix, base, fence, base.LastSnapshot)
	}
}

func (c *Coordinator) markRecoveryRequired(prefix string, base WorkspaceRecord, fence uint64, snap *SnapshotProof) {
	rec := base
	rec.Generation = base.Generation + 1
	rec.LastFence = fence
	rec.State = StateRecoveryRequired
	rec.LastSnapshot = snap
	rec.UpdatedAt = c.clock().UTC()
	_ = c.store.CompareAndSwap(context.WithoutCancel(context.Background()), prefix, base.Generation, fence, rec)
}

// --- Built-in Solo / Single-Host In-Memory Adapters ---

// MemoryLeaseLocker provides zero-dependency single-host mutual exclusion with
// monotonic fencing tokens and TTL expiration tracking.
type MemoryLeaseLocker struct {
	mu    sync.Mutex
	held  map[string]memoryLeaseEntry
	fence uint64
	clock func() time.Time
}

type memoryLeaseEntry struct {
	fence     uint64
	expiresAt time.Time
}

func NewMemoryLeaseLocker() *MemoryLeaseLocker {
	return &MemoryLeaseLocker{
		held:  make(map[string]memoryLeaseEntry),
		clock: func() time.Time { return time.Now().UTC() },
	}
}

func (m *MemoryLeaseLocker) Acquire(_ context.Context, key string, ttl time.Duration) (uint64, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock().UTC()
	if entry, ok := m.held[key]; ok && now.Before(entry.expiresAt) {
		return 0, nil, ErrLockBusy
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	m.fence++
	f := m.fence
	m.held[key] = memoryLeaseEntry{fence: f, expiresAt: now.Add(ttl)}
	var once sync.Once
	release := func() {
		once.Do(func() {
			m.mu.Lock()
			if cur, ok := m.held[key]; ok && cur.fence == f {
				delete(m.held, key)
			}
			m.mu.Unlock()
		})
	}
	return f, release, nil
}

func (m *MemoryLeaseLocker) Renew(_ context.Context, key string, fence uint64, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock().UTC()
	cur, ok := m.held[key]
	if !ok || cur.fence != fence || !now.Before(cur.expiresAt) {
		return ErrFenceExpired
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	cur.expiresAt = now.Add(ttl)
	m.held[key] = cur
	return nil
}

// MemoryStateStore provides zero-dependency CAS generation- and fence-guarded
// state storage.
type MemoryStateStore struct {
	mu      sync.Mutex
	records map[string]WorkspaceRecord
}

func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{records: make(map[string]WorkspaceRecord)}
}

func (s *MemoryStateStore) Get(_ context.Context, storagePrefix string) (WorkspaceRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[storagePrefix]
	if !ok {
		return WorkspaceRecord{}, false, nil
	}
	return cloneRecord(rec), true, nil
}

func (s *MemoryStateStore) PutIfAbsent(_ context.Context, rec WorkspaceRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[rec.StoragePrefix]; exists {
		return ErrStaleGeneration
	}
	s.records[rec.StoragePrefix] = cloneRecord(rec)
	return nil
}

func (s *MemoryStateStore) CompareAndSwap(_ context.Context, storagePrefix string, expectedGen, fence uint64, next WorkspaceRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.records[storagePrefix]
	if !ok {
		return ErrWorkspaceMissing
	}
	if fence == 0 || fence < cur.LastFence {
		return ErrFenceExpired
	}
	if cur.Generation != expectedGen {
		return ErrStaleGeneration
	}
	next.LastFence = fence
	s.records[storagePrefix] = cloneRecord(next)
	return nil
}

func cloneRecord(r WorkspaceRecord) WorkspaceRecord {
	cp := r
	if r.LastSnapshot != nil {
		sn := *r.LastSnapshot
		cp.LastSnapshot = &sn
	}
	return cp
}

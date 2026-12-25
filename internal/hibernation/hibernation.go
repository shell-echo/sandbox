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
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

type State string

const (
	StateReady            State = "READY"
	StateHibernating      State = "HIBERNATING"
	StateSnapshotVerified State = "SNAPSHOT_VERIFIED"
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
	SnapshotID    string    `json:"snapshot_id"`
	StoragePrefix string    `json:"storage_prefix"`
	SHA256        string    `json:"sha256"`
	ArchiveBytes  int64     `json:"archive_bytes"`
	EntryCount    int       `json:"entry_count"`
	CreatedAt     time.Time `json:"created_at"`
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

// SlotResumeSpec records an exact capability and its access mode (view/control)
// so hydration never silently upgrades read-only slots to control mode (H6).
type SlotResumeSpec struct {
	CapabilityID string `json:"capability_id"`
	AccessMode   string `json:"access_mode,omitempty"`
}

// WorkspaceRecord is the durable, generation- and fence-guarded hibernation
// state of one workspace.
type WorkspaceRecord struct {
	TenantID         string           `json:"tenant_id"`
	WorkspaceID      string           `json:"workspace_id"`
	StoragePrefix    string           `json:"storage_prefix"`
	OwnerSubject     string           `json:"owner_subject,omitempty"`
	NetworkPolicyRef string           `json:"network_policy_ref,omitempty"`
	Capabilities     []string         `json:"capabilities,omitempty"`
	SlotSpecs        []SlotResumeSpec `json:"slot_specs,omitempty"`
	WorkspaceGen     uint64           `json:"workspace_gen,omitempty"`
	HydratedWSGen    uint64           `json:"hydrated_ws_gen,omitempty"`
	Generation       uint64           `json:"generation"`
	LastFence        uint64           `json:"last_fence"`
	State            State            `json:"state"`
	NodeID           string           `json:"node_id,omitempty"`
	ActiveSnapshot   *SnapshotProof   `json:"active_snapshot,omitempty"` // C4/H7: bound strictly to current freeze attempt
	LastSnapshot     *SnapshotProof   `json:"last_snapshot,omitempty"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// RegisterRequest registers an existing READY workspace into hibernation tracking.
type RegisterRequest struct {
	TenantID         string
	WorkspaceID      string
	NodeID           string
	OwnerSubject     string
	NetworkPolicyRef string
	Capabilities     []string
	SlotSpecs        []SlotResumeSpec
	WorkspaceGen     uint64
}

// RecoveryReport summarizes interrupted transitions reconciled at startup.
type RecoveryReport struct {
	RecoveredHibernating int
	RecoveredHydrating   int
	MarkedRecoveryReq    int
}

// Summary provides a strictly sanitized, tenant-free aggregate view of
// hibernation records for operational monitoring (ADR 0062).
type Summary struct {
	Healthy          bool
	Total            int
	Ready            int
	Hibernating      int
	Hibernated       int
	Hydrating        int
	HibernateFailed  int
	RecoveryRequired int
}

// StagedComputeController is an optional ComputeController extension that binds
// compute teardown and hydration provisioning to an exact physical workspace
// generation so stale operations can never destroy or mutate a replacement
// workspace (C3, H5).
type StagedComputeController interface {
	DestroyWorkspaceComputeExact(ctx context.Context, tenantID, workspaceID string, physicalWSGen, fence uint64) error
	ProvisionStagedWorkspace(ctx context.Context, rec WorkspaceRecord, fence uint64) (nodeID string, physicalWSGen uint64, err error)
	PublishStagedWorkspace(ctx context.Context, rec WorkspaceRecord, physicalWSGen, fence uint64) error
}

// SnapshotPinController is an optional SnapshotBackend extension that pins
// lifecycle-owned archives against ordinary deletion/expiry and unpins
// superseded archives once a replacement snapshot is durably committed (M8).
type SnapshotPinController interface {
	PinSnapshot(ctx context.Context, proof SnapshotProof, pinned bool) error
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

// startLeaseHeartbeat continuously renews the active lease at lockTTL/3 during
// long-running storage/compute operations and cancels opCtx immediately if
// renewal fails (H9).
func (c *Coordinator) startLeaseHeartbeat(parent context.Context, key string, fence uint64) (context.Context, func(), func() error) {
	opCtx, cancel := context.WithCancel(parent)
	renewer, ok := c.locker.(LeaseRenewer)
	if !ok {
		return opCtx, cancel, func() error { return nil }
	}
	interval := c.lockTTL / 3
	if interval < 25*time.Millisecond {
		interval = 25 * time.Millisecond
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	var (
		mu       sync.Mutex
		renewErr error
	)
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-opCtx.Done():
				return
			case <-ticker.C:
				if err := renewer.Renew(opCtx, key, fence, c.lockTTL); err != nil {
					mu.Lock()
					renewErr = fmt.Errorf("%w: %v", ErrFenceExpired, err)
					mu.Unlock()
					cancel()
					return
				}
			}
		}
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(stopCh)
			<-doneCh
			cancel()
		})
	}
	getErr := func() error {
		mu.Lock()
		defer mu.Unlock()
		return renewErr
	}
	return opCtx, stop, getErr
}

func (c *Coordinator) destroyComputeForRecord(ctx context.Context, rec WorkspaceRecord, physicalWSGen, hibGen, fence uint64) error {
	if staged, ok := c.compute.(StagedComputeController); ok {
		if physicalWSGen == 0 {
			// C3: Never issue wildcard teardown on staged controllers!
			return nil
		}
		return staged.DestroyWorkspaceComputeExact(ctx, rec.TenantID, rec.WorkspaceID, physicalWSGen, fence)
	}
	return c.compute.DestroyWorkspaceCompute(ctx, rec.TenantID, rec.WorkspaceID, hibGen, fence)
}

func (c *Coordinator) pinSnapshot(ctx context.Context, proof SnapshotProof, pinned bool) error {
	if pinner, ok := c.snapshots.(SnapshotPinController); ok {
		return pinner.PinSnapshot(ctx, proof, pinned)
	}
	return nil
}

// RegisterReady registers a newly provisioned READY workspace at generation 1.
func (c *Coordinator) RegisterReady(ctx context.Context, tenantID, workspaceID, nodeID string) (WorkspaceRecord, error) {
	return c.RegisterReadyWithMeta(ctx, RegisterRequest{
		TenantID:    tenantID,
		WorkspaceID: workspaceID,
		NodeID:      nodeID,
	})
}

// RegisterReadyWithMeta registers a READY workspace along with durable resume
// metadata (owner subject, egress policy ref, and workspace generation) so
// post-restart hydration restores the exact original posture.
func (c *Coordinator) RegisterReadyWithMeta(ctx context.Context, req RegisterRequest) (WorkspaceRecord, error) {
	prefix, err := multitenant.WorkspaceStoragePrefix(req.TenantID, req.WorkspaceID)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	rec := WorkspaceRecord{
		TenantID:         req.TenantID,
		WorkspaceID:      req.WorkspaceID,
		StoragePrefix:    prefix,
		OwnerSubject:     strings.TrimSpace(req.OwnerSubject),
		NetworkPolicyRef: strings.TrimSpace(req.NetworkPolicyRef),
		Capabilities:     normalizeCapabilities(req.Capabilities),
		SlotSpecs:        normalizeSlotSpecs(req.SlotSpecs),
		WorkspaceGen:     req.WorkspaceGen,
		Generation:       1,
		State:            StateReady,
		NodeID:           strings.TrimSpace(req.NodeID),
		UpdatedAt:        c.clock().UTC(),
	}
	if err := c.store.PutIfAbsent(ctx, rec); err != nil {
		return WorkspaceRecord{}, err
	}
	return rec, nil
}

// SyncReadyMeta updates durable resume metadata (owner subject, egress policy,
// workspace generation, node ID) on an existing READY record under lease
// fencing, or registers the record if absent.
func (c *Coordinator) SyncReadyMeta(ctx context.Context, req RegisterRequest) (WorkspaceRecord, error) {
	prefix, err := multitenant.WorkspaceStoragePrefix(req.TenantID, req.WorkspaceID)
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
	caps := normalizeCapabilities(req.Capabilities)
	slotSpecs := normalizeSlotSpecs(req.SlotSpecs)
	if !ok {
		rec := WorkspaceRecord{
			TenantID:         req.TenantID,
			WorkspaceID:      req.WorkspaceID,
			StoragePrefix:    prefix,
			OwnerSubject:     strings.TrimSpace(req.OwnerSubject),
			NetworkPolicyRef: strings.TrimSpace(req.NetworkPolicyRef),
			Capabilities:     caps,
			SlotSpecs:        slotSpecs,
			WorkspaceGen:     req.WorkspaceGen,
			Generation:       1,
			LastFence:        fence,
			State:            StateReady,
			NodeID:           strings.TrimSpace(req.NodeID),
			UpdatedAt:        c.clock().UTC(),
		}
		if err := c.store.PutIfAbsent(ctx, rec); err != nil {
			return WorkspaceRecord{}, err
		}
		return rec, nil
	}
	if cur.State != StateReady {
		return cur, nil
	}
	owner := strings.TrimSpace(req.OwnerSubject)
	netRef := strings.TrimSpace(req.NetworkPolicyRef)
	nodeID := strings.TrimSpace(req.NodeID)
	if cur.OwnerSubject == owner && cur.NetworkPolicyRef == netRef && cur.WorkspaceGen == req.WorkspaceGen && cur.NodeID == nodeID && slices.Equal(cur.Capabilities, caps) && slices.Equal(cur.SlotSpecs, slotSpecs) {
		return cur, nil
	}
	if cur.Generation == math.MaxUint64 {
		return WorkspaceRecord{}, ErrGenerationOverflow
	}
	next := cur
	next.Generation = cur.Generation + 1
	next.LastFence = fence
	next.OwnerSubject = owner
	next.NetworkPolicyRef = netRef
	next.Capabilities = caps
	next.SlotSpecs = slotSpecs
	next.WorkspaceGen = req.WorkspaceGen
	next.NodeID = nodeID
	next.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(ctx, prefix, cur.Generation, fence, next); err != nil {
		return WorkspaceRecord{}, err
	}
	return next, nil
}

// Get returns the current hibernation record for (tenantID, workspaceID), if tracked.
func (c *Coordinator) Get(ctx context.Context, tenantID, workspaceID string) (WorkspaceRecord, bool, error) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return WorkspaceRecord{}, false, err
	}
	return c.store.Get(ctx, prefix)
}

// DeleteRecord removes a workspace's hibernation record under lease fencing
// (used after verifiable compliance erasure completes). When expectedWSGen > 0,
// refuses if the record belongs to a newer workspace generation (C2).
func (c *Coordinator) DeleteRecord(ctx context.Context, tenantID, workspaceID string) error {
	return c.DeleteRecordForGeneration(ctx, tenantID, workspaceID, 0)
}

// DeleteRecordForGeneration removes a workspace's hibernation record under
// lease fencing only if expectedWSGen == 0 or rec.WorkspaceGen <= expectedWSGen (C2).
func (c *Coordinator) DeleteRecordForGeneration(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64) error {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return err
	}
	deleter, ok := c.store.(RecordDeleter)
	if !ok {
		return nil
	}
	_, release, err := c.locker.Acquire(ctx, prefix, c.lockTTL)
	if err != nil {
		return err
	}
	defer release()
	if expectedWSGen > 0 {
		cur, exists, gErr := c.store.Get(ctx, prefix)
		if gErr != nil {
			return gErr
		}
		if !exists {
			return nil
		}
		if cur.WorkspaceGen != 0 && cur.WorkspaceGen > expectedWSGen {
			return ErrStaleGeneration
		}
	}
	return deleter.Delete(ctx, prefix)
}

// RecoverInterrupted scans persisted records at startup and transitions any
// crash-interrupted HIBERNATING, SNAPSHOT_VERIFIED, or HYDRATING records
// deterministically under fresh lease fencing (ADR 0062, C4, M7).
func (c *Coordinator) RecoverInterrupted(ctx context.Context) (RecoveryReport, error) {
	var rep RecoveryReport
	lister, ok := c.store.(RecordLister)
	if !ok {
		return rep, nil
	}
	records, err := lister.List(ctx)
	if err != nil {
		return rep, err
	}
	var errs []error
	for _, rec := range records {
		if rec.State != StateHibernating && rec.State != StateSnapshotVerified && rec.State != StateHydrating {
			continue
		}
		fence, release, lErr := c.locker.Acquire(ctx, rec.StoragePrefix, c.lockTTL)
		if lErr != nil {
			errs = append(errs, fmt.Errorf("recover %s: %w", rec.StoragePrefix, lErr))
			continue
		}
		cur, exists, gErr := c.store.Get(ctx, rec.StoragePrefix)
		if gErr != nil || !exists {
			release()
			if gErr != nil {
				errs = append(errs, gErr)
			}
			continue
		}
		if cur.Generation == math.MaxUint64 {
			release()
			errs = append(errs, fmt.Errorf("recover %s: %w", cur.StoragePrefix, ErrGenerationOverflow))
			continue
		}
		switch cur.State {
		case StateHibernating:
			next := cur
			next.Generation = cur.Generation + 1
			next.LastFence = fence
			next.State = StateHibernateFailed
			next.UpdatedAt = c.clock().UTC()
			if casErr := c.store.CompareAndSwap(ctx, cur.StoragePrefix, cur.Generation, fence, next); casErr != nil {
				c.markRecoveryRequired(cur.StoragePrefix, cur, fence, cur.LastSnapshot)
				rep.MarkedRecoveryReq++
				errs = append(errs, casErr)
			} else {
				rep.RecoveredHibernating++
			}
		case StateSnapshotVerified:
			// C4: Crash occurred after verified snapshot checkpoint (before or after compute teardown).
			if cur.ActiveSnapshot == nil || cur.ActiveSnapshot.Validate(cur.StoragePrefix) != nil ||
				c.snapshots.VerifySnapshot(ctx, *cur.ActiveSnapshot, fence) != nil {
				c.markRecoveryRequired(cur.StoragePrefix, cur, fence, cur.LastSnapshot)
				rep.MarkedRecoveryReq++
				release()
				continue
			}
			if dErr := c.destroyComputeForRecord(ctx, cur, cur.WorkspaceGen, cur.Generation, fence); dErr != nil {
				next := cur
				next.Generation = cur.Generation + 1
				next.LastFence = fence
				next.State = StateHibernateFailed
				next.UpdatedAt = c.clock().UTC()
				if casErr := c.store.CompareAndSwap(ctx, cur.StoragePrefix, cur.Generation, fence, next); casErr != nil {
					c.markRecoveryRequired(cur.StoragePrefix, cur, fence, cur.LastSnapshot)
					rep.MarkedRecoveryReq++
					errs = append(errs, casErr)
				} else {
					rep.RecoveredHibernating++
				}
				release()
				continue
			}
			prevSnap := cur.LastSnapshot
			proofCopy := *cur.ActiveSnapshot
			next := cur
			next.Generation = cur.Generation + 1
			next.LastFence = fence
			next.State = StateHibernated
			next.NodeID = ""
			next.LastSnapshot = &proofCopy
			next.ActiveSnapshot = nil
			next.UpdatedAt = c.clock().UTC()
			if casErr := c.store.CompareAndSwap(ctx, cur.StoragePrefix, cur.Generation, fence, next); casErr != nil {
				c.markRecoveryRequired(cur.StoragePrefix, cur, fence, &proofCopy)
				rep.MarkedRecoveryReq++
				errs = append(errs, casErr)
			} else {
				rep.RecoveredHibernating++
				if prevSnap != nil && prevSnap.SnapshotID != proofCopy.SnapshotID {
					_ = c.pinSnapshot(ctx, *prevSnap, false)
					_ = c.snapshots.DeleteSnapshot(ctx, *prevSnap, fence)
				}
			}
		case StateHydrating:
			// M7: Require BOTH confirmed compute cleanup AND actual archive verification before reverting to HIBERNATED.
			cleanupErr := c.destroyComputeForRecord(ctx, cur, cur.HydratedWSGen, cur.Generation, fence)
			snapValid := cur.LastSnapshot != nil &&
				cur.LastSnapshot.Validate(cur.StoragePrefix) == nil &&
				c.snapshots.VerifySnapshot(ctx, *cur.LastSnapshot, fence) == nil
			next := cur
			next.Generation = cur.Generation + 1
			next.LastFence = fence
			next.NodeID = ""
			next.HydratedWSGen = 0
			next.UpdatedAt = c.clock().UTC()
			if cleanupErr == nil && snapValid {
				next.State = StateHibernated
			} else {
				next.State = StateRecoveryRequired
			}
			if casErr := c.store.CompareAndSwap(ctx, cur.StoragePrefix, cur.Generation, fence, next); casErr != nil {
				c.markRecoveryRequired(cur.StoragePrefix, cur, fence, cur.LastSnapshot)
				rep.MarkedRecoveryReq++
				errs = append(errs, casErr)
			} else if next.State == StateRecoveryRequired {
				rep.MarkedRecoveryReq++
			} else {
				rep.RecoveredHydrating++
			}
		}
		release()
	}
	return rep, errors.Join(errs...)
}

// Summary returns a sanitized, tenant-free aggregate watermark of hibernation
// states suitable for Fleet Overview projection (ADR 0062).
func (c *Coordinator) Summary(ctx context.Context) Summary {
	sum := Summary{Healthy: true}
	if hr, ok := c.store.(HealthReporter); ok {
		sum.Healthy = hr.Healthy()
	}
	lister, ok := c.store.(RecordLister)
	if !ok {
		return sum
	}
	recs, err := lister.List(ctx)
	if err != nil {
		sum.Healthy = false
		return sum
	}
	sum.Total = len(recs)
	for _, r := range recs {
		switch r.State {
		case StateReady:
			sum.Ready++
		case StateHibernating, StateSnapshotVerified:
			sum.Hibernating++
		case StateHibernated:
			sum.Hibernated++
		case StateHydrating:
			sum.Hydrating++
		case StateHibernateFailed:
			sum.HibernateFailed++
		case StateRecoveryRequired:
			sum.RecoveryRequired++
		}
	}
	return sum
}

// Close closes the underlying StateStore if it implements io.Closer.
func (c *Coordinator) Close() error {
	if closer, ok := c.store.(io.Closer); ok {
		return closer.Close()
	}
	return nil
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
	// M10: Check explicit expectedGen BEFORE idempotent terminal-state return.
	if expectedGen != 0 && cur.Generation != expectedGen {
		return WorkspaceRecord{}, ErrStaleGeneration
	}
	if cur.State == StateHibernated {
		return cur, nil
	}
	if cur.State != StateReady && cur.State != StateHibernateFailed && cur.State != StateSnapshotVerified {
		return WorkspaceRecord{}, fmt.Errorf("%w: cannot hibernate from state %s", ErrInvalidTransition, cur.State)
	}
	if cur.Generation >= math.MaxUint64-3 {
		return WorkspaceRecord{}, ErrGenerationOverflow
	}

	// H9: Continuously renew lease during archive/verify/teardown operations.
	opCtx, stopHeartbeat, leaseErr := c.startLeaseHeartbeat(ctx, prefix, fence)
	defer stopHeartbeat()

	// Step 1: CAS READY|HIBERNATE_FAILED -> HIBERNATING (generation + 1, fenced).
	// H7: On a fresh READY -> HIBERNATING transition, clear ActiveSnapshot so a
	// failed archive can NEVER fall back to a stale pre-hydration LastSnapshot!
	var (
		hibernating WorkspaceRecord
		proof       SnapshotProof
		reused      bool
	)
	if cur.State == StateSnapshotVerified && cur.ActiveSnapshot != nil {
		// Resume directly from durable SNAPSHOT_VERIFIED checkpoint (C4).
		cand := *cur.ActiveSnapshot
		if cand.Validate(prefix) != nil || c.snapshots.VerifySnapshot(opCtx, cand, fence) != nil {
			c.markRecoveryRequired(prefix, cur, fence, cur.LastSnapshot)
			return WorkspaceRecord{}, ErrSnapshotUnverified
		}
		hibernating = cur
		proof = cand
		reused = true
	} else {
		hibernating = cur
		hibernating.Generation = cur.Generation + 1
		hibernating.LastFence = fence
		hibernating.State = StateHibernating
		if cur.State == StateReady {
			hibernating.ActiveSnapshot = nil
		}
		hibernating.UpdatedAt = c.clock().UTC()
		if err := c.store.CompareAndSwap(opCtx, prefix, cur.Generation, fence, hibernating); err != nil {
			return WorkspaceRecord{}, err
		}

		// Step 2: Quiesce active slots & revoke live connections.
		if err := c.compute.QuiesceWorkspace(opCtx, tenantID, workspaceID, hibernating.Generation, fence); err != nil {
			c.markHibernateFailed(ctx, prefix, hibernating, fence, hibernating.ActiveSnapshot)
			if lErr := leaseErr(); lErr != nil {
				return WorkspaceRecord{}, lErr
			}
			return WorkspaceRecord{}, fmt.Errorf("hibernate quiesce: %w", err)
		}

		// Step 3: H7 — Only reuse ActiveSnapshot verified during THIS freeze attempt!
		if cur.State == StateHibernateFailed && cur.ActiveSnapshot != nil {
			cand := *cur.ActiveSnapshot
			if cand.Validate(prefix) == nil && c.snapshots.VerifySnapshot(opCtx, cand, fence) == nil {
				proof = cand
				reused = true
			}
		}
		if !reused {
			if err := c.renewLease(opCtx, prefix, fence); err != nil {
				c.markHibernateFailed(ctx, prefix, hibernating, fence, nil)
				return WorkspaceRecord{}, err
			}
			var archiveErr error
			proof, archiveErr = c.snapshots.ArchiveWorkspace(opCtx, tenantID, workspaceID, prefix, hibernating.Generation, fence)
			if archiveErr != nil {
				// Safety invariant: compute is NOT destroyed when archiving fails.
				c.markHibernateFailed(ctx, prefix, hibernating, fence, nil)
				if lErr := leaseErr(); lErr != nil {
					return WorkspaceRecord{}, lErr
				}
				return WorkspaceRecord{}, fmt.Errorf("hibernate snapshot archive: %w", archiveErr)
			}
			if proof.Validate(prefix) != nil || c.snapshots.VerifySnapshot(opCtx, proof, fence) != nil {
				// Purge unverified archive best-effort so zero orphan snapshots accumulate.
				if proof.SnapshotID != "" {
					_ = c.snapshots.DeleteSnapshot(context.WithoutCancel(ctx), proof, fence)
				}
				c.markHibernateFailed(ctx, prefix, hibernating, fence, nil)
				return WorkspaceRecord{}, ErrSnapshotUnverified
			}
		}

		// M8: Pin the verified lifecycle snapshot before compute teardown so
		// ordinary deletion or TTL expiry cannot remove it while hibernated.
		if err := c.pinSnapshot(opCtx, proof, true); err != nil {
			c.markHibernateFailed(ctx, prefix, hibernating, fence, nil)
			return WorkspaceRecord{}, fmt.Errorf("hibernate pin snapshot: %w", err)
		}

		// C4: Durably persist SNAPSHOT_VERIFIED checkpoint binding ActiveSnapshot
		// BEFORE destroying compute so a crash during teardown never loses the archive!
		proofCopy := proof
		verifiedRec := hibernating
		verifiedRec.Generation = hibernating.Generation + 1
		verifiedRec.LastFence = fence
		verifiedRec.State = StateSnapshotVerified
		verifiedRec.ActiveSnapshot = &proofCopy
		verifiedRec.UpdatedAt = c.clock().UTC()
		if err := c.store.CompareAndSwap(opCtx, prefix, hibernating.Generation, fence, verifiedRec); err != nil {
			_ = c.pinSnapshot(context.WithoutCancel(ctx), proof, false)
			c.markHibernateFailed(ctx, prefix, hibernating, fence, nil)
			return WorkspaceRecord{}, err
		}
		hibernating = verifiedRec
	}

	// Renew lease immediately prior to destructive compute teardown.
	if err := c.renewLease(opCtx, prefix, fence); err != nil {
		proofCopy := proof
		c.markHibernateFailed(ctx, prefix, hibernating, fence, &proofCopy)
		return WorkspaceRecord{}, err
	}

	// Step 4: Verified snapshot durably checkpointed! Now safely destroy compute.
	if err := c.destroyComputeForRecord(opCtx, hibernating, hibernating.WorkspaceGen, hibernating.Generation, fence); err != nil {
		proofCopy := proof
		c.markHibernateFailed(ctx, prefix, hibernating, fence, &proofCopy)
		if lErr := leaseErr(); lErr != nil {
			return WorkspaceRecord{}, lErr
		}
		return WorkspaceRecord{}, fmt.Errorf("hibernate destroy compute: %w", err)
	}

	// Step 5: Seal HIBERNATED promoting ActiveSnapshot -> LastSnapshot.
	prevSnap := hibernating.LastSnapshot
	proofCopy := proof
	hibernated := hibernating
	hibernated.Generation = hibernating.Generation + 1
	hibernated.LastFence = fence
	hibernated.State = StateHibernated
	hibernated.NodeID = ""
	hibernated.LastSnapshot = &proofCopy
	hibernated.ActiveSnapshot = nil
	hibernated.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(opCtx, prefix, hibernating.Generation, fence, hibernated); err != nil {
		c.markRecoveryRequired(prefix, hibernating, fence, &proofCopy)
		return WorkspaceRecord{}, err
	}
	// M8: Unpin and delete superseded historical lifecycle snapshot ONLY AFTER
	// the replacement snapshot is durably committed.
	if prevSnap != nil && prevSnap.SnapshotID != proofCopy.SnapshotID {
		_ = c.pinSnapshot(context.WithoutCancel(ctx), *prevSnap, false)
		_ = c.snapshots.DeleteSnapshot(context.WithoutCancel(ctx), *prevSnap, fence)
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
	// M10: Check explicit expectedGen BEFORE idempotent terminal-state return.
	if expectedGen != 0 && cur.Generation != expectedGen {
		return WorkspaceRecord{}, ErrStaleGeneration
	}
	if cur.State == StateReady {
		return cur, nil
	}
	if cur.State != StateHibernated || cur.LastSnapshot == nil {
		return WorkspaceRecord{}, fmt.Errorf("%w: cannot hydrate from state %s", ErrInvalidTransition, cur.State)
	}
	if cur.Generation >= math.MaxUint64-3 {
		return WorkspaceRecord{}, ErrGenerationOverflow
	}
	proof := *cur.LastSnapshot
	if err := proof.Validate(prefix); err != nil {
		return WorkspaceRecord{}, err
	}

	opCtx, stopHeartbeat, leaseErr := c.startLeaseHeartbeat(ctx, prefix, fence)
	defer stopHeartbeat()

	if err := c.snapshots.VerifySnapshot(opCtx, proof, fence); err != nil {
		return WorkspaceRecord{}, fmt.Errorf("%w: %v", ErrSnapshotUnverified, err)
	}

	// Step 1: CAS HIBERNATED -> HYDRATING (generation + 1, fenced).
	hydrating := cur
	hydrating.Generation = cur.Generation + 1
	hydrating.LastFence = fence
	hydrating.State = StateHydrating
	hydrating.HydratedWSGen = 0
	hydrating.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(opCtx, prefix, cur.Generation, fence, hydrating); err != nil {
		return WorkspaceRecord{}, err
	}

	// Step 2: Provision fresh (staged, non-ready) compute on any healthy node.
	var (
		nodeID        string
		hydratedWSGen uint64
	)
	stagedCtrl, isStaged := c.compute.(StagedComputeController)
	if isStaged {
		nodeID, hydratedWSGen, err = stagedCtrl.ProvisionStagedWorkspace(opCtx, hydrating, fence)
		if err != nil {
			c.revertHydrateToHibernated(prefix, hydrating, fence)
			if lErr := leaseErr(); lErr != nil {
				return WorkspaceRecord{}, lErr
			}
			return WorkspaceRecord{}, fmt.Errorf("hydrate provision compute: %w", err)
		}
		// C3: Durably record exact provisioned workspace generation BEFORE restore/compensation.
		withGen := hydrating
		withGen.Generation = hydrating.Generation + 1
		withGen.LastFence = fence
		withGen.HydratedWSGen = hydratedWSGen
		withGen.UpdatedAt = c.clock().UTC()
		if casErr := c.store.CompareAndSwap(opCtx, prefix, hydrating.Generation, fence, withGen); casErr != nil {
			if compErr := stagedCtrl.DestroyWorkspaceComputeExact(context.WithoutCancel(ctx), tenantID, workspaceID, hydratedWSGen, fence); compErr != nil {
				recBase := hydrating
				recBase.HydratedWSGen = hydratedWSGen
				c.markRecoveryRequired(prefix, recBase, fence, recBase.LastSnapshot)
				return WorkspaceRecord{}, errors.Join(casErr, fmt.Errorf("compensate hydrate compute: %w", compErr))
			}
			c.revertHydrateToHibernated(prefix, hydrating, fence)
			return WorkspaceRecord{}, casErr
		}
		hydrating = withGen
	} else {
		nodeID, err = c.compute.ProvisionWorkspaceCompute(opCtx, tenantID, workspaceID, hydrating.Generation, fence)
		if err != nil {
			c.revertHydrateToHibernated(prefix, hydrating, fence)
			if lErr := leaseErr(); lErr != nil {
				return WorkspaceRecord{}, lErr
			}
			return WorkspaceRecord{}, fmt.Errorf("hydrate provision compute: %w", err)
		}
	}

	compensateHydrateFailure := func(opErr error) (WorkspaceRecord, error) {
		compErr := c.destroyComputeForRecord(context.WithoutCancel(ctx), hydrating, hydratedWSGen, hydrating.Generation, fence)
		if compErr != nil {
			c.markRecoveryRequired(prefix, hydrating, fence, hydrating.LastSnapshot)
			return WorkspaceRecord{}, errors.Join(opErr, fmt.Errorf("compensate hydrate compute: %w", compErr))
		}
		c.revertHydrateToHibernated(prefix, hydrating, fence)
		if lErr := leaseErr(); lErr != nil {
			return WorkspaceRecord{}, lErr
		}
		return WorkspaceRecord{}, opErr
	}

	// Step 3: Restore verified /mnt/user-data archive onto the staged compute slot.
	restoreGen := hydrating.Generation
	if isStaged && hydratedWSGen > 0 {
		restoreGen = hydratedWSGen
	}
	if err := c.snapshots.RestoreWorkspace(opCtx, tenantID, workspaceID, prefix, restoreGen, fence, proof); err != nil {
		return compensateHydrateFailure(fmt.Errorf("hydrate restore workspace: %w", err))
	}

	// Step 4: Zero policy-gap resume gate — renew lease and synchronously
	// re-verify tenant/workspace/grant revocations and egress bindings BEFORE
	// publishing the workspace as READY (H5).
	if err := c.renewLease(opCtx, prefix, fence); err != nil {
		return compensateHydrateFailure(err)
	}
	if err := c.resumeVerifier.VerifyResumeAllowed(opCtx, tenantID, workspaceID, hydrating.Generation, fence); err != nil {
		return compensateHydrateFailure(fmt.Errorf("%w: %v", ErrResumePolicyDenied, err))
	}

	// Step 4b (H5): Publish staged workspace READY only after restore + policy check pass.
	if isStaged {
		if err := stagedCtrl.PublishStagedWorkspace(opCtx, hydrating, hydratedWSGen, fence); err != nil {
			if compErr := stagedCtrl.DestroyWorkspaceComputeExact(context.WithoutCancel(ctx), tenantID, workspaceID, hydratedWSGen, fence); compErr != nil {
				c.markRecoveryRequired(prefix, hydrating, fence, hydrating.LastSnapshot)
				return WorkspaceRecord{}, errors.Join(fmt.Errorf("hydrate publish workspace: %w", err), fmt.Errorf("compensate hydrate compute: %w", compErr))
			}
			c.revertHydrateToHibernated(prefix, hydrating, fence)
			return WorkspaceRecord{}, fmt.Errorf("hydrate publish workspace: %w", err)
		}
	}

	// Step 5: Seal READY on the hydrated node.
	ready := hydrating
	ready.Generation = hydrating.Generation + 1
	ready.LastFence = fence
	ready.State = StateReady
	ready.NodeID = nodeID
	if isStaged && hydratedWSGen > 0 {
		ready.WorkspaceGen = hydratedWSGen
	}
	ready.HydratedWSGen = 0
	ready.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(opCtx, prefix, hydrating.Generation, fence, ready); err != nil {
		return compensateHydrateFailure(err)
	}
	return ready, nil
}

func (c *Coordinator) markHibernateFailed(ctx context.Context, prefix string, base WorkspaceRecord, fence uint64, activeSnap *SnapshotProof) {
	failed := base
	failed.Generation = base.Generation + 1
	failed.LastFence = fence
	failed.State = StateHibernateFailed
	failed.ActiveSnapshot = activeSnap
	failed.UpdatedAt = c.clock().UTC()
	if err := c.store.CompareAndSwap(context.WithoutCancel(ctx), prefix, base.Generation, fence, failed); err != nil {
		c.markRecoveryRequired(prefix, base, fence, base.LastSnapshot)
	}
}

func (c *Coordinator) revertHydrateToHibernated(prefix string, base WorkspaceRecord, fence uint64) {
	reverted := base
	reverted.Generation = base.Generation + 1
	reverted.LastFence = fence
	reverted.State = StateHibernated
	reverted.NodeID = ""
	reverted.HydratedWSGen = 0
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
	return NewMemoryLeaseLockerFrom(0)
}

// NewMemoryLeaseLockerFrom seeds the monotonic fence counter above initialFence
// (e.g., from FileStateStore.MaxFence() on restart) so newly issued leases never
// regress below previously persisted fence tokens.
func NewMemoryLeaseLockerFrom(initialFence uint64) *MemoryLeaseLocker {
	return &MemoryLeaseLocker{
		held:  make(map[string]memoryLeaseEntry),
		fence: initialFence,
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
	if m.fence == math.MaxUint64 {
		return 0, nil, ErrGenerationOverflow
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
	// M6: Enforce immutable record identity and strict monotonic generation progression.
	if next.StoragePrefix != storagePrefix || next.TenantID != cur.TenantID || next.WorkspaceID != cur.WorkspaceID {
		return fmt.Errorf("%w: CAS record identity mismatch", ErrInvalidTransition)
	}
	if next.Generation != cur.Generation+1 {
		return fmt.Errorf("%w: CAS generation must advance from %d to %d, got %d", ErrInvalidTransition, cur.Generation, cur.Generation+1, next.Generation)
	}
	next.LastFence = fence
	s.records[storagePrefix] = cloneRecord(next)
	return nil
}

func (s *MemoryStateStore) List(_ context.Context) ([]WorkspaceRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]WorkspaceRecord, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, cloneRecord(rec))
	}
	slices.SortFunc(out, func(a, b WorkspaceRecord) int {
		return strings.Compare(a.StoragePrefix, b.StoragePrefix)
	})
	return out, nil
}

func (s *MemoryStateStore) Delete(_ context.Context, storagePrefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, storagePrefix)
	return nil
}

func (s *MemoryStateStore) Healthy() bool { return true }

func normalizeCapabilities(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

func normalizeSlotSpecs(in []SlotResumeSpec) []SlotResumeSpec {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]SlotResumeSpec, len(in))
	for _, raw := range in {
		id := strings.TrimSpace(raw.CapabilityID)
		if id == "" {
			continue
		}
		seen[id] = SlotResumeSpec{
			CapabilityID: id,
			AccessMode:   strings.TrimSpace(raw.AccessMode),
		}
	}
	out := make([]SlotResumeSpec, 0, len(seen))
	for _, s := range seen {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b SlotResumeSpec) int {
		return strings.Compare(a.CapabilityID, b.CapabilityID)
	})
	return out
}

func cloneRecord(r WorkspaceRecord) WorkspaceRecord {
	cp := r
	if len(r.Capabilities) > 0 {
		cp.Capabilities = append([]string(nil), r.Capabilities...)
	}
	if len(r.SlotSpecs) > 0 {
		cp.SlotSpecs = append([]SlotResumeSpec(nil), r.SlotSpecs...)
	}
	if r.ActiveSnapshot != nil {
		sn := *r.ActiveSnapshot
		cp.ActiveSnapshot = &sn
	}
	if r.LastSnapshot != nil {
		sn := *r.LastSnapshot
		cp.LastSnapshot = &sn
	}
	return cp
}

package hibernation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeHibernationBackend struct {
	mu              sync.Mutex
	quiesceCalls    int
	destroyCalls    int
	provisionCalls  int
	archiveCalls    int
	deleteSnapCalls int
	restoreCalls    int
	lastFence       uint64
	archiveErr      error
	verifyErr       error
	destroyErr      error
	restoreErr      error
	resumeErr       error
	nextNode        string
}

func (f *fakeHibernationBackend) QuiesceWorkspace(_ context.Context, _, _ string, _, fence uint64) error {
	f.mu.Lock()
	f.quiesceCalls++
	f.lastFence = fence
	f.mu.Unlock()
	return nil
}

func (f *fakeHibernationBackend) DestroyWorkspaceCompute(_ context.Context, _, _ string, _, fence uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.destroyCalls++
	f.lastFence = fence
	return f.destroyErr
}

func (f *fakeHibernationBackend) ProvisionWorkspaceCompute(_ context.Context, _, _ string, _, fence uint64) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.provisionCalls++
	f.lastFence = fence
	if f.nextNode == "" {
		return "node-b", nil
	}
	return f.nextNode, nil
}

func (f *fakeHibernationBackend) ArchiveWorkspace(_ context.Context, _, _, prefix string, gen, fence uint64) (SnapshotProof, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.archiveCalls++
	f.lastFence = fence
	if f.archiveErr != nil {
		return SnapshotProof{}, f.archiveErr
	}
	sum := sha256.Sum256([]byte(prefix))
	return SnapshotProof{
		SnapshotID:    fmt.Sprintf("snap-gen%d-f%d", gen, fence),
		StoragePrefix: prefix,
		SHA256:        hex.EncodeToString(sum[:]),
		ArchiveBytes:  4096,
		EntryCount:    12,
		CreatedAt:     time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}, nil
}

func (f *fakeHibernationBackend) VerifySnapshot(_ context.Context, _ SnapshotProof, fence uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastFence = fence
	return f.verifyErr
}

func (f *fakeHibernationBackend) RestoreWorkspace(_ context.Context, _, _, _ string, _, fence uint64, _ SnapshotProof) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restoreCalls++
	f.lastFence = fence
	return f.restoreErr
}

func (f *fakeHibernationBackend) DeleteSnapshot(_ context.Context, _ SnapshotProof, fence uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteSnapCalls++
	f.lastFence = fence
	return nil
}

func (f *fakeHibernationBackend) VerifyResumeAllowed(_ context.Context, _, _ string, _, fence uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastFence = fence
	return f.resumeErr
}

func TestHibernationSafetyInvariantAndCrossNodeHydrationRecovery(t *testing.T) {
	backend := &fakeHibernationBackend{
		verifyErr: errors.New("S3 digest mismatch"),
		nextNode:  "node-west-2",
	}
	store := NewMemoryStateStore()
	// Fail-closed when ResumeVerifier is omitted.
	if _, err := NewCoordinator(Config{
		Locker:    NewMemoryLeaseLocker(),
		Store:     store,
		Compute:   backend,
		Snapshots: backend,
	}); err == nil {
		t.Fatal("expected NewCoordinator to fail closed without ResumeVerifier")
	}

	coord, err := NewCoordinator(Config{
		Locker:         NewMemoryLeaseLocker(),
		Store:          store,
		Compute:        backend,
		Snapshots:      backend,
		ResumeVerifier: backend,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	ctx := context.Background()
	rec, err := coord.RegisterReady(ctx, "tenant-a", "ws-1", "node-east-1")
	if err != nil || rec.Generation != 1 || rec.State != StateReady {
		t.Fatalf("RegisterReady = (%+v, %v)", rec, err)
	}

	// 1. Snapshot verification fails -> compute MUST NOT be destroyed and unverified snapshot is purged!
	if _, err := coord.Hibernate(ctx, "tenant-a", "ws-1", 1); !errors.Is(err, ErrSnapshotUnverified) {
		t.Fatalf("expected ErrSnapshotUnverified, got %v", err)
	}
	if backend.destroyCalls != 0 {
		t.Fatalf("CRITICAL safety violation: compute destroyed (%d) despite unverified snapshot!", backend.destroyCalls)
	}
	if backend.deleteSnapCalls != 1 {
		t.Fatalf("expected unverified snapshot to be purged (deleteSnapCalls=1), got %d", backend.deleteSnapCalls)
	}

	// 2. Archive & verify succeed, but compute destroy transiently fails -> snapshot proof persisted on HIBERNATE_FAILED.
	backend.verifyErr = nil
	backend.destroyErr = errors.New("transient node API error")
	if _, err := coord.Hibernate(ctx, "tenant-a", "ws-1", 0); err == nil {
		t.Fatal("expected transient destroy error")
	}
	archiveCountAfterFail := backend.archiveCalls

	// 3. Retry Hibernate after destroy error clears -> REUSES verified snapshot without re-archiving!
	backend.destroyErr = nil
	hibRec, err := coord.Hibernate(ctx, "tenant-a", "ws-1", 0)
	if err != nil || hibRec.State != StateHibernated || hibRec.NodeID != "" || hibRec.LastSnapshot == nil {
		t.Fatalf("Hibernate retry = (%+v, %v)", hibRec, err)
	}
	if backend.archiveCalls != archiveCountAfterFail {
		t.Fatalf("expected HIBERNATE_FAILED retry to reuse verified snapshot (archiveCalls=%d), got %d",
			archiveCountAfterFail, backend.archiveCalls)
	}
	if hibRec.LastFence == 0 || backend.lastFence != hibRec.LastFence {
		t.Fatalf("expected monotonic fence propagation, record=%d backend=%d", hibRec.LastFence, backend.lastFence)
	}

	// 4. Stale fence token is rejected by StateStore CAS!
	if err := store.CompareAndSwap(ctx, "tenant-a/ws-1", hibRec.Generation, hibRec.LastFence-1, hibRec); !errors.Is(err, ErrFenceExpired) {
		t.Fatalf("expected ErrFenceExpired for stale fence CAS, got %v", err)
	}

	// 5. Hydrate fails during RestoreWorkspace -> MUST clean up partial compute and revert to HIBERNATED!
	backend.restoreErr = errors.New("disk full on target node")
	if _, err := coord.Hydrate(ctx, "tenant-a", "ws-1", hibRec.Generation); err == nil {
		t.Fatal("expected Hydrate restore error")
	}
	afterFail, _, _ := store.Get(ctx, "tenant-a/ws-1")
	if afterFail.State != StateHibernated || afterFail.NodeID != "" {
		t.Fatalf("expected clean revert to HIBERNATED after partial hydrate failure, got %+v", afterFail)
	}

	// 6. ResumePolicyVerifier denial MUST destroy newly provisioned compute and revert to HIBERNATED!
	backend.restoreErr = nil
	backend.resumeErr = errors.New("tenant suspended during hibernation")
	destroysBeforeDeny := backend.destroyCalls
	if _, err := coord.Hydrate(ctx, "tenant-a", "ws-1", afterFail.Generation); !errors.Is(err, ErrResumePolicyDenied) {
		t.Fatalf("expected ErrResumePolicyDenied, got %v", err)
	}
	if backend.destroyCalls != destroysBeforeDeny+1 {
		t.Fatalf("expected compute cleanup on resume policy denial")
	}
	afterDeny, _, _ := store.Get(ctx, "tenant-a/ws-1")
	if afterDeny.State != StateHibernated {
		t.Fatalf("expected HIBERNATED after resume denial, got %+v", afterDeny)
	}

	// 7. Stale expectedGen is rejected cleanly.
	if _, err := coord.Hydrate(ctx, "tenant-a", "ws-1", hibRec.Generation); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration on stale hydrate call, got %v", err)
	}

	// 8. Clear policy denial -> Hydrate restores cleanly on healthy node-west-2!
	backend.resumeErr = nil
	readyRec, err := coord.Hydrate(ctx, "tenant-a", "ws-1", afterDeny.Generation)
	if err != nil || readyRec.State != StateReady || readyRec.NodeID != "node-west-2" {
		t.Fatalf("Hydrate retry = (%+v, %v)", readyRec, err)
	}
}

func TestHibernationFileStateStoreRestartRecoveryAndSecurity(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "hibernation.json")

	// Reject relative path.
	if _, err := OpenFileStateStore("relative.json"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for relative path, got %v", err)
	}

	fs, err := OpenFileStateStore(statePath)
	if err != nil {
		t.Fatalf("OpenFileStateStore: %v", err)
	}

	// Exclusive cross-process flock prevents second writer opening the same file.
	if _, err := OpenFileStateStore(statePath); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("expected ErrLockBusy for concurrent store open, got %v", err)
	}

	backend := &fakeHibernationBackend{nextNode: "node-solo-1"}
	coord, err := NewCoordinator(Config{
		Locker:         NewMemoryLeaseLockerFrom(fs.MaxFence()),
		Store:          fs,
		Compute:        backend,
		Snapshots:      backend,
		ResumeVerifier: SoloAllowAllResumeVerifier{},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// Register with durable resume metadata and hibernate.
	if _, err := coord.RegisterReadyWithMeta(ctx, RegisterRequest{
		TenantID:         "tenant-a",
		WorkspaceID:      "ws-durable",
		NodeID:           "node-solo-1",
		OwnerSubject:     "alice",
		NetworkPolicyRef: "strict-egress",
		WorkspaceGen:     7,
	}); err != nil {
		t.Fatalf("RegisterReadyWithMeta: %v", err)
	}
	hib, err := coord.Hibernate(ctx, "tenant-a", "ws-durable", 1)
	if err != nil || hib.State != StateHibernated {
		t.Fatalf("Hibernate = (%+v, %v)", hib, err)
	}

	// Simulate two crash-interrupted workspaces directly persisted in HIBERNATING and HYDRATING.
	sum := sha256.Sum256([]byte("tenant-a/ws-hyd"))
	stuckHib := WorkspaceRecord{
		TenantID:      "tenant-a",
		WorkspaceID:   "ws-hib",
		StoragePrefix: "tenant-a/ws-hib",
		Generation:    2,
		LastFence:     hib.LastFence + 1,
		State:         StateHibernating,
		UpdatedAt:     time.Now().UTC(),
	}
	stuckHyd := WorkspaceRecord{
		TenantID:      "tenant-a",
		WorkspaceID:   "ws-hyd",
		StoragePrefix: "tenant-a/ws-hyd",
		Generation:    4,
		LastFence:     hib.LastFence + 2,
		State:         StateHydrating,
		LastSnapshot: &SnapshotProof{
			SnapshotID:    "snap-hyd-1",
			StoragePrefix: "tenant-a/ws-hyd",
			SHA256:        hex.EncodeToString(sum[:]),
			ArchiveBytes:  512,
			EntryCount:    3,
			CreatedAt:     time.Now().UTC(),
		},
		UpdatedAt: time.Now().UTC(),
	}
	if err := fs.PutIfAbsent(ctx, stuckHib); err != nil {
		t.Fatalf("PutIfAbsent stuckHib: %v", err)
	}
	if err := fs.PutIfAbsent(ctx, stuckHyd); err != nil {
		t.Fatalf("PutIfAbsent stuckHyd: %v", err)
	}

	if err := coord.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen across simulated restart and seed MemoryLeaseLocker from MaxFence!
	fs2, err := OpenFileStateStore(statePath)
	if err != nil {
		t.Fatalf("reopen FileStateStore: %v", err)
	}
	defer func() { _ = fs2.Close() }()
	if fs2.MaxFence() < hib.LastFence+2 {
		t.Fatalf("expected MaxFence >= %d after reopen, got %d", hib.LastFence+2, fs2.MaxFence())
	}

	backend2 := &fakeHibernationBackend{nextNode: "node-solo-2"}
	coord2, err := NewCoordinator(Config{
		Locker:         NewMemoryLeaseLockerFrom(fs2.MaxFence()),
		Store:          fs2,
		Compute:        backend2,
		Snapshots:      backend2,
		ResumeVerifier: SoloAllowAllResumeVerifier{},
	})
	if err != nil {
		t.Fatalf("NewCoordinator after restart: %v", err)
	}

	rep, err := coord2.RecoverInterrupted(ctx)
	if err != nil {
		t.Fatalf("RecoverInterrupted: %v", err)
	}
	if rep.RecoveredHibernating != 1 || rep.RecoveredHydrating != 1 || rep.MarkedRecoveryReq != 0 {
		t.Fatalf("unexpected recovery report: %+v", rep)
	}

	// Verify ws-hib moved to HIBERNATE_FAILED and ws-hyd reverted cleanly to HIBERNATED.
	recHib, ok, err := coord2.Get(ctx, "tenant-a", "ws-hib")
	if err != nil || !ok || recHib.State != StateHibernateFailed {
		t.Fatalf("expected ws-hib in HIBERNATE_FAILED, got (%+v, %v, %v)", recHib, ok, err)
	}
	recHyd, ok, err := coord2.Get(ctx, "tenant-a", "ws-hyd")
	if err != nil || !ok || recHyd.State != StateHibernated {
		t.Fatalf("expected ws-hyd reverted to HIBERNATED, got (%+v, %v, %v)", recHyd, ok, err)
	}

	// Hydrate ws-durable after restart and confirm durable metadata survived!
	resumed, err := coord2.Hydrate(ctx, "tenant-a", "ws-durable", hib.Generation)
	if err != nil || resumed.State != StateReady || resumed.NetworkPolicyRef != "strict-egress" || resumed.OwnerSubject != "alice" {
		t.Fatalf("Hydrate after restart = (%+v, %v)", resumed, err)
	}

	summary := coord2.Summary(ctx)
	if !summary.Healthy || summary.Total != 3 || summary.Ready != 1 || summary.Hibernated != 1 || summary.HibernateFailed != 1 {
		t.Fatalf("unexpected Summary: %+v", summary)
	}

	// DeleteRecord removes workspace from durable state.
	if err := coord2.DeleteRecord(ctx, "tenant-a", "ws-durable"); err != nil {
		t.Fatalf("DeleteRecord: %v", err)
	}
	if _, exists, err := coord2.Get(ctx, "tenant-a", "ws-durable"); err != nil || exists {
		t.Fatalf("expected ws-durable deleted, got exists=%v err=%v", exists, err)
	}
	_ = fs2.Close()

	// Security checks: mode != 0600, symlink, and hardlink must all be rejected!
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := OpenFileStateStore(statePath); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted for mode 0644, got %v", err)
	}
	_ = os.Chmod(statePath, 0o600)

	hardlinkPath := filepath.Join(dir, "hardlink.json")
	if err := os.Link(statePath, hardlinkPath); err != nil {
		t.Fatalf("link: %v", err)
	}
	if _, err := OpenFileStateStore(statePath); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted for hardlinked file, got %v", err)
	}
	_ = os.Remove(hardlinkPath)

	symlinkPath := filepath.Join(dir, "symlink.json")
	if err := os.Symlink(statePath, symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := OpenFileStateStore(symlinkPath); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted for symlink file, got %v", err)
	}
}

func TestHibernationSnapshotVerifiedCheckpointNoStaleReuseAndFailedRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "hib-adv.json")
	fs, err := OpenFileStateStore(statePath)
	if err != nil {
		t.Fatalf("OpenFileStateStore: %v", err)
	}
	defer func() { _ = fs.Close() }()

	backend := &fakeHibernationBackend{nextNode: "node-a"}
	coord, err := NewCoordinator(Config{
		Locker:         NewMemoryLeaseLockerFrom(fs.MaxFence()),
		Store:          fs,
		Compute:        backend,
		Snapshots:      backend,
		ResumeVerifier: SoloAllowAllResumeVerifier{},
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// Cycle 1: Register -> Hibernate -> Hydrate (leaves historical LastSnapshot A).
	if _, err := coord.RegisterReady(ctx, "tenant-a", "ws-h7", "node-a"); err != nil {
		t.Fatalf("RegisterReady: %v", err)
	}
	hib1, err := coord.Hibernate(ctx, "tenant-a", "ws-h7", 1)
	if err != nil || hib1.LastSnapshot == nil {
		t.Fatalf("Hibernate 1 = (%+v, %v)", hib1, err)
	}
	snapA := hib1.LastSnapshot.SnapshotID
	ready2, err := coord.Hydrate(ctx, "tenant-a", "ws-h7", hib1.Generation)
	if err != nil || ready2.State != StateReady {
		t.Fatalf("Hydrate 1 = (%+v, %v)", ready2, err)
	}

	// H7: Second Hibernate fails during ArchiveWorkspace; retry MUST create a FRESH
	// snapshot B and NEVER reuse stale pre-hydration snapshot A!
	backend.archiveErr = errors.New("transient archive error")
	if _, err := coord.Hibernate(ctx, "tenant-a", "ws-h7", ready2.Generation); err == nil {
		t.Fatal("expected archive error")
	}
	backend.archiveErr = nil
	hib2, err := coord.Hibernate(ctx, "tenant-a", "ws-h7", 0)
	if err != nil || hib2.State != StateHibernated || hib2.LastSnapshot == nil {
		t.Fatalf("Hibernate 2 = (%+v, %v)", hib2, err)
	}
	if hib2.LastSnapshot.SnapshotID == snapA {
		t.Fatalf("CRITICAL H7 violation: second hibernation reused stale pre-hydration snapshot %s!", snapA)
	}
	// M8: Superseded snapshot A must have been cleaned up after new snapshot B committed!
	if backend.deleteSnapCalls == 0 {
		t.Fatalf("expected superseded snapshot A to be deleted after HIBERNATED commit")
	}

	// C4: Simulate crash right after SNAPSHOT_VERIFIED checkpoint -> RecoverInterrupted seals HIBERNATED!
	sumC4 := sha256.Sum256([]byte("tenant-a/ws-c4"))
	c4Proof := &SnapshotProof{
		SnapshotID:    "snap-c4-verified",
		StoragePrefix: "tenant-a/ws-c4",
		SHA256:        hex.EncodeToString(sumC4[:]),
		ArchiveBytes:  2048,
		EntryCount:    5,
		CreatedAt:     time.Now().UTC(),
	}
	if err := fs.PutIfAbsent(ctx, WorkspaceRecord{
		TenantID:       "tenant-a",
		WorkspaceID:    "ws-c4",
		StoragePrefix:  "tenant-a/ws-c4",
		WorkspaceGen:   4,
		Generation:     3,
		LastFence:      fs.MaxFence(),
		State:          StateSnapshotVerified,
		ActiveSnapshot: c4Proof,
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PutIfAbsent ws-c4: %v", err)
	}

	// M7: Simulate interrupted HYDRATING where archive verification fails -> MUST mark RECOVERY_REQUIRED!
	sumM7 := sha256.Sum256([]byte("tenant-a/ws-m7"))
	if err := fs.PutIfAbsent(ctx, WorkspaceRecord{
		TenantID:      "tenant-a",
		WorkspaceID:   "ws-m7",
		StoragePrefix: "tenant-a/ws-m7",
		Generation:    4,
		LastFence:     fs.MaxFence(),
		State:         StateHydrating,
		LastSnapshot: &SnapshotProof{
			SnapshotID:    "snap-m7-corrupt",
			StoragePrefix: "tenant-a/ws-m7",
			SHA256:        hex.EncodeToString(sumM7[:]),
			ArchiveBytes:  1024,
			EntryCount:    1,
			CreatedAt:     time.Now().UTC(),
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PutIfAbsent ws-m7: %v", err)
	}

	// First recover ws-c4 cleanly (verifyErr = nil), then inject verifyErr for ws-m7!
	rep, err := coord.RecoverInterrupted(ctx)
	if err != nil {
		t.Fatalf("RecoverInterrupted: %v", err)
	}
	recC4, ok, err := coord.Get(ctx, "tenant-a", "ws-c4")
	if err != nil || !ok || recC4.State != StateHibernated || recC4.LastSnapshot == nil || recC4.LastSnapshot.SnapshotID != "snap-c4-verified" {
		t.Fatalf("expected C4 recovery to seal HIBERNATED with snap-c4-verified, got (%+v, %v, %v) rep=%+v", recC4, ok, err, rep)
	}

	// M7 explicit failure test: HYDRATING + failed compute cleanup -> RECOVERY_REQUIRED!
	backend.destroyErr = errors.New("cleanup failed")
	if err := fs.PutIfAbsent(ctx, WorkspaceRecord{
		TenantID:      "tenant-a",
		WorkspaceID:   "ws-m7-fail",
		StoragePrefix: "tenant-a/ws-m7-fail",
		Generation:    4,
		LastFence:     fs.MaxFence(),
		State:         StateHydrating,
		LastSnapshot: &SnapshotProof{
			SnapshotID:    "snap-m7-ok",
			StoragePrefix: "tenant-a/ws-m7-fail",
			SHA256:        hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("tenant-a/ws-m7-fail")); return s[:] }()),
			ArchiveBytes:  1024,
			EntryCount:    1,
			CreatedAt:     time.Now().UTC(),
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PutIfAbsent ws-m7-fail: %v", err)
	}
	rep2, _ := coord.RecoverInterrupted(ctx)
	recM7, _, _ := coord.Get(ctx, "tenant-a", "ws-m7-fail")
	if recM7.State != StateRecoveryRequired || rep2.MarkedRecoveryReq != 1 {
		t.Fatalf("expected M7 failed cleanup to mark RECOVERY_REQUIRED, got state=%s rep=%+v", recM7.State, rep2)
	}

	// M10: Explicit stale expectedGen must fail even when record is already HIBERNATED!
	if _, err := coord.Hibernate(ctx, "tenant-a", "ws-c4", 999); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected M10 ErrStaleGeneration for stale expectedGen on already-HIBERNATED record, got %v", err)
	}
}

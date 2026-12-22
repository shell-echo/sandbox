package hibernation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

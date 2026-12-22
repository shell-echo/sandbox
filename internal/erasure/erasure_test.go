package erasure

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeErasurePorts struct {
	mu          sync.Mutex
	stopErr     error
	volErr      error
	snapErr     error
	kmsErr      error
	verifyErr   error
	orphans     OrphanCheckResult
	receipts    []Receipt
	stopCalls   int
	volCalls    int
	snapCalls   int
	kmsCalls    int
	verifyCalls int
	lastPrefix  string
	stopDelay   time.Duration
}

func (f *fakeErasurePorts) StopAndRemoveWorkspaceCompute(_ context.Context, _, _ string) error {
	if f.stopDelay > 0 {
		time.Sleep(f.stopDelay)
	}
	f.mu.Lock()
	f.stopCalls++
	err := f.stopErr
	f.mu.Unlock()
	return err
}

func (f *fakeErasurePorts) PurgeWorkspaceVolumes(_ context.Context, _, _, prefix string) (int, error) {
	f.mu.Lock()
	f.volCalls++
	f.lastPrefix = prefix
	err := f.volErr
	f.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return 2, nil
}

func (f *fakeErasurePorts) PurgeWorkspaceSnapshots(_ context.Context, _, _, prefix string) (int, error) {
	f.mu.Lock()
	f.snapCalls++
	f.lastPrefix = prefix
	err := f.snapErr
	f.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return 3, nil
}

func (f *fakeErasurePorts) ShredWorkspaceDEK(_ context.Context, _, _, _ string) error {
	f.mu.Lock()
	f.kmsCalls++
	err := f.kmsErr
	f.mu.Unlock()
	return err
}

func (f *fakeErasurePorts) VerifyZeroOrphans(_ context.Context, _, _, _ string) (OrphanCheckResult, error) {
	f.mu.Lock()
	f.verifyCalls++
	err := f.verifyErr
	orphans := f.orphans
	f.mu.Unlock()
	if err != nil {
		return OrphanCheckResult{}, err
	}
	return orphans, nil
}

func (f *fakeErasurePorts) RecordErasureReceipt(_ context.Context, r Receipt) error {
	f.mu.Lock()
	f.receipts = append(f.receipts, r)
	f.mu.Unlock()
	return nil
}

func TestVerifiableErasureLifecycleRetryAndOrphanGuard(t *testing.T) {
	ports := &fakeErasurePorts{
		snapErr: errors.New("transient S3 timeout"),
	}
	fixedNow := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	coord, err := NewCoordinator(Config{
		Compute:  ports,
		Volumes:  ports,
		Snaps:    ports,
		KMS:      ports,
		Verifier: ports,
		Receipts: ports,
		Clock:    func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	target := Target{
		TenantID:            "tenant-acme",
		WorkspaceID:         "ws-42",
		WorkspaceGeneration: 5,
		RequestedBy:         "alice",
		KMSKeyID:            "kms-dek-tenant-acme-42",
	}

	// 1. Fails mid-way at snapshot purge; state stops at VOLUMES_REMOVED.
	if _, err := coord.Erase(context.Background(), target); err == nil {
		t.Fatal("expected transient snapshot purge failure")
	}
	rec, ok := coord.Status("tenant-acme", "ws-42", 5)
	if !ok || rec.State != StateVolumesRemoved {
		t.Fatalf("expected StateVolumesRemoved after partial failure, got (%+v, %v)", rec, ok)
	}

	// 2. Retry succeeds on snapshots & KMS, but residual orphan blocks ERASED!
	ports.snapErr = nil
	ports.orphans = OrphanCheckResult{RemainingSnapshots: 1}
	if _, err := coord.Erase(context.Background(), target); !errors.Is(err, ErrOrphansRemain) {
		t.Fatalf("expected ErrOrphansRemain when orphan snapshot detected, got %v", err)
	}
	// Earlier completed phases (stop/volumes) were NOT re-run redundantly.
	if ports.stopCalls != 1 || ports.volCalls != 1 || ports.kmsCalls != 1 {
		t.Fatalf("expected idempotent resume counts stop=1 vol=1 kms=1, got %d/%d/%d",
			ports.stopCalls, ports.volCalls, ports.kmsCalls)
	}

	// 3. Once orphan is gone, final retry seals ERASED with digest-verified receipt!
	ports.orphans = OrphanCheckResult{}
	rcpt, err := coord.Erase(context.Background(), target)
	if err != nil {
		t.Fatalf("final Erase: %v", err)
	}
	if rcpt.State != StateErased || rcpt.StoragePrefix != "tenant-acme/ws-42" ||
		rcpt.VolumesRemoved != 2 || rcpt.SnapshotsRemoved != 3 || !rcpt.KMSShredded || rcpt.DigestSHA256 == "" {
		t.Fatalf("unexpected erasure receipt: %+v", rcpt)
	}

	// 4. Subsequent Erase call is strictly idempotent and returns identical receipt.
	rcpt2, err := coord.Erase(context.Background(), target)
	if err != nil || rcpt2.DigestSHA256 != rcpt.DigestSHA256 || len(ports.receipts) != 1 {
		t.Fatalf("idempotent re-erase mismatch: rcpt2=%+v receipts=%d err=%v", rcpt2, len(ports.receipts), err)
	}
}

func TestErasureConcurrentSingleFlightAndPrincipalValidation(t *testing.T) {
	ports := &fakeErasurePorts{stopDelay: 15 * time.Millisecond}
	coord, err := NewCoordinator(Config{
		Compute:  ports,
		Volumes:  ports,
		Snaps:    ports,
		KMS:      ports,
		Verifier: ports,
		Receipts: ports,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	// Invalid RequestedBy values (newline / control / oversized) must fail closed.
	for _, bad := range []string{"alice\nbob", "../admin", strings.Repeat("a", 129)} {
		if _, err := coord.Erase(context.Background(), Target{
			TenantID:            "tenant-acme",
			WorkspaceID:         "ws-99",
			WorkspaceGeneration: 1,
			RequestedBy:         bad,
		}); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("expected ErrInvalidTarget for RequestedBy=%q, got %v", bad, err)
		}
	}

	// 8 concurrent Erase calls for the same target must serialize and execute destructive phases exactly once.
	target := Target{
		TenantID:            "tenant-acme",
		WorkspaceID:         "ws-conc",
		WorkspaceGeneration: 2,
		RequestedBy:         "alice",
		KMSKeyID:            "kms-dek-conc",
	}
	var wg sync.WaitGroup
	var errCount atomic.Int32
	digests := make([]string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, rErr := coord.Erase(context.Background(), target)
			if rErr != nil {
				errCount.Add(1)
				return
			}
			digests[idx] = r.DigestSHA256
		}(i)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("unexpected concurrent Erase errors: %d", errCount.Load())
	}
	if ports.stopCalls != 1 || ports.volCalls != 1 || ports.snapCalls != 1 || ports.kmsCalls != 1 || len(ports.receipts) != 1 {
		t.Fatalf("expected single-flight execution counts=1, got stop=%d vol=%d snap=%d kms=%d receipts=%d",
			ports.stopCalls, ports.volCalls, ports.snapCalls, ports.kmsCalls, len(ports.receipts))
	}
	for i := 1; i < len(digests); i++ {
		if digests[i] == "" || digests[i] != digests[0] {
			t.Fatalf("concurrent Erase returned divergent digests: %v", digests)
		}
	}
}

package erasure

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	coord.mu.Lock()
	remainingLocks := len(coord.inFlight)
	coord.mu.Unlock()
	if remainingLocks != 0 {
		t.Fatalf("expected ref-counted inFlight map to drain to 0, got %d", remainingLocks)
	}
}

type fencedComputeFake struct {
	fakeErasurePorts
	liveGen uint64
}

func (f *fencedComputeFake) StopAndRemoveWorkspaceComputeGeneration(_ context.Context, _, _ string, wsGen uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	if f.liveGen > 0 && f.liveGen != wsGen {
		return ErrStaleGeneration
	}
	return f.stopErr
}

func (f *fencedComputeFake) PurgeWorkspaceVolumesGeneration(ctx context.Context, tenantID, workspaceID, prefix string, wsGen uint64) (int, error) {
	f.mu.Lock()
	if f.liveGen > 0 && f.liveGen != wsGen {
		f.mu.Unlock()
		return 0, ErrStaleGeneration
	}
	f.mu.Unlock()
	return f.PurgeWorkspaceVolumes(ctx, tenantID, workspaceID, prefix)
}

func (f *fencedComputeFake) PurgeWorkspaceSnapshotsGeneration(ctx context.Context, tenantID, workspaceID, prefix string, wsGen uint64) (int, error) {
	f.mu.Lock()
	if f.liveGen > 0 && f.liveGen != wsGen {
		f.mu.Unlock()
		return 0, ErrStaleGeneration
	}
	f.mu.Unlock()
	return f.PurgeWorkspaceSnapshots(ctx, tenantID, workspaceID, prefix)
}

func (f *fencedComputeFake) VerifyZeroOrphansGeneration(ctx context.Context, tenantID, workspaceID, prefix string, wsGen uint64) (OrphanCheckResult, error) {
	f.mu.Lock()
	if f.liveGen > 0 && f.liveGen != wsGen {
		f.mu.Unlock()
		return OrphanCheckResult{}, ErrStaleGeneration
	}
	f.mu.Unlock()
	return f.VerifyZeroOrphans(ctx, tenantID, workspaceID, prefix)
}

func TestErasureDurableStoreReceiptLedgerFencingAndSecurity(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "erasure-state.json")
	receiptsPath := filepath.Join(dir, "erasure-receipts.jsonl")

	// 1. Fail-closed KMS when KMSKeyID is set without a KMS shredder.
	ports := &fencedComputeFake{liveGen: 3}
	noKMS, err := NewCoordinator(Config{
		Compute:  ports,
		Volumes:  ports,
		Snaps:    ports,
		Verifier: ports,
	})
	if err != nil {
		t.Fatalf("NewCoordinator noKMS: %v", err)
	}
	if _, err := noKMS.Erase(ctx, Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-kms",
		WorkspaceGeneration: 3,
		RequestedBy:         "alice",
		KMSKeyID:            "dek-123",
	}); !errors.Is(err, ErrKMSUnavailable) {
		t.Fatalf("expected ErrKMSUnavailable, got %v", err)
	}
	if ports.stopCalls != 0 {
		t.Fatalf("expected fail-closed KMS check before compute stop, got stopCalls=%d", ports.stopCalls)
	}

	// 2. Generation-fenced compute termination refuses stale generation 2 when liveGen=3.
	if _, err := noKMS.Erase(ctx, Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-gen",
		WorkspaceGeneration: 2,
		RequestedBy:         "alice",
	}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration, got %v", err)
	}

	// 3. Durable FileRecordStore + FileReceiptSink crash-resume across restart!
	store1, err := OpenFileRecordStore(statePath)
	if err != nil {
		t.Fatalf("OpenFileRecordStore: %v", err)
	}
	// Concurrent open must fail with ErrStoreLocked.
	if _, err := OpenFileRecordStore(statePath); !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("expected ErrStoreLocked on concurrent record store open, got %v", err)
	}
	rcptSink1, err := OpenFileReceiptSink(receiptsPath)
	if err != nil {
		t.Fatalf("OpenFileReceiptSink: %v", err)
	}
	if _, err := OpenFileReceiptSink(receiptsPath); !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("expected ErrStoreLocked on concurrent receipt sink open, got %v", err)
	}

	ports.liveGen = 0
	ports.stopCalls = 0
	ports.snapErr = errors.New("crash mid-erasure")
	coord1, err := OpenCoordinator(ctx, Config{
		Compute:           ports,
		Volumes:           ports,
		Snaps:             ports,
		Verifier:          ports,
		Receipts:          rcptSink1,
		Store:             store1,
		MaxRetainedErased: 2,
	})
	if err != nil {
		t.Fatalf("OpenCoordinator 1: %v", err)
	}
	target := Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-crash",
		WorkspaceGeneration: 1,
		RequestedBy:         "alice",
	}
	if _, err := coord1.Erase(ctx, target); err == nil {
		t.Fatal("expected mid-erasure failure")
	}
	if pending := coord1.ListPending(); len(pending) != 1 || pending[0].State != StateVolumesRemoved {
		t.Fatalf("expected 1 pending record in VOLUMES_REMOVED, got %+v", pending)
	}
	if err := coord1.Close(); err != nil {
		t.Fatalf("Close coord1: %v", err)
	}

	// Reopen after simulated crash!
	store2, err := OpenFileRecordStore(statePath)
	if err != nil {
		t.Fatalf("reopen FileRecordStore: %v", err)
	}
	rcptSink2, err := OpenFileReceiptSink(receiptsPath)
	if err != nil {
		t.Fatalf("reopen FileReceiptSink: %v", err)
	}
	ports2 := &fencedComputeFake{}
	coord2, err := OpenCoordinator(ctx, Config{
		Compute:           ports2,
		Volumes:           ports2,
		Snaps:             ports2,
		Verifier:          ports2,
		Receipts:          rcptSink2,
		Store:             store2,
		MaxRetainedErased: 2,
	})
	if err != nil {
		t.Fatalf("OpenCoordinator 2: %v", err)
	}
	rcpt, err := coord2.Erase(ctx, target)
	if err != nil {
		t.Fatalf("resumed Erase after restart: %v", err)
	}
	// Earlier phases persisted before crash must NOT be re-executed!
	if ports2.stopCalls != 0 || ports2.volCalls != 0 || ports2.snapCalls != 1 {
		t.Fatalf("expected resumed execution stop=0 vol=0 snap=1, got %d/%d/%d",
			ports2.stopCalls, ports2.volCalls, ports2.snapCalls)
	}
	if err := VerifyReceipt(rcpt); err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	// Tampering with any field fails VerifyReceipt!
	tampered := rcpt
	tampered.SnapshotsRemoved++
	if err := VerifyReceipt(tampered); !errors.Is(err, ErrReceiptInvalid) {
		t.Fatalf("expected ErrReceiptInvalid on tampered receipt, got %v", err)
	}

	// Bounded retention: add 2 more terminal erasures (MaxRetainedErased=2 -> oldest pruned, receipts ledger keeps all 3!).
	for i := 2; i <= 3; i++ {
		if _, err := coord2.Erase(ctx, Target{
			TenantID:            "tenant-a",
			WorkspaceID:         fmt.Sprintf("ws-%d", i),
			WorkspaceGeneration: uint64(i),
			RequestedBy:         "alice",
		}); err != nil {
			t.Fatalf("Erase ws-%d: %v", i, err)
		}
	}
	sum := coord2.Summary()
	if !sum.Healthy || sum.InProgress != 0 || sum.Completed != 2 || sum.RetainedReceipts != 3 {
		t.Fatalf("unexpected Summary after bounded retention: %+v", sum)
	}
	if _, ok := rcptSink2.GetReceipt(rcpt.ReceiptID); !ok {
		t.Fatalf("expected receipt ledger to retain %s", rcpt.ReceiptID)
	}
	if err := coord2.Close(); err != nil {
		t.Fatalf("Close coord2: %v", err)
	}

	// Security checks: tampering receipt ledger on disk, non-WAL file, mode != 0600, symlink!
	raw, err := os.ReadFile(receiptsPath)
	if err != nil {
		t.Fatalf("read receipts: %v", err)
	}
	corrupted := strings.Replace(string(raw), `"snapshots_removed":3`, `"snapshots_removed":99`, 1)
	if err := os.WriteFile(receiptsPath, []byte(corrupted), 0o600); err != nil {
		t.Fatalf("write corrupted receipts: %v", err)
	}
	if _, err := OpenFileReceiptSink(receiptsPath); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted on tampered receipt ledger replay, got %v", err)
	}

	notAWal := filepath.Join(dir, "creds.json")
	if err := os.WriteFile(notAWal, []byte(`{"tokens":[]}`), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if _, err := OpenFileReceiptSink(notAWal); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted on non-WAL file, got %v", err)
	}

	_ = os.Chmod(statePath, 0o644)
	if _, err := OpenFileRecordStore(statePath); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted on mode 0644 state file, got %v", err)
	}
	_ = os.Chmod(statePath, 0o600)

	sym := filepath.Join(dir, "sym-state.json")
	if err := os.Symlink(statePath, sym); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := OpenFileRecordStore(sym); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted on symlink state file, got %v", err)
	}
}

type failOnceSaveStore struct {
	inner     RecordStore
	failAfter int
	calls     int
}

func (s *failOnceSaveStore) LoadAll(ctx context.Context) ([]Record, error) {
	return s.inner.LoadAll(ctx)
}
func (s *failOnceSaveStore) Healthy() bool { return s.inner.Healthy() }
func (s *failOnceSaveStore) Close() error  { return s.inner.Close() }
func (s *failOnceSaveStore) SaveAll(ctx context.Context, records []Record) error {
	s.calls++
	if s.calls == s.failAfter {
		return errors.New("simulated crash before sealing StateErased")
	}
	return s.inner.SaveAll(ctx, records)
}

func TestErasureCrashIdempotentPendingReceiptImmutableKMSAndTruncatedLedger(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "erasure-h2.json")
	receiptsPath := filepath.Join(dir, "receipts-h2.jsonl")

	// H3: Immutable KMS requirement across retries!
	portsKMS := &fencedComputeFake{}
	portsKMS.kmsErr = errors.New("transient KMS timeout")
	coordKMS, err := OpenCoordinator(ctx, Config{
		Compute:                  portsKMS,
		Volumes:                  portsKMS,
		Snaps:                    portsKMS,
		KMS:                      portsKMS,
		Verifier:                 portsKMS,
		RequireGenerationFencing: true,
	})
	if err != nil {
		t.Fatalf("OpenCoordinator KMS: %v", err)
	}
	if _, err := coordKMS.Erase(ctx, Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-kms-retry",
		WorkspaceGeneration: 1,
		RequestedBy:         "alice",
		KMSKeyID:            "dek-secret-1",
	}); err == nil {
		t.Fatal("expected transient KMS error")
	}
	// Retry omitting KMSKeyID MUST be rejected (cannot downgrade persisted KMS requirement)!
	portsKMS.kmsErr = nil
	if _, err := coordKMS.Erase(ctx, Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-kms-retry",
		WorkspaceGeneration: 1,
		RequestedBy:         "alice",
		KMSKeyID:            "",
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected H3 ErrInvalidTarget when omitting persisted KMSKeyID on retry, got %v", err)
	}

	// H2: Crash AFTER receipt append and BEFORE sealing StateErased -> retry & restart both produce identical receipt!
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	baseStore, err := OpenFileRecordStore(statePath)
	if err != nil {
		t.Fatalf("OpenFileRecordStore: %v", err)
	}
	rcptSink, err := OpenFileReceiptSink(receiptsPath)
	if err != nil {
		t.Fatalf("OpenFileReceiptSink: %v", err)
	}
	// Save calls: 1=DELETING, 2=COMPUTE_STOPPED, 3=VOLUMES_REMOVED, 4=SNAPSHOTS_PURGED, 5=KMS_DEK_SHREDDED, 6=PendingReceipt, 7=ERASED (fail!)
	faultStore := &failOnceSaveStore{inner: baseStore, failAfter: 7}
	portsH2 := &fencedComputeFake{}
	coordH2, err := OpenCoordinator(ctx, Config{
		Compute:                  portsH2,
		Volumes:                  portsH2,
		Snaps:                    portsH2,
		Verifier:                 portsH2,
		Receipts:                 rcptSink,
		Store:                    faultStore,
		RequireGenerationFencing: true,
		Clock: func() time.Time {
			now = now.Add(time.Second)
			return now
		},
	})
	if err != nil {
		t.Fatalf("OpenCoordinator H2: %v", err)
	}
	target := Target{TenantID: "tenant-a", WorkspaceID: "ws-h2", WorkspaceGeneration: 1, RequestedBy: "alice"}
	if _, err := coordH2.Erase(ctx, target); err == nil {
		t.Fatal("expected simulated crash on final StateErased save")
	}
	// Receipt WAS already appended to ledger, while state store still holds PendingReceipt!
	if rcptSink.Count() != 1 {
		t.Fatalf("expected 1 receipt persisted in ledger before simulated crash, got %d", rcptSink.Count())
	}
	// Even with clock advancing, retry reuses exact PendingReceipt bytes and succeeds cleanly!
	rcptRetry, err := coordH2.Erase(ctx, target)
	if err != nil {
		t.Fatalf("H2 retry after crash failed: %v", err)
	}
	storedRcpt, ok := rcptSink.GetReceipt(rcptRetry.ReceiptID)
	if !ok || storedRcpt.DigestSHA256 != rcptRetry.DigestSHA256 {
		t.Fatalf("expected identical receipt digest on retry, got stored=%+v retry=%+v", storedRcpt, rcptRetry)
	}
	if err := coordH2.Close(); err != nil {
		t.Fatalf("Close coordH2: %v", err)
	}

	// H12: Truncated 0-byte existing receipt ledger MUST fail closed on open (never reinitialize silently)!
	if err := os.WriteFile(receiptsPath, []byte{}, 0o600); err != nil {
		t.Fatalf("truncate receipts: %v", err)
	}
	if _, err := OpenFileReceiptSink(receiptsPath); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected H12 ErrStoreCorrupted on truncated 0-byte receipt ledger, got %v", err)
	}

	// M4: Replacing live receipt ledger file while sink is open fails closed on next append!
	freshPath := filepath.Join(dir, "receipts-m4.jsonl")
	sinkM4, err := OpenFileReceiptSink(freshPath)
	if err != nil {
		t.Fatalf("OpenFileReceiptSink M4: %v", err)
	}
	defer func() { _ = sinkM4.Close() }()
	_ = os.Remove(freshPath)
	if err := os.WriteFile(freshPath, []byte(`{"kind":"header","magic":"sandbox-erasure-receipts/v1","recorded_at":"2026-12-25T00:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatalf("replace receipt file: %v", err)
	}
	if err := sinkM4.RecordErasureReceipt(ctx, rcptRetry); !errors.Is(err, ErrStoreCorrupted) {
		t.Fatalf("expected M4 ErrStoreCorrupted when receipt file inode was replaced, got %v", err)
	}
}

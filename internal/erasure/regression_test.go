package erasure

import (
	"context"
	"errors"
	"testing"
	"time"
)

type onlyComputeFencedFake struct {
	fakeErasurePorts
}

func (f *onlyComputeFencedFake) StopAndRemoveWorkspaceComputeGeneration(_ context.Context, _, _ string, _ uint64) error {
	return nil
}

func TestErasureStrictFencingReceiptBindingAndSymmetricKMSRetry(t *testing.T) {
	ctx := context.Background()

	// H-07: RequireGenerationFencing must reject adapters that only fence Compute.
	partial := &onlyComputeFencedFake{}
	if _, err := OpenCoordinator(ctx, Config{
		Compute:                  partial,
		Volumes:                  partial,
		Snaps:                    partial,
		Verifier:                 partial,
		RequireGenerationFencing: true,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig when non-compute ports lack generation fencing, got %v", err)
	}

	// H-07: ValidateReceiptForRecord must reject a valid receipt belonging to another workspace.
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	rcpt := Receipt{
		ReceiptID:           "erase_" + shortHash("tenant-a/ws-other") + "_1",
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-other",
		WorkspaceGeneration: 1,
		StoragePrefix:       "tenant-a/ws-other",
		RequestedBy:         "alice",
		State:               StateErased,
		CompletedAt:         now,
	}
	rcpt.DigestSHA256 = computeReceiptDigest(rcpt)
	if err := VerifyReceipt(rcpt); err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	rec := Record{
		Target: Target{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-target",
			WorkspaceGeneration: 1,
			RequestedBy:         "alice",
		},
		StoragePrefix: "tenant-a/ws-target",
		State:         StateErased,
		Receipt:       &rcpt,
	}
	if err := ValidateReceiptForRecord(rec, rcpt); !errors.Is(err, ErrReceiptInvalid) {
		t.Fatalf("expected ErrReceiptInvalid on cross-bound receipt, got %v", err)
	}

	// L-05: Retrying an erasure started with empty KMSKeyID while supplying a new KMSKeyID must be rejected.
	ports := &fencedComputeFake{}
	ports.snapErr = errors.New("transient snapshot error")
	coord, err := OpenCoordinator(ctx, Config{
		Compute:                  ports,
		Volumes:                  ports,
		Snaps:                    ports,
		KMS:                      ports,
		Verifier:                 ports,
		RequireGenerationFencing: true,
	})
	if err != nil {
		t.Fatalf("OpenCoordinator: %v", err)
	}
	if _, err := coord.Erase(ctx, Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-kms-sym",
		WorkspaceGeneration: 1,
		RequestedBy:         "alice",
	}); err == nil {
		t.Fatal("expected initial snapshot error")
	}
	ports.snapErr = nil
	if _, err := coord.Erase(ctx, Target{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-kms-sym",
		WorkspaceGeneration: 1,
		RequestedBy:         "alice",
		KMSKeyID:            "dek-newly-added",
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget when adding KMSKeyID on retry, got %v", err)
	}
}

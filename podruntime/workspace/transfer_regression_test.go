package workspace

import (
	"errors"
	"testing"
	"time"
)

func TestTransferManagerRejectsOverlappingRanges(t *testing.T) {
	tm, err := NewTransferManager(t.TempDir(), time.Minute)
	if err != nil {
		t.Fatalf("NewTransferManager: %v", err)
	}
	if _, err := tm.WriteChunk("up-overlap-1", "a.bin", 0, []byte("0123456789"), ""); err != nil {
		t.Fatalf("initial chunk: %v", err)
	}
	// Exact idempotent replay succeeds.
	if _, err := tm.WriteChunk("up-overlap-1", "a.bin", 0, []byte("0123456789"), ""); err != nil {
		t.Fatalf("idempotent chunk replay: %v", err)
	}
	// Partially overlapping range [5, 12) MUST be rejected with ErrIntegrity!
	if _, err := tm.WriteChunk("up-overlap-1", "a.bin", 5, []byte("abcdefg"), ""); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("M-16e: expected ErrIntegrity on overlapping range, got %v", err)
	}
}

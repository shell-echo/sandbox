// Package erasure implements the idempotent, retryable Verifiable Erasure
// state machine for tenant workspaces (ADR 0057 P1). It guarantees that a
// workspace transitions to StateErased ONLY AFTER compute termination, physical
// <tenant_id>/<workspace_id> volume purge, snapshot purge, optional per-tenant
// KMS DEK destruction, and an explicit post-delete orphan verification proving
// zero residual volumes or snapshots.
package erasure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

type State string

const (
	StateDeleting        State = "DELETING"
	StateComputeStopped  State = "COMPUTE_STOPPED"
	StateVolumesRemoved  State = "VOLUMES_REMOVED"
	StateSnapshotsPurged State = "SNAPSHOTS_PURGED"
	StateKMSKeyShredded  State = "KMS_DEK_SHREDDED"
	StateErased          State = "ERASED"
)

var (
	ErrInvalidTarget   = errors.New("invalid erasure target")
	ErrOrphansRemain   = errors.New("post-delete verification detected residual volumes or snapshots")
	ErrReceiptRequired = errors.New("audit receipt sink failed")
)

// Target identifies one tenant workspace scheduled for verifiable erasure.
type Target struct {
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	RequestedBy         string
	KMSKeyID            string // optional; required when tenant KMS envelope encryption is enabled
}

// Validate checks target scope and returns the canonical "<tenant_id>/<workspace_id>" prefix.
func (t Target) Validate() (string, error) {
	if t.WorkspaceGeneration == 0 {
		return "", fmt.Errorf("%w: workspace_generation is required", ErrInvalidTarget)
	}
	if err := (multitenant.Principal{TenantID: t.TenantID, PrincipalID: t.RequestedBy}).Validate(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	return multitenant.WorkspaceStoragePrefix(t.TenantID, t.WorkspaceID)
}

// ComputeTerminator stops and removes all compute slots & live connections for
// the workspace. Implementations must be idempotent.
type ComputeTerminator interface {
	StopAndRemoveWorkspaceCompute(ctx context.Context, tenantID, workspaceID string) error
}

// VolumePurger removes all volumes/objects strictly under storagePrefix
// ("<tenant_id>/<workspace_id>"). Implementations must be idempotent.
type VolumePurger interface {
	PurgeWorkspaceVolumes(ctx context.Context, tenantID, workspaceID, storagePrefix string) (removed int, err error)
}

// SnapshotPurger removes all snapshots strictly under storagePrefix.
type SnapshotPurger interface {
	PurgeWorkspaceSnapshots(ctx context.Context, tenantID, workspaceID, storagePrefix string) (removed int, err error)
}

// KMSKeyShredder destroys or schedules irreversible cryptographic erasure of a
// workspace's tenant-scoped envelope DEK.
type KMSKeyShredder interface {
	ShredWorkspaceDEK(ctx context.Context, tenantID, workspaceID, keyID string) error
}

// OrphanCheckResult reports any residual resources still visible after purge.
type OrphanCheckResult struct {
	RemainingVolumes   int
	RemainingSnapshots int
}

// OrphanVerifier independently verifies that zero volumes and zero snapshots
// remain under storagePrefix before erasure can seal as StateErased.
type OrphanVerifier interface {
	VerifyZeroOrphans(ctx context.Context, tenantID, workspaceID, storagePrefix string) (OrphanCheckResult, error)
}

// Receipt is an immutable, digest-fingerprinted compliance proof emitted once
// verifiable erasure completes with zero orphans.
type Receipt struct {
	ReceiptID           string    `json:"receipt_id"`
	TenantID            string    `json:"tenant_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	StoragePrefix       string    `json:"storage_prefix"`
	RequestedBy         string    `json:"requested_by"`
	State               State     `json:"state"`
	VolumesRemoved      int       `json:"volumes_removed"`
	SnapshotsRemoved    int       `json:"snapshots_removed"`
	KMSShredded         bool      `json:"kms_shredded"`
	RemainingVolumes    int       `json:"remaining_volumes"`
	RemainingSnapshots  int       `json:"remaining_snapshots"`
	CompletedAt         time.Time `json:"completed_at"`
	DigestSHA256        string    `json:"digest_sha256"`
}

// ReceiptSink persists immutable erasure audit receipts.
type ReceiptSink interface {
	RecordErasureReceipt(ctx context.Context, receipt Receipt) error
}

// Record tracks durable progress so crashed or partially failed erasures can
// be retried idempotently without losing audit state.
type Record struct {
	Target           Target
	StoragePrefix    string
	State            State
	VolumesRemoved   int
	SnapshotsRemoved int
	KMSShredded      bool
	Receipt          *Receipt
	UpdatedAt        time.Time
}

// Coordinator executes the Verifiable Erasure state machine.
type Coordinator struct {
	compute  ComputeTerminator
	volumes  VolumePurger
	snaps    SnapshotPurger
	kms      KMSKeyShredder // optional in Solo mode
	verifier OrphanVerifier
	receipts ReceiptSink // optional
	clock    func() time.Time

	mu       sync.Mutex
	records  map[string]*Record
	inFlight map[string]*sync.Mutex
}

type Config struct {
	Compute  ComputeTerminator
	Volumes  VolumePurger
	Snaps    SnapshotPurger
	KMS      KMSKeyShredder
	Verifier OrphanVerifier
	Receipts ReceiptSink
	Clock    func() time.Time
}

func NewCoordinator(cfg Config) (*Coordinator, error) {
	if cfg.Compute == nil || cfg.Volumes == nil || cfg.Snaps == nil || cfg.Verifier == nil {
		return nil, errors.New("erasure coordinator requires compute, volumes, snaps, and verifier ports")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Coordinator{
		compute:  cfg.Compute,
		volumes:  cfg.Volumes,
		snaps:    cfg.Snaps,
		kms:      cfg.KMS,
		verifier: cfg.Verifier,
		receipts: cfg.Receipts,
		clock:    clk,
		records:  make(map[string]*Record),
		inFlight: make(map[string]*sync.Mutex),
	}, nil
}

// Erase executes (or idempotently resumes) verifiable erasure for target.
func (c *Coordinator) Erase(ctx context.Context, target Target) (Receipt, error) {
	prefix, err := target.Validate()
	if err != nil {
		return Receipt{}, err
	}
	key := fmt.Sprintf("%s#%d", prefix, target.WorkspaceGeneration)

	// Per-target single-flight serialization prevents concurrent Erase calls
	// for the same workspace generation from running destructive steps twice.
	c.mu.Lock()
	targetMu := c.inFlight[key]
	if targetMu == nil {
		targetMu = &sync.Mutex{}
		c.inFlight[key] = targetMu
	}
	c.mu.Unlock()

	targetMu.Lock()
	defer targetMu.Unlock()

	c.mu.Lock()
	rec, exists := c.records[key]
	if !exists {
		rec = &Record{
			Target:        target,
			StoragePrefix: prefix,
			State:         StateDeleting,
			UpdatedAt:     c.clock().UTC(),
		}
		c.records[key] = rec
	}
	if rec.State == StateErased && rec.Receipt != nil {
		rcpt := *rec.Receipt
		c.mu.Unlock()
		return rcpt, nil
	}
	curState := rec.State
	volRemoved := rec.VolumesRemoved
	snapRemoved := rec.SnapshotsRemoved
	kmsShredded := rec.KMSShredded
	c.mu.Unlock()

	advance := func(st State) {
		c.mu.Lock()
		rec.State = st
		rec.VolumesRemoved = volRemoved
		rec.SnapshotsRemoved = snapRemoved
		rec.KMSShredded = kmsShredded
		rec.UpdatedAt = c.clock().UTC()
		c.mu.Unlock()
	}

	if curState == StateDeleting {
		if err := c.compute.StopAndRemoveWorkspaceCompute(ctx, target.TenantID, target.WorkspaceID); err != nil {
			return Receipt{}, fmt.Errorf("erasure stop compute: %w", err)
		}
		curState = StateComputeStopped
		advance(curState)
	}

	if curState == StateComputeStopped {
		n, err := c.volumes.PurgeWorkspaceVolumes(ctx, target.TenantID, target.WorkspaceID, prefix)
		if err != nil {
			return Receipt{}, fmt.Errorf("erasure purge volumes: %w", err)
		}
		volRemoved += n
		curState = StateVolumesRemoved
		advance(curState)
	}

	if curState == StateVolumesRemoved {
		n, err := c.snaps.PurgeWorkspaceSnapshots(ctx, target.TenantID, target.WorkspaceID, prefix)
		if err != nil {
			return Receipt{}, fmt.Errorf("erasure purge snapshots: %w", err)
		}
		snapRemoved += n
		curState = StateSnapshotsPurged
		advance(curState)
	}

	if curState == StateSnapshotsPurged {
		if c.kms != nil && target.KMSKeyID != "" {
			if err := c.kms.ShredWorkspaceDEK(ctx, target.TenantID, target.WorkspaceID, target.KMSKeyID); err != nil {
				return Receipt{}, fmt.Errorf("erasure shred KMS DEK: %w", err)
			}
			kmsShredded = true
		}
		curState = StateKMSKeyShredded
		advance(curState)
	}

	// Always independently verify zero residual orphans before sealing ERASED.
	check, err := c.verifier.VerifyZeroOrphans(ctx, target.TenantID, target.WorkspaceID, prefix)
	if err != nil {
		return Receipt{}, fmt.Errorf("erasure verify zero orphans: %w", err)
	}
	if check.RemainingVolumes > 0 || check.RemainingSnapshots > 0 {
		return Receipt{}, fmt.Errorf("%w: remaining volumes=%d snapshots=%d under %s",
			ErrOrphansRemain, check.RemainingVolumes, check.RemainingSnapshots, prefix)
	}

	now := c.clock().UTC()
	receipt := Receipt{
		ReceiptID:           fmt.Sprintf("erase_%s_%d", shortHash(prefix), target.WorkspaceGeneration),
		TenantID:            target.TenantID,
		WorkspaceID:         target.WorkspaceID,
		WorkspaceGeneration: target.WorkspaceGeneration,
		StoragePrefix:       prefix,
		RequestedBy:         target.RequestedBy,
		State:               StateErased,
		VolumesRemoved:      volRemoved,
		SnapshotsRemoved:    snapRemoved,
		KMSShredded:         kmsShredded,
		RemainingVolumes:    0,
		RemainingSnapshots:  0,
		CompletedAt:         now,
	}
	receipt.DigestSHA256 = computeReceiptDigest(receipt)

	if c.receipts != nil {
		if err := c.receipts.RecordErasureReceipt(ctx, receipt); err != nil {
			return Receipt{}, fmt.Errorf("%w: %v", ErrReceiptRequired, err)
		}
	}

	c.mu.Lock()
	rec.State = StateErased
	rec.VolumesRemoved = volRemoved
	rec.SnapshotsRemoved = snapRemoved
	rec.KMSShredded = kmsShredded
	rcptCopy := receipt
	rec.Receipt = &rcptCopy
	rec.UpdatedAt = now
	c.mu.Unlock()

	return receipt, nil
}

// Status returns a defensive copy of the erasure record for target, if present.
func (c *Coordinator) Status(tenantID, workspaceID string, workspaceGen uint64) (Record, bool) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return Record{}, false
	}
	key := fmt.Sprintf("%s#%d", prefix, workspaceGen)
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[key]
	if !ok {
		return Record{}, false
	}
	cp := *rec
	if rec.Receipt != nil {
		rcpt := *rec.Receipt
		cp.Receipt = &rcpt
	}
	return cp, true
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func computeReceiptDigest(r Receipt) string {
	r.DigestSHA256 = ""
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

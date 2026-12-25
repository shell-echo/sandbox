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
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

const defaultMaxRetainedErased = 4096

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
	TenantID            string `json:"tenant_id"`
	WorkspaceID         string `json:"workspace_id"`
	WorkspaceGeneration uint64 `json:"workspace_generation"`
	RequestedBy         string `json:"requested_by"`
	KMSKeyID            string `json:"kms_key_id,omitempty"` // optional; required when tenant KMS envelope encryption is enabled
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

// GenerationFencedComputeTerminator is an optional ComputeTerminator extension
// that enforces workspace_generation fencing so retrying erasure for generation
// N can never terminate a recreated workspace at generation N+1 (ADR 0062).
type GenerationFencedComputeTerminator interface {
	StopAndRemoveWorkspaceComputeGeneration(ctx context.Context, tenantID, workspaceID string, workspaceGen uint64) error
}

// VolumePurger removes all volumes/objects strictly under storagePrefix
// ("<tenant_id>/<workspace_id>"). Implementations must be idempotent.
type VolumePurger interface {
	PurgeWorkspaceVolumes(ctx context.Context, tenantID, workspaceID, storagePrefix string) (removed int, err error)
}

// GenerationFencedVolumePurger is an optional VolumePurger extension carrying
// the exact workspace_generation so stale erasures never delete newer data (C2).
type GenerationFencedVolumePurger interface {
	PurgeWorkspaceVolumesGeneration(ctx context.Context, tenantID, workspaceID, storagePrefix string, workspaceGen uint64) (removed int, err error)
}

// SnapshotPurger removes all snapshots strictly under storagePrefix.
type SnapshotPurger interface {
	PurgeWorkspaceSnapshots(ctx context.Context, tenantID, workspaceID, storagePrefix string) (removed int, err error)
}

// GenerationFencedSnapshotPurger is an optional SnapshotPurger extension carrying
// workspace_generation so stale erasures never purge newer snapshots (C2, H4).
type GenerationFencedSnapshotPurger interface {
	PurgeWorkspaceSnapshotsGeneration(ctx context.Context, tenantID, workspaceID, storagePrefix string, workspaceGen uint64) (removed int, err error)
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

// GenerationFencedOrphanVerifier is an optional OrphanVerifier extension scoped
// to a specific workspace_generation (C2).
type GenerationFencedOrphanVerifier interface {
	VerifyZeroOrphansGeneration(ctx context.Context, tenantID, workspaceID, storagePrefix string, workspaceGen uint64) (OrphanCheckResult, error)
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

// ReceiptLookup is an optional ReceiptSink extension used at startup to
// reconcile persisted erasure records against retained receipt evidence (H2, H12).
type ReceiptLookup interface {
	GetReceipt(receiptID string) (Receipt, bool)
}

// Record tracks durable progress so crashed or partially failed erasures can
// be retried idempotently without losing audit state.
type Record struct {
	Target           Target    `json:"target"`
	StoragePrefix    string    `json:"storage_prefix"`
	State            State     `json:"state"`
	VolumesRemoved   int       `json:"volumes_removed"`
	SnapshotsRemoved int       `json:"snapshots_removed"`
	KMSShredded      bool      `json:"kms_shredded"`
	PendingReceipt   *Receipt  `json:"pending_receipt,omitempty"` // H2: immutable receipt persisted before sink append
	Receipt          *Receipt  `json:"receipt,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Summary provides a strictly sanitized, tenant-free aggregate watermark of
// verifiable erasure state for operational monitoring (ADR 0062).
type Summary struct {
	Healthy          bool
	InProgress       int
	Completed        int
	RetainedReceipts int
}

type inFlightLock struct {
	mu      sync.Mutex
	waiters int
}

// Coordinator executes the Verifiable Erasure state machine.
type Coordinator struct {
	compute           ComputeTerminator
	volumes           VolumePurger
	snaps             SnapshotPurger
	kms               KMSKeyShredder // optional in Solo mode; required when Target.KMSKeyID != ""
	verifier          OrphanVerifier
	receipts          ReceiptSink // optional
	store             RecordStore // optional durable state store
	maxRetainedErased int
	clock             func() time.Time

	mu       sync.Mutex
	records  map[string]*Record
	inFlight map[string]*inFlightLock
}

type Config struct {
	Compute                  ComputeTerminator
	Volumes                  VolumePurger
	Snaps                    SnapshotPurger
	KMS                      KMSKeyShredder
	Verifier                 OrphanVerifier
	Receipts                 ReceiptSink
	Store                    RecordStore
	MaxRetainedErased        int
	RequireGenerationFencing bool
	Clock                    func() time.Time
}

func NewCoordinator(cfg Config) (*Coordinator, error) {
	return OpenCoordinator(context.Background(), cfg)
}

// OpenCoordinator constructs a Coordinator, loads any persisted records from
// cfg.Store, and reconciles terminal/pending receipts against cfg.Receipts (H2, H12, L3).
func OpenCoordinator(ctx context.Context, cfg Config) (*Coordinator, error) {
	if cfg.Compute == nil || cfg.Volumes == nil || cfg.Snaps == nil || cfg.Verifier == nil {
		return nil, errors.New("erasure coordinator requires compute, volumes, snaps, and verifier ports")
	}
	if cfg.RequireGenerationFencing {
		if _, ok := cfg.Compute.(GenerationFencedComputeTerminator); !ok {
			return nil, fmt.Errorf("%w: compute terminator must implement GenerationFencedComputeTerminator", ErrInvalidConfig)
		}
		if _, ok := cfg.Volumes.(GenerationFencedVolumePurger); !ok {
			return nil, fmt.Errorf("%w: volume purger must implement GenerationFencedVolumePurger", ErrInvalidConfig)
		}
		if _, ok := cfg.Snaps.(GenerationFencedSnapshotPurger); !ok {
			return nil, fmt.Errorf("%w: snapshot purger must implement GenerationFencedSnapshotPurger", ErrInvalidConfig)
		}
		if _, ok := cfg.Verifier.(GenerationFencedOrphanVerifier); !ok {
			return nil, fmt.Errorf("%w: orphan verifier must implement GenerationFencedOrphanVerifier", ErrInvalidConfig)
		}
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	maxRetained := cfg.MaxRetainedErased
	if maxRetained <= 0 {
		maxRetained = defaultMaxRetainedErased
	}
	c := &Coordinator{
		compute:           cfg.Compute,
		volumes:           cfg.Volumes,
		snaps:             cfg.Snaps,
		kms:               cfg.KMS,
		verifier:          cfg.Verifier,
		receipts:          cfg.Receipts,
		store:             cfg.Store,
		maxRetainedErased: maxRetained,
		clock:             clk,
		records:           make(map[string]*Record),
		inFlight:          make(map[string]*inFlightLock),
	}
	if cfg.Store != nil {
		loaded, err := cfg.Store.LoadAll(ctx)
		if err != nil {
			return nil, fmt.Errorf("load persisted erasure records: %w", err)
		}
		for _, r := range loaded {
			cp := cloneRecord(r)
			c.records[recordKey(cp.StoragePrefix, cp.Target.WorkspaceGeneration)] = &cp
		}
	}
	// H2 & H12: Reconcile persisted records against durable ReceiptLookup at startup.
	if lookup, ok := cfg.Receipts.(ReceiptLookup); ok && len(c.records) > 0 {
		dirty := false
		for _, r := range c.records {
			if r.State == StateErased && r.Receipt != nil {
				if err := ValidateReceiptForRecord(*r, *r.Receipt); err != nil {
					return nil, fmt.Errorf("%w: erasure state receipt binding mismatch for %s: %v",
						ErrStoreCorrupted, r.StoragePrefix, err)
				}
				stored, found := lookup.GetReceipt(r.Receipt.ReceiptID)
				if !found || stored.DigestSHA256 != r.Receipt.DigestSHA256 || ValidateReceiptForRecord(*r, stored) != nil {
					return nil, fmt.Errorf("%w: erasure state claims ERASED for %s but matching receipt %s is missing from ledger",
						ErrStoreCorrupted, r.StoragePrefix, r.Receipt.ReceiptID)
				}
			} else if r.State != StateErased && r.PendingReceipt != nil {
				if err := ValidateReceiptForRecord(*r, *r.PendingReceipt); err != nil {
					return nil, fmt.Errorf("%w: erasure pending receipt binding mismatch for %s: %v",
						ErrStoreCorrupted, r.StoragePrefix, err)
				}
				if stored, found := lookup.GetReceipt(r.PendingReceipt.ReceiptID); found && stored.DigestSHA256 == r.PendingReceipt.DigestSHA256 && ValidateReceiptForRecord(*r, stored) == nil {
					// Crash occurred after receipt append and before terminal state save; complete sealing deterministically!
					rcptCopy := stored
					r.State = StateErased
					r.Receipt = &rcptCopy
					r.PendingReceipt = nil
					r.UpdatedAt = c.clock().UTC()
					dirty = true
				}
			}
		}
		if dirty && c.store != nil {
			if err := c.persistRecordsLocked(ctx); err != nil {
				return nil, fmt.Errorf("persist reconciled erasure records: %w", err)
			}
		}
	}
	return c, nil
}

// Erase executes (or idempotently resumes) verifiable erasure for target.
func (c *Coordinator) Erase(ctx context.Context, target Target) (Receipt, error) {
	prefix, err := target.Validate()
	if err != nil {
		return Receipt{}, err
	}
	if strings.TrimSpace(target.KMSKeyID) != "" && c.kms == nil {
		return Receipt{}, ErrKMSUnavailable
	}
	key := recordKey(prefix, target.WorkspaceGeneration)

	// Ref-counted per-target single-flight serialization prevents concurrent
	// Erase calls for the same workspace generation from duplicating destructive
	// phases while reclaiming idle mutexes automatically (ADR 0062).
	releaseLock := c.acquireSingleFlight(key)
	defer releaseLock()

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
		if err := c.persistRecordsLocked(ctx); err != nil {
			delete(c.records, key)
			c.mu.Unlock()
			return Receipt{}, fmt.Errorf("persist initial erasure state: %w", err)
		}
	} else {
		// H3: Persisted Target security requirements (KMSKeyID) are strictly immutable across retries in both directions!
		if strings.TrimSpace(target.KMSKeyID) != strings.TrimSpace(rec.Target.KMSKeyID) {
			c.mu.Unlock()
			return Receipt{}, fmt.Errorf("%w: cannot alter persisted kms_key_id on retry", ErrInvalidTarget)
		}
		if strings.TrimSpace(rec.Target.KMSKeyID) != "" && c.kms == nil {
			c.mu.Unlock()
			return Receipt{}, ErrKMSUnavailable
		}
	}
	// Always execute against the immutable persisted target!
	effTarget := rec.Target
	if rec.State == StateErased && rec.Receipt != nil {
		rcpt := *rec.Receipt
		c.mu.Unlock()
		return rcpt, nil
	}
	curState := rec.State
	volRemoved := rec.VolumesRemoved
	snapRemoved := rec.SnapshotsRemoved
	kmsShredded := rec.KMSShredded
	var pendingReceipt *Receipt
	if rec.PendingReceipt != nil {
		pr := *rec.PendingReceipt
		pendingReceipt = &pr
	}
	c.mu.Unlock()

	advance := func(st State) error {
		c.mu.Lock()
		prev := cloneRecord(*rec)
		rec.State = st
		rec.VolumesRemoved = volRemoved
		rec.SnapshotsRemoved = snapRemoved
		rec.KMSShredded = kmsShredded
		rec.UpdatedAt = c.clock().UTC()
		if err := c.persistRecordsLocked(context.WithoutCancel(ctx)); err != nil {
			*rec = prev
			c.mu.Unlock()
			return fmt.Errorf("persist erasure state %s: %w", st, err)
		}
		c.mu.Unlock()
		return nil
	}

	if curState == StateDeleting {
		var stopErr error
		if fenced, ok := c.compute.(GenerationFencedComputeTerminator); ok {
			stopErr = fenced.StopAndRemoveWorkspaceComputeGeneration(ctx, effTarget.TenantID, effTarget.WorkspaceID, effTarget.WorkspaceGeneration)
		} else {
			stopErr = c.compute.StopAndRemoveWorkspaceCompute(ctx, effTarget.TenantID, effTarget.WorkspaceID)
		}
		if stopErr != nil {
			return Receipt{}, fmt.Errorf("erasure stop compute: %w", stopErr)
		}
		curState = StateComputeStopped
		if err := advance(curState); err != nil {
			return Receipt{}, err
		}
	}

	if curState == StateComputeStopped {
		var (
			n   int
			err error
		)
		if fencedVol, ok := c.volumes.(GenerationFencedVolumePurger); ok {
			n, err = fencedVol.PurgeWorkspaceVolumesGeneration(ctx, effTarget.TenantID, effTarget.WorkspaceID, prefix, effTarget.WorkspaceGeneration)
		} else {
			n, err = c.volumes.PurgeWorkspaceVolumes(ctx, effTarget.TenantID, effTarget.WorkspaceID, prefix)
		}
		if err != nil {
			return Receipt{}, fmt.Errorf("erasure purge volumes: %w", err)
		}
		volRemoved += n
		curState = StateVolumesRemoved
		if err := advance(curState); err != nil {
			return Receipt{}, err
		}
	}

	if curState == StateVolumesRemoved {
		var (
			n   int
			err error
		)
		if fencedSnap, ok := c.snaps.(GenerationFencedSnapshotPurger); ok {
			n, err = fencedSnap.PurgeWorkspaceSnapshotsGeneration(ctx, effTarget.TenantID, effTarget.WorkspaceID, prefix, effTarget.WorkspaceGeneration)
		} else {
			n, err = c.snaps.PurgeWorkspaceSnapshots(ctx, effTarget.TenantID, effTarget.WorkspaceID, prefix)
		}
		if err != nil {
			return Receipt{}, fmt.Errorf("erasure purge snapshots: %w", err)
		}
		snapRemoved += n
		curState = StateSnapshotsPurged
		if err := advance(curState); err != nil {
			return Receipt{}, err
		}
	}

	if curState == StateSnapshotsPurged {
		if strings.TrimSpace(effTarget.KMSKeyID) != "" {
			if c.kms == nil {
				return Receipt{}, ErrKMSUnavailable
			}
			if err := c.kms.ShredWorkspaceDEK(ctx, effTarget.TenantID, effTarget.WorkspaceID, effTarget.KMSKeyID); err != nil {
				return Receipt{}, fmt.Errorf("erasure shred KMS DEK: %w", err)
			}
			kmsShredded = true
		}
		curState = StateKMSKeyShredded
		if err := advance(curState); err != nil {
			return Receipt{}, err
		}
	}

	// Always independently verify zero residual orphans before sealing ERASED.
	var (
		check OrphanCheckResult
	)
	if fencedVer, ok := c.verifier.(GenerationFencedOrphanVerifier); ok {
		check, err = fencedVer.VerifyZeroOrphansGeneration(ctx, effTarget.TenantID, effTarget.WorkspaceID, prefix, effTarget.WorkspaceGeneration)
	} else {
		check, err = c.verifier.VerifyZeroOrphans(ctx, effTarget.TenantID, effTarget.WorkspaceID, prefix)
	}
	if err != nil {
		return Receipt{}, fmt.Errorf("erasure verify zero orphans: %w", err)
	}
	if check.RemainingVolumes > 0 || check.RemainingSnapshots > 0 {
		return Receipt{}, fmt.Errorf("%w: remaining volumes=%d snapshots=%d under %s",
			ErrOrphansRemain, check.RemainingVolumes, check.RemainingSnapshots, prefix)
	}

	// H2: Reuse persisted PendingReceipt if retrying after crash/save error,
	// or deterministically construct and durably persist PendingReceipt BEFORE
	// appending to ReceiptSink so retries always produce identical bytes & digest!
	var receipt Receipt
	if pendingReceipt != nil {
		receipt = *pendingReceipt
	} else {
		now := c.clock().UTC()
		receipt = Receipt{
			ReceiptID:           fmt.Sprintf("erase_%s_%d", shortHash(prefix), effTarget.WorkspaceGeneration),
			TenantID:            effTarget.TenantID,
			WorkspaceID:         effTarget.WorkspaceID,
			WorkspaceGeneration: effTarget.WorkspaceGeneration,
			StoragePrefix:       prefix,
			RequestedBy:         effTarget.RequestedBy,
			State:               StateErased,
			VolumesRemoved:      volRemoved,
			SnapshotsRemoved:    snapRemoved,
			KMSShredded:         kmsShredded,
			RemainingVolumes:    0,
			RemainingSnapshots:  0,
			CompletedAt:         now,
		}
		receipt.DigestSHA256 = computeReceiptDigest(receipt)

		c.mu.Lock()
		prev := cloneRecord(*rec)
		prCopy := receipt
		rec.PendingReceipt = &prCopy
		rec.UpdatedAt = now
		if err := c.persistRecordsLocked(context.WithoutCancel(ctx)); err != nil {
			*rec = prev
			c.mu.Unlock()
			return Receipt{}, fmt.Errorf("persist pending erasure receipt: %w", err)
		}
		c.mu.Unlock()
	}

	if c.receipts != nil {
		if err := c.receipts.RecordErasureReceipt(ctx, receipt); err != nil {
			return Receipt{}, fmt.Errorf("%w: %v", ErrReceiptRequired, err)
		}
	}

	c.mu.Lock()
	prev := cloneRecord(*rec)
	rec.State = StateErased
	rec.VolumesRemoved = volRemoved
	rec.SnapshotsRemoved = snapRemoved
	rec.KMSShredded = kmsShredded
	rcptCopy := receipt
	rec.Receipt = &rcptCopy
	rec.PendingReceipt = nil
	rec.UpdatedAt = receipt.CompletedAt
	evicted := c.pruneTerminalRecordsLocked(key)
	if err := c.persistRecordsLocked(context.WithoutCancel(ctx)); err != nil {
		*rec = prev
		for ek, ev := range evicted {
			c.records[ek] = ev
		}
		c.mu.Unlock()
		return Receipt{}, fmt.Errorf("persist sealed erasure record: %w", err)
	}
	c.mu.Unlock()

	return receipt, nil
}

func (c *Coordinator) acquireSingleFlight(key string) func() {
	c.mu.Lock()
	entry := c.inFlight[key]
	if entry == nil {
		entry = &inFlightLock{}
		c.inFlight[key] = entry
	}
	entry.waiters++
	c.mu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			c.mu.Lock()
			entry.waiters--
			if entry.waiters == 0 && c.inFlight[key] == entry {
				delete(c.inFlight, key)
			}
			c.mu.Unlock()
		})
	}
}

func (c *Coordinator) pruneTerminalRecordsLocked(keepKey string) map[string]*Record {
	var erasedKeys []string
	for k, r := range c.records {
		if k == keepKey || r.State != StateErased {
			continue
		}
		erasedKeys = append(erasedKeys, k)
	}
	// +1 accounts for keepKey itself when it is terminal.
	totalErased := len(erasedKeys)
	if r, ok := c.records[keepKey]; ok && r.State == StateErased {
		totalErased++
	}
	excess := totalErased - c.maxRetainedErased
	if excess <= 0 {
		return nil
	}
	slices.SortFunc(erasedKeys, func(a, b string) int {
		ra, rb := c.records[a], c.records[b]
		if !ra.UpdatedAt.Equal(rb.UpdatedAt) {
			if ra.UpdatedAt.Before(rb.UpdatedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	evicted := make(map[string]*Record, excess)
	for i := 0; i < excess && i < len(erasedKeys); i++ {
		k := erasedKeys[i]
		evicted[k] = c.records[k]
		delete(c.records, k)
	}
	return evicted
}

func (c *Coordinator) persistRecordsLocked(ctx context.Context) error {
	if c.store == nil {
		return nil
	}
	list := make([]Record, 0, len(c.records))
	for _, r := range c.records {
		list = append(list, cloneRecord(*r))
	}
	return c.store.SaveAll(ctx, list)
}

// Status returns a defensive copy of the erasure record for target, if present.
func (c *Coordinator) Status(tenantID, workspaceID string, workspaceGen uint64) (Record, bool) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return Record{}, false
	}
	key := recordKey(prefix, workspaceGen)
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[key]
	if !ok {
		return Record{}, false
	}
	return cloneRecord(*rec), true
}

// LatestStatus returns the highest-generation erasure record for (tenantID, workspaceID).
func (c *Coordinator) LatestStatus(tenantID, workspaceID string) (Record, bool) {
	prefix, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID)
	if err != nil {
		return Record{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var (
		best  Record
		found bool
	)
	for _, r := range c.records {
		if r.StoragePrefix != prefix {
			continue
		}
		if !found || r.Target.WorkspaceGeneration > best.Target.WorkspaceGeneration {
			best = cloneRecord(*r)
			found = true
		}
	}
	return best, found
}

// ListPending returns all non-ERASED records so startup recovery or operators
// can resume incomplete erasures deterministically.
func (c *Coordinator) ListPending() []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Record
	for _, r := range c.records {
		if r.State != StateErased {
			out = append(out, cloneRecord(*r))
		}
	}
	slices.SortFunc(out, func(a, b Record) int {
		return strings.Compare(
			recordKey(a.StoragePrefix, a.Target.WorkspaceGeneration),
			recordKey(b.StoragePrefix, b.Target.WorkspaceGeneration),
		)
	})
	return out
}

// Summary returns a strictly sanitized, tenant-free aggregate view of erasure
// activity suitable for Fleet Overview projection (ADR 0062).
func (c *Coordinator) Summary() Summary {
	c.mu.Lock()
	defer c.mu.Unlock()
	sum := Summary{Healthy: true}
	if c.store != nil && !c.store.Healthy() {
		sum.Healthy = false
	}
	if hr, ok := c.receipts.(interface{ Healthy() bool }); ok && !hr.Healthy() {
		sum.Healthy = false
	}
	for _, r := range c.records {
		if r.State == StateErased {
			sum.Completed++
		} else {
			sum.InProgress++
		}
	}
	if counter, ok := c.receipts.(interface{ Count() int }); ok {
		sum.RetainedReceipts = counter.Count()
	} else {
		sum.RetainedReceipts = sum.Completed
	}
	return sum
}

// Close closes the durable RecordStore and ReceiptSink if they implement io.Closer.
func (c *Coordinator) Close() error {
	var storeErr, rcptErr error
	if c.store != nil {
		storeErr = c.store.Close()
	}
	if closer, ok := c.receipts.(io.Closer); ok {
		rcptErr = closer.Close()
	}
	return errors.Join(storeErr, rcptErr)
}

// VerifyReceipt cryptographically verifies a compliance Receipt's canonical
// fields, zero-orphan invariants, and SHA-256 digest (ADR 0062).
func VerifyReceipt(r Receipt) error {
	if strings.TrimSpace(r.ReceiptID) == "" {
		return fmt.Errorf("%w: receipt_id is required", ErrReceiptInvalid)
	}
	prefix, err := (Target{
		TenantID:            r.TenantID,
		WorkspaceID:         r.WorkspaceID,
		WorkspaceGeneration: r.WorkspaceGeneration,
		RequestedBy:         r.RequestedBy,
	}).Validate()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrReceiptInvalid, err)
	}
	if r.StoragePrefix != prefix {
		return fmt.Errorf("%w: storage_prefix mismatch", ErrReceiptInvalid)
	}
	if r.State != StateErased {
		return fmt.Errorf("%w: state must be %s, got %s", ErrReceiptInvalid, StateErased, r.State)
	}
	if r.VolumesRemoved < 0 || r.SnapshotsRemoved < 0 {
		return fmt.Errorf("%w: negative removal counts", ErrReceiptInvalid)
	}
	if r.RemainingVolumes != 0 || r.RemainingSnapshots != 0 {
		return fmt.Errorf("%w: receipt reports non-zero residual orphans", ErrReceiptInvalid)
	}
	if r.CompletedAt.IsZero() {
		return fmt.Errorf("%w: completed_at is required", ErrReceiptInvalid)
	}
	expected := computeReceiptDigest(r)
	if subtle.ConstantTimeCompare([]byte(r.DigestSHA256), []byte(expected)) != 1 {
		return fmt.Errorf("%w: digest mismatch", ErrReceiptInvalid)
	}
	return nil
}

func recordKey(storagePrefix string, wsGen uint64) string {
	return fmt.Sprintf("%s#%d", storagePrefix, wsGen)
}

func cloneRecord(r Record) Record {
	cp := r
	if r.PendingReceipt != nil {
		pr := *r.PendingReceipt
		cp.PendingReceipt = &pr
	}
	if r.Receipt != nil {
		rcpt := *r.Receipt
		cp.Receipt = &rcpt
	}
	return cp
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

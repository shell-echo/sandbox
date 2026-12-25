// Package quota implements an atomic four-tier resource quota reservation
// ledger (Cluster/Global -> Tenant -> Principal -> Workspace) with pluggable
// durable persistence, optimistic revision fencing, bounded tombstone
// retention, and startup crash reconciliation (ADR 0057 / ADR 0061).
package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultReservationTTL      = 2 * time.Minute
	defaultMaxRetainedReleased = 4096
)

type Tier string

const (
	TierCluster   Tier = "cluster"
	TierTenant    Tier = "tenant"
	TierPrincipal Tier = "principal"
	TierWorkspace Tier = "workspace"
)

var (
	ErrInvalidQuota        = errors.New("invalid quota configuration or request")
	ErrQuotaExceeded       = errors.New("resource quota exceeded")
	ErrReservationConflict = errors.New("reservation_id already exists with different parameters")
	ErrReservationMissing  = errors.New("reservation not found")
)

// QuotaExceededError identifies the exact tier and resource dimension that
// blocked admission.
type QuotaExceededError struct {
	Tier      Tier
	Resource  string
	Limit     int64
	Current   int64
	Requested int64
}

func (e *QuotaExceededError) Error() string {
	return fmt.Sprintf("%s: tier=%s resource=%s current=%d requested=%d limit=%d",
		ErrQuotaExceeded.Error(), e.Tier, e.Resource, e.Current, e.Requested, e.Limit)
}

func (e *QuotaExceededError) Unwrap() error { return ErrQuotaExceeded }

// Limits defines hard upper bounds for one quota tier. Zero means unlimited
// for that specific dimension ONLY when explicitly permitted; DefaultSoloConfig
// sets conservative positive bounds for every dimension.
type Limits struct {
	MaxWorkspaces        int64 `json:"max_workspaces"`
	MaxNanoCPUs          int64 `json:"max_nano_cpus"`
	MaxMemoryBytes       int64 `json:"max_memory_bytes"`
	MaxGUISlots          int64 `json:"max_gui_slots"`
	MaxStorageBytes      int64 `json:"max_storage_bytes"`
	MaxEgressBytesPerSec int64 `json:"max_egress_bytes_per_sec"`
}

func (l Limits) validate() error {
	if l.MaxWorkspaces < 0 || l.MaxNanoCPUs < 0 || l.MaxMemoryBytes < 0 ||
		l.MaxGUISlots < 0 || l.MaxStorageBytes < 0 || l.MaxEgressBytesPerSec < 0 {
		return fmt.Errorf("%w: quota limits must be non-negative", ErrInvalidQuota)
	}
	return nil
}

// Usage represents a resource delta or current accumulated consumption.
type Usage struct {
	Workspaces        int64 `json:"workspaces"`
	NanoCPUs          int64 `json:"nano_cpus"`
	MemoryBytes       int64 `json:"memory_bytes"`
	GUISlots          int64 `json:"gui_slots"`
	StorageBytes      int64 `json:"storage_bytes"`
	EgressBytesPerSec int64 `json:"egress_bytes_per_sec"`
}

func (u Usage) validate() error {
	if u.Workspaces < 0 || u.NanoCPUs < 0 || u.MemoryBytes < 0 ||
		u.GUISlots < 0 || u.StorageBytes < 0 || u.EgressBytesPerSec < 0 {
		return fmt.Errorf("%w: usage delta must be non-negative", ErrInvalidQuota)
	}
	return nil
}

func checkedAddInt64(a, b int64) (int64, error) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, fmt.Errorf("%w: integer overflow", ErrInvalidQuota)
	}
	return a + b, nil
}

func (u Usage) addChecked(delta Usage) (Usage, error) {
	ws, err := checkedAddInt64(u.Workspaces, delta.Workspaces)
	if err != nil {
		return Usage{}, err
	}
	cpu, err := checkedAddInt64(u.NanoCPUs, delta.NanoCPUs)
	if err != nil {
		return Usage{}, err
	}
	mem, err := checkedAddInt64(u.MemoryBytes, delta.MemoryBytes)
	if err != nil {
		return Usage{}, err
	}
	gui, err := checkedAddInt64(u.GUISlots, delta.GUISlots)
	if err != nil {
		return Usage{}, err
	}
	sto, err := checkedAddInt64(u.StorageBytes, delta.StorageBytes)
	if err != nil {
		return Usage{}, err
	}
	eg, err := checkedAddInt64(u.EgressBytesPerSec, delta.EgressBytesPerSec)
	if err != nil {
		return Usage{}, err
	}
	return Usage{
		Workspaces:        ws,
		NanoCPUs:          cpu,
		MemoryBytes:       mem,
		GUISlots:          gui,
		StorageBytes:      sto,
		EgressBytesPerSec: eg,
	}, nil
}

func (u Usage) sub(delta Usage) Usage {
	clamp := func(v int64) int64 {
		if v < 0 {
			return 0
		}
		return v
	}
	return Usage{
		Workspaces:        clamp(u.Workspaces - delta.Workspaces),
		NanoCPUs:          clamp(u.NanoCPUs - delta.NanoCPUs),
		MemoryBytes:       clamp(u.MemoryBytes - delta.MemoryBytes),
		GUISlots:          clamp(u.GUISlots - delta.GUISlots),
		StorageBytes:      clamp(u.StorageBytes - delta.StorageBytes),
		EgressBytesPerSec: clamp(u.EgressBytesPerSec - delta.EgressBytesPerSec),
	}
}

func checkFit(tier Tier, cur, req Usage, lim Limits) error {
	check := func(name string, c, r, max int64) error {
		if max > 0 && r > 0 && (c > max || r > max-c) {
			return &QuotaExceededError{
				Tier:      tier,
				Resource:  name,
				Limit:     max,
				Current:   c,
				Requested: r,
			}
		}
		return nil
	}
	if err := check("workspaces", cur.Workspaces, req.Workspaces, lim.MaxWorkspaces); err != nil {
		return err
	}
	if err := check("nano_cpus", cur.NanoCPUs, req.NanoCPUs, lim.MaxNanoCPUs); err != nil {
		return err
	}
	if err := check("memory_bytes", cur.MemoryBytes, req.MemoryBytes, lim.MaxMemoryBytes); err != nil {
		return err
	}
	if err := check("gui_slots", cur.GUISlots, req.GUISlots, lim.MaxGUISlots); err != nil {
		return err
	}
	if err := check("storage_bytes", cur.StorageBytes, req.StorageBytes, lim.MaxStorageBytes); err != nil {
		return err
	}
	if err := check("egress_bytes_per_sec", cur.EgressBytesPerSec, req.EgressBytesPerSec, lim.MaxEgressBytesPerSec); err != nil {
		return err
	}
	return nil
}

// Config configures the four-tier quota ledger.
type Config struct {
	Cluster             Limits
	DefaultTenant       Limits
	TenantOverrides     map[string]Limits
	DefaultPrincipal    Limits
	DefaultWorkspace    Limits
	ReservationTTL      time.Duration
	MaxRetainedReleased int
	Store               Store
	Clock               func() time.Time
}

// DefaultSoloConfig returns conservative, zero-ceremony defaults suitable for
// a single-host `sandbox serve` workstation or VPS.
func DefaultSoloConfig() Config {
	return Config{
		Cluster: Limits{
			MaxWorkspaces:        16,
			MaxNanoCPUs:          16_000_000_000,
			MaxMemoryBytes:       16 << 30,
			MaxGUISlots:          4,
			MaxStorageBytes:      100 << 30,
			MaxEgressBytesPerSec: 100 << 20,
		},
		DefaultTenant: Limits{
			MaxWorkspaces:        16,
			MaxNanoCPUs:          16_000_000_000,
			MaxMemoryBytes:       16 << 30,
			MaxGUISlots:          4,
			MaxStorageBytes:      100 << 30,
			MaxEgressBytesPerSec: 100 << 20,
		},
		DefaultPrincipal: Limits{
			MaxWorkspaces:        8,
			MaxNanoCPUs:          8_000_000_000,
			MaxMemoryBytes:       8 << 30,
			MaxGUISlots:          2,
			MaxStorageBytes:      50 << 30,
			MaxEgressBytesPerSec: 50 << 20,
		},
		DefaultWorkspace: Limits{
			MaxWorkspaces:        1,
			MaxNanoCPUs:          4_000_000_000,
			MaxMemoryBytes:       4 << 30,
			MaxGUISlots:          2,
			MaxStorageBytes:      20 << 30,
			MaxEgressBytesPerSec: 25 << 20,
		},
		MaxRetainedReleased: defaultMaxRetainedReleased,
	}
}

type ReservationState string

const (
	StateReserved  ReservationState = "reserved"
	StateCommitted ReservationState = "committed"
	StateReleased  ReservationState = "released"
)

// ReserveRequest identifies the four-tier scope and resource delta to reserve.
type ReserveRequest struct {
	ReservationID string
	TenantID      string
	PrincipalID   string
	WorkspaceID   string
	Delta         Usage
}

// ActiveAllocation describes one live recovered workspace or slot presented to
// Ledger.Reconcile on startup recovery.
type ActiveAllocation struct {
	ReservationID string
	TenantID      string
	PrincipalID   string
	WorkspaceID   string
	Delta         Usage
}

// ReconcileResult summarizes startup quota reconciliation outcomes.
type ReconcileResult struct {
	ReleasedOrphans int
	AdoptedLive     int
	Revision        uint64
}

// Snapshot is a sanitized, tenant-free aggregate view of cluster quota state.
type Snapshot struct {
	Revision           uint64
	ActiveReservations int
	ClusterUsage       Usage
	ClusterLimits      Limits
	StoreHealthy       bool
}

// Reservation is an atomic, idempotent quota hold across all four tiers.
type Reservation struct {
	ReservationID string           `json:"reservation_id"`
	TenantID      string           `json:"tenant_id"`
	PrincipalID   string           `json:"principal_id"`
	WorkspaceID   string           `json:"workspace_id"`
	Delta         Usage            `json:"delta"`
	State         ReservationState `json:"state"`
	CreatedAt     time.Time        `json:"created_at"`
	ExpiresAt     time.Time        `json:"expires_at"`
	ReleasedAt    time.Time        `json:"released_at,omitempty"`
}

// Ledger is the concurrency-safe four-tier quota reservation engine.
type Ledger struct {
	mu                  sync.Mutex
	clusterLimit        Limits
	defaultTenant       Limits
	tenantOverrides     map[string]Limits
	defaultPrincipal    Limits
	defaultWorkspace    Limits
	reservationTTL      time.Duration
	maxRetainedReleased int
	store               Store
	clock               func() time.Time

	revision       uint64
	storeHealthy   bool
	clusterUsage   Usage
	tenantUsage    map[string]Usage
	principalUsage map[string]Usage
	workspaceUsage map[string]Usage
	reservations   map[string]*Reservation
}

// NewLedger constructs a validated in-memory four-tier atomic quota ledger
// (or a Store-backed ledger without initial replay; prefer OpenLedger when
// Config.Store is set).
func NewLedger(cfg Config) (*Ledger, error) {
	if err := cfg.Cluster.validate(); err != nil {
		return nil, err
	}
	if err := cfg.DefaultTenant.validate(); err != nil {
		return nil, err
	}
	if err := cfg.DefaultPrincipal.validate(); err != nil {
		return nil, err
	}
	if err := cfg.DefaultWorkspace.validate(); err != nil {
		return nil, err
	}
	overrides := make(map[string]Limits, len(cfg.TenantOverrides))
	for k, v := range cfg.TenantOverrides {
		if err := v.validate(); err != nil {
			return nil, fmt.Errorf("tenant %q override: %w", k, err)
		}
		overrides[k] = v
	}
	ttl := cfg.ReservationTTL
	if ttl <= 0 {
		ttl = defaultReservationTTL
	}
	maxReleased := cfg.MaxRetainedReleased
	if maxReleased <= 0 {
		maxReleased = defaultMaxRetainedReleased
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Ledger{
		clusterLimit:        cfg.Cluster,
		defaultTenant:       cfg.DefaultTenant,
		tenantOverrides:     overrides,
		defaultPrincipal:    cfg.DefaultPrincipal,
		defaultWorkspace:    cfg.DefaultWorkspace,
		reservationTTL:      ttl,
		maxRetainedReleased: maxReleased,
		store:               cfg.Store,
		clock:               clk,
		storeHealthy:        true,
		tenantUsage:         make(map[string]Usage),
		principalUsage:      make(map[string]Usage),
		workspaceUsage:      make(map[string]Usage),
		reservations:        make(map[string]*Reservation),
	}, nil
}

// OpenLedger constructs a Ledger, loads persisted state from cfg.Store (if
// configured), reaps expired uncommitted reservations, and deterministically
// recomputes all four tier usage totals from active reservations.
func OpenLedger(ctx context.Context, cfg Config) (*Ledger, error) {
	l, err := NewLedger(cfg)
	if err != nil {
		return nil, err
	}
	if l.store == nil {
		return l, nil
	}
	persisted, err := l.store.Load(ctx)
	if err != nil {
		return nil, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.revision = persisted.Revision
	now := l.clock().UTC()
	reaped := 0
	for _, r := range persisted.Reservations {
		copied := r
		if copied.State == StateReserved && !now.Before(copied.ExpiresAt) {
			copied.State = StateReleased
			copied.ReleasedAt = now
			reaped++
		}
		l.reservations[copied.ReservationID] = &copied
	}
	if err := l.recomputeUsageLocked(); err != nil {
		return nil, fmt.Errorf("%w: recompute persisted usage: %v", ErrStoreCorrupted, err)
	}
	l.pruneReleasedLocked()
	if reaped > 0 {
		if err := l.persistLocked(ctx, now); err != nil {
			return nil, fmt.Errorf("persist reaped expired reservations on open: %w", err)
		}
	}
	return l, nil
}

func principalKey(tenantID, principalID string) string {
	return tenantID + "\x00" + principalID
}

func workspaceKey(tenantID, workspaceID string) string {
	return tenantID + "\x00" + workspaceID
}

func (l *Ledger) recomputeUsageLocked() error {
	cluster := Usage{}
	tenants := make(map[string]Usage)
	principals := make(map[string]Usage)
	workspaces := make(map[string]Usage)
	for _, rec := range l.reservations {
		if rec.State != StateReserved && rec.State != StateCommitted {
			continue
		}
		var err error
		if cluster, err = cluster.addChecked(rec.Delta); err != nil {
			return err
		}
		if tenants[rec.TenantID], err = tenants[rec.TenantID].addChecked(rec.Delta); err != nil {
			return err
		}
		pKey := principalKey(rec.TenantID, rec.PrincipalID)
		if principals[pKey], err = principals[pKey].addChecked(rec.Delta); err != nil {
			return err
		}
		wKey := workspaceKey(rec.TenantID, rec.WorkspaceID)
		if workspaces[wKey], err = workspaces[wKey].addChecked(rec.Delta); err != nil {
			return err
		}
	}
	l.clusterUsage = cluster
	l.tenantUsage = tenants
	l.principalUsage = principals
	l.workspaceUsage = workspaces
	return nil
}

func (l *Ledger) cloneReservationsLocked() map[string]*Reservation {
	out := make(map[string]*Reservation, len(l.reservations))
	for id, rec := range l.reservations {
		cp := *rec
		out[id] = &cp
	}
	return out
}

func (l *Ledger) restoreReservationsLocked(prev map[string]*Reservation, prevRev uint64) {
	l.reservations = prev
	l.revision = prevRev
	_ = l.recomputeUsageLocked()
}

func (l *Ledger) pruneReleasedLocked() {
	var released []*Reservation
	for _, rec := range l.reservations {
		if rec.State == StateReleased {
			released = append(released, rec)
		}
	}
	if len(released) <= l.maxRetainedReleased {
		return
	}
	slices.SortFunc(released, func(a, b *Reservation) int {
		at := a.ReleasedAt
		if at.IsZero() {
			at = a.CreatedAt
		}
		bt := b.ReleasedAt
		if bt.IsZero() {
			bt = b.CreatedAt
		}
		if at.Before(bt) {
			return -1
		}
		if at.After(bt) {
			return 1
		}
		return strings.Compare(a.ReservationID, b.ReservationID)
	})
	drop := len(released) - l.maxRetainedReleased
	for i := 0; i < drop; i++ {
		delete(l.reservations, released[i].ReservationID)
	}
}

func (l *Ledger) persistLocked(ctx context.Context, now time.Time) error {
	if l.revision == math.MaxUint64 {
		return fmt.Errorf("%w: quota revision overflow", ErrInvalidQuota)
	}
	nextRev := l.revision + 1
	if l.store == nil {
		l.revision = nextRev
		return nil
	}
	list := make([]Reservation, 0, len(l.reservations))
	for _, rec := range l.reservations {
		list = append(list, *rec)
	}
	slices.SortFunc(list, func(a, b Reservation) int {
		return strings.Compare(a.ReservationID, b.ReservationID)
	})
	err := l.store.Save(ctx, l.revision, PersistedState{
		Version:      persistedQuotaFormatVersion,
		Revision:     nextRev,
		UpdatedAt:    now,
		Reservations: list,
	})
	if err != nil {
		l.storeHealthy = false
		return err
	}
	l.revision = nextRev
	l.storeHealthy = true
	return nil
}

// Reserve atomically checks all four tiers (Cluster -> Tenant -> Principal ->
// Workspace), persists the reservation before returning (fail-closed on store
// failure), and deducts capacity in a single critical section. Repeating the
// same ReservationID with identical parameters is idempotent.
func (l *Ledger) Reserve(ctx context.Context, req ReserveRequest) (Reservation, error) {
	if req.ReservationID == "" || req.TenantID == "" || req.PrincipalID == "" || req.WorkspaceID == "" {
		return Reservation{}, fmt.Errorf("%w: reservation_id, tenant_id, principal_id, and workspace_id are required", ErrInvalidQuota)
	}
	if err := req.Delta.validate(); err != nil {
		return Reservation{}, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	prevRes := l.cloneReservationsLocked()
	prevRev := l.revision

	reaped := l.reapExpiredLocked(now)

	if existing, ok := l.reservations[req.ReservationID]; ok {
		if existing.TenantID == req.TenantID &&
			existing.PrincipalID == req.PrincipalID &&
			existing.WorkspaceID == req.WorkspaceID &&
			existing.Delta == req.Delta &&
			existing.State != StateReleased {
			if reaped > 0 {
				if err := l.persistLocked(ctx, now); err != nil {
					l.restoreReservationsLocked(prevRes, prevRev)
					return Reservation{}, err
				}
			}
			return *existing, nil
		}
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, ErrReservationConflict
	}

	tLim := l.defaultTenant
	if ov, ok := l.tenantOverrides[req.TenantID]; ok {
		tLim = ov
	}
	pKey := principalKey(req.TenantID, req.PrincipalID)
	wKey := workspaceKey(req.TenantID, req.WorkspaceID)

	if err := checkFit(TierCluster, l.clusterUsage, req.Delta, l.clusterLimit); err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}
	if err := checkFit(TierTenant, l.tenantUsage[req.TenantID], req.Delta, tLim); err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}
	if err := checkFit(TierPrincipal, l.principalUsage[pKey], req.Delta, l.defaultPrincipal); err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}
	if err := checkFit(TierWorkspace, l.workspaceUsage[wKey], req.Delta, l.defaultWorkspace); err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}

	nextCluster, err := l.clusterUsage.addChecked(req.Delta)
	if err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}
	nextTenant, err := l.tenantUsage[req.TenantID].addChecked(req.Delta)
	if err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}
	nextPrincipal, err := l.principalUsage[pKey].addChecked(req.Delta)
	if err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}
	nextWorkspace, err := l.workspaceUsage[wKey].addChecked(req.Delta)
	if err != nil {
		if reaped > 0 {
			l.restoreReservationsLocked(prevRes, prevRev)
		}
		return Reservation{}, err
	}

	rec := &Reservation{
		ReservationID: req.ReservationID,
		TenantID:      req.TenantID,
		PrincipalID:   req.PrincipalID,
		WorkspaceID:   req.WorkspaceID,
		Delta:         req.Delta,
		State:         StateReserved,
		CreatedAt:     now,
		ExpiresAt:     now.Add(l.reservationTTL),
	}
	l.reservations[req.ReservationID] = rec
	l.pruneReleasedLocked()
	if err := l.persistLocked(ctx, now); err != nil {
		l.restoreReservationsLocked(prevRes, prevRev)
		return Reservation{}, err
	}
	l.clusterUsage = nextCluster
	l.tenantUsage[req.TenantID] = nextTenant
	l.principalUsage[pKey] = nextPrincipal
	l.workspaceUsage[wKey] = nextWorkspace
	return *rec, nil
}

// ReapExpired releases any uncommitted StateReserved holds whose ExpiresAt has
// elapsed (preventing crashed callers from leaking cluster/tenant capacity).
func (l *Ledger) ReapExpired() int {
	n, _ := l.ReapExpiredContext(context.Background())
	return n
}

// ReapExpiredContext is the context-aware durable variant of ReapExpired.
func (l *Ledger) ReapExpiredContext(ctx context.Context) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	prevRes := l.cloneReservationsLocked()
	prevRev := l.revision
	reaped := l.reapExpiredLocked(now)
	if reaped == 0 {
		return 0, nil
	}
	l.pruneReleasedLocked()
	if err := l.persistLocked(ctx, now); err != nil {
		l.restoreReservationsLocked(prevRes, prevRev)
		return 0, err
	}
	return reaped, nil
}

func (l *Ledger) reapExpiredLocked(now time.Time) int {
	reaped := 0
	for _, rec := range l.reservations {
		if rec.State == StateReserved && !now.Before(rec.ExpiresAt) {
			pKey := principalKey(rec.TenantID, rec.PrincipalID)
			wKey := workspaceKey(rec.TenantID, rec.WorkspaceID)
			l.clusterUsage = l.clusterUsage.sub(rec.Delta)
			l.tenantUsage[rec.TenantID] = l.tenantUsage[rec.TenantID].sub(rec.Delta)
			l.principalUsage[pKey] = l.principalUsage[pKey].sub(rec.Delta)
			l.workspaceUsage[wKey] = l.workspaceUsage[wKey].sub(rec.Delta)
			rec.State = StateReleased
			rec.ReleasedAt = now
			reaped++
		}
	}
	return reaped
}

// Commit marks a reserved quota hold as committed after compute/storage creation succeeds.
func (l *Ledger) Commit(reservationID string) error {
	return l.CommitContext(context.Background(), reservationID)
}

// CommitContext is the context-aware durable variant of Commit.
func (l *Ledger) CommitContext(ctx context.Context, reservationID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	prevRes := l.cloneReservationsLocked()
	prevRev := l.revision
	reaped := l.reapExpiredLocked(now)
	rec, ok := l.reservations[reservationID]
	if !ok || rec.State == StateReleased {
		l.restoreReservationsLocked(prevRes, prevRev)
		return ErrReservationMissing
	}
	if rec.State == StateCommitted {
		if reaped > 0 {
			l.pruneReleasedLocked()
			if err := l.persistLocked(ctx, now); err != nil {
				l.restoreReservationsLocked(prevRes, prevRev)
				return err
			}
		}
		return nil
	}
	rec.State = StateCommitted
	l.pruneReleasedLocked()
	if err := l.persistLocked(ctx, now); err != nil {
		l.restoreReservationsLocked(prevRes, prevRev)
		return err
	}
	return nil
}

// AdoptCommittedContext unconditionally records or promotes a live physical
// allocation as StateCommitted — even if its original reservation TTL expired
// or committing exceeds soft ceilings — so surviving workloads never escape
// four-tier capacity accounting when compensation fails.
func (l *Ledger) AdoptCommittedContext(ctx context.Context, req ReserveRequest) error {
	if req.ReservationID == "" {
		return fmt.Errorf("%w: reservation_id is required", ErrInvalidQuota)
	}
	if req.TenantID == "" || req.PrincipalID == "" || req.WorkspaceID == "" {
		return fmt.Errorf("%w: tenant_id, principal_id, and workspace_id are required", ErrInvalidQuota)
	}
	if err := req.Delta.validate(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	prevRes := l.cloneReservationsLocked()
	prevRev := l.revision
	reaped := l.reapExpiredLocked(now)

	rec, exists := l.reservations[req.ReservationID]
	if exists && rec.State == StateCommitted {
		if reaped > 0 {
			l.pruneReleasedLocked()
			if err := l.persistLocked(ctx, now); err != nil {
				l.restoreReservationsLocked(prevRes, prevRev)
				return err
			}
		}
		return nil
	}
	if exists && rec.State == StateReserved {
		rec.State = StateCommitted
	} else {
		pKey := principalKey(req.TenantID, req.PrincipalID)
		wKey := workspaceKey(req.TenantID, req.WorkspaceID)
		nextCluster, err := l.clusterUsage.addChecked(req.Delta)
		if err != nil {
			l.restoreReservationsLocked(prevRes, prevRev)
			return err
		}
		nextTenant, err := l.tenantUsage[req.TenantID].addChecked(req.Delta)
		if err != nil {
			l.restoreReservationsLocked(prevRes, prevRev)
			return err
		}
		nextPrincipal, err := l.principalUsage[pKey].addChecked(req.Delta)
		if err != nil {
			l.restoreReservationsLocked(prevRes, prevRev)
			return err
		}
		nextWorkspace, err := l.workspaceUsage[wKey].addChecked(req.Delta)
		if err != nil {
			l.restoreReservationsLocked(prevRes, prevRev)
			return err
		}
		l.reservations[req.ReservationID] = &Reservation{
			ReservationID: req.ReservationID,
			TenantID:      req.TenantID,
			PrincipalID:   req.PrincipalID,
			WorkspaceID:   req.WorkspaceID,
			Delta:         req.Delta,
			State:         StateCommitted,
			CreatedAt:     now,
			ExpiresAt:     now.Add(l.reservationTTL),
		}
		l.clusterUsage = nextCluster
		l.tenantUsage[req.TenantID] = nextTenant
		l.principalUsage[pKey] = nextPrincipal
		l.workspaceUsage[wKey] = nextWorkspace
	}

	l.pruneReleasedLocked()
	if err := l.persistLocked(ctx, now); err != nil {
		l.restoreReservationsLocked(prevRes, prevRev)
		return err
	}
	return nil
}

// Release (or Rollback) idempotently returns reserved or committed capacity to
// all four tiers. Calling Release twice is a safe no-op and never underflows.
func (l *Ledger) Release(reservationID string) error {
	return l.ReleaseContext(context.Background(), reservationID)
}

// ReleaseContext is the context-aware durable variant of Release.
func (l *Ledger) ReleaseContext(ctx context.Context, reservationID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.reservations[reservationID]
	if !ok {
		return ErrReservationMissing
	}
	if rec.State == StateReleased {
		return nil
	}
	now := l.clock().UTC()
	prevRes := l.cloneReservationsLocked()
	prevRev := l.revision

	pKey := principalKey(rec.TenantID, rec.PrincipalID)
	wKey := workspaceKey(rec.TenantID, rec.WorkspaceID)
	rec.State = StateReleased
	rec.ReleasedAt = now
	l.pruneReleasedLocked()
	if err := l.persistLocked(ctx, now); err != nil {
		l.restoreReservationsLocked(prevRes, prevRev)
		return err
	}

	l.clusterUsage = l.clusterUsage.sub(rec.Delta)
	l.tenantUsage[rec.TenantID] = l.tenantUsage[rec.TenantID].sub(rec.Delta)
	l.principalUsage[pKey] = l.principalUsage[pKey].sub(rec.Delta)
	l.workspaceUsage[wKey] = l.workspaceUsage[wKey].sub(rec.Delta)
	return nil
}

// Reconcile synchronizes persisted quota reservations against the authoritative
// list of live recovered workloads on startup:
//   - Any persisted reservation not present in active is released (preventing
//     permanent capacity leaks after a crash between runtime destroy and release).
//   - Any active allocation missing from persisted committed reservations is
//     adopted as StateCommitted (so restarted controllers always count live
//     workloads against four-tier limits).
func (l *Ledger) Reconcile(ctx context.Context, active []ActiveAllocation) (ReconcileResult, error) {
	liveByID := make(map[string]ActiveAllocation, len(active))
	for i, a := range active {
		if a.ReservationID == "" || a.TenantID == "" || a.PrincipalID == "" || a.WorkspaceID == "" {
			return ReconcileResult{}, fmt.Errorf("%w: active[%d] missing required identifiers", ErrInvalidQuota, i)
		}
		if err := a.Delta.validate(); err != nil {
			return ReconcileResult{}, fmt.Errorf("active[%d]: %w", i, err)
		}
		liveByID[a.ReservationID] = a
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	prevRes := l.cloneReservationsLocked()
	prevRev := l.revision

	var res ReconcileResult
	for id, rec := range l.reservations {
		if rec.State == StateReleased {
			continue
		}
		if _, alive := liveByID[id]; !alive {
			rec.State = StateReleased
			rec.ReleasedAt = now
			res.ReleasedOrphans++
		}
	}
	for id, a := range liveByID {
		cur, exists := l.reservations[id]
		if !exists || cur.State != StateCommitted ||
			cur.TenantID != a.TenantID || cur.PrincipalID != a.PrincipalID ||
			cur.WorkspaceID != a.WorkspaceID || cur.Delta != a.Delta {
			l.reservations[id] = &Reservation{
				ReservationID: a.ReservationID,
				TenantID:      a.TenantID,
				PrincipalID:   a.PrincipalID,
				WorkspaceID:   a.WorkspaceID,
				Delta:         a.Delta,
				State:         StateCommitted,
				CreatedAt:     now,
				ExpiresAt:     now.Add(l.reservationTTL),
			}
			res.AdoptedLive++
		}
	}

	if err := l.recomputeUsageLocked(); err != nil {
		l.restoreReservationsLocked(prevRes, prevRev)
		return ReconcileResult{}, err
	}
	l.pruneReleasedLocked()

	if res.ReleasedOrphans > 0 || res.AdoptedLive > 0 {
		if err := l.persistLocked(ctx, now); err != nil {
			l.restoreReservationsLocked(prevRes, prevRev)
			return ReconcileResult{}, err
		}
	}
	res.Revision = l.revision
	return res, nil
}

// ClusterUsage returns current global cluster consumption.
func (l *Ledger) ClusterUsage() Usage {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.clusterUsage
}

// TenantUsage returns current consumption for tenantID.
func (l *Ledger) TenantUsage(tenantID string) Usage {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tenantUsage[tenantID]
}

// Snapshot returns a sanitized, tenant-free aggregate cluster quota view.
func (l *Ledger) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	active := 0
	for _, rec := range l.reservations {
		if rec.State == StateReserved || rec.State == StateCommitted {
			active++
		}
	}
	return Snapshot{
		Revision:           l.revision,
		ActiveReservations: active,
		ClusterUsage:       l.clusterUsage,
		ClusterLimits:      l.clusterLimit,
		StoreHealthy:       l.storeHealthy,
	}
}

// Close closes the backing Store if one is configured.
func (l *Ledger) Close() error {
	l.mu.Lock()
	st := l.store
	l.mu.Unlock()
	if st != nil {
		return st.Close()
	}
	return nil
}

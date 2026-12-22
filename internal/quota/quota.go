// Package quota implements an atomic four-tier resource quota reservation
// ledger (Cluster/Global -> Tenant -> Principal -> Workspace) to prevent noisy
// neighbors across both Solo single-host and Enterprise multi-tenant deployments
// (ADR 0057 P2).
package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

const defaultReservationTTL = 2 * time.Minute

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
	MaxWorkspaces        int64
	MaxNanoCPUs          int64
	MaxMemoryBytes       int64
	MaxGUISlots          int64
	MaxStorageBytes      int64
	MaxEgressBytesPerSec int64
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
	Workspaces        int64
	NanoCPUs          int64
	MemoryBytes       int64
	GUISlots          int64
	StorageBytes      int64
	EgressBytesPerSec int64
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
	Cluster          Limits
	DefaultTenant    Limits
	TenantOverrides  map[string]Limits
	DefaultPrincipal Limits
	DefaultWorkspace Limits
	ReservationTTL   time.Duration
	Clock            func() time.Time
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

// Reservation is an atomic, idempotent quota hold across all four tiers.
type Reservation struct {
	ReservationID string
	TenantID      string
	PrincipalID   string
	WorkspaceID   string
	Delta         Usage
	State         ReservationState
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// Ledger is the concurrency-safe four-tier quota reservation engine.
type Ledger struct {
	mu               sync.Mutex
	clusterLimit     Limits
	defaultTenant    Limits
	tenantOverrides  map[string]Limits
	defaultPrincipal Limits
	defaultWorkspace Limits
	reservationTTL   time.Duration
	clock            func() time.Time

	clusterUsage   Usage
	tenantUsage    map[string]Usage
	principalUsage map[string]Usage
	workspaceUsage map[string]Usage
	reservations   map[string]*Reservation
}

// NewLedger constructs a validated four-tier atomic quota ledger.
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
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Ledger{
		clusterLimit:     cfg.Cluster,
		defaultTenant:    cfg.DefaultTenant,
		tenantOverrides:  overrides,
		defaultPrincipal: cfg.DefaultPrincipal,
		defaultWorkspace: cfg.DefaultWorkspace,
		reservationTTL:   ttl,
		clock:            clk,
		tenantUsage:      make(map[string]Usage),
		principalUsage:   make(map[string]Usage),
		workspaceUsage:   make(map[string]Usage),
		reservations:     make(map[string]*Reservation),
	}, nil
}

func principalKey(tenantID, principalID string) string {
	return tenantID + "\x00" + principalID
}

func workspaceKey(tenantID, workspaceID string) string {
	return tenantID + "\x00" + workspaceID
}

// Reserve atomically checks all four tiers (Cluster -> Tenant -> Principal ->
// Workspace) and deducts capacity in a single critical section. Repeating the
// same ReservationID with identical parameters is idempotent.
func (l *Ledger) Reserve(_ context.Context, req ReserveRequest) (Reservation, error) {
	if req.ReservationID == "" || req.TenantID == "" || req.PrincipalID == "" || req.WorkspaceID == "" {
		return Reservation{}, fmt.Errorf("%w: reservation_id, tenant_id, principal_id, and workspace_id are required", ErrInvalidQuota)
	}
	if err := req.Delta.validate(); err != nil {
		return Reservation{}, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	l.reapExpiredLocked(now)

	if existing, ok := l.reservations[req.ReservationID]; ok {
		if existing.TenantID == req.TenantID &&
			existing.PrincipalID == req.PrincipalID &&
			existing.WorkspaceID == req.WorkspaceID &&
			existing.Delta == req.Delta &&
			existing.State != StateReleased {
			return *existing, nil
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
		return Reservation{}, err
	}
	if err := checkFit(TierTenant, l.tenantUsage[req.TenantID], req.Delta, tLim); err != nil {
		return Reservation{}, err
	}
	if err := checkFit(TierPrincipal, l.principalUsage[pKey], req.Delta, l.defaultPrincipal); err != nil {
		return Reservation{}, err
	}
	if err := checkFit(TierWorkspace, l.workspaceUsage[wKey], req.Delta, l.defaultWorkspace); err != nil {
		return Reservation{}, err
	}

	nextCluster, err := l.clusterUsage.addChecked(req.Delta)
	if err != nil {
		return Reservation{}, err
	}
	nextTenant, err := l.tenantUsage[req.TenantID].addChecked(req.Delta)
	if err != nil {
		return Reservation{}, err
	}
	nextPrincipal, err := l.principalUsage[pKey].addChecked(req.Delta)
	if err != nil {
		return Reservation{}, err
	}
	nextWorkspace, err := l.workspaceUsage[wKey].addChecked(req.Delta)
	if err != nil {
		return Reservation{}, err
	}

	l.clusterUsage = nextCluster
	l.tenantUsage[req.TenantID] = nextTenant
	l.principalUsage[pKey] = nextPrincipal
	l.workspaceUsage[wKey] = nextWorkspace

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
	return *rec, nil
}

// ReapExpired releases any uncommitted StateReserved holds whose ExpiresAt has
// elapsed (preventing crashed callers from leaking cluster/tenant capacity).
func (l *Ledger) ReapExpired() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reapExpiredLocked(l.clock().UTC())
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
			reaped++
		}
	}
	return reaped
}

// Commit marks a reserved quota hold as committed after compute/storage creation succeeds.
func (l *Ledger) Commit(reservationID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reapExpiredLocked(l.clock().UTC())
	rec, ok := l.reservations[reservationID]
	if !ok || rec.State == StateReleased {
		return ErrReservationMissing
	}
	rec.State = StateCommitted
	return nil
}

// Release (or Rollback) idempotently returns reserved or committed capacity to
// all four tiers. Calling Release twice is a safe no-op and never underflows.
func (l *Ledger) Release(reservationID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.reservations[reservationID]
	if !ok {
		return ErrReservationMissing
	}
	if rec.State == StateReleased {
		return nil
	}
	pKey := principalKey(rec.TenantID, rec.PrincipalID)
	wKey := workspaceKey(rec.TenantID, rec.WorkspaceID)

	l.clusterUsage = l.clusterUsage.sub(rec.Delta)
	l.tenantUsage[rec.TenantID] = l.tenantUsage[rec.TenantID].sub(rec.Delta)
	l.principalUsage[pKey] = l.principalUsage[pKey].sub(rec.Delta)
	l.workspaceUsage[wKey] = l.workspaceUsage[wKey].sub(rec.Delta)
	rec.State = StateReleased
	return nil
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

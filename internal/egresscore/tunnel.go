package egresscore

import (
	"context"
	"sync"
	"time"
)

// Reason classifies why an egress lease or tunnel was revoked.
type Reason string

const (
	ReasonLeaseRevoked       Reason = "lease_revoked"
	ReasonSlotDetached       Reason = "slot_detached"
	ReasonWorkspaceDestroyed Reason = "workspace_destroyed"
	ReasonQuotaExceeded      Reason = "quota_exceeded"
	ReasonGatewayShutdown    Reason = "gateway_shutdown"
	ReasonOwnershipDrift     Reason = "ownership_drift"
)

// Target uniquely identifies an egress lease and monotonic fence for admission
// and revocation across Docker, Kubernetes, and MicroVM runtimes.
type Target struct {
	LeaseID      string
	TenantID     string
	WorkspaceID  string
	SandboxID    string
	SlotID       string
	PolicyRef    string
	PolicyDigest string
	Generation   uint64
	Fence        uint64
}

// Receipt records the verified result of a Revoke operation.
type Receipt struct {
	LeaseID         string
	Generation      uint64
	Fence           uint64
	ClosedTunnels   int
	DrainedAt       time.Time
	ConfirmedAbsent bool
}

// Revoker is the single runtime-neutral revocation abstraction implemented by
// Docker (ContainerStop + bounded drain + Absent), Kubernetes (control-plane
// mTLS drain + Pod deletion fallback), and in-process UDS managers.
type Revoker interface {
	Revoke(ctx context.Context, target Target, reason Reason) (Receipt, error)
}

type trackedTunnel struct {
	id     uint64
	fence  uint64
	cancel func()
}

type leaseEntry struct {
	revokedFence uint64
	hasRevoked   bool
	tunnels      map[uint64]*trackedTunnel
}

// TunnelRegistry tracks active egress tunnels by lease and fence, enforcing
// per-lease and global concurrency limits and supporting instant revocation.
type TunnelRegistry struct {
	mu           sync.Mutex
	maxGlobal    int
	nextID       uint64
	globalActive int
	closed       bool
	leases       map[string]*leaseEntry
	now          func() time.Time
}

// NewTunnelRegistry creates a TunnelRegistry with the given global concurrency cap.
func NewTunnelRegistry(maxGlobal int) *TunnelRegistry {
	if maxGlobal <= 0 {
		maxGlobal = defaultGlobalTuns
	}
	return &TunnelRegistry{
		maxGlobal: maxGlobal,
		leases:    make(map[string]*leaseEntry),
		now:       time.Now,
	}
}

// Register admits a new tunnel for target if the lease fence has not been
// revoked and both per-lease and global concurrency ceilings allow it.
// The cancel callback is invoked synchronously (outside internal locks) when
// the lease is revoked or the registry is closed.
func (r *TunnelRegistry) Register(target Target, maxPerLease int, cancel func()) (uint64, error) {
	if target.LeaseID == "" || cancel == nil {
		return 0, ErrInvalidPolicy
	}
	if maxPerLease <= 0 {
		maxPerLease = defaultMaxTunnels
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return 0, ErrRevoked
	}
	entry := r.leases[target.LeaseID]
	if entry != nil && entry.hasRevoked && target.Fence <= entry.revokedFence {
		return 0, ErrRevoked
	}
	if r.globalActive >= r.maxGlobal {
		return 0, ErrQuotaExceeded
	}
	if entry != nil && len(entry.tunnels) >= maxPerLease {
		return 0, ErrQuotaExceeded
	}
	if entry == nil {
		entry = &leaseEntry{tunnels: make(map[uint64]*trackedTunnel)}
		r.leases[target.LeaseID] = entry
	}
	r.nextID++
	id := r.nextID
	entry.tunnels[id] = &trackedTunnel{
		id:     id,
		fence:  target.Fence,
		cancel: cancel,
	}
	r.globalActive++
	return id, nil
}

// Unregister removes a completed tunnel from active concurrency accounting.
func (r *TunnelRegistry) Unregister(leaseID string, tunnelID uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.leases[leaseID]
	if entry == nil {
		return
	}
	if _, ok := entry.tunnels[tunnelID]; ok {
		delete(entry.tunnels, tunnelID)
		if r.globalActive > 0 {
			r.globalActive--
		}
	}
	if len(entry.tunnels) == 0 && !entry.hasRevoked {
		delete(r.leases, leaseID)
	}
}

// Revoke atomically advances the lease's revoked fence floor, rejects future
// registrations at or below target.Fence, and tears down every active tunnel
// bound to a fence <= target.Fence.
func (r *TunnelRegistry) Revoke(target Target, _ Reason) Receipt {
	var toCancel []func()

	r.mu.Lock()
	entry := r.leases[target.LeaseID]
	if entry == nil {
		entry = &leaseEntry{tunnels: make(map[uint64]*trackedTunnel)}
		r.leases[target.LeaseID] = entry
	}
	if !entry.hasRevoked || target.Fence > entry.revokedFence {
		entry.revokedFence = target.Fence
		entry.hasRevoked = true
	}
	for id, t := range entry.tunnels {
		if t.fence <= entry.revokedFence {
			toCancel = append(toCancel, t.cancel)
			delete(entry.tunnels, id)
			if r.globalActive > 0 {
				r.globalActive--
			}
		}
	}
	drainedAt := r.now().UTC()
	r.mu.Unlock()

	for _, fn := range toCancel {
		fn()
	}
	return Receipt{
		LeaseID:       target.LeaseID,
		Generation:    target.Generation,
		Fence:         target.Fence,
		ClosedTunnels: len(toCancel),
		DrainedAt:     drainedAt,
	}
}

// CloseAll marks the registry closed (rejecting new tunnels) and cancels every
// active tunnel across all leases (used during gateway SIGTERM drain).
func (r *TunnelRegistry) CloseAll() int {
	var toCancel []func()

	r.mu.Lock()
	r.closed = true
	for _, entry := range r.leases {
		for id, t := range entry.tunnels {
			toCancel = append(toCancel, t.cancel)
			delete(entry.tunnels, id)
		}
	}
	r.globalActive = 0
	r.mu.Unlock()

	for _, fn := range toCancel {
		fn()
	}
	return len(toCancel)
}

// ActiveCount returns the total number of currently active tunnels.
func (r *TunnelRegistry) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.globalActive
}

// ActiveForLease returns the active tunnel count for leaseID.
func (r *TunnelRegistry) ActiveForLease(leaseID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.leases[leaseID]
	if entry == nil {
		return 0
	}
	return len(entry.tunnels)
}

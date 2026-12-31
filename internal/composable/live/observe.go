package live

import (
	"time"
)

// ObservedControlLease is a strictly read-only snapshot of an active exclusive
// ControlLease held on a slot. HolderSubject is raw and MUST be HMAC-redacted
// before crossing external observability boundaries.
type ObservedControlLease struct {
	SlotID         string
	SlotGeneration uint64
	WorkspaceID    string
	TenantID       string
	HolderSubject  string
	ControlFence   uint64
	ExpiresAt      time.Time
}

// ObservedState is a strictly read-only point-in-time snapshot of active live
// connections and exclusive ControlLeases. Reading it never mutates lease
// expiry, connection state, or slot activity timestamps.
type ObservedState struct {
	TotalConns    int
	TerminalConns int
	RFBConns      int
	WebRTCConns   int
	ConnsBySlot   map[string]int
	ActiveLeases  map[string]ObservedControlLease
	ObservedAt    time.Time
}

// ObserveState returns a read-only copy of active live connections and
// unexpired exclusive ControlLeases without acquiring per-slot inputGate locks
// or calling SlotVerifier.
func (a *Authority) ObserveState() ObservedState {
	out := ObservedState{
		ConnsBySlot:  make(map[string]int),
		ActiveLeases: make(map[string]ObservedControlLease),
	}
	if a == nil {
		return out
	}
	now := a.clock().UTC()
	out.ObservedAt = now

	a.mu.Lock()
	defer a.mu.Unlock()

	for _, conn := range a.activeConns {
		if conn == nil {
			continue
		}
		out.TotalConns++
		switch conn.protocolProfile {
		case ProtocolTerminal:
			out.TerminalConns++
		case ProtocolRFB:
			out.RFBConns++
		case ProtocolBrowserLive, ProtocolDesktop:
			out.WebRTCConns++
		}
		if conn.scope.SlotID != "" {
			out.ConnsBySlot[conn.scope.SlotID]++
		}
	}

	for _, sl := range a.activeLeases {
		if sl == nil || sl.released || !sl.lease.ExpiresAt.After(now) {
			continue
		}
		if sl.lease.SlotID == "" {
			continue
		}
		// Keep highest fence if multiple scopes share slotID (different gen).
		if existing, exists := out.ActiveLeases[sl.lease.SlotID]; !exists || sl.lease.Fence >= existing.ControlFence {
			out.ActiveLeases[sl.lease.SlotID] = ObservedControlLease{
				SlotID:         sl.lease.SlotID,
				SlotGeneration: sl.lease.SlotGeneration,
				WorkspaceID:    sl.lease.WorkspaceID,
				TenantID:       sl.lease.TenantID,
				HolderSubject:  sl.lease.HolderSubject,
				ControlFence:   sl.lease.Fence,
				ExpiresAt:      sl.lease.ExpiresAt.UTC(),
			}
		}
	}
	return out
}

package composable

import (
	"context"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

const (
	maxTrackedEgressWorkspaces = 256
	maxEgressEventsPerWS       = 64
	maxEgressHostLen           = 253
	maxEgressReasonLen         = 96
)

// WorkspaceEgressEvents is the safe, bounded snapshot of recent sanitized
// outbound policy/quota/revocation decisions recorded for one workspace.
type WorkspaceEgressEvents struct {
	WorkspaceID     string                  `json:"workspace_id"`
	Events          []egresscore.AuditEvent `json:"events"`
	DroppedAllow    int64                   `json:"dropped_allow"`
	DroppedCritical int64                   `json:"dropped_critical"`
	TotalRecorded   int64                   `json:"total_recorded"`
}

// ObservedEgressCounts captures strictly closed-enum egress decision counts
// and closed-enum last-blocked metadata for one workspace. Raw Host, SNI, IP,
// and URL fields are NEVER exposed.
type ObservedEgressCounts struct {
	Allowed           int64
	Denied            int64
	QuotaExceeded     int64
	Revoked           int64
	Errors            int64
	LastBlockedReason string
	LastBlockedAt     time.Time
}

type wsEgressRing struct {
	events            []egresscore.AuditEvent
	droppedAllow      int64
	droppedCritical   int64
	totalRecorded     int64
	allowedCount      int64
	deniedCount       int64
	quotaExceeded     int64
	revokedCount      int64
	errorCount        int64
	lastBlockedReason string
	lastBlockedAt     time.Time
	lastUpdated       time.Time
}

// EgressEventStore retains bounded per-workspace sanitized egress audit trails
// in memory for operator and agent self-diagnosis (GET
// /composable/workspaces/:id/egress/events). High-volume "allow" bursts never
// evict security-critical decisions (deny, quota_exceeded, revoke, error).
type EgressEventStore struct {
	mu            sync.Mutex
	maxWorkspaces int
	maxPerWS      int
	byWorkspace   map[string]*wsEgressRing
}

// NewEgressEventStore constructs a bounded in-memory EgressEventStore.
func NewEgressEventStore() *EgressEventStore {
	return &EgressEventStore{
		maxWorkspaces: maxTrackedEgressWorkspaces,
		maxPerWS:      maxEgressEventsPerWS,
		byWorkspace:   make(map[string]*wsEgressRing),
	}
}

// Emit implements egresscore.AuditSink. It records sanitized events without
// ever blocking callers or failing network forwarding.
func (s *EgressEventStore) Emit(_ context.Context, ev egresscore.AuditEvent) error {
	if s == nil || ev.WorkspaceID == "" {
		return nil
	}
	ev = sanitizeAuditEvent(ev)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	key := WorkspaceStoreKey(ev.TenantID, ev.WorkspaceID)

	s.mu.Lock()
	defer s.mu.Unlock()

	ring, ok := s.byWorkspace[key]
	if !ok {
		if len(s.byWorkspace) >= s.maxWorkspaces {
			s.evictOldestWorkspaceLocked()
		}
		ring = &wsEgressRing{events: make([]egresscore.AuditEvent, 0, min(16, s.maxPerWS))}
		s.byWorkspace[key] = ring
	}
	ring.lastUpdated = ev.Timestamp
	ring.totalRecorded++
	switch ev.Decision {
	case egresscore.DecisionAllow:
		ring.allowedCount++
	case egresscore.DecisionDeny:
		ring.deniedCount++
		ring.lastBlockedReason = sanitizeClosedEgressReason(ev.Reason)
		ring.lastBlockedAt = ev.Timestamp
	case egresscore.DecisionQuotaExceeded:
		ring.quotaExceeded++
		ring.lastBlockedReason = sanitizeClosedEgressReason(ev.Reason)
		ring.lastBlockedAt = ev.Timestamp
	case egresscore.DecisionRevoke:
		ring.revokedCount++
		ring.lastBlockedReason = sanitizeClosedEgressReason(ev.Reason)
		ring.lastBlockedAt = ev.Timestamp
	case egresscore.DecisionError:
		ring.errorCount++
		ring.lastBlockedReason = sanitizeClosedEgressReason(ev.Reason)
		ring.lastBlockedAt = ev.Timestamp
	}

	if len(ring.events) < s.maxPerWS {
		ring.events = append(ring.events, ev)
		return nil
	}

	isCritical := ev.Decision != egresscore.DecisionAllow
	if !isCritical {
		// Evict oldest allow event if present; never evict a critical event for an allow event.
		if idx := firstAllowIndex(ring.events); idx >= 0 {
			ring.events = append(ring.events[:idx], ring.events[idx+1:]...)
			ring.events = append(ring.events, ev)
			ring.droppedAllow++
			return nil
		}
		ring.droppedAllow++
		return nil
	}

	// Incoming critical event: evict oldest allow event first, else oldest critical event.
	if idx := firstAllowIndex(ring.events); idx >= 0 {
		ring.events = append(ring.events[:idx], ring.events[idx+1:]...)
		ring.events = append(ring.events, ev)
		ring.droppedAllow++
		return nil
	}
	ring.events = append(ring.events[1:], ev)
	ring.droppedCritical++
	return nil
}

// List returns up to limit most recent sanitized events for (tenantID, workspaceID).
func (s *EgressEventStore) List(tenantID, workspaceID string, limit int) WorkspaceEgressEvents {
	out := WorkspaceEgressEvents{
		WorkspaceID: workspaceID,
		Events:      []egresscore.AuditEvent{},
	}
	if s == nil || workspaceID == "" {
		return out
	}
	if limit <= 0 || limit > s.maxPerWS {
		limit = s.maxPerWS
	}
	key := WorkspaceStoreKey(tenantID, workspaceID)

	s.mu.Lock()
	defer s.mu.Unlock()

	ring, ok := s.byWorkspace[key]
	if !ok {
		return out
	}
	out.DroppedAllow = ring.droppedAllow
	out.DroppedCritical = ring.droppedCritical
	out.TotalRecorded = ring.totalRecorded
	n := len(ring.events)
	start := 0
	if n > limit {
		start = n - limit
	}
	out.Events = make([]egresscore.AuditEvent, n-start)
	copy(out.Events, ring.events[start:])
	return out
}

// ObserveCounts returns strictly read-only closed-enum decision counts and
// closed-enum last-blocked metadata for (tenantID, workspaceID) without ever
// returning raw hosts, SNIs, IPs, or diagnostic messages.
func (s *EgressEventStore) ObserveCounts(tenantID, workspaceID string) ObservedEgressCounts {
	if s == nil || workspaceID == "" {
		return ObservedEgressCounts{}
	}
	key := WorkspaceStoreKey(tenantID, workspaceID)

	s.mu.Lock()
	defer s.mu.Unlock()

	ring, ok := s.byWorkspace[key]
	if !ok {
		return ObservedEgressCounts{}
	}
	return ObservedEgressCounts{
		Allowed:           ring.allowedCount,
		Denied:            ring.deniedCount,
		QuotaExceeded:     ring.quotaExceeded,
		Revoked:           ring.revokedCount,
		Errors:            ring.errorCount,
		LastBlockedReason: ring.lastBlockedReason,
		LastBlockedAt:     ring.lastBlockedAt,
	}
}

// ClearWorkspace removes all buffered egress audit events for a destroyed workspace.
func (s *EgressEventStore) ClearWorkspace(tenantID, workspaceID string) {
	if s == nil || workspaceID == "" {
		return
	}
	key := WorkspaceStoreKey(tenantID, workspaceID)
	s.mu.Lock()
	delete(s.byWorkspace, key)
	s.mu.Unlock()
}

func (s *EgressEventStore) evictOldestWorkspaceLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, ring := range s.byWorkspace {
		if first || ring.lastUpdated.Before(oldestTime) {
			oldestKey = k
			oldestTime = ring.lastUpdated
			first = false
		}
	}
	if oldestKey != "" {
		delete(s.byWorkspace, oldestKey)
	}
}

func firstAllowIndex(events []egresscore.AuditEvent) int {
	for i, ev := range events {
		if ev.Decision == egresscore.DecisionAllow {
			return i
		}
	}
	return -1
}

func sanitizeAuditEvent(ev egresscore.AuditEvent) egresscore.AuditEvent {
	ev.Host = truncateUTF8(ev.Host, maxEgressHostLen)
	ev.SNI = truncateUTF8(ev.SNI, maxEgressHostLen)
	ev.Reason = truncateUTF8(ev.Reason, maxEgressReasonLen)
	ev.PolicyRef = truncateUTF8(ev.PolicyRef, 128)
	ev.PolicyDigest = truncateUTF8(ev.PolicyDigest, 128)
	ev.Proto = truncateUTF8(ev.Proto, 16)
	return ev
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

var _ egresscore.AuditSink = (*EgressEventStore)(nil)

package egresscore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrStalePolicyVersion indicates an out-of-order dynamic egress policy
	// update with version <= current version.
	ErrStalePolicyVersion = errors.New("stale egress policy version")
	// ErrPolicyWideningForbidden indicates an attempted dynamic policy update
	// widened access when narrowing-only phase confinement is enforced.
	ErrPolicyWideningForbidden = errors.New("dynamic egress policy widening is forbidden in narrowing-only mode")
	// ErrApprovalNotFound indicates no pending unknown-domain approval matches.
	ErrApprovalNotFound = errors.New("egress approval request not found")
)

type activeDestinationTunnel struct {
	id     uint64
	host   string
	port   uint16
	cancel func()
}

// DynamicPolicyController manages version-monotonic phase transitions on an
// egress gateway (e.g., Phase 1 package install -> Phase 2 narrowed API / airgap)
// and synchronously terminates active tunnels that violate a tightened policy
// (ADR 0058).
type DynamicPolicyController struct {
	mu            sync.RWMutex
	version       uint64
	policy        *CompiledPolicy
	narrowingOnly bool
	nextTunnelID  uint64
	tunnels       map[uint64]*activeDestinationTunnel
}

// NewDynamicPolicyController initializes a dynamic policy controller at version 1.
func NewDynamicPolicyController(initial *CompiledPolicy, narrowingOnly bool) (*DynamicPolicyController, error) {
	if initial == nil {
		return nil, fmt.Errorf("%w: initial compiled policy is required", ErrInvalidPolicy)
	}
	return &DynamicPolicyController{
		version:       1,
		policy:        initial,
		narrowingOnly: narrowingOnly,
		tunnels:       make(map[uint64]*activeDestinationTunnel),
	}, nil
}

const (
	maxPendingApprovals = 256
	maxSessionAllows    = 1024
)

// Current returns a snapshot copy of the active compiled policy and its monotonic version.
func (c *DynamicPolicyController) Current() (CompiledPolicy, uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return *c.policy, c.version
}

// TrackTunnel registers an active outbound tunnel's destination so subsequent
// policy tightenings can immediately tear down newly disallowed connections.
func (c *DynamicPolicyController) TrackTunnel(host string, port uint16, cancel func()) (uint64, error) {
	if cancel == nil {
		return 0, ErrInvalidPolicy
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.policy.AllowsHostPort(host, port) {
		return 0, ErrDenied
	}
	c.nextTunnelID++
	id := c.nextTunnelID
	c.tunnels[id] = &activeDestinationTunnel{
		id:     id,
		host:   strings.ToLower(strings.TrimSpace(host)),
		port:   port,
		cancel: cancel,
	}
	return id, nil
}

// UntrackTunnel removes a finished tunnel from active tracking.
func (c *DynamicPolicyController) UntrackTunnel(id uint64) {
	c.mu.Lock()
	delete(c.tunnels, id)
	c.mu.Unlock()
}

// UpdatePolicy atomically advances the controller to next at version,
// rejecting stale versions (and widening transitions when narrowingOnly is set),
// then terminates every active tunnel no longer permitted by next (and any
// active tunnel whose per-tunnel limits tightened and cannot be rebound in-place).
func (c *DynamicPolicyController) UpdatePolicy(version uint64, next *CompiledPolicy) (drained int, err error) {
	if next == nil {
		return 0, fmt.Errorf("%w: next policy is required", ErrInvalidPolicy)
	}

	var toCancel []func()

	c.mu.Lock()
	if version <= c.version {
		c.mu.Unlock()
		return 0, fmt.Errorf("%w: version %d <= current %d", ErrStalePolicyVersion, version, c.version)
	}
	if c.narrowingOnly && !isPolicyNarrowing(c.policy, next) {
		c.mu.Unlock()
		return 0, ErrPolicyWideningForbidden
	}
	limitsTightened := perTunnelLimitsTightened(c.policy.Limits(), next.Limits())
	c.policy = next
	c.version = version
	for id, t := range c.tunnels {
		if limitsTightened || !next.AllowsHostPort(t.host, t.port) {
			toCancel = append(toCancel, t.cancel)
			delete(c.tunnels, id)
		}
	}
	c.mu.Unlock()

	for _, fn := range toCancel {
		fn()
	}
	return len(toCancel), nil
}

func isPolicyNarrowing(prev, next *CompiledPolicy) bool {
	if prev == nil || next == nil {
		return false
	}
	// Transitioning to TransportNone (airgap) is always narrowing; transitioning
	// out of TransportNone or across different active transports is forbidden.
	if next.Transport() == TransportNone {
		return true
	}
	if prev.Transport() != next.Transport() {
		return false
	}
	if prev.Mode() == ModeAllowlist && next.Mode() == ModePublicWeb {
		return false
	}
	for _, port := range next.allowedPorts {
		if !slices.Contains(prev.allowedPorts, port) {
			return false
		}
	}
	// Denied hosts must remain at least as restrictive (superset of prev.denied).
	if !next.denied.covers(prev.denied) {
		return false
	}
	// Allowed hosts in allowlist->allowlist must be a strict subset of prev.allowed
	// (preventing exact->wildcard widening such as "sub.example.com" -> "*.example.com").
	if prev.Mode() == ModeAllowlist && next.Mode() == ModeAllowlist {
		if !prev.allowed.covers(next.allowed) {
			return false
		}
		// Reject any exact host in next that was previously denied by prev.
		for _, host := range next.allowed.raw {
			if !strings.HasPrefix(host, "*.") && prev.denied.matches(host) {
				return false
			}
		}
	}
	// Redirects cannot be widened from false -> true.
	if next.allowRedirects && !prev.allowRedirects {
		return false
	}
	// Upstream proxy specification must remain identical.
	if !upstreamEqual(prev.upstream, next.upstream) {
		return false
	}
	// Every effective limit must be non-increasing.
	return limitsNarrowing(prev.limits, next.limits)
}

func upstreamEqual(a, b *UpstreamSpec) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func limitsNarrowing(prev, next Limits) bool {
	if next.MaxTunnelsPerSlot > prev.MaxTunnelsPerSlot ||
		next.MaxTunnelsGlobal > prev.MaxTunnelsGlobal ||
		next.MaxTunnelDuration > prev.MaxTunnelDuration ||
		next.IdleTimeout > prev.IdleTimeout ||
		next.MaxTunnelBytesTotal > prev.MaxTunnelBytesTotal ||
		next.MaxDNSQPS > prev.MaxDNSQPS ||
		next.MaxConnectQPS > prev.MaxConnectQPS ||
		next.MaxResponseBytes > prev.MaxResponseBytes ||
		next.DialTimeout > prev.DialTimeout {
		return false
	}
	// Optional 0-means-unbounded caps: if prev had a positive cap, next must keep
	// a positive cap <= prev.
	if !optionalCapNarrowing(prev.MaxTunnelBytesTx, next.MaxTunnelBytesTx) ||
		!optionalCapNarrowing(prev.MaxTunnelBytesRx, next.MaxTunnelBytesRx) ||
		!optionalCapNarrowing(prev.MaxTunnelBytesPerSecond, next.MaxTunnelBytesPerSecond) ||
		!optionalCapNarrowing(prev.MaxSlotBytesTotal, next.MaxSlotBytesTotal) {
		return false
	}
	return true
}

func optionalCapNarrowing(prev, next int64) bool {
	if prev == 0 {
		return next >= 0
	}
	return next > 0 && next <= prev
}

func perTunnelLimitsTightened(prev, next Limits) bool {
	if next.MaxTunnelDuration < prev.MaxTunnelDuration ||
		next.IdleTimeout < prev.IdleTimeout ||
		next.MaxTunnelBytesTotal < prev.MaxTunnelBytesTotal ||
		next.MaxResponseBytes < prev.MaxResponseBytes {
		return true
	}
	if (prev.MaxTunnelBytesTx == 0 && next.MaxTunnelBytesTx > 0) || (prev.MaxTunnelBytesTx > 0 && next.MaxTunnelBytesTx < prev.MaxTunnelBytesTx) {
		return true
	}
	if (prev.MaxTunnelBytesRx == 0 && next.MaxTunnelBytesRx > 0) || (prev.MaxTunnelBytesRx > 0 && next.MaxTunnelBytesRx < prev.MaxTunnelBytesRx) {
		return true
	}
	if (prev.MaxTunnelBytesPerSecond == 0 && next.MaxTunnelBytesPerSecond > 0) || (prev.MaxTunnelBytesPerSecond > 0 && next.MaxTunnelBytesPerSecond < prev.MaxTunnelBytesPerSecond) {
		return true
	}
	return false
}

// ApprovalOutcome represents a human operator's live decision on a suspended
// unknown-domain egress request (ADR 0058 HITL egress governance).
type ApprovalOutcome string

const (
	ApprovalPending        ApprovalOutcome = "pending"
	ApprovalAllowOnce      ApprovalOutcome = "allow_once"
	ApprovalAllowSession   ApprovalOutcome = "allow_session"
	ApprovalDeny           ApprovalOutcome = "deny"
	ApprovalTimedOutDenied ApprovalOutcome = "timed_out"
)

// PendingDomainApproval describes one suspended unknown-domain request waiting
// for live operator review in the Workbench or Product control plane.
type PendingDomainApproval struct {
	ApprovalID  string          `json:"approval_id"`
	TenantID    string          `json:"tenant_id"`
	WorkspaceID string          `json:"workspace_id"`
	SlotID      string          `json:"slot_id,omitempty"`
	Host        string          `json:"host"`
	Port        uint16          `json:"port"`
	Outcome     ApprovalOutcome `json:"outcome"`
	DecidedBy   string          `json:"decided_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	ExpiresAt   time.Time       `json:"expires_at"`
}

type pendingApprovalEntry struct {
	rec          PendingDomainApproval
	done         chan struct{}
	waiters      int
	onceConsumed bool
}

// UnknownDomainApprovalBroker suspends unknown-domain egress requests up to a
// bounded fail-closed timeout so human operators can approve-once,
// approve-session, or deny live without aborting long agent runs.
type UnknownDomainApprovalBroker struct {
	mu             sync.Mutex
	defaultTimeout time.Duration
	pendingByID    map[string]*pendingApprovalEntry
	pendingByKey   map[string]*pendingApprovalEntry
	sessionAllowed map[string]struct{}
	now            func() time.Time
}

// NewUnknownDomainApprovalBroker creates a fail-closed HITL egress approval broker.
func NewUnknownDomainApprovalBroker(defaultTimeout time.Duration, now func() time.Time) *UnknownDomainApprovalBroker {
	if defaultTimeout <= 0 || defaultTimeout > 5*time.Minute {
		defaultTimeout = 30 * time.Second
	}
	if now == nil {
		now = time.Now
	}
	return &UnknownDomainApprovalBroker{
		defaultTimeout: defaultTimeout,
		pendingByID:    make(map[string]*pendingApprovalEntry),
		pendingByKey:   make(map[string]*pendingApprovalEntry),
		sessionAllowed: make(map[string]struct{}),
		now:            now,
	}
}

func approvalKey(tenantID, workspaceID, slotID, host string, port uint16) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s:%d", tenantID, workspaceID, slotID, strings.ToLower(strings.TrimSpace(host)), port)
}

func randomApprovalID() string {
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	return "eapr-" + hex.EncodeToString(raw[:])
}

// RequestApproval validates host/port against public FQDN rules, checks the
// slot-scoped session allow cache, otherwise creates (or joins) a pending
// approval entry and blocks until decided, timed out, or ctx cancelled.
func (b *UnknownDomainApprovalBroker) RequestApproval(ctx context.Context, tenantID, workspaceID, slotID, host string, port uint16) (ApprovalOutcome, error) {
	if port == 0 {
		return ApprovalDeny, ErrDenied
	}
	normHost, err := NormalizeHost(host)
	if err != nil {
		return ApprovalDeny, ErrDenied
	}
	key := approvalKey(tenantID, workspaceID, slotID, normHost, port)

	b.mu.Lock()
	if _, ok := b.sessionAllowed[key]; ok {
		b.mu.Unlock()
		return ApprovalAllowSession, nil
	}
	entry, exists := b.pendingByKey[key]
	if !exists {
		if len(b.pendingByID) >= maxPendingApprovals {
			b.mu.Unlock()
			return ApprovalDeny, ErrQuotaExceeded
		}
		now := b.now().UTC()
		id := randomApprovalID()
		entry = &pendingApprovalEntry{
			rec: PendingDomainApproval{
				ApprovalID:  id,
				TenantID:    tenantID,
				WorkspaceID: workspaceID,
				SlotID:      slotID,
				Host:        normHost,
				Port:        port,
				Outcome:     ApprovalPending,
				CreatedAt:   now,
				ExpiresAt:   now.Add(b.defaultTimeout),
			},
			done: make(chan struct{}),
		}
		b.pendingByID[id] = entry
		b.pendingByKey[key] = entry
	}
	entry.waiters++
	b.mu.Unlock()

	timer := time.NewTimer(b.defaultTimeout)
	defer timer.Stop()

	select {
	case <-entry.done:
		b.mu.Lock()
		if entry.waiters > 0 {
			entry.waiters--
		}
		outcome := entry.rec.Outcome
		if outcome == ApprovalAllowOnce {
			if entry.onceConsumed {
				b.mu.Unlock()
				return ApprovalDeny, ErrDenied
			}
			entry.onceConsumed = true
			b.mu.Unlock()
			return ApprovalAllowOnce, nil
		}
		b.mu.Unlock()
		if outcome == ApprovalAllowSession {
			return outcome, nil
		}
		return outcome, ErrDenied
	case <-timer.C:
		b.mu.Lock()
		if entry.waiters > 0 {
			entry.waiters--
		}
		if entry.rec.Outcome == ApprovalPending {
			entry.rec.Outcome = ApprovalTimedOutDenied
			delete(b.pendingByID, entry.rec.ApprovalID)
			delete(b.pendingByKey, key)
			close(entry.done)
		}
		outcome := entry.rec.Outcome
		b.mu.Unlock()
		return outcome, ErrDenied
	case <-ctx.Done():
		b.mu.Lock()
		if entry.waiters > 0 {
			entry.waiters--
		}
		if entry.waiters == 0 && entry.rec.Outcome == ApprovalPending {
			entry.rec.Outcome = ApprovalDeny
			delete(b.pendingByID, entry.rec.ApprovalID)
			delete(b.pendingByKey, key)
			close(entry.done)
		}
		b.mu.Unlock()
		return ApprovalDeny, ctx.Err()
	}
}

// RevokeWorkspace clears all session approvals and denies pending approvals for
// the given tenant/workspace (e.g., on policy change or workspace teardown).
func (b *UnknownDomainApprovalBroker) RevokeWorkspace(tenantID, workspaceID string) {
	prefix := tenantID + "\x00" + workspaceID + "\x00"
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.sessionAllowed {
		if strings.HasPrefix(k, prefix) {
			delete(b.sessionAllowed, k)
		}
	}
	for k, entry := range b.pendingByKey {
		if strings.HasPrefix(k, prefix) && entry.rec.Outcome == ApprovalPending {
			entry.rec.Outcome = ApprovalDeny
			delete(b.pendingByID, entry.rec.ApprovalID)
			delete(b.pendingByKey, k)
			close(entry.done)
		}
	}
}

// RevokeSlot clears all session approvals and denies pending approvals for one
// specific slot.
func (b *UnknownDomainApprovalBroker) RevokeSlot(tenantID, workspaceID, slotID string) {
	prefix := tenantID + "\x00" + workspaceID + "\x00" + slotID + "\x00"
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.sessionAllowed {
		if strings.HasPrefix(k, prefix) {
			delete(b.sessionAllowed, k)
		}
	}
	for k, entry := range b.pendingByKey {
		if strings.HasPrefix(k, prefix) && entry.rec.Outcome == ApprovalPending {
			entry.rec.Outcome = ApprovalDeny
			delete(b.pendingByID, entry.rec.ApprovalID)
			delete(b.pendingByKey, k)
			close(entry.done)
		}
	}
}

// ListPending returns all currently suspended approvals owned by tenantID.
func (b *UnknownDomainApprovalBroker) ListPending(tenantID string) []PendingDomainApproval {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []PendingDomainApproval
	for _, entry := range b.pendingByID {
		if entry.rec.TenantID == tenantID && entry.rec.Outcome == ApprovalPending {
			out = append(out, entry.rec)
		}
	}
	slices.SortFunc(out, func(a, c PendingDomainApproval) int {
		return strings.Compare(a.ApprovalID, c.ApprovalID)
	})
	return out
}

// Decide resolves a pending approval owned by tenantID and wakes all suspended
// callers waiting on that destination.
func (b *UnknownDomainApprovalBroker) Decide(approvalID, tenantID string, outcome ApprovalOutcome, actorID string) (PendingDomainApproval, error) {
	if outcome != ApprovalAllowOnce && outcome != ApprovalAllowSession && outcome != ApprovalDeny {
		return PendingDomainApproval{}, fmt.Errorf("%w: invalid approval outcome %q", ErrInvalidPolicy, outcome)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	entry, ok := b.pendingByID[approvalID]
	if !ok || entry.rec.TenantID != tenantID || entry.rec.Outcome != ApprovalPending {
		return PendingDomainApproval{}, ErrApprovalNotFound
	}
	key := approvalKey(entry.rec.TenantID, entry.rec.WorkspaceID, entry.rec.SlotID, entry.rec.Host, entry.rec.Port)
	entry.rec.Outcome = outcome
	entry.rec.DecidedBy = strings.TrimSpace(actorID)
	if outcome == ApprovalAllowSession && len(b.sessionAllowed) < maxSessionAllows {
		b.sessionAllowed[key] = struct{}{}
	}
	delete(b.pendingByID, approvalID)
	delete(b.pendingByKey, key)
	close(entry.done)
	return entry.rec, nil
}

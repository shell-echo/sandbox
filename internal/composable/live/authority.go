// Package live implements the dedicated Local Live Connection Authority for
// Local Composable workspaces. It binds short-lived, single-use connection
// tickets and exclusive short-TTL ControlLeases (with monotonic fencing tokens)
// directly to a verified (tenant, workspace, workspace_generation, capability,
// slot, slot_generation) tuple, serving product-rfb.v1, product-terminal.v1,
// and optional WebRTC profiles compatible with SandboxViewer and <sandbox-viewer>.
//
// It is intentionally separate from internal/composable/gateway (the UDS Web
// IDE reverse proxy) so live RFB/terminal/WebRTC connections work safely without
// exposing raw container or host ports.
package live

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
)

const (
	ProtocolRFB         = "product-rfb.v1"
	ProtocolTerminal    = "product-terminal.v1"
	ProtocolBrowserLive = "product-browser-live.v1"
	ProtocolDesktop     = "product-desktop.v1"

	TicketSubprotocolPrefix = "product-ticket."

	defaultTicketTTL       = 60 * time.Second
	minTicketTTL           = 10 * time.Second
	maxTicketTTL           = 300 * time.Second
	defaultControlLeaseTTL = 30 * time.Second
	minControlLeaseTTL     = 5 * time.Second
	maxControlLeaseTTL     = 120 * time.Second

	defaultMaxStoredTickets = 4096
	defaultMaxConnsPerSlot  = 8
	defaultMaxTotalConns    = 64
	defaultRevokedRetention = 30 * time.Minute
)

var (
	ErrInvalidRequest      = errors.New("invalid live connection request")
	ErrUnauthorized        = errors.New("unauthorized live connection request")
	ErrForbidden           = errors.New("forbidden live connection action")
	ErrNotFound            = errors.New("live connection or control lease not found")
	ErrControlConflict     = errors.New("control lease is already held by another controller")
	ErrControlStale        = errors.New("control lease is expired, released, or superseded")
	ErrViewOnly            = errors.New("connection is in read-only view mode")
	ErrTicketInvalid       = errors.New("connection ticket is invalid")
	ErrTicketExpired       = errors.New("connection ticket has expired")
	ErrTicketConsumed      = errors.New("connection ticket has already been consumed")
	ErrTicketRevoked       = errors.New("connection ticket has been revoked")
	ErrCapacityExceeded    = errors.New("live connection capacity limit exceeded")
	ErrSlotUnavailable     = errors.New("target capability slot is unavailable or generation changed")
	ErrUnsupportedProtocol = errors.New("protocol profile is not supported on this host or slot")
)

// SlotBinding is the authoritative, live-verified runtime identity of a slot
// returned by SlotVerifier right before ticket consumption or mode elevation.
type SlotBinding struct {
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	Capability          composable.Capability
	SlotID              string
	ResourceKind        string
	SlotGeneration      uint64
	WorkingDir          string
	AdapterKind         composable.AdapterKind
	Display             string
	CDPPort             int
	RFBPort             int
	RFBSocket           string
	SupportsControl     bool
}

// SlotVerifier checks that the exact (tenant, workspace, workspace_generation,
// capability, slot_id, slot_generation) tuple is still Ready in Manager.
type SlotVerifier interface {
	VerifyLiveSlot(
		ctx context.Context,
		tenantID, workspaceID string,
		workspaceGen uint64,
		capID composable.Capability,
		slotID string,
		slotGen uint64,
	) (SlotBinding, error)
	TouchSlotActivity(tenantID, workspaceID string, capID composable.Capability)
}

// ControlLease represents an exclusive, short-TTL human/controller lease over
// a single physical composable slot generation, fenced by a strictly monotonic
// Fence token.
type ControlLease struct {
	LeaseID             string                `json:"control_lease_id"`
	TenantID            string                `json:"-"`
	WorkspaceID         string                `json:"workspace_id"`
	WorkspaceGeneration uint64                `json:"workspace_generation"`
	Capability          composable.Capability `json:"slot"`
	SlotID              string                `json:"-"`
	SlotGeneration      uint64                `json:"slot_generation"`
	HolderSubject       string                `json:"holder_subject"`
	Fence               uint64                `json:"control_fence"`
	AcquiredAt          time.Time             `json:"acquired_at"`
	ExpiresAt           time.Time             `json:"expires_at"`
}

// AcquireControlLeaseRequest acquires (or forcefully takes over) the exclusive
// ControlLease for a single physical slot generation.
type AcquireControlLeaseRequest struct {
	TenantID            string
	Subject             string
	WorkspaceID         string
	WorkspaceGeneration uint64
	Capability          composable.Capability
	SlotID              string
	SlotGeneration      uint64
	TTLSeconds          int
	Force               bool
}

// IssueConnectionRequest mints one short-lived, single-use live connection
// grant compatible with SandboxViewer and <sandbox-viewer>.
type IssueConnectionRequest struct {
	TenantID               string
	Subject                string
	WorkspaceID            string
	WorkspaceGeneration    uint64
	Capability             composable.Capability
	SlotID                 string
	ResourceKind           string
	SlotGeneration         uint64
	WorkingDir             string
	AdapterKind            composable.AdapterKind
	ProtocolProfile        string
	AccessMode             composable.AccessMode
	AllowControl           bool // explicit admission-layer authorization assertion required when AccessMode=="control"
	ExpiresInSeconds       int
	ControlLeaseID         string
	ControlLeaseTTLSeconds int
	Takeover               bool
}

// UpdateConnectionModeRequest dynamically switches an active RFB connection
// between read-only view and fenced control without disconnecting the stream.
type UpdateConnectionModeRequest struct {
	ConnectionID           string
	TenantID               string
	Subject                string
	AccessMode             composable.AccessMode
	AllowControl           bool // explicit admission-layer authorization assertion required when AccessMode=="control"
	ControlLeaseID         string
	ControlLeaseTTLSeconds int
	Takeover               bool
	ReleaseLease           bool
}

// ConnectionModeStatus reports the authoritative mode and lease binding of an
// active live connection after a dynamic mode transition.
type ConnectionModeStatus struct {
	ConnectionID          string                `json:"connection_id"`
	WorkspaceID           string                `json:"workspace_id"`
	WorkspaceGeneration   uint64                `json:"workspace_generation"`
	Capability            composable.Capability `json:"slot"`
	SlotGeneration        uint64                `json:"slot_generation"`
	ProtocolProfile       string                `json:"protocol_profile"`
	AccessMode            composable.AccessMode `json:"access_mode"`
	ControlLeaseID        string                `json:"control_lease_id,omitempty"`
	ControlFence          uint64                `json:"control_fence,omitempty"`
	ControlLeaseExpiresAt *time.Time            `json:"control_lease_expires_at,omitempty"`
}

// IssuedConnection is returned ONCE to the authenticated control-plane caller.
// Only the SHA-256 hash of ConnectionTicket is retained on the server.
type IssuedConnection struct {
	ConnectionID          string                `json:"connection_id"`
	WorkspaceID           string                `json:"workspace_id"`
	WorkspaceGeneration   uint64                `json:"workspace_generation"`
	Capability            composable.Capability `json:"slot"`
	SlotGeneration        uint64                `json:"slot_generation"`
	ProtocolProfile       string                `json:"protocol_profile"`
	AccessMode            composable.AccessMode `json:"access_mode"`
	GatewayURI            string                `json:"gateway_uri"`
	ConnectionTicket      string                `json:"connection_ticket"`
	ExpiresAt             time.Time             `json:"expires_at"`
	ControlLeaseID        string                `json:"control_lease_id,omitempty"`
	ControlFence          uint64                `json:"control_fence,omitempty"`
	ControlLeaseExpiresAt *time.Time            `json:"control_lease_expires_at,omitempty"`
}

// ConsumedConnection is the verified server-side binding produced by atomic
// single-use ticket consumption.
type ConsumedConnection struct {
	ConnectionID   string
	TenantID       string
	Subject        string
	Protocol       string
	AccessMode     composable.AccessMode
	ControlLeaseID string
	ControlFence   uint64
	Binding        SlotBinding
	ExpiresAt      time.Time
}

// ActiveConnHooks binds protocol-specific teardown and synchronous control-loss
// cleanup callbacks to an active live connection.
type ActiveConnHooks struct {
	// Revoke hard-closes the active connection (e.g. WS 1008) upon explicit
	// connection/slot revocation or non-seamless control loss.
	Revoke func(reason string)
	// OnControlLost is called synchronously while the slot's input gate mutex is
	// held — strictly BEFORE any new takeover ControlLease is published — so RFB
	// connections can release held keys/buttons and transition to view-only
	// without disconnecting the video stream. MUST NOT call Authority methods.
	OnControlLost func(reason string)
	// SupportsSeamlessControl marks protocols (product-rfb.v1) that downgrade to
	// view-only instead of disconnecting when a ControlLease expires, is
	// released, or is superseded.
	SupportsSeamlessControl bool
}

type slotKey struct {
	slotID  string
	slotGen uint64
}

type workspaceSlotKey struct {
	workspaceID string
	slotID      string
	slotGen     uint64
}

// ControlScope uniquely identifies a tenant's workspace generation and physical
// slot generation for ControlLease fencing and Authority state partitioning.
type ControlScope struct {
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	Capability          composable.Capability
	SlotID              string
	SlotGeneration      uint64
}

func (s ControlScope) valid() bool {
	return s.TenantID != "" && s.WorkspaceID != "" && s.WorkspaceGeneration != 0 &&
		s.SlotID != "" && s.SlotGeneration != 0 && s.Capability.Validate() == nil
}

func (s ControlScope) matchesLease(l ControlLease) bool {
	return s.TenantID == l.TenantID &&
		s.WorkspaceID == l.WorkspaceID &&
		s.WorkspaceGeneration == l.WorkspaceGeneration &&
		s.Capability == l.Capability &&
		s.SlotID == l.SlotID &&
		s.SlotGeneration == l.SlotGeneration
}

func scopeFromBinding(b SlotBinding) ControlScope {
	return ControlScope{
		TenantID:            b.TenantID,
		WorkspaceID:         b.WorkspaceID,
		WorkspaceGeneration: b.WorkspaceGeneration,
		Capability:          b.Capability,
		SlotID:              b.SlotID,
		SlotGeneration:      b.SlotGeneration,
	}
}

func scopeFromLease(l ControlLease) ControlScope {
	return ControlScope{
		TenantID:            l.TenantID,
		WorkspaceID:         l.WorkspaceID,
		WorkspaceGeneration: l.WorkspaceGeneration,
		Capability:          l.Capability,
		SlotID:              l.SlotID,
		SlotGeneration:      l.SlotGeneration,
	}
}

type slotInputGate struct {
	mu sync.Mutex
}

type storedLease struct {
	lease    ControlLease
	released bool
}

type storedTicket struct {
	connectionID        string
	tokenHash           [32]byte
	tenantID            string
	subject             string
	workspaceID         string
	workspaceGeneration uint64
	capability          composable.Capability
	slotID              string
	resourceKind        string
	slotGeneration      uint64
	workingDir          string
	adapterKind         composable.AdapterKind
	protocolProfile     string
	accessMode          composable.AccessMode
	controlLeaseID      string
	controlFence        uint64
	issuedAt            time.Time
	expiresAt           time.Time
	consumed            bool
	revoked             bool
}

type activeConn struct {
	connectionID            string
	tenantID                string
	subject                 string
	protocolProfile         string
	scope                   ControlScope
	accessMode              composable.AccessMode
	controlLeaseID          string
	controlFence            uint64
	revokeFn                func(reason string)
	onControlLost           func(reason string)
	supportsSeamlessControl bool
}

// AuthorityConfig configures the Local Live Connection Authority.
type AuthorityConfig struct {
	Host             string
	Port             int
	TicketTTL        time.Duration
	ControlLeaseTTL  time.Duration
	MaxConnsPerSlot  int
	MaxTotalConns    int
	MaxStoredTickets int
	Verifier         SlotVerifier
	Clock            func() time.Time
}

// Authority manages exclusive ControlLeases, single-use hashed connection
// tickets, active live stream tracking, ordered stuck-input release on control
// handover, and immediate revocation.
//
// Lock discipline: whenever both a slot's inputGate.mu and Authority.mu are
// needed, inputGate.mu MUST ALWAYS be acquired BEFORE Authority.mu.
type Authority struct {
	host             string
	port             int
	ticketTTL        time.Duration
	controlLeaseTTL  time.Duration
	maxConnsPerSlot  int
	maxTotalConns    int
	maxStoredTickets int
	verifier         SlotVerifier
	clock            func() time.Time

	mu                    sync.Mutex
	nextFence             map[ControlScope]uint64
	activeLeases          map[ControlScope]*storedLease
	leasesByID            map[string]*storedLease
	ticketsByID           map[string]*storedTicket
	ticketsByHash         map[[32]byte]*storedTicket
	activeConns           map[string]*activeConn
	connsByScope          map[ControlScope]map[string]*activeConn
	revokedScopes         map[ControlScope]time.Time
	revokedWorkspaceSlots map[workspaceSlotKey]time.Time
	revokedSlots          map[slotKey]time.Time
	inputGates            map[ControlScope]*slotInputGate
	onSlotRevokeCB        []func(slotID string, slotGen uint64)
}

// NewAuthority creates a validated Local Live Connection Authority.
func NewAuthority(cfg AuthorityConfig) (*Authority, error) {
	if strings.TrimSpace(cfg.Host) == "" || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("%w: live host and valid port are required", ErrInvalidRequest)
	}
	if cfg.Verifier == nil {
		return nil, fmt.Errorf("%w: slot verifier is required", ErrInvalidRequest)
	}
	ticketTTL := cfg.TicketTTL
	if ticketTTL <= 0 {
		ticketTTL = defaultTicketTTL
	}
	leaseTTL := cfg.ControlLeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultControlLeaseTTL
	}
	maxPerSlot := cfg.MaxConnsPerSlot
	if maxPerSlot <= 0 {
		maxPerSlot = defaultMaxConnsPerSlot
	}
	maxTotal := cfg.MaxTotalConns
	if maxTotal <= 0 {
		maxTotal = defaultMaxTotalConns
	}
	if maxTotal < maxPerSlot {
		maxTotal = maxPerSlot
	}
	maxTickets := cfg.MaxStoredTickets
	if maxTickets <= 0 {
		maxTickets = defaultMaxStoredTickets
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Authority{
		host:                  cfg.Host,
		port:                  cfg.Port,
		ticketTTL:             ticketTTL,
		controlLeaseTTL:       leaseTTL,
		maxConnsPerSlot:       maxPerSlot,
		maxTotalConns:         maxTotal,
		maxStoredTickets:      maxTickets,
		verifier:              cfg.Verifier,
		clock:                 clk,
		nextFence:             make(map[ControlScope]uint64),
		activeLeases:          make(map[ControlScope]*storedLease),
		leasesByID:            make(map[string]*storedLease),
		ticketsByID:           make(map[string]*storedTicket),
		ticketsByHash:         make(map[[32]byte]*storedTicket),
		activeConns:           make(map[string]*activeConn),
		connsByScope:          make(map[ControlScope]map[string]*activeConn),
		revokedScopes:         make(map[ControlScope]time.Time),
		revokedWorkspaceSlots: make(map[workspaceSlotKey]time.Time),
		revokedSlots:          make(map[slotKey]time.Time),
		inputGates:            make(map[ControlScope]*slotInputGate),
	}, nil
}

// SetListenPort updates the effective port used when constructing gateway_uri
// (useful when binding to ephemeral port 0 in tests).
func (a *Authority) SetListenPort(port int) {
	if port <= 0 || port > 65535 {
		return
	}
	a.mu.Lock()
	a.port = port
	a.mu.Unlock()
}

// OnSlotRevoke registers an internal listener (such as the PTY hub) invoked
// whenever a slot is revoked.
func (a *Authority) OnSlotRevoke(fn func(slotID string, slotGen uint64)) {
	if fn == nil {
		return
	}
	a.mu.Lock()
	a.onSlotRevokeCB = append(a.onSlotRevokeCB, fn)
	a.mu.Unlock()
}

func (a *Authority) gatewayURIForProtocolLocked(protocol string) (string, error) {
	hostPort := net.JoinHostPort(a.host, strconv.Itoa(a.port))
	switch protocol {
	case ProtocolRFB:
		return "ws://" + hostPort + "/live/rfb", nil
	case ProtocolTerminal:
		return "ws://" + hostPort + "/live/terminal", nil
	case ProtocolBrowserLive:
		return "http://" + hostPort + "/live/browser", nil
	case ProtocolDesktop:
		return "http://" + hostPort + "/live/desktop", nil
	default:
		return "", fmt.Errorf("%w: unsupported protocol_profile %q", ErrUnsupportedProtocol, protocol)
	}
}

func (a *Authority) resolveLeaseTTL(reqSeconds int) (time.Duration, error) {
	if reqSeconds == 0 {
		return a.controlLeaseTTL, nil
	}
	d := time.Duration(reqSeconds) * time.Second
	if d < minControlLeaseTTL || d > maxControlLeaseTTL {
		return 0, fmt.Errorf("%w: control_lease_ttl_seconds must be between %d and %d", ErrInvalidRequest, int(minControlLeaseTTL/time.Second), int(maxControlLeaseTTL/time.Second))
	}
	return d, nil
}

func (a *Authority) resolveTicketTTL(reqSeconds int) (time.Duration, error) {
	if reqSeconds == 0 {
		return a.ticketTTL, nil
	}
	d := time.Duration(reqSeconds) * time.Second
	if d < minTicketTTL || d > maxTicketTTL {
		return 0, fmt.Errorf("%w: expires_in_seconds must be between %d and %d", ErrInvalidRequest, int(minTicketTTL/time.Second), int(maxTicketTTL/time.Second))
	}
	return d, nil
}

func (a *Authority) getInputGate(scope ControlScope) *slotInputGate {
	a.mu.Lock()
	g := a.getInputGateLocked(scope)
	a.mu.Unlock()
	return g
}

func (a *Authority) getInputGateLocked(scope ControlScope) *slotInputGate {
	g := a.inputGates[scope]
	if g == nil {
		g = &slotInputGate{}
		a.inputGates[scope] = g
	}
	return g
}

func (a *Authority) isScopeRevokedLocked(scope ControlScope) bool {
	if _, ok := a.revokedScopes[scope]; ok {
		return true
	}
	if _, ok := a.revokedWorkspaceSlots[workspaceSlotKey{workspaceID: scope.WorkspaceID, slotID: scope.SlotID, slotGen: scope.SlotGeneration}]; ok {
		return true
	}
	if _, ok := a.revokedSlots[slotKey{slotID: scope.SlotID, slotGen: scope.SlotGeneration}]; ok {
		return true
	}
	return false
}

// AcquireControlLease acquires an exclusive short-TTL ControlLease for one
// physical slot generation. If held by another subject, fails with
// ErrControlConflict unless Force=true (takeover), which synchronously flushes
// the prior controller's held keys/buttons under the slot's input gate BEFORE
// publishing the incremented monotonic ControlFence.
func (a *Authority) AcquireControlLease(req AcquireControlLeaseRequest) (ControlLease, error) {
	scope := ControlScope{
		TenantID:            req.TenantID,
		WorkspaceID:         req.WorkspaceID,
		WorkspaceGeneration: req.WorkspaceGeneration,
		Capability:          req.Capability,
		SlotID:              req.SlotID,
		SlotGeneration:      req.SlotGeneration,
	}
	if !scope.valid() || req.Subject == "" {
		return ControlLease{}, ErrInvalidRequest
	}
	ttl, err := a.resolveLeaseTTL(req.TTLSeconds)
	if err != nil {
		return ControlLease{}, err
	}

	gate := a.getInputGate(scope)
	gate.mu.Lock()
	lease, toRevoke, err := a.acquireControlLeaseUnderGate(scope, req.Subject, ttl, req.Force)
	gate.mu.Unlock()

	invokeRevokeCallbacks(toRevoke, "control lease superseded")
	return lease, err
}

// acquireControlLeaseUnderGate MUST be called with gate.mu already held and
// a.mu unlocked. It guarantees that any displaced controller's OnControlLost
// flush executes synchronously under gate.mu BEFORE the new ControlLease and
// ControlFence are published.
func (a *Authority) acquireControlLeaseUnderGate(
	scope ControlScope,
	subject string,
	ttl time.Duration,
	force bool,
) (ControlLease, []func(string), error) {
	a.mu.Lock()
	now := a.clock().UTC()
	if a.isScopeRevokedLocked(scope) {
		a.mu.Unlock()
		return ControlLease{}, nil, ErrSlotUnavailable
	}

	var (
		toRevoke         []func(string)
		controlLostHooks []func(string)
	)
	if cur, ok := a.activeLeases[scope]; ok {
		active := !cur.released && now.Before(cur.lease.ExpiresAt)
		sameBinding := scope.matchesLease(cur.lease)
		if active && sameBinding {
			if cur.lease.HolderSubject != subject {
				if !force {
					a.mu.Unlock()
					return ControlLease{}, nil, ErrControlConflict
				}
				cur.released = true
				delete(a.activeLeases, scope)
				toRevoke, controlLostHooks = a.displaceControlConnsLocked(scope, cur.lease.LeaseID)
				a.revokeControlTicketsLocked(scope, cur.lease.LeaseID)
			} else if !force {
				// Idempotent same-holder refresh without rotating lease ID.
				cur.lease.ExpiresAt = now.Add(ttl)
				lease := cur.lease
				a.mu.Unlock()
				return lease, nil, nil
			} else {
				// Same-holder forced rotation increments fence and displaces prior control bindings.
				cur.released = true
				delete(a.activeLeases, scope)
				toRevoke, controlLostHooks = a.displaceControlConnsLocked(scope, cur.lease.LeaseID)
				a.revokeControlTicketsLocked(scope, cur.lease.LeaseID)
			}
		} else {
			cur.released = true
			delete(a.activeLeases, scope)
			toRevoke, controlLostHooks = a.displaceControlConnsLocked(scope, cur.lease.LeaseID)
			a.revokeControlTicketsLocked(scope, cur.lease.LeaseID)
		}
	}
	a.mu.Unlock()

	// Synchronously flush any displaced seamless RFB controller's held keys and
	// mouse buttons while gate.mu is held, strictly BEFORE publishing the new
	// ControlLease/ControlFence so old key-up frames always precede new key-down.
	invokeRevokeCallbacks(controlLostHooks, "control lease superseded")

	leaseID, err := randomID("ctl")
	if err != nil {
		return ControlLease{}, toRevoke, err
	}

	a.mu.Lock()
	if a.isScopeRevokedLocked(scope) {
		a.mu.Unlock()
		return ControlLease{}, toRevoke, ErrSlotUnavailable
	}
	now = a.clock().UTC()
	a.nextFence[scope]++
	fence := a.nextFence[scope]
	rec := &storedLease{
		lease: ControlLease{
			LeaseID:             leaseID,
			TenantID:            scope.TenantID,
			WorkspaceID:         scope.WorkspaceID,
			WorkspaceGeneration: scope.WorkspaceGeneration,
			Capability:          scope.Capability,
			SlotID:              scope.SlotID,
			SlotGeneration:      scope.SlotGeneration,
			HolderSubject:       subject,
			Fence:               fence,
			AcquiredAt:          now,
			ExpiresAt:           now.Add(ttl),
		},
	}
	a.activeLeases[scope] = rec
	a.leasesByID[leaseID] = rec
	a.gcLocked(now)
	lease := rec.lease
	a.mu.Unlock()
	return lease, toRevoke, nil
}

// RenewControlLease extends an active, unexpired ControlLease held by
// (tenantID, subject). Stale, expired, released, or cross-tenant leases fail.
func (a *Authority) RenewControlLease(leaseID, tenantID, subject string, ttlSeconds int) (ControlLease, error) {
	if leaseID == "" || tenantID == "" || subject == "" {
		return ControlLease{}, ErrInvalidRequest
	}
	ttl, err := a.resolveLeaseTTL(ttlSeconds)
	if err != nil {
		return ControlLease{}, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock().UTC()
	rec, ok := a.leasesByID[leaseID]
	if !ok || rec.lease.TenantID != tenantID {
		return ControlLease{}, ErrNotFound
	}
	if rec.lease.HolderSubject != subject {
		return ControlLease{}, ErrForbidden
	}
	scope := scopeFromLease(rec.lease)
	if a.isScopeRevokedLocked(scope) {
		return ControlLease{}, ErrSlotUnavailable
	}
	cur := a.activeLeases[scope]
	if rec.released || cur != rec || !now.Before(rec.lease.ExpiresAt) {
		return ControlLease{}, ErrControlStale
	}
	rec.lease.ExpiresAt = now.Add(ttl)
	return rec.lease, nil
}

// ReleaseControlLease releases an active ControlLease, synchronously flushes
// held keys/buttons on seamless RFB control connections (downgrading them to
// view-only without disconnect), and severs non-seamless control connections.
func (a *Authority) ReleaseControlLease(leaseID, tenantID, subject string) error {
	if leaseID == "" || tenantID == "" || subject == "" {
		return ErrInvalidRequest
	}
	a.mu.Lock()
	rec, ok := a.leasesByID[leaseID]
	if !ok || rec.lease.TenantID != tenantID {
		a.mu.Unlock()
		return ErrNotFound
	}
	if rec.lease.HolderSubject != subject {
		a.mu.Unlock()
		return ErrForbidden
	}
	scope := scopeFromLease(rec.lease)
	gate := a.getInputGateLocked(scope)
	a.mu.Unlock()

	gate.mu.Lock()
	a.mu.Lock()
	rec, ok = a.leasesByID[leaseID]
	if !ok || rec.lease.TenantID != tenantID {
		a.mu.Unlock()
		gate.mu.Unlock()
		return ErrNotFound
	}
	if rec.lease.HolderSubject != subject {
		a.mu.Unlock()
		gate.mu.Unlock()
		return ErrForbidden
	}
	rec.released = true
	if a.activeLeases[scope] == rec {
		delete(a.activeLeases, scope)
	}
	a.revokeControlTicketsLocked(scope, leaseID)
	toRevoke, controlLostHooks := a.displaceControlConnsLocked(scope, leaseID)
	a.mu.Unlock()

	invokeRevokeCallbacks(controlLostHooks, "control lease released")
	gate.mu.Unlock()

	invokeRevokeCallbacks(toRevoke, "control lease released")
	return nil
}

// VerifyControlActive checks whether (leaseID, fence) is currently the active,
// unexpired exclusive ControlLease for the exact full workspace+slot scope.
func (a *Authority) VerifyControlActive(scope ControlScope, leaseID string, fence uint64) bool {
	if !scope.valid() || leaseID == "" || fence == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verifyControlActiveLocked(scope, leaseID, fence, a.clock().UTC())
}

func (a *Authority) verifyControlActiveLocked(scope ControlScope, leaseID string, fence uint64, now time.Time) bool {
	if a.isScopeRevokedLocked(scope) {
		return false
	}
	cur, ok := a.activeLeases[scope]
	if !ok || cur.released {
		return false
	}
	if cur.lease.LeaseID != leaseID || cur.lease.Fence != fence || !scope.matchesLease(cur.lease) {
		return false
	}
	return now.Before(cur.lease.ExpiresAt)
}

// ExecuteFencedControl serializes a live control input operation under the
// slot's input gate and verifies ControlLease validity synchronously inside
// that gate, eliminating TOCTOU races between lease takeover/expiry/release
// and PTY/desktop input dispatch.
func (a *Authority) ExecuteFencedControl(scope ControlScope, leaseID string, fence uint64, fn func() error) error {
	if fn == nil || !scope.valid() {
		return ErrInvalidRequest
	}
	gate := a.getInputGate(scope)
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if !a.VerifyControlActive(scope, leaseID, fence) {
		return ErrControlStale
	}
	return fn()
}

// ExecuteFencedConnectionControl serializes one control input operation for an
// active dynamically switchable connection (such as product-rfb.v1) under the
// slot's input gate. If the connection is in view mode it returns ErrViewOnly;
// if its bound ControlLease expired or was superseded it atomically downgrades
// the connection to view mode, flushes held keys/buttons under the gate, and
// returns ErrControlStale so the caller drops input without disconnecting.
func (a *Authority) ExecuteFencedConnectionControl(connID string, scope ControlScope, fn func() error) error {
	if fn == nil || connID == "" || !scope.valid() {
		return ErrInvalidRequest
	}
	gate := a.getInputGate(scope)
	gate.mu.Lock()
	defer gate.mu.Unlock()

	a.mu.Lock()
	conn, ok := a.activeConns[connID]
	if !ok || conn.scope != scope {
		a.mu.Unlock()
		return ErrTicketRevoked
	}
	if rec, exists := a.ticketsByID[connID]; !exists || rec.revoked {
		a.mu.Unlock()
		return ErrTicketRevoked
	}
	if conn.accessMode != composable.AccessModeControl {
		a.mu.Unlock()
		return ErrViewOnly
	}
	if !a.verifyControlActiveLocked(scope, conn.controlLeaseID, conn.controlFence, a.clock().UTC()) {
		var flushFn func(string)
		if conn.supportsSeamlessControl {
			conn.accessMode = composable.AccessModeView
			conn.controlLeaseID = ""
			conn.controlFence = 0
			flushFn = conn.onControlLost
		}
		a.mu.Unlock()
		if flushFn != nil {
			flushFn("control lease expired or superseded")
		}
		return ErrControlStale
	}
	a.mu.Unlock()

	return fn()
}

// CheckAndDowngradeExpiredControl checks whether a seamless connection's
// ControlLease has expired or been superseded; if so, it atomically downgrades
// the connection to view mode and flushes held keys/buttons under the slot's
// input gate. Returns true when a downgrade occurred.
func (a *Authority) CheckAndDowngradeExpiredControl(connID string, scope ControlScope) bool {
	if connID == "" || !scope.valid() {
		return false
	}
	gate := a.getInputGate(scope)
	gate.mu.Lock()
	defer gate.mu.Unlock()

	a.mu.Lock()
	conn, ok := a.activeConns[connID]
	if !ok || conn.scope != scope || !conn.supportsSeamlessControl || conn.accessMode != composable.AccessModeControl {
		a.mu.Unlock()
		return false
	}
	if a.verifyControlActiveLocked(scope, conn.controlLeaseID, conn.controlFence, a.clock().UTC()) {
		a.mu.Unlock()
		return false
	}
	conn.accessMode = composable.AccessModeView
	conn.controlLeaseID = ""
	conn.controlFence = 0
	flushFn := conn.onControlLost
	a.mu.Unlock()

	if flushFn != nil {
		flushFn("control lease expired or superseded")
	}
	return true
}

// FlushConnectionControlOnDisconnect flushes any held keys/buttons under the
// slot's input gate when a seamless RFB connection disconnects cleanly or
// abruptly so Xvnc never retains stuck modifier keys or mouse buttons.
func (a *Authority) FlushConnectionControlOnDisconnect(connID string, scope ControlScope) {
	if connID == "" || !scope.valid() {
		return
	}
	gate := a.getInputGate(scope)
	gate.mu.Lock()
	defer gate.mu.Unlock()

	a.mu.Lock()
	conn, ok := a.activeConns[connID]
	if !ok || conn.scope != scope {
		a.mu.Unlock()
		return
	}
	flushFn := conn.onControlLost
	conn.accessMode = composable.AccessModeView
	conn.controlLeaseID = ""
	conn.controlFence = 0
	a.mu.Unlock()

	if flushFn != nil {
		flushFn("client disconnected")
	}
}

// ConnectionAccessMode returns the current server-side access mode of an active
// live connection.
func (a *Authority) ConnectionAccessMode(connID string) (composable.AccessMode, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	conn, ok := a.activeConns[connID]
	if !ok {
		return "", false
	}
	return conn.accessMode, true
}

// UpdateConnectionMode dynamically switches an active product-rfb.v1 connection
// between view and control without closing the WebSocket or blacking out video.
func (a *Authority) UpdateConnectionMode(ctx context.Context, req UpdateConnectionModeRequest) (ConnectionModeStatus, error) {
	if req.ConnectionID == "" || req.TenantID == "" || req.Subject == "" || !req.AccessMode.IsValid() {
		return ConnectionModeStatus{}, ErrInvalidRequest
	}
	if req.AccessMode == composable.AccessModeControl && !req.AllowControl {
		return ConnectionModeStatus{}, ErrForbidden
	}
	if req.AccessMode == composable.AccessModeView && req.ControlLeaseID != "" {
		return ConnectionModeStatus{}, fmt.Errorf("%w: control_lease_id is not permitted for access_mode=view", ErrInvalidRequest)
	}

	var leaseTTL time.Duration
	if req.AccessMode == composable.AccessModeControl && req.ControlLeaseID == "" {
		var err error
		leaseTTL, err = a.resolveLeaseTTL(req.ControlLeaseTTLSeconds)
		if err != nil {
			return ConnectionModeStatus{}, err
		}
	}

	a.mu.Lock()
	rec, recOK := a.ticketsByID[req.ConnectionID]
	if !recOK || rec.tenantID != req.TenantID {
		a.mu.Unlock()
		return ConnectionModeStatus{}, ErrNotFound
	}
	if rec.subject != req.Subject {
		a.mu.Unlock()
		return ConnectionModeStatus{}, ErrForbidden
	}
	if rec.revoked {
		a.mu.Unlock()
		return ConnectionModeStatus{}, ErrTicketRevoked
	}
	conn, active := a.activeConns[req.ConnectionID]
	if !active {
		a.mu.Unlock()
		return ConnectionModeStatus{}, ErrNotFound
	}
	if !conn.supportsSeamlessControl || conn.protocolProfile != ProtocolRFB {
		a.mu.Unlock()
		return ConnectionModeStatus{}, fmt.Errorf("%w: protocol %q does not support dynamic mode switching", ErrUnsupportedProtocol, conn.protocolProfile)
	}
	scope := conn.scope
	gate := a.getInputGateLocked(scope)
	a.mu.Unlock()

	// Re-verify live slot state & exact identity before granting control.
	if req.AccessMode == composable.AccessModeControl {
		binding, err := a.verifier.VerifyLiveSlot(
			ctx,
			scope.TenantID,
			scope.WorkspaceID,
			scope.WorkspaceGeneration,
			scope.Capability,
			scope.SlotID,
			scope.SlotGeneration,
		)
		if err != nil || scopeFromBinding(binding) != scope {
			return ConnectionModeStatus{}, ErrSlotUnavailable
		}
		if !binding.SupportsControl {
			return ConnectionModeStatus{}, ErrForbidden
		}
	}

	gate.mu.Lock()

	var (
		toRevoke []func(string)
		status   ConnectionModeStatus
	)

	if req.AccessMode == composable.AccessModeView {
		a.mu.Lock()
		conn, active := a.activeConns[req.ConnectionID]
		rec, recOK := a.ticketsByID[req.ConnectionID]
		if !active || !recOK || rec.revoked {
			a.mu.Unlock()
			gate.mu.Unlock()
			return ConnectionModeStatus{}, ErrNotFound
		}
		prevLeaseID := conn.controlLeaseID
		conn.accessMode = composable.AccessModeView
		conn.controlLeaseID = ""
		conn.controlFence = 0
		flushFn := conn.onControlLost
		var extraHooks []func(string)
		if req.ReleaseLease && prevLeaseID != "" {
			if lRec, ok := a.leasesByID[prevLeaseID]; ok && lRec.lease.TenantID == req.TenantID && lRec.lease.HolderSubject == req.Subject {
				lRec.released = true
				if a.activeLeases[scope] == lRec {
					delete(a.activeLeases, scope)
				}
				a.revokeControlTicketsLocked(scope, prevLeaseID)
				toRevoke, extraHooks = a.displaceControlConnsLocked(scope, prevLeaseID)
			}
		}
		status = ConnectionModeStatus{
			ConnectionID:        conn.connectionID,
			WorkspaceID:         scope.WorkspaceID,
			WorkspaceGeneration: scope.WorkspaceGeneration,
			Capability:          scope.Capability,
			SlotGeneration:      scope.SlotGeneration,
			ProtocolProfile:     conn.protocolProfile,
			AccessMode:          composable.AccessModeView,
		}
		a.mu.Unlock()

		if flushFn != nil {
			flushFn("downgraded to view mode")
		}
		invokeRevokeCallbacks(extraHooks, "control lease released")
		gate.mu.Unlock()
		invokeRevokeCallbacks(toRevoke, "control lease released")
		return status, nil
	}

	// Switching view -> control (or refreshing control binding).
	var (
		leaseID  string
		fence    uint64
		leaseExp time.Time
	)
	if req.ControlLeaseID != "" {
		a.mu.Lock()
		lRec, exists := a.leasesByID[req.ControlLeaseID]
		if !exists || lRec.lease.TenantID != req.TenantID {
			a.mu.Unlock()
			gate.mu.Unlock()
			return ConnectionModeStatus{}, ErrNotFound
		}
		if lRec.lease.HolderSubject != req.Subject {
			a.mu.Unlock()
			gate.mu.Unlock()
			return ConnectionModeStatus{}, ErrForbidden
		}
		cur := a.activeLeases[scope]
		if lRec.released || cur != lRec || !scope.matchesLease(lRec.lease) || !a.clock().UTC().Before(lRec.lease.ExpiresAt) {
			a.mu.Unlock()
			gate.mu.Unlock()
			return ConnectionModeStatus{}, ErrControlStale
		}
		leaseID = lRec.lease.LeaseID
		fence = lRec.lease.Fence
		leaseExp = lRec.lease.ExpiresAt
		a.mu.Unlock()
	} else {
		lease, revokers, err := a.acquireControlLeaseUnderGate(scope, req.Subject, leaseTTL, req.Takeover)
		if err != nil {
			gate.mu.Unlock()
			invokeRevokeCallbacks(revokers, "control lease superseded")
			return ConnectionModeStatus{}, err
		}
		leaseID = lease.LeaseID
		fence = lease.Fence
		leaseExp = lease.ExpiresAt
		toRevoke = revokers
	}

	a.mu.Lock()
	conn, active = a.activeConns[req.ConnectionID]
	rec, recOK = a.ticketsByID[req.ConnectionID]
	if !active || !recOK || rec.revoked || a.isScopeRevokedLocked(scope) {
		a.mu.Unlock()
		gate.mu.Unlock()
		invokeRevokeCallbacks(toRevoke, "control lease superseded")
		return ConnectionModeStatus{}, ErrSlotUnavailable
	}
	if !a.verifyControlActiveLocked(scope, leaseID, fence, a.clock().UTC()) {
		a.mu.Unlock()
		gate.mu.Unlock()
		invokeRevokeCallbacks(toRevoke, "control lease superseded")
		return ConnectionModeStatus{}, ErrControlStale
	}
	conn.accessMode = composable.AccessModeControl
	conn.controlLeaseID = leaseID
	conn.controlFence = fence
	expCopy := leaseExp
	status = ConnectionModeStatus{
		ConnectionID:          conn.connectionID,
		WorkspaceID:           scope.WorkspaceID,
		WorkspaceGeneration:   scope.WorkspaceGeneration,
		Capability:            scope.Capability,
		SlotGeneration:        scope.SlotGeneration,
		ProtocolProfile:       conn.protocolProfile,
		AccessMode:            composable.AccessModeControl,
		ControlLeaseID:        leaseID,
		ControlFence:          fence,
		ControlLeaseExpiresAt: &expCopy,
	}
	a.mu.Unlock()
	gate.mu.Unlock()

	invokeRevokeCallbacks(toRevoke, "control lease superseded")
	return status, nil
}

// IssueConnection validates inputs, enforces explicit control authorization,
// optionally acquires or binds an exclusive ControlLease when
// AccessMode=="control", and mints a short-lived single-use ticket bound to
// the exact 6-tuple slot generation scope.
func (a *Authority) IssueConnection(req IssueConnectionRequest) (IssuedConnection, error) {
	scope := ControlScope{
		TenantID:            req.TenantID,
		WorkspaceID:         req.WorkspaceID,
		WorkspaceGeneration: req.WorkspaceGeneration,
		Capability:          req.Capability,
		SlotID:              req.SlotID,
		SlotGeneration:      req.SlotGeneration,
	}
	if !scope.valid() || req.Subject == "" || !req.AccessMode.IsValid() {
		return IssuedConnection{}, ErrInvalidRequest
	}
	if req.AccessMode == composable.AccessModeControl && !req.AllowControl {
		return IssuedConnection{}, ErrForbidden
	}
	if req.AccessMode != composable.AccessModeControl && req.ControlLeaseID != "" {
		return IssuedConnection{}, fmt.Errorf("%w: control_lease_id is not permitted for access_mode=view", ErrInvalidRequest)
	}
	ticketTTL, err := a.resolveTicketTTL(req.ExpiresInSeconds)
	if err != nil {
		return IssuedConnection{}, err
	}

	var leaseTTL time.Duration
	if req.AccessMode == composable.AccessModeControl && req.ControlLeaseID == "" {
		leaseTTL, err = a.resolveLeaseTTL(req.ControlLeaseTTLSeconds)
		if err != nil {
			return IssuedConnection{}, err
		}
	}

	rawTicket, err := randomSecretToken()
	if err != nil {
		return IssuedConnection{}, err
	}
	connID, err := randomID("conn")
	if err != nil {
		return IssuedConnection{}, err
	}
	tokenHash := sha256.Sum256([]byte(rawTicket))

	// If acquiring/taking over a ControlLease, serialize under gate.mu BEFORE
	// locking a.mu to preserve the strict gate.mu -> a.mu lock hierarchy and
	// ensure old held keys/buttons flush before the new lease is published.
	var (
		gate     *slotInputGate
		toRevoke []func(string)
	)
	if req.AccessMode == composable.AccessModeControl && req.ControlLeaseID == "" {
		gate = a.getInputGate(scope)
		gate.mu.Lock()
	}

	a.mu.Lock()
	now := a.clock().UTC()
	a.gcLocked(now)
	if len(a.ticketsByID) >= a.maxStoredTickets {
		a.mu.Unlock()
		if gate != nil {
			gate.mu.Unlock()
		}
		return IssuedConnection{}, ErrCapacityExceeded
	}
	if a.isScopeRevokedLocked(scope) {
		a.mu.Unlock()
		if gate != nil {
			gate.mu.Unlock()
		}
		return IssuedConnection{}, ErrSlotUnavailable
	}
	gatewayURI, err := a.gatewayURIForProtocolLocked(req.ProtocolProfile)
	if err != nil {
		a.mu.Unlock()
		if gate != nil {
			gate.mu.Unlock()
		}
		return IssuedConnection{}, err
	}

	var (
		controlLeaseID  string
		controlFence    uint64
		controlLeaseExp *time.Time
	)
	if req.AccessMode == composable.AccessModeControl {
		if req.ControlLeaseID != "" {
			rec, exists := a.leasesByID[req.ControlLeaseID]
			if !exists || rec.lease.TenantID != req.TenantID {
				a.mu.Unlock()
				return IssuedConnection{}, ErrNotFound
			}
			if rec.lease.HolderSubject != req.Subject {
				a.mu.Unlock()
				return IssuedConnection{}, ErrForbidden
			}
			cur := a.activeLeases[scope]
			if rec.released || cur != rec || !scope.matchesLease(rec.lease) || !now.Before(rec.lease.ExpiresAt) {
				a.mu.Unlock()
				return IssuedConnection{}, ErrControlStale
			}
			controlLeaseID = rec.lease.LeaseID
			controlFence = rec.lease.Fence
			expCopy := rec.lease.ExpiresAt
			controlLeaseExp = &expCopy
		} else {
			a.mu.Unlock()
			lease, revokers, lErr := a.acquireControlLeaseUnderGate(scope, req.Subject, leaseTTL, req.Takeover)
			if lErr != nil {
				gate.mu.Unlock()
				invokeRevokeCallbacks(revokers, "control lease superseded")
				return IssuedConnection{}, lErr
			}
			controlLeaseID = lease.LeaseID
			controlFence = lease.Fence
			expCopy := lease.ExpiresAt
			controlLeaseExp = &expCopy
			toRevoke = revokers

			a.mu.Lock()
			now = a.clock().UTC()
			if a.isScopeRevokedLocked(scope) || !a.verifyControlActiveLocked(scope, controlLeaseID, controlFence, now) {
				a.mu.Unlock()
				gate.mu.Unlock()
				invokeRevokeCallbacks(toRevoke, "control lease superseded")
				return IssuedConnection{}, ErrSlotUnavailable
			}
		}
	}

	expiresAt := now.Add(ticketTTL)
	rec := &storedTicket{
		connectionID:        connID,
		tokenHash:           tokenHash,
		tenantID:            req.TenantID,
		subject:             req.Subject,
		workspaceID:         req.WorkspaceID,
		workspaceGeneration: req.WorkspaceGeneration,
		capability:          req.Capability,
		slotID:              req.SlotID,
		resourceKind:        req.ResourceKind,
		slotGeneration:      req.SlotGeneration,
		workingDir:          req.WorkingDir,
		adapterKind:         req.AdapterKind,
		protocolProfile:     req.ProtocolProfile,
		accessMode:          req.AccessMode,
		controlLeaseID:      controlLeaseID,
		controlFence:        controlFence,
		issuedAt:            now,
		expiresAt:           expiresAt,
	}
	a.ticketsByID[connID] = rec
	a.ticketsByHash[tokenHash] = rec
	a.mu.Unlock()
	if gate != nil {
		gate.mu.Unlock()
	}

	invokeRevokeCallbacks(toRevoke, "control lease superseded")

	return IssuedConnection{
		ConnectionID:          connID,
		WorkspaceID:           req.WorkspaceID,
		WorkspaceGeneration:   req.WorkspaceGeneration,
		Capability:            req.Capability,
		SlotGeneration:        req.SlotGeneration,
		ProtocolProfile:       req.ProtocolProfile,
		AccessMode:            req.AccessMode,
		GatewayURI:            gatewayURI,
		ConnectionTicket:      rawTicket,
		ExpiresAt:             expiresAt,
		ControlLeaseID:        controlLeaseID,
		ControlFence:          controlFence,
		ControlLeaseExpiresAt: controlLeaseExp,
	}, nil
}

// ConsumeTicket atomically validates and consumes a single-use connection
// ticket, verifies the target slot is still live at the exact 6-tuple scope,
// and checks active ControlLease validity for control connections.
func (a *Authority) ConsumeTicket(ctx context.Context, rawTicket, expectedProtocol string) (ConsumedConnection, error) {
	if len(rawTicket) < 32 || len(rawTicket) > 512 || strings.ContainsAny(rawTicket, " \t\r\n,") {
		return ConsumedConnection{}, ErrTicketInvalid
	}
	sum := sha256.Sum256([]byte(rawTicket))

	a.mu.Lock()
	now := a.clock().UTC()
	rec, ok := a.ticketsByHash[sum]
	if !ok || subtle.ConstantTimeCompare(rec.tokenHash[:], sum[:]) != 1 {
		a.mu.Unlock()
		return ConsumedConnection{}, ErrTicketInvalid
	}
	if rec.revoked {
		a.mu.Unlock()
		return ConsumedConnection{}, ErrTicketRevoked
	}
	if rec.consumed {
		a.mu.Unlock()
		return ConsumedConnection{}, ErrTicketConsumed
	}
	if !now.Before(rec.expiresAt) {
		a.mu.Unlock()
		return ConsumedConnection{}, ErrTicketExpired
	}
	if rec.protocolProfile != expectedProtocol {
		a.mu.Unlock()
		return ConsumedConnection{}, ErrTicketInvalid
	}
	scope := ControlScope{
		TenantID:            rec.tenantID,
		WorkspaceID:         rec.workspaceID,
		WorkspaceGeneration: rec.workspaceGeneration,
		Capability:          rec.capability,
		SlotID:              rec.slotID,
		SlotGeneration:      rec.slotGeneration,
	}
	if a.isScopeRevokedLocked(scope) {
		rec.revoked = true
		a.mu.Unlock()
		return ConsumedConnection{}, ErrSlotUnavailable
	}
	if rec.accessMode == composable.AccessModeControl {
		if !a.verifyControlActiveLocked(scope, rec.controlLeaseID, rec.controlFence, now) {
			rec.revoked = true
			a.mu.Unlock()
			return ConsumedConnection{}, ErrControlStale
		}
	}
	// Mark single-use ticket consumed atomically BEFORE external verification so
	// concurrent replay attempts fail closed.
	rec.consumed = true
	snap := *rec
	a.mu.Unlock()

	binding, err := a.verifier.VerifyLiveSlot(
		ctx,
		snap.tenantID,
		snap.workspaceID,
		snap.workspaceGeneration,
		snap.capability,
		snap.slotID,
		snap.slotGeneration,
	)
	if err != nil {
		return ConsumedConnection{}, ErrSlotUnavailable
	}
	// Strictly verify every field of the returned SlotBinding matches the
	// immutable ticket snapshot (fail closed against binding drift).
	if binding.TenantID != snap.tenantID ||
		binding.WorkspaceID != snap.workspaceID ||
		binding.WorkspaceGeneration != snap.workspaceGeneration ||
		binding.Capability != snap.capability ||
		binding.SlotID != snap.slotID ||
		binding.SlotGeneration != snap.slotGeneration {
		return ConsumedConnection{}, ErrSlotUnavailable
	}
	if snap.accessMode == composable.AccessModeControl && !binding.SupportsControl {
		return ConsumedConnection{}, ErrForbidden
	}

	return ConsumedConnection{
		ConnectionID:   snap.connectionID,
		TenantID:       snap.tenantID,
		Subject:        snap.subject,
		Protocol:       snap.protocolProfile,
		AccessMode:     snap.accessMode,
		ControlLeaseID: snap.controlLeaseID,
		ControlFence:   snap.controlFence,
		Binding:        binding,
		ExpiresAt:      snap.expiresAt,
	}, nil
}

// RegisterActiveConn registers a live stream connection under per-slot and
// global capacity ceilings and returns an unregister function.
func (a *Authority) RegisterActiveConn(consumed ConsumedConnection, revokeFn func(reason string)) (func(), error) {
	return a.RegisterActiveConnWithHooks(consumed, ActiveConnHooks{
		Revoke:                  revokeFn,
		SupportsSeamlessControl: false,
	})
}

// RegisterActiveConnWithHooks registers a live stream connection with explicit
// hard-revocation and synchronous control-loss cleanup hooks.
func (a *Authority) RegisterActiveConnWithHooks(consumed ConsumedConnection, hooks ActiveConnHooks) (func(), error) {
	scope := scopeFromBinding(consumed.Binding)
	if !scope.valid() {
		return nil, ErrInvalidRequest
	}

	a.mu.Lock()
	if a.isScopeRevokedLocked(scope) {
		a.mu.Unlock()
		return nil, ErrSlotUnavailable
	}
	if rec, ok := a.ticketsByID[consumed.ConnectionID]; ok && rec.revoked {
		a.mu.Unlock()
		return nil, ErrTicketRevoked
	}
	if consumed.AccessMode == composable.AccessModeControl {
		if !a.verifyControlActiveLocked(scope, consumed.ControlLeaseID, consumed.ControlFence, a.clock().UTC()) {
			a.mu.Unlock()
			return nil, ErrControlStale
		}
	}
	if len(a.activeConns) >= a.maxTotalConns {
		a.mu.Unlock()
		return nil, ErrCapacityExceeded
	}
	slotSet := a.connsByScope[scope]
	if len(slotSet) >= a.maxConnsPerSlot {
		a.mu.Unlock()
		return nil, ErrCapacityExceeded
	}
	if slotSet == nil {
		slotSet = make(map[string]*activeConn)
		a.connsByScope[scope] = slotSet
	}
	entry := &activeConn{
		connectionID:            consumed.ConnectionID,
		tenantID:                consumed.TenantID,
		subject:                 consumed.Subject,
		protocolProfile:         consumed.Protocol,
		scope:                   scope,
		accessMode:              consumed.AccessMode,
		controlLeaseID:          consumed.ControlLeaseID,
		controlFence:            consumed.ControlFence,
		revokeFn:                hooks.Revoke,
		onControlLost:           hooks.OnControlLost,
		supportsSeamlessControl: hooks.SupportsSeamlessControl,
	}
	a.activeConns[consumed.ConnectionID] = entry
	slotSet[consumed.ConnectionID] = entry
	a.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			if cur, ok := a.activeConns[consumed.ConnectionID]; ok && cur == entry {
				delete(a.activeConns, consumed.ConnectionID)
			}
			if set, ok := a.connsByScope[scope]; ok {
				if cur, ok := set[consumed.ConnectionID]; ok && cur == entry {
					delete(set, consumed.ConnectionID)
				}
				if len(set) == 0 {
					delete(a.connsByScope, scope)
				}
			}
			a.mu.Unlock()
		})
	}, nil
}

// RevokeConnection revokes one connection grant and immediately disconnects
// any active WebSocket/WebRTC/RFB stream associated with it. Acquires the
// slot's input gate first so any in-flight fenced input completes strictly
// before RevokeConnection returns (zero TOCTOU).
// When onlyView is true (caller holds only composable:grant:view), attempting
// to revoke a control-mode connection returns ErrForbidden.
func (a *Authority) RevokeConnection(connectionID, tenantID string, onlyView bool) error {
	if connectionID == "" || tenantID == "" {
		return ErrInvalidRequest
	}
	a.mu.Lock()
	rec, ok := a.ticketsByID[connectionID]
	if !ok || rec.tenantID != tenantID {
		a.mu.Unlock()
		return ErrNotFound
	}
	scope := ControlScope{
		TenantID:            rec.tenantID,
		WorkspaceID:         rec.workspaceID,
		WorkspaceGeneration: rec.workspaceGeneration,
		Capability:          rec.capability,
		SlotID:              rec.slotID,
		SlotGeneration:      rec.slotGeneration,
	}
	gate := a.getInputGateLocked(scope)
	a.mu.Unlock()

	gate.mu.Lock()
	a.mu.Lock()
	rec, ok = a.ticketsByID[connectionID]
	if !ok || rec.tenantID != tenantID {
		a.mu.Unlock()
		gate.mu.Unlock()
		return ErrNotFound
	}
	if onlyView {
		if rec.accessMode != composable.AccessModeView {
			a.mu.Unlock()
			gate.mu.Unlock()
			return ErrForbidden
		}
		if active, exists := a.activeConns[connectionID]; exists && active.accessMode != composable.AccessModeView {
			a.mu.Unlock()
			gate.mu.Unlock()
			return ErrForbidden
		}
	}
	rec.revoked = true
	var (
		revokeFn func(string)
		flushFn  func(string)
	)
	if active, exists := a.activeConns[connectionID]; exists {
		revokeFn = active.revokeFn
		if active.supportsSeamlessControl && active.accessMode == composable.AccessModeControl {
			active.accessMode = composable.AccessModeView
			active.controlLeaseID = ""
			active.controlFence = 0
			flushFn = active.onControlLost
		}
	}
	a.mu.Unlock()

	if flushFn != nil {
		flushFn("connection revoked")
	}
	gate.mu.Unlock()

	if revokeFn != nil {
		revokeFn("connection revoked")
	}
	return nil
}

// RevokeSlot immediately invalidates all tickets, ControlLeases, and active
// live streams bound to (workspaceID, slotID, slotGen). When workspaceID is
// non-empty, only records belonging to that workspace are revoked.
func (a *Authority) RevokeSlot(workspaceID string, slotID string, slotGen uint64) {
	if slotID == "" {
		return
	}
	a.mu.Lock()
	now := a.clock().UTC()
	var (
		gates       []*slotInputGate
		matchedSlot = workspaceID == ""
	)
	if slotGen != 0 {
		if workspaceID == "" {
			a.revokedSlots[slotKey{slotID: slotID, slotGen: slotGen}] = now
		} else {
			a.revokedWorkspaceSlots[workspaceSlotKey{workspaceID: workspaceID, slotID: slotID, slotGen: slotGen}] = now
		}
	}
	for _, rec := range a.ticketsByID {
		if rec.slotID == slotID && (slotGen == 0 || rec.slotGeneration == slotGen) && (workspaceID == "" || rec.workspaceID == workspaceID) {
			rec.revoked = true
			matchedSlot = true
			sc := ControlScope{
				TenantID:            rec.tenantID,
				WorkspaceID:         rec.workspaceID,
				WorkspaceGeneration: rec.workspaceGeneration,
				Capability:          rec.capability,
				SlotID:              rec.slotID,
				SlotGeneration:      rec.slotGeneration,
			}
			a.revokedScopes[sc] = now
		}
	}
	for sc, lease := range a.activeLeases {
		if sc.SlotID == slotID && (slotGen == 0 || sc.SlotGeneration == slotGen) && (workspaceID == "" || sc.WorkspaceID == workspaceID) {
			lease.released = true
			matchedSlot = true
			delete(a.activeLeases, sc)
			a.revokedScopes[sc] = now
			if g := a.inputGates[sc]; g != nil {
				gates = append(gates, g)
			}
		}
	}
	var toRevoke []func(string)
	for sc, set := range a.connsByScope {
		if sc.SlotID == slotID && (slotGen == 0 || sc.SlotGeneration == slotGen) && (workspaceID == "" || sc.WorkspaceID == workspaceID) {
			for _, conn := range set {
				matchedSlot = true
				a.revokedScopes[sc] = now
				if g := a.inputGates[sc]; g != nil {
					gates = append(gates, g)
				}
				if conn.revokeFn != nil {
					toRevoke = append(toRevoke, conn.revokeFn)
				}
			}
		}
	}
	for sc, g := range a.inputGates {
		if workspaceID == "" && sc.SlotID == slotID && (slotGen == 0 || sc.SlotGeneration == slotGen) {
			gates = append(gates, g)
		}
	}
	var cbs []func(string, uint64)
	if matchedSlot {
		cbs = append(cbs, a.onSlotRevokeCB...)
	}
	a.mu.Unlock()

	// Invoke active stream revokers FIRST (sending bounded 1008 Close frames so
	// clients observe policy-violation revocation rather than normal EOF),
	// then invoke slot revoke callbacks (closing underlying PTYs/streams), and
	// finally wait on input gates as a completion barrier.
	invokeRevokeCallbacks(toRevoke, "slot revoked or generation changed")
	for _, cb := range cbs {
		cb(slotID, slotGen)
	}
	seenGate := make(map[*slotInputGate]struct{}, len(gates))
	for _, g := range gates {
		if _, dup := seenGate[g]; dup {
			continue
		}
		seenGate[g] = struct{}{}
		g.mu.Lock()
		g.mu.Unlock()
	}
}

// RevokeAll terminates every active live stream (called during server shutdown).
func (a *Authority) RevokeAll(reason string) {
	a.mu.Lock()
	var toRevoke []func(string)
	for _, conn := range a.activeConns {
		if conn.revokeFn != nil {
			toRevoke = append(toRevoke, conn.revokeFn)
		}
	}
	for _, rec := range a.ticketsByID {
		rec.revoked = true
	}
	for sc, lease := range a.activeLeases {
		lease.released = true
		delete(a.activeLeases, sc)
	}
	a.mu.Unlock()
	invokeRevokeCallbacks(toRevoke, reason)
}

// HasActiveSlot reports whether (slotID, slotGen) currently has any active
// live RFB, terminal, or WebRTC connection (used by composable.Manager's idle reaper).
func (a *Authority) HasActiveSlot(slotID string, slotGen uint64) bool {
	if slotID == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for sc, set := range a.connsByScope {
		if sc.SlotID == slotID && (slotGen == 0 || sc.SlotGeneration == slotGen) && len(set) > 0 {
			return true
		}
	}
	return false
}

// IsConnectionActive reports whether connectionID is currently registered as
// an active live connection and not revoked.
func (a *Authority) IsConnectionActive(connectionID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.ticketsByID[connectionID]
	if !ok || rec.revoked {
		return false
	}
	_, active := a.activeConns[connectionID]
	return active
}

// displaceControlConnsLocked handles all control-mode connections bound to
// (scope, leaseID) when a ControlLease is released or superseded:
//   - Seamless connections (product-rfb.v1) are atomically downgraded to view
//     mode and their synchronous OnControlLost hook is returned to run under
//     gate.mu (flushing stuck keys/buttons without dropping video).
//   - Non-seamless connections (product-terminal.v1, WebRTC) have their hard
//     Revoke callback returned.
func (a *Authority) displaceControlConnsLocked(scope ControlScope, leaseID string) (toRevoke []func(string), controlLostHooks []func(string)) {
	set := a.connsByScope[scope]
	if len(set) == 0 {
		return nil, nil
	}
	for _, conn := range set {
		if conn.accessMode == composable.AccessModeControl && (leaseID == "" || conn.controlLeaseID == leaseID) {
			if conn.supportsSeamlessControl {
				conn.accessMode = composable.AccessModeView
				conn.controlLeaseID = ""
				conn.controlFence = 0
				if conn.onControlLost != nil {
					controlLostHooks = append(controlLostHooks, conn.onControlLost)
				}
			} else if conn.revokeFn != nil {
				toRevoke = append(toRevoke, conn.revokeFn)
			}
		}
	}
	return toRevoke, controlLostHooks
}

func (a *Authority) revokeControlTicketsLocked(scope ControlScope, leaseID string) {
	for _, rec := range a.ticketsByID {
		if rec.tenantID == scope.TenantID &&
			rec.workspaceID == scope.WorkspaceID &&
			rec.workspaceGeneration == scope.WorkspaceGeneration &&
			rec.capability == scope.Capability &&
			rec.slotID == scope.SlotID &&
			rec.slotGeneration == scope.SlotGeneration &&
			rec.accessMode == composable.AccessModeControl {
			if leaseID == "" || rec.controlLeaseID == leaseID {
				// Preserve active seamless connections (product-rfb.v1) in read-only
				// view mode instead of hard-revoking their ticket record.
				if conn, active := a.activeConns[rec.connectionID]; active && conn.supportsSeamlessControl {
					rec.accessMode = composable.AccessModeView
					rec.controlLeaseID = ""
					rec.controlFence = 0
					continue
				}
				rec.revoked = true
			}
		}
	}
}

func (a *Authority) gcLocked(now time.Time) {
	for id, rec := range a.ticketsByID {
		if _, active := a.activeConns[id]; active {
			continue
		}
		if now.After(rec.expiresAt.Add(5 * time.Minute)) {
			delete(a.ticketsByID, id)
			delete(a.ticketsByHash, rec.tokenHash)
		}
	}
	for id, rec := range a.leasesByID {
		sc := scopeFromLease(rec.lease)
		if a.activeLeases[sc] == rec && !rec.released && now.Before(rec.lease.ExpiresAt) {
			continue
		}
		if now.After(rec.lease.ExpiresAt.Add(5*time.Minute)) || (rec.released && now.After(rec.lease.AcquiredAt.Add(5*time.Minute))) {
			delete(a.leasesByID, id)
			if a.activeLeases[sc] == rec {
				delete(a.activeLeases, sc)
			}
		}
	}
	for sc, ts := range a.revokedScopes {
		if now.Sub(ts) > defaultRevokedRetention {
			delete(a.revokedScopes, sc)
		}
	}
	for wk, ts := range a.revokedWorkspaceSlots {
		if now.Sub(ts) > defaultRevokedRetention {
			delete(a.revokedWorkspaceSlots, wk)
		}
	}
	for k, ts := range a.revokedSlots {
		if now.Sub(ts) > defaultRevokedRetention {
			delete(a.revokedSlots, k)
		}
	}
}

func invokeRevokeCallbacks(fns []func(string), reason string) {
	for _, fn := range fns {
		if fn != nil {
			fn(reason)
		}
	}
}

func randomID(prefix string) (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(raw[:]), nil
}

func randomSecretToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

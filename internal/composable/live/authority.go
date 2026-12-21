// Package live implements the dedicated Local Live Connection Authority for
// Local Composable workspaces. It binds short-lived, single-use connection
// tickets and exclusive short-TTL ControlLeases (with monotonic fencing tokens)
// directly to a verified (tenant, workspace, workspace_generation, slot,
// slot_generation) tuple, serving product-terminal.v1 (and WebRTC profiles when
// enabled) compatible with SandboxViewer.fromGrant().
//
// It is intentionally separate from internal/composable/gateway (the UDS Web
// IDE reverse proxy) so live terminal/WebRTC connections work safely without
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
	ErrTicketInvalid       = errors.New("connection ticket is invalid")
	ErrTicketExpired       = errors.New("connection ticket has expired")
	ErrTicketConsumed      = errors.New("connection ticket has already been consumed")
	ErrTicketRevoked       = errors.New("connection ticket has been revoked")
	ErrCapacityExceeded    = errors.New("live connection capacity limit exceeded")
	ErrSlotUnavailable     = errors.New("target capability slot is unavailable or generation changed")
	ErrUnsupportedProtocol = errors.New("protocol profile is not supported on this host or slot")
)

// SlotBinding is the authoritative, live-verified runtime identity of a slot
// returned by SlotVerifier right before ticket consumption.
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
// grant compatible with SandboxViewer.fromGrant().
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
	ExpiresInSeconds       int
	ControlLeaseID         string
	ControlLeaseTTLSeconds int
	Takeover               bool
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

type slotKey struct {
	slotID  string
	slotGen uint64
}

// ControlScope uniquely identifies a tenant's workspace generation and physical
// slot generation for ControlLease fencing.
type ControlScope struct {
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	Capability          composable.Capability
	SlotID              string
	SlotGeneration      uint64
}

func (s ControlScope) matchesLease(l ControlLease) bool {
	return s.TenantID == l.TenantID &&
		s.WorkspaceID == l.WorkspaceID &&
		s.WorkspaceGeneration == l.WorkspaceGeneration &&
		s.Capability == l.Capability &&
		s.SlotID == l.SlotID &&
		s.SlotGeneration == l.SlotGeneration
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
	connectionID        string
	tenantID            string
	workspaceID         string
	workspaceGeneration uint64
	key                 slotKey
	accessMode          composable.AccessMode
	controlLeaseID      string
	controlFence        uint64
	revokeFn            func(reason string)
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
// tickets, active live stream tracking, and immediate revocation.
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

	mu             sync.Mutex
	nextFence      map[slotKey]uint64
	activeLeases   map[slotKey]*storedLease
	leasesByID     map[string]*storedLease
	ticketsByID    map[string]*storedTicket
	ticketsByHash  map[[32]byte]*storedTicket
	activeConns    map[string]*activeConn
	connsBySlot    map[slotKey]map[string]*activeConn
	revokedSlots   map[slotKey]time.Time
	inputGates     map[slotKey]*slotInputGate
	onSlotRevokeCB []func(slotID string, slotGen uint64)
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
		host:             cfg.Host,
		port:             cfg.Port,
		ticketTTL:        ticketTTL,
		controlLeaseTTL:  leaseTTL,
		maxConnsPerSlot:  maxPerSlot,
		maxTotalConns:    maxTotal,
		maxStoredTickets: maxTickets,
		verifier:         cfg.Verifier,
		clock:            clk,
		nextFence:        make(map[slotKey]uint64),
		activeLeases:     make(map[slotKey]*storedLease),
		leasesByID:       make(map[string]*storedLease),
		ticketsByID:      make(map[string]*storedTicket),
		ticketsByHash:    make(map[[32]byte]*storedTicket),
		activeConns:      make(map[string]*activeConn),
		connsBySlot:      make(map[slotKey]map[string]*activeConn),
		revokedSlots:     make(map[slotKey]time.Time),
		inputGates:       make(map[slotKey]*slotInputGate),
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

// AcquireControlLease acquires an exclusive short-TTL ControlLease for one
// physical slot generation. If held by another subject, fails with
// ErrControlConflict unless Force=true (takeover), which increments the
// monotonic ControlFence and immediately disconnects the prior controller.
func (a *Authority) AcquireControlLease(req AcquireControlLeaseRequest) (ControlLease, error) {
	if req.TenantID == "" || req.Subject == "" || req.WorkspaceID == "" || req.WorkspaceGeneration == 0 ||
		req.SlotID == "" || req.SlotGeneration == 0 || req.Capability.Validate() != nil {
		return ControlLease{}, ErrInvalidRequest
	}
	ttl, err := a.resolveLeaseTTL(req.TTLSeconds)
	if err != nil {
		return ControlLease{}, err
	}

	a.mu.Lock()
	lease, toRevoke, gate, err := a.acquireControlLeaseLocked(req, ttl)
	a.mu.Unlock()
	if gate != nil {
		// Barrier: wait for any in-flight fenced write from the prior controller
		// to finish before returning the new takeover lease (zero TOCTOU).
		gate.mu.Lock()
		gate.mu.Unlock()
	}
	invokeRevokeCallbacks(toRevoke, "control lease superseded")
	return lease, err
}

func (a *Authority) getInputGateLocked(key slotKey) *slotInputGate {
	g := a.inputGates[key]
	if g == nil {
		g = &slotInputGate{}
		a.inputGates[key] = g
	}
	return g
}

func (a *Authority) acquireControlLeaseLocked(req AcquireControlLeaseRequest, ttl time.Duration) (ControlLease, []func(string), *slotInputGate, error) {
	now := a.clock().UTC()
	key := slotKey{slotID: req.SlotID, slotGen: req.SlotGeneration}
	if _, revoked := a.revokedSlots[key]; revoked {
		return ControlLease{}, nil, nil, ErrSlotUnavailable
	}

	var (
		toRevoke []func(string)
		gate     *slotInputGate
	)
	if cur, ok := a.activeLeases[key]; ok {
		active := !cur.released && now.Before(cur.lease.ExpiresAt)
		sameBinding := cur.lease.TenantID == req.TenantID &&
			cur.lease.WorkspaceID == req.WorkspaceID &&
			cur.lease.WorkspaceGeneration == req.WorkspaceGeneration &&
			cur.lease.Capability == req.Capability
		if active && sameBinding {
			if cur.lease.HolderSubject != req.Subject {
				if !req.Force {
					return ControlLease{}, nil, nil, ErrControlConflict
				}
				// Forceful takeover: revoke prior lease & immediately sever prior
				// control connections bound to the old lease/fence.
				cur.released = true
				gate = a.getInputGateLocked(key)
				toRevoke = append(toRevoke, a.collectControlRevokersLocked(key, cur.lease.LeaseID)...)
				a.revokeControlTicketsLocked(key, cur.lease.LeaseID)
			} else if !req.Force {
				// Idempotent same-holder refresh without rotating lease ID.
				cur.lease.ExpiresAt = now.Add(ttl)
				return cur.lease, nil, nil, nil
			} else {
				// Same-holder forced rotation increments fence and severs old control streams.
				cur.released = true
				gate = a.getInputGateLocked(key)
				toRevoke = append(toRevoke, a.collectControlRevokersLocked(key, cur.lease.LeaseID)...)
				a.revokeControlTicketsLocked(key, cur.lease.LeaseID)
			}
		} else {
			cur.released = true
			gate = a.getInputGateLocked(key)
			toRevoke = append(toRevoke, a.collectControlRevokersLocked(key, cur.lease.LeaseID)...)
			a.revokeControlTicketsLocked(key, cur.lease.LeaseID)
		}
	}

	leaseID, err := randomID("ctl")
	if err != nil {
		return ControlLease{}, nil, nil, err
	}
	a.nextFence[key]++
	fence := a.nextFence[key]

	rec := &storedLease{
		lease: ControlLease{
			LeaseID:             leaseID,
			TenantID:            req.TenantID,
			WorkspaceID:         req.WorkspaceID,
			WorkspaceGeneration: req.WorkspaceGeneration,
			Capability:          req.Capability,
			SlotID:              req.SlotID,
			SlotGeneration:      req.SlotGeneration,
			HolderSubject:       req.Subject,
			Fence:               fence,
			AcquiredAt:          now,
			ExpiresAt:           now.Add(ttl),
		},
	}
	a.activeLeases[key] = rec
	a.leasesByID[leaseID] = rec
	a.gcLocked(now)
	return rec.lease, toRevoke, gate, nil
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
	key := slotKey{slotID: rec.lease.SlotID, slotGen: rec.lease.SlotGeneration}
	if _, revoked := a.revokedSlots[key]; revoked {
		return ControlLease{}, ErrSlotUnavailable
	}
	cur := a.activeLeases[key]
	if rec.released || cur != rec || !now.Before(rec.lease.ExpiresAt) {
		return ControlLease{}, ErrControlStale
	}
	rec.lease.ExpiresAt = now.Add(ttl)
	return rec.lease, nil
}

// ReleaseControlLease releases an active ControlLease and immediately severs
// any control connections bound to that lease.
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
	rec.released = true
	key := slotKey{slotID: rec.lease.SlotID, slotGen: rec.lease.SlotGeneration}
	if a.activeLeases[key] == rec {
		delete(a.activeLeases, key)
	}
	gate := a.getInputGateLocked(key)
	a.revokeControlTicketsLocked(key, leaseID)
	toRevoke := a.collectControlRevokersLocked(key, leaseID)
	a.mu.Unlock()

	gate.mu.Lock()
	gate.mu.Unlock()
	invokeRevokeCallbacks(toRevoke, "control lease released")
	return nil
}

// VerifyControlActive checks whether (leaseID, fence) is currently the active,
// unexpired exclusive ControlLease for the exact full workspace+slot scope.
func (a *Authority) VerifyControlActive(scope ControlScope, leaseID string, fence uint64) bool {
	if scope.TenantID == "" || scope.WorkspaceID == "" || scope.WorkspaceGeneration == 0 ||
		scope.SlotID == "" || scope.SlotGeneration == 0 || leaseID == "" || fence == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := slotKey{slotID: scope.SlotID, slotGen: scope.SlotGeneration}
	if _, revoked := a.revokedSlots[key]; revoked {
		return false
	}
	cur, ok := a.activeLeases[key]
	if !ok || cur.released {
		return false
	}
	if cur.lease.LeaseID != leaseID || cur.lease.Fence != fence || !scope.matchesLease(cur.lease) {
		return false
	}
	return a.clock().UTC().Before(cur.lease.ExpiresAt)
}

// ExecuteFencedControl serializes a live control input operation under the
// slot's input gate and verifies ControlLease validity synchronously inside
// that gate, eliminating TOCTOU races between lease takeover/expiry/release
// and PTY/desktop input dispatch.
func (a *Authority) ExecuteFencedControl(scope ControlScope, leaseID string, fence uint64, fn func() error) error {
	if fn == nil {
		return ErrInvalidRequest
	}
	key := slotKey{slotID: scope.SlotID, slotGen: scope.SlotGeneration}
	a.mu.Lock()
	gate := a.getInputGateLocked(key)
	a.mu.Unlock()

	gate.mu.Lock()
	defer gate.mu.Unlock()
	if !a.VerifyControlActive(scope, leaseID, fence) {
		return ErrControlStale
	}
	return fn()
}

// IssueConnection validates inputs, optionally acquires or binds an exclusive
// ControlLease when AccessMode=="control", and mints a short-lived single-use
// ticket bound to the exact slot generation.
func (a *Authority) IssueConnection(req IssueConnectionRequest) (IssuedConnection, error) {
	if req.TenantID == "" || req.Subject == "" || req.WorkspaceID == "" || req.WorkspaceGeneration == 0 ||
		req.SlotID == "" || req.SlotGeneration == 0 || req.Capability.Validate() != nil || !req.AccessMode.IsValid() {
		return IssuedConnection{}, ErrInvalidRequest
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

	a.mu.Lock()
	now := a.clock().UTC()
	a.gcLocked(now)
	if len(a.ticketsByID) >= a.maxStoredTickets {
		a.mu.Unlock()
		return IssuedConnection{}, ErrCapacityExceeded
	}

	key := slotKey{slotID: req.SlotID, slotGen: req.SlotGeneration}
	if _, revoked := a.revokedSlots[key]; revoked {
		a.mu.Unlock()
		return IssuedConnection{}, ErrSlotUnavailable
	}
	gatewayURI, err := a.gatewayURIForProtocolLocked(req.ProtocolProfile)
	if err != nil {
		a.mu.Unlock()
		return IssuedConnection{}, err
	}

	var (
		controlLeaseID  string
		controlFence    uint64
		controlLeaseExp *time.Time
		toRevoke        []func(string)
		gate            *slotInputGate
	)
	scope := ControlScope{
		TenantID:            req.TenantID,
		WorkspaceID:         req.WorkspaceID,
		WorkspaceGeneration: req.WorkspaceGeneration,
		Capability:          req.Capability,
		SlotID:              req.SlotID,
		SlotGeneration:      req.SlotGeneration,
	}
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
			cur := a.activeLeases[key]
			if rec.released || cur != rec || !scope.matchesLease(rec.lease) || !now.Before(rec.lease.ExpiresAt) {
				a.mu.Unlock()
				return IssuedConnection{}, ErrControlStale
			}
			controlLeaseID = rec.lease.LeaseID
			controlFence = rec.lease.Fence
			expCopy := rec.lease.ExpiresAt
			controlLeaseExp = &expCopy
		} else {
			lease, revokers, g, lErr := a.acquireControlLeaseLocked(AcquireControlLeaseRequest{
				TenantID:            req.TenantID,
				Subject:             req.Subject,
				WorkspaceID:         req.WorkspaceID,
				WorkspaceGeneration: req.WorkspaceGeneration,
				Capability:          req.Capability,
				SlotID:              req.SlotID,
				SlotGeneration:      req.SlotGeneration,
				Force:               req.Takeover,
			}, leaseTTL)
			if lErr != nil {
				a.mu.Unlock()
				return IssuedConnection{}, lErr
			}
			controlLeaseID = lease.LeaseID
			controlFence = lease.Fence
			expCopy := lease.ExpiresAt
			controlLeaseExp = &expCopy
			toRevoke = revokers
			gate = g
		}
	} else if req.ControlLeaseID != "" {
		a.mu.Unlock()
		return IssuedConnection{}, fmt.Errorf("%w: control_lease_id is not permitted for access_mode=view", ErrInvalidRequest)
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
		gate.mu.Lock()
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
// ticket, verifies the target slot is still live at the exact workspace & slot
// generation, and checks active ControlLease validity for control connections.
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
	key := slotKey{slotID: rec.slotID, slotGen: rec.slotGeneration}
	if _, revoked := a.revokedSlots[key]; revoked {
		rec.revoked = true
		a.mu.Unlock()
		return ConsumedConnection{}, ErrSlotUnavailable
	}
	if rec.accessMode == composable.AccessModeControl {
		scope := ControlScope{
			TenantID:            rec.tenantID,
			WorkspaceID:         rec.workspaceID,
			WorkspaceGeneration: rec.workspaceGeneration,
			Capability:          rec.capability,
			SlotID:              rec.slotID,
			SlotGeneration:      rec.slotGeneration,
		}
		cur, hasLease := a.activeLeases[key]
		if !hasLease || cur.released || cur.lease.LeaseID != rec.controlLeaseID || cur.lease.Fence != rec.controlFence || !scope.matchesLease(cur.lease) || !now.Before(cur.lease.ExpiresAt) {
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
	key := slotKey{slotID: consumed.Binding.SlotID, slotGen: consumed.Binding.SlotGeneration}

	a.mu.Lock()
	if _, revoked := a.revokedSlots[key]; revoked {
		a.mu.Unlock()
		return nil, ErrSlotUnavailable
	}
	if rec, ok := a.ticketsByID[consumed.ConnectionID]; ok && rec.revoked {
		a.mu.Unlock()
		return nil, ErrTicketRevoked
	}
	if consumed.AccessMode == composable.AccessModeControl {
		scope := ControlScope{
			TenantID:            consumed.Binding.TenantID,
			WorkspaceID:         consumed.Binding.WorkspaceID,
			WorkspaceGeneration: consumed.Binding.WorkspaceGeneration,
			Capability:          consumed.Binding.Capability,
			SlotID:              consumed.Binding.SlotID,
			SlotGeneration:      consumed.Binding.SlotGeneration,
		}
		cur, hasLease := a.activeLeases[key]
		if !hasLease || cur.released || cur.lease.LeaseID != consumed.ControlLeaseID || cur.lease.Fence != consumed.ControlFence || !scope.matchesLease(cur.lease) || !a.clock().UTC().Before(cur.lease.ExpiresAt) {
			a.mu.Unlock()
			return nil, ErrControlStale
		}
	}
	if len(a.activeConns) >= a.maxTotalConns {
		a.mu.Unlock()
		return nil, ErrCapacityExceeded
	}
	slotSet := a.connsBySlot[key]
	if len(slotSet) >= a.maxConnsPerSlot {
		a.mu.Unlock()
		return nil, ErrCapacityExceeded
	}
	if slotSet == nil {
		slotSet = make(map[string]*activeConn)
		a.connsBySlot[key] = slotSet
	}
	entry := &activeConn{
		connectionID:        consumed.ConnectionID,
		tenantID:            consumed.TenantID,
		workspaceID:         consumed.Binding.WorkspaceID,
		workspaceGeneration: consumed.Binding.WorkspaceGeneration,
		key:                 key,
		accessMode:          consumed.AccessMode,
		controlLeaseID:      consumed.ControlLeaseID,
		controlFence:        consumed.ControlFence,
		revokeFn:            revokeFn,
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
			if set, ok := a.connsBySlot[key]; ok {
				if cur, ok := set[consumed.ConnectionID]; ok && cur == entry {
					delete(set, consumed.ConnectionID)
				}
				if len(set) == 0 {
					delete(a.connsBySlot, key)
				}
			}
			a.mu.Unlock()
		})
	}, nil
}

// RevokeConnection revokes one connection grant and immediately disconnects
// any active WebSocket/WebRTC stream associated with it.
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
	if onlyView && rec.accessMode != composable.AccessModeView {
		a.mu.Unlock()
		return ErrForbidden
	}
	rec.revoked = true
	var revokeFn func(string)
	if active, exists := a.activeConns[connectionID]; exists {
		revokeFn = active.revokeFn
	}
	a.mu.Unlock()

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
		k := slotKey{slotID: slotID, slotGen: slotGen}
		if workspaceID == "" {
			a.revokedSlots[k] = now
		}
		if g := a.inputGates[k]; g != nil && workspaceID == "" {
			gates = append(gates, g)
		}
	}
	for _, rec := range a.ticketsByID {
		if rec.slotID == slotID && (slotGen == 0 || rec.slotGeneration == slotGen) && (workspaceID == "" || rec.workspaceID == workspaceID) {
			rec.revoked = true
			matchedSlot = true
			a.revokedSlots[slotKey{slotID: slotID, slotGen: rec.slotGeneration}] = now
		}
	}
	for k, lease := range a.activeLeases {
		if k.slotID == slotID && (slotGen == 0 || k.slotGen == slotGen) && (workspaceID == "" || lease.lease.WorkspaceID == workspaceID) {
			lease.released = true
			matchedSlot = true
			delete(a.activeLeases, k)
			a.revokedSlots[k] = now
			if g := a.inputGates[k]; g != nil {
				gates = append(gates, g)
			}
		}
	}
	var toRevoke []func(string)
	for k, set := range a.connsBySlot {
		if k.slotID == slotID && (slotGen == 0 || k.slotGen == slotGen) {
			for _, conn := range set {
				if workspaceID != "" && conn.workspaceID != workspaceID {
					continue
				}
				matchedSlot = true
				a.revokedSlots[k] = now
				if g := a.inputGates[k]; g != nil {
					gates = append(gates, g)
				}
				if conn.revokeFn != nil {
					toRevoke = append(toRevoke, conn.revokeFn)
				}
			}
		}
	}
	var cbs []func(string, uint64)
	if matchedSlot {
		cbs = append(cbs, a.onSlotRevokeCB...)
	}
	a.mu.Unlock()

	// Invoke active stream revokers FIRST (sending bounded 1008 Close frames so
	// clients observe policy-violation revocation rather than normal PTY EOF),
	// then invoke slot revoke callbacks (closing underlying PTYs to immediately
	// unblock any wedged Write holding gate.mu), and finally wait on input gates
	// as a completion barrier (revokedSlots is already marked under a.mu so no
	// new fenced input can enter).
	invokeRevokeCallbacks(toRevoke, "slot revoked or generation changed")
	for _, cb := range cbs {
		cb(slotID, slotGen)
	}
	for _, g := range gates {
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
	for k, lease := range a.activeLeases {
		lease.released = true
		delete(a.activeLeases, k)
	}
	a.mu.Unlock()
	invokeRevokeCallbacks(toRevoke, reason)
}

// HasActiveSlot reports whether (slotID, slotGen) currently has any active
// live terminal or WebRTC connection (used by composable.Manager's idle reaper).
func (a *Authority) HasActiveSlot(slotID string, slotGen uint64) bool {
	if slotID == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if slotGen != 0 {
		return len(a.connsBySlot[slotKey{slotID: slotID, slotGen: slotGen}]) > 0
	}
	for k, set := range a.connsBySlot {
		if k.slotID == slotID && len(set) > 0 {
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

func (a *Authority) collectControlRevokersLocked(key slotKey, leaseID string) []func(string) {
	set := a.connsBySlot[key]
	if len(set) == 0 {
		return nil
	}
	var out []func(string)
	for _, conn := range set {
		if conn.accessMode == composable.AccessModeControl && (leaseID == "" || conn.controlLeaseID == leaseID) {
			if conn.revokeFn != nil {
				out = append(out, conn.revokeFn)
			}
		}
	}
	return out
}

func (a *Authority) revokeControlTicketsLocked(key slotKey, leaseID string) {
	for _, rec := range a.ticketsByID {
		if rec.slotID == key.slotID && rec.slotGeneration == key.slotGen && rec.accessMode == composable.AccessModeControl {
			if leaseID == "" || rec.controlLeaseID == leaseID {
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
		key := slotKey{slotID: rec.lease.SlotID, slotGen: rec.lease.SlotGeneration}
		if a.activeLeases[key] == rec && !rec.released && now.Before(rec.lease.ExpiresAt) {
			continue
		}
		if now.After(rec.lease.ExpiresAt.Add(5*time.Minute)) || (rec.released && now.After(rec.lease.AcquiredAt.Add(5*time.Minute))) {
			delete(a.leasesByID, id)
			if a.activeLeases[key] == rec {
				delete(a.activeLeases, key)
			}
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

// Package gateway implements the dedicated, origin-isolated HTTP/WebSocket
// reverse proxy for Local Composable Web IDE capabilities (code-server and
// JupyterLab) over host-verified per-slot Unix Domain Sockets (P0-03/P0-05).
package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
)

var (
	ErrInvalidGrant     = errors.New("invalid or malformed access grant")
	ErrGrantExpired     = errors.New("access grant has expired")
	ErrGrantConsumed    = errors.New("access grant has already been redeemed")
	ErrGrantRevoked     = errors.New("access grant has been revoked")
	ErrGrantNotFound    = errors.New("access grant not found")
	ErrGrantLimitExceed = errors.New("active grant or session limit exceeded")
	ErrSessionInvalid   = errors.New("browser session is invalid, expired, or revoked")
	ErrForbiddenOrigin  = errors.New("request host or origin does not match authorized slot origin")
	ErrSlotUnavailable  = errors.New("target capability slot is unavailable")
)

// IssueGrantRequest binds a short-lived one-time browser Grant to an exact
// authenticated principal, Workspace, Session, Slot, and SlotGeneration.
type IssueGrantRequest struct {
	Subject        string
	TenantID       string
	WorkspaceID    string
	SessionID      string
	SlotID         string
	SlotGeneration uint64
	CapabilityID   string
	AdapterKind    composable.AdapterKind
	AccessMode     composable.AccessMode
	ViewPolicy     composable.ViewAccessPolicy
	AllowedScope   string
}

// IssuedGrant is returned ONCE to the authenticated control-plane caller.
// Only the SHA-256 digest of Token is retained on the server.
type IssuedGrant struct {
	GrantID    string
	Token      string
	SlotAlias  string
	Origin     string
	RedeemURL  string
	AccessMode composable.AccessMode
	ExpiresAt  time.Time
}

type storedGrant struct {
	grantID        string
	tokenHash      [32]byte
	subject        string
	tenantID       string
	workspaceID    string
	sessionID      string
	slotID         string
	slotGeneration uint64
	capabilityID   string
	adapterKind    composable.AdapterKind
	accessMode     composable.AccessMode
	viewPolicy     composable.ViewAccessPolicy
	allowedScope   string
	slotAlias      string
	issuedAt       time.Time
	expiresAt      time.Time
	consumed       bool
	revoked        bool
	mintedSessions []string
}

// BrowserSession represents a redeemed, slot-origin-scoped browser session.
type BrowserSession struct {
	SessionID      string
	GrantID        string
	Subject        string
	TenantID       string
	WorkspaceID    string
	SlotID         string
	SlotGeneration uint64
	CapabilityID   string
	AdapterKind    composable.AdapterKind
	AccessMode     composable.AccessMode
	ViewPolicy     composable.ViewAccessPolicy
	SlotAlias      string
	ExpiresAt      time.Time
}

type storedSession struct {
	cookieHash [32]byte
	session    BrowserSession
	revoked    bool
}

// SlotAlias computes a deterministic, DNS-label-safe 16-hex host label for one
// (slotID, slotGeneration) pair in control mode so every slot generation gets
// its own browser Origin and host-only Cookie jar (<alias>.<base_domain>:<port>).
func SlotAlias(slotID string, slotGen uint64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("slot-origin-v1:%s:%d", slotID, slotGen)))
	return "s" + hex.EncodeToString(sum[:8]) // 17 chars, starts with letter, valid DNS label
}

// SlotAliasForMode derives an isolated browser Origin alias per
// (slotID, slotGeneration, accessMode). Control grants retain SlotAlias(slotID, slotGen)
// for backwards compatibility, while view grants receive a distinct DNS label
// so view and control sessions on the same slot never share a browser Origin
// or host-only Cookie jar.
func SlotAliasForMode(slotID string, slotGen uint64, mode composable.AccessMode) string {
	if mode == "" || mode == composable.AccessModeControl {
		return SlotAlias(slotID, slotGen)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("slot-origin-v1:%s:%d:%s", slotID, slotGen, mode)))
	return "s" + hex.EncodeToString(sum[:8])
}

const (
	defaultMaxStoredGrants   = 4096
	defaultMaxStoredSessions = 4096
)

type slotRevokeKey struct {
	slotID  string
	slotGen uint64
}

// GrantStore manages hashed one-time Grants and redeemed BrowserSessions.
type GrantStore struct {
	mu           sync.Mutex
	grantTTL     time.Duration
	sessionTTL   time.Duration
	maxGrants    int
	maxSessions  int
	baseDomain   string
	port         int
	clock        func() time.Time
	grantsByID   map[string]*storedGrant
	grantsByHash map[[32]byte]*storedGrant
	sessions     map[string]*storedSession
	sessByHash   map[[32]byte]*storedSession
	revokedSlots map[slotRevokeKey]time.Time
}

// NewGrantStore creates a GrantStore with bounded Grant and Session lifetimes.
func NewGrantStore(baseDomain string, port int, grantTTL, sessionTTL time.Duration, clock func() time.Time) *GrantStore {
	if grantTTL <= 0 {
		grantTTL = 60 * time.Second
	}
	if sessionTTL <= 0 {
		sessionTTL = time.Hour
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &GrantStore{
		grantTTL:     grantTTL,
		sessionTTL:   sessionTTL,
		maxGrants:    defaultMaxStoredGrants,
		maxSessions:  defaultMaxStoredSessions,
		baseDomain:   baseDomain,
		port:         port,
		clock:        clock,
		grantsByID:   make(map[string]*storedGrant),
		grantsByHash: make(map[[32]byte]*storedGrant),
		sessions:     make(map[string]*storedSession),
		sessByHash:   make(map[[32]byte]*storedSession),
		revokedSlots: make(map[slotRevokeKey]time.Time),
	}
}

// SlotOrigin returns the exact allowed HTTP Origin for slotAlias.
func (s *GrantStore) SlotOrigin(slotAlias string) string {
	return fmt.Sprintf("http://%s.%s:%d", slotAlias, s.baseDomain, s.port)
}

// IssueGrant mints a one-time opaque Grant bound strictly to req.
func (s *GrantStore) IssueGrant(req IssueGrantRequest) (IssuedGrant, error) {
	if req.Subject == "" || req.TenantID == "" || req.WorkspaceID == "" || req.SlotID == "" || req.SlotGeneration == 0 || !req.AdapterKind.IsWeb() {
		return IssuedGrant{}, ErrInvalidGrant
	}
	accessMode := req.AccessMode
	if accessMode == "" {
		accessMode = composable.AccessModeControl
	}
	if !accessMode.IsValid() {
		return IssuedGrant{}, ErrInvalidGrant
	}
	viewPolicy := req.ViewPolicy.Clone()
	if len(viewPolicy.AllowMethods) == 0 {
		viewPolicy = composable.DefaultViewPolicyForAdapter(req.AdapterKind)
	}
	rawToken, err := randomOpaqueToken(32)
	if err != nil {
		return IssuedGrant{}, err
	}
	grantID, err := randomPrefixedID("grt-")
	if err != nil {
		return IssuedGrant{}, err
	}
	hash := sha256.Sum256([]byte(rawToken))
	now := s.clock()
	exp := now.Add(s.grantTTL)
	alias := SlotAliasForMode(req.SlotID, req.SlotGeneration, accessMode)

	rec := &storedGrant{
		grantID:        grantID,
		tokenHash:      hash,
		subject:        req.Subject,
		tenantID:       req.TenantID,
		workspaceID:    req.WorkspaceID,
		sessionID:      req.SessionID,
		slotID:         req.SlotID,
		slotGeneration: req.SlotGeneration,
		capabilityID:   req.CapabilityID,
		adapterKind:    req.AdapterKind,
		accessMode:     accessMode,
		viewPolicy:     viewPolicy,
		allowedScope:   req.AllowedScope,
		slotAlias:      alias,
		issuedAt:       now,
		expiresAt:      exp,
	}

	s.mu.Lock()
	s.pruneExpiredLocked(now)
	if _, rev := s.revokedSlots[slotRevokeKey{slotID: req.SlotID, slotGen: req.SlotGeneration}]; rev {
		s.mu.Unlock()
		return IssuedGrant{}, ErrSlotUnavailable
	}
	if _, revAll := s.revokedSlots[slotRevokeKey{slotID: req.SlotID, slotGen: 0}]; revAll {
		s.mu.Unlock()
		return IssuedGrant{}, ErrSlotUnavailable
	}
	if s.maxGrants > 0 && len(s.grantsByID) >= s.maxGrants {
		s.mu.Unlock()
		return IssuedGrant{}, ErrGrantLimitExceed
	}
	s.grantsByID[grantID] = rec
	s.grantsByHash[hash] = rec
	s.mu.Unlock()

	origin := s.SlotOrigin(alias)
	return IssuedGrant{
		GrantID:    grantID,
		Token:      rawToken,
		SlotAlias:  alias,
		Origin:     origin,
		RedeemURL:  origin + "/_sandbox/redeem",
		AccessMode: accessMode,
		ExpiresAt:  exp,
	}, nil
}

// RedeemGrant atomically consumes a one-time Grant token if valid, unexpired,
// unrevoked, and matching hostAlias, returning the minted cookie token and
// BrowserSession metadata.
func (s *GrantStore) RedeemGrant(rawToken, hostAlias string) (cookieToken string, sess BrowserSession, err error) {
	if rawToken == "" || hostAlias == "" {
		return "", BrowserSession{}, ErrInvalidGrant
	}
	hash := sha256.Sum256([]byte(rawToken))
	now := s.clock()

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, exists := s.grantsByHash[hash]
	if !exists || subtle.ConstantTimeCompare(rec.tokenHash[:], hash[:]) != 1 {
		return "", BrowserSession{}, ErrInvalidGrant
	}
	if rec.revoked {
		return "", BrowserSession{}, ErrGrantRevoked
	}
	if rec.consumed {
		return "", BrowserSession{}, ErrGrantConsumed
	}
	if !now.Before(rec.expiresAt) {
		return "", BrowserSession{}, ErrGrantExpired
	}
	if rec.slotAlias != hostAlias {
		return "", BrowserSession{}, ErrForbiddenOrigin
	}
	if _, rev := s.revokedSlots[slotRevokeKey{slotID: rec.slotID, slotGen: rec.slotGeneration}]; rev {
		return "", BrowserSession{}, ErrGrantRevoked
	}
	if _, revAll := s.revokedSlots[slotRevokeKey{slotID: rec.slotID, slotGen: 0}]; revAll {
		return "", BrowserSession{}, ErrGrantRevoked
	}
	s.pruneExpiredLocked(now)
	if s.maxSessions > 0 && len(s.sessions) >= s.maxSessions {
		return "", BrowserSession{}, ErrGrantLimitExceed
	}

	cookieToken, err = randomOpaqueToken(32)
	if err != nil {
		return "", BrowserSession{}, err
	}
	sessID, err := randomPrefixedID("bsess-")
	if err != nil {
		return "", BrowserSession{}, err
	}
	cookieHash := sha256.Sum256([]byte(cookieToken))

	// Atomically consume grant before minting session.
	rec.consumed = true
	sess = BrowserSession{
		SessionID:      sessID,
		GrantID:        rec.grantID,
		Subject:        rec.subject,
		TenantID:       rec.tenantID,
		WorkspaceID:    rec.workspaceID,
		SlotID:         rec.slotID,
		SlotGeneration: rec.slotGeneration,
		CapabilityID:   rec.capabilityID,
		AdapterKind:    rec.adapterKind,
		AccessMode:     rec.accessMode,
		ViewPolicy:     rec.viewPolicy.Clone(),
		SlotAlias:      rec.slotAlias,
		ExpiresAt:      now.Add(s.sessionTTL),
	}
	ss := &storedSession{
		cookieHash: cookieHash,
		session:    sess,
	}
	s.sessions[sessID] = ss
	s.sessByHash[cookieHash] = ss
	rec.mintedSessions = append(rec.mintedSessions, sessID)
	return cookieToken, sess, nil
}

// ValidateCookie verifies the browser session cookie against hostAlias and
// expiry/revocation state.
func (s *GrantStore) ValidateCookie(rawCookie, hostAlias string) (BrowserSession, error) {
	if rawCookie == "" || hostAlias == "" {
		return BrowserSession{}, ErrSessionInvalid
	}
	hash := sha256.Sum256([]byte(rawCookie))
	now := s.clock()

	s.mu.Lock()
	defer s.mu.Unlock()

	ss, exists := s.sessByHash[hash]
	if !exists || subtle.ConstantTimeCompare(ss.cookieHash[:], hash[:]) != 1 {
		return BrowserSession{}, ErrSessionInvalid
	}
	if ss.revoked || !now.Before(ss.session.ExpiresAt) {
		return BrowserSession{}, ErrSessionInvalid
	}
	if ss.session.SlotAlias != hostAlias {
		return BrowserSession{}, ErrForbiddenOrigin
	}
	return ss.session, nil
}

// RevokeGrant revokes a Grant (verifying caller tenant ownership when provided)
// and returns all BrowserSession IDs minted from it so active WebSocket
// connections can be closed immediately.
func (s *GrantStore) RevokeGrant(grantID, tenantID string) ([]string, error) {
	return s.RevokeGrantScoped(grantID, tenantID, false)
}

// RevokeGrantScoped revokes a Grant while optionally restricting view-only
// principals (onlyView=true) so they cannot revoke control-mode grants.
func (s *GrantStore) RevokeGrantScoped(grantID, tenantID string, onlyView bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, exists := s.grantsByID[grantID]
	if !exists {
		return nil, ErrGrantNotFound
	}
	if tenantID != "" && rec.tenantID != tenantID {
		return nil, ErrGrantNotFound
	}
	if onlyView && rec.accessMode != composable.AccessModeView {
		return nil, ErrForbiddenOrigin
	}
	rec.revoked = true
	var revokedSessions []string
	for _, sid := range rec.mintedSessions {
		if ss, ok := s.sessions[sid]; ok {
			ss.revoked = true
			revokedSessions = append(revokedSessions, sid)
		}
	}
	return revokedSessions, nil
}

// RevokeSlot revokes every Grant and BrowserSession bound to (slotID, slotGen).
// When slotGen == 0, all generations of slotID are revoked.
func (s *GrantStore) RevokeSlot(slotID string, slotGen uint64) []string {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.revokedSlots[slotRevokeKey{slotID: slotID, slotGen: slotGen}] = now
	for _, rec := range s.grantsByID {
		if rec.slotID == slotID && (slotGen == 0 || rec.slotGeneration == slotGen) {
			rec.revoked = true
		}
	}
	var revokedSessions []string
	for sid, ss := range s.sessions {
		if ss.session.SlotID == slotID && (slotGen == 0 || ss.session.SlotGeneration == slotGen) {
			ss.revoked = true
			revokedSessions = append(revokedSessions, sid)
		}
	}
	return revokedSessions
}

// ExpireSessions sweeps expired sessions and returns their IDs so active
// long-lived WebSocket connections are terminated on expiry (P0-05).
func (s *GrantStore) ExpireSessions() []string {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()

	var expired []string
	for sid, ss := range s.sessions {
		if !ss.revoked && !now.Before(ss.session.ExpiresAt) {
			ss.revoked = true
			expired = append(expired, sid)
		}
	}
	// P2-B: Reclaim expired grant/session index entries during periodic sweeps
	// (still retaining grantsByID while any minted session remains live).
	s.pruneExpiredLocked(now)
	return expired
}

func (s *GrantStore) pruneExpiredLocked(now time.Time) {
	// P0-9: Separate Grant redemption expiry from revocation-index retention!
	// Expired grants are dropped from grantsByHash once past grace so they
	// cannot be redeemed, but grantsByID MUST remain revocable for as long as
	// ANY browser session minted from that grant is still live!
	cutoff := now.Add(-10 * time.Minute)
	for id, ss := range s.sessions {
		if ss.session.ExpiresAt.Before(cutoff) {
			delete(s.sessions, id)
			delete(s.sessByHash, ss.cookieHash)
		}
	}
	for id, rec := range s.grantsByID {
		if rec.expiresAt.Before(cutoff) {
			delete(s.grantsByHash, rec.tokenHash)
			if !s.hasRetainedSessionLocked(rec) {
				delete(s.grantsByID, id)
			}
		}
	}
	slotCutoff := now.Add(-(s.sessionTTL + 10*time.Minute))
	for sk, revAt := range s.revokedSlots {
		if revAt.Before(slotCutoff) {
			delete(s.revokedSlots, sk)
		}
	}
}

func (s *GrantStore) hasRetainedSessionLocked(rec *storedGrant) bool {
	for _, sid := range rec.mintedSessions {
		if _, exists := s.sessions[sid]; exists {
			return true
		}
	}
	return false
}

func randomOpaqueToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func randomPrefixedID(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

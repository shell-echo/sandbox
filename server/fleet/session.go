package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

const maxBearerTokenBytes = 8 << 10 // 8 KiB aligned with OIDC compact JWS ceiling (L-02)

type cookieState int

const (
	cookieAbsent cookieState = iota
	cookieSingle
	cookieInvalid
)

type sessionCheckState int

const (
	sessionUnauthenticated sessionCheckState = iota
	sessionValid
	sessionStoreError
)

// sessionStoreRepoAdapter bridges legacy in-process SessionStore into SessionRepository.
type sessionStoreRepoAdapter struct {
	store SessionStore
}

func (a *sessionStoreRepoAdapter) Create(_ context.Context, sessionID string, sess SessionRecord) error {
	if !a.store.Create(sessionID, sess) {
		return ErrSessionCapacity
	}
	return nil
}

func (a *sessionStoreRepoAdapter) GetAndTouch(_ context.Context, sessionID string) (SessionRecord, bool, error) {
	sess, ok := a.store.Get(sessionID)
	return sess, ok, nil
}

func (a *sessionStoreRepoAdapter) IsActive(_ context.Context, sessionKey string) (bool, error) {
	return a.store.HasSessionKey(sessionKey), nil
}

func (a *sessionStoreRepoAdapter) Revoke(_ context.Context, sessionID string) error {
	a.store.Delete(sessionID)
	return nil
}

func (a *sessionStoreRepoAdapter) PurgeInvalid(_ context.Context, isValid func(SessionRecord) bool) error {
	a.store.PurgeInvalid(isValid)
	return nil
}

func (a *sessionStoreRepoAdapter) Count(_ context.Context) (int, error) {
	return a.store.Len(), nil
}

func (a *sessionStoreRepoAdapter) Close() {
	if closer, ok := a.store.(interface{ Close() }); ok {
		closer.Close()
	}
}

type memorySessionStore struct {
	mu        sync.Mutex
	records   map[[32]byte]SessionRecord
	maximum   int
	idleTTL   time.Duration
	clock     func() time.Time
	onEvict   func(sessionKey string)
	nextTimer *time.Timer
	closed    bool
}

func newMemorySessionStore(maximum int, idleTTL time.Duration, clock func() time.Time, onEvict func(sessionKey string)) *memorySessionStore {
	return &memorySessionStore{
		records: make(map[[32]byte]SessionRecord),
		maximum: maximum,
		idleTTL: idleTTL,
		clock:   clock,
		onEvict: onEvict,
	}
}

func sessionKeyHex(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

func (s *memorySessionStore) Create(sessionID string, sess SessionRecord) bool {
	s.mu.Lock()
	evicted := s.purgeExpiredLocked()
	if s.closed || len(s.records) >= s.maximum {
		s.scheduleNextExpiryLocked()
		s.mu.Unlock()
		s.notifyEvicted(evicted)
		return false
	}
	sum := sha256.Sum256([]byte(sessionID))
	if sess.SessionKey == "" {
		sess.SessionKey = hex.EncodeToString(sum[:])
	}
	s.records[sum] = sess
	s.scheduleNextExpiryLocked()
	s.mu.Unlock()
	s.notifyEvicted(evicted)
	return true
}

func (s *memorySessionStore) Get(sessionID string) (SessionRecord, bool) {
	s.mu.Lock()
	key := sha256.Sum256([]byte(sessionID))
	sess, ok := s.records[key]
	if !ok {
		s.mu.Unlock()
		return SessionRecord{}, false
	}
	now := s.clock().UTC()
	// Expire at exact idleTTL boundary (>=) as well as ExpiresAt (capped by upstream JWT exp).
	if !now.Before(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) >= s.idleTTL {
		delete(s.records, key)
		evictedKey := sess.SessionKey
		if evictedKey == "" {
			evictedKey = hex.EncodeToString(key[:])
		}
		s.scheduleNextExpiryLocked()
		s.mu.Unlock()
		s.notifyEvicted([]string{evictedKey})
		return SessionRecord{}, false
	}
	sess.LastSeenAt = now
	if sess.SessionKey == "" {
		sess.SessionKey = hex.EncodeToString(key[:])
	}
	s.records[key] = sess
	s.scheduleNextExpiryLocked()
	s.mu.Unlock()
	return sess, true
}

func (s *memorySessionStore) Delete(sessionID string) {
	s.mu.Lock()
	key := sha256.Sum256([]byte(sessionID))
	sess, existed := s.records[key]
	delete(s.records, key)
	evictedKey := sess.SessionKey
	if evictedKey == "" {
		evictedKey = hex.EncodeToString(key[:])
	}
	s.scheduleNextExpiryLocked()
	s.mu.Unlock()
	if existed {
		s.notifyEvicted([]string{evictedKey})
	}
}

func (s *memorySessionStore) HasSessionKey(sessionKey string) bool {
	if sessionKey == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock().UTC()
	for _, sess := range s.records {
		if sess.SessionKey == sessionKey {
			return now.Before(sess.ExpiresAt) && now.Sub(sess.LastSeenAt) < s.idleTTL
		}
	}
	return false
}

func (s *memorySessionStore) Close() {
	s.mu.Lock()
	s.closed = true
	if s.nextTimer != nil {
		s.nextTimer.Stop()
		s.nextTimer = nil
	}
	s.mu.Unlock()
}

func (s *memorySessionStore) scheduleNextExpiryLocked() {
	if s.nextTimer != nil {
		s.nextTimer.Stop()
		s.nextTimer = nil
	}
	if s.closed || len(s.records) == 0 {
		return
	}
	var earliest time.Time
	for _, sess := range s.records {
		exp := sess.ExpiresAt
		idleExp := sess.LastSeenAt.Add(s.idleTTL)
		if idleExp.Before(exp) {
			exp = idleExp
		}
		if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
		}
	}
	wait := earliest.Sub(s.clock().UTC())
	if wait < 10*time.Millisecond {
		wait = 10 * time.Millisecond
	}
	s.nextTimer = time.AfterFunc(wait, s.PurgeExpired)
}

func (s *memorySessionStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

func (s *memorySessionStore) purgeExpiredLocked() []string {
	now := s.clock().UTC()
	var evicted []string
	for k, sess := range s.records {
		if !now.Before(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) >= s.idleTTL {
			delete(s.records, k)
			ek := sess.SessionKey
			if ek == "" {
				ek = hex.EncodeToString(k[:])
			}
			evicted = append(evicted, ek)
		}
	}
	return evicted
}

func (s *memorySessionStore) PurgeExpired() {
	s.mu.Lock()
	evicted := s.purgeExpiredLocked()
	s.scheduleNextExpiryLocked()
	s.mu.Unlock()
	s.notifyEvicted(evicted)
}

func (s *memorySessionStore) PurgeInvalid(isValid func(SessionRecord) bool) {
	s.mu.Lock()
	evicted := s.purgeExpiredLocked()
	for k, sess := range s.records {
		if !isValid(sess) {
			delete(s.records, k)
			ek := sess.SessionKey
			if ek == "" {
				ek = hex.EncodeToString(k[:])
			}
			evicted = append(evicted, ek)
		}
	}
	s.scheduleNextExpiryLocked()
	s.mu.Unlock()
	s.notifyEvicted(evicted)
}

func (s *memorySessionStore) notifyEvicted(keys []string) {
	if s.onEvict == nil || len(keys) == 0 {
		return
	}
	for _, k := range keys {
		s.onEvict(k)
	}
}

type loginRateLimiter struct {
	mu         sync.Mutex
	tokens     float64
	capacity   float64
	ratePerSec float64
	lastRefill time.Time
	clock      func() time.Time
}

func (l *loginRateLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock().UTC()
	elapsed := now.Sub(l.lastRefill).Seconds()
	if elapsed < 0 {
		l.lastRefill = now
	} else if elapsed > 0 {
		l.tokens += elapsed * l.ratePerSec
		if l.tokens > l.capacity {
			l.tokens = l.capacity
		}
		l.lastRefill = now
	}
	if l.tokens < 1.0 {
		return false
	}
	l.tokens -= 1.0
	return true
}

func (s *Server) purgeRevokedSessions() {
	if s == nil || s.sessionRepo == nil || s.auth == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.sessionRepo.PurgeInvalid(ctx, func(sess SessionRecord) bool {
		_, ok := s.auth.ValidateSessionPrincipal(
			sess.Principal.TokenHash,
			sess.Principal.Subject,
			sess.Principal.CredentialGeneration,
		)
		return ok
	}); err != nil && s.onError != nil {
		s.onError("fleet_session_purge_failed")
	}
}

// handleAuthMode returns a minimal public indicator ("bearer" or "mtls") so
// the login shell can render certificate sign-in without leaking config (M-02).
func (s *Server) handleAuthMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	if r.URL.RawQuery != "" {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "unexpected query parameters")
		return
	}
	mode := "bearer"
	if s.tlsMode {
		if _, isMTLS := s.auth.(ClientCertAuthenticator); isMTLS {
			mode = "mtls"
		}
	}
	s.observeOutcome("ok")
	writeJSONOrHead(w, r.Method, http.StatusOK, map[string]string{"auth_mode": mode})
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	if r.URL.RawQuery != "" {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "unexpected query parameters")
		return
	}
	sid, state := parseSessionCookie(r, s.cookieName)
	if state == cookieSingle {
		if sess, valid, err := s.sessionRepo.GetAndTouch(r.Context(), sid); err == nil && valid {
			if s.matchesMTLSClientCert(r, sess) {
				if _, active := s.auth.ValidateSessionPrincipal(sess.Principal.TokenHash, sess.Principal.Subject, sess.Principal.CredentialGeneration); active {
					http.Redirect(w, r, "/", http.StatusSeeOther)
					return
				}
			}
			_ = s.sessionRepo.Revoke(r.Context(), sid)
			http.SetCookie(w, s.expiredSessionCookie())
		} else if err == nil {
			http.SetCookie(w, s.expiredSessionCookie())
		}
	} else if state == cookieInvalid {
		http.SetCookie(w, s.expiredSessionCookie())
	}
	s.serveEmbeddedAsset(w, r, "assets/login.html", "text/html; charset=utf-8")
}

func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_QUERY", "unexpected query parameters")
		return
	}
	if !s.hasExactOrigin(r) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_ORIGIN_REJECTED", "exact Origin header is required")
		return
	}
	prevSID, prevState := parseSessionCookie(r, s.cookieName)
	if prevState == cookieInvalid {
		s.observeOutcome("bad_request")
		http.SetCookie(w, s.expiredSessionCookie())
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_COOKIE", "duplicate or malformed session cookie")
		return
	}
	if !s.loginLimiter.allow() {
		s.observeOutcome("rate_limited")
		w.Header().Set("Retry-After", "6")
		writeJSONError(w, http.StatusTooManyRequests, "FLEET_RATE_LIMITED", "too many authentication attempts")
		return
	}

	if err := validateEmptyOrEmptyJSONBody(w, r); err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", "request body must be empty or {} JSON")
		return
	}

	var (
		principal      fleetcore.AdminPrincipal
		valid          bool
		leafCertSHA256 [32]byte
		hasLeafCert    bool
	)
	if len(r.Header.Values("Authorization")) == 0 && s.tlsMode && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if mtlsAuth, ok := s.auth.(ClientCertAuthenticator); ok {
			leaf := r.TLS.PeerCertificates[0]
			principal, valid = mtlsAuth.AuthenticateClientCert(leaf)
			if valid && len(leaf.Raw) > 0 {
				leafCertSHA256 = sha256.Sum256(leaf.Raw)
				hasLeafCert = true
			}
		}
	} else {
		token, ok := extractBearerToken(r.Header.Values("Authorization"))
		r.Header.Del("Authorization")
		if !ok {
			s.observeOutcome("unauthenticated")
			w.Header().Set("WWW-Authenticate", `Bearer realm="sandbox-fleet"`)
			writeJSONError(w, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "valid fleet administrator credentials are required")
			return
		}
		principal, valid = s.auth.Authenticate(token)
		token = ""
	}
	if !valid {
		s.observeOutcome("unauthenticated")
		w.Header().Set("WWW-Authenticate", `Bearer realm="sandbox-fleet"`)
		writeJSONError(w, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "valid fleet administrator credentials are required")
		return
	}
	if principal.Role != fleetcore.RoleFleetAdmin || !principal.HasScope(fleetcore.ScopeFleetRead) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required fleet_admin role or fleet:read scope")
		return
	}

	now := s.clock().UTC()
	expiresAt := now.Add(s.sessionTTL)
	// H-04: Cap browser session lifetime to the upstream credential's exact
	// expiration (e.g. OIDC JWT exp) without extending via auth clock skew.
	if !principal.ExpiresAt.IsZero() {
		credExp := principal.ExpiresAt.UTC()
		if !credExp.After(now) {
			s.observeOutcome("unauthenticated")
			w.Header().Set("WWW-Authenticate", `Bearer realm="sandbox-fleet"`)
			writeJSONError(w, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "upstream credential has expired")
			return
		}
		if credExp.Before(expiresAt) {
			expiresAt = credExp
		}
	}

	// Anti-session-fixation: revoke any valid prior single session cookie.
	if prevState == cookieSingle {
		if err := s.sessionRepo.Revoke(r.Context(), prevSID); err != nil {
			s.observeOutcome("error")
			writeJSONError(w, http.StatusServiceUnavailable, "FLEET_SESSION_UNAVAILABLE", "session service unavailable")
			return
		}
	}

	sessionID, err := randomToken(s.random)
	if err != nil {
		s.observeOutcome("error")
		writeJSONError(w, http.StatusServiceUnavailable, "FLEET_SESSION_UNAVAILABLE", "session service unavailable")
		return
	}
	csrfToken, err := randomToken(s.random)
	if err != nil {
		s.observeOutcome("error")
		writeJSONError(w, http.StatusServiceUnavailable, "FLEET_SESSION_UNAVAILABLE", "session service unavailable")
		return
	}
	sess := SessionRecord{
		SessionKey:     sessionKeyHex(sessionID),
		Principal:      principal,
		LeafCertSHA256: leafCertSHA256,
		HasLeafCert:    hasLeafCert,
		CSRFToken:      csrfToken,
		CSRFDigest:     sha256.Sum256([]byte(csrfToken)),
		CreatedAt:      now,
		LastSeenAt:     now,
		ExpiresAt:      expiresAt,
	}
	if err := s.sessionRepo.Create(r.Context(), sessionID, sess); err != nil {
		if errors.Is(err, ErrSessionCapacity) {
			s.observeOutcome("overloaded")
			writeJSONError(w, http.StatusServiceUnavailable, "FLEET_SESSION_CAPACITY", "session capacity is exhausted")
			return
		}
		s.observeOutcome("error")
		writeJSONError(w, http.StatusServiceUnavailable, "FLEET_SESSION_UNAVAILABLE", "session service unavailable")
		return
	}
	if _, stillValid := s.auth.ValidateSessionPrincipal(principal.TokenHash, principal.Subject, principal.CredentialGeneration); !stillValid {
		_ = s.sessionRepo.Revoke(r.Context(), sessionID)
		s.observeOutcome("unauthenticated")
		w.Header().Set("WWW-Authenticate", `Bearer realm="sandbox-fleet"`)
		writeJSONError(w, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "credentials were revoked during authentication")
		return
	}

	http.SetCookie(w, s.newSessionCookie(sessionID, now, sess.ExpiresAt))
	s.observeOutcome("ok")
	writeJSON(w, http.StatusCreated, s.sessionResponseDoc(sess))
}

func (s *Server) handleAuthenticatedSession(w http.ResponseWriter, r *http.Request, sessionID string, sess SessionRecord) {
	if r.URL.RawQuery != "" {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "unexpected query parameters")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.observeOutcome("ok")
		writeJSON(w, http.StatusOK, s.sessionResponseDoc(sess))
	case http.MethodDelete:
		if !s.hasExactOrigin(r) {
			s.observeOutcome("forbidden")
			writeJSONError(w, http.StatusForbidden, "FLEET_ORIGIN_REJECTED", "exact Origin header is required")
			return
		}
		if !verifyCSRF(r, sess) {
			s.observeOutcome("forbidden")
			writeJSONError(w, http.StatusForbidden, "FLEET_CSRF_REJECTED", "valid X-CSRF-Token header is required")
			return
		}
		// M18 + M21: Revoke in shared SessionRepository FIRST. If distributed
		// revoke fails, tear down local streams and return 503 WITHOUT clearing
		// the browser cookie so the operator can retry logout until Redis revokes.
		// Once distributed revoke succeeds, run post-revoke local teardown (which
		// bumps per-session revoke seq AFTER Redis state is gone) and clear cookie.
		if err := s.sessionRepo.Revoke(r.Context(), sessionID); err != nil {
			s.revokeSessionBoundResources(sess.SessionKey)
			if s.onError != nil {
				s.onError("fleet_session_revoke_failed")
			}
			s.observeOutcome("error")
			writeJSONError(w, http.StatusServiceUnavailable, "FLEET_SESSION_UNAVAILABLE", "failed to revoke session across replicas")
			return
		}
		s.revokeSessionBoundResources(sess.SessionKey)
		http.SetCookie(w, s.expiredSessionCookie())
		s.observeOutcome("ok")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		s.observeOutcome("method_not_allowed")
		writeJSONError(w, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "method not allowed")
	}
}

// matchesMTLSClientCert enforces continuous mTLS peer-certificate binding on
// every authenticated request when ClientCertAuthenticator is active (H-05).
func (s *Server) matchesMTLSClientCert(r *http.Request, sess SessionRecord) bool {
	if !s.tlsMode {
		return true
	}
	mtlsAuth, isMTLS := s.auth.(ClientCertAuthenticator)
	if !isMTLS {
		return true
	}
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	now := s.clock().UTC()
	if leaf == nil || len(leaf.Raw) == 0 || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	if sess.HasLeafCert {
		leafSum := sha256.Sum256(leaf.Raw)
		if subtle.ConstantTimeCompare(leafSum[:], sess.LeafCertSHA256[:]) != 1 {
			return false
		}
	}
	certPrincipal, ok := mtlsAuth.AuthenticateClientCert(leaf)
	if !ok {
		return false
	}
	return certPrincipal.Subject == sess.Principal.Subject && certPrincipal.TokenHash == sess.Principal.TokenHash
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (string, SessionRecord, sessionCheckState) {
	sessionID, state := parseSessionCookie(r, s.cookieName)
	if state != cookieSingle {
		if state == cookieInvalid {
			http.SetCookie(w, s.expiredSessionCookie())
		}
		return "", SessionRecord{}, sessionUnauthenticated
	}
	sess, ok, err := s.sessionRepo.GetAndTouch(r.Context(), sessionID)
	if err != nil {
		if s.onError != nil {
			s.onError("fleet_session_store_error")
		}
		return "", SessionRecord{}, sessionStoreError
	}
	if !ok {
		http.SetCookie(w, s.expiredSessionCookie())
		return "", SessionRecord{}, sessionUnauthenticated
	}
	if !s.matchesMTLSClientCert(r, sess) {
		_ = s.sessionRepo.Revoke(r.Context(), sessionID)
		s.revokeSessionBoundResources(sess.SessionKey)
		http.SetCookie(w, s.expiredSessionCookie())
		return "", SessionRecord{}, sessionUnauthenticated
	}
	livePrincipal, ok := s.auth.ValidateSessionPrincipal(
		sess.Principal.TokenHash,
		sess.Principal.Subject,
		sess.Principal.CredentialGeneration,
	)
	if !ok {
		_ = s.sessionRepo.Revoke(r.Context(), sessionID)
		s.revokeSessionBoundResources(sess.SessionKey)
		http.SetCookie(w, s.expiredSessionCookie())
		return "", SessionRecord{}, sessionUnauthenticated
	}
	if len(livePrincipal.Scopes) > 0 {
		livePrincipal.ExpiresAt = sess.Principal.ExpiresAt
		sess.Principal = livePrincipal
	} else {
		sess.Principal.Role = livePrincipal.Role
		sess.Principal.CredentialGeneration = livePrincipal.CredentialGeneration
	}
	if sess.SessionKey == "" {
		sess.SessionKey = sessionKeyHex(sessionID)
	}
	return sessionID, sess, sessionValid
}

func (s *Server) newSessionCookie(value string, now, expires time.Time) *http.Cookie {
	maxAge := int(expires.Sub(now).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	return &http.Cookie{
		Name:     s.cookieName,
		Value:    value,
		Path:     "/",
		Secure:   s.secureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  expires,
		MaxAge:   maxAge,
	}
}

func (s *Server) expiredSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name:     s.cookieName,
		Value:    "",
		Path:     "/",
		Secure:   s.secureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	}
}

func (s *Server) sessionResponseDoc(sess SessionRecord) map[string]any {
	return map[string]any{
		"csrf_token":   sess.CSRFToken,
		"expires_at":   sess.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"capabilities": s.capabilitiesFor(sess.Principal),
		"principal": map[string]any{
			"subject": sess.Principal.Subject,
			"role":    sess.Principal.Role,
			"scopes":  sess.Principal.Scopes,
		},
	}
}

func verifyCSRF(r *http.Request, sess SessionRecord) bool {
	values := r.Header.Values("X-CSRF-Token")
	if len(values) != 1 || values[0] == "" {
		return false
	}
	digest := sha256.Sum256([]byte(values[0]))
	return subtle.ConstantTimeCompare(digest[:], sess.CSRFDigest[:]) == 1
}

func validateEmptyOrEmptyJSONBody(w http.ResponseWriter, r *http.Request) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes))
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	cts := r.Header.Values("Content-Type")
	if len(cts) != 1 {
		return errors.New("non-empty body requires a single Content-Type: application/json header")
	}
	mediaType, _, err := mime.ParseMediaType(cts[0])
	if err != nil || mediaType != "application/json" {
		return errors.New("non-empty body must be application/json")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("request body must be an empty JSON object {}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var empty struct{}
	if err := dec.Decode(&empty); err != nil {
		return err
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func extractBearerToken(values []string) (string, bool) {
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false
	}
	token := strings.TrimPrefix(values[0], "Bearer ")
	if token == "" || len(token) > maxBearerTokenBytes || strings.ContainsAny(token, " \t\r\n,") {
		return "", false
	}
	return token, true
}

func parseSessionCookie(r *http.Request, name string) (string, cookieState) {
	rawMatches := 0
	for _, hdr := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(hdr, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, _, hasEq := strings.Cut(part, "=")
			if hasEq && strings.TrimSpace(k) == name {
				rawMatches++
			}
		}
	}
	if rawMatches == 0 {
		return "", cookieAbsent
	}
	if rawMatches > 1 {
		return "", cookieInvalid
	}

	var val string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			val = c.Value
			count++
		}
	}
	if count != 1 || len(val) < 32 || len(val) > 128 || strings.ContainsAny(val, " \t\r\n,;") {
		return "", cookieInvalid
	}
	return val, cookieSingle
}

func randomToken(src io.Reader) (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(src, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

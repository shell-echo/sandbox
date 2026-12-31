package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/secretfile"
)

const (
	defaultHTTPListenAddr        = "127.0.0.1:8090"
	defaultMaxHTTPSessions       = 128
	defaultSessionIdleTTL        = 30 * time.Minute
	defaultSSEKeepaliveInterval  = 15 * time.Second
	maxAuthTokenFileBytes        = 4096
	httpShutdownGracePeriod      = 5 * time.Second
	mcpSessionIDHeader           = "Mcp-Session-Id"
	mcpProtocolVersionHeader     = "MCP-Protocol-Version"
	mcpEndpointPath              = "/mcp"
	streamableHTTPReadBodyWindow = 30 * time.Second
)

type streamableHTTPConfig struct {
	ListenAddr           string
	AuthTokenFile        string
	AuthToken            string // populated from AuthTokenFile or directly in unit tests
	AllowedOrigins       []string
	AllowedHosts         []string
	TLSCertFile          string
	TLSKeyFile           string
	AllowInsecureHTTP    bool
	MaxSessions          int
	SessionIdleTTL       time.Duration
	SSEKeepaliveInterval time.Duration
	PollInterval         time.Duration
}

func isLoopbackListenHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "0.0.0.0" || h == "::" || h == "*" {
		return false
	}
	return isLoopbackHost(h)
}

func isWildcardListenHost(host string) bool {
	h := strings.TrimSpace(host)
	return h == "" || h == "0.0.0.0" || h == "::"
}

func parseStrictOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "*" {
		return "", fmt.Errorf("invalid origin %q: wildcard and empty origins are forbidden", raw)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("invalid origin %q: scheme must be http or https", raw)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("invalid origin %q: must be scheme://host[:port] without path, userinfo, query, or fragment", raw)
	}
	if u.Path == "/" {
		return "", fmt.Errorf("invalid origin %q: must not include trailing slash", raw)
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || strings.HasSuffix(hostname, ".") {
		return "", fmt.Errorf("invalid origin %q: invalid host", raw)
	}
	if port := u.Port(); port != "" {
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid origin %q: invalid port", raw)
		}
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func parseHostHeader(rawHost string) (hostname string, ok bool) {
	raw := strings.TrimSpace(rawHost)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/@\\") {
		return "", false
	}
	if strings.HasPrefix(raw, "[") {
		// Bracketed IPv6 literal with optional :port.
		end := strings.IndexByte(raw, ']')
		if end <= 1 {
			return "", false
		}
		ipStr := raw[1:end]
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return "", false
		}
		rest := raw[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", false
			}
			p, err := strconv.Atoi(rest[1:])
			if err != nil || p < 1 || p > 65535 {
				return "", false
			}
		}
		return strings.ToLower(ip.String()), true
	}
	if strings.Count(raw, ":") == 1 {
		h, portStr, err := net.SplitHostPort(raw)
		if err != nil || h == "" {
			return "", false
		}
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return "", false
		}
		raw = h
	} else if strings.Contains(raw, ":") {
		// Unbracketed IPv6 literal without port.
		ip := net.ParseIP(raw)
		if ip == nil {
			return "", false
		}
		return strings.ToLower(ip.String()), true
	}
	lower := strings.ToLower(raw)
	if lower == "" || strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".") || strings.Contains(lower, "..") {
		return "", false
	}
	if ip := net.ParseIP(lower); ip != nil {
		return strings.ToLower(ip.String()), true
	}
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
		if !valid {
			return "", false
		}
	}
	return lower, true
}

func validateStreamableHTTPConfig(cfg *streamableHTTPConfig) error {
	if cfg == nil {
		return errors.New("missing streamable HTTP configuration")
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = defaultHTTPListenAddr
	}
	listenHost, listenPortStr, err := net.SplitHostPort(strings.TrimSpace(cfg.ListenAddr))
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: must be host:port", cfg.ListenAddr)
	}
	port, pErr := strconv.Atoi(listenPortStr)
	if pErr != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid --listen port %q", listenPortStr)
	}

	if strings.TrimSpace(cfg.AuthTokenFile) != "" {
		raw, rErr := secretfile.Read(strings.TrimSpace(cfg.AuthTokenFile), maxAuthTokenFileBytes)
		if rErr != nil {
			return fmt.Errorf("invalid --auth-token-file: %w", rErr)
		}
		tok := strings.TrimSpace(string(raw))
		clear(raw)
		if tok == "" {
			return errors.New("invalid --auth-token-file: token file is empty")
		}
		cfg.AuthToken = tok
	} else {
		cfg.AuthToken = strings.TrimSpace(cfg.AuthToken)
	}

	hasCert := strings.TrimSpace(cfg.TLSCertFile) != ""
	hasKey := strings.TrimSpace(cfg.TLSKeyFile) != ""
	if hasCert != hasKey {
		return errors.New("--tls-cert-file and --tls-key-file must both be provided together")
	}

	if !isLoopbackListenHost(listenHost) {
		if cfg.AuthToken == "" {
			return errors.New("refusing to bind non-loopback streamable-http listener without --auth-token-file")
		}
		if (!hasCert || !hasKey) && !cfg.AllowInsecureHTTP {
			return errors.New("refusing to bind non-loopback plaintext streamable-http listener without --tls-cert-file and --tls-key-file (or explicit --allow-insecure-http)")
		}
	}

	normalizedOrigins := make([]string, 0, len(cfg.AllowedOrigins))
	seenOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, rawOrigin := range cfg.AllowedOrigins {
		if strings.TrimSpace(rawOrigin) == "" {
			continue
		}
		canon, oErr := parseStrictOrigin(rawOrigin)
		if oErr != nil {
			return oErr
		}
		if _, dup := seenOrigins[canon]; !dup {
			seenOrigins[canon] = struct{}{}
			normalizedOrigins = append(normalizedOrigins, canon)
		}
	}
	cfg.AllowedOrigins = normalizedOrigins

	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxHTTPSessions
	}
	if cfg.SessionIdleTTL <= 0 {
		cfg.SessionIdleTTL = defaultSessionIdleTTL
	}
	if cfg.SSEKeepaliveInterval <= 0 {
		cfg.SSEKeepaliveInterval = defaultSSEKeepaliveInterval
	}
	if cfg.PollInterval < 0 {
		return errors.New("invalid --poll-interval: must be >= 0")
	}
	return nil
}

type mcpSession struct {
	id              string
	protocolVersion string
	createdAt       time.Time

	mu         sync.Mutex
	lastActive time.Time
	closed     bool
	nextReqSeq uint64
	inflight   map[string]*inflightCancel
	allCtxs    map[uint64]context.CancelFunc
	sseActive  bool
	sseCancel  context.CancelFunc
}

func (sess *mcpSession) touch(now time.Time) {
	sess.mu.Lock()
	sess.lastActive = now
	sess.mu.Unlock()
}

func (sess *mcpSession) isExpired(now time.Time, ttl time.Duration) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.closed || now.Sub(sess.lastActive) > ttl
}

func (sess *mcpSession) registerRequest(rpcIDKey string, cancel context.CancelFunc) (seq uint64, entry *inflightCancel, ok bool) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return 0, nil, false
	}
	sess.nextReqSeq++
	seq = sess.nextReqSeq
	sess.allCtxs[seq] = cancel
	if rpcIDKey != "" {
		entry = &inflightCancel{cancel: cancel}
		sess.inflight[rpcIDKey] = entry
	}
	return seq, entry, true
}

func (sess *mcpSession) unregisterRequest(seq uint64, rpcIDKey string, entry *inflightCancel) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	delete(sess.allCtxs, seq)
	if rpcIDKey != "" && sess.inflight[rpcIDKey] == entry {
		delete(sess.inflight, rpcIDKey)
	}
}

func (sess *mcpSession) cancelRPCID(rawID json.RawMessage) {
	key := normalizeRPCID(rawID)
	if key == "" {
		return
	}
	sess.mu.Lock()
	entry := sess.inflight[key]
	sess.mu.Unlock()
	if entry != nil && entry.cancel != nil {
		entry.cancel()
	}
}

func (sess *mcpSession) acquireSSE(cancel context.CancelFunc) (acquired bool, closed bool) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return false, true
	}
	if sess.sseActive {
		return false, false
	}
	sess.sseActive = true
	sess.sseCancel = cancel
	return true, false
}

func (sess *mcpSession) releaseSSE() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.sseActive = false
	sess.sseCancel = nil
}

func (sess *mcpSession) close() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	cancels := make([]context.CancelFunc, 0, len(sess.allCtxs)+1)
	for _, fn := range sess.allCtxs {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	if sess.sseCancel != nil {
		cancels = append(cancels, sess.sseCancel)
	}
	clear(sess.allCtxs)
	clear(sess.inflight)
	sess.sseActive = false
	sess.sseCancel = nil
	sess.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
}

func generateSessionID() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

type streamableHTTPHandler struct {
	srv                  *server
	authToken            []byte
	allowedOrigins       map[string]struct{}
	allowedHosts         map[string]struct{}
	allowLoopbackHosts   bool
	allowIPLiteralHosts  bool
	maxSessions          int
	sessionIdleTTL       time.Duration
	sseKeepaliveInterval time.Duration
	now                  func() time.Time

	sessionsMu sync.Mutex
	sessions   map[string]*mcpSession

	stopReaper func()
}

func newStreamableHTTPHandler(srv *server, cfg streamableHTTPConfig) (*streamableHTTPHandler, error) {
	if srv == nil {
		return nil, errors.New("nil MCP server")
	}
	if err := validateStreamableHTTPConfig(&cfg); err != nil {
		return nil, err
	}
	listenHost, _, _ := net.SplitHostPort(strings.TrimSpace(cfg.ListenAddr))

	origins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		origins[o] = struct{}{}
	}
	hosts := make(map[string]struct{}, len(cfg.AllowedHosts)+2)
	for _, rawH := range cfg.AllowedHosts {
		if canon, ok := parseHostHeader(rawH); ok {
			hosts[canon] = struct{}{}
		}
	}
	allowLoopback := false
	allowIPLiterals := false
	switch {
	case isLoopbackListenHost(listenHost):
		allowLoopback = true
	case isWildcardListenHost(listenHost):
		allowLoopback = true
		allowIPLiterals = true
	default:
		if canon, ok := parseHostHeader(listenHost); ok {
			hosts[canon] = struct{}{}
		}
	}

	h := &streamableHTTPHandler{
		srv:                  srv,
		authToken:            []byte(cfg.AuthToken),
		allowedOrigins:       origins,
		allowedHosts:         hosts,
		allowLoopbackHosts:   allowLoopback,
		allowIPLiteralHosts:  allowIPLiterals,
		maxSessions:          cfg.MaxSessions,
		sessionIdleTTL:       cfg.SessionIdleTTL,
		sseKeepaliveInterval: cfg.SSEKeepaliveInterval,
		now:                  time.Now,
		sessions:             make(map[string]*mcpSession),
	}

	reapInterval := min(max(cfg.SessionIdleTTL/2, 50*time.Millisecond), time.Minute)
	reapCtx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(reapInterval)
		defer ticker.Stop()
		for {
			select {
			case <-reapCtx.Done():
				return
			case <-ticker.C:
				h.reapExpiredSessions()
			}
		}
	}()
	var once sync.Once
	h.stopReaper = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	return h, nil
}

func (h *streamableHTTPHandler) Close() {
	if h.stopReaper != nil {
		h.stopReaper()
	}
	h.sessionsMu.Lock()
	toClose := make([]*mcpSession, 0, len(h.sessions))
	for id, sess := range h.sessions {
		toClose = append(toClose, sess)
		delete(h.sessions, id)
	}
	h.sessionsMu.Unlock()
	for _, sess := range toClose {
		sess.close()
	}
}

func (h *streamableHTTPHandler) isHostAllowed(rawHost string) bool {
	hostname, ok := parseHostHeader(rawHost)
	if !ok {
		return false
	}
	if _, exact := h.allowedHosts[hostname]; exact {
		return true
	}
	if h.allowLoopbackHosts && isLoopbackHost(hostname) {
		return true
	}
	if h.allowIPLiteralHosts && net.ParseIP(hostname) != nil {
		return true
	}
	return false
}

func (h *streamableHTTPHandler) checkBearerAuth(r *http.Request) bool {
	if len(h.authToken) == 0 {
		return true
	}
	authVals := r.Header.Values("Authorization")
	if len(authVals) != 1 {
		return false
	}
	authHdr := authVals[0]
	if len(authHdr) < 7 || !strings.EqualFold(authHdr[:7], "Bearer ") {
		return false
	}
	provided := []byte(authHdr[7:])
	if len(provided) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(provided, h.authToken) == 1
}

func (h *streamableHTTPHandler) reapExpiredSessions() {
	now := h.now()
	h.sessionsMu.Lock()
	var expired []*mcpSession
	for id, sess := range h.sessions {
		if sess.isExpired(now, h.sessionIdleTTL) {
			expired = append(expired, sess)
			delete(h.sessions, id)
		}
	}
	h.sessionsMu.Unlock()
	for _, sess := range expired {
		sess.close()
	}
}

func (h *streamableHTTPHandler) createSession(protocolVersion string) (*mcpSession, error) {
	now := h.now()
	id, err := generateSessionID()
	if err != nil {
		return nil, err
	}
	h.sessionsMu.Lock()
	var expired []*mcpSession
	for sid, sess := range h.sessions {
		if sess.isExpired(now, h.sessionIdleTTL) {
			expired = append(expired, sess)
			delete(h.sessions, sid)
		}
	}
	if len(h.sessions) >= h.maxSessions {
		h.sessionsMu.Unlock()
		for _, sess := range expired {
			sess.close()
		}
		return nil, errTooManySessions
	}
	sess := &mcpSession{
		id:              id,
		protocolVersion: protocolVersion,
		createdAt:       now,
		lastActive:      now,
		inflight:        make(map[string]*inflightCancel),
		allCtxs:         make(map[uint64]context.CancelFunc),
	}
	h.sessions[id] = sess
	h.sessionsMu.Unlock()
	for _, e := range expired {
		e.close()
	}
	return sess, nil
}

var errTooManySessions = errors.New("maximum concurrent MCP sessions reached")

func (h *streamableHTTPHandler) lookupSession(id string) (*mcpSession, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false
	}
	now := h.now()
	h.sessionsMu.Lock()
	sess, ok := h.sessions[id]
	if !ok {
		h.sessionsMu.Unlock()
		return nil, false
	}
	if sess.isExpired(now, h.sessionIdleTTL) {
		delete(h.sessions, id)
		h.sessionsMu.Unlock()
		sess.close()
		return nil, false
	}
	h.sessionsMu.Unlock()
	sess.touch(now)
	return sess, true
}

func (h *streamableHTTPHandler) deleteSession(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	h.sessionsMu.Lock()
	sess, ok := h.sessions[id]
	if ok {
		delete(h.sessions, id)
	}
	h.sessionsMu.Unlock()
	if !ok {
		return false
	}
	sess.close()
	return true
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
}

func writeRPCJSON(w http.ResponseWriter, status int, resp *rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *streamableHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")

	if r.URL.Path != mcpEndpointPath {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	// 1. Anti-DNS-rebinding strict Host validation.
	if !h.isHostAllowed(r.Host) {
		writeJSONError(w, http.StatusForbidden, "forbidden host")
		return
	}

	// 2. Strict Origin validation (reject unknown Origin with 403; allow absent Origin for non-browser CLI/SDK clients).
	originVals := r.Header.Values("Origin")
	if len(originVals) > 1 {
		hdr.Add("Vary", "Origin")
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}
	rawOrigin := ""
	if len(originVals) == 1 {
		rawOrigin = strings.TrimSpace(originVals[0])
	}
	matchedOrigin := ""
	if rawOrigin != "" {
		hdr.Add("Vary", "Origin")
		canonOrigin, oErr := parseStrictOrigin(rawOrigin)
		if oErr != nil {
			writeJSONError(w, http.StatusForbidden, "forbidden origin")
			return
		}
		if _, ok := h.allowedOrigins[canonOrigin]; !ok {
			writeJSONError(w, http.StatusForbidden, "forbidden origin")
			return
		}
		matchedOrigin = canonOrigin
		hdr.Set("Access-Control-Allow-Origin", matchedOrigin)
		hdr.Set("Access-Control-Expose-Headers", mcpSessionIDHeader+", "+mcpProtocolVersionHeader)
	}

	// 3. OPTIONS CORS preflight: strict allowlisted origins only (NEVER '*').
	if r.Method == http.MethodOptions {
		if matchedOrigin == "" {
			writeJSONError(w, http.StatusForbidden, "origin not allowlisted for CORS")
			return
		}
		hdr.Add("Vary", "Access-Control-Request-Method")
		hdr.Add("Vary", "Access-Control-Request-Headers")
		hdr.Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		hdr.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, "+mcpSessionIDHeader+", "+mcpProtocolVersionHeader+", Last-Event-ID")
		hdr.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// 4. Constant-time Bearer token auth.
	if !h.checkBearerAuth(r) {
		hdr.Set("WWW-Authenticate", `Bearer realm="sandbox-mcp"`)
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	switch r.Method {
	case http.MethodPost:
		h.handlePost(w, r)
	case http.MethodGet:
		h.handleGetSSE(w, r)
	case http.MethodDelete:
		h.handleDelete(w, r)
	default:
		hdr.Set("Allow", "GET, POST, DELETE, OPTIONS")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func extractSingleSessionIDHeader(r *http.Request) (string, bool) {
	vals := r.Header.Values(mcpSessionIDHeader)
	if len(vals) != 1 {
		return "", false
	}
	id := strings.TrimSpace(vals[0])
	return id, id != ""
}

func validateMCPProtocolVersionHeader(r *http.Request) bool {
	v := strings.TrimSpace(r.Header.Get(mcpProtocolVersionHeader))
	if v == "" {
		return true
	}
	return v == mcpProtocolVersion || v == mcpLegacyProtocolVersion
}

func acceptsEventStream(accept string) bool {
	trimmed := strings.TrimSpace(accept)
	if trimmed == "" {
		return true
	}
	for _, part := range strings.Split(trimmed, ",") {
		mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		if mt == "text/event-stream" || mt == "*/*" || mt == "text/*" {
			return true
		}
	}
	return false
}

func isJSONRPCNotification(req rpcRequest) bool {
	if len(bytes.TrimSpace(req.ID)) == 0 {
		return true
	}
	return strings.HasPrefix(req.Method, "notifications/")
}

func (h *streamableHTTPHandler) handlePost(w http.ResponseWriter, r *http.Request) {
	if rawCT := strings.TrimSpace(r.Header.Get("Content-Type")); rawCT != "" {
		mt, _, err := mime.ParseMediaType(rawCT)
		if err != nil || mt != "application/json" {
			writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
	} else {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(streamableHTTPReadBodyWindow))
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPRequestBytes)
	rawBody, readErr := io.ReadAll(r.Body)
	_ = rc.SetReadDeadline(time.Time{})
	if readErr != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(readErr, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	var req rpcRequest
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	if err := dec.Decode(&req); err != nil {
		writeRPCJSON(w, http.StatusBadRequest, &rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeRPCJSON(w, http.StatusBadRequest, &rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		writeRPCJSON(w, http.StatusBadRequest, &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid request"}})
		return
	}

	if req.Method == "initialize" {
		if strings.TrimSpace(r.Header.Get(mcpSessionIDHeader)) != "" {
			writeJSONError(w, http.StatusBadRequest, "initialize must not include an existing Mcp-Session-Id")
			return
		}
		resp := h.srv.handleRequest(r.Context(), req)
		negotiated := mcpProtocolVersion
		if resp != nil {
			if m, ok := resp.Result.(map[string]any); ok {
				if pv, ok := m["protocolVersion"].(string); ok && pv != "" {
					negotiated = pv
				}
			}
		}
		sess, err := h.createSession(negotiated)
		if err != nil {
			if errors.Is(err, errTooManySessions) {
				writeJSONError(w, http.StatusServiceUnavailable, "too many active MCP sessions")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "failed to create MCP session")
			return
		}
		w.Header().Set(mcpSessionIDHeader, sess.id)
		w.Header().Set(mcpProtocolVersionHeader, sess.protocolVersion)
		writeRPCJSON(w, http.StatusOK, resp)
		return
	}

	if !validateMCPProtocolVersionHeader(r) {
		writeJSONError(w, http.StatusBadRequest, "unsupported MCP-Protocol-Version")
		return
	}

	sessionID, hasSession := extractSingleSessionIDHeader(r)
	if !hasSession {
		writeJSONError(w, http.StatusBadRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, ok := h.lookupSession(sessionID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "unknown or expired MCP session")
		return
	}

	if req.Method == "notifications/cancelled" {
		var params struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(req.Params, &params) == nil {
			sess.cancelRPCID(params.RequestID)
		}
		w.Header().Set(mcpSessionIDHeader, sess.id)
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if isJSONRPCNotification(req) {
		w.Header().Set(mcpSessionIDHeader, sess.id)
		w.WriteHeader(http.StatusAccepted)
		return
	}

	reqCtx, cancel := context.WithCancel(r.Context())
	rpcIDKey := normalizeRPCID(req.ID)
	seq, entry, registered := sess.registerRequest(rpcIDKey, cancel)
	if !registered {
		cancel()
		writeJSONError(w, http.StatusNotFound, "MCP session closed")
		return
	}
	defer func() {
		sess.unregisterRequest(seq, rpcIDKey, entry)
		cancel()
	}()

	resp := h.srv.handleRequest(reqCtx, req)
	sess.touch(h.now())
	if resp == nil {
		w.Header().Set(mcpSessionIDHeader, sess.id)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set(mcpSessionIDHeader, sess.id)
	w.Header().Set(mcpProtocolVersionHeader, sess.protocolVersion)
	writeRPCJSON(w, http.StatusOK, resp)
}

func (h *streamableHTTPHandler) handleGetSSE(w http.ResponseWriter, r *http.Request) {
	if !validateMCPProtocolVersionHeader(r) {
		writeJSONError(w, http.StatusBadRequest, "unsupported MCP-Protocol-Version")
		return
	}
	if !acceptsEventStream(r.Header.Get("Accept")) {
		writeJSONError(w, http.StatusNotAcceptable, "Accept must allow text/event-stream")
		return
	}
	sessionID, hasSession := extractSingleSessionIDHeader(r)
	if !hasSession {
		writeJSONError(w, http.StatusBadRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, ok := h.lookupSession(sessionID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "unknown or expired MCP session")
		return
	}

	streamCtx, streamCancel := context.WithCancel(r.Context())
	acquired, closed := sess.acquireSSE(streamCancel)
	if closed {
		streamCancel()
		writeJSONError(w, http.StatusNotFound, "MCP session closed")
		return
	}
	if !acquired {
		streamCancel()
		writeJSONError(w, http.StatusConflict, "session already has an active SSE stream")
		return
	}
	defer func() {
		sess.releaseSSE()
		streamCancel()
	}()

	sub := h.srv.subscribeNotifications()
	defer sub.Unsubscribe()

	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache, no-store")
	hdr.Set("X-Accel-Buffering", "no")
	hdr.Set(mcpSessionIDHeader, sess.id)
	hdr.Set(mcpProtocolVersionHeader, sess.protocolVersion)
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	if _, err := io.WriteString(w, ": connected\n\n"); err != nil {
		return
	}
	_ = rc.Flush()

	ticker := time.NewTicker(h.sseKeepaliveInterval)
	defer ticker.Stop()

	var eventSeq uint64
	for {
		select {
		case <-streamCtx.Done():
			return
		case notif, open := <-sub.C():
			if !open {
				return
			}
			raw, err := json.Marshal(notif)
			if err != nil {
				continue
			}
			eventSeq++
			if _, err := fmt.Fprintf(w, "id: %d\nevent: message\ndata: %s\n\n", eventSeq, raw); err != nil {
				return
			}
			_ = rc.Flush()
			sess.touch(h.now())
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (h *streamableHTTPHandler) handleDelete(w http.ResponseWriter, r *http.Request) {
	sessionID, hasSession := extractSingleSessionIDHeader(r)
	if !hasSession {
		writeJSONError(w, http.StatusBadRequest, "missing Mcp-Session-Id header")
		return
	}
	if !h.deleteSession(sessionID) {
		writeJSONError(w, http.StatusNotFound, "unknown or expired MCP session")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func extractTLSCertHostnames(cert tls.Certificate) []string {
	if len(cert.Certificate) == 0 {
		return nil
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil
		}
		leaf = parsed
	}
	var out []string
	for _, dnsName := range leaf.DNSNames {
		if !strings.Contains(dnsName, "*") {
			out = append(out, dnsName)
		}
	}
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func (s *server) serveStreamableHTTP(ctx context.Context, cfg streamableHTTPConfig) error {
	if err := validateStreamableHTTPConfig(&cfg); err != nil {
		return err
	}
	var tlsCfg *tls.Config
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("load TLS keypair: %w", err)
		}
		cfg.AllowedHosts = append(cfg.AllowedHosts, extractTLSCertHostnames(cert)...)
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
	}

	handler, err := newStreamableHTTPHandler(s, cfg)
	if err != nil {
		return err
	}
	defer handler.Close()

	if cfg.PollInterval > 0 {
		s.SetPollInterval(cfg.PollInterval)
	}
	stopPoller := s.startCapabilityPoller(ctx)
	defer stopPoller()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case serveErr := <-errCh:
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	case <-ctx.Done():
		// Close all active MCP sessions (SSE streams + in-flight requests) first
		// so Shutdown completes promptly without hanging on open SSE connections.
		handler.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), httpShutdownGracePeriod)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	}
}

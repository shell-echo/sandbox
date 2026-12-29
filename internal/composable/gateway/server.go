package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // RFC 6455 Sec-WebSocket-Accept mandates SHA-1
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
)

const (
	rfc6455GUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSHandshakeBytes  = 64 << 10
	maxWSNon101BodyBytes = 64 << 10
)

// SlotEndpoint describes a currently active, verified capability slot reachable
// over its host-isolated Unix Domain Socket.
type SlotEndpoint struct {
	WorkspaceID    string
	SlotID         string
	SlotGeneration uint64
	CapabilityID   string
	AdapterKind    composable.AdapterKind
	SocketRelDir   string
	ExpectedUID    uint32
	ExpectedGID    uint32
	ContainerPID   int
}

// SlotResolver verifies that a (tenantID, workspaceID, slotID, slotGeneration)
// tuple is still Ready and returns its authoritative server-registered UDS target.
type SlotResolver interface {
	ResolveLiveSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (SlotEndpoint, error)
}

// DialSlotFunc opens a verified stream connection to the target slot's UDS.
type DialSlotFunc func(ctx context.Context, ep SlotEndpoint) (net.Conn, error)

// ServerConfig configures the dedicated Composable Web Gateway listener.
type ServerConfig struct {
	Host                  string
	Port                  int
	BaseDomain            string
	GrantTTL              time.Duration
	SessionTTL            time.Duration
	MaxRequestBodyBytes   int64
	MaxConnectionsPerSlot int
	IdleTimeout           time.Duration
	Resolver              SlotResolver
	DialSlot              DialSlotFunc
	OnRevokeSlot          func(slotID string, slotGen uint64)
	Clock                 func() time.Time
}

// Server serves browser-facing Composable Web capabilities on its own dedicated
// Origin (<slot-alias>.<base_domain>:<port>), completely decoupled from the
// Local management API listener, with real-time WebSocket revocation.
type Server struct {
	cfg    ServerConfig
	grants *GrantStore
	conns  *ActiveConnRegistry
	http   *http.Server

	stopOnce  sync.Once
	stopSweep chan struct{}
	sweepWG   sync.WaitGroup
}

// NewServer builds a validated Gateway Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Host == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, errors.New("gateway host and valid port are required")
	}
	if cfg.BaseDomain == "" {
		cfg.BaseDomain = "localhost"
	}
	if cfg.Resolver == nil || cfg.DialSlot == nil {
		return nil, errors.New("gateway slot resolver and UDS dialer are required")
	}
	if cfg.MaxRequestBodyBytes <= 0 {
		cfg.MaxRequestBodyBytes = 32 << 20
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}

	grants := NewGrantStore(cfg.BaseDomain, cfg.Port, cfg.GrantTTL, cfg.SessionTTL, cfg.Clock)
	revokedRetention := grants.sessionTTL + 10*time.Minute
	if revokedRetention < defaultRevokedRetention {
		revokedRetention = defaultRevokedRetention
	}
	s := &Server{
		cfg:       cfg,
		grants:    grants,
		conns:     NewActiveConnRegistryWithOptions(cfg.MaxConnectionsPerSlot, revokedRetention, cfg.Clock),
		stopSweep: make(chan struct{}),
	}
	s.http = &http.Server{
		Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       cfg.IdleTimeout,
		// ReadTimeout/WriteTimeout stay 0 so streaming & WebSocket upgrades are
		// governed by active connection revocation and bounded per-request limits.
	}
	return s, nil
}

// IssueGrant mints a one-time Grant bound to req.
func (s *Server) IssueGrant(req IssueGrantRequest) (IssuedGrant, error) {
	return s.grants.IssueGrant(req)
}

// RevokeGrant immediately revokes a Grant, invalidates its browser sessions,
// and actively closes all live WebSocket connections minted from it.
func (s *Server) RevokeGrant(grantID, tenantID string) error {
	return s.RevokeGrantScoped(grantID, tenantID, false)
}

// RevokeGrantScoped revokes a Grant while optionally enforcing view-only scope
// restrictions (onlyView=true blocks revoking control-mode grants).
func (s *Server) RevokeGrantScoped(grantID, tenantID string, onlyView bool) error {
	sessIDs, err := s.grants.RevokeGrantScoped(grantID, tenantID, onlyView)
	if err != nil {
		return err
	}
	for _, sid := range sessIDs {
		s.conns.RevokeSession(sid)
	}
	return nil
}

// RevokeSlot immediately revokes every Grant/Session bound to (slotID, slotGen),
// terminates all active WebSocket connections, and closes the slot's transport pool.
func (s *Server) RevokeSlot(slotID string, slotGen uint64) {
	sessIDs := s.grants.RevokeSlot(slotID, slotGen)
	for _, sid := range sessIDs {
		s.conns.RevokeSession(sid)
	}
	s.conns.RevokeSlot(slotID, slotGen)
	if s.cfg.OnRevokeSlot != nil {
		s.cfg.OnRevokeSlot(slotID, slotGen)
	}
}

// HasActiveSlot reports whether any live HTTP stream or WebSocket connection
// is currently attached to (slotID, slotGen) through the Web Gateway.
func (s *Server) HasActiveSlot(slotID string, slotGen uint64) bool {
	if s == nil || s.conns == nil {
		return false
	}
	return s.conns.HasActiveSlot(slotID, slotGen)
}

// Startup starts the HTTP gateway listener and background session-expiry sweeper.
func (s *Server) Startup(ctx context.Context) error {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.http.Addr)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("bind composable gateway: %w", err)
	}
	stopClosing := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopClosing()

	s.sweepWG.Add(1)
	go s.expirySweepLoop()

	if err := s.http.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !(ctx.Err() != nil && errors.Is(err, net.ErrClosed)) {
		return fmt.Errorf("serve composable gateway: %w", err)
	}
	return nil
}

// Shutdown gracefully stops the gateway, terminates active WebSocket tunnels
// and HTTP streams, closes all upstream UDS transports, and bounds all drain
// waits by ctx. Safe for concurrent or repeated invocation (P2-A, P1-02).
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.stopOnce.Do(func() {
		close(s.stopSweep)
	})
	s.conns.BeginClose()
	httpErr := s.http.Shutdown(ctx)
	waitErr := s.conns.Wait(ctx)
	sweepDone := make(chan struct{})
	go func() {
		s.sweepWG.Wait()
		close(sweepDone)
	}()
	select {
	case <-sweepDone:
	case <-ctx.Done():
		return errors.Join(httpErr, waitErr, ctx.Err())
	}
	return errors.Join(httpErr, waitErr)
}

func (s *Server) expirySweepLoop() {
	defer s.sweepWG.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopSweep:
			return
		case <-ticker.C:
			for _, sid := range s.grants.ExpireSessions() {
				s.conns.RevokeSession(sid)
			}
			s.conns.PruneRevoked()
		}
	}
}

// ServeHTTP enforces strict Host/Origin isolation, Grant exchange, Session
// Cookie authentication, CSRF/CSWSH defense, and per-slot UDS proxying.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setGatewaySecurityHeaders(w)

	alias, ok := s.extractSlotAlias(r.Host)
	if !ok {
		http.Error(w, "invalid slot host", http.StatusForbidden)
		return
	}

	if r.URL.Path == "/_sandbox/redeem" {
		s.handleRedeem(w, r, alias)
		return
	}

	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sess, err := s.grants.ValidateCookie(cookie.Value, alias)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, ErrForbiddenOrigin) {
			status = http.StatusForbidden
		}
		http.Error(w, "session invalid or revoked", status)
		return
	}

	expectedOrigin := s.grants.SlotOrigin(alias)
	isWS := isWebSocketUpgrade(r)
	if isWS {
		// Strict CSWSH defense: WebSocket upgrades MUST supply an exact matching
		// Origin header (rejecting missing, "null", or cross-origin requests).
		origin := r.Header.Get("Origin")
		if origin == "" || origin == "null" || !strings.EqualFold(origin, expectedOrigin) {
			http.Error(w, "forbidden websocket origin", http.StatusForbidden)
			return
		}
	} else if isStateMutatingMethod(r.Method) {
		// Strict fail-closed CSRF defense for state-mutating HTTP requests:
		// require exact matching Origin OR (when Origin is omitted) Sec-Fetch-Site: same-origin.
		origin := r.Header.Get("Origin")
		if origin != "" {
			if origin == "null" || !strings.EqualFold(origin, expectedOrigin) {
				http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
				return
			}
		} else if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			http.Error(w, "forbidden request missing origin proof", http.StatusForbidden)
			return
		}
	}

	adapter, ok := AdapterFor(sess.AdapterKind)
	if !ok {
		http.Error(w, "unsupported capability adapter", http.StatusForbidden)
		return
	}
	if err := adapter.ValidatePath(r.URL.Path, r.URL.EscapedPath()); err != nil {
		http.Error(w, "path blocked by protocol adapter", http.StatusForbidden)
		return
	}
	if sess.AccessMode == composable.AccessModeView {
		if err := enforceViewPolicy(r, isWS, sess.ViewPolicy); err != nil {
			http.Error(w, "operation forbidden in read-only view mode", http.StatusForbidden)
			return
		}
	}

	// Re-verify live slot readiness & generation with control plane before dialing.
	ep, err := s.cfg.Resolver.ResolveLiveSlot(r.Context(), sess.TenantID, sess.WorkspaceID, sess.SlotID, sess.SlotGeneration)
	if err != nil {
		http.Error(w, "capability slot unavailable", http.StatusForbidden)
		return
	}

	if isWS {
		s.proxyWebSocket(w, r, sess, ep, adapter, expectedOrigin)
		return
	}
	s.proxyHTTP(w, r, sess, ep, adapter, expectedOrigin)
}

func (s *Server) handleRedeem(w http.ResponseWriter, r *http.Request, alias string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Reject explicitly hostile browser contexts (Origin: null or cross-site fetch, P1-12).
	if r.Header.Get("Origin") == "null" || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.Error(w, "forbidden redeem origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var token string
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		var body struct {
			Grant string `json:"grant"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			http.Error(w, "invalid redeem payload", http.StatusBadRequest)
			return
		}
		token = strings.TrimSpace(body.Grant)
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid redeem form", http.StatusBadRequest)
			return
		}
		token = strings.TrimSpace(r.PostFormValue("grant"))
	}

	cookieVal, sess, err := s.grants.RedeemGrant(token, alias)
	if err != nil {
		status := http.StatusForbidden
		switch {
		case errors.Is(err, ErrInvalidGrant):
			status = http.StatusUnauthorized
		case errors.Is(err, ErrGrantLimitExceed):
			status = http.StatusTooManyRequests
		}
		http.Error(w, "grant redemption rejected", status)
		return
	}

	// Host-only cookie (Domain intentionally omitted!) pins session strictly to
	// <slot-alias>.<base_domain> so sibling slots cannot read or overwrite it.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    cookieVal,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) proxyHTTP(w http.ResponseWriter, r *http.Request, sess BrowserSession, ep SlotEndpoint, adapter ProtocolAdapter, slotOrigin string) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBodyBytes)

	// P1-E / P1-02: Register a per-request cancel handle AND downstream deadline
	// abort callback tied to (SessionID, SlotID, SlotGen) so revoking a Grant or
	// shutting down immediately aborts BOTH upstream fetches and stalled
	// downstream client writes without affecting other sessions on the same slot.
	reqCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	rc := http.NewResponseController(w)
	unregister, allowed := s.conns.RegisterHTTPStream(sess.SessionID, ep.SlotID, ep.SlotGeneration, cancel, func() {
		now := time.Now()
		_ = rc.SetWriteDeadline(now)
		_ = rc.SetReadDeadline(now)
	})
	if !allowed {
		http.Error(w, "session revoked", http.StatusForbidden)
		return
	}
	defer unregister()

	// P1-09: Re-resolve live slot identity (including fresh ContainerPID) on every
	// new UDS dial rather than caching initial PID in a transport closure.
	tr, err := s.conns.TransportForSlot(ep.SlotID, ep.SlotGeneration, s.cfg.IdleTimeout, func(ctx context.Context) (net.Conn, error) {
		freshEP, resolveErr := s.cfg.Resolver.ResolveLiveSlot(ctx, sess.TenantID, sess.WorkspaceID, sess.SlotID, sess.SlotGeneration)
		if resolveErr != nil {
			return nil, resolveErr
		}
		return s.cfg.DialSlot(ctx, freshEP)
	})
	if err != nil {
		http.Error(w, "capability slot unavailable", http.StatusForbidden)
		return
	}

	proxy := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL = &url.URL{
				Scheme:   "http",
				Host:     r.Host,
				Path:     r.URL.Path,
				RawPath:  r.URL.RawPath,
				RawQuery: r.URL.RawQuery,
			}
			pr.Out.Header.Del("Upgrade")
			pr.Out.Header.Del("Connection")
			adapter.SanitizeUpstreamRequest(pr.Out, r.Host)
			mode := sess.AccessMode
			if !mode.IsValid() {
				mode = composable.AccessModeView
			}
			pr.Out.Header.Set(accessModeHeaderName, string(mode))
			if mode == composable.AccessModeView && sess.ViewPolicy.InjectReadOnlyBanner {
				// Request uncompressed upstream HTML so the read-only badge can
				// be injected cleanly without decompressing arbitrary payloads.
				// Paired with DisableCompression: true on the upstream Transport,
				// any upstream that still returns gzip retains Content-Encoding
				// so injectReadOnlyBanner safely skips it.
				pr.Out.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := adapter.SanitizeUpstreamResponse(resp, slotOrigin); err != nil {
				return err
			}
			if sess.AccessMode == composable.AccessModeView && sess.ViewPolicy.InjectReadOnlyBanner {
				if err := injectReadOnlyBanner(resp); err != nil {
					return err
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			if reqCtx.Err() != nil {
				return
			}
			http.Error(rw, "upstream capability unavailable", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r.WithContext(reqCtx))
}

func (s *Server) proxyWebSocket(w http.ResponseWriter, r *http.Request, sess BrowserSession, ep SlotEndpoint, adapter ProtocolAdapter, slotOrigin string) {
	// P0-10 / P0-E: Strict RFC 6455 §4.1 handshake request validation.
	if r.Method != http.MethodGet {
		http.Error(w, "websocket upgrade requires GET", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "websocket upgrade request must not carry a body", http.StatusBadRequest)
		return
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	decodedKey, keyErr := base64.StdEncoding.DecodeString(wsKey)
	if keyErr != nil || len(decodedKey) != 16 || r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "invalid websocket handshake request", http.StatusBadRequest)
		return
	}
	expectedAccept := computeWebSocketAccept(wsKey)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return
	}

	upstreamConn, err := s.cfg.DialSlot(r.Context(), ep)
	if err != nil {
		http.Error(w, "upstream capability unavailable", http.StatusBadGateway)
		return
	}

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	pair := &connPair{client: clientConn, upstream: upstreamConn}
	unregister, allowed := s.conns.Register(sess.SessionID, ep.SlotID, ep.SlotGeneration, pair)
	if !allowed {
		_ = pair.Close()
		return
	}
	defer func() {
		unregister()
		_ = pair.Close()
	}()

	// Bounded handshake deadline and byte budget while exchanging and sanitizing
	// the HTTP 101 Upgrade response (P0-10, P0-E).
	handshakeDeadline := time.Now().Add(10 * time.Second)
	_ = upstreamConn.SetDeadline(handshakeDeadline)
	_ = clientConn.SetDeadline(handshakeDeadline)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Body = http.NoBody
	outReq.ContentLength = 0
	outReq.TransferEncoding = nil
	outReq.Header.Del("Content-Length")
	outReq.Header.Del("Transfer-Encoding")
	adapter.SanitizeUpstreamRequest(outReq, r.Host)
	wsMode := sess.AccessMode
	if !wsMode.IsValid() {
		wsMode = composable.AccessModeView
	}
	outReq.Header.Set(accessModeHeaderName, string(wsMode))
	if err := outReq.Write(upstreamConn); err != nil {
		return
	}

	// Cap total bytes read during HTTP handshake parsing to maxWSHandshakeBytes.
	limitedUp := &io.LimitedReader{R: upstreamConn, N: maxWSHandshakeBytes}
	upReader := bufio.NewReaderSize(limitedUp, 16<<10)
	upResp, err := http.ReadResponse(upReader, outReq)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if err := adapter.SanitizeUpstreamResponse(upResp, slotOrigin); err != nil {
		_ = upResp.Body.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	if upResp.StatusCode != http.StatusSwitchingProtocols {
		// Non-101 response: keep handshake deadline and forward a strictly bounded
		// sanitized body before closing (P0-E).
		bodyBytes, _ := io.ReadAll(io.LimitReader(upResp.Body, maxWSNon101BodyBytes))
		_ = upResp.Body.Close()
		upResp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		upResp.ContentLength = int64(len(bodyBytes))
		upResp.TransferEncoding = nil
		upResp.Header.Del("Transfer-Encoding")
		upResp.Header.Set("Connection", "close")
		applyGatewaySecurityHeaders(upResp.Header)
		_ = upResp.Write(clientConn)
		return
	}

	// RFC 6455 §4.2.2 strict 101 Switching Protocols validation: require
	// Upgrade: websocket, Connection: upgrade, and matching Sec-WebSocket-Accept.
	gotAccept := strings.TrimSpace(upResp.Header.Get("Sec-WebSocket-Accept"))
	if !strings.EqualFold(strings.TrimSpace(upResp.Header.Get("Upgrade")), "websocket") ||
		!headerHasToken(upResp.Header.Values("Connection"), "upgrade") ||
		subtle.ConstantTimeCompare([]byte(gotAccept), []byte(expectedAccept)) != 1 {
		_ = upResp.Body.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	// Write sanitized 101 Switching Protocols status line & headers within deadline.
	upResp.Body = http.NoBody
	if err := upResp.Write(clientConn); err != nil {
		return
	}

	// Only clear deadline AFTER valid 101 handshake has been written to client.
	_ = upstreamConn.SetDeadline(time.Time{})
	_ = clientConn.SetDeadline(time.Time{})

	// Flush any buffered bytes from both directions, then pipe raw connections
	// (bypassing the handshake LimitedReader so the WebSocket stream is unbounded).
	errCh := make(chan error, 2)
	go func() {
		if clientBuf.Reader.Buffered() > 0 {
			if _, err := io.CopyN(upstreamConn, clientBuf.Reader, int64(clientBuf.Reader.Buffered())); err != nil {
				errCh <- err
				return
			}
		}
		_, err := io.Copy(upstreamConn, clientConn)
		errCh <- err
	}()
	go func() {
		if upReader.Buffered() > 0 {
			if _, err := io.CopyN(clientConn, upReader, int64(upReader.Buffered())); err != nil {
				errCh <- err
				return
			}
		}
		_, err := io.Copy(clientConn, upstreamConn)
		errCh <- err
	}()

	<-errCh
	_ = pair.Close()
	<-errCh
}

func computeWebSocketAccept(key string) string {
	h := sha1.New() //nolint:gosec // RFC 6455 Sec-WebSocket-Accept
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, rfc6455GUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerHasToken(values []string, token string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

type connPair struct {
	once     sync.Once
	client   net.Conn
	upstream net.Conn
}

func (p *connPair) Close() error {
	var err error
	p.once.Do(func() {
		err = errors.Join(p.client.Close(), p.upstream.Close())
	})
	return err
}

func (s *Server) extractSlotAlias(hostHeader string) (string, bool) {
	host, portStr, err := net.SplitHostPort(hostHeader)
	if err != nil {
		return "", false
	}
	if portStr != strconv.Itoa(s.cfg.Port) {
		return "", false
	}
	suffix := "." + strings.ToLower(s.cfg.BaseDomain)
	lowerHost := strings.ToLower(host)
	if !strings.HasSuffix(lowerHost, suffix) {
		return "", false
	}
	alias := strings.TrimSuffix(lowerHost, suffix)
	if alias == "" || strings.Contains(alias, ".") || len(alias) > 32 {
		return "", false
	}
	return alias, true
}

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, tok := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			return true
		}
	}
	return false
}

func isStateMutatingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func setGatewaySecurityHeaders(w http.ResponseWriter) {
	applyGatewaySecurityHeaders(w.Header())
}

func applyGatewaySecurityHeaders(h http.Header) {
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Service-Worker-Allowed", "/")
}

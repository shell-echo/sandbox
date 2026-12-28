// Package fleet provides the optional, hardened HTTP server and embedded
// zero-CDN static console UI for the Sandbox Fleet Console (ADR 0059).
//
// Security boundaries:
//   - Never imports server/api/middleware (cannot inherit fail-open RequireScope).
//   - Protected pages, static console assets (/assets/*), and read-only APIs
//     (/api/v1/*) share one mandatory fail-closed session verification gate.
//   - Strict Host allowlist (anti-DNS-rebinding), exact Origin and Sec-Fetch-Site
//     checks, CSRF verification on logout, and strict CSP/no-store headers.
//   - Zero lifecycle write routes (GET/HEAD only on /api/v1/*).
package fleet

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/server"
)

//go:embed assets/*
var embeddedAssets embed.FS

const (
	soloSessionCookieName       = "sandbox_fleet_session"
	enterpriseSessionCookieName = "__Host-sandbox_fleet_session"

	maxLoginBodyBytes       = 1024
	defaultSessionTTL       = 30 * time.Minute
	defaultIdleTTL          = 15 * time.Minute
	defaultMaxSessions      = 64
	defaultMaxConcurrentReq = 32
	defaultMaxLiveWSConns   = 16
	defaultMaxMediaStreams  = 8
	defaultPlaybackGrantTTL = 5 * time.Minute
	maxStoredPlaybackGrants = 512
	defaultLoginRatePerMin  = 10
	defaultLoginBurst       = 5
)

type playbackGrantKey struct {
	sessionKey   string
	actorSubject string
	recordingRef string
}

type playbackGrant struct {
	auditMu        sync.Mutex // serializes first-delivery durable audit commit across concurrent Range GETs (C-02)
	grantID        string
	reason         string
	ticketID       string
	approvalDigest string // N03: preserved for Range chunk delegation evidence
	expiresAt      time.Time
	pending        bool // N02: true until durable audit commits; hidden from GET /video while pending
	streamAudited  bool
	ctx            context.Context
	cancel         context.CancelFunc
	timer          *time.Timer
}

func (g *playbackGrant) revoke() {
	if g == nil {
		return
	}
	if g.timer != nil {
		g.timer.Stop()
	}
	if g.cancel != nil {
		g.cancel()
	}
}

// CapabilityOptions controls which independently opt-in Phase 2 Fleet
// capabilities are exposed by Server (ADR 0060). Every flag defaults to false.
type CapabilityOptions struct {
	OpsEnabled                bool
	FramePreviewEnabled       bool
	FrameRequireBreakGlass    bool
	LiveEnabled               bool
	LiveAllowTakeover         bool
	LiveRequireBreakGlass     bool
	PlaybackEnabled           bool
	PlaybackAllowControl      bool
	PlaybackRequireBreakGlass bool
}

// Options configures a standalone Fleet Console HTTP/HTTPS server.
type Options struct {
	Host                  string
	Port                  int
	Listener              net.Listener // optional pre-bound TCP listener
	AllowedOrigins        []string
	TLSMode               bool        // Enterprise production HTTPS mode (ADR 0064); requires non-nil TLSConfig
	TLSConfig             *tls.Config // required when TLSMode is true
	Authenticator         AdminIdentityVerifier
	Projection            InventoryReader
	Capabilities          CapabilityOptions
	Ops                   fleetcore.OpsController       // optional (Phase 2A)
	Frames                fleetcore.FramePreviewer      // optional (Phase 2B)
	Live                  fleetcore.LiveController      // optional (Phase 2B)
	Recordings            fleetcore.RecordingController // optional (Phase 2B)
	BreakGlass            fleetcore.BreakGlassVerifier  // cryptographic dual-approval verifier (mandatory in Enterprise TLSMode when RequireBreakGlass is set)
	Audit                 *fleetcore.AuditLedger        // optional (Phase 2A/2B; mandatory in Enterprise when capabilities enabled)
	Metrics               HTTPMetrics                   // optional; defaults to Projection's metrics if available
	Sessions              SessionStore                  // optional legacy in-process store; defaults to bounded in-memory store
	SessionRepo           SessionRepository             // optional context-aware HA session store (takes precedence over Sessions, ADR 0065)
	OnError               func(category string)
	SessionTTL            time.Duration
	IdleTTL               time.Duration
	MaxSessions           int
	MaxConcurrentRequests int
	Clock                 func() time.Time
	Random                io.Reader
}

// Server serves the optional Fleet Console UI and API.
type Server struct {
	addr            string
	tlsMode         bool
	tlsConfig       *tls.Config
	cookieName      string
	secureCookie    bool
	allowedOrigins  map[string]struct{}
	allowedHosts    map[string]struct{}
	auth            AdminIdentityVerifier
	projection      InventoryReader
	caps            CapabilityOptions
	ops             fleetcore.OpsController
	frames          fleetcore.FramePreviewer
	live            fleetcore.LiveController
	recordings      fleetcore.RecordingController
	breakglass      fleetcore.BreakGlassVerifier
	audit           *fleetcore.AuditLedger
	metrics         HTTPMetrics
	onError         func(category string)
	sessionTTL      time.Duration
	sessions        SessionStore
	sessionRepo     SessionRepository
	loginLimiter    *loginRateLimiter
	concurrencySem  chan struct{}
	liveWSSem       chan struct{}
	mediaStreamSem  chan struct{}
	clock           func() time.Time
	random          io.Reader
	unregReload     func()
	unregRevoke     func()
	unregRecInvalid func()

	playbackMu       sync.Mutex
	sessionRevokeSeq map[string]uint64 // M18/M19: per-session revoke counter (no cross-admin interference)
	revokePruneGen   uint64            // M18: prevents 0->1->0 wrap after map pruning
	recInvalidSeq    map[string]uint64 // M13: per-recordingRef invalidation counter (prevents post-eviction grant commit)
	recPruneGen      uint64            // M13: prevents 0->1->0 wrap after recInvalidSeq pruning
	playbackGrants   map[playbackGrantKey]*playbackGrant

	lifecycleMu sync.Mutex
	closing     atomic.Bool
	sensitiveWG sync.WaitGroup

	mu         sync.Mutex
	httpServer *http.Server
	listener   net.Listener
}

var _ server.Server = (*Server)(nil)

// New constructs a validated, fail-closed Solo loopback HTTP or Enterprise
// HTTPS Fleet Console server (ADR 0059 / ADR 0060 / ADR 0064).
func New(opts Options) (*Server, error) {
	if opts.Authenticator == nil {
		return nil, errors.New("fleet server requires a non-nil AdminIdentityVerifier")
	}
	if opts.Projection == nil {
		return nil, errors.New("fleet server requires a non-nil InventoryReader")
	}
	anyCapEnabled := opts.Capabilities.OpsEnabled ||
		opts.Capabilities.FramePreviewEnabled ||
		opts.Capabilities.LiveEnabled ||
		opts.Capabilities.PlaybackEnabled
	if anyCapEnabled && opts.Audit == nil {
		return nil, errors.New("fleet server requires a non-nil AuditLedger when any Phase 2 capability is enabled")
	}

	host := strings.TrimSpace(opts.Host)
	ip := net.ParseIP(host)
	var tlsCfg *tls.Config
	if opts.TLSMode {
		if opts.TLSConfig == nil {
			return nil, errors.New("fleet TLSMode requires a non-nil TLSConfig")
		}
		if ip == nil || host != ip.String() {
			return nil, fmt.Errorf("fleet server requires canonical literal bind IP in Enterprise TLS mode, got %q", opts.Host)
		}
		if opts.Port < 1 || opts.Port > 65535 {
			return nil, fmt.Errorf("fleet server port %d must be 1..65535", opts.Port)
		}
		if len(opts.AllowedOrigins) == 0 {
			return nil, errors.New("fleet TLSMode requires explicit https:// AllowedOrigins")
		}
		anyBreakGlassReq := (opts.Capabilities.FramePreviewEnabled && opts.Capabilities.FrameRequireBreakGlass) ||
			(opts.Capabilities.LiveEnabled && opts.Capabilities.LiveRequireBreakGlass) ||
			(opts.Capabilities.PlaybackEnabled && opts.Capabilities.PlaybackRequireBreakGlass)
		if anyBreakGlassReq && opts.BreakGlass == nil {
			return nil, errors.New("fleet TLSMode requires a cryptographic BreakGlassVerifier when break-glass tickets are required")
		}
		tlsCfg = opts.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	} else {
		if ip == nil || !ip.IsLoopback() || host != ip.String() {
			return nil, fmt.Errorf("fleet server requires canonical literal loopback host in Solo HTTP mode, got %q", opts.Host)
		}
		if opts.Port < 1 || opts.Port > 65535 || opts.Port == 80 {
			return nil, fmt.Errorf("fleet server port %d must be 1..65535 and cannot be default HTTP port 80 in Solo mode", opts.Port)
		}
	}

	if opts.Listener != nil {
		tcpAddr, ok := opts.Listener.Addr().(*net.TCPAddr)
		if !ok || tcpAddr == nil || tcpAddr.IP == nil || !tcpAddr.IP.Equal(ip) || tcpAddr.Port != opts.Port {
			return nil, errors.New("fleet pre-bound listener must be a TCP listener matching configured host and port")
		}
		if !opts.TLSMode && !tcpAddr.IP.IsLoopback() {
			return nil, errors.New("fleet pre-bound listener must be a loopback TCP listener in Solo HTTP mode")
		}
	}

	sessionTTL := opts.SessionTTL
	if sessionTTL == 0 {
		sessionTTL = defaultSessionTTL
	}
	idleTTL := opts.IdleTTL
	if idleTTL == 0 {
		idleTTL = defaultIdleTTL
	}
	if sessionTTL < time.Minute || sessionTTL > 4*time.Hour || idleTTL < time.Minute || idleTTL > sessionTTL {
		return nil, errors.New("fleet session/idle TTL out of bounds")
	}
	maxSessions := opts.MaxSessions
	if maxSessions == 0 {
		maxSessions = defaultMaxSessions
	}
	if maxSessions < 1 || maxSessions > 1024 {
		return nil, errors.New("fleet max_sessions out of bounds (1..1024)")
	}
	maxConc := opts.MaxConcurrentRequests
	if maxConc == 0 {
		maxConc = defaultMaxConcurrentReq
	}
	if maxConc < 1 || maxConc > 256 {
		return nil, errors.New("fleet max_concurrent_requests out of bounds (1..256)")
	}

	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	random := opts.Random
	if random == nil {
		random = rand.Reader
	}

	addr := net.JoinHostPort(host, strconv.Itoa(opts.Port))
	rawOrigins := opts.AllowedOrigins
	if len(rawOrigins) == 0 {
		rawOrigins = []string{"http://" + addr}
	}
	allowedOrigins := make(map[string]struct{}, len(rawOrigins))
	allowedHosts := make(map[string]struct{}, len(rawOrigins)+2)
	if !opts.TLSMode {
		allowedHosts[addr] = struct{}{}
	}

	for _, origin := range rawOrigins {
		var (
			parsedHost string
			err        error
		)
		if opts.TLSMode {
			parsedHost, err = parseAndValidateEnterpriseHTTPSOrigin(origin, opts.Port)
		} else {
			parsedHost, err = parseAndValidateSoloOrigin(origin, opts.Port)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid fleet allowed origin %q: %w", origin, err)
		}
		allowedOrigins[origin] = struct{}{}
		allowedHosts[parsedHost] = struct{}{}
	}

	metrics := opts.Metrics
	if metrics == nil {
		if mp, ok := opts.Projection.(interface{ Metrics() *fleetcore.Metrics }); ok {
			if m := mp.Metrics(); m != nil {
				metrics = m
			}
		}
	}
	cookieName := soloSessionCookieName
	if opts.TLSMode {
		cookieName = enterpriseSessionCookieName
	}
	srv := &Server{
		addr:           addr,
		tlsMode:        opts.TLSMode,
		tlsConfig:      tlsCfg,
		cookieName:     cookieName,
		secureCookie:   opts.TLSMode,
		allowedOrigins: allowedOrigins,
		allowedHosts:   allowedHosts,
		auth:           opts.Authenticator,
		projection:     opts.Projection,
		caps:           opts.Capabilities,
		ops:            opts.Ops,
		frames:         opts.Frames,
		live:           opts.Live,
		recordings:     opts.Recordings,
		breakglass:     opts.BreakGlass,
		audit:          opts.Audit,
		metrics:        metrics,
		onError:        opts.OnError,
		sessionTTL:     sessionTTL,
		loginLimiter: &loginRateLimiter{
			tokens:     defaultLoginBurst,
			capacity:   defaultLoginBurst,
			ratePerSec: float64(defaultLoginRatePerMin) / 60.0,
			lastRefill: clock().UTC(),
			clock:      clock,
		},
		concurrencySem:   make(chan struct{}, maxConc),
		liveWSSem:        make(chan struct{}, defaultMaxLiveWSConns),
		mediaStreamSem:   make(chan struct{}, defaultMaxMediaStreams),
		sessionRevokeSeq: make(map[string]uint64),
		recInvalidSeq:    make(map[string]uint64),
		playbackGrants:   make(map[playbackGrantKey]*playbackGrant),
		clock:            clock,
		random:           random,
		listener:         opts.Listener,
	}
	if opts.SessionRepo != nil {
		srv.sessionRepo = opts.SessionRepo
		if notifier, ok := opts.SessionRepo.(SessionRevocationNotifier); ok {
			srv.unregRevoke = notifier.OnRevoke(srv.revokeSessionBoundResources)
		}
	} else {
		sessions := opts.Sessions
		if sessions == nil {
			sessions = newMemorySessionStore(maxSessions, idleTTL, clock, srv.revokeSessionBoundResources)
		}
		srv.sessions = sessions
		srv.sessionRepo = &sessionStoreRepoAdapter{store: sessions}
	}
	srv.unregReload = opts.Authenticator.AddReloadHook(srv.purgeRevokedSessions)
	if recNotifier, ok := opts.Recordings.(fleetcore.RecordingInvalidationNotifier); ok {
		srv.unregRecInvalid = recNotifier.OnRecordingInvalidated(srv.RevokePlaybackGrantsForRecording)
	}
	return srv, nil
}

func parseAndValidateSoloOrigin(raw string, expectedPort int) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.Contains(raw, "*") {
		return "", errors.New("origin must be exact and non-wildcard")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "/") {
		return "", errors.New("origin must not contain path, query, fragment, userinfo, or trailing slash")
	}
	if u.Scheme != "http" {
		return "", errors.New("Solo HTTP mode requires http:// origin")
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", errors.New("origin must contain explicit host and port")
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("Solo HTTP origin host must be literal loopback IP")
	}
	portNum, err := strconv.Atoi(p)
	if err != nil || portNum != expectedPort {
		return "", errors.New("origin port must match listener port")
	}
	canonicalHost := net.JoinHostPort(ip.String(), strconv.Itoa(expectedPort))
	if raw != "http://"+canonicalHost {
		return "", errors.New("origin is not in canonical form")
	}
	return canonicalHost, nil
}

func parseAndValidateEnterpriseHTTPSOrigin(raw string, expectedPort int) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.Contains(raw, "*") {
		return "", errors.New("origin must be exact and non-wildcard")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "/") {
		return "", errors.New("origin must not contain path, query, fragment, userinfo, or trailing slash")
	}
	if u.Scheme != "https" {
		return "", errors.New("Enterprise TLS mode requires https:// origin")
	}
	hostname := u.Hostname()
	if hostname == "" || strings.HasSuffix(hostname, ".") || strings.ContainsAny(hostname, " \t\r\n") {
		return "", errors.New("origin hostname is invalid")
	}
	portStr := u.Port()
	if portStr == "" {
		if expectedPort != 443 {
			return "", errors.New("origin omits port for non-443 listener")
		}
		canonicalHost := strings.ToLower(hostname)
		if ip := net.ParseIP(hostname); ip != nil {
			canonicalHost = ip.String()
			if ip.To4() == nil {
				canonicalHost = "[" + ip.String() + "]"
			}
		}
		if raw != "https://"+canonicalHost {
			return "", errors.New("origin is not in canonical form")
		}
		return canonicalHost, nil
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 || portNum == 443 {
		return "", errors.New("invalid or non-canonical HTTPS port")
	}
	if expectedPort != 443 && portNum != expectedPort {
		return "", errors.New("origin port must match listener port")
	}
	hostPart := strings.ToLower(hostname)
	if ip := net.ParseIP(hostname); ip != nil {
		hostPart = ip.String()
	}
	canonicalHost := net.JoinHostPort(hostPart, strconv.Itoa(portNum))
	if raw != "https://"+canonicalHost {
		return "", errors.New("origin is not in canonical form")
	}
	return canonicalHost, nil
}

// Address returns the bound host:port (available after Startup or configured addr).
func (s *Server) Address() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.addr
}

// Startup binds the loopback listener (or reuses a verified pre-bound Listener)
// and serves until Shutdown or context cancellation.
func (s *Server) Startup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		var lc net.ListenConfig
		var err error
		ln, err = lc.Listen(ctx, "tcp", s.addr)
		if err != nil {
			return fmt.Errorf("listen fleet console on %s: %w", s.addr, err)
		}
	}
	if s.tlsMode {
		if s.tlsConfig == nil {
			_ = ln.Close()
			return errors.New("fleet TLSMode enabled without TLSConfig")
		}
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	httpSrv := &http.Server{
		Handler:                      s,
		DisableGeneralOptionsHandler: true, // M1: route OPTIONS * through security pipeline
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  10 * time.Second,
		WriteTimeout:                 15 * time.Second,
		IdleTimeout:                  60 * time.Second,
		MaxHeaderBytes:               16 << 10,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpServer = httpSrv
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
		return ctx.Err()
	case serveErr := <-errCh:
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	}
}

// revokeSessionBoundResources immediately terminates all Live sessions,
// ControlLeases, and Playback grants (including in-flight Range streams) tied
// to a revoked/expired Fleet session (H3, H4, H-17).
func (s *Server) revokeSessionBoundResources(sessionKey string) {
	if s == nil || sessionKey == "" {
		return
	}
	if s.live != nil {
		s.live.RevokeFleetSession(sessionKey)
	}
	var canceled []*playbackGrant
	s.playbackMu.Lock()
	if s.sessionRevokeSeq == nil {
		s.sessionRevokeSeq = make(map[string]uint64)
	}
	if len(s.sessionRevokeSeq) > 2048 {
		// Bounded pruning: retain only keys still referenced by live playback grants
		// and bump revokePruneGen so concurrent 0->1->0 checks still detect revocation (M18).
		activeKeys := make(map[string]struct{}, len(s.playbackGrants))
		for k := range s.playbackGrants {
			activeKeys[k.sessionKey] = struct{}{}
		}
		for sk := range s.sessionRevokeSeq {
			if _, keep := activeKeys[sk]; !keep {
				delete(s.sessionRevokeSeq, sk)
			}
		}
		s.revokePruneGen++
	}
	s.sessionRevokeSeq[sessionKey]++
	for k, g := range s.playbackGrants {
		if k.sessionKey == sessionKey {
			canceled = append(canceled, g)
			delete(s.playbackGrants, k)
		}
	}
	s.playbackMu.Unlock()
	for _, g := range canceled {
		g.revoke()
	}
}

// RevokePlaybackGrantsForRecording immediately cancels and deletes all cached
// playback grants referencing recordingRef (e.g., when a federated peer is
// removed or a recording is evicted from the catalog, ADR 0065 M13).
func (s *Server) RevokePlaybackGrantsForRecording(recordingRef string) {
	if s == nil || recordingRef == "" {
		return
	}
	var canceled []*playbackGrant
	s.playbackMu.Lock()
	if s.recInvalidSeq == nil {
		s.recInvalidSeq = make(map[string]uint64)
	}
	if len(s.recInvalidSeq) > 2048 {
		activeRefs := make(map[string]struct{}, len(s.playbackGrants))
		for k := range s.playbackGrants {
			activeRefs[k.recordingRef] = struct{}{}
		}
		for rr := range s.recInvalidSeq {
			if _, keep := activeRefs[rr]; !keep {
				delete(s.recInvalidSeq, rr)
			}
		}
		s.recPruneGen++
	}
	s.recInvalidSeq[recordingRef]++
	for k, g := range s.playbackGrants {
		if k.recordingRef == recordingRef {
			canceled = append(canceled, g)
			delete(s.playbackGrants, k)
		}
	}
	s.playbackMu.Unlock()
	for _, g := range canceled {
		g.revoke()
	}
}

// ReverifyActiveSessions re-checks all locally tracked playback grants AND
// live-only sessions against the distributed SessionRepository (e.g. after
// Redis Pub/Sub reconnect, H13), failing closed on store errors.
func (s *Server) ReverifyActiveSessions(ctx context.Context) {
	if s == nil || s.sessionRepo == nil || s.closing.Load() {
		return
	}
	seen := make(map[string]struct{})
	s.playbackMu.Lock()
	for k := range s.playbackGrants {
		seen[k.sessionKey] = struct{}{}
	}
	s.playbackMu.Unlock()
	if s.live != nil {
		if tracker, ok := s.live.(interface{ ActiveFleetSessions() []string }); ok {
			for _, sk := range tracker.ActiveFleetSessions() {
				if sk != "" {
					seen[sk] = struct{}{}
				}
			}
		}
	}
	for sk := range seen {
		active, storeErr := s.isSessionKeyActiveStatus(ctx, sk)
		if storeErr || !active {
			s.revokeSessionBoundResources(sk)
		}
	}
}

func (s *Server) tryBeginSensitive() bool {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.closing.Load() {
		return false
	}
	s.sensitiveWG.Add(1)
	return true
}

func (s *Server) isSessionKeyActiveStatus(ctx context.Context, sessionKey string) (active bool, storeErr bool) {
	if s == nil || s.sessionRepo == nil || sessionKey == "" || s.closing.Load() {
		return false, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ok, err := s.sessionRepo.IsActive(ctx, sessionKey)
	if err != nil {
		if s.onError != nil {
			s.onError("fleet_session_liveness_error")
		}
		return false, true
	}
	return ok, false
}

func (s *Server) isSessionKeyActive(ctx context.Context, sessionKey string) bool {
	active, _ := s.isSessionKeyActiveStatus(ctx, sessionKey)
	return active
}

// IsSessionKeyActive reports whether sessionKey is currently active in the
// configured SessionRepository without touching idle expiry (ADR 0065).
func (s *Server) IsSessionKeyActive(ctx context.Context, sessionKey string) bool {
	return s.isSessionKeyActive(ctx, sessionKey)
}

func (s *Server) revokeAllActiveStreams() {
	if s.live != nil {
		s.live.RevokeAllSessions()
	}
	var canceled []*playbackGrant
	s.playbackMu.Lock()
	for k, g := range s.playbackGrants {
		s.sessionRevokeSeq[k.sessionKey]++
		canceled = append(canceled, g)
	}
	s.playbackGrants = make(map[playbackGrantKey]*playbackGrant)
	s.playbackMu.Unlock()
	for _, g := range canceled {
		g.revoke()
	}
}

// Shutdown sets the closing barrier to reject new sensitive operations,
// terminates active Live/Playback streams, drains the HTTP server, waits for
// in-flight sensitive handlers to finish their final audit writes, runs a final
// sweep for any resource minted right before the barrier, stops the session
// expiry timer, and unregisters reload hooks (H3, M-09).
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.lifecycleMu.Lock()
	s.closing.Store(true)
	s.lifecycleMu.Unlock()

	if s.unregReload != nil {
		s.unregReload()
	}
	if s.unregRevoke != nil {
		s.unregRevoke()
	}
	if s.unregRecInvalid != nil {
		s.unregRecInvalid()
	}
	s.revokeAllActiveStreams()

	s.mu.Lock()
	srv := s.httpServer
	ln := s.listener
	s.mu.Unlock()
	var shutErr error
	if srv != nil {
		shutErr = srv.Shutdown(ctx)
	} else if ln != nil {
		shutErr = ln.Close()
	}

	// Wait for in-flight sensitive handlers to finish writing final audit entries
	// before callers close the AuditLedger.
	done := make(chan struct{})
	go func() {
		s.sensitiveWG.Wait()
		close(done)
	}()
	if ctx != nil {
		select {
		case <-done:
		case <-ctx.Done():
			if shutErr == nil {
				shutErr = ctx.Err()
			}
		}
	} else {
		<-done
	}

	// Final sweep cancels any playback grants (late Live sessions already
	// self-revoke when observing closing==true after IssueLiveSession).
	var lateGrants []*playbackGrant
	s.playbackMu.Lock()
	for _, g := range s.playbackGrants {
		lateGrants = append(lateGrants, g)
	}
	s.playbackGrants = make(map[playbackGrantKey]*playbackGrant)
	s.playbackMu.Unlock()
	for _, g := range lateGrants {
		g.revoke()
	}

	if closer, ok := s.sessionRepo.(interface{ Close() }); ok {
		closer.Close()
	} else if closer, ok := s.sessionRepo.(interface{ Close() error }); ok {
		_ = closer.Close()
	} else if closer, ok := s.sessions.(interface{ Close() }); ok {
		closer.Close()
	}
	return shutErr
}

func (s *Server) observeOutcome(outcome string) {
	if s != nil && s.metrics != nil {
		s.metrics.ObserveHTTPOutcome(outcome)
	}
}

// ServeHTTP enforces the complete fail-closed security pipeline.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if recover() != nil {
			s.observeOutcome("error")
			if s != nil && s.onError != nil {
				s.onError("fleet_http_handler_panic")
			}
			method := http.MethodGet
			if r != nil {
				method = r.Method
			}
			writeJSONErrorForMethod(w, method, http.StatusInternalServerError, "FLEET_INTERNAL_ERROR", "internal fleet console error")
		}
	}()

	// L1: Guard nil receiver / request BEFORE dereferencing any field on s or r.
	if s == nil || r == nil || s.auth == nil || s.projection == nil || s.sessionRepo == nil {
		setSecurityHeaders(w.Header(), false)
		writeJSONError(w, http.StatusServiceUnavailable, "FLEET_UNAVAILABLE", "fleet console is unavailable")
		return
	}
	if s.closing.Load() {
		setSecurityHeadersForCaps(w.Header(), s.tlsMode || r.TLS != nil, s.caps)
		writeJSONErrorForMethod(w, r.Method, http.StatusServiceUnavailable, "FLEET_SHUTTING_DOWN", "fleet console is shutting down")
		return
	}
	setSecurityHeadersForCaps(w.Header(), s.tlsMode || r.TLS != nil, s.caps)
	if s.tlsMode && r.TLS == nil {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusUpgradeRequired, "FLEET_TLS_REQUIRED", "HTTPS TLS transport is required")
		return
	}

	// M3: Use dedicated concurrency pools for long-lived WebSocket streams and
	// video Range downloads so they can NEVER starve logout, revoke, or emergency ops!
	sem := s.concurrencySem
	if isLiveWSPath(r.URL.Path) {
		sem = s.liveWSSem
	} else if isRecordingVideoPath(r.URL.Path) {
		sem = s.mediaStreamSem
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		s.observeOutcome("overloaded")
		w.Header().Set("Retry-After", "1")
		writeJSONErrorForMethod(w, r.Method, http.StatusTooManyRequests, "FLEET_OVERLOADED", "fleet console is temporarily overloaded")
		return
	}

	// M1: Reject absolute-form proxy requests (http://...) and asterisk-form (*) targets.
	if r.URL.Path == "*" || (r.RequestURI != "" && !strings.HasPrefix(r.RequestURI, "/")) {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_TARGET", "origin-form request target is required")
		return
	}

	// 1. Exact Host allowlist (anti-DNS-rebinding).
	if !s.validHost(r) {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_HOST_REJECTED", "request host is not allowed")
		return
	}

	// 2. Origin & Sec-Fetch-Site validation.
	if !s.validOriginAndFetchSite(r) {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_ORIGIN_REJECTED", "request origin or fetch site is not allowed")
		return
	}

	path := r.URL.Path

	// 3. Authorization header hygiene: allowed ONLY on POST /auth/session.
	isLoginPost := path == "/auth/session" && r.Method == http.MethodPost
	if !isLoginPost && len(r.Header.Values("Authorization")) > 0 {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_AUTH_HEADER_FORBIDDEN", "authorization header is only accepted on session creation")
		return
	}

	// 4. Minimal public auth-exchange shell (zero console code or inventory data).
	switch path {
	case "/login":
		s.handleLoginPage(w, r)
		return
	case "/auth/mode":
		s.handleAuthMode(w, r)
		return
	case "/auth/login.js":
		s.serveEmbeddedAsset(w, r, "assets/login.js", "application/javascript; charset=utf-8")
		return
	case "/auth/login.css":
		s.serveEmbeddedAsset(w, r, "assets/login.css", "text/css; charset=utf-8")
		return
	case "/auth/logo.png":
		s.serveEmbeddedAsset(w, r, "assets/logo.png", "image/png")
		return
	case "/auth/session":
		if r.Method == http.MethodPost {
			s.handleSessionCreate(w, r)
			return
		}
	}

	// 5. Uniform Mandatory Session Gate covering /, /assets/*, GET/DELETE /auth/session,
	//    /api/v1/*, and any unknown path (preventing unauthenticated enumeration).
	sessionID, session, state := s.requireSession(w, r)
	if state == sessionStoreError {
		s.observeOutcome("error")
		writeJSONErrorForMethod(w, r.Method, http.StatusServiceUnavailable, "FLEET_SESSION_UNAVAILABLE", "session store is unavailable")
		return
	}
	if state != sessionValid {
		s.observeOutcome("unauthenticated")
		if path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) && acceptsHTML(r.Header.Get("Accept")) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, unauthenticatedRootHTML)
			}
			return
		}
		writeJSONErrorForMethod(w, r.Method, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "authenticated fleet admin session is required")
		return
	}

	// 6. Explicit fail-closed role & scope enforcement.
	if session.Principal.Role != fleetcore.RoleFleetAdmin || !session.Principal.HasScope(fleetcore.ScopeFleetRead) {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required fleet_admin role or fleet:read scope")
		return
	}

	// 7. Authenticated route dispatch.
	switch {
	case path == "/auth/session":
		s.handleAuthenticatedSession(w, r, sessionID, session)
	case path == "/":
		s.serveEmbeddedAsset(w, r, "assets/index.html", "text/html; charset=utf-8")
	case path == "/assets/app.js":
		s.serveEmbeddedAsset(w, r, "assets/app.js", "application/javascript; charset=utf-8")
	case path == "/assets/rfb.js":
		s.serveEmbeddedAsset(w, r, "assets/rfb.js", "application/javascript; charset=utf-8")
	case path == "/assets/app.css":
		s.serveEmbeddedAsset(w, r, "assets/app.css", "text/css; charset=utf-8")
	case strings.HasPrefix(path, "/api/v1/"):
		s.handleAPI(w, r, session)
	default:
		s.observeOutcome("not_found")
		writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
	}
}

const unauthenticatedRootHTML = `<!doctype html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sandbox Fleet Console — Authentication Required</title>
  <link rel="icon" type="image/png" href="/auth/logo.png">
  <link rel="stylesheet" href="/auth/login.css">
</head>
<body>
  <main class="auth-shell">
    <section class="card">
      <div class="card-header">
        <h1>Authentication Required</h1>
        <p class="subtitle">An active Fleet administrator session is required to access the Sandbox Fleet Console.</p>
      </div>
      <div class="card-content">
        <a class="btn-link" href="/login">Sign in to Fleet Console</a>
      </div>
    </section>
  </main>
</body>
</html>
`

func setSecurityHeaders(h http.Header, tls bool) {
	setSecurityHeadersForCaps(h, tls, CapabilityOptions{})
}

func setSecurityHeadersForCaps(h http.Header, tls bool, caps CapabilityOptions) {
	imgSrc := "img-src 'self'"
	if caps.FramePreviewEnabled {
		imgSrc = "img-src 'self' blob:"
	}
	csp := "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " + imgSrc + "; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
	if caps.PlaybackEnabled {
		csp += "; media-src 'self'"
	}
	h.Set("Content-Security-Policy", csp)
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	if tls {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func (s *Server) validHost(r *http.Request) bool {
	if r == nil || r.Host == "" || strings.HasSuffix(r.Host, ".") || strings.ContainsAny(r.Host, " \t\r\n/") {
		return false
	}
	if len(r.Header.Values("Host")) > 1 {
		return false
	}
	_, ok := s.allowedHosts[r.Host]
	return ok
}

func (s *Server) validOriginAndFetchSite(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if len(origins) == 1 {
		if _, ok := s.allowedOrigins[origins[0]]; !ok {
			return false
		}
	}
	fetchSites := r.Header.Values("Sec-Fetch-Site")
	if len(fetchSites) > 1 {
		return false
	}
	if len(fetchSites) == 1 {
		site := fetchSites[0]
		path := r.URL.Path
		isNavigationOrLoginShell := path == "/" || path == "/login" || path == "/auth/mode" || path == "/auth/login.js" || path == "/auth/login.css" || path == "/auth/logo.png"
		if isNavigationOrLoginShell {
			if site != "same-origin" && site != "none" {
				return false
			}
		} else {
			if site != "same-origin" {
				return false
			}
		}
	}
	return true
}

func (s *Server) hasExactOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return false
	}
	_, ok := s.allowedOrigins[origins[0]]
	return ok
}

func (s *Server) serveEmbeddedAsset(w http.ResponseWriter, r *http.Request, assetPath, contentType string) {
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
	raw, err := embeddedAssets.ReadFile(assetPath)
	if err != nil {
		s.observeOutcome("error")
		writeJSONErrorForMethod(w, r.Method, http.StatusServiceUnavailable, "FLEET_ASSET_UNAVAILABLE", "console asset unavailable")
		return
	}
	s.observeOutcome("ok")
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

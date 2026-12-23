package live

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
)

// ServerConfig configures the dedicated Local Live Connection Authority HTTP/WS
// listener.
type ServerConfig struct {
	Host            string
	Port            int
	RFBEnabled      bool
	WebRTCEnabled   bool
	WebRTCMaxFPS    int
	AllowedOrigins  []string
	TicketTTL       time.Duration
	ControlLeaseTTL time.Duration
	MaxConnsPerSlot int
	MaxTotalConns   int
	IdleTimeout     time.Duration
	Verifier        SlotVerifier
	PTYOpener       composable.SlotPTYOpener
	RFBOpener       composable.SlotRFBOpener
	MediaDriver     composable.SlotLiveMediaDriver
	Clock           func() time.Time
}

// Server serves Local Composable live RFB (product-rfb.v1), terminal
// (product-terminal.v1), and WebRTC signaling endpoints on a dedicated
// loopback listener.
type Server struct {
	cfg            ServerConfig
	authority      *Authority
	termHub        *terminalHub
	rfbOpener      composable.SlotRFBOpener
	mediaDriver    composable.SlotLiveMediaDriver
	allowedOrigins map[string]struct{}
	httpServer     *http.Server

	mu        sync.Mutex
	listener  net.Listener
	boundPort int
}

// NewServer constructs a validated Local Live Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, fmt.Errorf("%w: live server host is required", ErrInvalidRequest)
	}
	ip := net.ParseIP(cfg.Host)
	if !strings.EqualFold(cfg.Host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("%w: live server host must be loopback, got %q", ErrInvalidRequest, cfg.Host)
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("%w: live server port %d out of range", ErrInvalidRequest, cfg.Port)
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}

	origins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, raw := range cfg.AllowedOrigins {
		origin := strings.TrimSpace(raw)
		if origin == "" || origin != raw || strings.Contains(origin, "*") {
			return nil, fmt.Errorf("%w: invalid allowed origin %q", ErrInvalidRequest, raw)
		}
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("%w: invalid allowed origin %q", ErrInvalidRequest, raw)
		}
		origins[origin] = struct{}{}
	}

	authPort := cfg.Port
	if authPort == 0 {
		authPort = 1 // placeholder updated on Start() when ephemeral port 0 is bound
	}
	auth, err := NewAuthority(AuthorityConfig{
		Host:            cfg.Host,
		Port:            authPort,
		TicketTTL:       cfg.TicketTTL,
		ControlLeaseTTL: cfg.ControlLeaseTTL,
		MaxConnsPerSlot: cfg.MaxConnsPerSlot,
		MaxTotalConns:   cfg.MaxTotalConns,
		Verifier:        cfg.Verifier,
		Clock:           cfg.Clock,
	})
	if err != nil {
		return nil, err
	}

	var termHub *terminalHub
	if cfg.PTYOpener != nil {
		termHub = newTerminalHub(cfg.PTYOpener)
		auth.OnSlotRevoke(termHub.revokeSlot)
	}

	s := &Server{
		cfg:            cfg,
		authority:      auth,
		termHub:        termHub,
		rfbOpener:      cfg.RFBOpener,
		mediaDriver:    cfg.MediaDriver,
		allowedOrigins: origins,
		boundPort:      cfg.Port,
	}
	s.httpServer = &http.Server{
		Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       cfg.IdleTimeout,
	}
	return s, nil
}

// Authority returns the underlying Local Live Connection Authority.
func (s *Server) Authority() *Authority { return s.authority }

// SupportsTerminal reports whether real PTY WebSocket streaming is active.
func (s *Server) SupportsTerminal() bool {
	return s != nil && s.termHub != nil && s.termHub.opener != nil
}

// SupportsRFB reports whether native RFB over WebSocket (product-rfb.v1) is
// enabled and backed by a wired SlotRFBOpener.
func (s *Server) SupportsRFB() bool {
	return s != nil && s.cfg.RFBEnabled && s.rfbOpener != nil
}

// SupportsWebRTC reports whether desktop/browser WebRTC live streaming is active.
// Desktop WebRTC requires composable.live.webrtc_enabled=true and a wired
// SlotLiveMediaDriver; Browser WebRTC additionally requires the media driver to
// implement composable.SlotBrowserLiveOpener (native CDP screencast + CDP input).
func (s *Server) SupportsWebRTC() (desktop bool, browser bool) {
	if s == nil || !s.cfg.WebRTCEnabled || s.mediaDriver == nil {
		return false, false
	}
	_, browser = s.mediaDriver.(composable.SlotBrowserLiveOpener)
	return true, browser
}

// IssueConnection delegates to the Server's Authority.
func (s *Server) IssueConnection(req IssueConnectionRequest) (IssuedConnection, error) {
	return s.authority.IssueConnection(req)
}

// UpdateConnectionMode delegates to the Server's Authority.
func (s *Server) UpdateConnectionMode(ctx context.Context, req UpdateConnectionModeRequest) (ConnectionModeStatus, error) {
	return s.authority.UpdateConnectionMode(ctx, req)
}

// RevokeConnection delegates to the Server's Authority.
func (s *Server) RevokeConnection(connectionID, tenantID string, onlyView bool) error {
	return s.authority.RevokeConnection(connectionID, tenantID, onlyView)
}

// AcquireControlLease delegates to the Server's Authority.
func (s *Server) AcquireControlLease(req AcquireControlLeaseRequest) (ControlLease, error) {
	return s.authority.AcquireControlLease(req)
}

// RenewControlLease delegates to the Server's Authority.
func (s *Server) RenewControlLease(leaseID, tenantID, subject string, ttlSeconds int) (ControlLease, error) {
	return s.authority.RenewControlLease(leaseID, tenantID, subject, ttlSeconds)
}

// ReleaseControlLease delegates to the Server's Authority.
func (s *Server) ReleaseControlLease(leaseID, tenantID, subject string) error {
	return s.authority.ReleaseControlLease(leaseID, tenantID, subject)
}

// RevokeSlot immediately revokes all live connections, leases, and PTYs for slotID.
func (s *Server) RevokeSlot(workspaceID, slotID string, slotGen uint64) {
	s.authority.RevokeSlot(workspaceID, slotID, slotGen)
}

// HasActiveSlot reports whether any live stream is active on (slotID, slotGen).
func (s *Server) HasActiveSlot(slotID string, slotGen uint64) bool {
	return s.authority.HasActiveSlot(slotID, slotGen)
}

// Addr returns the bound listener address once started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.httpServer.Addr
}

// Startup binds the dedicated loopback listener and serves requests until
// Shutdown or context cancellation (implements server.Server).
func (s *Server) Startup(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.listener = ln
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		s.boundPort = tcpAddr.Port
		s.authority.SetListenPort(tcpAddr.Port)
	}
	s.mu.Unlock()

	serveDone := make(chan struct{})
	defer close(serveDone)
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = s.Shutdown(shutCtx)
				cancel()
			case <-serveDone:
			}
		}()
	}

	err = s.httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// StartAsync binds the listener synchronously and serves in the background
// (primarily used in tests so the bound ephemeral port is immediately ready).
func (s *Server) StartAsync() (string, error) {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.listener = ln
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		s.boundPort = tcpAddr.Port
		s.authority.SetListenPort(tcpAddr.Port)
	}
	s.mu.Unlock()

	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Shutdown immediately revokes all active streams, closes all PTYs, and shuts
// down the HTTP listener cleanly (implements server.Server).
func (s *Server) Shutdown(ctx context.Context) error {
	s.authority.RevokeAll("live server shutting down")
	if s.termHub != nil {
		s.termHub.closeAll()
	}
	return s.httpServer.Shutdown(ctx)
}

// Stop is an alias for Shutdown.
func (s *Server) Stop(ctx context.Context) error {
	return s.Shutdown(ctx)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/live/rfb":
		s.handleRFBWS(w, r)
	case "/live/terminal":
		s.handleTerminalWS(w, r)
	case "/live/browser":
		s.handleWebRTCSignal(w, r, ProtocolBrowserLive)
	case "/live/desktop":
		s.handleWebRTCSignal(w, r, ProtocolDesktop)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) isOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Reject browser requests that omit Origin (e.g. sandboxed iframe /
		// privacy-stripped Fetch metadata) while continuing to allow
		// non-browser SDK/CLI clients that present no browser Fetch headers.
		if r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Sec-Fetch-Mode") != "" {
			return false
		}
		return true
	}
	if strings.EqualFold(origin, "null") {
		return false
	}
	if _, ok := s.allowedOrigins[origin]; ok {
		return true
	}
	// Exact same-origin loopback match against this server's bound host:port.
	s.mu.Lock()
	port := s.boundPort
	s.mu.Unlock()
	ownOrigin := "http://" + net.JoinHostPort(s.cfg.Host, strconv.Itoa(port))
	return origin == ownOrigin
}

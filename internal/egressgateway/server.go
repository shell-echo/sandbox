package egressgateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/netutil"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

const (
	DNSPort                   = 53
	HTTPPort                  = 80
	TLSPort                   = 443
	maxClientHelloBytes       = 64 << 10
	proxyHeaderTimeout        = 5 * time.Second
	defaultMaxPendingTLSConns = 32
	defaultMaxHTTPConns       = 64
	pendingAuditMinInterval   = time.Second
)

var (
	errClientHelloCaptured = errors.New("TLS ClientHello captured")

	// ErrWorkerDrainTimeout reports that one or more egress gateway workers did
	// not exit within the bounded shutdown drain budget, meaning trailing audit
	// events may be incomplete.
	ErrWorkerDrainTimeout = errors.New("egress gateway worker drain timed out; final audit may be incomplete")
)

// pendingTLSRegistry bounds pre-handshake TLS connections, tracks active
// handleTLS workers without Add/Wait races, and ensures shutdown immediately
// closes every unhanded-off socket rather than waiting for proxyHeaderTimeout.
type pendingTLSRegistry struct {
	mu           sync.Mutex
	limit        int
	closed       bool
	conns        map[net.Conn]struct{}
	wg           sync.WaitGroup
	rejected     int64
	lastAuditLog time.Time
	now          func() time.Time
	onRelease    func()
}

func newPendingTLSRegistry(limit int, now func() time.Time, onRelease func()) *pendingTLSRegistry {
	if limit < 1 {
		limit = defaultMaxPendingTLSConns
	}
	if now == nil {
		now = time.Now
	}
	return &pendingTLSRegistry{
		limit:     limit,
		conns:     make(map[net.Conn]struct{}),
		now:       now,
		onRelease: onRelease,
	}
}

// TryAdmit atomically admits conn if capacity remains and shutdown has not
// started, registering worker tracking under the same lock so CloseAll+Wait
// cannot race with wg.Add.
func (r *pendingTLSRegistry) TryAdmit(conn net.Conn) (admitted bool, shouldAudit bool, isClosed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false, false, true
	}
	if len(r.conns) >= r.limit {
		r.rejected++
		now := r.now()
		if r.lastAuditLog.IsZero() || now.Sub(r.lastAuditLog) >= pendingAuditMinInterval {
			r.lastAuditLog = now
			return false, true, false
		}
		return false, false, false
	}
	r.conns[conn] = struct{}{}
	r.wg.Add(1)
	return true, false, false
}

// ReleasePending frees conn's pending-handshake slot once ClientHello
// inspection concludes (either on early rejection or after TunnelRegistry
// handoff), while leaving worker goroutine tracking to Done.
func (r *pendingTLSRegistry) ReleasePending(conn net.Conn) {
	r.mu.Lock()
	_, existed := r.conns[conn]
	delete(r.conns, conn)
	onRelease := r.onRelease
	r.mu.Unlock()
	if existed && onRelease != nil {
		onRelease()
	}
}

// Done releases any remaining pending ownership for conn and marks its worker
// goroutine complete.
func (r *pendingTLSRegistry) Done(conn net.Conn) {
	r.mu.Lock()
	_, existed := r.conns[conn]
	delete(r.conns, conn)
	onRelease := r.onRelease
	r.mu.Unlock()
	if existed && onRelease != nil {
		onRelease()
	}
	r.wg.Done()
}

// CloseAll permanently blocks new pending admissions and closes all currently
// pending pre-handshake sockets outside the lock.
func (r *pendingTLSRegistry) CloseAll() int {
	r.mu.Lock()
	r.closed = true
	pending := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		pending = append(pending, c)
		delete(r.conns, c)
	}
	r.mu.Unlock()
	for _, c := range pending {
		_ = c.Close()
	}
	return len(pending)
}

// Wait blocks until all admitted handleTLS workers finish. Must only be called
// after CloseAll() returns.
func (r *pendingTLSRegistry) Wait() {
	r.wg.Wait()
}

// handlerGate tracks active HTTP handler goroutines without WaitGroup Add/Wait
// races during shutdown.
type handlerGate struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (g *handlerGate) Enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Add(1)
	return true
}

func (g *handlerGate) Leave() {
	g.wg.Done()
}

func (g *handlerGate) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

func (g *handlerGate) Wait() {
	g.wg.Wait()
}

func waitBounded(timeout time.Duration, fn func()) bool {
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	if timeout <= 0 {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// Options injects optional dependencies (resolver, dialer, audit sink, metrics).
type Options struct {
	Resolver egresscore.Resolver
	Dialer   egresscore.Dialer
	Audit    egresscore.AuditSink
	Metrics  egresscore.MetricsRecorder
}

// Server serves synthetic authoritative DNS (:53), transparent HTTP (:80), and
// transparent TLS SNI (:443) strictly on Config.GatewayAddress, backed by
// internal/egresscore policy, quotas, tunnel registry, and bounded audit queue.
type Server struct {
	cfg                  Config
	policy               egresscore.CompiledPolicy
	resolver             egresscore.Resolver
	dialer               egresscore.Dialer
	tunnels              *egresscore.TunnelRegistry
	dnsLimiter           *egresscore.QPSLimiter
	connLimit            *egresscore.QPSLimiter
	auditQueue           *egresscore.BoundedAuditQueue
	metrics              egresscore.MetricsRecorder
	target               egresscore.Target
	maxPendingTLS        int
	maxHTTPConns         int
	onTLSAdmit           func()
	onPendingRelease     func()
	onTLSTeardown        func()
	drainTimeoutOverride time.Duration
	now                  func() time.Time
}

// New constructs a validated transparent egress gateway Server.
func New(cfg Config, opts Options) (*Server, error) {
	norm, err := Normalize(cfg)
	if err != nil {
		return nil, err
	}
	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	limits := norm.Compiled.Limits()
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: limits.DialTimeout, KeepAlive: 15 * time.Second}
	}
	var auditQ *egresscore.BoundedAuditQueue
	if opts.Audit != nil {
		auditQ = egresscore.NewBoundedAuditQueue(opts.Audit, 256, 1024)
	}
	return &Server{
		cfg:           norm,
		policy:        norm.Compiled,
		resolver:      res,
		dialer:        dialer,
		tunnels:       egresscore.NewTunnelRegistry(limits.MaxTunnelsGlobal),
		dnsLimiter:    egresscore.NewQPSLimiter(limits.MaxDNSQPS),
		connLimit:     egresscore.NewQPSLimiter(limits.MaxConnectQPS),
		auditQueue:    auditQ,
		metrics:       opts.Metrics,
		maxPendingTLS: defaultMaxPendingTLSConns,
		maxHTTPConns:  defaultMaxHTTPConns,
		target: egresscore.Target{
			LeaseID:      norm.LeaseID,
			TenantID:     norm.TenantID,
			WorkspaceID:  norm.WorkspaceID,
			SlotID:       norm.SlotID,
			PolicyRef:    norm.Compiled.Ref(),
			PolicyDigest: norm.Compiled.Digest(),
			Generation:   1,
			Fence:        1,
		},
	}, nil
}

// Healthcheck verifies local readiness of DNS, HTTP, and TLS listeners on
// GatewayAddress without requiring external network access.
func Healthcheck(ctx context.Context, cfg Config) error {
	norm, err := Normalize(cfg)
	if err != nil || ctx == nil {
		return ErrInvalidConfig
	}
	dialer := &net.Dialer{Timeout: 500 * time.Millisecond}
	for _, port := range []int{DNSPort, HTTPPort, TLSPort} {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(norm.GatewayAddress, strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("gateway port %d not ready: %w", port, err)
		}
		_ = conn.Close()
	}
	return nil
}

// Serve binds :53 (UDP+TCP), :80, and :443 on GatewayAddress and runs until
// ctx is canceled (e.g. SIGTERM). On shutdown, it immediately closes all
// active tunnels and flushes queued audit events within DrainTimeout.
func (s *Server) Serve(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ip := s.cfg.GatewayAddress
	dnsAddr := net.JoinHostPort(ip, strconv.Itoa(DNSPort))
	httpAddr := net.JoinHostPort(ip, strconv.Itoa(HTTPPort))
	tlsAddr := net.JoinHostPort(ip, strconv.Itoa(TLSPort))

	udp, err := net.ListenPacket("udp4", dnsAddr)
	if err != nil {
		return fmt.Errorf("listen DNS UDP: %w", err)
	}
	dnsTCP, err := net.Listen("tcp4", dnsAddr)
	if err != nil {
		_ = udp.Close()
		return fmt.Errorf("listen DNS TCP: %w", err)
	}
	httpLn, err := net.Listen("tcp4", httpAddr)
	if err != nil {
		_ = udp.Close()
		_ = dnsTCP.Close()
		return fmt.Errorf("listen HTTP: %w", err)
	}
	tlsLn, err := net.Listen("tcp4", tlsAddr)
	if err != nil {
		_ = udp.Close()
		_ = dnsTCP.Close()
		_ = httpLn.Close()
		return fmt.Errorf("listen TLS: %w", err)
	}
	return s.ServeListeners(ctx, udp, dnsTCP, httpLn, tlsLn)
}

// ServeListeners runs the gateway on caller-supplied listeners (also used for
// deterministic ephemeral-port unit tests without privileged port binding).
func (s *Server) ServeListeners(ctx context.Context, udp net.PacketConn, dnsTCP, httpLn, tlsLn net.Listener) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	maxHTTP := s.maxHTTPConns
	if maxHTTP < 1 {
		maxHTTP = defaultMaxHTTPConns
	}
	if httpLn != nil {
		httpLn = netutil.LimitListener(httpLn, maxHTTP)
	}

	pendingTLS := newPendingTLSRegistry(s.maxPendingTLS, s.now, s.onPendingRelease)
	var httpGate handlerGate
	var dnsTCPWG sync.WaitGroup

	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !httpGate.Enter() {
				http.Error(w, "gateway shutting down", http.StatusServiceUnavailable)
				return
			}
			defer httpGate.Leave()
			s.serveHTTP(w, r)
		}),
		ReadHeaderTimeout: proxyHeaderTimeout,
		IdleTimeout:       proxyHeaderTimeout,
		MaxHeaderBytes:    32 << 10,
		BaseContext:       func(net.Listener) context.Context { return runCtx },
	}

	closers := []io.Closer{udp, dnsTCP, httpLn, tlsLn}
	closeAllListeners := func() {
		for _, c := range closers {
			if c != nil {
				_ = c.Close()
			}
		}
	}

	var loopWG sync.WaitGroup
	errCh := make(chan error, 4)
	loopWG.Add(4)
	go func() { defer loopWG.Done(); errCh <- s.serveDNSUDP(runCtx, udp) }()
	go func() { defer loopWG.Done(); errCh <- s.serveDNSTCP(runCtx, dnsTCP, &dnsTCPWG) }()
	go func() { defer loopWG.Done(); errCh <- httpSrv.Serve(httpLn) }()
	go func() { defer loopWG.Done(); errCh <- s.serveTLS(runCtx, tlsLn, pendingTLS) }()

	var retErr error
	select {
	case <-ctx.Done():
		retErr = ctx.Err()
	case err := <-errCh:
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			retErr = err
		}
	}

	// Bounded drain within a single EffectiveDrainTimeout budget: reserve a
	// slice for audit flush so total shutdown never exceeds drainBudget.
	drainBudget := s.cfg.EffectiveDrainTimeout()
	if s.drainTimeoutOverride > 0 {
		drainBudget = s.drainTimeoutOverride
	}
	drainDeadline := time.Now().Add(drainBudget)
	auditReserve := drainBudget / 4
	if auditReserve < 100*time.Millisecond {
		auditReserve = 100 * time.Millisecond
	}
	if auditReserve > 500*time.Millisecond {
		auditReserve = 500 * time.Millisecond
	}
	if auditReserve > drainBudget/2 {
		auditReserve = drainBudget / 2
	}
	workerDeadline := drainDeadline.Add(-auditReserve)

	cancel()
	pendingTLS.CloseAll()
	httpGate.Close()
	closeAllListeners()
	_ = httpSrv.Close()
	closed := s.tunnels.CloseAll()

	workersDrained := waitBounded(time.Until(workerDeadline), func() {
		loopWG.Wait()
		dnsTCPWG.Wait()
		httpGate.Wait()
		pendingTLS.Wait()
	})
	var drainErrs []error
	if !workersDrained {
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "gateway",
			Decision: egresscore.DecisionError,
			Reason:   "worker_drain_timeout",
		})
		drainErrs = append(drainErrs, ErrWorkerDrainTimeout)
	}
	s.emitAudit(egresscore.AuditEvent{
		Proto:    "gateway",
		Decision: egresscore.DecisionRevoke,
		Reason:   string(egresscore.ReasonGatewayShutdown),
		BytesTx:  int64(closed),
	})
	if s.auditQueue != nil {
		drainCtx, drainCancel := context.WithDeadline(context.Background(), drainDeadline)
		flushErr := s.auditQueue.FlushAndClose(drainCtx)
		drainCancel()
		if flushErr != nil {
			drainErrs = append(drainErrs, fmt.Errorf("flush egress audit queue: %w", flushErr))
		}
	}
	if len(drainErrs) > 0 {
		// Normalize clean context.Canceled away when drain/flush failed so CLI
		// callers checking errors.Is(err, context.Canceled) never swallow
		// incomplete drain or audit-flush errors; preserve real listener or
		// deadline errors alongside drain errors.
		if retErr == nil || errors.Is(retErr, context.Canceled) {
			return errors.Join(drainErrs...)
		}
		return errors.Join(append([]error{retErr}, drainErrs...)...)
	}
	return retErr
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	if r == nil || r.Context() == nil || r.URL == nil || r.URL.IsAbs() || r.Method == http.MethodConnect {
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "http",
			Port:     HTTPPort,
			Decision: egresscore.DecisionDeny,
			Reason:   "invalid_http_request",
		})
		http.Error(w, "egress denied", http.StatusForbidden)
		return
	}

	host, err := parseTransparentHost(r.Host, HTTPPort)
	if err != nil || !s.policy.AllowsHostPort(host, HTTPPort) {
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "http",
			Host:     host,
			Port:     HTTPPort,
			Decision: egresscore.DecisionDeny,
			Reason:   "policy_denied",
		})
		s.recordMetric(egresscore.MetricEvent{
			Kind:     egresscore.MetricDenial,
			Mode:     s.policy.Mode(),
			Proto:    "http",
			Decision: egresscore.DecisionDeny,
			Reason:   "policy_denied",
			Value:    1,
		})
		http.Error(w, "egress denied", http.StatusForbidden)
		return
	}
	if !s.connLimit.Allow() {
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "http",
			Host:     host,
			Port:     HTTPPort,
			Decision: egresscore.DecisionQuotaExceeded,
			Reason:   "connect_qps_limit",
		})
		s.recordMetric(egresscore.MetricEvent{
			Kind:   egresscore.MetricQuotaExhaustion,
			Mode:   s.policy.Mode(),
			Proto:  "http",
			Scope:  "slot",
			Reason: "connect_qps_limit",
			Value:  1,
		})
		http.Error(w, "egress rate limited", http.StatusTooManyRequests)
		return
	}

	limits := s.policy.Limits()
	reqCtx, cancel := context.WithTimeout(r.Context(), limits.MaxTunnelDuration)
	defer cancel()

	tunID, regErr := s.tunnels.Register(s.target, limits.MaxTunnelsPerSlot, cancel)
	if regErr != nil {
		status := http.StatusTooManyRequests
		decision := egresscore.DecisionQuotaExceeded
		reason := "tunnel_concurrency_limit"
		if errors.Is(regErr, egresscore.ErrRevoked) {
			status = http.StatusForbidden
			decision = egresscore.DecisionRevoke
			reason = "lease_revoked"
		} else {
			s.recordMetric(egresscore.MetricEvent{
				Kind:   egresscore.MetricQuotaExhaustion,
				Mode:   s.policy.Mode(),
				Proto:  "http",
				Scope:  "slot",
				Reason: reason,
				Value:  1,
			})
		}
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "http",
			Host:     host,
			Port:     HTTPPort,
			Decision: decision,
			Reason:   reason,
		})
		http.Error(w, "egress denied", status)
		return
	}
	s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: s.policy.Mode(), Proto: "http", Value: 1})
	defer func() {
		s.tunnels.Unregister(s.target.LeaseID, tunID)
		s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: s.policy.Mode(), Proto: "http", Value: -1})
	}()

	var metered *egresscore.MeteredConn
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			raw, dErr := s.policy.DialContext(dialCtx, s.resolver, s.dialer, host, HTTPPort)
			if dErr != nil {
				return nil, dErr
			}
			metered = egresscore.NewMeteredConn(raw, egresscore.MeterConfig{
				Ctx:            reqCtx,
				MaxTotalBytes:  limits.MaxTunnelBytesTotal,
				MaxTxBytes:     limits.MaxTunnelBytesTx,
				MaxRxBytes:     limits.MaxTunnelBytesRx,
				BytesPerSecond: limits.MaxTunnelBytesPerSecond,
				IdleTimeout:    limits.IdleTimeout,
			})
			return metered, nil
		},
	}
	defer transport.CloseIdleConnections()

	outbound := r.Clone(reqCtx)
	outbound.RequestURI = ""
	outbound.URL.Scheme = "http"
	outbound.URL.Host = host
	outbound.Host = host
	outbound.Close = true

	resp, err := transport.RoundTrip(outbound)
	if err != nil {
		decision := egresscore.DecisionError
		reason := "upstream_unavailable"
		status := http.StatusBadGateway
		if errors.Is(err, egresscore.ErrDenied) {
			decision = egresscore.DecisionDeny
			reason = "blocked_ip_or_dns"
			status = http.StatusForbidden
		} else if errors.Is(err, egresscore.ErrQuotaExceeded) {
			decision = egresscore.DecisionQuotaExceeded
			reason = "byte_quota_exceeded"
			status = http.StatusBadGateway
		}
		s.emitAudit(egresscore.AuditEvent{
			Proto:      "http",
			Host:       host,
			Port:       HTTPPort,
			Decision:   decision,
			Reason:     reason,
			DurationMs: time.Since(started).Milliseconds(),
		})
		http.Error(w, "egress denied", status)
		return
	}
	defer resp.Body.Close()

	// Check 3xx redirect location against policy before forwarding it to client.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" && !s.policy.AllowsRedirect(outbound.URL, loc) {
			s.emitAudit(egresscore.AuditEvent{
				Proto:      "http",
				Host:       host,
				Port:       HTTPPort,
				Decision:   egresscore.DecisionDeny,
				Reason:     "redirect_denied",
				DurationMs: time.Since(started).Milliseconds(),
			})
			http.Error(w, "egress redirect denied", http.StatusForbidden)
			return
		}
	}

	if resp.ContentLength > limits.MaxResponseBytes {
		s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricQuotaExhaustion, Mode: s.policy.Mode(), Proto: "http", Reason: "byte_quota_exceeded", Scope: "tunnel", Value: 1})
		s.emitAudit(egresscore.AuditEvent{
			Proto:      "http",
			Host:       host,
			Port:       HTTPPort,
			Decision:   egresscore.DecisionQuotaExceeded,
			Reason:     "byte_quota_exceeded",
			DurationMs: time.Since(started).Milliseconds(),
		})
		http.Error(w, "egress response exceeds policy limit", http.StatusBadGateway)
		return
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, copyErr := io.Copy(w, io.LimitReader(resp.Body, limits.MaxResponseBytes))
	exceeded := false
	if copyErr == nil {
		var probe [1]byte
		if n, _ := resp.Body.Read(probe[:]); n > 0 {
			exceeded = true
		}
	}

	var tx, rx int64
	if metered != nil {
		tx, rx = metered.Stats()
		if tx > 0 {
			s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: s.policy.Mode(), Proto: "http", Direction: "tx", Value: tx})
		}
		if rx > 0 {
			s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: s.policy.Mode(), Proto: "http", Direction: "rx", Value: rx})
		}
	}
	if exceeded {
		_ = resp.Body.Close()
		s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricQuotaExhaustion, Mode: s.policy.Mode(), Proto: "http", Reason: "byte_quota_exceeded", Scope: "tunnel", Value: 1})
		s.emitAudit(egresscore.AuditEvent{
			Proto:      "http",
			Host:       host,
			Port:       HTTPPort,
			Decision:   egresscore.DecisionQuotaExceeded,
			Reason:     "byte_quota_exceeded",
			BytesTx:    tx,
			BytesRx:    rx,
			DurationMs: time.Since(started).Milliseconds(),
		})
		panic(http.ErrAbortHandler)
	}
	s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricConnection, Mode: s.policy.Mode(), Proto: "http", Decision: egresscore.DecisionAllow, Reason: "policy_match", Value: 1})
	s.emitAudit(egresscore.AuditEvent{
		Proto:      "http",
		Host:       host,
		Port:       HTTPPort,
		Decision:   egresscore.DecisionAllow,
		Reason:     "policy_match",
		BytesTx:    tx,
		BytesRx:    rx,
		DurationMs: time.Since(started).Milliseconds(),
	})
}

func (s *Server) serveTLS(ctx context.Context, ln net.Listener, pending *pendingTLSRegistry) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		admitted, shouldAudit, isClosed := pending.TryAdmit(conn)
		if !admitted {
			_ = conn.Close()
			if !isClosed {
				s.recordMetric(egresscore.MetricEvent{
					Kind:   egresscore.MetricQuotaExhaustion,
					Mode:   s.policy.Mode(),
					Proto:  "tls",
					Scope:  "slot",
					Reason: "pending_tls_limit",
					Value:  1,
				})
				if shouldAudit {
					s.emitAudit(egresscore.AuditEvent{
						Proto:    "tls",
						Port:     TLSPort,
						Decision: egresscore.DecisionQuotaExceeded,
						Reason:   "pending_tls_limit",
					})
				}
			}
			continue
		}
		if s.onTLSAdmit != nil {
			s.onTLSAdmit()
		}
		go s.handleTLS(ctx, conn, pending)
	}
}

func (s *Server) handleTLS(parent context.Context, client net.Conn, pending *pendingTLSRegistry) {
	started := time.Now()
	defer pending.Done(client)
	defer client.Close()

	if !s.connLimit.Allow() {
		pending.ReleasePending(client)
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "tls",
			Port:     TLSPort,
			Decision: egresscore.DecisionQuotaExceeded,
			Reason:   "connect_qps_limit",
		})
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	clientHello, sni, err := peekClientHelloSNI(client)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil || sni == "" {
		pending.ReleasePending(client)
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "tls",
			Port:     TLSPort,
			Decision: egresscore.DecisionDeny,
			Reason:   "missing_or_invalid_sni",
		})
		return
	}

	host, normErr := egresscore.NormalizeHost(sni)
	if normErr != nil || !s.policy.AllowsHostPort(host, TLSPort) {
		pending.ReleasePending(client)
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "tls",
			Host:     host,
			SNI:      host,
			Port:     TLSPort,
			Decision: egresscore.DecisionDeny,
			Reason:   "policy_denied",
		})
		s.recordMetric(egresscore.MetricEvent{
			Kind:     egresscore.MetricDenial,
			Mode:     s.policy.Mode(),
			Proto:    "tls",
			Decision: egresscore.DecisionDeny,
			Reason:   "policy_denied",
			Value:    1,
		})
		return
	}

	limits := s.policy.Limits()
	tunCtx, cancel := context.WithTimeout(parent, limits.MaxTunnelDuration)
	defer cancel()

	var (
		closeOnce sync.Once
		upConn    net.Conn
		upClosed  bool
		upMu      sync.Mutex
	)
	teardown := func() {
		closeOnce.Do(func() {
			cancel()
			_ = client.Close()
			upMu.Lock()
			upClosed = true
			c := upConn
			upMu.Unlock()
			if c != nil {
				_ = c.Close()
			}
			if s.onTLSTeardown != nil {
				s.onTLSTeardown()
			}
		})
	}

	tunID, regErr := s.tunnels.Register(s.target, limits.MaxTunnelsPerSlot, teardown)
	if regErr != nil {
		pending.ReleasePending(client)
		decision := egresscore.DecisionQuotaExceeded
		reason := "tunnel_concurrency_limit"
		if errors.Is(regErr, egresscore.ErrRevoked) {
			decision = egresscore.DecisionRevoke
			reason = "lease_revoked"
		} else {
			s.recordMetric(egresscore.MetricEvent{
				Kind:   egresscore.MetricQuotaExhaustion,
				Mode:   s.policy.Mode(),
				Proto:  "tls",
				Scope:  "slot",
				Reason: reason,
				Value:  1,
			})
		}
		s.emitAudit(egresscore.AuditEvent{
			Proto:    "tls",
			Host:     host,
			SNI:      host,
			Port:     TLSPort,
			Decision: decision,
			Reason:   reason,
		})
		return
	}
	// Ownership transferred to TunnelRegistry; free the pending-handshake slot.
	pending.ReleasePending(client)
	s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: s.policy.Mode(), Proto: "tls", Value: 1})
	defer func() {
		s.tunnels.Unregister(s.target.LeaseID, tunID)
		s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: s.policy.Mode(), Proto: "tls", Value: -1})
	}()

	dialCtx, dialCancel := context.WithTimeout(tunCtx, limits.DialTimeout)
	rawUpstream, dialErr := s.policy.DialContext(dialCtx, s.resolver, s.dialer, host, TLSPort)
	dialCancel()
	if dialErr != nil {
		decision := egresscore.DecisionError
		reason := "upstream_dial_failed"
		if errors.Is(dialErr, egresscore.ErrDenied) {
			decision = egresscore.DecisionDeny
			reason = "blocked_ip_or_dns"
		}
		s.emitAudit(egresscore.AuditEvent{
			Proto:      "tls",
			Host:       host,
			SNI:        host,
			Port:       TLSPort,
			Decision:   decision,
			Reason:     reason,
			DurationMs: time.Since(started).Milliseconds(),
		})
		return
	}

	var quotaHit bool
	var quotaMu sync.Mutex
	metered := egresscore.NewMeteredConn(rawUpstream, egresscore.MeterConfig{
		Ctx:            tunCtx,
		MaxTotalBytes:  limits.MaxTunnelBytesTotal,
		MaxTxBytes:     limits.MaxTunnelBytesTx,
		MaxRxBytes:     limits.MaxTunnelBytesRx,
		BytesPerSecond: limits.MaxTunnelBytesPerSecond,
		IdleTimeout:    limits.IdleTimeout,
		OnQuotaExceed: func(string, int64, int64) {
			quotaMu.Lock()
			quotaHit = true
			quotaMu.Unlock()
		},
	})
	upMu.Lock()
	if upClosed {
		upMu.Unlock()
		_ = metered.Close()
		return
	}
	upConn = metered
	upMu.Unlock()
	defer teardown()

	// Replay captured ClientHello bytes before streaming remaining traffic.
	if err := writeFull(metered, clientHello); err != nil {
		return
	}

	var copyWG sync.WaitGroup
	done := make(chan struct{}, 2)
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(metered, client)
		done <- struct{}{}
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(client, metered)
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-tunCtx.Done():
	}
	teardown()
	copyWG.Wait()

	tx, rx := metered.Stats()
	if tx > 0 {
		s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: s.policy.Mode(), Proto: "tls", Direction: "tx", Value: tx})
	}
	if rx > 0 {
		s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: s.policy.Mode(), Proto: "tls", Direction: "rx", Value: rx})
	}
	decision := egresscore.DecisionAllow
	reason := "policy_match"
	quotaMu.Lock()
	if quotaHit {
		decision = egresscore.DecisionQuotaExceeded
		reason = "byte_quota_exceeded"
	}
	quotaMu.Unlock()
	if decision == egresscore.DecisionQuotaExceeded {
		s.recordMetric(egresscore.MetricEvent{
			Kind:   egresscore.MetricQuotaExhaustion,
			Mode:   s.policy.Mode(),
			Proto:  "tls",
			Scope:  "tunnel",
			Reason: reason,
			Value:  1,
		})
	}
	s.recordMetric(egresscore.MetricEvent{Kind: egresscore.MetricConnection, Mode: s.policy.Mode(), Proto: "tls", Decision: decision, Reason: reason, Value: 1})
	s.emitAudit(egresscore.AuditEvent{
		Proto:      "tls",
		Host:       host,
		SNI:        host,
		Port:       TLSPort,
		Decision:   decision,
		Reason:     reason,
		BytesTx:    tx,
		BytesRx:    rx,
		DurationMs: time.Since(started).Milliseconds(),
	})
}

func (s *Server) emitAudit(ev egresscore.AuditEvent) {
	if s.auditQueue == nil {
		return
	}
	ev.TenantID = s.cfg.TenantID
	ev.WorkspaceID = s.cfg.WorkspaceID
	ev.SlotID = s.cfg.SlotID
	ev.LeaseID = s.cfg.LeaseID
	ev.PolicyRef = s.policy.Ref()
	ev.PolicyDigest = s.policy.Digest()
	ev.Mode = s.policy.Mode()
	s.auditQueue.Enqueue(ev)
}

func (s *Server) recordMetric(ev egresscore.MetricEvent) {
	if s.metrics != nil {
		s.metrics.Record(ev)
	}
}

func parseTransparentHost(hostHeader string, expectedPort uint16) (string, error) {
	raw := strings.TrimSpace(hostHeader)
	if raw == "" || strings.ContainsAny(raw, "/\\@ \t\r\n") {
		return "", egresscore.ErrDenied
	}
	host := raw
	if strings.Contains(raw, ":") {
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", egresscore.ErrDenied
		}
		pNum, err := strconv.Atoi(pStr)
		if err != nil || pNum != int(expectedPort) {
			return "", egresscore.ErrDenied
		}
		host = h
	}
	return egresscore.NormalizeHost(host)
}

type peekConn struct {
	net.Conn
	r   io.Reader
	buf bytes.Buffer
}

func (c *peekConn) Read(p []byte) (int, error) {
	if c.buf.Len() >= maxClientHelloBytes {
		return 0, errors.New("client hello exceeds limit")
	}
	rem := maxClientHelloBytes - c.buf.Len()
	if len(p) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	if n > 0 {
		_, _ = c.buf.Write(p[:n])
	}
	return n, err
}

func (c *peekConn) Write([]byte) (int, error)       { return 0, errClientHelloCaptured }
func (c *peekConn) Close() error                    { return nil }
func (c *peekConn) LocalAddr() net.Addr             { return nil }
func (c *peekConn) RemoteAddr() net.Addr            { return nil }
func (c *peekConn) SetDeadline(time.Time) error     { return nil }
func (c *peekConn) SetReadDeadline(time.Time) error { return nil }
func (c *peekConn) SetWriteDeadline(time.Time) error {
	return nil
}

func peekClientHelloSNI(r io.Reader) ([]byte, string, error) {
	pc := &peekConn{r: r}
	var sni string
	srv := tls.Server(pc, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hello.ServerName
			return nil, errClientHelloCaptured
		},
	})
	err := srv.Handshake()
	if errors.Is(err, errClientHelloCaptured) {
		return append([]byte(nil), pc.buf.Bytes()...), sni, nil
	}
	return nil, "", err
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		switch strings.ToLower(k) {
		case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
			"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
			"content-length":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

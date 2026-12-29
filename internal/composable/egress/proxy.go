// Package egress implements the operator-preconfigured allowlist outbound
// forward proxy for Local Composable workspaces.
//
// Containers remain strictly NetworkMode="none" (zero direct IP/DNS stack).
// When a workspace references a server-predefined network_policy_ref, each
// slot receives an isolated per-slot Unix Domain Socket backed by this proxy,
// which enforces exact hostname+port allowlists, blocks all private/loopback/
// link-local/cloud-metadata IP ranges via internal/netpolicy.Policy.DialContext
// (preventing DNS rebinding), verifies TLS ClientHello SNI on HTTPS CONNECT
// tunnels, and blocks cross-policy HTTP redirect bypasses.
package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/netpolicy"
)

const (
	SocketFileName           = "egress.sock"
	ContainerEgressSocketDir = "/run/sandbox-egress"
	ContainerEgressSocket    = "/run/sandbox-egress/" + SocketFileName

	maxClientHelloPeekBytes = 64 << 10
	proxyHeaderReadTimeout  = 10 * time.Second
	maxUnixSocketPathBytes  = 103

	defaultMaxTunnelsPerSlot = 16
	defaultMaxTunnelsGlobal  = 64
	defaultTunnelIdleTimeout = 60 * time.Second
	defaultTunnelMaxDuration = 10 * time.Minute
)

var (
	ErrUnknownPolicy = errors.New("unknown network_policy_ref")
	ErrPolicyDenied  = errors.New("outbound destination denied by network policy")
	ErrInvalidPolicy = errors.New("invalid network policy configuration")
)

// CompiledPolicy is an immutable, validated Local Composable outbound policy
// backed by the shared egresscore.CompiledPolicy compiler.
type CompiledPolicy struct {
	Ref              string
	Mode             string
	Core             egresscore.CompiledPolicy
	Digest           string
	AllowedHosts     []string
	DeniedHosts      []string
	AllowedPorts     []int
	AllowRedirects   bool
	MaxResponseBytes int64
	Timeout          time.Duration
	Limits           egresscore.Limits
	Upstream         *upstreamProxyConfig
}

// PolicySummary is the safe public descriptor returned by discovery APIs.
type PolicySummary struct {
	Ref                      string   `json:"ref"`
	Transport                string   `json:"transport,omitempty"`
	Mode                     string   `json:"mode"`
	AllowedHosts             []string `json:"allowed_hosts"`
	DeniedHosts              []string `json:"denied_hosts,omitempty"`
	AllowedPorts             []int    `json:"allowed_ports"`
	AllowRedirects           bool     `json:"allow_redirects"`
	Digest                   string   `json:"digest,omitempty"`
	MaxTunnelsPerSlot        int      `json:"max_tunnels_per_slot,omitempty"`
	MaxTunnelBytesTotal      int64    `json:"max_tunnel_bytes_total,omitempty"`
	MaxSlotBytesTotal        int64    `json:"max_slot_bytes_total,omitempty"`
	MaxDNSQPS                int      `json:"max_dns_qps,omitempty"`
	MaxConnectQPS            int      `json:"max_connect_qps,omitempty"`
	IdleTimeoutSeconds       int      `json:"idle_timeout_seconds,omitempty"`
	MaxTunnelDurationSeconds int      `json:"max_tunnel_duration_seconds,omitempty"`
}

// Catalog holds the immutable startup-compiled set of operator-approved
// outbound network policies.
type Catalog struct {
	policies map[string]CompiledPolicy
	order    []string
}

// AllowsHostPort checks whether host and port are permitted before DNS resolution.
func (c CompiledPolicy) AllowsHostPort(host string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	return c.Core.AllowsHostPort(host, uint16(port))
}

// DialContext performs single-resolution DNS validation and dials only an
// already-verified public IP address, preventing SSRF and DNS rebinding in
// both allowlist and public_web modes.
func (c CompiledPolicy) DialContext(ctx context.Context, resolver netpolicy.IPResolver, dialer netpolicy.ContextDialer, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, netpolicy.ErrDenied
	}
	conn, err := c.Core.DialContext(ctx, resolver, dialer, host, uint16(port))
	if err != nil {
		switch {
		case errors.Is(err, egresscore.ErrDenied):
			return nil, netpolicy.ErrDenied
		case errors.Is(err, egresscore.ErrDial):
			return nil, netpolicy.ErrDial
		case errors.Is(err, egresscore.ErrInvalidPolicy):
			return nil, netpolicy.ErrInvalid
		}
		return nil, err
	}
	return conn, nil
}

// CompileCatalog validates and compiles operator-configured network policies.
func CompileCatalog(raw map[string]config.ComposableNetworkPolicyConfig) (*Catalog, error) {
	cat := &Catalog{
		policies: make(map[string]CompiledPolicy, len(raw)),
		order:    make([]string, 0, len(raw)),
	}
	for ref, cfg := range raw {
		corePol, err := config.CompileComposableNetworkPolicy(ref, cfg, egresscore.TransportUDSProxy)
		if err != nil {
			return nil, fmt.Errorf("%w: policy %q: %v", ErrInvalidPolicy, ref, err)
		}
		upstreamCfg, upErr := parseUpstreamProxyConfig(cfg.UpstreamProxy, cfg.UpstreamResolveDNS, cfg.UpstreamProxyCredentialsFile, cfg.UpstreamProxyCAFile)
		if upErr != nil {
			return nil, fmt.Errorf("%w: policy %q: %v", ErrInvalidPolicy, ref, upErr)
		}
		summary := corePol.Summary()
		ports := make([]int, 0, len(summary.AllowedPorts))
		for _, p := range summary.AllowedPorts {
			ports = append(ports, int(p))
		}
		allowedHosts := append([]string(nil), summary.AllowedHosts...)
		if allowedHosts == nil {
			allowedHosts = []string{}
		}
		// Keep configured denied_hosts rules in summary (preserving operator
		// rule count rather than exposing internal apex+wildcard expansion).
		deniedHosts := append([]string(nil), cfg.DeniedHosts...)
		slices.Sort(deniedHosts)
		limits := corePol.Limits()
		cat.policies[ref] = CompiledPolicy{
			Ref:              ref,
			Mode:             string(corePol.Mode()),
			Core:             corePol,
			Digest:           corePol.Digest(),
			AllowedHosts:     allowedHosts,
			DeniedHosts:      deniedHosts,
			AllowedPorts:     ports,
			AllowRedirects:   corePol.AllowRedirects(),
			MaxResponseBytes: limits.MaxResponseBytes,
			Timeout:          time.Duration(cfg.EffectiveTimeoutSeconds()) * time.Second,
			Limits:           limits,
			Upstream:         upstreamCfg,
		}
		cat.order = append(cat.order, ref)
	}
	slices.Sort(cat.order)
	return cat, nil
}

// Get returns the compiled policy for ref.
func (c *Catalog) Get(ref string) (CompiledPolicy, bool) {
	if c == nil || ref == "" {
		return CompiledPolicy{}, false
	}
	p, ok := c.policies[ref]
	return p, ok
}

// Summaries returns deterministic safe summaries of all configured policies.
func (c *Catalog) Summaries() []PolicySummary {
	if c == nil || len(c.order) == 0 {
		return []PolicySummary{}
	}
	out := make([]PolicySummary, 0, len(c.order))
	for _, ref := range c.order {
		p := c.policies[ref]
		out = append(out, PolicySummary{
			Ref:                      p.Ref,
			Transport:                string(egresscore.TransportUDSProxy),
			Mode:                     p.Mode,
			AllowedHosts:             append([]string(nil), p.AllowedHosts...),
			DeniedHosts:              append([]string(nil), p.DeniedHosts...),
			AllowedPorts:             append([]int(nil), p.AllowedPorts...),
			AllowRedirects:           p.AllowRedirects,
			Digest:                   p.Digest,
			MaxTunnelsPerSlot:        p.Limits.MaxTunnelsPerSlot,
			MaxTunnelBytesTotal:      p.Limits.MaxTunnelBytesTotal,
			MaxSlotBytesTotal:        p.Limits.MaxSlotBytesTotal,
			MaxDNSQPS:                p.Limits.MaxDNSQPS,
			MaxConnectQPS:            p.Limits.MaxConnectQPS,
			IdleTimeoutSeconds:       int(p.Limits.IdleTimeout.Seconds()),
			MaxTunnelDurationSeconds: int(p.Limits.MaxTunnelDuration.Seconds()),
		})
	}
	return out
}

type activeTunnel struct {
	mu        sync.Mutex
	closed    bool
	client    net.Conn
	upstream  net.Conn
	closeOnce sync.Once
}

func (t *activeTunnel) setUpstream(c net.Conn) bool {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		return false
	}
	t.upstream = c
	t.mu.Unlock()
	return true
}

func (t *activeTunnel) close() {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		cl := t.client
		up := t.upstream
		t.mu.Unlock()
		if cl != nil {
			_ = cl.Close()
		}
		if up != nil {
			_ = up.Close()
		}
	})
}

type idleDeadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c idleDeadlineConn) Read(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Read(p)
}

func (c idleDeadlineConn) Write(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Write(p)
}

// Proxy implements an HTTP + HTTPS CONNECT forward proxy strictly enforcing
// CompiledPolicy, zero DNS rebinding, mandatory TLS ClientHello SNI matching on
// CONNECT tunnels, bounded tunnel concurrency/idle/lifetime/byte/QPS limits,
// active tunnel teardown on Close(), structured audit emission, and HTTP
// redirect bypass protection.
type Proxy struct {
	compiled       CompiledPolicy
	resolver       netpolicy.IPResolver
	dialer         netpolicy.ContextDialer
	maxTunnels     int
	globalSem      chan struct{}
	idleTimeout    time.Duration
	maxDuration    time.Duration
	maxBytesTotal  int64
	maxBytesPerSec int64
	connectQPS     *egresscore.QPSLimiter
	slotBudget     *egresscore.SlotByteBudget

	auditMu     sync.RWMutex
	auditSink   egresscore.AuditSink
	metrics     egresscore.MetricsRecorder
	tenantID    string
	workspaceID string
	slotID      string
	leaseID     string

	mu      sync.Mutex
	closed  bool
	pending int
	tunnels map[*activeTunnel]struct{}
}

// NewProxy constructs a Policy-enforced forward proxy handler.
func NewProxy(compiled CompiledPolicy, resolver netpolicy.IPResolver, dialer netpolicy.ContextDialer) *Proxy {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	timeout := compiled.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if dialer == nil {
		dialer = &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
	}
	limits := compiled.Limits
	maxTunnels := limits.MaxTunnelsPerSlot
	if maxTunnels <= 0 {
		maxTunnels = defaultMaxTunnelsPerSlot
	}
	idleTimeout := limits.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultTunnelIdleTimeout
	}
	maxDuration := limits.MaxTunnelDuration
	if maxDuration <= 0 {
		maxDuration = defaultTunnelMaxDuration
	}
	var slotBudget *egresscore.SlotByteBudget
	if limits.MaxSlotBytesTotal > 0 {
		slotBudget = egresscore.NewSlotByteBudget(limits.MaxSlotBytesTotal)
	}
	return &Proxy{
		compiled:       compiled,
		resolver:       resolver,
		dialer:         dialer,
		maxTunnels:     maxTunnels,
		idleTimeout:    idleTimeout,
		maxDuration:    maxDuration,
		maxBytesTotal:  limits.MaxTunnelBytesTotal,
		maxBytesPerSec: limits.MaxTunnelBytesPerSecond,
		connectQPS:     egresscore.NewQPSLimiter(limits.MaxConnectQPS),
		slotBudget:     slotBudget,
		tunnels:        make(map[*activeTunnel]struct{}),
	}
}

// SetAuditContext attaches a structured AuditSink and slot ownership metadata.
func (p *Proxy) SetAuditContext(sink egresscore.AuditSink, tenantID, workspaceID, slotID, leaseID string) {
	if p == nil {
		return
	}
	p.auditMu.Lock()
	p.auditSink = sink
	p.tenantID = tenantID
	p.workspaceID = workspaceID
	p.slotID = slotID
	p.leaseID = leaseID
	p.auditMu.Unlock()
}

// SetMetrics attaches a low-cardinality MetricsRecorder.
func (p *Proxy) SetMetrics(rec egresscore.MetricsRecorder) {
	if p == nil {
		return
	}
	p.auditMu.Lock()
	p.metrics = rec
	p.auditMu.Unlock()
}

func (p *Proxy) emitAudit(proto, host string, port int, sni string, decision egresscore.Decision, reason string, bytesTx, bytesRx int64, dur time.Duration) {
	if p == nil {
		return
	}
	p.auditMu.RLock()
	sink := p.auditSink
	metrics := p.metrics
	tenantID := p.tenantID
	workspaceID := p.workspaceID
	slotID := p.slotID
	leaseID := p.leaseID
	p.auditMu.RUnlock()

	var u16Port uint16
	if port > 0 && port <= 65535 {
		u16Port = uint16(port)
	}
	if sink != nil {
		_ = sink.Emit(context.Background(), egresscore.AuditEvent{
			Timestamp:    time.Now().UTC(),
			TenantID:     tenantID,
			WorkspaceID:  workspaceID,
			SlotID:       slotID,
			LeaseID:      leaseID,
			PolicyRef:    p.compiled.Ref,
			PolicyDigest: p.compiled.Digest,
			Mode:         egresscore.Mode(p.compiled.Mode),
			Proto:        proto,
			Host:         host,
			Port:         u16Port,
			SNI:          sni,
			Decision:     decision,
			Reason:       reason,
			BytesTx:      bytesTx,
			BytesRx:      bytesRx,
			DurationMs:   dur.Milliseconds(),
		})
	}
	if metrics != nil {
		mode := egresscore.Mode(p.compiled.Mode)
		metrics.Record(egresscore.MetricEvent{
			Kind:     egresscore.MetricConnection,
			Mode:     mode,
			Proto:    proto,
			Decision: decision,
			Reason:   reason,
			Value:    1,
		})
		switch decision {
		case egresscore.DecisionDeny:
			metrics.Record(egresscore.MetricEvent{Kind: egresscore.MetricDenial, Mode: mode, Proto: proto, Decision: decision, Reason: reason, Value: 1})
		case egresscore.DecisionQuotaExceeded:
			metrics.Record(egresscore.MetricEvent{Kind: egresscore.MetricQuotaExhaustion, Mode: mode, Proto: proto, Decision: decision, Reason: reason, Scope: "slot", Value: 1})
		}
		if bytesTx > 0 {
			metrics.Record(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: mode, Proto: proto, Direction: "tx", Value: bytesTx})
		}
		if bytesRx > 0 {
			metrics.Record(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: mode, Proto: proto, Direction: "rx", Value: bytesRx})
		}
	}
}

func (p *Proxy) writeSanitizedError(w http.ResponseWriter, status int, host string, port int, reason string) {
	msg := fmt.Sprintf("egress denied (policy=%s host=%s port=%d reason=%s)", p.compiled.Ref, host, port, reason)
	if status == http.StatusTooManyRequests {
		msg = fmt.Sprintf("egress rate/quota limited (policy=%s host=%s port=%d reason=%s)", p.compiled.Ref, host, port, reason)
	} else if status == http.StatusBadGateway {
		msg = fmt.Sprintf("egress upstream error (policy=%s host=%s port=%d reason=%s)", p.compiled.Ref, host, port, reason)
	}
	http.Error(w, msg, status)
}

func (p *Proxy) isClosed() bool {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	return closed
}

// Close marks the proxy closed and immediately tears down every active hijacked
// CONNECT tunnel so egress cannot outlive slot detach or workspace destruction.
func (p *Proxy) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.closed = true
	active := make([]*activeTunnel, 0, len(p.tunnels))
	for t := range p.tunnels {
		active = append(active, t)
	}
	p.mu.Unlock()
	for _, t := range active {
		t.close()
	}
	return nil
}

func (p *Proxy) reserveTunnelSlot() bool {
	if p.globalSem != nil {
		select {
		case p.globalSem <- struct{}{}:
		default:
			return false
		}
	}
	p.mu.Lock()
	if p.closed || p.pending+len(p.tunnels) >= p.maxTunnels {
		p.mu.Unlock()
		if p.globalSem != nil {
			<-p.globalSem
		}
		return false
	}
	p.pending++
	p.mu.Unlock()
	return true
}

func (p *Proxy) releasePendingSlot() {
	p.mu.Lock()
	if p.pending > 0 {
		p.pending--
	}
	p.mu.Unlock()
	if p.globalSem != nil {
		<-p.globalSem
	}
}

func (p *Proxy) promoteTunnel(t *activeTunnel) bool {
	p.mu.Lock()
	if p.pending > 0 {
		p.pending--
	}
	if p.closed {
		p.mu.Unlock()
		if p.globalSem != nil {
			<-p.globalSem
		}
		return false
	}
	p.tunnels[t] = struct{}{}
	p.mu.Unlock()
	return true
}

func (p *Proxy) unregisterTunnel(t *activeTunnel) {
	p.mu.Lock()
	_, existed := p.tunnels[t]
	delete(p.tunnels, t)
	p.mu.Unlock()
	if existed && p.globalSem != nil {
		<-p.globalSem
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if r.URL == nil || !r.URL.IsAbs() || r.URL.User != nil {
		p.emitAudit("http", "", 0, "", egresscore.DecisionDeny, "invalid_http_url", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusForbidden, "", 0, "invalid_http_url")
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" {
		p.emitAudit("http", "", 0, "", egresscore.DecisionDeny, "https_requires_connect", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusForbidden, "", 0, "https_requires_connect")
		return
	}
	if strings.TrimSpace(r.Header.Get("Upgrade")) != "" {
		p.emitAudit("http", "", 0, "", egresscore.DecisionDeny, "upgrade_not_allowed", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusForbidden, "", 0, "upgrade_not_allowed")
		return
	}
	host, port, err := parseHostPort(r.URL.Host, 80)
	if err != nil {
		p.emitAudit("http", "", 0, "", egresscore.DecisionDeny, "invalid_destination", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusForbidden, "", 0, "invalid_destination")
		return
	}
	// Pre-check host+port before any DNS lookup.
	if !p.hostPortAllowed(host, port) {
		p.emitAudit("http", host, port, "", egresscore.DecisionDeny, "policy_host_or_port_denied", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusForbidden, host, port, "policy_host_or_port_denied")
		return
	}
	if !p.connectQPS.Allow() {
		p.emitAudit("http", host, port, "", egresscore.DecisionQuotaExceeded, "connect_qps_exceeded", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusTooManyRequests, host, port, "connect_qps_exceeded")
		return
	}
	if !p.reserveTunnelSlot() {
		p.emitAudit("http", host, port, "", egresscore.DecisionQuotaExceeded, "tunnel_capacity_exceeded", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusTooManyRequests, host, port, "tunnel_capacity_exceeded")
		return
	}
	defer p.releasePendingSlot()

	reqCtx, cancel := context.WithTimeout(r.Context(), p.compiled.Timeout)
	defer cancel()

	outReq := r.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.Host = r.URL.Host
	outReq.Close = true
	stripHopByHopHeaders(outReq.Header)

	var metered atomic.Pointer[egresscore.MeteredConn]
	var quotaHit atomic.Bool
	wrapMetered := func(raw net.Conn) net.Conn {
		mc := egresscore.NewMeteredConn(raw, egresscore.MeterConfig{
			Ctx:            reqCtx,
			MaxTotalBytes:  p.compiled.Limits.MaxTunnelBytesTotal,
			MaxTxBytes:     p.compiled.Limits.MaxTunnelBytesTx,
			MaxRxBytes:     p.compiled.Limits.MaxTunnelBytesRx,
			BytesPerSecond: p.compiled.Limits.MaxTunnelBytesPerSecond,
			IdleTimeout:    p.compiled.Limits.IdleTimeout,
			SlotBudget:     p.slotBudget,
			OnQuotaExceed: func(string, int64, int64) {
				quotaHit.Store(true)
			},
		})
		metered.Store(mc)
		return mc
	}

	var transport *http.Transport
	if p.compiled.Upstream != nil && p.compiled.Upstream.resolveDNS && (p.compiled.Upstream.scheme == "http" || p.compiled.Upstream.scheme == "https") {
		if _, err := p.compiled.validateTargetForUpstream(reqCtx, p.resolver, host, port); err != nil {
			p.emitAudit("http", host, port, "", egresscore.DecisionDeny, "dns_or_ip_denied", 0, 0, time.Since(started))
			p.writeSanitizedError(w, http.StatusForbidden, host, port, "dns_or_ip_denied")
			return
		}
		transport = &http.Transport{
			Proxy:             http.ProxyURL(p.compiled.Upstream.httpProxyURL()),
			DisableKeepAlives: true,
			DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
				dialCtx := reqCtx
				if dl, ok := dCtx.Deadline(); ok {
					var dCancel context.CancelFunc
					dialCtx, dCancel = context.WithDeadline(reqCtx, dl)
					defer dCancel()
				}
				raw, dErr := p.dialer.DialContext(dialCtx, network, addr)
				if dErr != nil {
					return nil, dErr
				}
				return wrapMetered(raw), nil
			},
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.compiled.Upstream.rootCAs},
		}
	} else {
		// Direct mode, SOCKS5, and strict HTTP/HTTPS upstream (upstream_resolve_dns=false)
		// all dial strictly through validated literal IPs (using CONNECT <ip>:<port>
		// for HTTP/HTTPS upstream) so the upstream proxy cannot re-resolve DNS while
		// outReq.Host preserves the original virtual-host header.
		transport = &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				dialCtx := reqCtx
				if dl, ok := dCtx.Deadline(); ok {
					var dCancel context.CancelFunc
					dialCtx, dCancel = context.WithDeadline(reqCtx, dl)
					defer dCancel()
				}
				var raw net.Conn
				var dErr error
				if p.compiled.Upstream != nil {
					raw, dErr = p.compiled.dialViaUpstream(dialCtx, p.resolver, p.dialer, host, port)
				} else {
					raw, dErr = p.compiled.DialContext(dialCtx, p.resolver, p.dialer, host, port)
				}
				if dErr != nil {
					return nil, dErr
				}
				return wrapMetered(raw), nil
			},
		}
	}
	defer transport.CloseIdleConnections()

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		var tx, rx int64
		if mc := metered.Load(); mc != nil {
			tx, rx = mc.Stats()
		}
		if quotaHit.Load() || errors.Is(err, egresscore.ErrQuotaExceeded) {
			p.emitAudit("http", host, port, "", egresscore.DecisionQuotaExceeded, "byte_quota_exceeded", tx, rx, time.Since(started))
			p.writeSanitizedError(w, http.StatusTooManyRequests, host, port, "byte_quota_exceeded")
			return
		}
		if errors.Is(err, netpolicy.ErrDenied) || errors.Is(err, egresscore.ErrDenied) {
			p.emitAudit("http", host, port, "", egresscore.DecisionDeny, "dns_or_ip_denied", tx, rx, time.Since(started))
			p.writeSanitizedError(w, http.StatusForbidden, host, port, "dns_or_ip_denied")
			return
		}
		p.emitAudit("http", host, port, "", egresscore.DecisionError, "upstream_dial_failed", tx, rx, time.Since(started))
		p.writeSanitizedError(w, http.StatusBadGateway, host, port, "upstream_dial_failed")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Redirect bypass protection: inspect 3xx Location headers and reject
	// duplicate Location headers or any redirect targeting a disallowed
	// scheme/host/port/IP or when redirects are disabled by policy.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		locations := resp.Header.Values("Location")
		if len(locations) > 1 {
			p.emitAudit("http", host, port, "", egresscore.DecisionDeny, "duplicate_redirect_location", 0, 0, time.Since(started))
			p.writeSanitizedError(w, http.StatusForbidden, host, port, "duplicate_redirect_location")
			return
		}
		if len(locations) == 1 {
			if loc := strings.TrimSpace(locations[0]); loc != "" {
				if !p.compiled.AllowRedirects {
					p.emitAudit("http", host, port, "", egresscore.DecisionDeny, "redirect_blocked", 0, 0, time.Since(started))
					p.writeSanitizedError(w, http.StatusForbidden, host, port, "redirect_blocked")
					return
				}
				if !p.isRedirectAllowed(r.URL, loc) {
					p.emitAudit("http", host, port, "", egresscore.DecisionDeny, "redirect_target_denied", 0, 0, time.Since(started))
					p.writeSanitizedError(w, http.StatusForbidden, host, port, "redirect_target_denied")
					return
				}
			}
		}
	}

	if resp.ContentLength > p.compiled.MaxResponseBytes {
		p.emitAudit("http", host, port, "", egresscore.DecisionQuotaExceeded, "response_size_exceeded", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusBadGateway, host, port, "response_size_exceeded")
		return
	}
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	copied, copyErr := io.Copy(w, io.LimitReader(resp.Body, p.compiled.MaxResponseBytes))
	exceeded := false
	if copyErr == nil && copied == p.compiled.MaxResponseBytes {
		var overflow [1]byte
		n, probeErr := resp.Body.Read(overflow[:])
		if n > 0 {
			exceeded = true
		} else if probeErr != nil && !errors.Is(probeErr, io.EOF) {
			copyErr = probeErr
		}
	}
	var tx, rx int64
	if mc := metered.Load(); mc != nil {
		tx, rx = mc.Stats()
	}
	if quotaHit.Load() || errors.Is(copyErr, egresscore.ErrQuotaExceeded) {
		_ = resp.Body.Close()
		p.emitAudit("http", host, port, "", egresscore.DecisionQuotaExceeded, "byte_quota_exceeded", tx, rx, time.Since(started))
		panic(http.ErrAbortHandler)
	}
	if exceeded {
		_ = resp.Body.Close()
		p.emitAudit("http", host, port, "", egresscore.DecisionQuotaExceeded, "response_size_exceeded", tx, rx, time.Since(started))
		// Signal truncation to the HTTP client instead of completing a
		// partial chunked/unknown-length 2xx response cleanly.
		panic(http.ErrAbortHandler)
	}
	if copyErr != nil {
		_ = resp.Body.Close()
		decision := egresscore.DecisionError
		reason := "upstream_read_error"
		if reqCtx.Err() != nil || errors.Is(copyErr, context.Canceled) || errors.Is(copyErr, context.DeadlineExceeded) {
			decision = egresscore.DecisionRevoke
			reason = "request_cancelled"
		}
		p.emitAudit("http", host, port, "", decision, reason, tx, rx, time.Since(started))
		panic(http.ErrAbortHandler)
	}
	p.emitAudit("http", host, port, "", egresscore.DecisionAllow, "ok", tx, rx, time.Since(started))
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	host, port, err := parseHostPort(r.Host, 443)
	if err != nil || !p.hostPortAllowed(host, port) {
		p.emitAudit("connect", host, port, "", egresscore.DecisionDeny, "policy_host_or_port_denied", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusForbidden, host, port, "policy_host_or_port_denied")
		return
	}
	if !p.connectQPS.Allow() {
		p.emitAudit("connect", host, port, "", egresscore.DecisionQuotaExceeded, "connect_qps_exceeded", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusTooManyRequests, host, port, "connect_qps_exceeded")
		return
	}
	if !p.reserveTunnelSlot() {
		p.emitAudit("connect", host, port, "", egresscore.DecisionQuotaExceeded, "tunnel_capacity_exceeded", 0, 0, time.Since(started))
		p.writeSanitizedError(w, http.StatusTooManyRequests, host, port, "tunnel_capacity_exceeded")
		return
	}
	promoted := false
	defer func() {
		if !promoted {
			p.releasePendingSlot()
		}
	}()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		return
	}
	tunnel := &activeTunnel{client: clientConn}
	if !p.promoteTunnel(tunnel) {
		promoted = true // promoteTunnel already released pending/globalSem on closed proxy
		tunnel.close()
		return
	}
	promoted = true
	defer func() {
		tunnel.close()
		p.unregisterTunnel(tunnel)
	}()

	var maxLifeTimer *time.Timer
	if p.maxDuration > 0 {
		maxLifeTimer = time.AfterFunc(p.maxDuration, tunnel.close)
		defer maxLifeTimer.Stop()
	}

	if p.idleTimeout > 0 {
		_ = clientConn.SetWriteDeadline(time.Now().Add(min(p.idleTimeout, proxyHeaderReadTimeout)))
	}
	if _, err := clientRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}

	// Require a present TLS ClientHello SNI matching the authorized CONNECT
	// hostname on EVERY CONNECT port BEFORE dialing any upstream endpoint
	// (preventing domain-fronting, SNI-omission smuggling, and unauthenticated
	// upstream TCP probing).
	_ = clientConn.SetReadDeadline(time.Now().Add(proxyHeaderReadTimeout))
	peeked, sni, sniErr := peekClientHelloSNI(clientRW)
	if sniErr != nil || sni == "" {
		p.emitAudit("connect", host, port, sni, egresscore.DecisionDeny, "sni_missing_or_invalid", 0, 0, time.Since(started))
		return
	}
	if !strings.EqualFold(sni, host) {
		p.emitAudit("connect", host, port, sni, egresscore.DecisionDeny, "sni_mismatch", 0, 0, time.Since(started))
		return
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), p.compiled.Timeout)
	var upstream net.Conn
	if p.compiled.Upstream != nil {
		upstream, err = p.compiled.dialViaUpstream(dialCtx, p.resolver, p.dialer, host, port)
	} else {
		upstream, err = p.compiled.DialContext(dialCtx, p.resolver, p.dialer, host, port)
	}
	cancel()
	if err != nil {
		if errors.Is(err, netpolicy.ErrDenied) || errors.Is(err, egresscore.ErrDenied) {
			p.emitAudit("connect", host, port, sni, egresscore.DecisionDeny, "dns_or_ip_denied", 0, 0, time.Since(started))
			return
		}
		p.emitAudit("connect", host, port, sni, egresscore.DecisionError, "upstream_dial_failed", 0, 0, time.Since(started))
		return
	}
	if !tunnel.setUpstream(upstream) {
		p.emitAudit("connect", host, port, sni, egresscore.DecisionRevoke, "proxy_closed", 0, 0, time.Since(started))
		return
	}

	// Apply sliding idle deadlines to both tunnel directions and enforce
	// per-tunnel byte/rate quotas plus cumulative slot byte budget.
	if p.idleTimeout > 0 {
		deadline := time.Now().Add(p.idleTimeout)
		_ = clientConn.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	} else {
		_ = clientConn.SetDeadline(time.Time{})
		_ = upstream.SetDeadline(time.Time{})
	}
	clientIdle := idleDeadlineConn{Conn: clientConn, timeout: p.idleTimeout}
	meterCtx, meterCancel := context.WithCancel(context.Background())
	defer meterCancel()
	var quotaExceeded atomic.Bool
	meteredUpstream := egresscore.NewMeteredConn(upstream, egresscore.MeterConfig{
		Ctx:            meterCtx,
		MaxTotalBytes:  p.maxBytesTotal,
		MaxTxBytes:     p.maxBytesTotal,
		MaxRxBytes:     p.maxBytesTotal,
		BytesPerSecond: p.maxBytesPerSec,
		IdleTimeout:    p.idleTimeout,
		SlotBudget:     p.slotBudget,
		OnQuotaExceed: func(string, int64, int64) {
			quotaExceeded.Store(true)
			tunnel.close()
		},
	})
	var bufferedTail []byte
	if clientRW.Reader.Buffered() > 0 {
		bufferedTail = make([]byte, clientRW.Reader.Buffered())
		n, _ := io.ReadFull(clientRW.Reader, bufferedTail)
		bufferedTail = bufferedTail[:n]
	}
	clientSrc := io.MultiReader(bytes.NewReader(peeked), bytes.NewReader(bufferedTail), clientIdle)

	errCh := make(chan error, 2)
	go func() {
		_, cErr := io.Copy(meteredUpstream, clientSrc)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- cErr
	}()
	go func() {
		_, cErr := io.Copy(clientIdle, meteredUpstream)
		errCh <- cErr
	}()
	firstErr := <-errCh
	meterCancel()
	tunnel.close()
	secondErr := <-errCh

	txBytes, rxBytes := meteredUpstream.Stats()
	decision := egresscore.DecisionAllow
	reason := "ok"
	switch {
	case quotaExceeded.Load() || errors.Is(firstErr, egresscore.ErrQuotaExceeded) || errors.Is(secondErr, egresscore.ErrQuotaExceeded):
		decision = egresscore.DecisionQuotaExceeded
		reason = "tunnel_or_slot_byte_quota_exceeded"
	case p.isClosed():
		decision = egresscore.DecisionRevoke
		reason = "proxy_closed"
	}
	p.emitAudit("connect", host, port, sni, decision, reason, txBytes, rxBytes, time.Since(started))
}

func (p *Proxy) hostPortAllowed(host string, port int) bool {
	return p.compiled.AllowsHostPort(host, port)
}

func (p *Proxy) isRedirectAllowed(base *url.URL, location string) bool {
	target, err := base.Parse(location)
	if err != nil || target.User != nil {
		return false
	}
	scheme := strings.ToLower(target.Scheme)
	var defaultPort int
	switch scheme {
	case "http":
		defaultPort = 80
	case "https":
		defaultPort = 443
	default:
		return false
	}
	host, port, err := parseHostPort(target.Host, defaultPort)
	if err != nil {
		return false
	}
	return p.hostPortAllowed(host, port)
}

func parseHostPort(hostport string, defaultPort int) (string, int, error) {
	raw := strings.TrimSpace(hostport)
	if raw == "" || strings.ContainsAny(raw, "/\\@ \t\r\n") {
		return "", 0, ErrPolicyDenied
	}
	host := raw
	port := defaultPort
	if strings.Contains(raw, ":") {
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, ErrPolicyDenied
		}
		pNum, err := strconv.Atoi(pStr)
		if err != nil || pNum < 1 || pNum > 65535 {
			return "", 0, ErrPolicyDenied
		}
		host = h
		port = pNum
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return "", 0, ErrPolicyDenied
	}
	return host, port, nil
}

var errSNICaptured = errors.New("sni captured")

type peekConn struct {
	net.Conn
	r   io.Reader
	buf []byte
}

func (c *peekConn) Read(p []byte) (int, error) {
	if len(c.buf) >= maxClientHelloPeekBytes {
		return 0, errors.New("client hello too large")
	}
	rem := maxClientHelloPeekBytes - len(c.buf)
	if len(p) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	if n > 0 {
		c.buf = append(c.buf, p[:n]...)
	}
	return n, err
}
func (c *peekConn) Write(p []byte) (int, error)      { return 0, errSNICaptured }
func (c *peekConn) Close() error                     { return nil }
func (c *peekConn) LocalAddr() net.Addr              { return nil }
func (c *peekConn) RemoteAddr() net.Addr             { return nil }
func (c *peekConn) SetDeadline(time.Time) error      { return nil }
func (c *peekConn) SetReadDeadline(time.Time) error  { return nil }
func (c *peekConn) SetWriteDeadline(time.Time) error { return nil }

func peekClientHelloSNI(r io.Reader) ([]byte, string, error) {
	pc := &peekConn{r: r}
	var sni string
	srv := tls.Server(pc, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hello.ServerName
			return nil, errSNICaptured
		},
	})
	err := srv.Handshake()
	if errors.Is(err, errSNICaptured) {
		return pc.buf, sni, nil
	}
	return pc.buf, "", err
}

func connectionNominatedHeaders(h http.Header) map[string]struct{} {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	skip := make(map[string]struct{})
	for _, raw := range vals {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.ToLower(strings.TrimSpace(tok))
			if name != "" {
				skip[name] = struct{}{}
			}
		}
	}
	return skip
}

func stripHopByHopHeaders(h http.Header) {
	for name := range connectionNominatedHeaders(h) {
		h.Del(name)
	}
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	skip := connectionNominatedHeaders(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if _, nominated := skip[lk]; nominated {
			continue
		}
		switch lk {
		case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
			"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// --- Per-slot UDS egress listener manager ---

type activeSlotProxy struct {
	relDir  string
	hostDir string
	proxy   *Proxy
	server  *http.Server
	ln      net.Listener
}

// SocketManager provisions isolated per-slot UDS directories and runs a
// policy-scoped egress Proxy on each slot's egress.sock while keeping containers
// strictly NetworkMode="none".
type SocketManager struct {
	root      string
	catalog   *Catalog
	globalSem chan struct{}

	mu        sync.Mutex
	auditSink egresscore.AuditSink
	metrics   egresscore.MetricsRecorder
	active    map[string]*activeSlotProxy
}

// SetAuditSink attaches an optional structured audit sink to all subsequent
// per-slot egress proxies.
func (m *SocketManager) SetAuditSink(sink egresscore.AuditSink) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.auditSink = sink
	m.mu.Unlock()
}

// SetMetrics attaches an optional low-cardinality metrics recorder to all
// subsequent per-slot egress proxies.
func (m *SocketManager) SetMetrics(rec egresscore.MetricsRecorder) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.metrics = rec
	m.mu.Unlock()
}

// NewSocketManager initializes an egress UDS SocketManager under root.
// Passing catalog == nil creates a cleanup-only manager (StartSlotEgress fails
// closed with ErrUnknownPolicy while StopSlotEgress still removes historical
// per-slot egress directories safely during recovery).
func NewSocketManager(root string, catalog *Catalog) (*SocketManager, error) {
	if strings.TrimSpace(root) == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, fmt.Errorf("%w: clean non-root absolute egress socket root is required", ErrInvalidPolicy)
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("create egress socket root: %w", err)
	}
	return &SocketManager{
		root:      root,
		catalog:   catalog,
		globalSem: make(chan struct{}, defaultMaxTunnelsGlobal),
		active:    make(map[string]*activeSlotProxy),
	}, nil
}

// Catalog returns the immutable policy catalog.
func (m *SocketManager) Catalog() *Catalog {
	if m == nil {
		return nil
	}
	return m.catalog
}

// StartSlotEgress starts an isolated UDS egress proxy bound strictly to
// policyRef for (slotID, slotGen).
func (m *SocketManager) StartSlotEgress(slotID string, slotGen uint64, policyRef string) (hostDir string, relDir string, err error) {
	return m.StartSlotEgressWithMeta("", "", slotID, slotGen, policyRef)
}

// StartSlotEgressWithMeta starts an isolated UDS egress proxy bound strictly to
// policyRef for (slotID, slotGen) and tags emitted audit events with
// (tenantID, workspaceID, slotID).
func (m *SocketManager) StartSlotEgressWithMeta(tenantID, workspaceID, slotID string, slotGen uint64, policyRef string) (hostDir string, relDir string, err error) {
	if err := instance.ValidateID(slotID); err != nil || slotGen == 0 {
		return "", "", fmt.Errorf("%w: valid slot_id and positive slot_generation are required", ErrInvalidPolicy)
	}
	compiled, ok := m.catalog.Get(policyRef)
	if !ok {
		return "", "", fmt.Errorf("%w: %q", ErrUnknownPolicy, policyRef)
	}
	relDir = fmt.Sprintf("eg-%s-%d", slotID, slotGen)
	hostDir = filepath.Join(m.root, relDir)
	sockPath := filepath.Join(hostDir, SocketFileName)
	if len(sockPath) > maxUnixSocketPathBytes {
		return "", "", fmt.Errorf("%w: egress UDS path exceeds %d bytes", ErrInvalidPolicy, maxUnixSocketPathBytes)
	}

	m.mu.Lock()
	prev := m.active[relDir]
	delete(m.active, relDir)
	sink := m.auditSink
	metrics := m.metrics
	m.mu.Unlock()
	if prev != nil {
		_ = prev.proxy.Close()
		_ = prev.server.Close()
		_ = prev.ln.Close()
	}

	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create slot egress dir: %w", err)
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(hostDir)
		return "", "", fmt.Errorf("listen slot egress UDS: %w", err)
	}
	if err := os.Chmod(sockPath, 0o666); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(hostDir)
		return "", "", fmt.Errorf("chmod slot egress UDS: %w", err)
	}

	proxy := NewProxy(compiled, nil, nil)
	proxy.globalSem = m.globalSem
	if sink != nil {
		proxy.SetAuditContext(sink, tenantID, workspaceID, slotID, relDir)
	}
	if metrics != nil {
		proxy.SetMetrics(metrics)
	}
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: proxyHeaderReadTimeout,
		IdleTimeout:       60 * time.Second,
	}
	entry := &activeSlotProxy{
		relDir:  relDir,
		hostDir: hostDir,
		proxy:   proxy,
		server:  srv,
		ln:      ln,
	}

	m.mu.Lock()
	replaced := m.active[relDir]
	m.active[relDir] = entry
	m.mu.Unlock()
	if replaced != nil {
		_ = replaced.proxy.Close()
		_ = replaced.server.Close()
		_ = replaced.ln.Close()
	}

	go func() {
		_ = srv.Serve(ln)
	}()
	return hostDir, relDir, nil
}

// StopSlotEgress stops the per-slot egress proxy, tears down all active
// hijacked CONNECT tunnels, and removes its UDS directory.
func (m *SocketManager) StopSlotEgress(relDir string) error {
	if m == nil || strings.TrimSpace(relDir) == "" {
		return nil
	}
	if strings.Contains(relDir, "/") || strings.Contains(relDir, "..") {
		return ErrInvalidPolicy
	}
	m.mu.Lock()
	entry := m.active[relDir]
	delete(m.active, relDir)
	m.mu.Unlock()

	if entry != nil {
		_ = entry.proxy.Close()
		_ = entry.server.Close()
		_ = entry.ln.Close()
	}
	return os.RemoveAll(filepath.Join(m.root, relDir))
}

// Close stops every active per-slot egress proxy, closes all active CONNECT
// tunnels, and removes their UDS dirs.
func (m *SocketManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	entries := make([]*activeSlotProxy, 0, len(m.active))
	for k, e := range m.active {
		delete(m.active, k)
		entries = append(entries, e)
	}
	m.mu.Unlock()
	for _, e := range entries {
		_ = e.proxy.Close()
		_ = e.server.Close()
		_ = e.ln.Close()
		_ = os.RemoveAll(e.hostDir)
	}
	return nil
}

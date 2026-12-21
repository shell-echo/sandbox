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
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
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

// CompiledPolicy is an immutable, validated Local Composable outbound policy.
type CompiledPolicy struct {
	Ref              string
	Mode             string
	Policy           netpolicy.Policy
	AllowedHosts     []string
	DeniedHosts      []string
	deniedExact      map[string]struct{}
	deniedSuffixes   []string
	AllowedPorts     []int
	allowedPortsMap  map[int]struct{}
	AllowRedirects   bool
	MaxResponseBytes int64
	Timeout          time.Duration
	Upstream         *upstreamProxyConfig
}

// PolicySummary is the safe public descriptor returned by discovery APIs.
type PolicySummary struct {
	Ref            string   `json:"ref"`
	Mode           string   `json:"mode"`
	AllowedHosts   []string `json:"allowed_hosts"`
	DeniedHosts    []string `json:"denied_hosts,omitempty"`
	AllowedPorts   []int    `json:"allowed_ports"`
	AllowRedirects bool     `json:"allow_redirects"`
}

// Catalog holds the immutable startup-compiled set of operator-approved
// outbound network policies.
type Catalog struct {
	policies map[string]CompiledPolicy
	order    []string
}

var reservedInternalSuffixes = []string{
	".localhost",
	".local",
	".localdomain",
	".internal",
	".arpa",
	".lan",
	".home",
	".intranet",
	".corp",
	".cluster.local",
	".svc",
	".invalid",
	".onion",
}

func isValidPublicFQDN(host string) bool {
	if host == "" || len(host) > 253 || host != strings.ToLower(strings.TrimSpace(host)) {
		return false
	}
	if strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	if host == "localhost" {
		return false
	}
	for _, suffix := range reservedInternalSuffixes {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	// Reject all-numeric TLDs (also defeats dotted-decimal/octal/hex IPv4 tricks).
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

// AllowsHostPort checks whether host and port are permitted before DNS resolution.
func (c CompiledPolicy) AllowsHostPort(host string, port int) bool {
	if _, ok := c.allowedPortsMap[port]; !ok {
		return false
	}
	if c.Mode == config.NetworkPolicyModePublicWeb {
		if !isValidPublicFQDN(host) {
			return false
		}
		if _, blocked := c.deniedExact[host]; blocked {
			return false
		}
		for _, suffix := range c.deniedSuffixes {
			if strings.HasSuffix(host, suffix) {
				return false
			}
		}
		return true
	}
	return slices.Contains(c.Policy.AllowedHosts, host)
}

// DialContext performs single-resolution DNS validation and dials only an
// already-verified public IP address, preventing SSRF and DNS rebinding in
// both allowlist and public_web modes.
func (c CompiledPolicy) DialContext(ctx context.Context, resolver netpolicy.IPResolver, dialer netpolicy.ContextDialer, host string, port int) (net.Conn, error) {
	if c.Mode != config.NetworkPolicyModePublicWeb {
		return c.Policy.DialContext(ctx, resolver, dialer, host, port)
	}
	if ctx == nil || resolver == nil || dialer == nil {
		return nil, netpolicy.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !c.AllowsHostPort(host, port) {
		return nil, netpolicy.ErrDenied
	}
	answers, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(answers) == 0 || len(answers) > 32 {
		return nil, netpolicy.ErrDenied
	}
	for _, answer := range answers {
		if netpolicy.IsBlockedIP(answer.IP) {
			return nil, netpolicy.ErrDenied
		}
	}
	for _, answer := range answers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(answer.IP.String(), strconv.Itoa(port)))
		if dialErr == nil {
			return conn, nil
		}
	}
	return nil, netpolicy.ErrDial
}

// CompileCatalog validates and compiles operator-configured network policies.
func CompileCatalog(raw map[string]config.ComposableNetworkPolicyConfig) (*Catalog, error) {
	cat := &Catalog{
		policies: make(map[string]CompiledPolicy, len(raw)),
		order:    make([]string, 0, len(raw)),
	}
	for ref, cfg := range raw {
		if !config.IsValidCapabilityID(ref) {
			return nil, fmt.Errorf("%w: invalid policy ref %q", ErrInvalidPolicy, ref)
		}
		upstreamCfg, upErr := parseUpstreamProxyConfig(cfg.UpstreamProxy, cfg.UpstreamResolveDNS)
		if upErr != nil {
			return nil, fmt.Errorf("%w: policy %q: %v", ErrInvalidPolicy, ref, upErr)
		}
		mode := cfg.EffectiveMode()
		switch mode {
		case config.NetworkPolicyModeAllowlist:
			if len(cfg.DeniedHosts) > 0 {
				return nil, fmt.Errorf("%w: policy %q: denied_hosts is only valid in public_web mode", ErrInvalidPolicy, ref)
			}
			np, err := netpolicy.New(cfg.AllowedHosts, cfg.AllowedPorts)
			if err != nil {
				return nil, fmt.Errorf("%w: policy %q: %v", ErrInvalidPolicy, ref, err)
			}
			ports := append([]int(nil), cfg.AllowedPorts...)
			slices.Sort(ports)
			hosts := append([]string(nil), np.AllowedHosts...)
			slices.Sort(hosts)
			portsMap := make(map[int]struct{}, len(ports))
			for _, port := range ports {
				portsMap[port] = struct{}{}
			}
			cat.policies[ref] = CompiledPolicy{
				Ref:              ref,
				Mode:             config.NetworkPolicyModeAllowlist,
				Policy:           np,
				AllowedHosts:     hosts,
				AllowedPorts:     ports,
				allowedPortsMap:  portsMap,
				AllowRedirects:   cfg.AllowRedirects,
				MaxResponseBytes: cfg.EffectiveMaxResponseBytes(),
				Timeout:          time.Duration(cfg.EffectiveTimeoutSeconds()) * time.Second,
				Upstream:         upstreamCfg,
			}
		case config.NetworkPolicyModePublicWeb:
			if len(cfg.AllowedHosts) > 0 {
				return nil, fmt.Errorf("%w: policy %q: allowed_hosts must be omitted in public_web mode", ErrInvalidPolicy, ref)
			}
			ports := cfg.EffectiveAllowedPorts()
			if len(ports) == 0 || len(ports) > 64 {
				return nil, fmt.Errorf("%w: policy %q: invalid allowed_ports count", ErrInvalidPolicy, ref)
			}
			portsMap := make(map[int]struct{}, len(ports))
			for _, port := range ports {
				if port < 1 || port > 65535 {
					return nil, fmt.Errorf("%w: policy %q: invalid port %d", ErrInvalidPolicy, ref, port)
				}
				if _, dup := portsMap[port]; dup {
					return nil, fmt.Errorf("%w: policy %q: duplicate port %d", ErrInvalidPolicy, ref, port)
				}
				portsMap[port] = struct{}{}
			}
			slices.Sort(ports)
			if len(cfg.DeniedHosts) > 256 {
				return nil, fmt.Errorf("%w: policy %q: too many denied_hosts entries", ErrInvalidPolicy, ref)
			}
			deniedExact := make(map[string]struct{}, len(cfg.DeniedHosts))
			var deniedSuffixes []string
			deniedHosts := make([]string, 0, len(cfg.DeniedHosts))
			seenDenied := make(map[string]struct{}, len(cfg.DeniedHosts))
			for _, dh := range cfg.DeniedHosts {
				if err := config.ValidateNetworkPolicyDeniedHost(dh); err != nil {
					return nil, fmt.Errorf("%w: policy %q: %v", ErrInvalidPolicy, ref, err)
				}
				if _, dup := seenDenied[dh]; dup {
					return nil, fmt.Errorf("%w: policy %q: duplicate denied_hosts entry %q", ErrInvalidPolicy, ref, dh)
				}
				seenDenied[dh] = struct{}{}
				deniedHosts = append(deniedHosts, dh)
				if strings.HasPrefix(dh, "*.") {
					deniedSuffixes = append(deniedSuffixes, "."+strings.TrimPrefix(dh, "*."))
				} else {
					deniedExact[dh] = struct{}{}
					deniedSuffixes = append(deniedSuffixes, "."+dh)
				}
			}
			slices.Sort(deniedHosts)
			cat.policies[ref] = CompiledPolicy{
				Ref:              ref,
				Mode:             config.NetworkPolicyModePublicWeb,
				AllowedHosts:     []string{},
				DeniedHosts:      deniedHosts,
				deniedExact:      deniedExact,
				deniedSuffixes:   deniedSuffixes,
				AllowedPorts:     ports,
				allowedPortsMap:  portsMap,
				AllowRedirects:   cfg.AllowRedirects,
				MaxResponseBytes: cfg.EffectiveMaxResponseBytes(),
				Timeout:          time.Duration(cfg.EffectiveTimeoutSeconds()) * time.Second,
				Upstream:         upstreamCfg,
			}
		default:
			return nil, fmt.Errorf("%w: policy %q: unsupported mode %q", ErrInvalidPolicy, ref, cfg.Mode)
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
			Ref:            p.Ref,
			Mode:           p.Mode,
			AllowedHosts:   append([]string(nil), p.AllowedHosts...),
			DeniedHosts:    append([]string(nil), p.DeniedHosts...),
			AllowedPorts:   append([]int(nil), p.AllowedPorts...),
			AllowRedirects: p.AllowRedirects,
		})
	}
	return out
}

type activeTunnel struct {
	client    net.Conn
	upstream  net.Conn
	closeOnce sync.Once
}

func (t *activeTunnel) close() {
	t.closeOnce.Do(func() {
		if t.client != nil {
			_ = t.client.Close()
		}
		if t.upstream != nil {
			_ = t.upstream.Close()
		}
	})
}

type idleDeadlineConn struct {
	conn    net.Conn
	timeout time.Duration
}

func (c idleDeadlineConn) Read(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return c.conn.Read(p)
}

func (c idleDeadlineConn) Write(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	return c.conn.Write(p)
}

// Proxy implements an HTTP + HTTPS CONNECT forward proxy strictly enforcing
// CompiledPolicy, zero DNS rebinding, mandatory TLS ClientHello SNI matching on
// CONNECT tunnels, bounded tunnel concurrency/idle/lifetime limits, active
// tunnel teardown on Close(), and HTTP redirect bypass protection.
type Proxy struct {
	compiled    CompiledPolicy
	resolver    netpolicy.IPResolver
	dialer      netpolicy.ContextDialer
	maxTunnels  int
	globalSem   chan struct{}
	idleTimeout time.Duration
	maxDuration time.Duration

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
	if dialer == nil {
		dialer = &net.Dialer{Timeout: compiled.Timeout, KeepAlive: 15 * time.Second}
	}
	return &Proxy{
		compiled:    compiled,
		resolver:    resolver,
		dialer:      dialer,
		maxTunnels:  defaultMaxTunnelsPerSlot,
		idleTimeout: defaultTunnelIdleTimeout,
		maxDuration: defaultTunnelMaxDuration,
		tunnels:     make(map[*activeTunnel]struct{}),
	}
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
	if r.URL == nil || !r.URL.IsAbs() || r.URL.User != nil {
		http.Error(w, "egress denied: absolute HTTP URL without userinfo required", http.StatusForbidden)
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" {
		http.Error(w, "egress denied: use CONNECT for HTTPS", http.StatusForbidden)
		return
	}
	host, port, err := parseHostPort(r.URL.Host, 80)
	if err != nil {
		http.Error(w, "egress denied: invalid destination host/port", http.StatusForbidden)
		return
	}
	// Pre-check host+port before any DNS lookup.
	if !p.hostPortAllowed(host, port) {
		http.Error(w, "egress denied by policy", http.StatusForbidden)
		return
	}

	reqCtx, cancel := context.WithTimeout(r.Context(), p.compiled.Timeout)
	defer cancel()

	outReq := r.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.Host = r.URL.Host
	outReq.Close = true
	stripHopByHopHeaders(outReq.Header)

	var transport *http.Transport
	if p.compiled.Upstream != nil && p.compiled.Upstream.resolveDNS && (p.compiled.Upstream.scheme == "http" || p.compiled.Upstream.scheme == "https") {
		if _, err := p.compiled.validateTargetForUpstream(reqCtx, p.resolver, host, port); err != nil {
			http.Error(w, "egress destination denied by policy", http.StatusForbidden)
			return
		}
		transport = &http.Transport{
			Proxy:             http.ProxyURL(p.compiled.Upstream.rawURL),
			DisableKeepAlives: true,
			DialContext:       p.dialer.DialContext,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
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
				if p.compiled.Upstream != nil {
					return p.compiled.dialViaUpstream(dCtx, p.resolver, p.dialer, host, port)
				}
				return p.compiled.DialContext(dCtx, p.resolver, p.dialer, host, port)
			},
		}
	}
	defer transport.CloseIdleConnections()

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		if errors.Is(err, netpolicy.ErrDenied) {
			http.Error(w, "egress destination denied by policy", http.StatusForbidden)
			return
		}
		http.Error(w, "egress upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Redirect bypass protection: inspect 3xx Location headers and reject any
	// redirect targeting a disallowed scheme/host/port/IP or when redirects are
	// disabled by policy.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
			if !p.compiled.AllowRedirects {
				http.Error(w, "egress redirect blocked by policy", http.StatusForbidden)
				return
			}
			if !p.isRedirectAllowed(r.URL, loc) {
				http.Error(w, "egress redirect target denied by policy", http.StatusForbidden)
				return
			}
		}
	}

	if resp.ContentLength > p.compiled.MaxResponseBytes {
		http.Error(w, "egress response exceeds policy size limit", http.StatusBadGateway)
		return
	}
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	copied, copyErr := io.Copy(w, io.LimitReader(resp.Body, p.compiled.MaxResponseBytes))
	if copyErr == nil && copied == p.compiled.MaxResponseBytes {
		var overflow [1]byte
		if n, _ := resp.Body.Read(overflow[:]); n > 0 {
			// Signal truncation to the HTTP client instead of completing a
			// partial chunked/unknown-length 2xx response cleanly.
			panic(http.ErrAbortHandler)
		}
	}
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := parseHostPort(r.Host, 443)
	if err != nil || !p.hostPortAllowed(host, port) {
		http.Error(w, "egress CONNECT denied by policy", http.StatusForbidden)
		return
	}
	if !p.reserveTunnelSlot() {
		http.Error(w, "egress CONNECT capacity exceeded or proxy closed", http.StatusTooManyRequests)
		return
	}
	promoted := false
	defer func() {
		if !promoted {
			p.releasePendingSlot()
		}
	}()

	dialCtx, cancel := context.WithTimeout(r.Context(), p.compiled.Timeout)
	var upstream net.Conn
	if p.compiled.Upstream != nil {
		upstream, err = p.compiled.dialViaUpstream(dialCtx, p.resolver, p.dialer, host, port)
	} else {
		upstream, err = p.compiled.DialContext(dialCtx, p.resolver, p.dialer, host, port)
	}
	cancel()
	if err != nil {
		if errors.Is(err, netpolicy.ErrDenied) {
			http.Error(w, "egress CONNECT destination denied by policy", http.StatusForbidden)
			return
		}
		http.Error(w, "egress upstream unavailable", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	tunnel := &activeTunnel{client: clientConn, upstream: upstream}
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
	// hostname on EVERY CONNECT port (preventing domain-fronting and
	// SNI-omission smuggling on non-443 TLS ports such as 8443).
	_ = clientConn.SetReadDeadline(time.Now().Add(proxyHeaderReadTimeout))
	peeked, sni, sniErr := peekClientHelloSNI(clientRW)
	if sniErr != nil || sni == "" || !strings.EqualFold(sni, host) {
		return
	}

	// Apply sliding idle deadlines to both tunnel directions.
	if p.idleTimeout > 0 {
		deadline := time.Now().Add(p.idleTimeout)
		_ = clientConn.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	} else {
		_ = clientConn.SetDeadline(time.Time{})
		_ = upstream.SetDeadline(time.Time{})
	}
	clientIdle := idleDeadlineConn{conn: clientConn, timeout: p.idleTimeout}
	upstreamIdle := idleDeadlineConn{conn: upstream, timeout: p.idleTimeout}
	var bufferedTail []byte
	if clientRW.Reader.Buffered() > 0 {
		bufferedTail = make([]byte, clientRW.Reader.Buffered())
		n, _ := io.ReadFull(clientRW.Reader, bufferedTail)
		bufferedTail = bufferedTail[:n]
	}
	clientSrc := io.MultiReader(bytes.NewReader(peeked), bytes.NewReader(bufferedTail), clientIdle)

	errCh := make(chan error, 2)
	go func() {
		_, cErr := io.Copy(upstreamIdle, clientSrc)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- cErr
	}()
	go func() {
		_, cErr := io.Copy(clientIdle, upstreamIdle)
		errCh <- cErr
	}()
	<-errCh
	tunnel.close()
	<-errCh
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

	mu     sync.Mutex
	active map[string]*activeSlotProxy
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

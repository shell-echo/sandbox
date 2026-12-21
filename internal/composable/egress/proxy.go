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
	"github.com/shell-echo/sandbox/internal/netpolicy"
)

const (
	SocketFileName           = "egress.sock"
	ContainerEgressSocketDir = "/run/sandbox-egress"
	ContainerEgressSocket    = "/run/sandbox-egress/" + SocketFileName

	maxClientHelloPeekBytes = 64 << 10
	proxyHeaderReadTimeout  = 10 * time.Second
)

var (
	ErrUnknownPolicy = errors.New("unknown network_policy_ref")
	ErrPolicyDenied  = errors.New("outbound destination denied by network policy")
	ErrInvalidPolicy = errors.New("invalid network policy configuration")
)

// CompiledPolicy is an immutable, validated outbound allowlist policy.
type CompiledPolicy struct {
	Ref              string
	Policy           netpolicy.Policy
	AllowedHosts     []string
	AllowedPorts     []int
	AllowRedirects   bool
	MaxResponseBytes int64
	Timeout          time.Duration
}

// PolicySummary is the safe public descriptor returned by discovery APIs.
type PolicySummary struct {
	Ref            string   `json:"ref"`
	AllowedHosts   []string `json:"allowed_hosts"`
	AllowedPorts   []int    `json:"allowed_ports"`
	AllowRedirects bool     `json:"allow_redirects"`
}

// Catalog holds the immutable startup-compiled set of operator-approved
// outbound network policies.
type Catalog struct {
	policies map[string]CompiledPolicy
	order    []string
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
		np, err := netpolicy.New(cfg.AllowedHosts, cfg.AllowedPorts)
		if err != nil {
			return nil, fmt.Errorf("%w: policy %q: %v", ErrInvalidPolicy, ref, err)
		}
		ports := append([]int(nil), cfg.AllowedPorts...)
		slices.Sort(ports)
		hosts := append([]string(nil), np.AllowedHosts...)
		slices.Sort(hosts)
		cat.policies[ref] = CompiledPolicy{
			Ref:              ref,
			Policy:           np,
			AllowedHosts:     hosts,
			AllowedPorts:     ports,
			AllowRedirects:   cfg.AllowRedirects,
			MaxResponseBytes: cfg.EffectiveMaxResponseBytes(),
			Timeout:          time.Duration(cfg.EffectiveTimeoutSeconds()) * time.Second,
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
			AllowedHosts:   append([]string(nil), p.AllowedHosts...),
			AllowedPorts:   append([]int(nil), p.AllowedPorts...),
			AllowRedirects: p.AllowRedirects,
		})
	}
	return out
}

// Proxy implements an HTTP + HTTPS CONNECT forward proxy strictly enforcing
// CompiledPolicy, zero DNS rebinding, SNI matching on port 443, and HTTP
// redirect bypass protection.
type Proxy struct {
	compiled CompiledPolicy
	resolver netpolicy.IPResolver
	dialer   netpolicy.ContextDialer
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
		compiled: compiled,
		resolver: resolver,
		dialer:   dialer,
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

	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			return p.compiled.Policy.DialContext(dCtx, p.resolver, p.dialer, host, port)
		},
	}
	defer transport.CloseIdleConnections()

	outReq := r.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.Host = r.URL.Host
	outReq.Close = true
	stripHopByHopHeaders(outReq.Header)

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

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, p.compiled.MaxResponseBytes))
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := parseHostPort(r.Host, 443)
	if err != nil || !p.hostPortAllowed(host, port) {
		http.Error(w, "egress CONNECT denied by policy", http.StatusForbidden)
		return
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), p.compiled.Timeout)
	upstream, err := p.compiled.Policy.DialContext(dialCtx, p.resolver, p.dialer, host, port)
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
	defer func() {
		_ = clientConn.Close()
		_ = upstream.Close()
	}()

	if _, err := clientRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}

	var prefixReader io.Reader = clientRW
	if port == 443 {
		// Require a present TLS ClientHello SNI matching the authorized CONNECT
		// hostname (prevents both domain-fronting and SNI-omission smuggling).
		_ = clientConn.SetReadDeadline(time.Now().Add(proxyHeaderReadTimeout))
		peeked, sni, sniErr := peekClientHelloSNI(clientRW)
		_ = clientConn.SetReadDeadline(time.Time{})
		if sniErr != nil || sni == "" || !strings.EqualFold(sni, host) {
			return
		}
		prefixReader = io.MultiReader(strings.NewReader(string(peeked)), clientRW)
	}

	errCh := make(chan error, 2)
	go func() {
		_, cErr := io.Copy(upstream, prefixReader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- cErr
	}()
	go func() {
		_, cErr := io.Copy(clientConn, upstream)
		errCh <- cErr
	}()
	<-errCh
}

func (p *Proxy) hostPortAllowed(host string, port int) bool {
	if _, ok := p.compiled.Policy.AllowedPorts[port]; !ok {
		return false
	}
	return slices.Contains(p.compiled.Policy.AllowedHosts, host)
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

func stripHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Proxy-Connection") ||
			strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Keep-Alive") {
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
	server  *http.Server
	ln      net.Listener
}

// SocketManager provisions isolated per-slot UDS directories and runs a
// policy-scoped egress Proxy on each slot's egress.sock while keeping containers
// strictly NetworkMode="none".
type SocketManager struct {
	root    string
	catalog *Catalog

	mu     sync.Mutex
	active map[string]*activeSlotProxy
}

// NewSocketManager initializes an egress UDS SocketManager under root.
func NewSocketManager(root string, catalog *Catalog) (*SocketManager, error) {
	if strings.TrimSpace(root) == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, fmt.Errorf("%w: clean non-root absolute egress socket root is required", ErrInvalidPolicy)
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("create egress socket root: %w", err)
	}
	return &SocketManager{
		root:    root,
		catalog: catalog,
		active:  make(map[string]*activeSlotProxy),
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
	compiled, ok := m.catalog.Get(policyRef)
	if !ok {
		return "", "", fmt.Errorf("%w: %q", ErrUnknownPolicy, policyRef)
	}
	relDir = fmt.Sprintf("eg-%s-%d", slotID, slotGen)
	hostDir = filepath.Join(m.root, relDir)
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create slot egress dir: %w", err)
	}
	sockPath := filepath.Join(hostDir, SocketFileName)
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
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: proxyHeaderReadTimeout,
		IdleTimeout:       60 * time.Second,
	}
	entry := &activeSlotProxy{
		relDir:  relDir,
		hostDir: hostDir,
		server:  srv,
		ln:      ln,
	}

	m.mu.Lock()
	m.active[relDir] = entry
	m.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return hostDir, relDir, nil
}

// StopSlotEgress stops the per-slot egress proxy and removes its UDS directory.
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
		_ = entry.server.Close()
		_ = entry.ln.Close()
	}
	return os.RemoveAll(filepath.Join(m.root, relDir))
}

// Close stops every active per-slot egress proxy and removes their UDS dirs.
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
		_ = e.server.Close()
		_ = e.ln.Close()
		_ = os.RemoveAll(e.hostDir)
	}
	return nil
}

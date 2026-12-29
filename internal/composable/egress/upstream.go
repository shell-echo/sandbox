package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/egressproxy"
	"github.com/shell-echo/sandbox/internal/netpolicy"
)

// upstreamProxyConfig holds the validated host-only upstream proxy parameters.
// It is never serialized into API responses, container environment variables,
// or caller-visible error messages.
type upstreamProxyConfig struct {
	scheme     string // "http", "https", or "socks5"
	host       string
	port       int
	addr       string
	username   string
	password   string
	hasAuth    bool
	resolveDNS bool
	rawURL     *url.URL
	rootCAs    *x509.CertPool
}

func parseUpstreamProxyConfig(raw string, resolveDNS bool, credsFile, caFile string) (*upstreamProxyConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if resolveDNS {
			return nil, fmt.Errorf("%w: upstream_resolve_dns requires upstream_proxy", ErrInvalidPolicy)
		}
		if strings.TrimSpace(credsFile) != "" || strings.TrimSpace(caFile) != "" {
			return nil, fmt.Errorf("%w: upstream_proxy credentials/CA files require upstream_proxy", ErrInvalidPolicy)
		}
		return nil, nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return nil, fmt.Errorf("%w: invalid upstream_proxy URL", ErrInvalidPolicy)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid upstream_proxy URL", ErrInvalidPolicy)
	}
	scheme := strings.ToLower(u.Scheme)
	var defaultPort int
	switch scheme {
	case "http":
		defaultPort = 80
	case "https":
		defaultPort = 443
	case "socks5":
		defaultPort = 1080
	default:
		return nil, fmt.Errorf("%w: unsupported upstream_proxy scheme (want http, https, or socks5)", ErrInvalidPolicy)
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: upstream_proxy must not include path, query, or fragment", ErrInvalidPolicy)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: upstream_proxy host is required", ErrInvalidPolicy)
	}
	port := defaultPort
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid upstream_proxy port", ErrInvalidPolicy)
		}
		port = p
	}
	cfg := &upstreamProxyConfig{
		scheme:     scheme,
		host:       host,
		port:       port,
		addr:       net.JoinHostPort(host, strconv.Itoa(port)),
		resolveDNS: resolveDNS,
		rawURL:     u,
	}
	if u.User != nil {
		if strings.TrimSpace(credsFile) != "" {
			return nil, fmt.Errorf("%w: upstream_proxy cannot embed credentials when upstream_proxy_credentials_file is set", ErrInvalidPolicy)
		}
		cfg.username = u.User.Username()
		cfg.password, _ = u.User.Password()
		if len(cfg.username) > 255 || len(cfg.password) > 255 ||
			strings.ContainsAny(cfg.username, "\r\n\x00") ||
			strings.ContainsAny(cfg.password, "\r\n\x00") {
			return nil, fmt.Errorf("%w: invalid upstream_proxy credentials", ErrInvalidPolicy)
		}
		cfg.hasAuth = true
	}
	if strings.TrimSpace(credsFile) != "" {
		creds, err := egressproxy.LoadCredentialsFile(credsFile)
		if err != nil {
			return nil, fmt.Errorf("%w: load upstream_proxy_credentials_file: %v", ErrInvalidPolicy, err)
		}
		cfg.username = creds.Username
		cfg.password = creds.Password
		cfg.hasAuth = true
	}
	if strings.TrimSpace(caFile) != "" {
		pool, err := egressproxy.LoadCACertPoolFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("%w: load upstream_proxy_ca_file: %v", ErrInvalidPolicy, err)
		}
		cfg.rootCAs = pool
	}
	return cfg, nil
}

func (u *upstreamProxyConfig) httpProxyURL() *url.URL {
	if u == nil || u.rawURL == nil {
		return nil
	}
	cp := *u.rawURL
	if u.hasAuth && cp.User == nil {
		cp.User = url.UserPassword(u.username, u.password)
	}
	return &cp
}

func (u *upstreamProxyConfig) basicProxyAuthHeader() string {
	if u == nil || !u.hasAuth {
		return ""
	}
	creds := u.username + ":" + u.password
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(creds))
}

var fakeIPNet = func() *net.IPNet {
	_, n, err := net.ParseCIDR("198.18.0.0/15")
	if err != nil {
		panic(err)
	}
	return n
}()

// validateTargetForUpstream enforces the full policy floor (host/port policy,
// bare-IP & internal-suffix blocks, and host-side blockedCIDRs DNS validation)
// BEFORE any connection is handed to an upstream proxy.
//
// When u.resolveDNS is false (default), host DNS resolution is mandatory and
// any resolution failure or blocked IP answer fails closed with netpolicy.ErrDenied.
// When u.resolveDNS is true (explicit operator opt-in for trusted proxies or
// fake-IP dev proxies), resolution failures and RFC 2544 fake-IP (198.18.0.0/15)
// answers are tolerated, while real private/loopback/metadata/NAT64 answers
// still fail closed with netpolicy.ErrDenied.
func (c CompiledPolicy) validateTargetForUpstream(ctx context.Context, resolver netpolicy.IPResolver, host string, port int) ([]net.IP, error) {
	if !c.AllowsHostPort(host, port) {
		return nil, netpolicy.ErrDenied
	}
	if resolver == nil {
		if c.Upstream != nil && c.Upstream.resolveDNS {
			return nil, nil
		}
		return nil, netpolicy.ErrDenied
	}
	answers, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(answers) == 0 {
		if c.Upstream != nil && c.Upstream.resolveDNS {
			return nil, nil
		}
		return nil, netpolicy.ErrDenied
	}
	if len(answers) > 32 {
		return nil, netpolicy.ErrDenied
	}
	ips := make([]net.IP, 0, len(answers))
	for _, ans := range answers {
		if ans.IP == nil {
			return nil, netpolicy.ErrDenied
		}
		if netpolicy.IsBlockedIP(ans.IP) {
			if c.Upstream != nil && c.Upstream.resolveDNS && fakeIPNet.Contains(ans.IP) {
				continue
			}
			return nil, netpolicy.ErrDenied
		}
		ips = append(ips, ans.IP)
	}
	if len(ips) == 0 && (c.Upstream == nil || !c.Upstream.resolveDNS) {
		return nil, netpolicy.ErrDenied
	}
	return ips, nil
}

// dialViaUpstream establishes a TCP stream to host:port through the configured
// host-side upstream proxy (HTTP/HTTPS CONNECT or SOCKS5) after validating the
// target against the full policy floor.
func (c CompiledPolicy) dialViaUpstream(ctx context.Context, resolver netpolicy.IPResolver, dialer netpolicy.ContextDialer, host string, port int) (net.Conn, error) {
	if c.Upstream == nil {
		return c.DialContext(ctx, resolver, dialer, host, port)
	}
	if ctx == nil || dialer == nil {
		return nil, netpolicy.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	validatedIPs, err := c.validateTargetForUpstream(ctx, resolver, host, port)
	if err != nil {
		return nil, err
	}
	switch c.Upstream.scheme {
	case "http", "https":
		if !c.Upstream.resolveDNS && len(validatedIPs) > 0 {
			for _, ip := range validatedIPs {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				conn, dErr := c.Upstream.dialHTTPConnect(ctx, dialer, ip.String(), port)
				if dErr == nil {
					return conn, nil
				}
			}
			return nil, netpolicy.ErrDial
		}
		return c.Upstream.dialHTTPConnect(ctx, dialer, host, port)
	case "socks5":
		if !c.Upstream.resolveDNS && len(validatedIPs) > 0 {
			for _, ip := range validatedIPs {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				conn, dErr := c.Upstream.dialSOCKS5IP(ctx, dialer, ip, port)
				if dErr == nil {
					return conn, nil
				}
			}
			return nil, netpolicy.ErrDial
		}
		return c.Upstream.dialSOCKS5Domain(ctx, dialer, host, port)
	default:
		return nil, netpolicy.ErrInvalid
	}
}

const defaultUpstreamHandshakeTimeout = 15 * time.Second

func (u *upstreamProxyConfig) dialProxyConn(ctx context.Context, dialer netpolicy.ContextDialer) (net.Conn, func() bool, error) {
	deadline := time.Now().Add(defaultUpstreamHandshakeTimeout)
	if existing, ok := ctx.Deadline(); ok && existing.Before(deadline) {
		deadline = existing
	}
	hsCtx, hsCancel := context.WithDeadline(ctx, deadline)
	conn, err := dialer.DialContext(hsCtx, "tcp", u.addr)
	if err != nil {
		hsCancel()
		return nil, nil, netpolicy.ErrDial
	}
	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(hsCtx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	cleanup := func() bool {
		stopped := stopCancel()
		hsCancel()
		return stopped
	}
	if u.scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: u.host,
			RootCAs:    u.rootCAs,
		})
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = cleanup()
			_ = conn.Close()
			return nil, nil, netpolicy.ErrDial
		}
		return tlsConn, cleanup, nil
	}
	return conn, cleanup, nil
}

func (u *upstreamProxyConfig) dialHTTPConnect(ctx context.Context, dialer netpolicy.ContextDialer, targetHost string, targetPort int) (net.Conn, error) {
	conn, stopHandshake, err := u.dialProxyConn(ctx, dialer)
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(target)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(target)
	req.WriteString("\r\n")
	if auth := u.basicProxyAuthHeader(); auth != "" {
		req.WriteString("Proxy-Authorization: ")
		req.WriteString(auth)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	br := bufio.NewReader(io.LimitReader(conn, 16<<10))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	if !stopHandshake() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// Preserve any bytes eagerly read past the CONNECT response headers.
		extra := make([]byte, br.Buffered())
		n, _ := io.ReadFull(br, extra)
		return &bufferedPrefixConn{Conn: conn, prefix: extra[:n]}, nil
	}
	return conn, nil
}

func (u *upstreamProxyConfig) socks5Handshake(ctx context.Context, dialer netpolicy.ContextDialer) (net.Conn, func() bool, error) {
	conn, stopHandshake, err := u.dialProxyConn(ctx, dialer)
	if err != nil {
		return nil, nil, err
	}
	var methods []byte
	if u.hasAuth {
		// Never offer 0x00 (no-auth) when operator credentials are configured.
		methods = []byte{0x05, 0x01, 0x02}
	} else {
		methods = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(methods); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, nil, netpolicy.ErrDial
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil || sel[0] != 0x05 {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, nil, netpolicy.ErrDial
	}
	switch sel[1] {
	case 0x00:
		if u.hasAuth {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, netpolicy.ErrDial
		}
		// No authentication required.
	case 0x02:
		if !u.hasAuth {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, netpolicy.ErrDial
		}
		buf := make([]byte, 0, 3+len(u.username)+len(u.password))
		buf = append(buf, 0x01, byte(len(u.username)))
		buf = append(buf, u.username...)
		buf = append(buf, byte(len(u.password)))
		buf = append(buf, u.password...)
		if _, err := conn.Write(buf); err != nil {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, netpolicy.ErrDial
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil || authResp[0] != 0x01 || authResp[1] != 0x00 {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, netpolicy.ErrDial
		}
	default:
		_ = stopHandshake()
		_ = conn.Close()
		return nil, nil, netpolicy.ErrDial
	}
	return conn, stopHandshake, nil
}

func finishSOCKS5Connect(ctx context.Context, conn net.Conn, stopHandshake func() bool, req []byte) (net.Conn, error) {
	if _, err := conn.Write(req); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	var discardLen int
	switch hdr[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, netpolicy.ErrDial
		}
		discardLen = int(l[0]) + 2
	default:
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	if !stopHandshake() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, netpolicy.ErrDial
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (u *upstreamProxyConfig) dialSOCKS5IP(ctx context.Context, dialer netpolicy.ContextDialer, ip net.IP, port int) (net.Conn, error) {
	conn, stopHandshake, err := u.socks5Handshake(ctx, dialer)
	if err != nil {
		return nil, err
	}
	var req []byte
	if ip4 := ip.To4(); ip4 != nil {
		req = make([]byte, 4+4+2)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
		copy(req[4:8], ip4)
		binary.BigEndian.PutUint16(req[8:10], uint16(port))
	} else if ip16 := ip.To16(); ip16 != nil {
		req = make([]byte, 4+16+2)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x04
		copy(req[4:20], ip16)
		binary.BigEndian.PutUint16(req[20:22], uint16(port))
	} else {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, netpolicy.ErrDenied
	}
	return finishSOCKS5Connect(ctx, conn, stopHandshake, req)
}

func (u *upstreamProxyConfig) dialSOCKS5Domain(ctx context.Context, dialer netpolicy.ContextDialer, host string, port int) (net.Conn, error) {
	if len(host) == 0 || len(host) > 255 {
		return nil, netpolicy.ErrDenied
	}
	conn, stopHandshake, err := u.socks5Handshake(ctx, dialer)
	if err != nil {
		return nil, err
	}
	req := make([]byte, 4+1+len(host)+2)
	req[0], req[1], req[2], req[3], req[4] = 0x05, 0x01, 0x00, 0x03, byte(len(host))
	copy(req[5:5+len(host)], host)
	binary.BigEndian.PutUint16(req[5+len(host):], uint16(port))
	return finishSOCKS5Connect(ctx, conn, stopHandshake, req)
}

type bufferedPrefixConn struct {
	net.Conn
	prefix []byte
}

func (c *bufferedPrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

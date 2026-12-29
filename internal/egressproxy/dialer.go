// Package egressproxy implements the shared, runtime-neutral corporate
// upstream forward-proxy dialer (HTTP CONNECT, HTTPS CONNECT, SOCKS5) and
// strict FD-bound credential/CA file loaders for sandbox outbound gateways and
// relays.
//
// Inward-dependency invariant: depends ONLY on the Go standard library,
// internal/netpolicy, and internal/egresscore. Never imports config, driver,
// composable, fleet, or provider packages.
package egressproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/netpolicy"
)

const (
	maxCredentialFileBytes  = 4 << 10
	maxCAFileBytes          = 1 << 20
	maxConnectHeaderBytes   = 16 << 10
	defaultHandshakeTimeout = 15 * time.Second
)

var fakeIPNet = func() *net.IPNet {
	_, n, err := net.ParseCIDR("198.18.0.0/15")
	if err != nil {
		panic(err)
	}
	return n
}()

// Credentials holds non-logged upstream proxy authentication material loaded
// exclusively from an operator-mounted mode-0400/0600 file.
type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Validate checks credential bounds and rejects header-injection characters.
func (c Credentials) Validate() error {
	if c.Username == "" {
		return fmt.Errorf("%w: upstream proxy username is required", egresscore.ErrInvalidPolicy)
	}
	if len(c.Username) > 255 || len(c.Password) > 255 {
		return fmt.Errorf("%w: upstream proxy credentials exceed 255 bytes", egresscore.ErrInvalidPolicy)
	}
	if strings.ContainsAny(c.Username, "\r\n\x00:") || strings.ContainsAny(c.Password, "\r\n\x00") {
		return fmt.Errorf("%w: upstream proxy credentials contain forbidden characters", egresscore.ErrInvalidPolicy)
	}
	return nil
}

// LoadCredentialsFile securely opens path with O_NOFOLLOW, verifies regular
// file + mode (no group/other permissions, i.e., mode & 0o077 == 0) + bounded
// size on the same file descriptor, and parses either JSON
// {"username":"...","password":"..."} or single-line "username:password".
func LoadCredentialsFile(path string) (Credentials, error) {
	raw, err := readStrictRegularFile(path, maxCredentialFileBytes, true)
	if err != nil {
		return Credentials{}, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return Credentials{}, fmt.Errorf("%w: upstream proxy credentials file is empty", egresscore.ErrInvalidPolicy)
	}
	var creds Credentials
	if strings.HasPrefix(trimmed, "{") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&creds); err != nil {
			return Credentials{}, fmt.Errorf("%w: decode upstream proxy credentials: %v", egresscore.ErrInvalidPolicy, err)
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return Credentials{}, fmt.Errorf("%w: trailing content in upstream proxy credentials", egresscore.ErrInvalidPolicy)
		}
	} else {
		if strings.ContainsAny(trimmed, "\r\n") {
			return Credentials{}, fmt.Errorf("%w: upstream proxy credentials must be a single line or JSON object", egresscore.ErrInvalidPolicy)
		}
		user, pass, ok := strings.Cut(trimmed, ":")
		if !ok {
			return Credentials{}, fmt.Errorf("%w: upstream proxy credentials must use username:password or JSON format", egresscore.ErrInvalidPolicy)
		}
		creds = Credentials{Username: user, Password: pass}
	}
	if err := creds.Validate(); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

// LoadCACertPoolFile securely opens a PEM root CA bundle with O_NOFOLLOW and
// returns a non-empty *x509.CertPool for verifying corporate TLS proxies or
// private HTTPS origins.
func LoadCACertPoolFile(path string) (*x509.CertPool, error) {
	raw, err := readStrictRegularFile(path, maxCAFileBytes, false)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%w: CA bundle contains no valid PEM certificates", egresscore.ErrInvalidPolicy)
	}
	return pool, nil
}

func readStrictRegularFile(path string, maxBytes int64, strictMode bool) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return nil, fmt.Errorf("%w: file path must be a clean absolute path", egresscore.ErrInvalidPolicy)
	}
	fd, err := syscall.Open(trimmed, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open file: %v", egresscore.ErrInvalidPolicy, err)
	}
	defer func() { _ = syscall.Close(fd) }()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%w: stat file: %v", egresscore.ErrInvalidPolicy, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: path must be a regular non-symlink file", egresscore.ErrInvalidPolicy)
	}
	perm := st.Mode & 0o777
	if strictMode && perm&0o077 != 0 {
		return nil, fmt.Errorf("%w: credential file mode %04o must not grant group or world permissions", egresscore.ErrInvalidPolicy, perm)
	}
	if !strictMode && perm&0o002 != 0 {
		return nil, fmt.Errorf("%w: file mode %04o must not be world-writable", egresscore.ErrInvalidPolicy, perm)
	}
	if st.Size < 0 || st.Size > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", egresscore.ErrInvalidPolicy, maxBytes)
	}
	buf := make([]byte, 0, st.Size)
	tmp := make([]byte, 4096)
	for {
		n, rErr := syscall.Read(fd, tmp)
		if n > 0 {
			if int64(len(buf)+n) > maxBytes {
				return nil, fmt.Errorf("%w: file exceeds %d bytes", egresscore.ErrInvalidPolicy, maxBytes)
			}
			buf = append(buf, tmp[:n]...)
		}
		if rErr != nil {
			if errors.Is(rErr, syscall.EINTR) {
				continue
			}
			return nil, fmt.Errorf("%w: read file: %v", egresscore.ErrInvalidPolicy, rErr)
		}
		if n == 0 {
			break
		}
	}
	return buf, nil
}

// IsOwnedReadableBy reports whether path is a regular non-symlink file owned
// by targetUID with owner-read permission and no group/world permission bits.
func IsOwnedReadableBy(path string, targetUID uint32) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return false
	}
	fd, err := syscall.Open(trimmed, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false
	}
	perm := st.Mode & 0o777
	return st.Uid == targetUID && perm&0o400 != 0 && perm&0o077 == 0
}

// VerifyReadableBy verifies that path is a regular non-symlink file readable
// by targetUID:targetGID (used for non-secret CA bundles mounted into
// unprivileged gateway containers).
func VerifyReadableBy(path string, targetUID, targetGID uint32) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return fmt.Errorf("%w: file path must be a clean absolute path", egresscore.ErrInvalidPolicy)
	}
	fd, err := syscall.Open(trimmed, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: open file: %v", egresscore.ErrInvalidPolicy, err)
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: stat file: %v", egresscore.ErrInvalidPolicy, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("%w: path must be a regular non-symlink file", egresscore.ErrInvalidPolicy)
	}
	perm := st.Mode & 0o777
	if perm&0o002 != 0 {
		return fmt.Errorf("%w: file mode %04o must not be world-writable", egresscore.ErrInvalidPolicy, perm)
	}
	var readable bool
	switch {
	case st.Uid == targetUID:
		readable = perm&0o400 != 0
	case st.Gid == targetGID:
		readable = perm&0o040 != 0
	default:
		readable = perm&0o004 != 0
	}
	if readable {
		return nil
	}
	return fmt.Errorf("%w: file (uid=%d gid=%d mode=%04o) is not readable by gateway %d:%d", egresscore.ErrInvalidPolicy, st.Uid, st.Gid, perm, targetUID, targetGID)
}

// StageCredentialsForGateway validates srcPath strictly and ensures the
// resulting mount source is a regular 0400/0600 file owned by targetUID.
// If srcPath is already owned by targetUID (0400/0600), it returns srcPath
// without staging. Otherwise it atomically writes a private 0400 copy at
// destPath owned by targetUID:targetGID; if ownership cannot be transferred,
// it fails closed so containers are never started with unreadable credentials.
func StageCredentialsForGateway(srcPath, destPath string, targetUID, targetGID uint32) (string, bool, error) {
	return StageCredentialsForGatewayWithChown(srcPath, destPath, targetUID, targetGID, os.Chown)
}

// StageCredentialsForGatewayWithChown is identical to StageCredentialsForGateway
// with an injectable chown function for deterministic non-root unit tests.
func StageCredentialsForGatewayWithChown(srcPath, destPath string, targetUID, targetGID uint32, chownFn func(string, int, int) error) (string, bool, error) {
	if _, err := LoadCredentialsFile(srcPath); err != nil {
		return "", false, err
	}
	raw, err := readStrictRegularFile(srcPath, maxCredentialFileBytes, true)
	if err != nil {
		return "", false, err
	}
	if IsOwnedReadableBy(srcPath, targetUID) {
		return srcPath, false, nil
	}
	dest := strings.TrimSpace(destPath)
	if dest == "" || !strings.HasPrefix(dest, "/") || filepath.Clean(dest) != dest {
		return "", false, fmt.Errorf("%w: invalid credential staging destination", egresscore.ErrInvalidPolicy)
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false, fmt.Errorf("%w: create credential staging directory: %v", egresscore.ErrInvalidPolicy, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", false, fmt.Errorf("%w: secure credential staging directory: %v", egresscore.ErrInvalidPolicy, err)
	}
	tmp, err := os.CreateTemp(dir, ".gw-creds-*")
	if err != nil {
		return "", false, fmt.Errorf("%w: create staged credential file: %v", egresscore.ErrInvalidPolicy, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanupTmp()
		return "", false, fmt.Errorf("%w: chmod staged credential file: %v", egresscore.ErrInvalidPolicy, err)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanupTmp()
		return "", false, fmt.Errorf("%w: write staged credential file: %v", egresscore.ErrInvalidPolicy, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		return "", false, fmt.Errorf("%w: sync staged credential file: %v", egresscore.ErrInvalidPolicy, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", false, fmt.Errorf("%w: close staged credential file: %v", egresscore.ErrInvalidPolicy, err)
	}
	if err := os.Chmod(tmpName, 0o400); err != nil {
		_ = os.Remove(tmpName)
		return "", false, fmt.Errorf("%w: chmod staged credential file 0400: %v", egresscore.ErrInvalidPolicy, err)
	}
	if chownFn == nil {
		chownFn = os.Chown
	}
	if err := chownFn(tmpName, int(targetUID), int(targetGID)); err != nil {
		_ = os.Remove(tmpName)
		return "", false, fmt.Errorf("%w: credentials file is not owned by gateway uid %d and chown to %d:%d failed (%v); chown the source file to %d:%d (0400) or grant CAP_CHOWN", egresscore.ErrInvalidPolicy, targetUID, targetUID, targetGID, err, targetUID, targetGID)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return "", false, fmt.Errorf("%w: install staged credential file: %v", egresscore.ErrInvalidPolicy, err)
	}
	return dest, true, nil
}

// RemoveStagedCredentials zeroes (best-effort) and removes a per-gateway staged
// credential file on teardown. Returns nil when the file is already absent or
// successfully removed, and a non-nil error if stat or removal fails so callers
// can retain cleanup anchors for retry.
func RemoveStagedCredentials(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("%w: staged credentials path must be a clean non-root absolute path", egresscore.ErrInvalidPolicy)
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxCredentialFileBytes {
		_ = os.Chmod(path, 0o600)
		if f, oErr := os.OpenFile(path, os.O_WRONLY, 0); oErr == nil {
			_, _ = f.Write(make([]byte, info.Size()))
			_ = f.Close()
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Options configures a validated forward-proxy Dialer.
type Options struct {
	Spec             egresscore.UpstreamSpec
	Credentials      *Credentials
	RootCAs          *x509.CertPool
	HandshakeTimeout time.Duration
}

// Dialer forwards policy-validated outbound TCP connections through an
// operator-configured corporate HTTP/HTTPS CONNECT or SOCKS5 upstream proxy.
// It never falls back to direct dialing on proxy failure.
type Dialer struct {
	spec             egresscore.UpstreamSpec
	addr             string
	creds            *Credentials
	rootCAs          *x509.CertPool
	handshakeTimeout time.Duration
}

// NewDialer validates opts and constructs a forward-proxy Dialer.
func NewDialer(opts Options) (*Dialer, error) {
	spec := opts.Spec
	scheme := strings.ToLower(strings.TrimSpace(spec.Scheme))
	switch scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("%w: unsupported upstream proxy scheme %q", egresscore.ErrInvalidPolicy, spec.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(spec.Host))
	if host == "" || strings.ContainsAny(host, "/\\@ \t\r\n") || spec.Port == 0 {
		return nil, fmt.Errorf("%w: invalid upstream proxy host or port", egresscore.ErrInvalidPolicy)
	}
	switch spec.Placement {
	case egresscore.UpstreamHostUDS, egresscore.UpstreamControlPlane, egresscore.UpstreamNetwork:
	default:
		return nil, fmt.Errorf("%w: invalid upstream placement %q", egresscore.ErrInvalidPolicy, spec.Placement)
	}
	if spec.Placement != egresscore.UpstreamHostUDS {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "host.docker.internal" {
			return nil, fmt.Errorf("%w: upstream placement %q forbids host %q", egresscore.ErrInvalidPolicy, spec.Placement, host)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			unmapped := addr.Unmap()
			if unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
				return nil, fmt.Errorf("%w: upstream placement %q forbids address %q", egresscore.ErrInvalidPolicy, spec.Placement, host)
			}
		}
	}
	var credsCopy *Credentials
	if opts.Credentials != nil {
		if err := opts.Credentials.Validate(); err != nil {
			return nil, err
		}
		c := *opts.Credentials
		credsCopy = &c
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 || hsTimeout > defaultHandshakeTimeout {
		hsTimeout = defaultHandshakeTimeout
	}
	spec.Scheme = scheme
	spec.Host = host
	return &Dialer{
		spec:             spec,
		addr:             net.JoinHostPort(host, strconv.Itoa(int(spec.Port))),
		creds:            credsCopy,
		rootCAs:          opts.RootCAs,
		handshakeTimeout: hsTimeout,
	}, nil
}

// DialPolicy validates rawHost:port against policy (and resolves+checks DNS
// when ResolveDNS is false) before dialing through the configured upstream
// proxy. Never falls back to direct dialing.
func (d *Dialer) DialPolicy(ctx context.Context, policy egresscore.CompiledPolicy, resolver egresscore.Resolver, rawDialer egresscore.Dialer, rawHost string, port uint16) (net.Conn, error) {
	if d == nil || ctx == nil || rawDialer == nil {
		return nil, egresscore.ErrInvalidPolicy
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, err := egresscore.NormalizeHost(rawHost)
	if err != nil || !policy.AllowsHostPort(host, port) {
		return nil, egresscore.ErrDenied
	}

	validatedIPs, err := d.validateTargetIPs(ctx, resolver, host)
	if err != nil {
		return nil, err
	}

	if !d.spec.ResolveDNS {
		if len(validatedIPs) == 0 {
			return nil, egresscore.ErrDenied
		}
		for _, ip := range validatedIPs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var conn net.Conn
			var dErr error
			switch d.spec.Scheme {
			case "http", "https":
				conn, dErr = d.dialHTTPConnect(ctx, rawDialer, ip.String(), port)
			case "socks5":
				conn, dErr = d.dialSOCKS5IP(ctx, rawDialer, ip, port)
			}
			if dErr == nil {
				return conn, nil
			}
		}
		return nil, egresscore.ErrDial
	}

	// Explicit ResolveDNS=true: delegate DNS resolution of the policy-validated
	// public FQDN to the trusted corporate proxy.
	switch d.spec.Scheme {
	case "http", "https":
		return d.dialHTTPConnect(ctx, rawDialer, host, port)
	case "socks5":
		return d.dialSOCKS5Domain(ctx, rawDialer, host, port)
	default:
		return nil, egresscore.ErrInvalidPolicy
	}
}

// DialFixedOrigin dials a pre-validated fixed origin host:port through the
// corporate proxy (used by sandbox-egress-relay for public HTTPS origins).
func (d *Dialer) DialFixedOrigin(ctx context.Context, resolver egresscore.Resolver, rawDialer egresscore.Dialer, host string, port uint16) (net.Conn, error) {
	if d == nil || ctx == nil || rawDialer == nil || host == "" || port == 0 {
		return nil, egresscore.ErrInvalidPolicy
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	validatedIPs, err := d.validateTargetIPs(ctx, resolver, host)
	if err != nil {
		return nil, err
	}
	if !d.spec.ResolveDNS {
		if len(validatedIPs) == 0 {
			return nil, egresscore.ErrDenied
		}
		for _, ip := range validatedIPs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var conn net.Conn
			var dErr error
			switch d.spec.Scheme {
			case "http", "https":
				conn, dErr = d.dialHTTPConnect(ctx, rawDialer, ip.String(), port)
			case "socks5":
				conn, dErr = d.dialSOCKS5IP(ctx, rawDialer, ip, port)
			}
			if dErr == nil {
				return conn, nil
			}
		}
		return nil, egresscore.ErrDial
	}
	switch d.spec.Scheme {
	case "http", "https":
		return d.dialHTTPConnect(ctx, rawDialer, host, port)
	case "socks5":
		return d.dialSOCKS5Domain(ctx, rawDialer, host, port)
	default:
		return nil, egresscore.ErrInvalidPolicy
	}
}

func (d *Dialer) validateTargetIPs(ctx context.Context, resolver egresscore.Resolver, host string) ([]net.IP, error) {
	if resolver == nil {
		if d.spec.ResolveDNS {
			return nil, nil
		}
		return nil, egresscore.ErrDenied
	}
	answers, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(answers) == 0 {
		if d.spec.ResolveDNS {
			return nil, nil
		}
		return nil, egresscore.ErrDenied
	}
	if len(answers) > 32 {
		return nil, egresscore.ErrDenied
	}
	ips := make([]net.IP, 0, len(answers))
	for _, ans := range answers {
		if ans.IP == nil {
			return nil, egresscore.ErrDenied
		}
		if netpolicy.IsBlockedIP(ans.IP) {
			if d.spec.ResolveDNS && fakeIPNet.Contains(ans.IP) {
				continue
			}
			return nil, egresscore.ErrDenied
		}
		ips = append(ips, ans.IP)
	}
	if len(ips) == 0 && !d.spec.ResolveDNS {
		return nil, egresscore.ErrDenied
	}
	return ips, nil
}

func (d *Dialer) handshakeContext(ctx context.Context) (context.Context, context.CancelFunc, time.Time) {
	timeout := d.handshakeTimeout
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	if existing, ok := ctx.Deadline(); ok && existing.Before(deadline) {
		deadline = existing
	}
	hsCtx, cancel := context.WithDeadline(ctx, deadline)
	return hsCtx, cancel, deadline
}

func (d *Dialer) dialProxyConn(ctx context.Context, rawDialer egresscore.Dialer) (net.Conn, func() bool, error) {
	hsCtx, hsCancel, deadline := d.handshakeContext(ctx)
	conn, err := rawDialer.DialContext(hsCtx, "tcp", d.addr)
	if err != nil {
		hsCancel()
		return nil, nil, egresscore.ErrDial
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
	if d.spec.Scheme == "https" {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: d.spec.Host,
			RootCAs:    d.rootCAs,
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = cleanup()
			_ = conn.Close()
			return nil, nil, egresscore.ErrDial
		}
		return tlsConn, cleanup, nil
	}
	return conn, cleanup, nil
}

func (d *Dialer) basicAuthHeader() string {
	if d.creds == nil {
		return ""
	}
	raw := d.creds.Username + ":" + d.creds.Password
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

func (d *Dialer) dialHTTPConnect(ctx context.Context, rawDialer egresscore.Dialer, targetHost string, targetPort uint16) (net.Conn, error) {
	conn, stopHandshake, err := d.dialProxyConn(ctx, rawDialer)
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(target)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(target)
	req.WriteString("\r\n")
	if auth := d.basicAuthHeader(); auth != "" {
		req.WriteString("Proxy-Authorization: ")
		req.WriteString(auth)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	br := bufio.NewReader(io.LimitReader(conn, maxConnectHeaderBytes))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	if !stopHandshake() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		extra := make([]byte, br.Buffered())
		n, _ := io.ReadFull(br, extra)
		return &bufferedPrefixConn{Conn: conn, prefix: extra[:n]}, nil
	}
	return conn, nil
}

func (d *Dialer) socks5Handshake(ctx context.Context, rawDialer egresscore.Dialer) (net.Conn, func() bool, error) {
	conn, stopHandshake, err := d.dialProxyConn(ctx, rawDialer)
	if err != nil {
		return nil, nil, err
	}
	// Security invariant: when credentials are configured, offer ONLY RFC 1929
	// username/password auth (0x02) and NEVER fall back to no-auth (0x00).
	var methods []byte
	if d.creds != nil {
		methods = []byte{0x05, 0x01, 0x02}
	} else {
		methods = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(methods); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, nil, egresscore.ErrDial
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil || sel[0] != 0x05 {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, nil, egresscore.ErrDial
	}
	if d.creds != nil {
		if sel[1] != 0x02 {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, egresscore.ErrDial
		}
		buf := make([]byte, 0, 3+len(d.creds.Username)+len(d.creds.Password))
		buf = append(buf, 0x01, byte(len(d.creds.Username)))
		buf = append(buf, d.creds.Username...)
		buf = append(buf, byte(len(d.creds.Password)))
		buf = append(buf, d.creds.Password...)
		if _, err := conn.Write(buf); err != nil {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, egresscore.ErrDial
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil || authResp[0] != 0x01 || authResp[1] != 0x00 {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, nil, egresscore.ErrDial
		}
		return conn, stopHandshake, nil
	}
	if sel[1] != 0x00 {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, nil, egresscore.ErrDial
	}
	return conn, stopHandshake, nil
}

func finishSOCKS5Connect(ctx context.Context, conn net.Conn, stopHandshake func() bool, req []byte) (net.Conn, error) {
	if _, err := conn.Write(req); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	var discardLen int
	switch hdr[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			_ = stopHandshake()
			_ = conn.Close()
			return nil, egresscore.ErrDial
		}
		discardLen = int(ln[0]) + 2
	default:
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	if !stopHandshake() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, egresscore.ErrDial
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *Dialer) dialSOCKS5IP(ctx context.Context, rawDialer egresscore.Dialer, ip net.IP, port uint16) (net.Conn, error) {
	conn, stopHandshake, err := d.socks5Handshake(ctx, rawDialer)
	if err != nil {
		return nil, err
	}
	var req []byte
	if ip4 := ip.To4(); ip4 != nil {
		req = make([]byte, 0, 10)
		req = append(req, 0x05, 0x01, 0x00, 0x01)
		req = append(req, ip4...)
	} else if ip16 := ip.To16(); ip16 != nil {
		req = make([]byte, 0, 22)
		req = append(req, 0x05, 0x01, 0x00, 0x04)
		req = append(req, ip16...)
	} else {
		_ = stopHandshake()
		_ = conn.Close()
		return nil, egresscore.ErrDenied
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	req = append(req, portBytes[:]...)
	return finishSOCKS5Connect(ctx, conn, stopHandshake, req)
}

func (d *Dialer) dialSOCKS5Domain(ctx context.Context, rawDialer egresscore.Dialer, host string, port uint16) (net.Conn, error) {
	if len(host) == 0 || len(host) > 255 {
		return nil, egresscore.ErrDenied
	}
	conn, stopHandshake, err := d.socks5Handshake(ctx, rawDialer)
	if err != nil {
		return nil, err
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	req = append(req, portBytes[:]...)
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

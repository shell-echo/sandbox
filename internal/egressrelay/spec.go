// Package egressrelay implements a secret-free, fixed-origin Scoped API Relay
// (ADR 0056 P3). Workloads never hold upstream API credentials; instead they
// send constrained HTTP requests to the relay, which validates method, raw path
// canonicalization, prefix boundaries, headers, body ceilings, and QPS/concurrency
// quotas, injects credentials from a fail-closed SecretSource, and dials the
// fixed HTTPS origin exclusively via egresscore.CompiledPolicy.DialContext.
//
// Inward-dependency invariant: this package depends ONLY on the Go standard
// library, internal/egresscore, and internal/netpolicy.
package egressrelay

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressproxy"
)

const (
	// RelaySchemaVersion pins the canonical digest schema for CompiledRelay.
	RelaySchemaVersion = "sandbox.api-relay/v1"

	maxRelayNameLen          = 64
	maxAllowedMethods        = 16
	maxAllowedPathPrefixes   = 64
	maxPathPrefixLen         = 512
	maxAuthHeaderLen         = 64
	maxAuthPrefixLen         = 64
	defaultMaxConcurrent     = 16
	hardMaxConcurrent        = 256
	defaultMaxQPS            = 30
	hardMaxQPS               = 500
	defaultMaxRequestBytes   = 4 << 20   // 4 MiB
	hardMaxRequestBytes      = 64 << 20  // 64 MiB
	defaultMaxResponseBytes  = 32 << 20  // 32 MiB
	hardMaxResponseBytes     = 256 << 20 // 256 MiB
	defaultMaxQueryBytes     = 4096
	hardMaxQueryBytes        = 16384
	defaultRequestTimeout    = 60 * time.Second
	hardMaxRequestTimeout    = 10 * time.Minute
	defaultIdleTimeout       = 30 * time.Second
	hardMaxIdleTimeout       = 5 * time.Minute
	defaultRespHeaderTimeout = 30 * time.Second
	hardMaxRespHeaderTimeout = 2 * time.Minute
	defaultDialTimeout       = 10 * time.Second
)

var (
	// ErrInvalidRelaySpec indicates a malformed or unsafe relay specification.
	ErrInvalidRelaySpec = errors.New("invalid api relay specification")
	// ErrSecretUnavailable indicates the credential could not be loaded safely.
	ErrSecretUnavailable = errors.New("api relay secret unavailable")
)

// AuthType selects how the relay injects the upstream credential.
type AuthType string

const (
	// AuthTypeBearer injects "Authorization: Bearer <secret>".
	AuthTypeBearer AuthType = "bearer"
	// AuthTypeHeader injects "<AuthHeader>: <AuthPrefix><secret>".
	AuthTypeHeader AuthType = "header"
	// AuthTypeSigV4 re-signs requests with AWS Signature Version 4 outside the sandbox.
	AuthTypeSigV4 AuthType = "aws_sigv4"
)

// Limits bounds concurrency, QPS, payload sizes, and request/idle lifetimes for a relay.
type Limits struct {
	MaxConcurrent         int           `json:"max_concurrent"`
	MaxQPS                int           `json:"max_qps"`
	MaxRequestBytes       int64         `json:"max_request_bytes"`
	MaxResponseBytes      int64         `json:"max_response_bytes"`
	MaxQueryBytes         int           `json:"max_query_bytes"`
	RequestTimeout        time.Duration `json:"request_timeout"`
	IdleTimeout           time.Duration `json:"idle_timeout"`
	ResponseHeaderTimeout time.Duration `json:"response_header_timeout"`
}

// RelaySpec declares one operator-owned Scoped API Relay.
type RelaySpec struct {
	Name                    string                   `json:"name"`
	UpstreamOrigin          string                   `json:"upstream_origin"`
	PinnedPrivateIP         string                   `json:"pinned_private_ip,omitempty"`
	AllowInternalHostname   bool                     `json:"allow_internal_hostname,omitempty"`
	CAFile                  string                   `json:"ca_file,omitempty"`
	UpstreamProxy           *egresscore.UpstreamSpec `json:"upstream_proxy,omitempty"`
	UpstreamCredentialsFile string                   `json:"upstream_credentials_file,omitempty"`
	UpstreamCAFile          string                   `json:"upstream_ca_file,omitempty"`
	AllowedMethods          []string                 `json:"allowed_methods"`
	AllowedPathPrefixes     []string                 `json:"allowed_path_prefixes"`
	AuthType                AuthType                 `json:"auth_type"`
	AuthHeader              string                   `json:"auth_header,omitempty"`
	AuthPrefix              string                   `json:"auth_prefix,omitempty"`
	SigV4Signer             *SigV4RequestSigner      `json:"-"`
	RootCAs                 *x509.CertPool           `json:"-"`
	Limits                  Limits                   `json:"limits,omitempty"`
}

// CompiledRelay is an immutable, validated Scoped API Relay specification paired
// with its underlying egresscore.CompiledPolicy and deterministic PolicyDigest.
type CompiledRelay struct {
	Name                  string
	UpstreamScheme        string
	UpstreamHost          string
	UpstreamPort          uint16
	UpstreamOrigin        string
	PinnedPrivateIP       string
	AllowInternalHostname bool
	CAFile                string
	AllowedMethods        []string
	allowedMethodSet      map[string]struct{}
	AllowedPathPrefixes   []string
	AuthType              AuthType
	AuthHeader            string
	AuthPrefix            string
	SecretSourceID        string
	Limits                Limits

	policy         *egresscore.CompiledPolicy
	upstreamDialer *egressproxy.Dialer
	upstreamSpec   *egresscore.UpstreamSpec
	rootCAs        *x509.CertPool
	secret         SecretSource
	sigv4Signer    *SigV4RequestSigner
	digest         string
}

var alibabaIMDSAddr = netip.MustParseAddr("100.100.100.200")

func validatePinnedPrivateIP(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.Is4() || addr.Is4In6() {
		return "", errors.New("pinned_private_ip must be a plain IPv4 address")
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() || addr == alibabaIMDSAddr {
		return "", fmt.Errorf("pinned_private_ip %q is forbidden (loopback/link-local/IMDS/unspecified)", trimmed)
	}
	// Permit only RFC1918 private or RFC6598 CGNAT (excluding Alibaba IMDS above).
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if !addr.IsPrivate() && !cgnat.Contains(addr) {
		return "", fmt.Errorf("pinned_private_ip %q must be an RFC1918 or RFC6598 private IPv4 address", trimmed)
	}
	return addr.String(), nil
}

// Compile validates spec and compiles a fail-closed CompiledRelay.
// secret is required for bearer/header auth; SigV4Signer is required for aws_sigv4.
func Compile(spec RelaySpec, secret SecretSource) (*CompiledRelay, error) {
	name := strings.TrimSpace(spec.Name)
	if !isValidRelayName(name) {
		return nil, fmt.Errorf("%w: invalid relay name %q", ErrInvalidRelaySpec, spec.Name)
	}

	var secretID string
	if spec.AuthType == AuthTypeSigV4 {
		if spec.SigV4Signer == nil {
			return nil, fmt.Errorf("%w: relay %q with auth_type=aws_sigv4 requires a SigV4Signer", ErrInvalidRelaySpec, name)
		}
		if secret != nil {
			return nil, fmt.Errorf("%w: relay %q with auth_type=aws_sigv4 must not also supply static SecretSource", ErrInvalidRelaySpec, name)
		}
		secretID = strings.TrimSpace(spec.SigV4Signer.creds.ID())
	} else {
		if secret == nil {
			return nil, fmt.Errorf("%w: relay %q requires a secret source", ErrInvalidRelaySpec, name)
		}
		secretID = strings.TrimSpace(secret.ID())
	}
	if secretID == "" || len(secretID) > 256 || hasControlChars(secretID) {
		return nil, fmt.Errorf("%w: relay %q has invalid secret source ID", ErrInvalidRelaySpec, name)
	}

	pinnedIP := strings.TrimSpace(spec.PinnedPrivateIP)
	if spec.AllowInternalHostname && pinnedIP == "" {
		return nil, fmt.Errorf("%w: relay %q allow_internal_hostname requires pinned_private_ip", ErrInvalidRelaySpec, name)
	}
	if pinnedIP != "" {
		var ipErr error
		pinnedIP, ipErr = validatePinnedPrivateIP(pinnedIP)
		if ipErr != nil {
			return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, name, ipErr)
		}
		if spec.UpstreamProxy != nil {
			return nil, fmt.Errorf("%w: relay %q pinned_private_ip cannot be combined with upstream_proxy", ErrInvalidRelaySpec, name)
		}
	}

	originHost, originPort, canonicalOrigin, err := parseStrictHTTPSOriginWithMode(spec.UpstreamOrigin, spec.AllowInternalHostname)
	if err != nil {
		return nil, fmt.Errorf("%w: relay %q upstream_origin: %v", ErrInvalidRelaySpec, name, err)
	}

	methods, methodSet, err := compileAllowedMethods(spec.AllowedMethods)
	if err != nil {
		return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, name, err)
	}

	prefixes, err := compileAllowedPathPrefixes(spec.AllowedPathPrefixes)
	if err != nil {
		return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, name, err)
	}

	authType, authHeader, authPrefix, err := compileAuthSpec(spec.AuthType, spec.AuthHeader, spec.AuthPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, name, err)
	}

	limits, err := compileLimits(spec.Limits)
	if err != nil {
		return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, name, err)
	}

	rootCAs := spec.RootCAs
	caFile := strings.TrimSpace(spec.CAFile)
	if rootCAs == nil && caFile != "" {
		pool, caErr := egressproxy.LoadCACertPoolFile(caFile)
		if caErr != nil {
			return nil, fmt.Errorf("%w: relay %q ca_file: %v", ErrInvalidRelaySpec, name, caErr)
		}
		rootCAs = pool
	}

	var compiledPolicy *egresscore.CompiledPolicy
	var upDialer *egressproxy.Dialer
	var upSpecCopy *egresscore.UpstreamSpec
	if pinnedIP == "" {
		coreIdle := limits.IdleTimeout
		if coreIdle < time.Second {
			coreIdle = time.Second
		}
		coreMaxDur := limits.RequestTimeout
		if coreMaxDur < time.Second {
			coreMaxDur = time.Second
		}
		coreMaxResp := limits.MaxResponseBytes
		if coreMaxResp < 4096 {
			coreMaxResp = 4096
		}
		policy, pErr := egresscore.Compile(egresscore.PolicySpec{
			Ref:          "relay-" + name,
			Transport:    egresscore.TransportRelayOrigin,
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{originHost},
			AllowedPorts: []uint16{originPort},
			Upstream:     spec.UpstreamProxy,
			Limits: egresscore.Limits{
				MaxResponseBytes:    coreMaxResp,
				DialTimeout:         defaultDialTimeout,
				IdleTimeout:         coreIdle,
				MaxTunnelDuration:   coreMaxDur,
				MaxTunnelsPerSlot:   limits.MaxConcurrent,
				MaxTunnelsGlobal:    limits.MaxConcurrent,
				MaxTunnelBytesTotal: coreMaxResp + limits.MaxRequestBytes,
				MaxConnectQPS:       limits.MaxQPS,
				MaxDNSQPS:           limits.MaxQPS,
			},
		})
		if pErr != nil {
			return nil, fmt.Errorf("%w: relay %q egress policy: %v", ErrInvalidRelaySpec, name, pErr)
		}
		compiledPolicy = &policy
		if up := policy.Upstream(); up != nil {
			var upCreds *egressproxy.Credentials
			if cf := strings.TrimSpace(spec.UpstreamCredentialsFile); cf != "" {
				loaded, cErr := egressproxy.LoadCredentialsFile(cf)
				if cErr != nil {
					return nil, fmt.Errorf("%w: relay %q upstream_credentials_file: %v", ErrInvalidRelaySpec, name, cErr)
				}
				upCreds = &loaded
			}
			var upCAs *x509.CertPool
			if caf := strings.TrimSpace(spec.UpstreamCAFile); caf != "" {
				pool, caErr := egressproxy.LoadCACertPoolFile(caf)
				if caErr != nil {
					return nil, fmt.Errorf("%w: relay %q upstream_ca_file: %v", ErrInvalidRelaySpec, name, caErr)
				}
				upCAs = pool
			}
			d, dErr := egressproxy.NewDialer(egressproxy.Options{
				Spec:        *up,
				Credentials: upCreds,
				RootCAs:     upCAs,
			})
			if dErr != nil {
				return nil, fmt.Errorf("%w: relay %q upstream_proxy: %v", ErrInvalidRelaySpec, name, dErr)
			}
			upDialer = d
			upCopy := *up
			upSpecCopy = &upCopy
		}
	}

	compiled := &CompiledRelay{
		Name:                  name,
		UpstreamScheme:        "https",
		UpstreamHost:          originHost,
		UpstreamPort:          originPort,
		UpstreamOrigin:        canonicalOrigin,
		PinnedPrivateIP:       pinnedIP,
		AllowInternalHostname: spec.AllowInternalHostname,
		CAFile:                caFile,
		AllowedMethods:        methods,
		allowedMethodSet:      methodSet,
		AllowedPathPrefixes:   prefixes,
		AuthType:              authType,
		AuthHeader:            authHeader,
		AuthPrefix:            authPrefix,
		SecretSourceID:        secretID,
		Limits:                limits,
		policy:                compiledPolicy,
		upstreamDialer:        upDialer,
		upstreamSpec:          upSpecCopy,
		rootCAs:               rootCAs,
		secret:                secret,
		sigv4Signer:           spec.SigV4Signer,
	}
	compiled.digest = computeRelayDigest(compiled)
	return compiled, nil
}

// Digest returns the deterministic versioned SHA-256 digest of the compiled
// relay specification. It never includes secret material.
func (c *CompiledRelay) Digest() string {
	if c == nil {
		return ""
	}
	return c.digest
}

// Policy returns the underlying egresscore.CompiledPolicy used for outbound dialing.
func (c *CompiledRelay) Policy() *egresscore.CompiledPolicy {
	if c == nil {
		return nil
	}
	return c.policy
}

// AllowsMethod reports whether method is in the relay's explicit method allowlist.
func (c *CompiledRelay) AllowsMethod(method string) bool {
	if c == nil {
		return false
	}
	_, ok := c.allowedMethodSet[method]
	return ok
}

// AllowsPath reports whether a pre-validated canonical path matches at least
// one allowed prefix on a strict segment boundary.
func (c *CompiledRelay) AllowsPath(rawPath string) bool {
	if c == nil {
		return false
	}
	for _, prefix := range c.AllowedPathPrefixes {
		if MatchPathPrefix(rawPath, prefix) {
			return true
		}
	}
	return false
}

// Summary returns a secret-free, caller-safe view of the compiled relay.
type Summary struct {
	Name                string   `json:"name"`
	UpstreamOrigin      string   `json:"upstream_origin"`
	AllowedMethods      []string `json:"allowed_methods"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes"`
	AuthType            AuthType `json:"auth_type"`
	Digest              string   `json:"digest"`
}

// Summary produces a caller-safe descriptor omitting secrets, secret paths,
// and internal private-service topology.
func (c *CompiledRelay) Summary() Summary {
	if c == nil {
		return Summary{}
	}
	origin := c.UpstreamOrigin
	if c.PinnedPrivateIP != "" {
		origin = "private-pinned:" + c.Name
	}
	return Summary{
		Name:                c.Name,
		UpstreamOrigin:      origin,
		AllowedMethods:      slices.Clone(c.AllowedMethods),
		AllowedPathPrefixes: slices.Clone(c.AllowedPathPrefixes),
		AuthType:            c.AuthType,
		Digest:              c.digest,
	}
}

func isValidRelayName(name string) bool {
	if name == "" || len(name) > maxRelayNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 {
			if !isLower && !isDigit {
				return false
			}
			continue
		}
		if !isLower && !isDigit && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func parseStrictHTTPSOriginWithMode(raw string, allowInternal bool) (host string, port uint16, canonical string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) {
		return "", 0, "", errors.New("must be a non-empty https:// origin")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", 0, "", fmt.Errorf("parse origin: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", 0, "", fmt.Errorf("scheme %q forbidden (must be https)", u.Scheme)
	}
	if u.User != nil {
		return "", 0, "", errors.New("userinfo is forbidden in upstream_origin")
	}
	if u.Path != "" && u.Path != "/" {
		return "", 0, "", errors.New("path is forbidden in upstream_origin (use allowed_path_prefixes)")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", 0, "", errors.New("query and fragment are forbidden in upstream_origin")
	}
	rawHost := u.Hostname()
	if rawHost == "" {
		return "", 0, "", errors.New("missing hostname")
	}
	if strings.HasSuffix(rawHost, ".") {
		return "", 0, "", errors.New("trailing dot is forbidden in upstream_origin hostname")
	}
	for i := 0; i < len(rawHost); i++ {
		if rawHost[i] > 127 {
			return "", 0, "", errors.New("non-ASCII hostname is forbidden (use punycode)")
		}
	}
	var normHost string
	if allowInternal {
		normHost, err = normalizeInternalRelayHostname(rawHost)
	} else {
		normHost, err = egresscore.NormalizeHost(rawHost)
	}
	if err != nil {
		return "", 0, "", fmt.Errorf("invalid or blocked hostname %q", rawHost)
	}

	port = 443
	if ps := u.Port(); ps != "" {
		parsedPort, pErr := strconv.Atoi(ps)
		if pErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return "", 0, "", fmt.Errorf("invalid port %q", ps)
		}
		port = uint16(parsedPort)
	}
	if port == 443 {
		canonical = "https://" + normHost
	} else {
		canonical = fmt.Sprintf("https://%s:%d", normHost, port)
	}
	return normHost, port, canonical, nil
}

func normalizeInternalRelayHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || len(h) > 253 || h == "localhost" || strings.HasSuffix(h, ".localhost") || net.ParseIP(h) != nil {
		return "", errors.New("invalid internal hostname")
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return "", errors.New("invalid internal hostname")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid internal hostname label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("invalid character in internal hostname")
			}
		}
	}
	return h, nil
}

func compileAllowedMethods(raw []string) ([]string, map[string]struct{}, error) {
	if len(raw) == 0 {
		raw = []string{http.MethodGet, http.MethodPost}
	}
	if len(raw) > maxAllowedMethods {
		return nil, nil, fmt.Errorf("too many allowed_methods (%d > %d)", len(raw), maxAllowedMethods)
	}
	set := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, m := range raw {
		method := strings.ToUpper(strings.TrimSpace(m))
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		case http.MethodConnect, http.MethodTrace:
			return nil, nil, fmt.Errorf("method %q is forbidden on scoped api relays", method)
		default:
			return nil, nil, fmt.Errorf("unsupported method %q", m)
		}
		if _, dup := set[method]; !dup {
			set[method] = struct{}{}
			out = append(out, method)
		}
	}
	slices.Sort(out)
	return out, set, nil
}

func compileAllowedPathPrefixes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("allowed_path_prefixes must contain at least one explicit prefix")
	}
	if len(raw) > maxAllowedPathPrefixes {
		return nil, fmt.Errorf("too many allowed_path_prefixes (%d > %d)", len(raw), maxAllowedPathPrefixes)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if len(p) == 0 || len(p) > maxPathPrefixLen {
			return nil, fmt.Errorf("invalid path prefix length for %q", p)
		}
		if strings.ContainsAny(p, "?#\\") || strings.Contains(p, "%") || hasControlChars(p) {
			return nil, fmt.Errorf("path prefix %q contains forbidden characters", p)
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("path prefix %q must start with '/'", p)
		}
		if strings.Contains(p, "//") {
			return nil, fmt.Errorf("path prefix %q must not contain '//'", p)
		}
		if p != "/" && strings.HasSuffix(p, "/") {
			p = strings.TrimRight(p, "/")
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				return nil, fmt.Errorf("path prefix %q must not contain dot segments", p)
			}
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, nil
}

func compileAuthSpec(authType AuthType, authHeader, authPrefix string) (AuthType, string, string, error) {
	t := AuthType(strings.ToLower(strings.TrimSpace(string(authType))))
	switch t {
	case AuthTypeBearer:
		if strings.TrimSpace(authHeader) != "" || authPrefix != "" {
			return "", "", "", errors.New("auth_header and auth_prefix must be empty when auth_type is 'bearer'")
		}
		return AuthTypeBearer, "Authorization", "Bearer ", nil

	case AuthTypeHeader:
		hdr := http.CanonicalHeaderKey(strings.TrimSpace(authHeader))
		if hdr == "" || len(hdr) > maxAuthHeaderLen || !isValidHTTPToken(hdr) {
			return "", "", "", fmt.Errorf("invalid auth_header %q", authHeader)
		}
		if isForbiddenAuthHeader(hdr) {
			return "", "", "", fmt.Errorf("auth_header %q is reserved/forbidden", hdr)
		}
		if len(authPrefix) > maxAuthPrefixLen || hasControlChars(authPrefix) {
			return "", "", "", errors.New("invalid auth_prefix")
		}
		return AuthTypeHeader, hdr, authPrefix, nil

	case AuthTypeSigV4:
		if strings.TrimSpace(authHeader) != "" || authPrefix != "" {
			return "", "", "", errors.New("auth_type=aws_sigv4 does not accept auth_header or auth_prefix")
		}
		return AuthTypeSigV4, "Authorization", "", nil

	default:
		return "", "", "", fmt.Errorf("unsupported auth_type %q (must be 'bearer', 'header', or 'aws_sigv4')", authType)
	}
}

func isForbiddenAuthHeader(canonical string) bool {
	lower := strings.ToLower(canonical)
	if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "proxy-") || strings.HasPrefix(lower, "sec-") {
		return true
	}
	switch lower {
	case "host", "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"cookie", "set-cookie", "forwarded", "via", "alt-svc", "content-length", "content-type",
		"expect", "accept-encoding", "traceparent", "tracestate":
		return true
	default:
		return false
	}
}

func isValidHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
			continue
		}
		switch ch {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func compileLimits(in Limits) (Limits, error) {
	out := in
	if out.MaxConcurrent < 0 || out.MaxConcurrent > hardMaxConcurrent {
		return Limits{}, fmt.Errorf("max_concurrent %d out of range [0..%d]", out.MaxConcurrent, hardMaxConcurrent)
	}
	if out.MaxConcurrent == 0 {
		out.MaxConcurrent = defaultMaxConcurrent
	}

	if out.MaxQPS < 0 || out.MaxQPS > hardMaxQPS {
		return Limits{}, fmt.Errorf("max_qps %d out of range [0..%d]", out.MaxQPS, hardMaxQPS)
	}
	if out.MaxQPS == 0 {
		out.MaxQPS = defaultMaxQPS
	}

	if out.MaxRequestBytes < 0 || out.MaxRequestBytes > hardMaxRequestBytes {
		return Limits{}, fmt.Errorf("max_request_bytes %d out of range [0..%d]", out.MaxRequestBytes, hardMaxRequestBytes)
	}
	if out.MaxRequestBytes == 0 {
		out.MaxRequestBytes = defaultMaxRequestBytes
	}

	if out.MaxResponseBytes < 0 || out.MaxResponseBytes > hardMaxResponseBytes {
		return Limits{}, fmt.Errorf("max_response_bytes %d out of range [0..%d]", out.MaxResponseBytes, hardMaxResponseBytes)
	}
	if out.MaxResponseBytes == 0 {
		out.MaxResponseBytes = defaultMaxResponseBytes
	}

	if out.MaxQueryBytes < 0 || out.MaxQueryBytes > hardMaxQueryBytes {
		return Limits{}, fmt.Errorf("max_query_bytes %d out of range [0..%d]", out.MaxQueryBytes, hardMaxQueryBytes)
	}
	if out.MaxQueryBytes == 0 {
		out.MaxQueryBytes = defaultMaxQueryBytes
	}

	if out.RequestTimeout < 0 || out.RequestTimeout > hardMaxRequestTimeout {
		return Limits{}, fmt.Errorf("request_timeout %s out of range [0..%s]", out.RequestTimeout, hardMaxRequestTimeout)
	}
	if out.RequestTimeout == 0 {
		out.RequestTimeout = defaultRequestTimeout
	}

	if out.IdleTimeout < 0 || out.IdleTimeout > hardMaxIdleTimeout {
		return Limits{}, fmt.Errorf("idle_timeout %s out of range [0..%s]", out.IdleTimeout, hardMaxIdleTimeout)
	}
	if out.IdleTimeout == 0 {
		out.IdleTimeout = defaultIdleTimeout
	}
	if out.IdleTimeout > out.RequestTimeout {
		out.IdleTimeout = out.RequestTimeout
	}

	if out.ResponseHeaderTimeout < 0 || out.ResponseHeaderTimeout > hardMaxRespHeaderTimeout {
		return Limits{}, fmt.Errorf("response_header_timeout %s out of range [0..%s]", out.ResponseHeaderTimeout, hardMaxRespHeaderTimeout)
	}
	if out.ResponseHeaderTimeout == 0 {
		out.ResponseHeaderTimeout = defaultRespHeaderTimeout
	}
	if out.ResponseHeaderTimeout > out.RequestTimeout {
		out.ResponseHeaderTimeout = out.RequestTimeout
	}

	return out, nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

type canonicalRelayDigestDoc struct {
	Schema                string                   `json:"schema"`
	Name                  string                   `json:"name"`
	UpstreamOrigin        string                   `json:"upstream_origin"`
	PinnedPrivateIP       string                   `json:"pinned_private_ip,omitempty"`
	AllowInternalHostname bool                     `json:"allow_internal_hostname,omitempty"`
	CustomCA              bool                     `json:"custom_ca,omitempty"`
	UpstreamProxy         *egresscore.UpstreamSpec `json:"upstream_proxy,omitempty"`
	AllowedMethods        []string                 `json:"allowed_methods"`
	AllowedPathPrefixes   []string                 `json:"allowed_path_prefixes"`
	AuthType              AuthType                 `json:"auth_type"`
	AuthHeader            string                   `json:"auth_header"`
	AuthPrefix            string                   `json:"auth_prefix"`
	SecretSourceID        string                   `json:"secret_source_id"`
	MaxConcurrent         int                      `json:"max_concurrent"`
	MaxQPS                int                      `json:"max_qps"`
	MaxRequestBytes       int64                    `json:"max_request_bytes"`
	MaxResponseBytes      int64                    `json:"max_response_bytes"`
	MaxQueryBytes         int                      `json:"max_query_bytes"`
	RequestTimeoutMs      int64                    `json:"request_timeout_ms"`
	IdleTimeoutMs         int64                    `json:"idle_timeout_ms"`
	RespHeaderTimeoutMs   int64                    `json:"resp_header_timeout_ms"`
}

func computeRelayDigest(c *CompiledRelay) string {
	doc := canonicalRelayDigestDoc{
		Schema:                RelaySchemaVersion,
		Name:                  c.Name,
		UpstreamOrigin:        c.UpstreamOrigin,
		PinnedPrivateIP:       c.PinnedPrivateIP,
		AllowInternalHostname: c.AllowInternalHostname,
		CustomCA:              c.rootCAs != nil,
		UpstreamProxy:         c.upstreamSpec,
		AllowedMethods:        c.AllowedMethods,
		AllowedPathPrefixes:   c.AllowedPathPrefixes,
		AuthType:              c.AuthType,
		AuthHeader:            c.AuthHeader,
		AuthPrefix:            c.AuthPrefix,
		SecretSourceID:        c.SecretSourceID,
		MaxConcurrent:         c.Limits.MaxConcurrent,
		MaxQPS:                c.Limits.MaxQPS,
		MaxRequestBytes:       c.Limits.MaxRequestBytes,
		MaxResponseBytes:      c.Limits.MaxResponseBytes,
		MaxQueryBytes:         c.Limits.MaxQueryBytes,
		RequestTimeoutMs:      c.Limits.RequestTimeout.Milliseconds(),
		IdleTimeoutMs:         c.Limits.IdleTimeout.Milliseconds(),
		RespHeaderTimeoutMs:   c.Limits.ResponseHeaderTimeout.Milliseconds(),
	}
	raw, _ := json.Marshal(doc)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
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
	Name                string   `json:"name"`
	UpstreamOrigin      string   `json:"upstream_origin"`
	AllowedMethods      []string `json:"allowed_methods"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes"`
	AuthType            AuthType `json:"auth_type"`
	AuthHeader          string   `json:"auth_header,omitempty"`
	AuthPrefix          string   `json:"auth_prefix,omitempty"`
	Limits              Limits   `json:"limits,omitempty"`
}

// CompiledRelay is an immutable, validated Scoped API Relay specification paired
// with its underlying egresscore.CompiledPolicy and deterministic PolicyDigest.
type CompiledRelay struct {
	Name                string
	UpstreamScheme      string
	UpstreamHost        string
	UpstreamPort        uint16
	UpstreamOrigin      string
	AllowedMethods      []string
	allowedMethodSet    map[string]struct{}
	AllowedPathPrefixes []string
	AuthType            AuthType
	AuthHeader          string
	AuthPrefix          string
	SecretSourceID      string
	Limits              Limits

	policy *egresscore.CompiledPolicy
	secret SecretSource
	digest string
}

// Compile validates spec and compiles a fail-closed CompiledRelay.
// secret is required and must have a non-empty stable ID().
func Compile(spec RelaySpec, secret SecretSource) (*CompiledRelay, error) {
	name := strings.TrimSpace(spec.Name)
	if !isValidRelayName(name) {
		return nil, fmt.Errorf("%w: invalid relay name %q", ErrInvalidRelaySpec, spec.Name)
	}
	if secret == nil {
		return nil, fmt.Errorf("%w: relay %q requires a secret source", ErrInvalidRelaySpec, name)
	}
	secretID := strings.TrimSpace(secret.ID())
	if secretID == "" || len(secretID) > 256 || hasControlChars(secretID) {
		return nil, fmt.Errorf("%w: relay %q has invalid secret source ID", ErrInvalidRelaySpec, name)
	}

	originHost, originPort, canonicalOrigin, err := parseStrictHTTPSOrigin(spec.UpstreamOrigin)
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

	// Delegate outbound DNS validation and dialing to egresscore.CompiledPolicy
	// so every relay automatically inherits single-resolution DNS, full private/
	// loopback/metadata/NAT64/ULA CIDR blocks, and verified IP literal dialing.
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
	policy, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:          "relay-" + name,
		Transport:    egresscore.TransportRestrictedGateway,
		Mode:         egresscore.ModeAllowlist,
		AllowedHosts: []string{originHost},
		AllowedPorts: []uint16{originPort},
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
	if err != nil {
		return nil, fmt.Errorf("%w: relay %q egress policy: %v", ErrInvalidRelaySpec, name, err)
	}

	compiled := &CompiledRelay{
		Name:                name,
		UpstreamScheme:      "https",
		UpstreamHost:        originHost,
		UpstreamPort:        originPort,
		UpstreamOrigin:      canonicalOrigin,
		AllowedMethods:      methods,
		allowedMethodSet:    methodSet,
		AllowedPathPrefixes: prefixes,
		AuthType:            authType,
		AuthHeader:          authHeader,
		AuthPrefix:          authPrefix,
		SecretSourceID:      secretID,
		Limits:              limits,
		policy:              &policy,
		secret:              secret,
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

// Summary produces a caller-safe descriptor omitting secrets and secret paths.
func (c *CompiledRelay) Summary() Summary {
	if c == nil {
		return Summary{}
	}
	return Summary{
		Name:                c.Name,
		UpstreamOrigin:      c.UpstreamOrigin,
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

func parseStrictHTTPSOrigin(raw string) (host string, port uint16, canonical string, err error) {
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
	normHost, err := egresscore.NormalizeHost(rawHost)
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

	default:
		return "", "", "", fmt.Errorf("unsupported auth_type %q (must be 'bearer' or 'header')", authType)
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
	Schema              string   `json:"schema"`
	Name                string   `json:"name"`
	UpstreamOrigin      string   `json:"upstream_origin"`
	AllowedMethods      []string `json:"allowed_methods"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes"`
	AuthType            AuthType `json:"auth_type"`
	AuthHeader          string   `json:"auth_header"`
	AuthPrefix          string   `json:"auth_prefix"`
	SecretSourceID      string   `json:"secret_source_id"`
	MaxConcurrent       int      `json:"max_concurrent"`
	MaxQPS              int      `json:"max_qps"`
	MaxRequestBytes     int64    `json:"max_request_bytes"`
	MaxResponseBytes    int64    `json:"max_response_bytes"`
	MaxQueryBytes       int      `json:"max_query_bytes"`
	RequestTimeoutMs    int64    `json:"request_timeout_ms"`
	IdleTimeoutMs       int64    `json:"idle_timeout_ms"`
	RespHeaderTimeoutMs int64    `json:"resp_header_timeout_ms"`
}

func computeRelayDigest(c *CompiledRelay) string {
	doc := canonicalRelayDigestDoc{
		Schema:              RelaySchemaVersion,
		Name:                c.Name,
		UpstreamOrigin:      c.UpstreamOrigin,
		AllowedMethods:      c.AllowedMethods,
		AllowedPathPrefixes: c.AllowedPathPrefixes,
		AuthType:            c.AuthType,
		AuthHeader:          c.AuthHeader,
		AuthPrefix:          c.AuthPrefix,
		SecretSourceID:      c.SecretSourceID,
		MaxConcurrent:       c.Limits.MaxConcurrent,
		MaxQPS:              c.Limits.MaxQPS,
		MaxRequestBytes:     c.Limits.MaxRequestBytes,
		MaxResponseBytes:    c.Limits.MaxResponseBytes,
		MaxQueryBytes:       c.Limits.MaxQueryBytes,
		RequestTimeoutMs:    c.Limits.RequestTimeout.Milliseconds(),
		IdleTimeoutMs:       c.Limits.IdleTimeout.Milliseconds(),
		RespHeaderTimeoutMs: c.Limits.ResponseHeaderTimeout.Milliseconds(),
	}
	raw, _ := json.Marshal(doc)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

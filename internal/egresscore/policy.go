// Package egresscore implements the shared, runtime-neutral policy compiler,
// single-resolution dialer, byte/rate quota enforcement, active tunnel
// lifecycle registry, revocation abstraction, and bounded structured audit
// core for sandbox outbound network isolation (ADR 0056).
//
// Inward-dependency invariant: this package depends ONLY on the Go standard
// library and internal/netpolicy. It never imports Docker drivers, HTTP
// routers, config loaders, or Provider/Product wire DTOs.
package egresscore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/netpolicy"
)

const (
	// PolicySchemaVersion pins the canonical digest format for CompiledPolicy.
	PolicySchemaVersion = "sandbox.egress-policy/v1"

	maxPolicyHosts       = 256
	maxPolicyDeniedHosts = 512
	maxPolicyPorts       = 64
	maxDNSAnswers        = 32
	maxRefLength         = 128
	maxHostLength        = 253
	defaultMaxResponse   = 32 << 20  // 32 MiB
	hardMaxResponse      = 512 << 20 // 512 MiB
	defaultDialTimeout   = 10 * time.Second
	hardMaxDialTimeout   = 60 * time.Second
	defaultIdleTimeout   = 60 * time.Second
	hardMaxIdleTimeout   = 10 * time.Minute
	defaultMaxDuration   = 10 * time.Minute
	hardMaxDuration      = time.Hour
	defaultMaxTunnels    = 16
	hardMaxTunnels       = 256
	defaultGlobalTuns    = 64
	hardMaxGlobalTuns    = 4096
	defaultTunnelBytes   = 256 << 20 // 256 MiB
	hardMaxTunnelBytes   = 4 << 30   // 4 GiB
	hardMaxSlotBytes     = 64 << 30  // 64 GiB cumulative per-slot cap
	defaultDNSQPS        = 30
	hardMaxDNSQPS        = 1000
	defaultConnectQPS    = 20
	hardMaxConnectQPS    = 1000
)

var (
	// ErrInvalidPolicy indicates a malformed or unsafe egress policy specification.
	ErrInvalidPolicy = errors.New("invalid egress policy")
	// ErrDenied indicates a destination, port, DNS answer, or redirect was denied by policy.
	ErrDenied = errors.New("egress destination denied by policy")
	// ErrDial indicates an allowed destination could not be reached.
	ErrDial = errors.New("egress upstream dial failed")
	// ErrQuotaExceeded indicates a byte, bandwidth, concurrency, or QPS quota was exceeded.
	ErrQuotaExceeded = errors.New("egress quota exceeded")
	// ErrRevoked indicates the lease or fence has been revoked and cannot open or continue tunnels.
	ErrRevoked = errors.New("egress lease revoked")
	// ErrOutcomeUnknown indicates cleanup or revocation could not confirm resource absence.
	ErrOutcomeUnknown = errors.New("egress teardown outcome unknown")
)

// Transport explicitly selects the egress isolation transport backend.
// There is no silent fallback between transports.
type Transport string

const (
	// TransportNone enforces NetworkMode="none" with zero egress processes or bridges.
	TransportNone Transport = "none"
	// TransportRestrictedGateway routes slot traffic through a dedicated per-slot
	// internal=true network and unprivileged transparent DNS/HTTP/TLS gateway.
	TransportRestrictedGateway Transport = "restricted_gateway"
	// TransportUDSProxy routes explicit HTTP/HTTPS proxy traffic over a same-kernel
	// Linux host Unix Domain Socket while keeping containers NetworkMode="none".
	TransportUDSProxy Transport = "uds_proxy"
	// TransportRelayOrigin pins a single fixed HTTPS upstream origin (explicit port
	// 1..65535) for cmd/sandbox-egress-relay without relaxing transparent gateway
	// port restrictions.
	TransportRelayOrigin Transport = "relay_origin"
)

// IsValid reports whether t is a recognized explicit transport mode.
func (t Transport) IsValid() bool {
	switch t {
	case TransportNone, TransportRestrictedGateway, TransportUDSProxy, TransportRelayOrigin:
		return true
	default:
		return false
	}
}

// Mode controls hostname admission semantics.
type Mode string

const (
	// ModeAllowlist permits only explicitly listed exact or wildcard hostnames.
	ModeAllowlist Mode = "allowlist"
	// ModePublicWeb permits valid public multi-label FQDNs subject to denied_hosts
	// and hard non-public/metadata/internal-suffix blocks.
	ModePublicWeb Mode = "public_web"
)

// UpstreamPlacement explicitly declares where an optional upstream proxy lives
// so container-local loopback addresses are never confused with host loopback.
type UpstreamPlacement string

const (
	// UpstreamHostUDS runs on the controller host (valid only for TransportUDSProxy).
	UpstreamHostUDS UpstreamPlacement = "host_uds"
	// UpstreamControlPlane runs on an operator control-plane network reachable by gateways.
	UpstreamControlPlane UpstreamPlacement = "control_plane"
	// UpstreamNetwork runs on an explicit routable uplink network reachable by gateways.
	UpstreamNetwork UpstreamPlacement = "network"
)

// UpstreamSpec configures an optional operator-controlled upstream forward proxy.
// Credentials must never be embedded in PolicySpec or exposed via public summaries.
type UpstreamSpec struct {
	Placement  UpstreamPlacement
	Scheme     string // http, https, or socks5
	Host       string
	Port       uint16
	ResolveDNS bool
}

// Limits defines bounded concurrency, lifetime, byte, bandwidth, and QPS ceilings.
type Limits struct {
	MaxTunnelsPerSlot       int
	MaxTunnelsGlobal        int
	MaxTunnelDuration       time.Duration
	IdleTimeout             time.Duration
	MaxTunnelBytesTotal     int64
	MaxTunnelBytesTx        int64
	MaxTunnelBytesRx        int64
	MaxTunnelBytesPerSecond int64
	MaxSlotBytesTotal       int64 // 0 = no additional cumulative slot cap beyond per-tunnel limits
	MaxDNSQPS               int
	MaxConnectQPS           int
	MaxResponseBytes        int64
	DialTimeout             time.Duration
}

// PolicySpec is the uncompiled, operator-configured egress policy input.
type PolicySpec struct {
	Ref            string
	Transport      Transport
	Mode           Mode
	AllowedHosts   []string
	DeniedHosts    []string
	AllowedPorts   []uint16
	AllowRedirects bool
	Upstream       *UpstreamSpec
	Limits         Limits
}

// PolicySummary is the safe public descriptor returned by discovery APIs.
// It intentionally omits Upstream proxy topology and internal credentials.
type PolicySummary struct {
	Ref            string   `json:"ref"`
	Transport      string   `json:"transport,omitempty"`
	Mode           string   `json:"mode"`
	AllowedHosts   []string `json:"allowed_hosts"`
	DeniedHosts    []string `json:"denied_hosts,omitempty"`
	AllowedPorts   []uint16 `json:"allowed_ports"`
	AllowRedirects bool     `json:"allow_redirects"`
	Digest         string   `json:"digest"`
}

// Resolver performs DNS hostname lookup for single-resolution egress checks.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Dialer opens an outbound TCP connection to an already-validated IP:port literal.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type hostMatcher struct {
	raw      []string
	exact    map[string]struct{}
	suffixes []string // stored with leading ".", e.g. ".example.com"
}

func compileHostMatcher(patterns []string, allowEmpty bool, enforceSafeWildcard bool) (hostMatcher, error) {
	if len(patterns) == 0 {
		if !allowEmpty {
			return hostMatcher{}, fmt.Errorf("%w: at least one host pattern is required", ErrInvalidPolicy)
		}
		return hostMatcher{}, nil
	}
	maxLimit := maxPolicyHosts
	if !enforceSafeWildcard {
		maxLimit = maxPolicyDeniedHosts
	}
	if len(patterns) > maxLimit {
		return hostMatcher{}, fmt.Errorf("%w: host pattern count exceeds %d", ErrInvalidPolicy, maxLimit)
	}
	seen := make(map[string]struct{}, len(patterns))
	raw := make([]string, 0, len(patterns))
	exact := make(map[string]struct{})
	var suffixes []string

	for _, entry := range patterns {
		p := strings.ToLower(strings.TrimSpace(entry))
		if p == "" || p != strings.TrimSuffix(p, ".") {
			return hostMatcher{}, fmt.Errorf("%w: invalid host pattern %q", ErrInvalidPolicy, entry)
		}
		wildcard := strings.HasPrefix(p, "*.")
		base := p
		if wildcard {
			base = strings.TrimPrefix(p, "*.")
		}
		if !isValidPublicFQDN(base) {
			return hostMatcher{}, fmt.Errorf("%w: invalid or non-public host pattern %q", ErrInvalidPolicy, entry)
		}
		if wildcard && enforceSafeWildcard && netpolicy.IsUnsafeWildcardRoot(base) {
			return hostMatcher{}, fmt.Errorf("%w: wildcard root %q is a public or multi-tenant suffix", ErrInvalidPolicy, entry)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		raw = append(raw, p)
		if wildcard {
			suffixes = append(suffixes, "."+base)
		} else {
			exact[p] = struct{}{}
		}
	}
	slices.Sort(raw)
	slices.Sort(suffixes)
	return hostMatcher{raw: raw, exact: exact, suffixes: suffixes}, nil
}

func (m hostMatcher) matches(normalizedHost string) bool {
	if _, ok := m.exact[normalizedHost]; ok {
		return true
	}
	for _, suffix := range m.suffixes {
		if strings.HasSuffix(normalizedHost, suffix) && len(normalizedHost) > len(suffix) {
			return true
		}
	}
	return false
}

// coversWildcard reports whether m covers every subdomain matched by "*.base"
// (i.e. m contains "*.base" itself or a broader ancestor wildcard suffix).
func (m hostMatcher) coversWildcard(base string) bool {
	dotBase := "." + base
	for _, suffix := range m.suffixes {
		if dotBase == suffix || strings.HasSuffix(dotBase, suffix) {
			return true
		}
	}
	return false
}

// covers reports whether every hostname matched by sub is also matched by m.
func (m hostMatcher) covers(sub hostMatcher) bool {
	for _, entry := range sub.raw {
		if strings.HasPrefix(entry, "*.") {
			if !m.coversWildcard(strings.TrimPrefix(entry, "*.")) {
				return false
			}
		} else {
			if !m.matches(entry) {
				return false
			}
		}
	}
	return true
}

// CompiledPolicy is an immutable, normalized, digest-bound egress policy.
type CompiledPolicy struct {
	ref            string
	transport      Transport
	mode           Mode
	allowed        hostMatcher
	denied         hostMatcher
	allowedPorts   []uint16
	allowedPortSet map[uint16]struct{}
	allowRedirects bool
	upstream       *UpstreamSpec
	limits         Limits
	digest         string
}

type canonicalUpstream struct {
	Placement  UpstreamPlacement `json:"placement"`
	Scheme     string            `json:"scheme"`
	Host       string            `json:"host"`
	Port       uint16            `json:"port"`
	ResolveDNS bool              `json:"resolve_dns"`
}

type canonicalLimits struct {
	MaxTunnelsPerSlot       int   `json:"max_tunnels_per_slot"`
	MaxTunnelsGlobal        int   `json:"max_tunnels_global"`
	MaxTunnelDurationMs     int64 `json:"max_tunnel_duration_ms"`
	IdleTimeoutMs           int64 `json:"idle_timeout_ms"`
	MaxTunnelBytesTotal     int64 `json:"max_tunnel_bytes_total"`
	MaxTunnelBytesTx        int64 `json:"max_tunnel_bytes_tx"`
	MaxTunnelBytesRx        int64 `json:"max_tunnel_bytes_rx"`
	MaxTunnelBytesPerSecond int64 `json:"max_tunnel_bytes_per_second"`
	MaxSlotBytesTotal       int64 `json:"max_slot_bytes_total,omitempty"`
	MaxDNSQPS               int   `json:"max_dns_qps"`
	MaxConnectQPS           int   `json:"max_connect_qps"`
	MaxResponseBytes        int64 `json:"max_response_bytes"`
	DialTimeoutMs           int64 `json:"dial_timeout_ms"`
}

type canonicalPolicyDoc struct {
	SchemaVersion  string             `json:"schema_version"`
	Ref            string             `json:"ref"`
	Transport      Transport          `json:"transport"`
	Mode           Mode               `json:"mode"`
	AllowedHosts   []string           `json:"allowed_hosts"`
	DeniedHosts    []string           `json:"denied_hosts"`
	AllowedPorts   []uint16           `json:"allowed_ports"`
	AllowRedirects bool               `json:"allow_redirects"`
	Upstream       *canonicalUpstream `json:"upstream,omitempty"`
	Limits         canonicalLimits    `json:"limits"`
}

// Compile validates, normalizes, and computes the deterministic PolicyDigest
// for spec. Every field participates in canonical normalization so callers
// across transports enforce identical semantics.
func Compile(spec PolicySpec) (CompiledPolicy, error) {
	ref := strings.TrimSpace(spec.Ref)
	if !isValidRef(ref) {
		return CompiledPolicy{}, fmt.Errorf("%w: invalid policy ref %q", ErrInvalidPolicy, spec.Ref)
	}

	transport := spec.Transport
	if transport == "" {
		transport = TransportRestrictedGateway
	}
	if !transport.IsValid() {
		return CompiledPolicy{}, fmt.Errorf("%w: unsupported transport %q", ErrInvalidPolicy, spec.Transport)
	}
	if transport == TransportNone {
		if len(spec.AllowedHosts) > 0 || len(spec.DeniedHosts) > 0 || len(spec.AllowedPorts) > 0 || spec.Upstream != nil {
			return CompiledPolicy{}, fmt.Errorf("%w: transport=none cannot declare hosts, ports, or upstream proxy", ErrInvalidPolicy)
		}
	}

	mode := spec.Mode
	if mode == "" {
		mode = ModeAllowlist
	}
	switch mode {
	case ModeAllowlist, ModePublicWeb:
	default:
		return CompiledPolicy{}, fmt.Errorf("%w: unsupported mode %q", ErrInvalidPolicy, spec.Mode)
	}

	var allowed hostMatcher
	var err error
	if transport != TransportNone {
		switch mode {
		case ModeAllowlist:
			allowed, err = compileHostMatcher(spec.AllowedHosts, false, true)
			if err != nil {
				return CompiledPolicy{}, err
			}
		case ModePublicWeb:
			if len(spec.AllowedHosts) > 0 {
				return CompiledPolicy{}, fmt.Errorf("%w: allowed_hosts cannot be set in public_web mode", ErrInvalidPolicy)
			}
		}
	}
	denied, err := compileHostMatcher(spec.DeniedHosts, true, false)
	if err != nil {
		return CompiledPolicy{}, err
	}

	ports, portSet, err := normalizePorts(spec.AllowedPorts, transport, mode)
	if err != nil {
		return CompiledPolicy{}, err
	}

	upstream, err := normalizeUpstream(spec.Upstream, transport)
	if err != nil {
		return CompiledPolicy{}, err
	}

	limits, err := normalizeLimits(spec.Limits)
	if err != nil {
		return CompiledPolicy{}, err
	}

	allowedList := allowed.raw
	if allowedList == nil {
		allowedList = []string{}
	}
	deniedList := denied.raw
	if deniedList == nil {
		deniedList = []string{}
	}
	doc := canonicalPolicyDoc{
		SchemaVersion:  PolicySchemaVersion,
		Ref:            ref,
		Transport:      transport,
		Mode:           mode,
		AllowedHosts:   allowedList,
		DeniedHosts:    deniedList,
		AllowedPorts:   ports,
		AllowRedirects: spec.AllowRedirects,
		Limits: canonicalLimits{
			MaxTunnelsPerSlot:       limits.MaxTunnelsPerSlot,
			MaxTunnelsGlobal:        limits.MaxTunnelsGlobal,
			MaxTunnelDurationMs:     limits.MaxTunnelDuration.Milliseconds(),
			IdleTimeoutMs:           limits.IdleTimeout.Milliseconds(),
			MaxTunnelBytesTotal:     limits.MaxTunnelBytesTotal,
			MaxTunnelBytesTx:        limits.MaxTunnelBytesTx,
			MaxTunnelBytesRx:        limits.MaxTunnelBytesRx,
			MaxTunnelBytesPerSecond: limits.MaxTunnelBytesPerSecond,
			MaxSlotBytesTotal:       limits.MaxSlotBytesTotal,
			MaxDNSQPS:               limits.MaxDNSQPS,
			MaxConnectQPS:           limits.MaxConnectQPS,
			MaxResponseBytes:        limits.MaxResponseBytes,
			DialTimeoutMs:           limits.DialTimeout.Milliseconds(),
		},
	}
	if upstream != nil {
		doc.Upstream = &canonicalUpstream{
			Placement:  upstream.Placement,
			Scheme:     upstream.Scheme,
			Host:       upstream.Host,
			Port:       upstream.Port,
			ResolveDNS: upstream.ResolveDNS,
		}
	}

	rawJSON, err := json.Marshal(doc)
	if err != nil {
		return CompiledPolicy{}, fmt.Errorf("%w: encode canonical policy: %v", ErrInvalidPolicy, err)
	}
	sum := sha256.Sum256(rawJSON)

	return CompiledPolicy{
		ref:            ref,
		transport:      transport,
		mode:           mode,
		allowed:        allowed,
		denied:         denied,
		allowedPorts:   ports,
		allowedPortSet: portSet,
		allowRedirects: spec.AllowRedirects,
		upstream:       upstream,
		limits:         limits,
		digest:         "sha256:" + hex.EncodeToString(sum[:]),
	}, nil
}

func normalizePorts(raw []uint16, transport Transport, mode Mode) ([]uint16, map[uint16]struct{}, error) {
	if transport == TransportNone {
		return []uint16{}, map[uint16]struct{}{}, nil
	}
	in := raw
	if len(in) == 0 {
		if mode == ModePublicWeb {
			in = []uint16{80, 443}
		} else {
			in = []uint16{443}
		}
	}
	if len(in) > maxPolicyPorts {
		return nil, nil, fmt.Errorf("%w: allowed_ports count exceeds %d", ErrInvalidPolicy, maxPolicyPorts)
	}
	seen := make(map[uint16]struct{}, len(in))
	out := make([]uint16, 0, len(in))
	for _, p := range in {
		if p == 0 {
			return nil, nil, fmt.Errorf("%w: port must be in 1..65535", ErrInvalidPolicy)
		}
		if transport == TransportRestrictedGateway && p != 80 && p != 443 {
			return nil, nil, fmt.Errorf("%w: restricted_gateway currently supports only ports 80 and 443 (got %d)", ErrInvalidPolicy, p)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	slices.Sort(out)
	return out, seen, nil
}

func normalizeUpstream(in *UpstreamSpec, transport Transport) (*UpstreamSpec, error) {
	if in == nil {
		return nil, nil
	}
	scheme := strings.ToLower(strings.TrimSpace(in.Scheme))
	switch scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("%w: unsupported upstream scheme %q", ErrInvalidPolicy, in.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if host == "" || strings.ContainsAny(host, "/\\@ \t\r\n") || in.Port == 0 {
		return nil, fmt.Errorf("%w: invalid upstream host or port", ErrInvalidPolicy)
	}
	switch in.Placement {
	case UpstreamHostUDS:
		if transport != TransportUDSProxy {
			return nil, fmt.Errorf("%w: upstream placement %q is valid only with transport=%q", ErrInvalidPolicy, in.Placement, TransportUDSProxy)
		}
	case UpstreamControlPlane, UpstreamNetwork:
		// Container-scoped gateways must never accept loopback, link-local, or
		// unspecified upstream targets that point back into the gateway itself.
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "host.docker.internal" {
			return nil, fmt.Errorf("%w: upstream placement %q rejects host %q", ErrInvalidPolicy, in.Placement, host)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			unmapped := addr.Unmap()
			if unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
				return nil, fmt.Errorf("%w: upstream placement %q rejects address %q", ErrInvalidPolicy, in.Placement, host)
			}
		}
	default:
		return nil, fmt.Errorf("%w: invalid upstream placement %q", ErrInvalidPolicy, in.Placement)
	}
	return &UpstreamSpec{
		Placement:  in.Placement,
		Scheme:     scheme,
		Host:       host,
		Port:       in.Port,
		ResolveDNS: in.ResolveDNS,
	}, nil
}

func normalizeLimits(in Limits) (Limits, error) {
	out := in
	if out.MaxTunnelsPerSlot == 0 {
		out.MaxTunnelsPerSlot = defaultMaxTunnels
	}
	if out.MaxTunnelsPerSlot < 1 || out.MaxTunnelsPerSlot > hardMaxTunnels {
		return Limits{}, fmt.Errorf("%w: max_tunnels_per_slot must be 1..%d", ErrInvalidPolicy, hardMaxTunnels)
	}
	if out.MaxTunnelsGlobal == 0 {
		out.MaxTunnelsGlobal = defaultGlobalTuns
	}
	if out.MaxTunnelsGlobal < out.MaxTunnelsPerSlot || out.MaxTunnelsGlobal > hardMaxGlobalTuns {
		return Limits{}, fmt.Errorf("%w: max_tunnels_global must be %d..%d", ErrInvalidPolicy, out.MaxTunnelsPerSlot, hardMaxGlobalTuns)
	}
	if out.MaxTunnelDuration == 0 {
		out.MaxTunnelDuration = defaultMaxDuration
	}
	if out.MaxTunnelDuration < time.Second || out.MaxTunnelDuration > hardMaxDuration {
		return Limits{}, fmt.Errorf("%w: max_tunnel_duration must be 1s..%s", ErrInvalidPolicy, hardMaxDuration)
	}
	if out.IdleTimeout == 0 {
		out.IdleTimeout = defaultIdleTimeout
	}
	if out.IdleTimeout < time.Second || out.IdleTimeout > hardMaxIdleTimeout {
		return Limits{}, fmt.Errorf("%w: idle_timeout must be 1s..%s", ErrInvalidPolicy, hardMaxIdleTimeout)
	}
	if out.MaxTunnelBytesTotal == 0 {
		out.MaxTunnelBytesTotal = defaultTunnelBytes
	}
	if out.MaxTunnelBytesTotal < 0 || out.MaxTunnelBytesTotal > hardMaxTunnelBytes {
		return Limits{}, fmt.Errorf("%w: max_tunnel_bytes_total must be <= %d", ErrInvalidPolicy, hardMaxTunnelBytes)
	}
	if out.MaxTunnelBytesTx == 0 {
		out.MaxTunnelBytesTx = out.MaxTunnelBytesTotal
	}
	if out.MaxTunnelBytesTx < 0 || out.MaxTunnelBytesTx > out.MaxTunnelBytesTotal {
		return Limits{}, fmt.Errorf("%w: max_tunnel_bytes_tx must be <= max_tunnel_bytes_total", ErrInvalidPolicy)
	}
	if out.MaxTunnelBytesRx == 0 {
		out.MaxTunnelBytesRx = out.MaxTunnelBytesTotal
	}
	if out.MaxTunnelBytesRx < 0 || out.MaxTunnelBytesRx > out.MaxTunnelBytesTotal {
		return Limits{}, fmt.Errorf("%w: max_tunnel_bytes_rx must be <= max_tunnel_bytes_total", ErrInvalidPolicy)
	}
	if out.MaxTunnelBytesPerSecond < 0 {
		return Limits{}, fmt.Errorf("%w: max_tunnel_bytes_per_second must be >= 0", ErrInvalidPolicy)
	}
	if out.MaxSlotBytesTotal < 0 || out.MaxSlotBytesTotal > hardMaxSlotBytes {
		return Limits{}, fmt.Errorf("%w: max_slot_bytes_total must be 0..%d", ErrInvalidPolicy, hardMaxSlotBytes)
	}
	if out.MaxDNSQPS == 0 {
		out.MaxDNSQPS = defaultDNSQPS
	}
	if out.MaxDNSQPS < 1 || out.MaxDNSQPS > hardMaxDNSQPS {
		return Limits{}, fmt.Errorf("%w: max_dns_qps must be 1..%d", ErrInvalidPolicy, hardMaxDNSQPS)
	}
	if out.MaxConnectQPS == 0 {
		out.MaxConnectQPS = defaultConnectQPS
	}
	if out.MaxConnectQPS < 1 || out.MaxConnectQPS > hardMaxConnectQPS {
		return Limits{}, fmt.Errorf("%w: max_connect_qps must be 1..%d", ErrInvalidPolicy, hardMaxConnectQPS)
	}
	if out.MaxResponseBytes == 0 {
		out.MaxResponseBytes = defaultMaxResponse
	}
	if out.MaxResponseBytes < 1024 || out.MaxResponseBytes > hardMaxResponse {
		return Limits{}, fmt.Errorf("%w: max_response_bytes must be 1024..%d", ErrInvalidPolicy, hardMaxResponse)
	}
	if out.DialTimeout == 0 {
		out.DialTimeout = defaultDialTimeout
	}
	if out.DialTimeout < 100*time.Millisecond || out.DialTimeout > hardMaxDialTimeout {
		return Limits{}, fmt.Errorf("%w: dial_timeout must be 100ms..%s", ErrInvalidPolicy, hardMaxDialTimeout)
	}
	return out, nil
}

// Ref returns the immutable policy reference identifier.
func (p CompiledPolicy) Ref() string { return p.ref }

// Transport returns the compiled explicit transport backend.
func (p CompiledPolicy) Transport() Transport { return p.transport }

// Mode returns the compiled admission mode.
func (p CompiledPolicy) Mode() Mode { return p.mode }

// Digest returns the deterministic sha256:<hex> digest of the canonical policy.
func (p CompiledPolicy) Digest() string { return p.digest }

// Limits returns the normalized operational ceilings for this policy.
func (p CompiledPolicy) Limits() Limits { return p.limits }

// AllowRedirects reports whether HTTP 3xx redirect targets may be followed (still re-checked).
func (p CompiledPolicy) AllowRedirects() bool { return p.allowRedirects }

// Upstream returns a copy of the optional upstream proxy configuration (or nil).
func (p CompiledPolicy) Upstream() *UpstreamSpec {
	if p.upstream == nil {
		return nil
	}
	cp := *p.upstream
	return &cp
}

// Summary returns a safe discovery descriptor that omits upstream topology and secrets.
func (p CompiledPolicy) Summary() PolicySummary {
	return PolicySummary{
		Ref:            p.ref,
		Transport:      string(p.transport),
		Mode:           string(p.mode),
		AllowedHosts:   append([]string(nil), p.allowed.raw...),
		DeniedHosts:    append([]string(nil), p.denied.raw...),
		AllowedPorts:   append([]uint16(nil), p.allowedPorts...),
		AllowRedirects: p.allowRedirects,
		Digest:         p.digest,
	}
}

// NormalizeHost canonicalizes a destination hostname (lowercase, trimmed,
// trailing dot stripped) and rejects bare IP literals, reserved internal
// suffixes, and malformed DNS labels.
func NormalizeHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if !isValidPublicFQDN(host) {
		return "", ErrDenied
	}
	return host, nil
}

// AllowsHost reports whether host is permitted by the policy's hostname rules
// (independent of port, used for DNS query admission).
func (p CompiledPolicy) AllowsHost(rawHost string) bool {
	if p.transport == TransportNone || p.digest == "" {
		return false
	}
	host, err := NormalizeHost(rawHost)
	if err != nil {
		return false
	}
	if p.denied.matches(host) {
		return false
	}
	if p.mode == ModePublicWeb {
		return true
	}
	return p.allowed.matches(host)
}

// AllowsHostPort reports whether (host, port) is permitted before DNS lookup.
func (p CompiledPolicy) AllowsHostPort(rawHost string, port uint16) bool {
	if _, ok := p.allowedPortSet[port]; !ok {
		return false
	}
	return p.AllowsHost(rawHost)
}

// AllowsRedirect verifies that an HTTP redirect location resolves to an allowed
// scheme (http/https), carries no userinfo, and targets an allowed (host, port).
func (p CompiledPolicy) AllowsRedirect(base *url.URL, location string) bool {
	if !p.allowRedirects || base == nil {
		return false
	}
	target, err := base.Parse(strings.TrimSpace(location))
	if err != nil || target.User != nil {
		return false
	}
	var defaultPort uint16
	switch strings.ToLower(target.Scheme) {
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
	return p.AllowsHostPort(host, port)
}

// ValidateResolvedAddr verifies that a netip.Addr (e.g. from LookupNetIP) is a
// public, globally unicast native IPv4 or IPv6 address, explicitly rejecting
// IPv4-mapped IPv6 addresses (::ffff:0:0/96) as well as all non-public ranges.
func ValidateResolvedAddr(addr netip.Addr) error {
	if !addr.IsValid() || addr.Is4In6() {
		return ErrDenied
	}
	unmapped := addr.Unmap()
	if !unmapped.IsGlobalUnicast() {
		return ErrDenied
	}
	if netpolicy.IsBlockedIP(net.IP(unmapped.AsSlice())) {
		return ErrDenied
	}
	return nil
}

// ValidateResolvedIPs verifies that EVERY address in a DNS answer set is a
// public, globally unicast IPv4 or native IPv6 address (rejecting empty or
// oversized sets, private, loopback, link-local, metadata, CGNAT, ULA,
// multicast, and NAT64 ranges).
func ValidateResolvedIPs(ips []net.IP) error {
	if len(ips) == 0 || len(ips) > maxDNSAnswers {
		return ErrDenied
	}
	for _, ip := range ips {
		if ip == nil {
			return ErrDenied
		}
		if ip4 := ip.To4(); ip4 != nil {
			addr, ok := netip.AddrFromSlice(ip4)
			if !ok || !addr.IsGlobalUnicast() || netpolicy.IsBlockedIP(ip4) {
				return ErrDenied
			}
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || !addr.IsGlobalUnicast() || netpolicy.IsBlockedIP(ip) {
			return ErrDenied
		}
	}
	return nil
}

// DialContext performs single-resolution DNS validation and dials ONLY an
// already-verified public IP literal, closing DNS-rebinding and Happy-Eyeballs
// private-IP bypass paths.
func (p CompiledPolicy) DialContext(ctx context.Context, resolver Resolver, dialer Dialer, rawHost string, port uint16) (net.Conn, error) {
	if ctx == nil || resolver == nil || dialer == nil {
		return nil, ErrInvalidPolicy
	}
	// Fail closed rather than silently bypassing a configured upstream proxy.
	if p.upstream != nil {
		return nil, fmt.Errorf("%w: direct DialContext does not execute upstream proxy forwarding", ErrInvalidPolicy)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, err := NormalizeHost(rawHost)
	if err != nil || !p.AllowsHostPort(host, port) {
		return nil, ErrDenied
	}
	answers, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(answers) == 0 || len(answers) > maxDNSAnswers {
		return nil, ErrDenied
	}
	ips := make([]net.IP, 0, len(answers))
	for _, ans := range answers {
		ips = append(ips, ans.IP)
	}
	if err := ValidateResolvedIPs(ips); err != nil {
		return nil, err
	}
	portStr := strconv.FormatUint(uint64(port), 10)
	for _, ans := range answers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ans.IP.String(), portStr))
		if dialErr == nil {
			return conn, nil
		}
	}
	return nil, ErrDial
}

func parseHostPort(hostport string, defaultPort uint16) (string, uint16, error) {
	raw := strings.TrimSpace(hostport)
	if raw == "" || strings.ContainsAny(raw, "/\\@ \t\r\n") {
		return "", 0, ErrDenied
	}
	host := raw
	port := defaultPort
	if strings.Contains(raw, ":") {
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, ErrDenied
		}
		pNum, err := strconv.Atoi(pStr)
		if err != nil || pNum < 1 || pNum > 65535 {
			return "", 0, ErrDenied
		}
		host = h
		port = uint16(pNum)
	}
	norm, err := NormalizeHost(host)
	if err != nil {
		return "", 0, ErrDenied
	}
	return norm, port, nil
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
	if host == "" || len(host) > maxHostLength || host != strings.ToLower(strings.TrimSpace(host)) {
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
	// Reject all-numeric TLDs (defeats dotted-decimal/octal/hex IPv4 tricks).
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

func isValidRef(ref string) bool {
	if len(ref) == 0 || len(ref) > maxRefLength {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum || (i > 0 && (c == '-' || c == '_' || c == '.')) {
			continue
		}
		return false
	}
	return true
}

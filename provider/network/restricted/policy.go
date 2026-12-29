package restricted

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressgateway"
	"github.com/shell-echo/sandbox/internal/netpolicy"
)

const (
	// ConfigEnvironment is retained because the locked gateway image consumes
	// this repository-private environment variable. It is not Browser authority.
	ConfigEnvironment = "SANDBOX_BROWSER_EGRESS_CONFIG"

	PolicyModeAllowlist = "allowlist"
	PolicyModePublicWeb = "public_web"

	maxPolicyHosts        = 256
	maxPolicyBytes        = 32 << 10
	maxPolicyTunnels      = 256
	maxPolicyTunnelBytes  = int64(4 << 30)
	maxPolicySlotBytes    = int64(64 << 30)
	maxPolicyResponseSize = int64(512 << 20)
	maxPolicyQPS          = 1000
	maxPolicyIdleSec      = 600
	maxPolicyDurationSec  = 3600
)

var (
	ErrInvalidConfig = errors.New("invalid Browser egress gateway configuration")
	ErrPolicyDenied  = errors.New("Browser egress policy denied the destination")
)

type Policy struct {
	Reference                string   `json:"reference"`
	Mode                     string   `json:"mode,omitempty"`
	AllowedHosts             []string `json:"allowed_hosts,omitempty"`
	DeniedHosts              []string `json:"denied_hosts,omitempty"`
	AllowRedirects           bool     `json:"allow_redirects,omitempty"`
	MaxTunnelsPerSlot        int      `json:"max_tunnels_per_slot,omitempty"`
	MaxTunnelBytesTotal      int64    `json:"max_tunnel_bytes_total,omitempty"`
	MaxSlotBytesTotal        int64    `json:"max_slot_bytes_total,omitempty"`
	MaxTunnelBytesPerSecond  int64    `json:"max_tunnel_bytes_per_second,omitempty"`
	MaxDNSQPS                int      `json:"max_dns_qps,omitempty"`
	MaxConnectQPS            int      `json:"max_connect_qps,omitempty"`
	MaxResponseBytes         int64    `json:"max_response_bytes,omitempty"`
	IdleTimeoutSeconds       int      `json:"idle_timeout_seconds,omitempty"`
	MaxTunnelDurationSeconds int      `json:"max_tunnel_duration_seconds,omitempty"`
	UpstreamProxy            string   `json:"upstream_proxy,omitempty"`
	UpstreamResolveDNS       bool     `json:"upstream_resolve_dns,omitempty"`
	// Host-side secret/CA paths are bound read-only into the gateway container
	// by the provisioner and NEVER serialized into gateway env JSON.
	UpstreamCredentialsFile string `json:"-"`
	UpstreamCAFile          string `json:"-"`
}

type Config struct {
	GatewayAddress          string `json:"gateway_address"`
	Policy                  Policy `json:"policy"`
	UpstreamCredentialsFile string `json:"upstream_credentials_file,omitempty"`
	UpstreamCAFile          string `json:"upstream_ca_file,omitempty"`
}

func (p Policy) EffectiveMode() string {
	m := strings.ToLower(strings.TrimSpace(p.Mode))
	if m == "" {
		return PolicyModeAllowlist
	}
	return m
}

func (p Policy) isLegacyOnly() bool {
	return (p.Mode == "" || strings.EqualFold(strings.TrimSpace(p.Mode), PolicyModeAllowlist)) &&
		len(p.DeniedHosts) == 0 &&
		!p.AllowRedirects &&
		p.MaxTunnelsPerSlot == 0 &&
		p.MaxTunnelBytesTotal == 0 &&
		p.MaxSlotBytesTotal == 0 &&
		p.MaxTunnelBytesPerSecond == 0 &&
		p.MaxDNSQPS == 0 &&
		p.MaxConnectQPS == 0 &&
		p.MaxResponseBytes == 0 &&
		p.IdleTimeoutSeconds == 0 &&
		p.MaxTunnelDurationSeconds == 0 &&
		strings.TrimSpace(p.UpstreamProxy) == "" &&
		!p.UpstreamResolveDNS
}

func normalizeHostPatternList(rawHosts []string, enforceSafeWildcard bool) ([]string, error) {
	if len(rawHosts) > maxPolicyHosts {
		return nil, ErrInvalidConfig
	}
	hosts := make([]string, 0, len(rawHosts))
	seen := make(map[string]struct{}, len(rawHosts))
	for _, raw := range rawHosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		wildcard := strings.HasPrefix(host, "*.")
		name := host
		if wildcard {
			name = strings.TrimPrefix(host, "*.")
		}
		if !validHostname(name) || (wildcard && strings.Count(name, ".") < 1) {
			return nil, fmt.Errorf("%w: invalid host pattern", ErrInvalidConfig)
		}
		if wildcard && enforceSafeWildcard && netpolicy.IsUnsafeWildcardRoot(name) {
			return nil, fmt.Errorf("%w: unsafe wildcard root", ErrInvalidConfig)
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts, nil
}

func parseUpstreamSpec(raw string, resolveDNS bool) (string, *egresscore.UpstreamSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if resolveDNS {
			return "", nil, fmt.Errorf("%w: upstream_resolve_dns requires upstream_proxy", ErrInvalidConfig)
		}
		return "", nil, nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return "", nil, fmt.Errorf("%w: invalid upstream_proxy", ErrInvalidConfig)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", nil, fmt.Errorf("%w: invalid upstream_proxy", ErrInvalidConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	var defaultPort uint16
	switch scheme {
	case "http":
		defaultPort = 80
	case "https":
		defaultPort = 443
	case "socks5":
		defaultPort = 1080
	default:
		return "", nil, fmt.Errorf("%w: unsupported upstream_proxy scheme", ErrInvalidConfig)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", nil, fmt.Errorf("%w: missing upstream_proxy host", ErrInvalidConfig)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "host.docker.internal" {
		return "", nil, fmt.Errorf("%w: loopback upstream_proxy host rejected", ErrInvalidConfig)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
			return "", nil, fmt.Errorf("%w: unsafe upstream_proxy address rejected", ErrInvalidConfig)
		}
	}
	port := defaultPort
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", nil, fmt.Errorf("%w: invalid upstream_proxy port", ErrInvalidConfig)
		}
		port = uint16(p)
	}
	canonical := fmt.Sprintf("%s://%s:%d", scheme, host, port)
	if strings.Contains(host, ":") {
		canonical = fmt.Sprintf("%s://[%s]:%d", scheme, host, port)
	}
	return canonical, &egresscore.UpstreamSpec{
		Placement:  egresscore.UpstreamNetwork,
		Scheme:     scheme,
		Host:       host,
		Port:       port,
		ResolveDNS: resolveDNS,
	}, nil
}

func validateCleanFilePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if trimmed != raw || !filepath.IsAbs(trimmed) || filepath.Clean(trimmed) != trimmed || trimmed == "/" {
		return "", fmt.Errorf("%w: invalid file path", ErrInvalidConfig)
	}
	return trimmed, nil
}

func NormalizePolicy(policy Policy) (Policy, error) {
	if !validIdentifier(policy.Reference) {
		return Policy{}, ErrInvalidConfig
	}
	mode := policy.EffectiveMode()
	var allowedHosts []string
	switch mode {
	case PolicyModeAllowlist:
		if len(policy.AllowedHosts) == 0 {
			return Policy{}, ErrInvalidConfig
		}
		var err error
		allowedHosts, err = normalizeHostPatternList(policy.AllowedHosts, true)
		if err != nil {
			return Policy{}, err
		}
	case PolicyModePublicWeb:
		if len(policy.AllowedHosts) > 0 {
			return Policy{}, fmt.Errorf("%w: allowed_hosts forbidden in public_web mode", ErrInvalidConfig)
		}
	default:
		return Policy{}, fmt.Errorf("%w: unsupported mode", ErrInvalidConfig)
	}

	var deniedHosts []string
	if len(policy.DeniedHosts) > 0 {
		var err error
		deniedHosts, err = normalizeHostPatternList(policy.DeniedHosts, false)
		if err != nil {
			return Policy{}, err
		}
	}

	if policy.MaxTunnelsPerSlot < 0 || policy.MaxTunnelsPerSlot > maxPolicyTunnels ||
		policy.MaxTunnelBytesTotal < 0 || policy.MaxTunnelBytesTotal > maxPolicyTunnelBytes ||
		policy.MaxSlotBytesTotal < 0 || policy.MaxSlotBytesTotal > maxPolicySlotBytes ||
		policy.MaxTunnelBytesPerSecond < 0 || (policy.MaxTunnelBytesPerSecond > 0 && policy.MaxTunnelBytesPerSecond < 1024) ||
		policy.MaxDNSQPS < 0 || policy.MaxDNSQPS > maxPolicyQPS ||
		policy.MaxConnectQPS < 0 || policy.MaxConnectQPS > maxPolicyQPS ||
		policy.MaxResponseBytes < 0 || (policy.MaxResponseBytes > 0 && policy.MaxResponseBytes < 1024) || policy.MaxResponseBytes > maxPolicyResponseSize ||
		policy.IdleTimeoutSeconds < 0 || policy.IdleTimeoutSeconds > maxPolicyIdleSec ||
		policy.MaxTunnelDurationSeconds < 0 || policy.MaxTunnelDurationSeconds > maxPolicyDurationSec {
		return Policy{}, fmt.Errorf("%w: policy limits out of range", ErrInvalidConfig)
	}

	canonicalUpstream, upstreamSpec, err := parseUpstreamSpec(policy.UpstreamProxy, policy.UpstreamResolveDNS)
	if err != nil {
		return Policy{}, err
	}
	credsFile, err := validateCleanFilePath(policy.UpstreamCredentialsFile)
	if err != nil {
		return Policy{}, err
	}
	caFile, err := validateCleanFilePath(policy.UpstreamCAFile)
	if err != nil {
		return Policy{}, err
	}
	if (credsFile != "" || caFile != "") && canonicalUpstream == "" {
		return Policy{}, fmt.Errorf("%w: upstream credentials/CA files require upstream_proxy", ErrInvalidConfig)
	}
	if caFile != "" && (upstreamSpec == nil || upstreamSpec.Scheme != "https") {
		return Policy{}, fmt.Errorf("%w: upstream_ca_file requires an https upstream_proxy", ErrInvalidConfig)
	}

	normMode := ""
	if mode != PolicyModeAllowlist {
		normMode = mode
	}
	return Policy{
		Reference:                policy.Reference,
		Mode:                     normMode,
		AllowedHosts:             allowedHosts,
		DeniedHosts:              deniedHosts,
		AllowRedirects:           policy.AllowRedirects,
		MaxTunnelsPerSlot:        policy.MaxTunnelsPerSlot,
		MaxTunnelBytesTotal:      policy.MaxTunnelBytesTotal,
		MaxSlotBytesTotal:        policy.MaxSlotBytesTotal,
		MaxTunnelBytesPerSecond:  policy.MaxTunnelBytesPerSecond,
		MaxDNSQPS:                policy.MaxDNSQPS,
		MaxConnectQPS:            policy.MaxConnectQPS,
		MaxResponseBytes:         policy.MaxResponseBytes,
		IdleTimeoutSeconds:       policy.IdleTimeoutSeconds,
		MaxTunnelDurationSeconds: policy.MaxTunnelDurationSeconds,
		UpstreamProxy:            canonicalUpstream,
		UpstreamResolveDNS:       policy.UpstreamResolveDNS,
		UpstreamCredentialsFile:  credsFile,
		UpstreamCAFile:           caFile,
	}, nil
}

func (p Policy) Allows(host string) bool {
	normalized, err := normalizeDestinationHost(host)
	if err != nil {
		return false
	}
	// Check denied_hosts first (bare entry denies both apex and subdomains).
	for _, denied := range p.DeniedHosts {
		if strings.HasPrefix(denied, "*.") {
			suffix := strings.TrimPrefix(denied, "*")
			if strings.HasSuffix(normalized, suffix) && normalized != strings.TrimPrefix(suffix, ".") {
				return false
			}
			continue
		}
		if normalized == denied || strings.HasSuffix(normalized, "."+denied) {
			return false
		}
	}
	if p.EffectiveMode() == PolicyModePublicWeb {
		_, normErr := egresscore.NormalizeHost(normalized)
		return normErr == nil
	}
	for _, allowed := range p.AllowedHosts {
		if strings.HasPrefix(allowed, "*.") {
			suffix := strings.TrimPrefix(allowed, "*")
			if strings.HasSuffix(normalized, suffix) && normalized != strings.TrimPrefix(suffix, ".") {
				return true
			}
			continue
		}
		if normalized == allowed {
			return true
		}
	}
	return false
}

func (p Policy) Digest() (string, error) {
	normalized, err := NormalizePolicy(p)
	if err != nil {
		return "", err
	}
	// Preserve byte-identical legacy SHA-256 digest when only Reference and
	// AllowedHosts are set (existing Browser/Desktop policy deployments).
	if normalized.isLegacyOnly() {
		legacy := struct {
			Reference    string   `json:"reference"`
			AllowedHosts []string `json:"allowed_hosts"`
		}{
			Reference:    normalized.Reference,
			AllowedHosts: normalized.AllowedHosts,
		}
		encoded, err := json.Marshal(legacy)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(encoded)
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}
	v2 := struct {
		SchemaVersion            string   `json:"schema_version"`
		Reference                string   `json:"reference"`
		Mode                     string   `json:"mode"`
		AllowedHosts             []string `json:"allowed_hosts,omitempty"`
		DeniedHosts              []string `json:"denied_hosts,omitempty"`
		AllowRedirects           bool     `json:"allow_redirects,omitempty"`
		MaxTunnelsPerSlot        int      `json:"max_tunnels_per_slot,omitempty"`
		MaxTunnelBytesTotal      int64    `json:"max_tunnel_bytes_total,omitempty"`
		MaxSlotBytesTotal        int64    `json:"max_slot_bytes_total,omitempty"`
		MaxTunnelBytesPerSecond  int64    `json:"max_tunnel_bytes_per_second,omitempty"`
		MaxDNSQPS                int      `json:"max_dns_qps,omitempty"`
		MaxConnectQPS            int      `json:"max_connect_qps,omitempty"`
		MaxResponseBytes         int64    `json:"max_response_bytes,omitempty"`
		IdleTimeoutSeconds       int      `json:"idle_timeout_seconds,omitempty"`
		MaxTunnelDurationSeconds int      `json:"max_tunnel_duration_seconds,omitempty"`
		UpstreamProxy            string   `json:"upstream_proxy,omitempty"`
		UpstreamResolveDNS       bool     `json:"upstream_resolve_dns,omitempty"`
	}{
		SchemaVersion:            "sandbox.provider-restricted-policy/v2",
		Reference:                normalized.Reference,
		Mode:                     normalized.EffectiveMode(),
		AllowedHosts:             normalized.AllowedHosts,
		DeniedHosts:              normalized.DeniedHosts,
		AllowRedirects:           normalized.AllowRedirects,
		MaxTunnelsPerSlot:        normalized.MaxTunnelsPerSlot,
		MaxTunnelBytesTotal:      normalized.MaxTunnelBytesTotal,
		MaxSlotBytesTotal:        normalized.MaxSlotBytesTotal,
		MaxTunnelBytesPerSecond:  normalized.MaxTunnelBytesPerSecond,
		MaxDNSQPS:                normalized.MaxDNSQPS,
		MaxConnectQPS:            normalized.MaxConnectQPS,
		MaxResponseBytes:         normalized.MaxResponseBytes,
		IdleTimeoutSeconds:       normalized.IdleTimeoutSeconds,
		MaxTunnelDurationSeconds: normalized.MaxTunnelDurationSeconds,
		UpstreamProxy:            normalized.UpstreamProxy,
		UpstreamResolveDNS:       normalized.UpstreamResolveDNS,
	}
	encoded, err := json.Marshal(v2)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// CompileEgressCore compiles this Provider restricted Policy into the shared
// egresscore.CompiledPolicy enforced by internal/egressgateway.
func (p Policy) CompileEgressCore() (egresscore.CompiledPolicy, error) {
	spec, err := p.ToEgressCoreSpec()
	if err != nil {
		return egresscore.CompiledPolicy{}, err
	}
	return egresscore.Compile(spec)
}

// ToEgressCoreSpec translates this Provider restricted Policy into an
// egresscore.PolicySpec targeting TransportRestrictedGateway on ports 80/443.
func (p Policy) ToEgressCoreSpec() (egresscore.PolicySpec, error) {
	normalized, err := NormalizePolicy(p)
	if err != nil {
		return egresscore.PolicySpec{}, err
	}
	_, upstream, err := parseUpstreamSpec(normalized.UpstreamProxy, normalized.UpstreamResolveDNS)
	if err != nil {
		return egresscore.PolicySpec{}, err
	}
	expandedDenied := make([]string, 0, len(normalized.DeniedHosts)*2)
	for _, dh := range normalized.DeniedHosts {
		expandedDenied = append(expandedDenied, dh)
		if !strings.HasPrefix(dh, "*.") {
			expandedDenied = append(expandedDenied, "*."+dh)
		}
	}
	limits := egresscore.Limits{
		MaxTunnelsPerSlot:       normalized.MaxTunnelsPerSlot,
		MaxTunnelBytesTotal:     normalized.MaxTunnelBytesTotal,
		MaxSlotBytesTotal:       normalized.MaxSlotBytesTotal,
		MaxTunnelBytesPerSecond: normalized.MaxTunnelBytesPerSecond,
		MaxDNSQPS:               normalized.MaxDNSQPS,
		MaxConnectQPS:           normalized.MaxConnectQPS,
		MaxResponseBytes:        normalized.MaxResponseBytes,
	}
	if normalized.MaxTunnelsPerSlot > 64 {
		limits.MaxTunnelsGlobal = normalized.MaxTunnelsPerSlot
	}
	if normalized.IdleTimeoutSeconds > 0 {
		limits.IdleTimeout = time.Duration(normalized.IdleTimeoutSeconds) * time.Second
	}
	if normalized.MaxTunnelDurationSeconds > 0 {
		limits.MaxTunnelDuration = time.Duration(normalized.MaxTunnelDurationSeconds) * time.Second
	}
	coreRef := egressCoreRef(normalized.Reference)
	return egresscore.PolicySpec{
		Ref:            coreRef,
		Transport:      egresscore.TransportRestrictedGateway,
		Mode:           egresscore.Mode(normalized.EffectiveMode()),
		AllowedHosts:   append([]string(nil), normalized.AllowedHosts...),
		DeniedHosts:    expandedDenied,
		AllowedPorts:   []uint16{80, 443},
		AllowRedirects: normalized.AllowRedirects,
		Upstream:       upstream,
		Limits:         limits,
	}, nil
}

// ToEgressGatewayConfig converts this Provider gateway Config into an
// internal/egressgateway.Config.
func (c Config) ToEgressGatewayConfig() (egressgateway.Config, error) {
	normalized, err := normalizeConfig(c)
	if err != nil {
		return egressgateway.Config{}, err
	}
	spec, err := normalized.Policy.ToEgressCoreSpec()
	if err != nil {
		return egressgateway.Config{}, err
	}
	return egressgateway.Config{
		GatewayAddress:          normalized.GatewayAddress,
		LeaseID:                 spec.Ref,
		UpstreamCredentialsFile: normalized.UpstreamCredentialsFile,
		UpstreamCAFile:          normalized.UpstreamCAFile,
		Policy:                  spec,
	}, nil
}

func egressCoreRef(ref string) string {
	lower := strings.ToLower(strings.TrimSpace(ref))
	if len(lower) > 0 && len(lower) <= 128 {
		valid := true
		for i := 0; i < len(lower); i++ {
			c := lower[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
				valid = false
				break
			}
		}
		if valid && lower[0] != '.' && lower[0] != '-' {
			return lower
		}
	}
	sum := sha256.Sum256([]byte(ref))
	return "prov-" + hex.EncodeToString(sum[:12])
}

func EncodeConfig(config Config) (string, error) {
	normalized, err := normalizeConfig(config)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil || len(encoded) > maxPolicyBytes {
		return "", ErrInvalidConfig
	}
	return string(encoded), nil
}

func DecodeConfig(value string) (Config, error) {
	if len(value) == 0 || len(value) > maxPolicyBytes {
		return Config{}, ErrInvalidConfig
	}
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, ErrInvalidConfig
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, ErrInvalidConfig
	}
	return normalizeConfig(config)
}

func NormalizeConfig(config Config) (Config, error) { return normalizeConfig(config) }

func NormalizeDestinationHost(value string) (string, error) {
	return normalizeDestinationHost(value)
}

func normalizeConfig(config Config) (Config, error) {
	address, err := netip.ParseAddr(config.GatewayAddress)
	if err != nil || !address.Is4() || !address.IsPrivate() {
		return Config{}, fmt.Errorf("%w: gateway address", ErrInvalidConfig)
	}
	policy, err := NormalizePolicy(config.Policy)
	if err != nil {
		return Config{}, err
	}
	credsFile, err := validateCleanFilePath(config.UpstreamCredentialsFile)
	if err != nil {
		return Config{}, err
	}
	caFile, err := validateCleanFilePath(config.UpstreamCAFile)
	if err != nil {
		return Config{}, err
	}
	if (credsFile != "" || caFile != "") && policy.UpstreamProxy == "" {
		return Config{}, fmt.Errorf("%w: upstream credentials/CA files require upstream_proxy", ErrInvalidConfig)
	}
	return Config{
		GatewayAddress:          address.String(),
		Policy:                  policy,
		UpstreamCredentialsFile: credsFile,
		UpstreamCAFile:          caFile,
	}, nil
}

func normalizeDestinationHost(value string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if strings.ContainsAny(host, "@:/[]") || !validHostname(host) {
		return "", ErrPolicyDenied
	}
	return host, nil
}

func validHostname(value string) bool {
	if len(value) == 0 || len(value) > 253 || strings.Count(value, ".") < 1 {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func validIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 200 {
		return false
	}
	for index, character := range value {
		if (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || (index > 0 && strings.ContainsRune("._:-", character)) {
			continue
		}
		return false
	}
	return true
}

var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"192.175.48.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/96", "::/128", "::1/128", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
	"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	"5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func PublicUpstreamAddress(address netip.Addr) bool {
	if !address.IsValid() || address.Is4In6() {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func mustPrefixes(values ...string) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		result = append(result, netip.MustParsePrefix(value))
	}
	return result
}

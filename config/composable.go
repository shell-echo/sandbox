package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/netpolicy"
)

const (
	defaultComposableWorkloadUser            = "1000:1000"
	defaultComposableMaxTotalSlots           = 32
	defaultComposableMaxTotalMemoryBytes     = int64(16 << 30)
	defaultComposableMaxWorkspaceSlots       = 8
	defaultComposableMaxWorkspaceMemoryBytes = int64(8 << 30)

	defaultComposableGatewayHost               = "127.0.0.1"
	defaultComposableGatewayPort               = 8085
	defaultComposableGatewayBaseDomain         = "localhost"
	defaultComposableGatewayGrantTTLSeconds    = 60
	defaultComposableGatewaySessionTTLSeconds  = 3600
	defaultComposableGatewayMaxRequestBody     = int64(32 << 20)
	defaultComposableGatewayMaxConnsPerSlot    = 32
	defaultComposableGatewayIdleTimeoutSeconds = 120

	defaultComposableLiveHost                   = "127.0.0.1"
	defaultComposableLivePort                   = 8086
	defaultComposableLiveTicketTTLSeconds       = 60
	defaultComposableLiveControlLeaseTTLSeconds = 30
	defaultComposableLiveMaxConnsPerSlot        = 8
	defaultComposableLiveMaxTotalConns          = 64
	defaultComposableLiveIdleTimeoutSeconds     = 120

	hardMaxComposableTotalSlots             = 256
	hardMaxComposableTotalMemoryBytes       = int64(256 << 30)
	hardMaxComposableWorkspaceSlots         = 32
	hardMaxComposableRequestBodyBytes       = int64(256 << 20)
	hardMaxComposableGrantTTLSeconds        = 300
	hardMaxComposableSessionTTLSeconds      = 86400
	hardMaxComposableConnsPerSlot           = 256
	hardMaxComposableLiveControlLeaseTTLSec = 120
	hardMaxComposableLiveConnsPerSlot       = 64
	hardMaxComposableLiveTotalConns         = 512

	defaultFrameCaptureMaxFPSPerSlot          = 2
	defaultFrameCaptureMaxConcurrentPerTenant = 4
	defaultFrameCaptureMaxConcurrentGlobal    = 8
	defaultFrameCaptureDefaultMaxWidth        = 1280
	defaultFrameCaptureMaxBytes               = 2 << 20 // 2 MiB
	defaultFrameCaptureTimeoutSeconds         = 10

	hardMaxFrameCaptureFPSPerSlot          = 5
	hardMaxFrameCaptureConcurrentPerTenant = 16
	hardMaxFrameCaptureConcurrentGlobal    = 32
	minFrameCaptureWidth                   = 64
	hardMaxFrameCaptureWidth               = 1920
	minFrameCaptureBytes                   = 64 << 10 // 64 KiB
	hardMaxFrameCaptureBytes               = 2 << 20  // 2 MiB
	hardMaxFrameCaptureTimeoutSeconds      = 15

	defaultRecordingDefaultWidth           = 1280
	defaultRecordingDefaultHeight          = 720
	defaultRecordingMaxWidth               = 1920
	defaultRecordingMaxHeight              = 1080
	defaultRecordingDefaultFPS             = 15
	defaultRecordingMaxFPS                 = 30
	defaultRecordingDefaultBitrateKbps     = 1200
	defaultRecordingMaxBitrateKbps         = 2500
	defaultRecordingKeyframeIntervalSec    = 2
	defaultRecordingEncoderThreads         = 1
	defaultRecordingMaxDurationSeconds     = 1800             // 30 min
	defaultRecordingMaxBytes               = int64(512 << 20) // 512 MiB
	defaultRecordingMaxConcurrentPerSlot   = 1
	defaultRecordingMaxConcurrentPerTenant = 2
	defaultRecordingMaxConcurrentGlobal    = 4
	defaultRecordingRetentionSeconds       = 3600           // 1h default staging buffer
	defaultRecordingMaxTenantDiskBytes     = int64(1 << 30) // 1 GiB
	defaultRecordingMaxGlobalDiskBytes     = int64(4 << 30) // 4 GiB

	minRecordingWidth               = 320
	hardMaxRecordingWidth           = 1920
	minRecordingHeight              = 240
	hardMaxRecordingHeight          = 1080
	minRecordingFPS                 = 5
	hardMaxRecordingFPS             = 30
	minRecordingBitrateKbps         = 200
	hardMaxRecordingBitrateKbps     = 4000
	minRecordingKeyframeIntervalSec = 1
	hardMaxRecordingKeyframeSec     = 10
	minRecordingEncoderThreads      = 1
	hardMaxRecordingEncoderThreads  = 4
	minRecordingDurationSeconds     = 10
	hardMaxRecordingDurationSeconds = 3600
	minRecordingBytes               = int64(4 << 20) // 4 MiB
	hardMaxRecordingBytes           = int64(1 << 30) // 1 GiB
	hardMaxRecordingPerSlot         = 2
	hardMaxRecordingPerTenant       = 8
	hardMaxRecordingGlobal          = 32
	minRecordingRetentionSeconds    = 60
	hardMaxRecordingRetentionSec    = 86400           // 24h ceiling
	hardMaxRecordingTenantDiskBytes = int64(16 << 30) // 16 GiB
	hardMaxRecordingGlobalDiskBytes = int64(64 << 30) // 64 GiB

	maxComposableNetworkPolicies            = 32
	maxComposableNetworkPolicyDeniedHosts   = 256
	minComposableEgressMaxResponseBytes     = int64(1024)
	defaultComposableEgressMaxResponseBytes = int64(32 << 20)
	hardMaxComposableEgressResponseBytes    = int64(256 << 20)
	defaultComposableEgressTimeoutSeconds   = 30
	hardMaxComposableEgressTimeoutSeconds   = 60
	hardMaxComposableIdleTimeoutSeconds     = 600
	hardMaxComposableTunnelDurationSeconds  = 3600
	hardMaxComposableSlotBytesTotal         = int64(64 << 30)

	NetworkPolicyModeAllowlist = "allowlist"
	NetworkPolicyModePublicWeb = "public_web"

	GatewayTransportLinuxUDS      = "linux_uds"
	GatewayTransportDockerExecMux = "docker_exec_mux"
)

// ComposableNetworkPolicyConfig defines one operator-preconfigured outbound
// network policy referenced strictly by name (network_policy_ref) when
// creating a Local Composable workspace. Callers can never supply dynamic
// domains or IPs in workspace creation requests.
//
// Supported modes:
//   - "allowlist" (default): requires explicit exact FQDNs in allowed_hosts.
//   - "public_web": allows valid public multi-label FQDNs on allowed_ports
//     (default [80, 443]) while still enforcing non-overridable bare-IP,
//     reserved/internal suffix, private/metadata CIDR, DNS-rebinding, and TLS
//     SNI checks, plus optional denied_hosts.
type ComposableNetworkPolicyConfig struct {
	Mode                         string   `toml:"mode" mapstructure:"mode"`
	AllowedHosts                 []string `toml:"allowed_hosts" mapstructure:"allowed_hosts"`
	DeniedHosts                  []string `toml:"denied_hosts" mapstructure:"denied_hosts"`
	AllowedPorts                 []int    `toml:"allowed_ports" mapstructure:"allowed_ports"`
	AllowRedirects               bool     `toml:"allow_redirects" mapstructure:"allow_redirects"`
	MaxResponseBytes             int64    `toml:"max_response_bytes" mapstructure:"max_response_bytes"`
	TimeoutSeconds               int      `toml:"timeout_seconds" mapstructure:"timeout_seconds"`
	IdleTimeoutSeconds           int      `toml:"idle_timeout_seconds" mapstructure:"idle_timeout_seconds"`
	MaxTunnelDurationSeconds     int      `toml:"max_tunnel_duration_seconds" mapstructure:"max_tunnel_duration_seconds"`
	UpstreamProxy                string   `toml:"upstream_proxy" mapstructure:"upstream_proxy"`
	UpstreamProxyCredentialsFile string   `toml:"upstream_proxy_credentials_file" mapstructure:"upstream_proxy_credentials_file"`
	UpstreamProxyCAFile          string   `toml:"upstream_proxy_ca_file" mapstructure:"upstream_proxy_ca_file"`
	UpstreamResolveDNS           bool     `toml:"upstream_resolve_dns" mapstructure:"upstream_resolve_dns"`
	MaxTunnelsPerSlot            int      `toml:"max_tunnels_per_slot" mapstructure:"max_tunnels_per_slot"`
	MaxTunnelBytesTotal          int64    `toml:"max_tunnel_bytes_total" mapstructure:"max_tunnel_bytes_total"`
	MaxSlotBytesTotal            int64    `toml:"max_slot_bytes_total" mapstructure:"max_slot_bytes_total"`
	MaxTunnelBytesPerSecond      int64    `toml:"max_tunnel_bytes_per_second" mapstructure:"max_tunnel_bytes_per_second"`
	MaxDNSQPS                    int      `toml:"max_dns_qps" mapstructure:"max_dns_qps"`
	MaxConnectQPS                int      `toml:"max_connect_qps" mapstructure:"max_connect_qps"`
}

// EffectiveMode returns the normalized network policy mode (defaults to "allowlist").
func (p ComposableNetworkPolicyConfig) EffectiveMode() string {
	m := strings.ToLower(strings.TrimSpace(p.Mode))
	if m == "" {
		return NetworkPolicyModeAllowlist
	}
	return m
}

// EffectiveAllowedPorts returns the configured allowed ports, defaulting to
// [80, 443] in public_web mode when omitted.
func (p ComposableNetworkPolicyConfig) EffectiveAllowedPorts() []int {
	if len(p.AllowedPorts) == 0 && p.EffectiveMode() == NetworkPolicyModePublicWeb {
		return []int{80, 443}
	}
	out := make([]int, len(p.AllowedPorts))
	copy(out, p.AllowedPorts)
	return out
}

// ValidateNetworkPolicyDeniedHost validates a single denied_hosts entry
// (either an exact lowercase FQDN like "evil.example.com" or a wildcard
// subdomain rule like "*.evil.example.com").
func ValidateNetworkPolicyDeniedHost(raw string) error {
	if raw == "" || raw != strings.ToLower(strings.TrimSpace(raw)) {
		return errors.New("denied_hosts entries must be trimmed lowercase ASCII hostnames")
	}
	target := raw
	if strings.HasPrefix(target, "*.") {
		target = strings.TrimPrefix(target, "*.")
	}
	if target == "" || len(target) > 253 || strings.Contains(target, "*") || strings.Contains(target, "..") || strings.HasPrefix(target, ".") || strings.HasSuffix(target, ".") || net.ParseIP(target) != nil {
		return fmt.Errorf("invalid denied_hosts entry %q", raw)
	}
	labels := strings.Split(target, ".")
	if len(labels) < 2 {
		return fmt.Errorf("denied_hosts entry %q must be a multi-label domain", raw)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid DNS label in denied_hosts entry %q", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("invalid character in denied_hosts entry %q", raw)
			}
		}
	}
	return nil
}

func validateCleanAbsPath(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if trimmed != raw || !filepath.IsAbs(trimmed) || filepath.Clean(trimmed) != trimmed || trimmed == "/" {
		return fmt.Errorf("%s must be a clean non-root absolute path", field)
	}
	return nil
}

func validateComposableUpstreamProxy(raw string, resolveDNS bool, credsFile, caFile string, transport egresscore.Transport) (*egresscore.UpstreamSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if err := validateCleanAbsPath("upstream_proxy_credentials_file", credsFile); err != nil {
		return nil, err
	}
	if err := validateCleanAbsPath("upstream_proxy_ca_file", caFile); err != nil {
		return nil, err
	}
	if trimmed == "" {
		if resolveDNS {
			return nil, errors.New("upstream_resolve_dns requires upstream_proxy")
		}
		if strings.TrimSpace(credsFile) != "" {
			return nil, errors.New("upstream_proxy_credentials_file requires upstream_proxy")
		}
		if strings.TrimSpace(caFile) != "" {
			return nil, errors.New("upstream_proxy_ca_file requires upstream_proxy")
		}
		return nil, nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return nil, errors.New("invalid upstream_proxy URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid upstream_proxy URL")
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
		return nil, errors.New("upstream_proxy scheme must be http, https, or socks5")
	}
	if strings.TrimSpace(caFile) != "" && scheme != "https" {
		return nil, errors.New("upstream_proxy_ca_file requires an https upstream_proxy")
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return nil, errors.New("upstream_proxy must be a clean scheme://host[:port] URL")
	}
	port := defaultPort
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return nil, errors.New("invalid upstream_proxy port")
		}
		port = uint16(p)
	}
	if u.User != nil {
		if transport == egresscore.TransportRestrictedGateway {
			return nil, errors.New("upstream_proxy must not embed credentials when egress_gateway is enabled; use upstream_proxy_credentials_file")
		}
		if strings.TrimSpace(credsFile) != "" {
			return nil, errors.New("upstream_proxy cannot embed credentials when upstream_proxy_credentials_file is set")
		}
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) > 255 || len(pass) > 255 || strings.ContainsAny(user, "\r\n\x00") || strings.ContainsAny(pass, "\r\n\x00") {
			return nil, errors.New("invalid upstream_proxy credentials")
		}
	}
	placement := egresscore.UpstreamHostUDS
	if transport == egresscore.TransportRestrictedGateway {
		placement = egresscore.UpstreamNetwork
	}
	return &egresscore.UpstreamSpec{
		Placement:  placement,
		Scheme:     scheme,
		Host:       strings.ToLower(u.Hostname()),
		Port:       port,
		ResolveDNS: resolveDNS,
	}, nil
}

// ValidateNetworkPolicyAllowedHost validates a single allowed_hosts entry:
// either an exact trimmed lowercase ASCII public FQDN or a single-level
// wildcard subdomain rule ("*.example.com") whose base is not a public suffix.
func ValidateNetworkPolicyAllowedHost(raw string) error {
	if raw == "" || raw != strings.ToLower(strings.TrimSpace(raw)) {
		return errors.New("allowed_hosts entries must be trimmed lowercase ASCII hostnames")
	}
	target := raw
	wildcard := strings.HasPrefix(target, "*.")
	if wildcard {
		target = strings.TrimPrefix(target, "*.")
	}
	if err := ValidateNetworkPolicyDeniedHost(target); err != nil {
		return fmt.Errorf("invalid allowed_hosts entry %q", raw)
	}
	if wildcard && netpolicy.IsUnsafeWildcardRoot(target) {
		return fmt.Errorf("allowed_hosts wildcard root %q is a public or multi-tenant suffix", raw)
	}
	return nil
}

// CompileComposableNetworkPolicy compiles one Local Composable network policy
// through the shared egresscore compiler so uds_proxy and egress_gateway
// enforce identical wildcard allowlists, denied_hosts exclusions (including
// bare-domain subdomain denial), limits, and upstream proxy rules.
func CompileComposableNetworkPolicy(ref string, pol ComposableNetworkPolicyConfig, transport egresscore.Transport) (egresscore.CompiledPolicy, error) {
	if !IsValidCapabilityID(ref) {
		return egresscore.CompiledPolicy{}, fmt.Errorf("invalid policy ref %q", ref)
	}
	if transport == "" {
		transport = egresscore.TransportUDSProxy
	}
	mode := pol.EffectiveMode()
	var egressMode egresscore.Mode
	switch mode {
	case NetworkPolicyModeAllowlist:
		egressMode = egresscore.ModeAllowlist
		if len(pol.AllowedHosts) == 0 {
			return egresscore.CompiledPolicy{}, errors.New("allowed_hosts must contain at least one host in allowlist mode")
		}
		seenAllowed := make(map[string]struct{}, len(pol.AllowedHosts))
		for _, h := range pol.AllowedHosts {
			if err := ValidateNetworkPolicyAllowedHost(h); err != nil {
				return egresscore.CompiledPolicy{}, err
			}
			if _, dup := seenAllowed[h]; dup {
				return egresscore.CompiledPolicy{}, fmt.Errorf("duplicate allowed_hosts entry %q", h)
			}
			seenAllowed[h] = struct{}{}
		}
	case NetworkPolicyModePublicWeb:
		egressMode = egresscore.ModePublicWeb
		if len(pol.AllowedHosts) > 0 {
			return egresscore.CompiledPolicy{}, fmt.Errorf("allowed_hosts must be omitted when mode=%q (use mode=%q for explicit host allowlists)", NetworkPolicyModePublicWeb, NetworkPolicyModeAllowlist)
		}
	default:
		return egresscore.CompiledPolicy{}, fmt.Errorf("unsupported mode %q (want %q or %q)", pol.Mode, NetworkPolicyModeAllowlist, NetworkPolicyModePublicWeb)
	}

	if len(pol.DeniedHosts) > maxComposableNetworkPolicyDeniedHosts {
		return egresscore.CompiledPolicy{}, fmt.Errorf("denied_hosts exceeds maximum %d entries", maxComposableNetworkPolicyDeniedHosts)
	}
	seenDenied := make(map[string]struct{}, len(pol.DeniedHosts))
	expandedDenied := make([]string, 0, len(pol.DeniedHosts)*2)
	for _, dh := range pol.DeniedHosts {
		if err := ValidateNetworkPolicyDeniedHost(dh); err != nil {
			return egresscore.CompiledPolicy{}, err
		}
		if _, dup := seenDenied[dh]; dup {
			return egresscore.CompiledPolicy{}, fmt.Errorf("duplicate denied_hosts entry %q", dh)
		}
		seenDenied[dh] = struct{}{}
		expandedDenied = append(expandedDenied, dh)
		// Preserve historical UDS semantics across both transports: a bare
		// denied_hosts entry ("corp.example.com") denies both the apex and all
		// subdomains ("*.corp.example.com"), whereas "*.wild.example.org" denies
		// only subdomains of wild.example.org.
		if !strings.HasPrefix(dh, "*.") {
			expandedDenied = append(expandedDenied, "*."+dh)
		}
	}

	ports := pol.EffectiveAllowedPorts()
	if len(ports) == 0 || len(ports) > 64 {
		return egresscore.CompiledPolicy{}, errors.New("allowed_ports must contain 1..64 ports")
	}
	seenPorts := make(map[int]struct{}, len(ports))
	u16Ports := make([]uint16, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return egresscore.CompiledPolicy{}, fmt.Errorf("invalid port %d", port)
		}
		if _, dup := seenPorts[port]; dup {
			return egresscore.CompiledPolicy{}, fmt.Errorf("duplicate port %d", port)
		}
		seenPorts[port] = struct{}{}
		u16Ports = append(u16Ports, uint16(port))
	}

	if pol.MaxResponseBytes < 0 || (pol.MaxResponseBytes > 0 && pol.MaxResponseBytes < minComposableEgressMaxResponseBytes) || pol.MaxResponseBytes > hardMaxComposableEgressResponseBytes {
		return egresscore.CompiledPolicy{}, fmt.Errorf("max_response_bytes must be 0 or between %d and %d", minComposableEgressMaxResponseBytes, hardMaxComposableEgressResponseBytes)
	}
	if pol.TimeoutSeconds < 0 || (pol.TimeoutSeconds > 0 && pol.TimeoutSeconds < 5) || pol.TimeoutSeconds > hardMaxComposableEgressTimeoutSeconds {
		return egresscore.CompiledPolicy{}, fmt.Errorf("timeout_seconds must be 0 (default) or between 5 and %d", hardMaxComposableEgressTimeoutSeconds)
	}
	if pol.IdleTimeoutSeconds < 0 || pol.IdleTimeoutSeconds > hardMaxComposableIdleTimeoutSeconds {
		return egresscore.CompiledPolicy{}, fmt.Errorf("idle_timeout_seconds must be 0 or between 1 and %d", hardMaxComposableIdleTimeoutSeconds)
	}
	if pol.MaxTunnelDurationSeconds < 0 || pol.MaxTunnelDurationSeconds > hardMaxComposableTunnelDurationSeconds {
		return egresscore.CompiledPolicy{}, fmt.Errorf("max_tunnel_duration_seconds must be 0 or between 1 and %d", hardMaxComposableTunnelDurationSeconds)
	}
	if pol.MaxTunnelsPerSlot < 0 || pol.MaxTunnelsPerSlot > 256 {
		return egresscore.CompiledPolicy{}, errors.New("max_tunnels_per_slot must be 0 or 1..256")
	}
	if pol.MaxTunnelBytesTotal < 0 || pol.MaxTunnelBytesTotal > (4<<30) {
		return egresscore.CompiledPolicy{}, errors.New("max_tunnel_bytes_total must be 0..4GiB")
	}
	if pol.MaxSlotBytesTotal < 0 || pol.MaxSlotBytesTotal > hardMaxComposableSlotBytesTotal {
		return egresscore.CompiledPolicy{}, fmt.Errorf("max_slot_bytes_total must be 0..%d", hardMaxComposableSlotBytesTotal)
	}
	if pol.MaxTunnelBytesPerSecond < 0 || (pol.MaxTunnelBytesPerSecond > 0 && pol.MaxTunnelBytesPerSecond < 1024) {
		return egresscore.CompiledPolicy{}, errors.New("max_tunnel_bytes_per_second must be 0 or >= 1024")
	}
	if pol.MaxDNSQPS < 0 || pol.MaxDNSQPS > 1000 {
		return egresscore.CompiledPolicy{}, errors.New("max_dns_qps must be 0..1000")
	}
	if pol.MaxConnectQPS < 0 || pol.MaxConnectQPS > 1000 {
		return egresscore.CompiledPolicy{}, errors.New("max_connect_qps must be 0..1000")
	}

	upstream, err := validateComposableUpstreamProxy(pol.UpstreamProxy, pol.UpstreamResolveDNS, pol.UpstreamProxyCredentialsFile, pol.UpstreamProxyCAFile, transport)
	if err != nil {
		return egresscore.CompiledPolicy{}, err
	}

	limits := egresscore.Limits{
		MaxTunnelsPerSlot:       pol.MaxTunnelsPerSlot,
		MaxTunnelBytesTotal:     pol.MaxTunnelBytesTotal,
		MaxSlotBytesTotal:       pol.MaxSlotBytesTotal,
		MaxTunnelBytesPerSecond: pol.MaxTunnelBytesPerSecond,
		MaxDNSQPS:               pol.MaxDNSQPS,
		MaxConnectQPS:           pol.MaxConnectQPS,
		MaxResponseBytes:        pol.MaxResponseBytes,
	}
	if pol.MaxTunnelsPerSlot > 64 {
		limits.MaxTunnelsGlobal = pol.MaxTunnelsPerSlot
	}
	if pol.TimeoutSeconds > 0 {
		limits.DialTimeout = time.Duration(pol.TimeoutSeconds) * time.Second
	}
	if pol.IdleTimeoutSeconds > 0 {
		limits.IdleTimeout = time.Duration(pol.IdleTimeoutSeconds) * time.Second
	}
	if pol.MaxTunnelDurationSeconds > 0 {
		limits.MaxTunnelDuration = time.Duration(pol.MaxTunnelDurationSeconds) * time.Second
	}

	return egresscore.Compile(egresscore.PolicySpec{
		Ref:            ref,
		Transport:      transport,
		Mode:           egressMode,
		AllowedHosts:   pol.AllowedHosts,
		DeniedHosts:    expandedDenied,
		AllowedPorts:   u16Ports,
		AllowRedirects: pol.AllowRedirects,
		Upstream:       upstream,
		Limits:         limits,
	})
}
func (p ComposableNetworkPolicyConfig) EffectiveMaxResponseBytes() int64 {
	if p.MaxResponseBytes <= 0 {
		return defaultComposableEgressMaxResponseBytes
	}
	return p.MaxResponseBytes
}

// EffectiveTimeoutSeconds returns the bounded upstream dial/request timeout.
func (p ComposableNetworkPolicyConfig) EffectiveTimeoutSeconds() int {
	if p.TimeoutSeconds <= 0 {
		return defaultComposableEgressTimeoutSeconds
	}
	return p.TimeoutSeconds
}

// ComposableFrameCaptureConfig bounds on-demand single-keyframe observation on
// graphical Local Composable slots (zero disk persistence).
type ComposableFrameCaptureConfig struct {
	Enabled                *bool `toml:"enabled" mapstructure:"enabled"`
	MaxFPSPerSlot          int   `toml:"max_fps_per_slot" mapstructure:"max_fps_per_slot"`
	MaxConcurrentPerTenant int   `toml:"max_concurrent_per_tenant" mapstructure:"max_concurrent_per_tenant"`
	MaxConcurrentGlobal    int   `toml:"max_concurrent_global" mapstructure:"max_concurrent_global"`
	DefaultMaxWidth        int   `toml:"default_max_width" mapstructure:"default_max_width"`
	MaxFrameBytes          int   `toml:"max_frame_bytes" mapstructure:"max_frame_bytes"`
	TimeoutSeconds         int   `toml:"timeout_seconds" mapstructure:"timeout_seconds"`
}

// ComposableRecordingConfig bounds opt-in slot-level bypass continuous
// recording and short-TTL seekable VP8 WebM export buffering on Local
// Composable slots (disabled by default for zero resident overhead; always
// rejected fail-closed in application.mode="production").
type ComposableRecordingConfig struct {
	Enabled                 bool   `toml:"enabled" mapstructure:"enabled"`
	StorageDir              string `toml:"storage_dir" mapstructure:"storage_dir"`
	DefaultWidth            int    `toml:"default_width" mapstructure:"default_width"`
	DefaultHeight           int    `toml:"default_height" mapstructure:"default_height"`
	MaxWidth                int    `toml:"max_width" mapstructure:"max_width"`
	MaxHeight               int    `toml:"max_height" mapstructure:"max_height"`
	DefaultFPS              int    `toml:"default_fps" mapstructure:"default_fps"`
	MaxFPS                  int    `toml:"max_fps" mapstructure:"max_fps"`
	DefaultBitrateKbps      int    `toml:"default_bitrate_kbps" mapstructure:"default_bitrate_kbps"`
	MaxBitrateKbps          int    `toml:"max_bitrate_kbps" mapstructure:"max_bitrate_kbps"`
	KeyframeIntervalSeconds int    `toml:"keyframe_interval_seconds" mapstructure:"keyframe_interval_seconds"`
	EncoderThreads          int    `toml:"encoder_threads" mapstructure:"encoder_threads"`
	MaxDurationSeconds      int    `toml:"max_duration_seconds" mapstructure:"max_duration_seconds"`
	MaxBytes                int64  `toml:"max_bytes" mapstructure:"max_bytes"`
	MaxConcurrentPerSlot    int    `toml:"max_concurrent_per_slot" mapstructure:"max_concurrent_per_slot"`
	MaxConcurrentPerTenant  int    `toml:"max_concurrent_per_tenant" mapstructure:"max_concurrent_per_tenant"`
	MaxConcurrentGlobal     int    `toml:"max_concurrent_global" mapstructure:"max_concurrent_global"`
	RetentionSeconds        int    `toml:"retention_seconds" mapstructure:"retention_seconds"`
	MaxTenantDiskBytes      int64  `toml:"max_tenant_disk_bytes" mapstructure:"max_tenant_disk_bytes"`
	MaxGlobalDiskBytes      int64  `toml:"max_global_disk_bytes" mapstructure:"max_global_disk_bytes"`
}

// EffectiveEnabled reports whether frame capture is enabled by configuration
// (defaults to true when composable.enabled=true and a real runtime driver is active).
func (c ComposableFrameCaptureConfig) EffectiveEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// ComposableUDSConfig configures host-controlled Unix Domain Socket placement
// for network-isolated Web capabilities and per-slot egress proxies.
type ComposableUDSConfig struct {
	SocketRoot         string `toml:"socket_root" mapstructure:"socket_root"`
	EgressSocketRoot   string `toml:"egress_socket_root" mapstructure:"egress_socket_root"`
	EgressBridgeBinary string `toml:"egress_bridge_binary" mapstructure:"egress_bridge_binary"`
	EgressBridgePort   int    `toml:"egress_bridge_port" mapstructure:"egress_bridge_port"`
}

// EffectiveEgressBridgePort returns the container-local loopback port used by
// sandbox-egress-bridge when egress_bridge_binary is configured (default 18080).
func (c ComposableUDSConfig) EffectiveEgressBridgePort() int {
	if c.EgressBridgePort <= 0 {
		return 18080
	}
	return c.EgressBridgePort
}

// ComposableEgressGatewayConfig configures the per-slot transparent
// restricted-egress gateway backend (ADR 0056). Works identically on native
// Linux Docker and macOS Docker Desktop without host-to-container UDS mounts
// or HTTP_PROXY environment variables. Rejected fail-closed in production mode.
type ComposableEgressGatewayConfig struct {
	Enabled             bool   `toml:"enabled" mapstructure:"enabled"`
	Image               string `toml:"image" mapstructure:"image"`
	UplinkNetwork       string `toml:"uplink_network" mapstructure:"uplink_network"`
	Supernet            string `toml:"supernet" mapstructure:"supernet"`
	DrainTimeoutSeconds int    `toml:"drain_timeout_seconds" mapstructure:"drain_timeout_seconds"`
	MemoryBytes         int64  `toml:"memory_bytes" mapstructure:"memory_bytes"`
	NanoCPUs            int64  `toml:"nano_cpus" mapstructure:"nano_cpus"`
	PidsLimit           int64  `toml:"pids_limit" mapstructure:"pids_limit"`
}

// ComposableGatewayConfig configures the dedicated, origin-isolated Web IDE
// proxy listener for browser-facing composable capabilities.
type ComposableGatewayConfig struct {
	Enabled               bool   `toml:"enabled" mapstructure:"enabled"`
	Transport             string `toml:"transport" mapstructure:"transport"`
	SlotShimBinary        string `toml:"slot_shim_binary" mapstructure:"slot_shim_binary"`
	Host                  string `toml:"host" mapstructure:"host"`
	Port                  int    `toml:"port" mapstructure:"port"`
	BaseDomain            string `toml:"base_domain" mapstructure:"base_domain"`
	GrantTTLSeconds       int    `toml:"grant_ttl_seconds" mapstructure:"grant_ttl_seconds"`
	SessionTTLSeconds     int    `toml:"session_ttl_seconds" mapstructure:"session_ttl_seconds"`
	MaxRequestBodyBytes   int64  `toml:"max_request_body_bytes" mapstructure:"max_request_body_bytes"`
	MaxConnectionsPerSlot int    `toml:"max_connections_per_slot" mapstructure:"max_connections_per_slot"`
	IdleTimeoutSeconds    int    `toml:"idle_timeout_seconds" mapstructure:"idle_timeout_seconds"`
}

// EffectiveTransport returns the normalized Web Gateway slot transport backend
// (defaults to "linux_uds").
func (c ComposableGatewayConfig) EffectiveTransport() string {
	t := strings.ToLower(strings.TrimSpace(c.Transport))
	if t == "" {
		return GatewayTransportLinuxUDS
	}
	return t
}

// ComposableLiveConfig configures the dedicated Local Live Connection Authority
// listener serving same-slot PTY WebSocket (product-terminal.v1) and WebRTC
// streams compatible with SandboxViewer.fromGrant(). Strictly separate from the
// UDS Web IDE Gateway and always rejected in application.mode="production".
type ComposableLiveConfig struct {
	Enabled                bool     `toml:"enabled" mapstructure:"enabled"`
	RFBEnabled             *bool    `toml:"rfb_enabled" mapstructure:"rfb_enabled"`
	WebRTCEnabled          bool     `toml:"webrtc_enabled" mapstructure:"webrtc_enabled"`
	WebRTCMaxFPS           int      `toml:"webrtc_max_fps" mapstructure:"webrtc_max_fps"`
	Host                   string   `toml:"host" mapstructure:"host"`
	Port                   int      `toml:"port" mapstructure:"port"`
	AllowedOrigins         []string `toml:"allowed_origins" mapstructure:"allowed_origins"`
	TicketTTLSeconds       int      `toml:"ticket_ttl_seconds" mapstructure:"ticket_ttl_seconds"`
	ControlLeaseTTLSeconds int      `toml:"control_lease_ttl_seconds" mapstructure:"control_lease_ttl_seconds"`
	MaxConnectionsPerSlot  int      `toml:"max_connections_per_slot" mapstructure:"max_connections_per_slot"`
	MaxTotalConnections    int      `toml:"max_total_connections" mapstructure:"max_total_connections"`
	IdleTimeoutSeconds     int      `toml:"idle_timeout_seconds" mapstructure:"idle_timeout_seconds"`
}

// EffectiveRFBEnabled reports whether native RFB over WebSocket (product-rfb.v1)
// is enabled on the Local Live Server (defaults to true whenever live.enabled=true).
func (c ComposableLiveConfig) EffectiveRFBEnabled() bool {
	if !c.Enabled {
		return false
	}
	if c.RFBEnabled == nil {
		return true
	}
	return *c.RFBEnabled
}

// ComposableConfig configures the Local Composable workspace control plane,
// aggregate resource ceilings, external block manifests, UDS transport,
// origin-isolated Web Gateway, and Live Connection Authority.
type ComposableConfig struct {
	Enabled                       bool                                     `toml:"enabled" mapstructure:"enabled"`
	BlocksDir                     string                                   `toml:"blocks_dir" mapstructure:"blocks_dir"`
	PluginsDir                    string                                   `toml:"plugins_dir" mapstructure:"plugins_dir"`
	EnabledPlugins                []string                                 `toml:"enabled_plugins" mapstructure:"enabled_plugins"`
	DefaultWorkloadUser           string                                   `toml:"default_workload_user" mapstructure:"default_workload_user"`
	RequirePinnedImages           *bool                                    `toml:"require_pinned_images" mapstructure:"require_pinned_images"`
	MaxTotalSlots                 int                                      `toml:"max_total_slots" mapstructure:"max_total_slots"`
	MaxTotalMemoryBytes           int64                                    `toml:"max_total_memory_bytes" mapstructure:"max_total_memory_bytes"`
	MaxWorkspaceSlots             int                                      `toml:"max_workspace_slots" mapstructure:"max_workspace_slots"`
	MaxWorkspaceMemoryBytes       int64                                    `toml:"max_workspace_memory_bytes" mapstructure:"max_workspace_memory_bytes"`
	SlotIdleTTLSeconds            int                                      `toml:"slot_idle_ttl_seconds" mapstructure:"slot_idle_ttl_seconds"`
	SlotIdleProtectedCapabilities []string                                 `toml:"slot_idle_protected_capabilities" mapstructure:"slot_idle_protected_capabilities"`
	UDS                           ComposableUDSConfig                      `toml:"uds" mapstructure:"uds"`
	EgressGateway                 ComposableEgressGatewayConfig            `toml:"egress_gateway" mapstructure:"egress_gateway"`
	Gateway                       ComposableGatewayConfig                  `toml:"gateway" mapstructure:"gateway"`
	Live                          ComposableLiveConfig                     `toml:"live" mapstructure:"live"`
	FrameCapture                  ComposableFrameCaptureConfig             `toml:"frame_capture" mapstructure:"frame_capture"`
	Recording                     ComposableRecordingConfig                `toml:"recording" mapstructure:"recording"`
	Quota                         ComposableQuotaConfig                    `toml:"quota" mapstructure:"quota"`
	Metering                      ComposableMeteringConfig                 `toml:"metering" mapstructure:"metering"`
	Hibernation                   ComposableHibernationConfig              `toml:"hibernation" mapstructure:"hibernation"`
	Erasure                       ComposableErasureConfig                  `toml:"erasure" mapstructure:"erasure"`
	NetworkPolicies               map[string]ComposableNetworkPolicyConfig `toml:"network_policies" mapstructure:"network_policies"`
}

// EffectiveSlotIdleProtectedCapabilities returns the capability IDs exempt from
// idle slot reclamation (defaults to ["coding", "full"] so the lightweight base
// stays hot while heavy plug-in slots reclaim RAM when idle).
func (c ComposableConfig) EffectiveSlotIdleProtectedCapabilities() []string {
	if len(c.SlotIdleProtectedCapabilities) == 0 {
		return []string{"coding", "full"}
	}
	out := make([]string, len(c.SlotIdleProtectedCapabilities))
	copy(out, c.SlotIdleProtectedCapabilities)
	return out
}

// EffectiveRequirePinnedImages returns whether sha256 image digest pinning is
// required for enabled capabilities (defaults to false in local dev, can be
// set true explicitly).
func (c ComposableConfig) EffectiveRequirePinnedImages() bool {
	if c.RequirePinnedImages == nil {
		return false
	}
	return *c.RequirePinnedImages
}

// Composable is the committed Composable runtime configuration.
var Composable = defaultComposableConfig()

func defaultComposableConfig() *ComposableConfig {
	return &ComposableConfig{
		Enabled:                 false,
		DefaultWorkloadUser:     defaultComposableWorkloadUser,
		MaxTotalSlots:           defaultComposableMaxTotalSlots,
		MaxTotalMemoryBytes:     defaultComposableMaxTotalMemoryBytes,
		MaxWorkspaceSlots:       defaultComposableMaxWorkspaceSlots,
		MaxWorkspaceMemoryBytes: defaultComposableMaxWorkspaceMemoryBytes,
		EgressGateway: ComposableEgressGatewayConfig{
			Enabled:             false,
			Supernet:            "10.200.0.0/16",
			DrainTimeoutSeconds: 3,
			MemoryBytes:         64 << 20,
			NanoCPUs:            500_000_000,
			PidsLimit:           128,
		},
		Gateway: ComposableGatewayConfig{
			Enabled:               false,
			Transport:             GatewayTransportLinuxUDS,
			Host:                  defaultComposableGatewayHost,
			Port:                  defaultComposableGatewayPort,
			BaseDomain:            defaultComposableGatewayBaseDomain,
			GrantTTLSeconds:       defaultComposableGatewayGrantTTLSeconds,
			SessionTTLSeconds:     defaultComposableGatewaySessionTTLSeconds,
			MaxRequestBodyBytes:   defaultComposableGatewayMaxRequestBody,
			MaxConnectionsPerSlot: defaultComposableGatewayMaxConnsPerSlot,
			IdleTimeoutSeconds:    defaultComposableGatewayIdleTimeoutSeconds,
		},
		Live: ComposableLiveConfig{
			Enabled:                false,
			Host:                   defaultComposableLiveHost,
			Port:                   defaultComposableLivePort,
			TicketTTLSeconds:       defaultComposableLiveTicketTTLSeconds,
			ControlLeaseTTLSeconds: defaultComposableLiveControlLeaseTTLSeconds,
			MaxConnectionsPerSlot:  defaultComposableLiveMaxConnsPerSlot,
			MaxTotalConnections:    defaultComposableLiveMaxTotalConns,
			IdleTimeoutSeconds:     defaultComposableLiveIdleTimeoutSeconds,
		},
		FrameCapture: ComposableFrameCaptureConfig{
			MaxFPSPerSlot:          defaultFrameCaptureMaxFPSPerSlot,
			MaxConcurrentPerTenant: defaultFrameCaptureMaxConcurrentPerTenant,
			MaxConcurrentGlobal:    defaultFrameCaptureMaxConcurrentGlobal,
			DefaultMaxWidth:        defaultFrameCaptureDefaultMaxWidth,
			MaxFrameBytes:          defaultFrameCaptureMaxBytes,
			TimeoutSeconds:         defaultFrameCaptureTimeoutSeconds,
		},
		Recording: ComposableRecordingConfig{
			Enabled:                 false,
			DefaultWidth:            defaultRecordingDefaultWidth,
			DefaultHeight:           defaultRecordingDefaultHeight,
			MaxWidth:                defaultRecordingMaxWidth,
			MaxHeight:               defaultRecordingMaxHeight,
			DefaultFPS:              defaultRecordingDefaultFPS,
			MaxFPS:                  defaultRecordingMaxFPS,
			DefaultBitrateKbps:      defaultRecordingDefaultBitrateKbps,
			MaxBitrateKbps:          defaultRecordingMaxBitrateKbps,
			KeyframeIntervalSeconds: defaultRecordingKeyframeIntervalSec,
			EncoderThreads:          defaultRecordingEncoderThreads,
			MaxDurationSeconds:      defaultRecordingMaxDurationSeconds,
			MaxBytes:                defaultRecordingMaxBytes,
			MaxConcurrentPerSlot:    defaultRecordingMaxConcurrentPerSlot,
			MaxConcurrentPerTenant:  defaultRecordingMaxConcurrentPerTenant,
			MaxConcurrentGlobal:     defaultRecordingMaxConcurrentGlobal,
			RetentionSeconds:        defaultRecordingRetentionSeconds,
			MaxTenantDiskBytes:      defaultRecordingMaxTenantDiskBytes,
			MaxGlobalDiskBytes:      defaultRecordingMaxGlobalDiskBytes,
		},
		Quota:       defaultComposableQuotaConfig(),
		Metering:    defaultComposableMeteringConfig(),
		Hibernation: defaultComposableHibernationConfig(),
		Erasure:     defaultComposableErasureConfig(),
	}
}

// Validate checks bounds and fail-closed invariants on ComposableConfig.
func (c ComposableConfig) Validate() error {
	if fps := c.Live.WebRTCMaxFPS; fps != 0 && (fps < 5 || fps > 30) {
		return errors.New("composable.live.webrtc_max_fps must be 0 (default) or between 5 and 30")
	}
	if !c.Enabled {
		if c.Gateway.Enabled {
			return errors.New("composable.gateway.enabled requires composable.enabled=true")
		}
		if c.EgressGateway.Enabled {
			return errors.New("composable.egress_gateway.enabled requires composable.enabled=true")
		}
		if c.Live.Enabled || c.Live.WebRTCEnabled {
			return errors.New("composable.live.enabled requires composable.enabled=true")
		}
		if c.Recording.Enabled {
			return errors.New("composable.recording.enabled requires composable.enabled=true")
		}
		if c.Quota.Enabled {
			return errors.New("composable.quota.enabled requires composable.enabled=true")
		}
		if c.Metering.Enabled {
			return errors.New("composable.metering.enabled requires composable.enabled=true")
		}
		if c.Hibernation.Enabled {
			return errors.New("composable.hibernation.enabled requires composable.enabled=true")
		}
		if c.Erasure.Enabled {
			return errors.New("composable.erasure.enabled requires composable.enabled=true")
		}
		if err := c.Quota.Validate(); err != nil {
			return err
		}
		if err := c.Metering.Validate(); err != nil {
			return err
		}
		if err := c.Hibernation.Validate(); err != nil {
			return err
		}
		if err := c.Erasure.Validate(); err != nil {
			return err
		}
		if len(c.NetworkPolicies) > 0 {
			return errors.New("composable.network_policies requires composable.enabled=true")
		}
		return nil
	}
	if !validProviderNumericUser(c.DefaultWorkloadUser) {
		return fmt.Errorf("composable.default_workload_user must be numeric non-root uid:gid, got %q", c.DefaultWorkloadUser)
	}
	if c.BlocksDir != "" {
		if !filepath.IsAbs(c.BlocksDir) || filepath.Clean(c.BlocksDir) != c.BlocksDir || c.BlocksDir == "/" {
			return errors.New("composable.blocks_dir must be a clean non-root absolute path")
		}
	}
	if c.PluginsDir != "" {
		if !filepath.IsAbs(c.PluginsDir) || filepath.Clean(c.PluginsDir) != c.PluginsDir || c.PluginsDir == "/" {
			return errors.New("composable.plugins_dir must be a clean non-root absolute path")
		}
		if c.BlocksDir != "" && c.PluginsDir == c.BlocksDir {
			return errors.New("composable.plugins_dir must not equal composable.blocks_dir")
		}
	}
	if len(c.EnabledPlugins) > MaxCapabilityEntries {
		return fmt.Errorf("composable.enabled_plugins exceeds maximum %d entries", MaxCapabilityEntries)
	}
	seenEnabledPlugins := make(map[string]struct{}, len(c.EnabledPlugins))
	for _, capID := range c.EnabledPlugins {
		if !IsValidCapabilityID(capID) {
			return fmt.Errorf("composable.enabled_plugins contains invalid capability %q", capID)
		}
		if _, dup := seenEnabledPlugins[capID]; dup {
			return fmt.Errorf("composable.enabled_plugins contains duplicate capability %q", capID)
		}
		seenEnabledPlugins[capID] = struct{}{}
	}
	if c.MaxTotalSlots < 1 || c.MaxTotalSlots > hardMaxComposableTotalSlots {
		return fmt.Errorf("composable.max_total_slots must be between 1 and %d", hardMaxComposableTotalSlots)
	}
	if c.MaxTotalMemoryBytes <= 0 || c.MaxTotalMemoryBytes > hardMaxComposableTotalMemoryBytes {
		return errors.New("composable.max_total_memory_bytes must be positive and bounded")
	}
	if c.MaxWorkspaceSlots < 1 || c.MaxWorkspaceSlots > hardMaxComposableWorkspaceSlots || c.MaxWorkspaceSlots > c.MaxTotalSlots {
		return errors.New("composable.max_workspace_slots must be positive, bounded, and <= max_total_slots")
	}
	if c.MaxWorkspaceMemoryBytes <= 0 || c.MaxWorkspaceMemoryBytes > c.MaxTotalMemoryBytes {
		return errors.New("composable.max_workspace_memory_bytes must be positive and <= max_total_memory_bytes")
	}
	if c.SlotIdleTTLSeconds < 0 || (c.SlotIdleTTLSeconds > 0 && c.SlotIdleTTLSeconds < 30) || c.SlotIdleTTLSeconds > 86400 {
		return errors.New("composable.slot_idle_ttl_seconds must be 0 (disabled) or between 30 and 86400")
	}
	for _, capID := range c.SlotIdleProtectedCapabilities {
		if !IsValidCapabilityID(capID) {
			return fmt.Errorf("composable.slot_idle_protected_capabilities contains invalid capability %q", capID)
		}
	}
	if c.UDS.SocketRoot != "" {
		if !filepath.IsAbs(c.UDS.SocketRoot) || filepath.Clean(c.UDS.SocketRoot) != c.UDS.SocketRoot || c.UDS.SocketRoot == "/" {
			return errors.New("composable.uds.socket_root must be a clean non-root absolute path")
		}
		if len(c.UDS.SocketRoot) > 64 {
			return errors.New("composable.uds.socket_root must be <= 64 bytes so per-slot UDS paths fit within Linux SUN_LEN")
		}
	}
	if c.UDS.EgressSocketRoot != "" {
		if !filepath.IsAbs(c.UDS.EgressSocketRoot) || filepath.Clean(c.UDS.EgressSocketRoot) != c.UDS.EgressSocketRoot || c.UDS.EgressSocketRoot == "/" {
			return errors.New("composable.uds.egress_socket_root must be a clean non-root absolute path")
		}
		if len(c.UDS.EgressSocketRoot) > 64 {
			return errors.New("composable.uds.egress_socket_root must be <= 64 bytes so per-slot egress UDS paths fit within Linux SUN_LEN")
		}
		if c.UDS.SocketRoot != "" && c.UDS.EgressSocketRoot == c.UDS.SocketRoot {
			return errors.New("composable.uds.egress_socket_root must not equal composable.uds.socket_root")
		}
	}
	if c.UDS.EgressBridgeBinary != "" {
		if c.UDS.EgressSocketRoot == "" {
			return errors.New("composable.uds.egress_bridge_binary requires composable.uds.egress_socket_root")
		}
		if !filepath.IsAbs(c.UDS.EgressBridgeBinary) || filepath.Clean(c.UDS.EgressBridgeBinary) != c.UDS.EgressBridgeBinary || c.UDS.EgressBridgeBinary == "/" {
			return errors.New("composable.uds.egress_bridge_binary must be a clean non-root absolute path")
		}
	}
	if c.UDS.EgressBridgePort != 0 {
		if c.UDS.EgressBridgeBinary == "" {
			return errors.New("composable.uds.egress_bridge_port requires composable.uds.egress_bridge_binary")
		}
		if c.UDS.EgressBridgePort < 1024 || c.UDS.EgressBridgePort > 65535 {
			return errors.New("composable.uds.egress_bridge_port must be between 1024 and 65535")
		}
	}
	if c.EgressGateway.Enabled {
		if c.UDS.EgressSocketRoot != "" {
			return errors.New("composable.egress_gateway.enabled cannot be combined with composable.uds.egress_socket_root; choose one explicit egress transport")
		}
		if strings.TrimSpace(c.EgressGateway.Image) == "" {
			return errors.New("composable.egress_gateway.image is required when egress_gateway.enabled=true")
		}
		uplink := strings.TrimSpace(c.EgressGateway.UplinkNetwork)
		if uplink == "" || uplink == "bridge" || uplink == "host" || uplink == "none" {
			return fmt.Errorf("composable.egress_gateway.uplink_network must name a dedicated operator-owned Docker network (got %q)", c.EgressGateway.UplinkNetwork)
		}
		supernet := strings.TrimSpace(c.EgressGateway.Supernet)
		if supernet == "" {
			supernet = "10.200.0.0/16"
		}
		if _, cidr, err := net.ParseCIDR(supernet); err != nil || cidr.IP.To4() == nil {
			return fmt.Errorf("composable.egress_gateway.supernet %q must be a valid IPv4 CIDR", supernet)
		} else {
			ones, _ := cidr.Mask.Size()
			if ones < 8 || ones > 24 || !cidr.IP.IsPrivate() {
				return fmt.Errorf("composable.egress_gateway.supernet %q must be an RFC1918 CIDR between /8 and /24", supernet)
			}
		}
		if c.EgressGateway.DrainTimeoutSeconds < 1 || c.EgressGateway.DrainTimeoutSeconds > 15 {
			return errors.New("composable.egress_gateway.drain_timeout_seconds must be between 1 and 15")
		}
		if c.EgressGateway.MemoryBytes < (16<<20) || c.EgressGateway.MemoryBytes > (512<<20) {
			return errors.New("composable.egress_gateway.memory_bytes must be between 16 MiB and 512 MiB")
		}
		if c.EgressGateway.NanoCPUs < 100_000_000 || c.EgressGateway.NanoCPUs > 2_000_000_000 {
			return errors.New("composable.egress_gateway.nano_cpus must be between 0.1 and 2.0 vCPU")
		}
		if c.EgressGateway.PidsLimit < 32 || c.EgressGateway.PidsLimit > 512 {
			return errors.New("composable.egress_gateway.pids_limit must be between 32 and 512")
		}
	}
	if len(c.NetworkPolicies) > maxComposableNetworkPolicies {
		return fmt.Errorf("composable.network_policies exceeds maximum %d entries", maxComposableNetworkPolicies)
	}
	policyTransport := egresscore.TransportUDSProxy
	if c.EgressGateway.Enabled {
		policyTransport = egresscore.TransportRestrictedGateway
	}
	for ref, pol := range c.NetworkPolicies {
		if _, err := CompileComposableNetworkPolicy(ref, pol, policyTransport); err != nil {
			return fmt.Errorf("composable.network_policies.%s: %w", ref, err)
		}
	}
	if strings.TrimSpace(c.Gateway.Transport) != "" {
		switch c.Gateway.EffectiveTransport() {
		case GatewayTransportLinuxUDS, GatewayTransportDockerExecMux:
		default:
			return fmt.Errorf("composable.gateway.transport must be %q or %q, got %q", GatewayTransportLinuxUDS, GatewayTransportDockerExecMux, c.Gateway.Transport)
		}
	}
	if c.Gateway.SlotShimBinary != "" {
		if !filepath.IsAbs(c.Gateway.SlotShimBinary) || filepath.Clean(c.Gateway.SlotShimBinary) != c.Gateway.SlotShimBinary || c.Gateway.SlotShimBinary == "/" {
			return errors.New("composable.gateway.slot_shim_binary must be a clean non-root absolute path")
		}
	}
	if c.Gateway.Enabled {
		switch c.Gateway.EffectiveTransport() {
		case GatewayTransportLinuxUDS:
		case GatewayTransportDockerExecMux:
			if strings.TrimSpace(c.Gateway.SlotShimBinary) == "" {
				return errors.New("composable.gateway.slot_shim_binary is required when composable.gateway.transport=\"docker_exec_mux\"")
			}
		default:
			return fmt.Errorf("composable.gateway.transport must be %q or %q, got %q", GatewayTransportLinuxUDS, GatewayTransportDockerExecMux, c.Gateway.Transport)
		}
		if strings.TrimSpace(c.Gateway.Host) == "" {
			return errors.New("composable.gateway.host is required when gateway is enabled")
		}
		ip := net.ParseIP(c.Gateway.Host)
		if !strings.EqualFold(c.Gateway.Host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("composable.gateway.host must be a loopback address in Phase 1, got %q", c.Gateway.Host)
		}
		if c.Gateway.Port < 1 || c.Gateway.Port > 65535 {
			return errors.New("composable.gateway.port must be between 1 and 65535")
		}
		domain := strings.ToLower(strings.TrimSpace(c.Gateway.BaseDomain))
		if domain == "" || strings.ContainsAny(domain, "/:\\\x00 \t\r\n") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
			return fmt.Errorf("composable.gateway.base_domain %q is invalid", c.Gateway.BaseDomain)
		}
		// P1-12: Phase 1 restricts gateway base_domain to RFC 6761 loopback domains
		// ("localhost" or "*.localhost") to prevent accidental public/shared-domain exposure.
		if domain != "localhost" && !strings.HasSuffix(domain, ".localhost") {
			return fmt.Errorf("composable.gateway.base_domain must be \"localhost\" or \"*.localhost\" in Phase 1, got %q", c.Gateway.BaseDomain)
		}
		if c.Gateway.GrantTTLSeconds < 10 || c.Gateway.GrantTTLSeconds > hardMaxComposableGrantTTLSeconds {
			return fmt.Errorf("composable.gateway.grant_ttl_seconds must be between 10 and %d", hardMaxComposableGrantTTLSeconds)
		}
		if c.Gateway.SessionTTLSeconds < 60 || c.Gateway.SessionTTLSeconds > hardMaxComposableSessionTTLSeconds {
			return fmt.Errorf("composable.gateway.session_ttl_seconds must be between 60 and %d", hardMaxComposableSessionTTLSeconds)
		}
		if c.Gateway.MaxRequestBodyBytes <= 0 || c.Gateway.MaxRequestBodyBytes > hardMaxComposableRequestBodyBytes {
			return errors.New("composable.gateway.max_request_body_bytes must be positive and bounded")
		}
		if c.Gateway.MaxConnectionsPerSlot < 1 || c.Gateway.MaxConnectionsPerSlot > hardMaxComposableConnsPerSlot {
			return fmt.Errorf("composable.gateway.max_connections_per_slot must be between 1 and %d", hardMaxComposableConnsPerSlot)
		}
		if c.Gateway.IdleTimeoutSeconds < 10 || c.Gateway.IdleTimeoutSeconds > 3600 {
			return errors.New("composable.gateway.idle_timeout_seconds must be between 10 and 3600")
		}
	}
	if !c.Live.Enabled && c.Live.WebRTCEnabled {
		return errors.New("composable.live.webrtc_enabled requires composable.live.enabled=true")
	}
	if c.Live.Enabled {
		if strings.TrimSpace(c.Live.Host) == "" {
			return errors.New("composable.live.host is required when live is enabled")
		}
		ip := net.ParseIP(c.Live.Host)
		if !strings.EqualFold(c.Live.Host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("composable.live.host must be a loopback address, got %q", c.Live.Host)
		}
		if c.Live.Port < 1 || c.Live.Port > 65535 {
			return errors.New("composable.live.port must be between 1 and 65535")
		}
		if c.Gateway.Enabled && c.Live.Port == c.Gateway.Port {
			return errors.New("composable.live.port must differ from composable.gateway.port")
		}
		if len(c.Live.AllowedOrigins) > 32 {
			return errors.New("composable.live.allowed_origins exceeds maximum 32 entries")
		}
		for _, origin := range c.Live.AllowedOrigins {
			if err := validateLiveAllowedOrigin(origin); err != nil {
				return fmt.Errorf("composable.live.allowed_origins: %w", err)
			}
		}
		if c.Live.TicketTTLSeconds < 10 || c.Live.TicketTTLSeconds > hardMaxComposableGrantTTLSeconds {
			return fmt.Errorf("composable.live.ticket_ttl_seconds must be between 10 and %d", hardMaxComposableGrantTTLSeconds)
		}
		if c.Live.ControlLeaseTTLSeconds < 5 || c.Live.ControlLeaseTTLSeconds > hardMaxComposableLiveControlLeaseTTLSec {
			return fmt.Errorf("composable.live.control_lease_ttl_seconds must be between 5 and %d", hardMaxComposableLiveControlLeaseTTLSec)
		}
		if c.Live.MaxConnectionsPerSlot < 1 || c.Live.MaxConnectionsPerSlot > hardMaxComposableLiveConnsPerSlot {
			return fmt.Errorf("composable.live.max_connections_per_slot must be between 1 and %d", hardMaxComposableLiveConnsPerSlot)
		}
		if c.Live.MaxTotalConnections < c.Live.MaxConnectionsPerSlot || c.Live.MaxTotalConnections > hardMaxComposableLiveTotalConns {
			return fmt.Errorf("composable.live.max_total_connections must be between max_connections_per_slot and %d", hardMaxComposableLiveTotalConns)
		}
		if c.Live.IdleTimeoutSeconds < 10 || c.Live.IdleTimeoutSeconds > 3600 {
			return errors.New("composable.live.idle_timeout_seconds must be between 10 and 3600")
		}
	}
	if c.FrameCapture.MaxFPSPerSlot < 1 || c.FrameCapture.MaxFPSPerSlot > hardMaxFrameCaptureFPSPerSlot {
		return fmt.Errorf("composable.frame_capture.max_fps_per_slot must be between 1 and %d", hardMaxFrameCaptureFPSPerSlot)
	}
	if c.FrameCapture.MaxConcurrentPerTenant < 1 || c.FrameCapture.MaxConcurrentPerTenant > hardMaxFrameCaptureConcurrentPerTenant {
		return fmt.Errorf("composable.frame_capture.max_concurrent_per_tenant must be between 1 and %d", hardMaxFrameCaptureConcurrentPerTenant)
	}
	if c.FrameCapture.MaxConcurrentGlobal < 1 || c.FrameCapture.MaxConcurrentGlobal > hardMaxFrameCaptureConcurrentGlobal || c.FrameCapture.MaxConcurrentPerTenant > c.FrameCapture.MaxConcurrentGlobal {
		return fmt.Errorf("composable.frame_capture.max_concurrent_global must be between max_concurrent_per_tenant and %d", hardMaxFrameCaptureConcurrentGlobal)
	}
	if c.FrameCapture.DefaultMaxWidth < minFrameCaptureWidth || c.FrameCapture.DefaultMaxWidth > hardMaxFrameCaptureWidth {
		return fmt.Errorf("composable.frame_capture.default_max_width must be between %d and %d", minFrameCaptureWidth, hardMaxFrameCaptureWidth)
	}
	if c.FrameCapture.MaxFrameBytes < minFrameCaptureBytes || c.FrameCapture.MaxFrameBytes > hardMaxFrameCaptureBytes {
		return fmt.Errorf("composable.frame_capture.max_frame_bytes must be between %d and %d", minFrameCaptureBytes, hardMaxFrameCaptureBytes)
	}
	if c.FrameCapture.TimeoutSeconds < 1 || c.FrameCapture.TimeoutSeconds > hardMaxFrameCaptureTimeoutSeconds {
		return fmt.Errorf("composable.frame_capture.timeout_seconds must be between 1 and %d", hardMaxFrameCaptureTimeoutSeconds)
	}
	if err := c.Recording.Validate(); err != nil {
		return err
	}
	if err := c.Quota.Validate(); err != nil {
		return err
	}
	if err := c.Metering.Validate(); err != nil {
		return err
	}
	if err := c.Hibernation.Validate(); err != nil {
		return err
	}
	if err := c.Erasure.Validate(); err != nil {
		return err
	}
	return nil
}

// Validate checks bounds and fail-closed invariants on ComposableRecordingConfig.
func (r ComposableRecordingConfig) Validate() error {
	if r.StorageDir != "" {
		if !filepath.IsAbs(r.StorageDir) || filepath.Clean(r.StorageDir) != r.StorageDir || r.StorageDir == "/" {
			return errors.New("composable.recording.storage_dir must be a clean non-root absolute path")
		}
	}
	if !r.Enabled {
		return nil
	}
	if r.DefaultWidth < minRecordingWidth || r.DefaultWidth > hardMaxRecordingWidth || r.DefaultWidth%2 != 0 {
		return fmt.Errorf("composable.recording.default_width must be an even integer between %d and %d", minRecordingWidth, hardMaxRecordingWidth)
	}
	if r.DefaultHeight < minRecordingHeight || r.DefaultHeight > hardMaxRecordingHeight || r.DefaultHeight%2 != 0 {
		return fmt.Errorf("composable.recording.default_height must be an even integer between %d and %d", minRecordingHeight, hardMaxRecordingHeight)
	}
	if r.MaxWidth < r.DefaultWidth || r.MaxWidth > hardMaxRecordingWidth || r.MaxWidth%2 != 0 {
		return fmt.Errorf("composable.recording.max_width must be an even integer between default_width and %d", hardMaxRecordingWidth)
	}
	if r.MaxHeight < r.DefaultHeight || r.MaxHeight > hardMaxRecordingHeight || r.MaxHeight%2 != 0 {
		return fmt.Errorf("composable.recording.max_height must be an even integer between default_height and %d", hardMaxRecordingHeight)
	}
	if r.DefaultFPS < minRecordingFPS || r.DefaultFPS > hardMaxRecordingFPS {
		return fmt.Errorf("composable.recording.default_fps must be between %d and %d", minRecordingFPS, hardMaxRecordingFPS)
	}
	if r.MaxFPS < r.DefaultFPS || r.MaxFPS > hardMaxRecordingFPS {
		return fmt.Errorf("composable.recording.max_fps must be between default_fps and %d", hardMaxRecordingFPS)
	}
	if r.DefaultBitrateKbps < minRecordingBitrateKbps || r.DefaultBitrateKbps > hardMaxRecordingBitrateKbps {
		return fmt.Errorf("composable.recording.default_bitrate_kbps must be between %d and %d", minRecordingBitrateKbps, hardMaxRecordingBitrateKbps)
	}
	if r.MaxBitrateKbps < r.DefaultBitrateKbps || r.MaxBitrateKbps > hardMaxRecordingBitrateKbps {
		return fmt.Errorf("composable.recording.max_bitrate_kbps must be between default_bitrate_kbps and %d", hardMaxRecordingBitrateKbps)
	}
	if r.KeyframeIntervalSeconds < minRecordingKeyframeIntervalSec || r.KeyframeIntervalSeconds > hardMaxRecordingKeyframeSec {
		return fmt.Errorf("composable.recording.keyframe_interval_seconds must be between %d and %d", minRecordingKeyframeIntervalSec, hardMaxRecordingKeyframeSec)
	}
	if r.EncoderThreads < minRecordingEncoderThreads || r.EncoderThreads > hardMaxRecordingEncoderThreads {
		return fmt.Errorf("composable.recording.encoder_threads must be between %d and %d", minRecordingEncoderThreads, hardMaxRecordingEncoderThreads)
	}
	if r.MaxDurationSeconds < minRecordingDurationSeconds || r.MaxDurationSeconds > hardMaxRecordingDurationSeconds {
		return fmt.Errorf("composable.recording.max_duration_seconds must be between %d and %d", minRecordingDurationSeconds, hardMaxRecordingDurationSeconds)
	}
	if r.MaxBytes < minRecordingBytes || r.MaxBytes > hardMaxRecordingBytes {
		return fmt.Errorf("composable.recording.max_bytes must be between %d and %d", minRecordingBytes, hardMaxRecordingBytes)
	}
	if r.MaxConcurrentPerSlot < 1 || r.MaxConcurrentPerSlot > hardMaxRecordingPerSlot {
		return fmt.Errorf("composable.recording.max_concurrent_per_slot must be between 1 and %d", hardMaxRecordingPerSlot)
	}
	if r.MaxConcurrentPerTenant < 1 || r.MaxConcurrentPerTenant > hardMaxRecordingPerTenant {
		return fmt.Errorf("composable.recording.max_concurrent_per_tenant must be between 1 and %d", hardMaxRecordingPerTenant)
	}
	if r.MaxConcurrentGlobal < r.MaxConcurrentPerTenant || r.MaxConcurrentGlobal > hardMaxRecordingGlobal {
		return fmt.Errorf("composable.recording.max_concurrent_global must be between max_concurrent_per_tenant and %d", hardMaxRecordingGlobal)
	}
	if r.RetentionSeconds < minRecordingRetentionSeconds || r.RetentionSeconds > hardMaxRecordingRetentionSec {
		return fmt.Errorf("composable.recording.retention_seconds must be between %d and %d", minRecordingRetentionSeconds, hardMaxRecordingRetentionSec)
	}
	if r.MaxTenantDiskBytes < r.MaxBytes || r.MaxTenantDiskBytes > hardMaxRecordingTenantDiskBytes {
		return fmt.Errorf("composable.recording.max_tenant_disk_bytes must be between max_bytes and %d", hardMaxRecordingTenantDiskBytes)
	}
	if r.MaxGlobalDiskBytes < r.MaxTenantDiskBytes || r.MaxGlobalDiskBytes > hardMaxRecordingGlobalDiskBytes {
		return fmt.Errorf("composable.recording.max_global_disk_bytes must be between max_tenant_disk_bytes and %d", hardMaxRecordingGlobalDiskBytes)
	}
	return nil
}

var (
	allowedComposableKeys = map[string]struct{}{
		"enabled":                          {},
		"blocks_dir":                       {},
		"plugins_dir":                      {},
		"enabled_plugins":                  {},
		"default_workload_user":            {},
		"require_pinned_images":            {},
		"max_total_slots":                  {},
		"max_total_memory_bytes":           {},
		"max_workspace_slots":              {},
		"max_workspace_memory_bytes":       {},
		"slot_idle_ttl_seconds":            {},
		"slot_idle_protected_capabilities": {},
		"uds":                              {},
		"egress_gateway":                   {},
		"gateway":                          {},
		"live":                             {},
		"frame_capture":                    {},
		"recording":                        {},
		"quota":                            {},
		"metering":                         {},
		"hibernation":                      {},
		"erasure":                          {},
		"network_policies":                 {},
	}
	allowedComposableUDSKeys = map[string]struct{}{
		"socket_root":          {},
		"egress_socket_root":   {},
		"egress_bridge_binary": {},
		"egress_bridge_port":   {},
	}
	allowedComposableEgressGatewayKeys = map[string]struct{}{
		"enabled":               {},
		"image":                 {},
		"uplink_network":        {},
		"supernet":              {},
		"drain_timeout_seconds": {},
		"memory_bytes":          {},
		"nano_cpus":             {},
		"pids_limit":            {},
	}
	allowedComposableNetworkPolicyKeys = map[string]struct{}{
		"mode":                            {},
		"allowed_hosts":                   {},
		"denied_hosts":                    {},
		"allowed_ports":                   {},
		"allow_redirects":                 {},
		"max_response_bytes":              {},
		"timeout_seconds":                 {},
		"idle_timeout_seconds":            {},
		"max_tunnel_duration_seconds":     {},
		"upstream_proxy":                  {},
		"upstream_proxy_credentials_file": {},
		"upstream_proxy_ca_file":          {},
		"upstream_resolve_dns":            {},
		"max_tunnels_per_slot":            {},
		"max_tunnel_bytes_total":          {},
		"max_slot_bytes_total":            {},
		"max_tunnel_bytes_per_second":     {},
		"max_dns_qps":                     {},
		"max_connect_qps":                 {},
	}
	allowedComposableGatewayKeys = map[string]struct{}{
		"enabled":                  {},
		"transport":                {},
		"slot_shim_binary":         {},
		"host":                     {},
		"port":                     {},
		"base_domain":              {},
		"grant_ttl_seconds":        {},
		"session_ttl_seconds":      {},
		"max_request_body_bytes":   {},
		"max_connections_per_slot": {},
		"idle_timeout_seconds":     {},
	}
	allowedComposableLiveKeys = map[string]struct{}{
		"enabled":                   {},
		"rfb_enabled":               {},
		"webrtc_enabled":            {},
		"webrtc_max_fps":            {},
		"host":                      {},
		"port":                      {},
		"allowed_origins":           {},
		"ticket_ttl_seconds":        {},
		"control_lease_ttl_seconds": {},
		"max_connections_per_slot":  {},
		"max_total_connections":     {},
		"idle_timeout_seconds":      {},
	}
	allowedComposableFrameCaptureKeys = map[string]struct{}{
		"enabled":                   {},
		"max_fps_per_slot":          {},
		"max_concurrent_per_tenant": {},
		"max_concurrent_global":     {},
		"default_max_width":         {},
		"max_frame_bytes":           {},
		"timeout_seconds":           {},
	}
	allowedComposableRecordingKeys = map[string]struct{}{
		"enabled":                   {},
		"storage_dir":               {},
		"default_width":             {},
		"default_height":            {},
		"max_width":                 {},
		"max_height":                {},
		"default_fps":               {},
		"max_fps":                   {},
		"default_bitrate_kbps":      {},
		"max_bitrate_kbps":          {},
		"keyframe_interval_seconds": {},
		"encoder_threads":           {},
		"max_duration_seconds":      {},
		"max_bytes":                 {},
		"max_concurrent_per_slot":   {},
		"max_concurrent_per_tenant": {},
		"max_concurrent_global":     {},
		"retention_seconds":         {},
		"max_tenant_disk_bytes":     {},
		"max_global_disk_bytes":     {},
	}
)

// ParseComposableEnabledPluginsTOML strictly parses composable.enabled_plugins
// from rawTOML bytes (verifying strict [composable] section syntax and
// disallowing production mode) so hot reload can safely refresh operator-approved
// plugin enablement from config.toml without altering immutable startup policy.
func ParseComposableEnabledPluginsTOML(rawTOML []byte) ([]string, error) {
	if len(rawTOML) == 0 {
		return nil, nil
	}
	if err := validateStrictComposableTOML(rawTOML); err != nil {
		return nil, err
	}
	var top map[string]any
	if err := toml.Unmarshal(rawTOML, &top); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", "composable", err)
	}
	if rawApp, ok := top["application"].(map[string]any); ok {
		if modeStr, ok := rawApp["mode"].(string); ok && strings.EqualFold(strings.TrimSpace(modeStr), string(ApplicationProductionMode)) {
			return nil, errors.New("production mode rejects Local Composable / plugin reload")
		}
	}
	rawComp, ok := top["composable"].(map[string]any)
	if !ok {
		return nil, nil
	}
	rawList, exists := rawComp["enabled_plugins"]
	if !exists || rawList == nil {
		return nil, nil
	}
	items, ok := rawList.([]any)
	if !ok {
		return nil, errors.New(`parse config "composable": enabled_plugins must be an array of strings`)
	}
	if len(items) > MaxCapabilityEntries {
		return nil, fmt.Errorf("composable.enabled_plugins exceeds maximum %d entries", MaxCapabilityEntries)
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok || !IsValidCapabilityID(s) {
			return nil, fmt.Errorf("composable.enabled_plugins[%d] contains invalid capability %v", i, item)
		}
		if _, dup := seen[s]; dup {
			return nil, fmt.Errorf("composable.enabled_plugins contains duplicate capability %q", s)
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}

func validateLiveAllowedOrigin(origin string) error {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" || trimmed != origin || len(origin) > 255 || strings.Contains(origin, "*") {
		return fmt.Errorf("invalid origin %q", origin)
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("invalid origin %q", origin)
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(parsed.Hostname())
		ip := net.ParseIP(host)
		if host != "localhost" && !strings.HasSuffix(host, ".localhost") && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("cleartext http origin %q must target a loopback host", origin)
		}
		return nil
	default:
		return fmt.Errorf("origin %q must use http or https scheme", origin)
	}
}

func validateStrictComposableTOML(rawTOML []byte) error {
	var top map[string]any
	if err := toml.Unmarshal(rawTOML, &top); err != nil {
		return fmt.Errorf("parse config %q: %w", "composable", err)
	}
	var rawSection any
	found := false
	for k, v := range top {
		if strings.EqualFold(k, "composable") {
			if k != "composable" {
				return fmt.Errorf("parse config %q: section key %q must be lowercase \"composable\"", "composable", k)
			}
			rawSection = v
			found = true
		}
	}
	if !found {
		return nil
	}
	sectionMap, ok := rawSection.(map[string]any)
	if !ok {
		return errors.New(`parse config "composable": section must be a TOML table`)
	}
	if err := validateExactTOMLKeys("composable", sectionMap, allowedComposableKeys); err != nil {
		return err
	}
	if rawUDS, ok := sectionMap["uds"]; ok {
		udsMap, ok := rawUDS.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.uds": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.uds", udsMap, allowedComposableUDSKeys); err != nil {
			return err
		}
	}
	if rawEGW, ok := sectionMap["egress_gateway"]; ok {
		egwMap, ok := rawEGW.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.egress_gateway": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.egress_gateway", egwMap, allowedComposableEgressGatewayKeys); err != nil {
			return err
		}
	}
	if rawGW, ok := sectionMap["gateway"]; ok {
		gwMap, ok := rawGW.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.gateway": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.gateway", gwMap, allowedComposableGatewayKeys); err != nil {
			return err
		}
	}
	if rawLive, ok := sectionMap["live"]; ok {
		liveMap, ok := rawLive.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.live": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.live", liveMap, allowedComposableLiveKeys); err != nil {
			return err
		}
	}
	if rawFC, ok := sectionMap["frame_capture"]; ok {
		fcMap, ok := rawFC.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.frame_capture": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.frame_capture", fcMap, allowedComposableFrameCaptureKeys); err != nil {
			return err
		}
	}
	if rawRec, ok := sectionMap["recording"]; ok {
		recMap, ok := rawRec.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.recording": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.recording", recMap, allowedComposableRecordingKeys); err != nil {
			return err
		}
	}
	if rawQuota, ok := sectionMap["quota"]; ok {
		qMap, ok := rawQuota.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.quota": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.quota", qMap, allowedComposableQuotaKeys); err != nil {
			return err
		}
		for _, tierKey := range []string{"cluster", "default_tenant", "default_principal", "default_workspace"} {
			if rawTier, exists := qMap[tierKey]; exists {
				tMap, ok := rawTier.(map[string]any)
				if !ok {
					return fmt.Errorf(`parse config "composable.quota.%s": must be a TOML table`, tierKey)
				}
				if err := validateExactTOMLKeys("composable.quota."+tierKey, tMap, allowedComposableQuotaTierKeys); err != nil {
					return err
				}
			}
		}
	}
	if rawMeter, ok := sectionMap["metering"]; ok {
		mMap, ok := rawMeter.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.metering": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.metering", mMap, allowedComposableMeteringKeys); err != nil {
			return err
		}
	}
	if rawHib, ok := sectionMap["hibernation"]; ok {
		hMap, ok := rawHib.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.hibernation": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.hibernation", hMap, allowedComposableHibernationKeys); err != nil {
			return err
		}
	}
	if rawErase, ok := sectionMap["erasure"]; ok {
		eMap, ok := rawErase.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.erasure": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("composable.erasure", eMap, allowedComposableErasureKeys); err != nil {
			return err
		}
	}
	if rawNP, ok := sectionMap["network_policies"]; ok {
		npMap, ok := rawNP.(map[string]any)
		if !ok {
			return errors.New(`parse config "composable.network_policies": must be a TOML table`)
		}
		for ref, rawPol := range npMap {
			if !IsValidCapabilityID(ref) {
				return fmt.Errorf(`parse config "composable.network_policies": invalid policy ref %q`, ref)
			}
			polMap, ok := rawPol.(map[string]any)
			if !ok {
				return fmt.Errorf(`parse config "composable.network_policies.%s": must be a TOML table`, ref)
			}
			if err := validateExactTOMLKeys("composable.network_policies."+ref, polMap, allowedComposableNetworkPolicyKeys); err != nil {
				return err
			}
		}
	}
	encoded, err := toml.Marshal(sectionMap)
	if err != nil {
		return fmt.Errorf("parse config %q: %w", "composable", err)
	}
	var strict ComposableConfig
	dec := toml.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&strict); err != nil {
		return fmt.Errorf("parse config %q: %w", "composable", err)
	}
	return nil
}

func init() {
	registerWithRaw(func(v *viper.Viper, rawTOML []byte) (commit, error) {
		if err := bindEnvDefaults(v, "composable", defaultComposableConfig()); err != nil {
			return nil, fmt.Errorf("bind config %q: %w", "composable", err)
		}
		if len(rawTOML) > 0 {
			if err := validateStrictComposableTOML(rawTOML); err != nil {
				return nil, err
			}
		}
		var wrap struct {
			Composable ComposableConfig `mapstructure:"composable"`
		}
		if err := v.Unmarshal(&wrap); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", "composable", err)
		}
		cfg := wrap.Composable
		if strings.EqualFold(strings.TrimSpace(v.GetString("application.mode")), string(ApplicationProductionMode)) {
			if cfg.Enabled || cfg.Gateway.Enabled || strings.TrimSpace(cfg.Gateway.SlotShimBinary) != "" || cfg.Quota.Enabled || cfg.Metering.Enabled ||
				cfg.Hibernation.Enabled || cfg.Erasure.Enabled ||
				strings.TrimSpace(cfg.BlocksDir) != "" || strings.TrimSpace(cfg.PluginsDir) != "" || len(cfg.EnabledPlugins) > 0 {
				return nil, errors.New("production mode rejects Local Composable / Web IDE / plugin configuration until production release gates pass")
			}
		}
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return func() error {
			Composable = &cfg
			return nil
		}, nil
	})
}

package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"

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

	maxComposableNetworkPolicies            = 32
	defaultComposableEgressMaxResponseBytes = int64(32 << 20)
	hardMaxComposableEgressResponseBytes    = int64(256 << 20)
	defaultComposableEgressTimeoutSeconds   = 30
	hardMaxComposableEgressTimeoutSeconds   = 120
)

// ComposableNetworkPolicyConfig defines one operator-preconfigured outbound
// allowlist policy referenced strictly by name (network_policy_ref) when
// creating a Local Composable workspace. Callers can never supply dynamic
// domains or IPs in workspace creation requests.
type ComposableNetworkPolicyConfig struct {
	AllowedHosts     []string `toml:"allowed_hosts" mapstructure:"allowed_hosts"`
	AllowedPorts     []int    `toml:"allowed_ports" mapstructure:"allowed_ports"`
	AllowRedirects   bool     `toml:"allow_redirects" mapstructure:"allow_redirects"`
	MaxResponseBytes int64    `toml:"max_response_bytes" mapstructure:"max_response_bytes"`
	TimeoutSeconds   int      `toml:"timeout_seconds" mapstructure:"timeout_seconds"`
}

// EffectiveMaxResponseBytes returns the bounded per-response byte limit.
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

// EffectiveEnabled reports whether frame capture is enabled by configuration
// (defaults to true when composable.enabled=true and a real runtime driver is active).
func (c ComposableFrameCaptureConfig) EffectiveEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// ComposableUDSConfig configures host-controlled Unix Domain Socket placement
// for network-isolated Web capabilities on native Linux local Docker.
type ComposableUDSConfig struct {
	SocketRoot       string `toml:"socket_root" mapstructure:"socket_root"`
	EgressSocketRoot string `toml:"egress_socket_root" mapstructure:"egress_socket_root"`
}

// ComposableGatewayConfig configures the dedicated, origin-isolated Web IDE
// proxy listener for browser-facing composable capabilities.
type ComposableGatewayConfig struct {
	Enabled               bool   `toml:"enabled" mapstructure:"enabled"`
	Host                  string `toml:"host" mapstructure:"host"`
	Port                  int    `toml:"port" mapstructure:"port"`
	BaseDomain            string `toml:"base_domain" mapstructure:"base_domain"`
	GrantTTLSeconds       int    `toml:"grant_ttl_seconds" mapstructure:"grant_ttl_seconds"`
	SessionTTLSeconds     int    `toml:"session_ttl_seconds" mapstructure:"session_ttl_seconds"`
	MaxRequestBodyBytes   int64  `toml:"max_request_body_bytes" mapstructure:"max_request_body_bytes"`
	MaxConnectionsPerSlot int    `toml:"max_connections_per_slot" mapstructure:"max_connections_per_slot"`
	IdleTimeoutSeconds    int    `toml:"idle_timeout_seconds" mapstructure:"idle_timeout_seconds"`
}

// ComposableLiveConfig configures the dedicated Local Live Connection Authority
// listener serving same-slot PTY WebSocket (product-terminal.v1) and WebRTC
// streams compatible with SandboxViewer.fromGrant(). Strictly separate from the
// UDS Web IDE Gateway and always rejected in application.mode="production".
type ComposableLiveConfig struct {
	Enabled                bool     `toml:"enabled" mapstructure:"enabled"`
	WebRTCEnabled          bool     `toml:"webrtc_enabled" mapstructure:"webrtc_enabled"`
	Host                   string   `toml:"host" mapstructure:"host"`
	Port                   int      `toml:"port" mapstructure:"port"`
	AllowedOrigins         []string `toml:"allowed_origins" mapstructure:"allowed_origins"`
	TicketTTLSeconds       int      `toml:"ticket_ttl_seconds" mapstructure:"ticket_ttl_seconds"`
	ControlLeaseTTLSeconds int      `toml:"control_lease_ttl_seconds" mapstructure:"control_lease_ttl_seconds"`
	MaxConnectionsPerSlot  int      `toml:"max_connections_per_slot" mapstructure:"max_connections_per_slot"`
	MaxTotalConnections    int      `toml:"max_total_connections" mapstructure:"max_total_connections"`
	IdleTimeoutSeconds     int      `toml:"idle_timeout_seconds" mapstructure:"idle_timeout_seconds"`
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
	Gateway                       ComposableGatewayConfig                  `toml:"gateway" mapstructure:"gateway"`
	Live                          ComposableLiveConfig                     `toml:"live" mapstructure:"live"`
	FrameCapture                  ComposableFrameCaptureConfig             `toml:"frame_capture" mapstructure:"frame_capture"`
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
		Gateway: ComposableGatewayConfig{
			Enabled:               false,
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
	}
}

// Validate checks bounds and fail-closed invariants on ComposableConfig.
func (c ComposableConfig) Validate() error {
	if !c.Enabled {
		if c.Gateway.Enabled {
			return errors.New("composable.gateway.enabled requires composable.enabled=true")
		}
		if c.Live.Enabled || c.Live.WebRTCEnabled {
			return errors.New("composable.live.enabled requires composable.enabled=true")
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
	if len(c.NetworkPolicies) > maxComposableNetworkPolicies {
		return fmt.Errorf("composable.network_policies exceeds maximum %d entries", maxComposableNetworkPolicies)
	}
	for ref, pol := range c.NetworkPolicies {
		if !IsValidCapabilityID(ref) {
			return fmt.Errorf("composable.network_policies contains invalid policy ref %q", ref)
		}
		if _, err := netpolicy.New(pol.AllowedHosts, pol.AllowedPorts); err != nil {
			return fmt.Errorf("composable.network_policies.%s: %w", ref, err)
		}
		if pol.MaxResponseBytes < 0 || pol.MaxResponseBytes > hardMaxComposableEgressResponseBytes {
			return fmt.Errorf("composable.network_policies.%s.max_response_bytes must be between 0 and %d", ref, hardMaxComposableEgressResponseBytes)
		}
		if pol.TimeoutSeconds < 0 || (pol.TimeoutSeconds > 0 && pol.TimeoutSeconds < 5) || pol.TimeoutSeconds > hardMaxComposableEgressTimeoutSeconds {
			return fmt.Errorf("composable.network_policies.%s.timeout_seconds must be 0 (default) or between 5 and %d", ref, hardMaxComposableEgressTimeoutSeconds)
		}
	}
	if c.Gateway.Enabled {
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
		"gateway":                          {},
		"live":                             {},
		"frame_capture":                    {},
		"network_policies":                 {},
	}
	allowedComposableUDSKeys = map[string]struct{}{
		"socket_root":        {},
		"egress_socket_root": {},
	}
	allowedComposableNetworkPolicyKeys = map[string]struct{}{
		"allowed_hosts":      {},
		"allowed_ports":      {},
		"allow_redirects":    {},
		"max_response_bytes": {},
		"timeout_seconds":    {},
	}
	allowedComposableGatewayKeys = map[string]struct{}{
		"enabled":                  {},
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
		"webrtc_enabled":            {},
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
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return func() error {
			Composable = &cfg
			return nil
		}, nil
	})
}

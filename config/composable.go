package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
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

	hardMaxComposableTotalSlots        = 256
	hardMaxComposableTotalMemoryBytes  = int64(256 << 30)
	hardMaxComposableWorkspaceSlots    = 32
	hardMaxComposableRequestBodyBytes  = int64(256 << 20)
	hardMaxComposableGrantTTLSeconds   = 300
	hardMaxComposableSessionTTLSeconds = 86400
	hardMaxComposableConnsPerSlot      = 256
)

// ComposableUDSConfig configures host-controlled Unix Domain Socket placement
// for network-isolated Web capabilities on native Linux local Docker.
type ComposableUDSConfig struct {
	SocketRoot string `toml:"socket_root" mapstructure:"socket_root"`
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

// ComposableConfig configures the Local Composable workspace control plane,
// aggregate resource ceilings, external block manifests, UDS transport, and
// origin-isolated Web Gateway.
type ComposableConfig struct {
	Enabled                       bool                    `toml:"enabled" mapstructure:"enabled"`
	BlocksDir                     string                  `toml:"blocks_dir" mapstructure:"blocks_dir"`
	PluginsDir                    string                  `toml:"plugins_dir" mapstructure:"plugins_dir"`
	EnabledPlugins                []string                `toml:"enabled_plugins" mapstructure:"enabled_plugins"`
	DefaultWorkloadUser           string                  `toml:"default_workload_user" mapstructure:"default_workload_user"`
	RequirePinnedImages           *bool                   `toml:"require_pinned_images" mapstructure:"require_pinned_images"`
	MaxTotalSlots                 int                     `toml:"max_total_slots" mapstructure:"max_total_slots"`
	MaxTotalMemoryBytes           int64                   `toml:"max_total_memory_bytes" mapstructure:"max_total_memory_bytes"`
	MaxWorkspaceSlots             int                     `toml:"max_workspace_slots" mapstructure:"max_workspace_slots"`
	MaxWorkspaceMemoryBytes       int64                   `toml:"max_workspace_memory_bytes" mapstructure:"max_workspace_memory_bytes"`
	SlotIdleTTLSeconds            int                     `toml:"slot_idle_ttl_seconds" mapstructure:"slot_idle_ttl_seconds"`
	SlotIdleProtectedCapabilities []string                `toml:"slot_idle_protected_capabilities" mapstructure:"slot_idle_protected_capabilities"`
	UDS                           ComposableUDSConfig     `toml:"uds" mapstructure:"uds"`
	Gateway                       ComposableGatewayConfig `toml:"gateway" mapstructure:"gateway"`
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
	}
}

// Validate checks bounds and fail-closed invariants on ComposableConfig.
func (c ComposableConfig) Validate() error {
	if !c.Enabled {
		if c.Gateway.Enabled {
			return errors.New("composable.gateway.enabled requires composable.enabled=true")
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
	}
	allowedComposableUDSKeys = map[string]struct{}{
		"socket_root": {},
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

package config

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/shell-echo/sandbox/capabilities"
	"github.com/spf13/viper"
)

const (
	MaxCapabilityEntries = 64
	MaxCapabilityArgs    = 128
	MaxCapabilityArgLen  = 4096
	MaxCapabilityDescLen = 512
)

var capabilityIDPattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`)

// IsValidCapabilityID checks whether id is a lowercase DNS-label-safe short
// capability identifier (1-32 chars: a-z, 0-9, '-', starting with a-z and not
// ending with '-').
func IsValidCapabilityID(id string) bool {
	return capabilityIDPattern.MatchString(id)
}

// CapabilityViewPolicyConfig defines declarative read-only ("view" mode)
// enforcement rules for browser-facing composable capabilities so every
// built-in and future Web extension automatically inherits protocol-level and
// container-level read-only isolation.
type CapabilityViewPolicyConfig struct {
	AllowMethods         []string `toml:"allow_methods" mapstructure:"allow_methods"`
	AllowWebSocket       *bool    `toml:"allow_websocket" mapstructure:"allow_websocket"`
	DenyPathPrefixes     []string `toml:"deny_path_prefixes" mapstructure:"deny_path_prefixes"`
	RequireReadOnlyMount *bool    `toml:"require_readonly_mount" mapstructure:"require_readonly_mount"`
	InjectReadOnlyBanner *bool    `toml:"inject_readonly_banner" mapstructure:"inject_readonly_banner"`
}

func cloneStringSlicePreserveNonNil(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// Clone returns a deep copy of p.
func (p *CapabilityViewPolicyConfig) Clone() *CapabilityViewPolicyConfig {
	if p == nil {
		return nil
	}
	cp := *p
	cp.AllowMethods = cloneStringSlicePreserveNonNil(p.AllowMethods)
	cp.DenyPathPrefixes = cloneStringSlicePreserveNonNil(p.DenyPathPrefixes)
	if p.AllowWebSocket != nil {
		v := *p.AllowWebSocket
		cp.AllowWebSocket = &v
	}
	if p.RequireReadOnlyMount != nil {
		v := *p.RequireReadOnlyMount
		cp.RequireReadOnlyMount = &v
	}
	if p.InjectReadOnlyBanner != nil {
		v := *p.InjectReadOnlyBanner
		cp.InjectReadOnlyBanner = &v
	}
	return &cp
}

// CapabilityConfig is the raw TOML input for one [capabilities.<id>] entry.
// Pointer fields distinguish explicit configuration (including false/0) from
// omitted fields that inherit from built-in presets or runtime defaults.
type CapabilityConfig struct {
	Enabled              *bool                       `toml:"enabled" mapstructure:"enabled"`
	Adapter              string                      `toml:"adapter" mapstructure:"adapter"`
	Description          string                      `toml:"description" mapstructure:"description"`
	Image                string                      `toml:"image" mapstructure:"image"`
	Command              []string                    `toml:"command" mapstructure:"command"`
	WorkingDirectory     string                      `toml:"working_directory" mapstructure:"working_directory"`
	User                 string                      `toml:"user" mapstructure:"user"`
	Env                  map[string]string           `toml:"env" mapstructure:"env"`
	MemoryBytes          *int64                      `toml:"memory_bytes" mapstructure:"memory_bytes"`
	NanoCPUs             *int64                      `toml:"nano_cpus" mapstructure:"nano_cpus"`
	PidsLimit            *int64                      `toml:"pids_limit" mapstructure:"pids_limit"`
	Tmpfs                map[string]string           `toml:"tmpfs" mapstructure:"tmpfs"`
	WorkspaceMountMode   string                      `toml:"workspace_mount_mode" mapstructure:"workspace_mount_mode"`
	SupportedAccessModes []string                    `toml:"supported_access_modes" mapstructure:"supported_access_modes"`
	DefaultAccessMode    string                      `toml:"default_access_mode" mapstructure:"default_access_mode"`
	ViewPolicy           *CapabilityViewPolicyConfig `toml:"view_policy" mapstructure:"view_policy"`
	WarmMinReady         *int                        `toml:"warm_min_ready" mapstructure:"warm_min_ready"`
	WarmMaxIdle          *int                        `toml:"warm_max_idle" mapstructure:"warm_max_idle"`
	WarmMaxAgeSeconds    *int                        `toml:"warm_max_age_seconds" mapstructure:"warm_max_age_seconds"`
	MaxLifetimeSeconds   *int                        `toml:"max_lifetime_seconds" mapstructure:"max_lifetime_seconds"`
	IdleDetachTTLSeconds *int                        `toml:"idle_detach_ttl_seconds" mapstructure:"idle_detach_ttl_seconds"`
	CompositeProvides    []string                    `toml:"composite_provides" mapstructure:"composite_provides"`
	BlockRef             string                      `toml:"block_ref" mapstructure:"block_ref"`
}

// Clone returns a deep copy of c.
func (c CapabilityConfig) Clone() CapabilityConfig {
	cp := c
	if c.Enabled != nil {
		v := *c.Enabled
		cp.Enabled = &v
	}
	if c.MemoryBytes != nil {
		v := *c.MemoryBytes
		cp.MemoryBytes = &v
	}
	if c.NanoCPUs != nil {
		v := *c.NanoCPUs
		cp.NanoCPUs = &v
	}
	if c.PidsLimit != nil {
		v := *c.PidsLimit
		cp.PidsLimit = &v
	}
	if c.WarmMinReady != nil {
		v := *c.WarmMinReady
		cp.WarmMinReady = &v
	}
	if c.WarmMaxIdle != nil {
		v := *c.WarmMaxIdle
		cp.WarmMaxIdle = &v
	}
	if c.WarmMaxAgeSeconds != nil {
		v := *c.WarmMaxAgeSeconds
		cp.WarmMaxAgeSeconds = &v
	}
	if c.MaxLifetimeSeconds != nil {
		v := *c.MaxLifetimeSeconds
		cp.MaxLifetimeSeconds = &v
	}
	if c.IdleDetachTTLSeconds != nil {
		v := *c.IdleDetachTTLSeconds
		cp.IdleDetachTTLSeconds = &v
	}
	if c.Command != nil {
		cp.Command = append([]string(nil), c.Command...)
	}
	if c.CompositeProvides != nil {
		cp.CompositeProvides = append([]string(nil), c.CompositeProvides...)
	}
	cp.SupportedAccessModes = cloneStringSlicePreserveNonNil(c.SupportedAccessModes)
	cp.ViewPolicy = c.ViewPolicy.Clone()
	if c.Env != nil {
		cp.Env = make(map[string]string, len(c.Env))
		for k, v := range c.Env {
			cp.Env[k] = v
		}
	}
	if c.Tmpfs != nil {
		cp.Tmpfs = make(map[string]string, len(c.Tmpfs))
		for k, v := range c.Tmpfs {
			cp.Tmpfs[k] = v
		}
	}
	return cp
}

// ValidateSyntax validates field-level syntax and basic structural invariants
// before the Capability Compiler merges presets and runtime policy ceilings.
func (c CapabilityConfig) ValidateSyntax(id string) error {
	if !IsValidCapabilityID(id) {
		return fmt.Errorf("capabilities.%s: invalid capability ID (must match ^[a-z][a-z0-9-]{0,31}$)", id)
	}
	if c.Description != "" && (!utf8.ValidString(c.Description) || len(c.Description) > MaxCapabilityDescLen || strings.ContainsAny(c.Description, "\x00\r\n")) {
		return fmt.Errorf("capabilities.%s.description: invalid or exceeds %d bytes", id, MaxCapabilityDescLen)
	}
	if c.Adapter != "" {
		switch c.Adapter {
		case "exec", "web-vscode", "web-jupyter", "web-http", "cdp", "desktop":
		default:
			return fmt.Errorf("capabilities.%s.adapter: unsupported adapter %q", id, c.Adapter)
		}
	}
	if c.WorkspaceMountMode != "" {
		switch c.WorkspaceMountMode {
		case "rw", "ro", "none":
		default:
			return fmt.Errorf("capabilities.%s.workspace_mount_mode: must be rw, ro, or none, got %q", id, c.WorkspaceMountMode)
		}
	}
	if c.SupportedAccessModes != nil && len(c.SupportedAccessModes) == 0 {
		return fmt.Errorf("capabilities.%s.supported_access_modes: must not be empty", id)
	}
	for i, mode := range c.SupportedAccessModes {
		if mode != "view" && mode != "control" {
			return fmt.Errorf("capabilities.%s.supported_access_modes[%d]: must be view or control, got %q", id, i, mode)
		}
	}
	if c.DefaultAccessMode != "" && c.DefaultAccessMode != "view" && c.DefaultAccessMode != "control" {
		return fmt.Errorf("capabilities.%s.default_access_mode: must be view or control, got %q", id, c.DefaultAccessMode)
	}
	if c.ViewPolicy != nil {
		if c.ViewPolicy.AllowMethods != nil && len(c.ViewPolicy.AllowMethods) == 0 {
			return fmt.Errorf("capabilities.%s.view_policy.allow_methods: must not be empty", id)
		}
		if len(c.ViewPolicy.AllowMethods) > 16 {
			return fmt.Errorf("capabilities.%s.view_policy.allow_methods: too many entries", id)
		}
		for i, m := range c.ViewPolicy.AllowMethods {
			switch strings.ToUpper(strings.TrimSpace(m)) {
			case "GET", "HEAD", "OPTIONS":
			default:
				return fmt.Errorf("capabilities.%s.view_policy.allow_methods[%d]: view policy only permits safe read-only HTTP methods (GET, HEAD, OPTIONS), got %q", id, i, m)
			}
		}
		if len(c.ViewPolicy.DenyPathPrefixes) > 64 {
			return fmt.Errorf("capabilities.%s.view_policy.deny_path_prefixes: too many entries", id)
		}
		for i, p := range c.ViewPolicy.DenyPathPrefixes {
			if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n\\") || len(p) > 256 {
				return fmt.Errorf("capabilities.%s.view_policy.deny_path_prefixes[%d]: invalid path prefix %q", id, i, p)
			}
		}
	}
	if c.User != "" && !validProviderNumericUser(c.User) {
		return fmt.Errorf("capabilities.%s.user: must be numeric non-root uid:gid, got %q", id, c.User)
	}
	if err := capabilities.ValidateEnvMap(c.Env); err != nil {
		return fmt.Errorf("capabilities.%s.env: %v", id, err)
	}
	if len(c.Command) > MaxCapabilityArgs {
		return fmt.Errorf("capabilities.%s.command: argument count exceeds %d", id, MaxCapabilityArgs)
	}
	for i, arg := range c.Command {
		if arg == "" || !utf8.ValidString(arg) || strings.ContainsAny(arg, "\x00") || len(arg) > MaxCapabilityArgLen {
			return fmt.Errorf("capabilities.%s.command[%d]: invalid argument", id, i)
		}
	}
	if c.MemoryBytes != nil && *c.MemoryBytes <= 0 {
		return fmt.Errorf("capabilities.%s.memory_bytes: must be greater than zero", id)
	}
	if c.NanoCPUs != nil && *c.NanoCPUs <= 0 {
		return fmt.Errorf("capabilities.%s.nano_cpus: must be greater than zero", id)
	}
	if c.PidsLimit != nil && *c.PidsLimit <= 0 {
		return fmt.Errorf("capabilities.%s.pids_limit: must be greater than zero", id)
	}
	if c.WarmMinReady != nil && *c.WarmMinReady < 0 {
		return fmt.Errorf("capabilities.%s.warm_min_ready: must not be negative", id)
	}
	if c.WarmMaxIdle != nil && *c.WarmMaxIdle < 0 {
		return fmt.Errorf("capabilities.%s.warm_max_idle: must not be negative", id)
	}
	if c.WarmMaxAgeSeconds != nil && *c.WarmMaxAgeSeconds < 0 {
		return fmt.Errorf("capabilities.%s.warm_max_age_seconds: must not be negative", id)
	}
	if c.MaxLifetimeSeconds != nil && *c.MaxLifetimeSeconds < 0 {
		return fmt.Errorf("capabilities.%s.max_lifetime_seconds: must not be negative", id)
	}
	if c.IdleDetachTTLSeconds != nil && *c.IdleDetachTTLSeconds < 0 {
		return fmt.Errorf("capabilities.%s.idle_detach_ttl_seconds: must not be negative", id)
	}
	for i, target := range c.CompositeProvides {
		if !IsValidCapabilityID(target) {
			return fmt.Errorf("capabilities.%s.composite_provides[%d]: invalid capability ID %q", id, i, target)
		}
	}
	return nil
}

// Capabilities holds the committed declarative [capabilities.*] overrides loaded
// strictly from configuration.
var Capabilities = map[string]CapabilityConfig{}

// CloneCapabilities returns a defensive copy of the committed Capabilities map.
func CloneCapabilities() map[string]CapabilityConfig {
	out := make(map[string]CapabilityConfig, len(Capabilities))
	for k, v := range Capabilities {
		out[k] = v.Clone()
	}
	return out
}

var allowedCapabilityKeys = map[string]struct{}{
	"enabled":                 {},
	"adapter":                 {},
	"description":             {},
	"image":                   {},
	"command":                 {},
	"working_directory":       {},
	"user":                    {},
	"env":                     {},
	"memory_bytes":            {},
	"nano_cpus":               {},
	"pids_limit":              {},
	"tmpfs":                   {},
	"workspace_mount_mode":    {},
	"supported_access_modes":  {},
	"default_access_mode":     {},
	"view_policy":             {},
	"warm_min_ready":          {},
	"warm_max_idle":           {},
	"warm_max_age_seconds":    {},
	"max_lifetime_seconds":    {},
	"idle_detach_ttl_seconds": {},
	"composite_provides":      {},
	"block_ref":               {},
}

var allowedViewPolicyKeys = map[string]struct{}{
	"allow_methods":          {},
	"allow_websocket":        {},
	"deny_path_prefixes":     {},
	"require_readonly_mount": {},
	"inject_readonly_banner": {},
}

func validateExactTOMLKeys(section string, m map[string]any, allowed map[string]struct{}) error {
	folded := make(map[string]string, len(m))
	for k := range m {
		lower := strings.ToLower(k)
		if prev, dup := folded[lower]; dup {
			return fmt.Errorf("parse config %q: conflicting keys %q and %q", section, prev, k)
		}
		folded[lower] = k
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("parse config %q: unknown or non-canonical key %q", section, k)
		}
	}
	return nil
}

// ParseCapabilitiesTOML strictly decodes the [capabilities] section from raw
// TOML bytes without Viper lowercase folding or weak type coercion.
func ParseCapabilitiesTOML(rawTOML []byte) (map[string]CapabilityConfig, error) {
	if len(rawTOML) == 0 {
		return map[string]CapabilityConfig{}, nil
	}
	var top map[string]any
	if err := toml.Unmarshal(rawTOML, &top); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", "capabilities", err)
	}
	var rawSection any
	foundKey := ""
	for k, v := range top {
		if strings.EqualFold(k, "capabilities") {
			if k != "capabilities" {
				return nil, fmt.Errorf("parse config %q: section key %q must be lowercase \"capabilities\"", "capabilities", k)
			}
			if foundKey != "" {
				return nil, errors.New(`parse config "capabilities": duplicate section`)
			}
			foundKey = k
			rawSection = v
		}
	}
	if foundKey == "" {
		return map[string]CapabilityConfig{}, nil
	}
	capTable, ok := rawSection.(map[string]any)
	if !ok {
		return nil, errors.New(`parse config "capabilities": section must be a TOML table`)
	}
	if len(capTable) > MaxCapabilityEntries {
		return nil, fmt.Errorf("parse config %q: entry count exceeds maximum %d", "capabilities", MaxCapabilityEntries)
	}

	result := make(map[string]CapabilityConfig, len(capTable))
	foldedSeen := make(map[string]string, len(capTable))
	for rawKey, rawVal := range capTable {
		lower := strings.ToLower(rawKey)
		if prev, dup := foldedSeen[lower]; dup {
			return nil, fmt.Errorf("parse config %q: conflicting capability keys %q and %q", "capabilities", prev, rawKey)
		}
		foldedSeen[lower] = rawKey
		if !IsValidCapabilityID(rawKey) {
			return nil, fmt.Errorf("parse config %q: invalid capability key %q (must be lowercase DNS-label subset)", "capabilities", rawKey)
		}
		entryMap, ok := rawVal.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("parse config %q: capabilities.%s must be a TOML table", "capabilities", rawKey)
		}
		// P1-01: Enforce exact lowercase key allowlist BEFORE go-toml/v2 Decode
		// so case-insensitive struct field matching cannot accept "Enabled" etc.
		if err := validateExactTOMLKeys("capabilities."+rawKey, entryMap, allowedCapabilityKeys); err != nil {
			return nil, err
		}
		for subKey, subVal := range entryMap {
			if subMap, isMap := subVal.(map[string]any); isMap {
				switch subKey {
				case "tmpfs", "env":
				case "view_policy":
					if err := validateExactTOMLKeys("capabilities."+rawKey+".view_policy", subMap, allowedViewPolicyKeys); err != nil {
						return nil, err
					}
				default:
					return nil, fmt.Errorf("parse config %q: capabilities.%s.%s unexpected nested table", "capabilities", rawKey, subKey)
				}
			}
		}
		encoded, err := toml.Marshal(entryMap)
		if err != nil {
			return nil, fmt.Errorf("parse config %q: capabilities.%s: %w", "capabilities", rawKey, err)
		}
		var cfg CapabilityConfig
		dec := toml.NewDecoder(bytes.NewReader(encoded))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: capabilities.%s: %w", "capabilities", rawKey, err)
		}
		if err := cfg.ValidateSyntax(rawKey); err != nil {
			return nil, err
		}
		result[rawKey] = cfg
	}
	return result, nil
}

func init() {
	registerWithRaw(func(_ *viper.Viper, rawTOML []byte) (commit, error) {
		parsed, err := ParseCapabilitiesTOML(rawTOML)
		if err != nil {
			return nil, err
		}
		return func() error {
			Capabilities = parsed
			return nil
		}, nil
	})
}

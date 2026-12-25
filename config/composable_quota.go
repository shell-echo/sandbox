package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	defaultComposableQuotaReservationTTLSeconds = 120
	minComposableQuotaReservationTTLSeconds     = 10
	maxComposableQuotaReservationTTLSeconds     = 3600
	defaultComposableQuotaMaxRetainedReleased   = 4096
	maxComposableQuotaMaxRetainedReleased       = 65536

	defaultComposableMeteringMaxPendingEvents = 10000
	minComposableMeteringMaxPendingEvents     = 64
	maxComposableMeteringMaxPendingEvents     = 20000
	defaultComposableMeteringMaxDedupeKeys    = 40000
	maxComposableMeteringMaxDedupeKeys        = 80000
)

// ComposableQuotaTierLimits configures resource ceilings for one quota tier
// (Cluster, Tenant, Principal, or Workspace). Zero leaves that dimension
// unbounded unless overridden.
type ComposableQuotaTierLimits struct {
	MaxWorkspaces        int64 `toml:"max_workspaces" mapstructure:"max_workspaces"`
	MaxNanoCPUs          int64 `toml:"max_nano_cpus" mapstructure:"max_nano_cpus"`
	MaxMemoryBytes       int64 `toml:"max_memory_bytes" mapstructure:"max_memory_bytes"`
	MaxGUISlots          int64 `toml:"max_gui_slots" mapstructure:"max_gui_slots"`
	MaxStorageBytes      int64 `toml:"max_storage_bytes" mapstructure:"max_storage_bytes"`
	MaxEgressBytesPerSec int64 `toml:"max_egress_bytes_per_sec" mapstructure:"max_egress_bytes_per_sec"`
}

func (l ComposableQuotaTierLimits) validate(prefix string) error {
	if l.MaxWorkspaces < 0 || l.MaxNanoCPUs < 0 || l.MaxMemoryBytes < 0 ||
		l.MaxGUISlots < 0 || l.MaxStorageBytes < 0 || l.MaxEgressBytesPerSec < 0 {
		return fmt.Errorf("%s limits must be non-negative", prefix)
	}
	return nil
}

// ComposableQuotaConfig configures the optional, default-off authoritative
// four-tier quota ledger (ADR 0061).
type ComposableQuotaConfig struct {
	Enabled               bool                      `toml:"enabled" mapstructure:"enabled"`
	StateFile             string                    `toml:"state_file" mapstructure:"state_file"`
	ReservationTTLSeconds int                       `toml:"reservation_ttl_seconds" mapstructure:"reservation_ttl_seconds"`
	MaxRetainedReleased   int                       `toml:"max_retained_released" mapstructure:"max_retained_released"`
	Cluster               ComposableQuotaTierLimits `toml:"cluster" mapstructure:"cluster"`
	DefaultTenant         ComposableQuotaTierLimits `toml:"default_tenant" mapstructure:"default_tenant"`
	DefaultPrincipal      ComposableQuotaTierLimits `toml:"default_principal" mapstructure:"default_principal"`
	DefaultWorkspace      ComposableQuotaTierLimits `toml:"default_workspace" mapstructure:"default_workspace"`
}

func defaultComposableQuotaConfig() ComposableQuotaConfig {
	return ComposableQuotaConfig{
		Enabled:               false,
		ReservationTTLSeconds: defaultComposableQuotaReservationTTLSeconds,
		MaxRetainedReleased:   defaultComposableQuotaMaxRetainedReleased,
		Cluster: ComposableQuotaTierLimits{
			MaxWorkspaces:        16,
			MaxNanoCPUs:          16_000_000_000,
			MaxMemoryBytes:       16 << 30,
			MaxGUISlots:          4,
			MaxStorageBytes:      100 << 30,
			MaxEgressBytesPerSec: 100 << 20,
		},
		DefaultTenant: ComposableQuotaTierLimits{
			MaxWorkspaces:        16,
			MaxNanoCPUs:          16_000_000_000,
			MaxMemoryBytes:       16 << 30,
			MaxGUISlots:          4,
			MaxStorageBytes:      100 << 30,
			MaxEgressBytesPerSec: 100 << 20,
		},
		DefaultPrincipal: ComposableQuotaTierLimits{
			MaxWorkspaces:        8,
			MaxNanoCPUs:          8_000_000_000,
			MaxMemoryBytes:       8 << 30,
			MaxGUISlots:          2,
			MaxStorageBytes:      50 << 30,
			MaxEgressBytesPerSec: 50 << 20,
		},
		DefaultWorkspace: ComposableQuotaTierLimits{
			MaxWorkspaces:        1,
			MaxNanoCPUs:          4_000_000_000,
			MaxMemoryBytes:       4 << 30,
			MaxGUISlots:          2,
			MaxStorageBytes:      20 << 30,
			MaxEgressBytesPerSec: 25 << 20,
		},
	}
}

// Validate checks bounds and fail-closed path invariants on ComposableQuotaConfig.
func (q ComposableQuotaConfig) Validate() error {
	if p := strings.TrimSpace(q.StateFile); p != "" {
		if p != q.StateFile || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return errors.New("composable.quota.state_file must be a clean non-root absolute path without surrounding whitespace")
		}
	}
	if err := q.Cluster.validate("composable.quota.cluster"); err != nil {
		return err
	}
	if err := q.DefaultTenant.validate("composable.quota.default_tenant"); err != nil {
		return err
	}
	if err := q.DefaultPrincipal.validate("composable.quota.default_principal"); err != nil {
		return err
	}
	if err := q.DefaultWorkspace.validate("composable.quota.default_workspace"); err != nil {
		return err
	}
	if !q.Enabled {
		return nil
	}
	if q.ReservationTTLSeconds < minComposableQuotaReservationTTLSeconds || q.ReservationTTLSeconds > maxComposableQuotaReservationTTLSeconds {
		return fmt.Errorf("composable.quota.reservation_ttl_seconds must be between %d and %d", minComposableQuotaReservationTTLSeconds, maxComposableQuotaReservationTTLSeconds)
	}
	if q.MaxRetainedReleased < 16 || q.MaxRetainedReleased > maxComposableQuotaMaxRetainedReleased {
		return fmt.Errorf("composable.quota.max_retained_released must be between 16 and %d", maxComposableQuotaMaxRetainedReleased)
	}
	return nil
}

// ComposableMeteringConfig configures the optional, default-off durable
// infrastructure usage metering WAL (ADR 0061; raw resource consumption only).
type ComposableMeteringConfig struct {
	Enabled                  bool   `toml:"enabled" mapstructure:"enabled"`
	WALFile                  string `toml:"wal_file" mapstructure:"wal_file"`
	MaxPendingEvents         int    `toml:"max_pending_events" mapstructure:"max_pending_events"`
	MaxDedupeKeys            int    `toml:"max_dedupe_keys" mapstructure:"max_dedupe_keys"`
	AllowPartialTailRecovery bool   `toml:"allow_partial_tail_recovery" mapstructure:"allow_partial_tail_recovery"`
}

func defaultComposableMeteringConfig() ComposableMeteringConfig {
	return ComposableMeteringConfig{
		Enabled:                  false,
		MaxPendingEvents:         defaultComposableMeteringMaxPendingEvents,
		MaxDedupeKeys:            defaultComposableMeteringMaxDedupeKeys,
		AllowPartialTailRecovery: false,
	}
}

// Validate checks bounds and fail-closed path invariants on ComposableMeteringConfig.
func (m ComposableMeteringConfig) Validate() error {
	if p := strings.TrimSpace(m.WALFile); p != "" {
		if p != m.WALFile || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return errors.New("composable.metering.wal_file must be a clean non-root absolute path without surrounding whitespace")
		}
	}
	if !m.Enabled {
		return nil
	}
	if m.MaxPendingEvents < minComposableMeteringMaxPendingEvents || m.MaxPendingEvents > maxComposableMeteringMaxPendingEvents {
		return fmt.Errorf("composable.metering.max_pending_events must be between %d and %d", minComposableMeteringMaxPendingEvents, maxComposableMeteringMaxPendingEvents)
	}
	if m.MaxDedupeKeys < m.MaxPendingEvents || m.MaxDedupeKeys > maxComposableMeteringMaxDedupeKeys {
		return fmt.Errorf("composable.metering.max_dedupe_keys must be between max_pending_events and %d", maxComposableMeteringMaxDedupeKeys)
	}
	return nil
}

var (
	allowedComposableQuotaKeys = map[string]struct{}{
		"enabled":                 {},
		"state_file":              {},
		"reservation_ttl_seconds": {},
		"max_retained_released":   {},
		"cluster":                 {},
		"default_tenant":          {},
		"default_principal":       {},
		"default_workspace":       {},
	}
	allowedComposableQuotaTierKeys = map[string]struct{}{
		"max_workspaces":           {},
		"max_nano_cpus":            {},
		"max_memory_bytes":         {},
		"max_gui_slots":            {},
		"max_storage_bytes":        {},
		"max_egress_bytes_per_sec": {},
	}
	allowedComposableMeteringKeys = map[string]struct{}{
		"enabled":                     {},
		"wal_file":                    {},
		"max_pending_events":          {},
		"max_dedupe_keys":             {},
		"allow_partial_tail_recovery": {},
	}
)

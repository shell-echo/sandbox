package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	defaultComposableHibernationLockTTLSeconds = 60
	minComposableHibernationLockTTLSeconds     = 10
	maxComposableHibernationLockTTLSeconds     = 600

	defaultComposableErasureMaxRetainedErased = 4096
	minComposableErasureMaxRetainedErased     = 16
	maxComposableErasureMaxRetainedErased     = 65536
)

// ComposableHibernationConfig configures optional, default-off durable
// single-generation cold/warm workspace hibernation (ADR 0062).
type ComposableHibernationConfig struct {
	Enabled        bool   `toml:"enabled" mapstructure:"enabled"`
	StateFile      string `toml:"state_file" mapstructure:"state_file"`
	LockTTLSeconds int    `toml:"lock_ttl_seconds" mapstructure:"lock_ttl_seconds"`
}

func defaultComposableHibernationConfig() ComposableHibernationConfig {
	return ComposableHibernationConfig{
		Enabled:        false,
		LockTTLSeconds: defaultComposableHibernationLockTTLSeconds,
	}
}

// Validate checks bounds and fail-closed path invariants on ComposableHibernationConfig.
func (h ComposableHibernationConfig) Validate() error {
	if p := strings.TrimSpace(h.StateFile); p != "" {
		if p != h.StateFile || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return errors.New("composable.hibernation.state_file must be a clean non-root absolute path without surrounding whitespace")
		}
	}
	if !h.Enabled {
		return nil
	}
	if h.LockTTLSeconds < minComposableHibernationLockTTLSeconds || h.LockTTLSeconds > maxComposableHibernationLockTTLSeconds {
		return fmt.Errorf("composable.hibernation.lock_ttl_seconds must be between %d and %d",
			minComposableHibernationLockTTLSeconds, maxComposableHibernationLockTTLSeconds)
	}
	return nil
}

// ComposableErasureConfig configures optional, default-off durable verifiable
// compliance erasure and tamper-evident receipt ledgers (ADR 0062).
type ComposableErasureConfig struct {
	Enabled           bool   `toml:"enabled" mapstructure:"enabled"`
	StateFile         string `toml:"state_file" mapstructure:"state_file"`
	ReceiptsFile      string `toml:"receipts_file" mapstructure:"receipts_file"`
	MaxRetainedErased int    `toml:"max_retained_erased" mapstructure:"max_retained_erased"`
}

func defaultComposableErasureConfig() ComposableErasureConfig {
	return ComposableErasureConfig{
		Enabled:           false,
		MaxRetainedErased: defaultComposableErasureMaxRetainedErased,
	}
}

// Validate checks bounds and fail-closed path invariants on ComposableErasureConfig.
func (e ComposableErasureConfig) Validate() error {
	if p := strings.TrimSpace(e.StateFile); p != "" {
		if p != e.StateFile || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return errors.New("composable.erasure.state_file must be a clean non-root absolute path without surrounding whitespace")
		}
	}
	if p := strings.TrimSpace(e.ReceiptsFile); p != "" {
		if p != e.ReceiptsFile || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return errors.New("composable.erasure.receipts_file must be a clean non-root absolute path without surrounding whitespace")
		}
	}
	if e.StateFile != "" && e.ReceiptsFile != "" && e.StateFile == e.ReceiptsFile {
		return errors.New("composable.erasure.state_file must not equal composable.erasure.receipts_file")
	}
	if !e.Enabled {
		return nil
	}
	if e.MaxRetainedErased < minComposableErasureMaxRetainedErased || e.MaxRetainedErased > maxComposableErasureMaxRetainedErased {
		return fmt.Errorf("composable.erasure.max_retained_erased must be between %d and %d",
			minComposableErasureMaxRetainedErased, maxComposableErasureMaxRetainedErased)
	}
	return nil
}

var (
	allowedComposableHibernationKeys = map[string]struct{}{
		"enabled":          {},
		"state_file":       {},
		"lock_ttl_seconds": {},
	}
	allowedComposableErasureKeys = map[string]struct{}{
		"enabled":             {},
		"state_file":          {},
		"receipts_file":       {},
		"max_retained_erased": {},
	}
)

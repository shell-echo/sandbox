package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// Deployment is the committed deployment & warm pool configuration.
var Deployment = defaultDeploymentConfig()

func defaultDeploymentConfig() *DeploymentConfig {
	return &DeploymentConfig{
		Mode: DeploymentModeCompact,
		WarmPool: WarmPoolConfig{
			Enabled:           false,
			CodingMinReady:    0,
			CodingMaxIdle:     4,
			BrowserMinReady:   0,
			BrowserMaxIdle:    2,
			DesktopMinReady:   0,
			DesktopMaxIdle:    2,
			IdleMaxAgeSeconds: 600,
		},
	}
}

func init() {
	register(func(v *viper.Viper) (commit, error) {
		if err := bindEnvDefaults(v, "deployment", defaultDeploymentConfig()); err != nil {
			return nil, fmt.Errorf("bind config %q: %w", "deployment", err)
		}
		var wrap struct {
			Deployment DeploymentConfig `mapstructure:"deployment"`
		}
		if err := v.Unmarshal(&wrap); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", "deployment", err)
		}
		cfg := wrap.Deployment
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return func() error {
			Deployment = &cfg
			return nil
		}, nil
	})
}

const (
	// DeploymentModeCompact targets a compact control-plane deployment profile
	// (2-4 GiB control-plane footprint; deploy/docker-compose.prod.yml starts
	// Product, PostgreSQL, and Valkey while Provider, Gateway, and Egress run as
	// separately composed roles) while preserving non-root, read-only rootfs,
	// seccomp, revocation, and PG witness boundaries.
	DeploymentModeCompact = "compact"
	// DeploymentModeStrict separates every control-plane role and per-role TLS
	// sidecar into dedicated containers for maximum isolation granularity.
	DeploymentModeStrict = "strict"
)

// DeploymentConfig controls topology density and container warm pooling.
type DeploymentConfig struct {
	Mode     string         `mapstructure:"mode" toml:"mode"`
	WarmPool WarmPoolConfig `mapstructure:"warm_pool" toml:"warm_pool"`
}

// WarmPoolConfig controls pre-warmed, tenant-free, network-isolated standby
// containers per sandbox profile.
type WarmPoolConfig struct {
	Enabled           bool `mapstructure:"enabled" toml:"enabled"`
	CodingMinReady    int  `mapstructure:"coding_min_ready" toml:"coding_min_ready"`
	CodingMaxIdle     int  `mapstructure:"coding_max_idle" toml:"coding_max_idle"`
	BrowserMinReady   int  `mapstructure:"browser_min_ready" toml:"browser_min_ready"`
	BrowserMaxIdle    int  `mapstructure:"browser_max_idle" toml:"browser_max_idle"`
	DesktopMinReady   int  `mapstructure:"desktop_min_ready" toml:"desktop_min_ready"`
	DesktopMaxIdle    int  `mapstructure:"desktop_max_idle" toml:"desktop_max_idle"`
	IdleMaxAgeSeconds int  `mapstructure:"idle_max_age_seconds" toml:"idle_max_age_seconds"`
}

// Validate checks deployment mode and warm pool bounds fail-closed.
func (c DeploymentConfig) Validate() error {
	mode := strings.TrimSpace(c.Mode)
	if mode != "" && mode != DeploymentModeCompact && mode != DeploymentModeStrict {
		return fmt.Errorf("deployment.mode must be %q or %q, got %q", DeploymentModeCompact, DeploymentModeStrict, mode)
	}
	return c.WarmPool.Validate()
}

// Validate checks warm pool limits and prevents unbounded idle memory growth.
func (w WarmPoolConfig) Validate() error {
	if !w.Enabled {
		return nil
	}
	check := func(name string, minReady, maxIdle, hardCap int) error {
		if minReady < 0 || maxIdle < 0 {
			return fmt.Errorf("deployment.warm_pool.%s counts must be non-negative", name)
		}
		if maxIdle < minReady {
			return fmt.Errorf("deployment.warm_pool.%s max_idle (%d) must be >= min_ready (%d)", name, maxIdle, minReady)
		}
		if maxIdle > hardCap {
			return fmt.Errorf("deployment.warm_pool.%s max_idle (%d) exceeds safety cap (%d)", name, maxIdle, hardCap)
		}
		return nil
	}
	if err := check("coding", w.CodingMinReady, w.CodingMaxIdle, 64); err != nil {
		return err
	}
	if err := check("browser", w.BrowserMinReady, w.BrowserMaxIdle, 32); err != nil {
		return err
	}
	if err := check("desktop", w.DesktopMinReady, w.DesktopMaxIdle, 32); err != nil {
		return err
	}
	if w.CodingMaxIdle == 0 && w.BrowserMaxIdle == 0 && w.DesktopMaxIdle == 0 {
		return errors.New("deployment.warm_pool.enabled requires at least one profile with max_idle > 0")
	}
	if w.IdleMaxAgeSeconds < 30 || w.IdleMaxAgeSeconds > 3600 {
		return errors.New("deployment.warm_pool.idle_max_age_seconds must be between 30 and 3600")
	}
	return nil
}

// Package egressgateway implements the unified, unprivileged transparent
// egress gateway backed by internal/egresscore (ADR 0056).
//
// It listens strictly on a private internal address (:53 DNS, :80 HTTP, :443
// TLS SNI), enforces CompiledPolicy (allowlist or public_web + denied_hosts),
// enforces per-tunnel byte/rate quotas and DNS/connection QPS limits, tracks
// active tunnels for immediate SIGTERM drain, and emits sanitized structured
// audit events.
package egressgateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

const (
	// ConfigEnvironment holds the JSON-encoded gateway configuration inside the
	// unprivileged gateway container. Never exposed to workload containers.
	ConfigEnvironment = "SANDBOX_EGRESS_GATEWAY_CONFIG"

	maxConfigBytes      = 32 << 10
	defaultDrainTimeout = 3 * time.Second
	maxDrainTimeout     = 15 * time.Second
)

var (
	// ErrInvalidConfig indicates malformed or unsafe gateway startup configuration.
	ErrInvalidConfig = errors.New("invalid egress gateway configuration")
)

// Config is the immutable startup configuration of one per-slot transparent
// egress gateway instance.
type Config struct {
	GatewayAddress      string                    `json:"gateway_address"`
	LeaseID             string                    `json:"lease_id"`
	TenantID            string                    `json:"tenant_id,omitempty"`
	WorkspaceID         string                    `json:"workspace_id,omitempty"`
	SlotID              string                    `json:"slot_id,omitempty"`
	DrainTimeoutSeconds int                       `json:"drain_timeout_seconds,omitempty"`
	Policy              egresscore.PolicySpec     `json:"policy"`
	Compiled            egresscore.CompiledPolicy `json:"-"`
}

// EffectiveDrainTimeout returns the bounded graceful drain timeout on SIGTERM.
func (c Config) EffectiveDrainTimeout() time.Duration {
	if c.DrainTimeoutSeconds <= 0 {
		return defaultDrainTimeout
	}
	d := time.Duration(c.DrainTimeoutSeconds) * time.Second
	if d > maxDrainTimeout {
		return maxDrainTimeout
	}
	return d
}

// Normalize validates and compiles cfg using egresscore.Compile with
// TransportRestrictedGateway enforced fail-closed.
func Normalize(cfg Config) (Config, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(cfg.GatewayAddress))
	if err != nil || !addr.Is4() || (!addr.IsPrivate() && !addr.IsLoopback()) {
		return Config{}, fmt.Errorf("%w: gateway_address must be a private or loopback IPv4 address", ErrInvalidConfig)
	}
	leaseID := strings.TrimSpace(cfg.LeaseID)
	if leaseID == "" || len(leaseID) > 128 {
		return Config{}, fmt.Errorf("%w: lease_id is required", ErrInvalidConfig)
	}
	if cfg.DrainTimeoutSeconds < 0 || cfg.DrainTimeoutSeconds > int(maxDrainTimeout/time.Second) {
		return Config{}, fmt.Errorf("%w: drain_timeout_seconds must be 0..%d", ErrInvalidConfig, int(maxDrainTimeout/time.Second))
	}
	spec := cfg.Policy
	spec.Transport = egresscore.TransportRestrictedGateway
	if spec.Upstream != nil {
		return Config{}, fmt.Errorf("%w: upstream proxy forwarding is not yet supported on restricted_gateway", ErrInvalidConfig)
	}
	compiled, err := egresscore.Compile(spec)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	out := cfg
	out.GatewayAddress = addr.String()
	out.LeaseID = leaseID
	out.Policy = spec
	out.Compiled = compiled
	return out, nil
}

// EncodeConfig validates, normalizes, and encodes cfg as bounded JSON.
func EncodeConfig(cfg Config) (string, error) {
	norm, err := Normalize(cfg)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(norm)
	if err != nil || len(raw) > maxConfigBytes {
		return "", fmt.Errorf("%w: encoded config exceeds %d bytes", ErrInvalidConfig, maxConfigBytes)
	}
	return string(raw), nil
}

// DecodeConfig strictly decodes JSON config (rejecting unknown fields and trailing data).
func DecodeConfig(raw string) (Config, error) {
	if len(raw) == 0 || len(raw) > maxConfigBytes {
		return Config{}, fmt.Errorf("%w: config size out of bounds", ErrInvalidConfig)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidConfig)
	}
	return Normalize(cfg)
}

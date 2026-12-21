package egressrelay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	maxRelayConfigBytes = 256 << 10 // 256 KiB
	maxRelaysPerConfig  = 64
	defaultDrainTimeout = 5 * time.Second
	maxDrainTimeout     = 30 * time.Second
)

// ServerConfig is the strict JSON configuration for cmd/sandbox-egress-relay.
type ServerConfig struct {
	ListenAddr          string             `json:"listen_addr"`
	DrainTimeoutSeconds int                `json:"drain_timeout_seconds,omitempty"`
	Relays              []RelayEntryConfig `json:"relays"`
}

// RelayEntryConfig declares one operator-owned relay and its file-backed secret.
type RelayEntryConfig struct {
	Name                         string   `json:"name"`
	UpstreamOrigin               string   `json:"upstream_origin"`
	AllowedMethods               []string `json:"allowed_methods,omitempty"`
	AllowedPathPrefixes          []string `json:"allowed_path_prefixes"`
	AuthType                     AuthType `json:"auth_type"`
	AuthHeader                   string   `json:"auth_header,omitempty"`
	AuthPrefix                   string   `json:"auth_prefix,omitempty"`
	SecretFile                   string   `json:"secret_file"`
	MaxConcurrent                int      `json:"max_concurrent,omitempty"`
	MaxQPS                       int      `json:"max_qps,omitempty"`
	MaxRequestBytes              int64    `json:"max_request_bytes,omitempty"`
	MaxResponseBytes             int64    `json:"max_response_bytes,omitempty"`
	MaxQueryBytes                int      `json:"max_query_bytes,omitempty"`
	RequestTimeoutSeconds        int      `json:"request_timeout_seconds,omitempty"`
	IdleTimeoutSeconds           int      `json:"idle_timeout_seconds,omitempty"`
	ResponseHeaderTimeoutSeconds int      `json:"response_header_timeout_seconds,omitempty"`
}

// CompiledServerConfig holds validated listener settings and compiled relays.
type CompiledServerConfig struct {
	ListenAddr   string
	DrainTimeout time.Duration
	Relays       []*CompiledRelay
}

// LoadServerConfigFile strictly parses and validates a relay JSON config file.
func LoadServerConfigFile(path string) (*CompiledServerConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open relay config: %w", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxRelayConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read relay config: %w", err)
	}
	if len(raw) > maxRelayConfigBytes {
		return nil, fmt.Errorf("%w: config exceeds %d bytes", ErrInvalidRelaySpec, maxRelayConfigBytes)
	}
	return ParseServerConfig(raw)
}

// ParseServerConfig strictly decodes JSON bytes (rejecting unknown fields and
// trailing tokens) and compiles every relay + FileSecretSource fail-closed.
func ParseServerConfig(raw []byte) (*CompiledServerConfig, error) {
	var cfg ServerConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: decode relay config: %v", ErrInvalidRelaySpec, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing content in relay config", ErrInvalidRelaySpec)
	}
	return CompileServerConfig(cfg)
}

// CompileServerConfig validates listener address (must be loopback or RFC1918
// private IP + explicit non-zero port), drain timeout, and all relay entries.
func CompileServerConfig(cfg ServerConfig) (*CompiledServerConfig, error) {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	ap, err := netip.ParseAddrPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: listen_addr %q must be <ip>:<port>", ErrInvalidRelaySpec, cfg.ListenAddr)
	}
	if ap.Port() == 0 {
		return nil, fmt.Errorf("%w: listen_addr port must be non-zero", ErrInvalidRelaySpec)
	}
	addr := ap.Addr().Unmap()
	if !addr.IsLoopback() && !addr.IsPrivate() {
		return nil, fmt.Errorf("%w: listen_addr %q must bind a loopback or private IP (not public/unspecified)", ErrInvalidRelaySpec, cfg.ListenAddr)
	}

	drainTimeout := defaultDrainTimeout
	if cfg.DrainTimeoutSeconds < 0 {
		return nil, fmt.Errorf("%w: drain_timeout_seconds must be non-negative", ErrInvalidRelaySpec)
	}
	if cfg.DrainTimeoutSeconds > 0 {
		drainTimeout = time.Duration(cfg.DrainTimeoutSeconds) * time.Second
		if drainTimeout > maxDrainTimeout {
			return nil, fmt.Errorf("%w: drain_timeout_seconds exceeds %ds", ErrInvalidRelaySpec, int(maxDrainTimeout/time.Second))
		}
	}

	if len(cfg.Relays) == 0 {
		return nil, fmt.Errorf("%w: at least one relay must be configured", ErrInvalidRelaySpec)
	}
	if len(cfg.Relays) > maxRelaysPerConfig {
		return nil, fmt.Errorf("%w: too many relays (%d > %d)", ErrInvalidRelaySpec, len(cfg.Relays), maxRelaysPerConfig)
	}

	seen := make(map[string]struct{}, len(cfg.Relays))
	compiled := make([]*CompiledRelay, 0, len(cfg.Relays))
	for _, entry := range cfg.Relays {
		src, err := NewFileSecretSource(entry.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("relay %q secret_file: %w", entry.Name, err)
		}
		if entry.RequestTimeoutSeconds < 0 || entry.IdleTimeoutSeconds < 0 || entry.ResponseHeaderTimeoutSeconds < 0 {
			return nil, fmt.Errorf("%w: relay %q timeout seconds must be non-negative", ErrInvalidRelaySpec, entry.Name)
		}
		spec := RelaySpec{
			Name:                entry.Name,
			UpstreamOrigin:      entry.UpstreamOrigin,
			AllowedMethods:      entry.AllowedMethods,
			AllowedPathPrefixes: entry.AllowedPathPrefixes,
			AuthType:            entry.AuthType,
			AuthHeader:          entry.AuthHeader,
			AuthPrefix:          entry.AuthPrefix,
			Limits: Limits{
				MaxConcurrent:         entry.MaxConcurrent,
				MaxQPS:                entry.MaxQPS,
				MaxRequestBytes:       entry.MaxRequestBytes,
				MaxResponseBytes:      entry.MaxResponseBytes,
				MaxQueryBytes:         entry.MaxQueryBytes,
				RequestTimeout:        time.Duration(entry.RequestTimeoutSeconds) * time.Second,
				IdleTimeout:           time.Duration(entry.IdleTimeoutSeconds) * time.Second,
				ResponseHeaderTimeout: time.Duration(entry.ResponseHeaderTimeoutSeconds) * time.Second,
			},
		}
		cr, err := Compile(spec, src)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[cr.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate relay name %q", ErrInvalidRelaySpec, cr.Name)
		}
		seen[cr.Name] = struct{}{}
		compiled = append(compiled, cr)
	}

	return &CompiledServerConfig{
		ListenAddr:   ap.String(),
		DrainTimeout: drainTimeout,
		Relays:       compiled,
	}, nil
}

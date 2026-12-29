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

// Config is the immutable startup configuration of one transparent egress
// gateway instance (per-slot Docker or shared/unprivileged Kubernetes).
type Config struct {
	GatewayAddress          string                    `json:"gateway_address,omitempty"`
	ListenAddress           string                    `json:"listen_address,omitempty"`
	AdvertisedAddress       string                    `json:"advertised_address,omitempty"`
	DNSPort                 int                       `json:"dns_port,omitempty"`
	HTTPPort                int                       `json:"http_port,omitempty"`
	HTTPSPort               int                       `json:"https_port,omitempty"`
	LeaseID                 string                    `json:"lease_id"`
	TenantID                string                    `json:"tenant_id,omitempty"`
	WorkspaceID             string                    `json:"workspace_id,omitempty"`
	SlotID                  string                    `json:"slot_id,omitempty"`
	DrainTimeoutSeconds     int                       `json:"drain_timeout_seconds,omitempty"`
	UpstreamCredentialsFile string                    `json:"upstream_credentials_file,omitempty"`
	UpstreamCAFile          string                    `json:"upstream_ca_file,omitempty"`
	MetricsListenAddress    string                    `json:"metrics_listen_address,omitempty"`
	Policy                  egresscore.PolicySpec     `json:"policy"`
	Compiled                egresscore.CompiledPolicy `json:"-"`
}

// EffectiveListenAddress returns the IPv4 address bound by DNS/HTTP/TLS listeners.
func (c Config) EffectiveListenAddress() string {
	if strings.TrimSpace(c.ListenAddress) != "" {
		return strings.TrimSpace(c.ListenAddress)
	}
	return strings.TrimSpace(c.GatewayAddress)
}

// EffectiveAdvertisedAddress returns the IPv4 address returned in synthetic DNS A answers.
func (c Config) EffectiveAdvertisedAddress() string {
	if strings.TrimSpace(c.AdvertisedAddress) != "" {
		return strings.TrimSpace(c.AdvertisedAddress)
	}
	return strings.TrimSpace(c.GatewayAddress)
}

// EffectiveHealthcheckAddress returns the local IPv4 address dialed by Healthcheck.
func (c Config) EffectiveHealthcheckAddress() string {
	listen := c.EffectiveListenAddress()
	if listen == "0.0.0.0" {
		return "127.0.0.1"
	}
	return listen
}

// EffectiveDNSPort returns the listening DNS port (default 53).
func (c Config) EffectiveDNSPort() int {
	if c.DNSPort > 0 {
		return c.DNSPort
	}
	return DNSPort
}

// EffectiveHTTPPort returns the listening HTTP port (default 80).
func (c Config) EffectiveHTTPPort() int {
	if c.HTTPPort > 0 {
		return c.HTTPPort
	}
	return HTTPPort
}

// EffectiveHTTPSPort returns the listening TLS/HTTPS port (default 443).
func (c Config) EffectiveHTTPSPort() int {
	if c.HTTPSPort > 0 {
		return c.HTTPSPort
	}
	return TLSPort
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
	rawGW := strings.TrimSpace(cfg.GatewayAddress)
	rawListen := strings.TrimSpace(cfg.ListenAddress)
	rawAdv := strings.TrimSpace(cfg.AdvertisedAddress)

	if rawGW != "" {
		gwAddr, err := netip.ParseAddr(rawGW)
		if err != nil || !gwAddr.Is4() || (!gwAddr.IsPrivate() && !gwAddr.IsLoopback()) {
			return Config{}, fmt.Errorf("%w: gateway_address must be a private or loopback IPv4 address", ErrInvalidConfig)
		}
		rawGW = gwAddr.String()
		if rawListen == "" {
			rawListen = rawGW
		}
		if rawAdv == "" {
			rawAdv = rawGW
		}
	}
	if rawListen == "" || rawAdv == "" {
		return Config{}, fmt.Errorf("%w: gateway_address (or both listen_address and advertised_address) is required", ErrInvalidConfig)
	}
	listenAddr, err := netip.ParseAddr(rawListen)
	if err != nil || !listenAddr.Is4() || (!listenAddr.IsPrivate() && !listenAddr.IsLoopback() && !listenAddr.IsUnspecified()) {
		return Config{}, fmt.Errorf("%w: listen_address must be a private, loopback, or 0.0.0.0 IPv4 address", ErrInvalidConfig)
	}
	advAddr, err := netip.ParseAddr(rawAdv)
	if err != nil || !advAddr.Is4() || (!advAddr.IsPrivate() && !advAddr.IsLoopback()) {
		return Config{}, fmt.Errorf("%w: advertised_address must be a private or loopback IPv4 address", ErrInvalidConfig)
	}

	if cfg.DNSPort < 0 || cfg.DNSPort > 65535 || cfg.HTTPPort < 0 || cfg.HTTPPort > 65535 || cfg.HTTPSPort < 0 || cfg.HTTPSPort > 65535 {
		return Config{}, fmt.Errorf("%w: listener ports must be in 0..65535", ErrInvalidConfig)
	}
	effDNS := cfg.EffectiveDNSPort()
	effHTTP := cfg.EffectiveHTTPPort()
	effHTTPS := cfg.EffectiveHTTPSPort()
	if effDNS == effHTTP || effDNS == effHTTPS || effHTTP == effHTTPS {
		return Config{}, fmt.Errorf("%w: dns_port, http_port, and https_port must be distinct", ErrInvalidConfig)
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
	compiled, err := egresscore.Compile(spec)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	credsFile := strings.TrimSpace(cfg.UpstreamCredentialsFile)
	caFile := strings.TrimSpace(cfg.UpstreamCAFile)
	if credsFile != "" {
		if compiled.Upstream() == nil {
			return Config{}, fmt.Errorf("%w: upstream_credentials_file requires policy.upstream", ErrInvalidConfig)
		}
		if !strings.HasPrefix(credsFile, "/") {
			return Config{}, fmt.Errorf("%w: upstream_credentials_file must be an absolute path", ErrInvalidConfig)
		}
	}
	if caFile != "" {
		if compiled.Upstream() == nil || compiled.Upstream().Scheme != "https" {
			return Config{}, fmt.Errorf("%w: upstream_ca_file requires an https upstream proxy", ErrInvalidConfig)
		}
		if !strings.HasPrefix(caFile, "/") {
			return Config{}, fmt.Errorf("%w: upstream_ca_file must be an absolute path", ErrInvalidConfig)
		}
	}
	metricsAddr := strings.TrimSpace(cfg.MetricsListenAddress)
	if metricsAddr != "" {
		ap, apErr := netip.ParseAddrPort(metricsAddr)
		if apErr != nil || ap.Port() == 0 {
			return Config{}, fmt.Errorf("%w: metrics_listen_address must be <ip>:<port>", ErrInvalidConfig)
		}
		mAddr := ap.Addr().Unmap()
		if !mAddr.IsLoopback() && !mAddr.IsPrivate() && !mAddr.IsUnspecified() {
			return Config{}, fmt.Errorf("%w: metrics_listen_address must bind loopback, private, or unspecified IP", ErrInvalidConfig)
		}
	}

	out := cfg
	out.GatewayAddress = rawGW
	if out.GatewayAddress == "" {
		out.GatewayAddress = advAddr.String()
	}
	out.ListenAddress = listenAddr.String()
	out.AdvertisedAddress = advAddr.String()
	out.LeaseID = leaseID
	out.UpstreamCredentialsFile = credsFile
	out.UpstreamCAFile = caFile
	out.MetricsListenAddress = metricsAddr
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

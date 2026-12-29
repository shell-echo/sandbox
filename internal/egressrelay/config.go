package egressrelay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressproxy"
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

// OAuth2M2MEntryConfig configures OAuth 2.0 client_credentials token fetching for a relay.
type OAuth2M2MEntryConfig struct {
	TokenURL         string   `json:"token_url"`
	ClientID         string   `json:"client_id"`
	ClientSecretFile string   `json:"client_secret_file"`
	Scopes           []string `json:"scopes,omitempty"`
	Audience         string   `json:"audience,omitempty"`
	CAFile           string   `json:"ca_file,omitempty"`
}

// SigV4EntryConfig configures AWS Signature V4 signing outside the sandbox.
type SigV4EntryConfig struct {
	Region          string `json:"region"`
	Service         string `json:"service"`
	CredentialsFile string `json:"credentials_file"`
}

// RelayEntryConfig declares one operator-owned relay and its credential source
// (mutually exclusive: secret_file, oauth2_m2m, or sigv4).
type RelayEntryConfig struct {
	Name                         string                   `json:"name"`
	UpstreamOrigin               string                   `json:"upstream_origin"`
	PinnedPrivateIP              string                   `json:"pinned_private_ip,omitempty"`
	AllowInternalHostname        bool                     `json:"allow_internal_hostname,omitempty"`
	CAFile                       string                   `json:"ca_file,omitempty"`
	UpstreamProxy                *egresscore.UpstreamSpec `json:"upstream_proxy,omitempty"`
	UpstreamCredentialsFile      string                   `json:"upstream_credentials_file,omitempty"`
	UpstreamCAFile               string                   `json:"upstream_ca_file,omitempty"`
	AllowedMethods               []string                 `json:"allowed_methods,omitempty"`
	AllowedPathPrefixes          []string                 `json:"allowed_path_prefixes"`
	AuthType                     AuthType                 `json:"auth_type"`
	AuthHeader                   string                   `json:"auth_header,omitempty"`
	AuthPrefix                   string                   `json:"auth_prefix,omitempty"`
	SecretFile                   string                   `json:"secret_file,omitempty"`
	OAuth2M2M                    *OAuth2M2MEntryConfig    `json:"oauth2_m2m,omitempty"`
	SigV4                        *SigV4EntryConfig        `json:"sigv4,omitempty"`
	MaxConcurrent                int                      `json:"max_concurrent,omitempty"`
	MaxQPS                       int                      `json:"max_qps,omitempty"`
	MaxRequestBytes              int64                    `json:"max_request_bytes,omitempty"`
	MaxResponseBytes             int64                    `json:"max_response_bytes,omitempty"`
	MaxQueryBytes                int                      `json:"max_query_bytes,omitempty"`
	RequestTimeoutSeconds        int                      `json:"request_timeout_seconds,omitempty"`
	IdleTimeoutSeconds           int                      `json:"idle_timeout_seconds,omitempty"`
	ResponseHeaderTimeoutSeconds int                      `json:"response_header_timeout_seconds,omitempty"`
}

type fileCloudCredentials struct {
	path     string
	sourceID string
}

func newFileCloudCredentials(path string) (*fileCloudCredentials, error) {
	// Validate strict O_NOFOLLOW regular file + mode 0400/0600 + JSON schema at startup.
	src, err := NewFileSecretSource(path)
	if err != nil {
		return nil, err
	}
	raw, err := src.Load(context.Background())
	if err != nil {
		return nil, err
	}
	var parsed struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token,omitempty"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("%w: decode sigv4 credentials_file: %v", ErrInvalidRelaySpec, err)
	}
	if strings.TrimSpace(parsed.AccessKeyID) == "" || strings.TrimSpace(parsed.SecretAccessKey) == "" {
		return nil, fmt.Errorf("%w: sigv4 credentials_file requires access_key_id and secret_access_key", ErrInvalidRelaySpec)
	}
	sum := sha256.Sum256([]byte("file-sigv4|" + path))
	return &fileCloudCredentials{path: path, sourceID: "file-sigv4:sha256:" + hex.EncodeToString(sum[:16])}, nil
}

func (f *fileCloudCredentials) ID() string { return f.sourceID }

func (f *fileCloudCredentials) LoadCredentials(ctx context.Context) (CloudSTSCredentials, error) {
	src, err := NewFileSecretSource(f.path)
	if err != nil {
		return CloudSTSCredentials{}, fmt.Errorf("%w: %v", ErrSecretUnavailable, err)
	}
	raw, err := src.Load(ctx)
	if err != nil {
		return CloudSTSCredentials{}, err
	}
	var parsed struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token,omitempty"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return CloudSTSCredentials{}, fmt.Errorf("%w: decode sigv4 credentials: %v", ErrSecretUnavailable, err)
	}
	return CloudSTSCredentials{
		AccessKeyID:     parsed.AccessKeyID,
		SecretAccessKey: parsed.SecretAccessKey,
		SessionToken:    parsed.SessionToken,
	}, nil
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
		authSources := 0
		if strings.TrimSpace(entry.SecretFile) != "" {
			authSources++
		}
		if entry.OAuth2M2M != nil {
			authSources++
		}
		if entry.SigV4 != nil {
			authSources++
		}
		if authSources != 1 {
			return nil, fmt.Errorf("%w: relay %q must configure exactly one of secret_file, oauth2_m2m, or sigv4", ErrInvalidRelaySpec, entry.Name)
		}

		var src SecretSource
		var sigv4Signer *SigV4RequestSigner
		switch {
		case strings.TrimSpace(entry.SecretFile) != "":
			if entry.AuthType == AuthTypeSigV4 {
				return nil, fmt.Errorf("%w: relay %q auth_type=aws_sigv4 requires sigv4 block", ErrInvalidRelaySpec, entry.Name)
			}
			var err error
			src, err = NewFileSecretSource(entry.SecretFile)
			if err != nil {
				return nil, fmt.Errorf("relay %q secret_file: %w", entry.Name, err)
			}
		case entry.OAuth2M2M != nil:
			if entry.AuthType == AuthTypeSigV4 {
				return nil, fmt.Errorf("%w: relay %q oauth2_m2m cannot be combined with auth_type=aws_sigv4", ErrInvalidRelaySpec, entry.Name)
			}
			clientSec, err := NewFileSecretSource(entry.OAuth2M2M.ClientSecretFile)
			if err != nil {
				return nil, fmt.Errorf("relay %q oauth2_m2m.client_secret_file: %w", entry.Name, err)
			}
			var tokenCAs *x509.CertPool
			if ca := strings.TrimSpace(entry.OAuth2M2M.CAFile); ca != "" {
				tokenCAs, err = egressproxy.LoadCACertPoolFile(ca)
				if err != nil {
					return nil, fmt.Errorf("relay %q oauth2_m2m.ca_file: %w", entry.Name, err)
				}
			}
			src, err = NewOAuth2M2MSecretSource(OAuth2M2MConfig{
				TokenURL:     entry.OAuth2M2M.TokenURL,
				ClientID:     entry.OAuth2M2M.ClientID,
				ClientSecret: clientSec,
				Scopes:       entry.OAuth2M2M.Scopes,
				Audience:     entry.OAuth2M2M.Audience,
				RootCAs:      tokenCAs,
			})
			if err != nil {
				return nil, fmt.Errorf("relay %q oauth2_m2m: %w", entry.Name, err)
			}
		case entry.SigV4 != nil:
			if entry.AuthType != AuthTypeSigV4 {
				return nil, fmt.Errorf("%w: relay %q sigv4 block requires auth_type=aws_sigv4", ErrInvalidRelaySpec, entry.Name)
			}
			originHost, originPort, _, err := parseStrictHTTPSOriginWithMode(entry.UpstreamOrigin, entry.AllowInternalHostname)
			if err != nil {
				return nil, fmt.Errorf("%w: relay %q upstream_origin: %v", ErrInvalidRelaySpec, entry.Name, err)
			}
			allowedAuthority := originHost
			if originPort != 443 {
				allowedAuthority = fmt.Sprintf("%s:%d", originHost, originPort)
			}
			methods, _, err := compileAllowedMethods(entry.AllowedMethods)
			if err != nil {
				return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, entry.Name, err)
			}
			prefixes, err := compileAllowedPathPrefixes(entry.AllowedPathPrefixes)
			if err != nil {
				return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidRelaySpec, entry.Name, err)
			}
			creds, err := newFileCloudCredentials(entry.SigV4.CredentialsFile)
			if err != nil {
				return nil, fmt.Errorf("relay %q sigv4.credentials_file: %w", entry.Name, err)
			}
			sigv4Signer, err = NewSigV4RequestSigner(SigV4SessionPolicy{
				AllowedHost:         allowedAuthority,
				Region:              entry.SigV4.Region,
				Service:             entry.SigV4.Service,
				AllowedMethods:      methods,
				AllowedPathPrefixes: prefixes,
			}, creds, nil)
			if err != nil {
				return nil, fmt.Errorf("relay %q sigv4: %w", entry.Name, err)
			}
		}

		if entry.RequestTimeoutSeconds < 0 || entry.IdleTimeoutSeconds < 0 || entry.ResponseHeaderTimeoutSeconds < 0 {
			return nil, fmt.Errorf("%w: relay %q timeout seconds must be non-negative", ErrInvalidRelaySpec, entry.Name)
		}
		spec := RelaySpec{
			Name:                    entry.Name,
			UpstreamOrigin:          entry.UpstreamOrigin,
			PinnedPrivateIP:         entry.PinnedPrivateIP,
			AllowInternalHostname:   entry.AllowInternalHostname,
			CAFile:                  entry.CAFile,
			UpstreamProxy:           entry.UpstreamProxy,
			UpstreamCredentialsFile: entry.UpstreamCredentialsFile,
			UpstreamCAFile:          entry.UpstreamCAFile,
			AllowedMethods:          entry.AllowedMethods,
			AllowedPathPrefixes:     entry.AllowedPathPrefixes,
			AuthType:                entry.AuthType,
			AuthHeader:              entry.AuthHeader,
			AuthPrefix:              entry.AuthPrefix,
			SigV4Signer:             sigv4Signer,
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

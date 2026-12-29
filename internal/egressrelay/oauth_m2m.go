package egressrelay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

const (
	maxOAuthTokenResponseBytes = 64 << 10
	defaultOAuthRefreshMargin  = 30 * time.Second
	defaultOAuthHTTPTimeout    = 10 * time.Second
)

// OAuth2M2MConfig configures an OAuth 2.0 client_credentials SecretSource that
// fetches and caches short-lived access tokens strictly outside the sandbox.
type OAuth2M2MConfig struct {
	TokenURL      string
	ClientID      string
	ClientSecret  SecretSource
	Scopes        []string
	Audience      string
	RefreshMargin time.Duration
	RootCAs       *x509.CertPool
	HTTPClient    *http.Client
	AllowInsecure bool // test-only: permit http:// loopback test servers
	Now           func() time.Time
}

// OAuth2M2MSecretSource implements SecretSource with single-flight OAuth 2.0
// M2M token refresh so client secrets never enter the sandbox container.
type OAuth2M2MSecretSource struct {
	cfg      OAuth2M2MConfig
	sourceID string

	mu          sync.Mutex
	cachedToken string
	expiresAt   time.Time
}

// NewOAuth2M2MSecretSource validates cfg and constructs a fail-closed OAuth 2.0
// client_credentials SecretSource.
func NewOAuth2M2MSecretSource(cfg OAuth2M2MConfig) (*OAuth2M2MSecretSource, error) {
	tokenURL := strings.TrimSpace(cfg.TokenURL)
	parsed, err := url.Parse(tokenURL)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("%w: invalid oauth2 token_url", ErrInvalidRelaySpec)
	}
	if parsed.Scheme != "https" {
		if !cfg.AllowInsecure || parsed.Scheme != "http" || !isLoopbackHostname(parsed.Hostname()) {
			return nil, fmt.Errorf("%w: oauth2 token_url must use https (http permitted only for loopback with AllowInsecure)", ErrInvalidRelaySpec)
		}
	}
	cfg.TokenURL = tokenURL
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: oauth2 client_id is required", ErrInvalidRelaySpec)
	}
	if cfg.ClientSecret == nil || strings.TrimSpace(cfg.ClientSecret.ID()) == "" {
		return nil, fmt.Errorf("%w: oauth2 client_secret source is required", ErrInvalidRelaySpec)
	}
	if cfg.RefreshMargin <= 0 {
		cfg.RefreshMargin = defaultOAuthRefreshMargin
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if cfg.HTTPClient == nil {
		var transport http.RoundTripper
		if !cfg.AllowInsecure {
			tokenHost, normErr := egresscore.NormalizeHost(parsed.Hostname())
			if normErr != nil {
				return nil, fmt.Errorf("%w: oauth2 token_url host %q blocked", ErrInvalidRelaySpec, parsed.Hostname())
			}
			tokenPort := uint16(443)
			if ps := parsed.Port(); ps != "" {
				p, pErr := strconv.Atoi(ps)
				if pErr != nil || p < 1 || p > 65535 {
					return nil, fmt.Errorf("%w: invalid oauth2 token_url port %q", ErrInvalidRelaySpec, ps)
				}
				tokenPort = uint16(p)
			}
			tokenPolicy, pErr := egresscore.Compile(egresscore.PolicySpec{
				Ref:          "oauth2-token-endpoint",
				Transport:    egresscore.TransportRelayOrigin,
				Mode:         egresscore.ModeAllowlist,
				AllowedHosts: []string{tokenHost},
				AllowedPorts: []uint16{tokenPort},
			})
			if pErr != nil {
				return nil, fmt.Errorf("%w: oauth2 token policy: %v", ErrInvalidRelaySpec, pErr)
			}
			rawDialer := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 15 * time.Second}
			transport = &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return tokenPolicy.DialContext(ctx, net.DefaultResolver, rawDialer, tokenHost, tokenPort)
				},
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					ServerName: tokenHost,
					RootCAs:    cfg.RootCAs,
				},
			}
		}
		cfg.HTTPClient = &http.Client{
			Timeout:       defaultOAuthHTTPTimeout,
			Transport:     transport,
			CheckRedirect: noRedirect,
		}
	} else {
		cloned := *cfg.HTTPClient
		if cloned.Timeout <= 0 {
			cloned.Timeout = defaultOAuthHTTPTimeout
		}
		cloned.CheckRedirect = noRedirect
		cfg.HTTPClient = &cloned
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("oauth2-m2m|%s|%s|%s|%s",
		cfg.TokenURL, cfg.ClientID, cfg.ClientSecret.ID(), strings.Join(cfg.Scopes, ","))))
	return &OAuth2M2MSecretSource{
		cfg:      cfg,
		sourceID: "oauth2-m2m:sha256:" + hex.EncodeToString(sum[:16]),
	}, nil
}

// ID returns a deterministic non-sensitive digest identifier.
func (s *OAuth2M2MSecretSource) ID() string {
	if s == nil {
		return ""
	}
	return s.sourceID
}

// Load returns a valid cached access token or refreshes one via client_credentials.
func (s *OAuth2M2MSecretSource) Load(ctx context.Context) (string, error) {
	if s == nil {
		return "", fmt.Errorf("%w: nil oauth2 m2m secret source", ErrSecretUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrSecretUnavailable, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.cfg.Now()
	if s.cachedToken != "" && now.Add(s.cfg.RefreshMargin).Before(s.expiresAt) {
		return s.cachedToken, nil
	}

	clientSecret, err := s.cfg.ClientSecret.Load(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: load oauth2 client secret: %v", ErrSecretUnavailable, err)
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", s.cfg.ClientID)
	form.Set("client_secret", clientSecret)
	if len(s.cfg.Scopes) > 0 {
		form.Set("scope", strings.Join(s.cfg.Scopes, " "))
	}
	if strings.TrimSpace(s.cfg.Audience) != "" {
		form.Set("audience", strings.TrimSpace(s.cfg.Audience))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: build token request: %v", ErrSecretUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: request oauth2 token: %v", ErrSecretUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthTokenResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("%w: read oauth2 token response: %v", ErrSecretUnavailable, err)
	}
	if len(raw) > maxOAuthTokenResponseBytes {
		return "", fmt.Errorf("%w: oauth2 token response exceeds size cap", ErrSecretUnavailable)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: oauth2 token endpoint returned HTTP %d", ErrSecretUnavailable, resp.StatusCode)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("%w: decode oauth2 token response: %v", ErrSecretUnavailable, err)
	}
	token, err := sanitizeSecretBytes([]byte(parsed.AccessToken))
	if err != nil {
		return "", err
	}
	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	s.cachedToken = token
	s.expiresAt = now.Add(ttl)
	return token, nil
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

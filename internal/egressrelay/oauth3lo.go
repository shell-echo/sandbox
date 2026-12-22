package egressrelay

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrAuthorizationRequired is returned when an agent sandbox requires
	// third-party user OAuth consent before activating a delegated token.
	ErrAuthorizationRequired = errors.New("resource authorization required")
	// ErrSessionBindingMismatch indicates an OAuth login/consent CSRF attempt
	// where the completing user or state does not match the bound session.
	ErrSessionBindingMismatch = errors.New("oauth session binding mismatch")
	// ErrDeviceCodeExpired indicates an RFC 8628 device authorization expired.
	ErrDeviceCodeExpired = errors.New("device authorization code expired")
)

// OAuth3LOProviderConfig declares one external OAuth 2.0 provider supporting
// Auth Code + PKCE (Web/IDE) and/or RFC 8628 DeviceCode (headless CLI sandboxes).
type OAuth3LOProviderConfig struct {
	ProviderID       string
	ClientID         string
	AuthorizationURL string
	VerificationURI  string
	CallbackURL      string
	AllowedScopes    []string
	PendingTTL       time.Duration
}

// ResourceAuthorizationRequiredError is a structured 403 payload returned
// atomically when a delegated user has not yet consented to the requested scopes.
type ResourceAuthorizationRequiredError struct {
	ProviderID       string   `json:"provider_id"`
	AuthorizationURL string   `json:"authorization_url,omitempty"`
	SessionURI       string   `json:"session_uri"`
	State            string   `json:"state,omitempty"`
	UserCode         string   `json:"user_code,omitempty"`
	VerificationURI  string   `json:"verification_uri,omitempty"`
	RequiredScopes   []string `json:"required_scopes"`
}

func (e *ResourceAuthorizationRequiredError) Error() string {
	return fmt.Sprintf("%v: provider=%s session_uri=%s", ErrAuthorizationRequired, e.ProviderID, e.SessionURI)
}

func (e *ResourceAuthorizationRequiredError) Unwrap() error { return ErrAuthorizationRequired }

type pending3LOSession struct {
	sessionURI    string
	providerID    string
	tenantID      string
	userID        string
	state         string
	codeVerifier  string
	codeChallenge string
	deviceCode    string
	userCode      string
	scopes        []string
	expiresAt     time.Time
	completed     bool
}

type granted3LOToken struct {
	accessToken string
	scopes      []string
	expiresAt   time.Time
}

// OAuth3LOBroker manages server-side third-party OAuth 2.0 user delegation
// (PKCE + mandatory CompleteResourceTokenAuth session binding + RFC 8628
// DeviceCode) so refresh tokens and client secrets never enter sandboxes.
type OAuth3LOBroker struct {
	mu        sync.Mutex
	providers map[string]OAuth3LOProviderConfig
	pending   map[string]*pending3LOSession
	tokens    map[string]granted3LOToken
	now       func() time.Time
}

// NewOAuth3LOBroker constructs an OAuth 2.0 3LO delegation broker.
func NewOAuth3LOBroker(now func() time.Time) *OAuth3LOBroker {
	if now == nil {
		now = time.Now
	}
	return &OAuth3LOBroker{
		providers: make(map[string]OAuth3LOProviderConfig),
		pending:   make(map[string]*pending3LOSession),
		tokens:    make(map[string]granted3LOToken),
		now:       now,
	}
}

const (
	maxOAuth3LOPendingTTL     = time.Hour
	maxOAuth3LOPendingEntries = 1024
	maxOAuth3LOTokens         = 4096
)

// RegisterProvider registers a validated OAuth 2.0 3LO provider.
func (b *OAuth3LOBroker) RegisterProvider(cfg OAuth3LOProviderConfig) error {
	cfg.ProviderID = strings.TrimSpace(cfg.ProviderID)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if cfg.ProviderID == "" || cfg.ClientID == "" {
		return fmt.Errorf("%w: oauth3lo provider_id and client_id are required", ErrInvalidRelaySpec)
	}
	if cfg.AuthorizationURL != "" {
		if err := validateHTTPSURL(cfg.AuthorizationURL); err != nil {
			return fmt.Errorf("%w: invalid authorization_url: %v", ErrInvalidRelaySpec, err)
		}
	}
	if cfg.VerificationURI != "" {
		if err := validateHTTPSURL(cfg.VerificationURI); err != nil {
			return fmt.Errorf("%w: invalid verification_uri: %v", ErrInvalidRelaySpec, err)
		}
	}
	if cfg.CallbackURL != "" {
		if err := validateHTTPSURL(cfg.CallbackURL); err != nil {
			return fmt.Errorf("%w: invalid callback_url: %v", ErrInvalidRelaySpec, err)
		}
	}
	if cfg.PendingTTL <= 0 {
		cfg.PendingTTL = 10 * time.Minute
	}
	if cfg.PendingTTL > maxOAuth3LOPendingTTL {
		cfg.PendingTTL = maxOAuth3LOPendingTTL
	}
	b.mu.Lock()
	b.providers[cfg.ProviderID] = cfg
	b.mu.Unlock()
	return nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("must be a clean https URL without embedded credentials")
	}
	return nil
}

func (b *OAuth3LOBroker) gcLocked(now time.Time) {
	for k, sess := range b.pending {
		if sess.completed || !now.Before(sess.expiresAt) {
			delete(b.pending, k)
		}
	}
	for k, tok := range b.tokens {
		if !now.Before(tok.expiresAt) {
			delete(b.tokens, k)
		}
	}
}

func tokenKey(tenantID, userID, providerID string) string {
	return tenantID + "\x00" + userID + "\x00" + providerID
}

func randomHexToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func pkceChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ResolveOrInitiatePKCE returns an active delegated access token for
// (tenantID, userID, providerID) covering scopes, or returns a structured
// *ResourceAuthorizationRequiredError containing a PKCE S256 authorization URL
// and session_uri bound strictly to (tenantID, userID, state).
func (b *OAuth3LOBroker) ResolveOrInitiatePKCE(tenantID, userID, providerID string, scopes []string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	prov, ok := b.providers[providerID]
	if !ok {
		return "", fmt.Errorf("%w: unknown oauth3lo provider %q", ErrInvalidRelaySpec, providerID)
	}
	if err := validateRequestedScopes(prov.AllowedScopes, scopes); err != nil {
		return "", err
	}

	now := b.now().UTC()
	b.gcLocked(now)
	if tok, exists := b.tokens[tokenKey(tenantID, userID, providerID)]; exists && now.Before(tok.expiresAt) && coversScopes(tok.scopes, scopes) {
		return tok.accessToken, nil
	}
	if len(b.pending) >= maxOAuth3LOPendingEntries {
		return "", fmt.Errorf("%w: pending oauth3lo session capacity exceeded", ErrSecretUnavailable)
	}
	parsedAuthURL, err := url.Parse(prov.AuthorizationURL)
	if err != nil || parsedAuthURL.Scheme != "https" || parsedAuthURL.Host == "" {
		return "", fmt.Errorf("%w: provider missing valid https authorization_url", ErrInvalidRelaySpec)
	}

	sessionURI, err := randomHexToken(16)
	if err != nil {
		return "", err
	}
	state, err := randomHexToken(16)
	if err != nil {
		return "", err
	}
	verifier, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	challenge := pkceChallengeS256(verifier)
	sessionURIRef := "urn:sandbox:oauth-session:" + sessionURI

	b.pending[sessionURIRef] = &pending3LOSession{
		sessionURI:    sessionURIRef,
		providerID:    providerID,
		tenantID:      tenantID,
		userID:        userID,
		state:         state,
		codeVerifier:  verifier,
		codeChallenge: challenge,
		scopes:        append([]string(nil), scopes...),
		expiresAt:     now.Add(prov.PendingTTL),
	}

	q := parsedAuthURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", prov.ClientID)
	if prov.CallbackURL != "" {
		q.Set("redirect_uri", prov.CallbackURL)
	}
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	parsedAuthURL.RawQuery = q.Encode()
	authURL := parsedAuthURL.String()

	return "", &ResourceAuthorizationRequiredError{
		ProviderID:       providerID,
		AuthorizationURL: authURL,
		SessionURI:       sessionURIRef,
		State:            state,
		RequiredScopes:   append([]string(nil), scopes...),
	}
}

// StartDeviceAuthorization initiates an RFC 8628 DeviceCode flow for headless
// CLI/coding sandboxes that cannot host an interactive OAuth redirect callback.
func (b *OAuth3LOBroker) StartDeviceAuthorization(tenantID, userID, providerID string, scopes []string) (*ResourceAuthorizationRequiredError, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	prov, ok := b.providers[providerID]
	if !ok {
		return nil, fmt.Errorf("%w: unknown oauth3lo provider %q", ErrInvalidRelaySpec, providerID)
	}
	if err := validateRequestedScopes(prov.AllowedScopes, scopes); err != nil {
		return nil, err
	}
	now := b.now().UTC()
	b.gcLocked(now)
	if len(b.pending) >= maxOAuth3LOPendingEntries {
		return nil, fmt.Errorf("%w: pending oauth3lo session capacity exceeded", ErrSecretUnavailable)
	}
	devCode, err := randomHexToken(16)
	if err != nil {
		return nil, err
	}
	rawUserCode, err := randomHexToken(4)
	if err != nil {
		return nil, err
	}
	userCode := strings.ToUpper(rawUserCode[:4] + "-" + rawUserCode[4:8])
	sessionURIRef := "urn:sandbox:oauth-device:" + devCode

	b.pending[sessionURIRef] = &pending3LOSession{
		sessionURI: sessionURIRef,
		providerID: providerID,
		tenantID:   tenantID,
		userID:     userID,
		deviceCode: devCode,
		userCode:   userCode,
		scopes:     append([]string(nil), scopes...),
		expiresAt:  now.Add(prov.PendingTTL),
	}

	return &ResourceAuthorizationRequiredError{
		ProviderID:      providerID,
		SessionURI:      sessionURIRef,
		UserCode:        userCode,
		VerificationURI: prov.VerificationURI,
		RequiredScopes:  append([]string(nil), scopes...),
	}, nil
}

// CompleteResourceTokenAuth enforces mandatory Session Binding (matching
// tenantID, authenticated userID, and state/userCode) to defeat OAuth
// login/consent CSRF before storing the minted short-lived access token.
func (b *OAuth3LOBroker) CompleteResourceTokenAuth(sessionURI, tenantID, userID, stateOrUserCode, accessToken string, ttl time.Duration) error {
	cleanToken, err := sanitizeSecretBytes([]byte(accessToken))
	if err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	sess, ok := b.pending[sessionURI]
	if !ok || sess.completed {
		return fmt.Errorf("%w: unknown or already consumed session_uri", ErrSessionBindingMismatch)
	}
	now := b.now().UTC()
	if !now.Before(sess.expiresAt) {
		delete(b.pending, sessionURI)
		return ErrDeviceCodeExpired
	}
	if sess.tenantID != tenantID || sess.userID != userID {
		return fmt.Errorf("%w: authenticated principal does not match session binding", ErrSessionBindingMismatch)
	}
	if sess.state != "" && sess.state != stateOrUserCode {
		return fmt.Errorf("%w: oauth state mismatch", ErrSessionBindingMismatch)
	}
	if sess.userCode != "" && !strings.EqualFold(sess.userCode, strings.TrimSpace(stateOrUserCode)) {
		return fmt.Errorf("%w: device user_code mismatch", ErrSessionBindingMismatch)
	}

	sess.completed = true
	delete(b.pending, sessionURI)
	b.gcLocked(now)
	if len(b.tokens) >= maxOAuth3LOTokens {
		return fmt.Errorf("%w: oauth3lo token cache capacity exceeded", ErrSecretUnavailable)
	}
	b.tokens[tokenKey(sess.tenantID, sess.userID, sess.providerID)] = granted3LOToken{
		accessToken: cleanToken,
		scopes:      append([]string(nil), sess.scopes...),
		expiresAt:   now.Add(ttl),
	}
	return nil
}

func validateRequestedScopes(allowed, requested []string) error {
	if len(requested) == 0 {
		return fmt.Errorf("%w: at least one scope is required", ErrInvalidRelaySpec)
	}
	if len(allowed) == 0 {
		return nil
	}
	for _, sc := range requested {
		if !slices.Contains(allowed, sc) {
			return fmt.Errorf("%w: scope %q is not permitted by provider policy", ErrInvalidRelaySpec, sc)
		}
	}
	return nil
}

func coversScopes(granted, required []string) bool {
	for _, r := range required {
		if !slices.Contains(granted, r) {
			return false
		}
	}
	return true
}

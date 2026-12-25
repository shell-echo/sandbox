package middleware

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/server/api/gonic"
)

const (
	maxLocalAuthFileBytes = 64 << 10
	principalContextKey   = "sandbox.local.principal"

	ScopeInstancesAdmin     = "instances:admin"
	ScopeComposableRd       = "composable:read"
	ScopeComposableRW       = "composable:rw"
	ScopeComposableGrt      = "composable:grant"
	ScopeComposableGrtView  = "composable:grant:view"
	ScopeComposableMetering = "composable:metering"
)

// Principal represents an authenticated Local control-plane caller.
type Principal struct {
	Subject  string
	TenantID string
	Scopes   map[string]bool
}

// HasScope reports whether p holds the required scope.
func (p Principal) HasScope(scope string) bool {
	return p.Scopes != nil && p.Scopes[scope]
}

type authCredentialsFile struct {
	Version    int                   `json:"version"`
	Principals []authPrincipalRecord `json:"principals"`
}

type authPrincipalRecord struct {
	Subject     string   `json:"subject"`
	TenantID    string   `json:"tenant_id"`
	TokenSHA256 string   `json:"token_sha256"`
	Scopes      []string `json:"scopes"`
}

type storedPrincipal struct {
	tokenHash [32]byte
	principal Principal
}

// LocalAuthenticator verifies Bearer tokens against SHA-256 hashes loaded from
// a mode-0600 credentials file using constant-time comparison, and supports
// atomic Reload() without dropping in-flight verification on invalid updates.
type LocalAuthenticator struct {
	path            string
	mu              sync.RWMutex
	entries         []storedPrincipal
	reloadValidator func(tokenHashes [][32]byte) error
}

// SetReloadValidator registers an optional pre-commit validation callback
// invoked during Reload() before swapping active principals. If it returns an
// error, Reload() fails closed and retains the previous credentials.
func (a *LocalAuthenticator) SetReloadValidator(fn func(tokenHashes [][32]byte) error) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.reloadValidator = fn
	a.mu.Unlock()
}

// LoadLocalAuthenticator strictly reads and validates a mode-0600 credentials file.
func LoadLocalAuthenticator(path string) (*LocalAuthenticator, error) {
	raw, err := secretfile.Read(path, maxLocalAuthFileBytes)
	if err != nil {
		return nil, errors.New("load local api auth credentials: invalid or unreadable private mode-0600 file")
	}
	auth, err := ParseLocalAuthenticator(raw)
	if err != nil {
		return nil, err
	}
	auth.path = path
	return auth, nil
}

// Reload atomically re-reads and validates the backing credentials file.
// On any read, parse, or validator failure, the previous principal set stays active.
func (a *LocalAuthenticator) Reload() error {
	if a == nil || a.path == "" {
		return errors.New("local authenticator is not backed by a credentials file")
	}
	raw, err := secretfile.Read(a.path, maxLocalAuthFileBytes)
	if err != nil {
		return errors.New("reload local api auth credentials: invalid or unreadable private mode-0600 file")
	}
	next, err := ParseLocalAuthenticator(raw)
	if err != nil {
		return err
	}
	a.mu.RLock()
	validator := a.reloadValidator
	a.mu.RUnlock()
	if validator != nil {
		if err := validator(next.TokenHashes()); err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.entries = next.entries
	a.mu.Unlock()
	return nil
}

// ParseLocalAuthenticator decodes and validates credentials JSON bytes.
func ParseLocalAuthenticator(raw []byte) (*LocalAuthenticator, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc authCredentialsFile
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse local api auth credentials: %w", err)
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, errors.New("parse local api auth credentials: unexpected trailing data")
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("unsupported local api auth credentials version %d", doc.Version)
	}
	if len(doc.Principals) == 0 || len(doc.Principals) > 256 {
		return nil, errors.New("local api auth credentials must contain between 1 and 256 principals")
	}

	entries := make([]storedPrincipal, 0, len(doc.Principals))
	seenHashes := make(map[[32]byte]struct{}, len(doc.Principals))
	for i, rec := range doc.Principals {
		if err := validateAuthIdentifier("subject", rec.Subject); err != nil {
			return nil, fmt.Errorf("principal[%d]: %w", i, err)
		}
		if err := validateAuthIdentifier("tenant_id", rec.TenantID); err != nil {
			return nil, fmt.Errorf("principal[%d]: %w", i, err)
		}
		if len(rec.TokenSHA256) != 64 {
			return nil, fmt.Errorf("principal[%d]: token_sha256 must be 64 lowercase hex characters", i)
		}
		decoded, err := hex.DecodeString(strings.ToLower(rec.TokenSHA256))
		if err != nil || len(decoded) != 32 || rec.TokenSHA256 != strings.ToLower(rec.TokenSHA256) {
			return nil, fmt.Errorf("principal[%d]: token_sha256 must be valid lowercase sha256 hex", i)
		}
		var hash [32]byte
		copy(hash[:], decoded)
		if _, dup := seenHashes[hash]; dup {
			return nil, fmt.Errorf("principal[%d]: duplicate token_sha256", i)
		}
		seenHashes[hash] = struct{}{}

		if len(rec.Scopes) == 0 {
			return nil, fmt.Errorf("principal[%d]: at least one scope is required", i)
		}
		scopes := make(map[string]bool, len(rec.Scopes))
		for _, sc := range rec.Scopes {
			switch sc {
			case ScopeInstancesAdmin, ScopeComposableRd, ScopeComposableRW, ScopeComposableGrt, ScopeComposableGrtView, ScopeComposableMetering:
				scopes[sc] = true
			default:
				return nil, fmt.Errorf("principal[%d]: unsupported scope %q", i, sc)
			}
		}
		entries = append(entries, storedPrincipal{
			tokenHash: hash,
			principal: Principal{
				Subject:  rec.Subject,
				TenantID: rec.TenantID,
				Scopes:   scopes,
			},
		})
	}
	return &LocalAuthenticator{entries: entries}, nil
}

// TokenHashes returns a copy of all active SHA-256 token digests (used by
// composition-layer startup checks to enforce disjoint auth domains).
func (a *LocalAuthenticator) TokenHashes() [][32]byte {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([][32]byte, len(a.entries))
	for i := range a.entries {
		out[i] = a.entries[i].tokenHash
	}
	return out
}

// Authenticate validates an HTTP Authorization header containing a Bearer token.
func (a *LocalAuthenticator) Authenticate(authHeader string) (Principal, bool) {
	if a == nil {
		return Principal{}, false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return Principal{}, false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
	if token == "" {
		return Principal{}, false
	}
	sum := sha256.Sum256([]byte(token))

	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()

	var matched *Principal
	for i := range entries {
		if subtle.ConstantTimeCompare(entries[i].tokenHash[:], sum[:]) == 1 {
			p := entries[i].principal
			matched = &p
		}
	}
	if matched == nil {
		return Principal{}, false
	}
	scopesCopy := make(map[string]bool, len(matched.Scopes))
	for k, v := range matched.Scopes {
		scopesCopy[k] = v
	}
	return Principal{
		Subject:  matched.Subject,
		TenantID: matched.TenantID,
		Scopes:   scopesCopy,
	}, true
}

// RequireLocalAuth enforces Bearer authentication across every non-exempt
// route (/health remains exempt for liveness probes).
func RequireLocalAuth(auth *LocalAuthenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == "/health" && c.Request.Method == http.MethodGet {
			c.Next()
			return
		}
		principal, ok := auth.Authenticate(c.GetHeader("Authorization"))
		if !ok {
			c.Header("WWW-Authenticate", `Bearer realm="sandbox-local"`)
			c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{
				"code":    "unauthorized",
				"message": "valid bearer authentication is required",
			})
			return
		}
		c.Set(principalContextKey, principal)
		c.Next()
	}
}

// RequireScope enforces that the authenticated principal possesses scope.
func RequireScope(scope string) gonic.HandlerFunc {
	return RequireAnyScope(scope)
}

// RequireAnyScope enforces that the authenticated principal possesses at least
// one of the listed scopes.
func RequireAnyScope(scopes ...string) gonic.HandlerFunc {
	return func(c *gonic.Context) {
		p, ok := PrincipalFromContext(c)
		if !ok {
			// When LocalAuthenticator is not installed (composable disabled,
			// legacy dev mode), no principal is set and /instances stays open.
			c.Next()
			return
		}
		for _, scope := range scopes {
			if p.HasScope(scope) {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "caller lacks required scope",
		})
	}
}

// PrincipalFromContext retrieves the authenticated Principal if present.
func PrincipalFromContext(c *gonic.Context) (Principal, bool) {
	if c == nil {
		return Principal{}, false
	}
	val, exists := c.Get(principalContextKey)
	if !exists {
		return Principal{}, false
	}
	p, ok := val.(Principal)
	return p, ok
}

func validateAuthIdentifier(field, value string) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 128 {
		return fmt.Errorf("%s must be 1-128 characters without surrounding whitespace", field)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

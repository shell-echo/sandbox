package fleet

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/secretfile"
)

const (
	maxEnterpriseJWKSBytes    = 128 << 10
	maxEnterpriseJWTBytes     = 8 << 10
	maxEnterpriseMTLSBytes    = 64 << 10
	maxEnterpriseOIDCLifetime = 24 * time.Hour
)

// --- Enterprise OIDC/JWKS Offline JWT Authenticator (ADR 0064) ---

type jwksFile struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	KID string `json:"kid"`
	KTY string `json:"kty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	// RSA fields
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
	// EC / OKP fields
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type parsedJWK struct {
	kid     string
	kidHash [32]byte
	alg     string // RS256 | ES256 | EdDSA
	pub     crypto.PublicKey
	gen     uint64
}

// OIDCAuthenticatorConfig configures offline compact JWS verification for
// Enterprise Fleet Console administrators (RS256, ES256, EdDSA).
type OIDCAuthenticatorConfig struct {
	Issuer         string
	Audience       string
	JWKSFile       string
	JWKSBytes      []byte // optional in-memory JWKS for tests
	PolicyRevision uint64 // optional shared monotonic policy revision for multi-replica HA (ADR 0065 C3)
	ClockSkew      time.Duration
	Clock          func() time.Time
}

// OIDCAdminAuthenticator verifies signed OIDC/JWT administrator tokens against
// pinned issuer, audience, and a mode-0600 JWKS keyset with hot reload support.
type OIDCAdminAuthenticator struct {
	issuer    string
	audience  string
	jwksPath  string
	clockSkew time.Duration
	clock     func() time.Time

	reloadMu       sync.Mutex
	mu             sync.RWMutex
	policyRevision uint64
	removedEpochs  map[string]uint64 // bumped when a kid disappears so re-adding never resurrects old sessions
	nextHookID     uint64
	keysByKID      map[string]parsedJWK
	keysByHash     map[[32]byte]parsedJWK
	reloadHooks    []reloadHookEntry
}

// NewOIDCAdminAuthenticator validates configuration and loads pinned JWKS keys.
func NewOIDCAdminAuthenticator(cfg OIDCAuthenticatorConfig) (*OIDCAdminAuthenticator, error) {
	iss := strings.TrimSpace(cfg.Issuer)
	aud := strings.TrimSpace(cfg.Audience)
	if iss == "" || !strings.HasPrefix(iss, "https://") || aud == "" {
		return nil, errors.New("oidc authenticator requires https:// issuer and non-empty audience")
	}
	var raw []byte
	if len(cfg.JWKSBytes) > 0 {
		raw = cfg.JWKSBytes
	} else {
		var err error
		raw, err = secretfile.Read(cfg.JWKSFile, maxEnterpriseJWKSBytes)
		if err != nil {
			return nil, errors.New("load fleet oidc jwks: invalid or unreadable private mode-0600 file")
		}
	}
	keys, err := parseJWKSBytes(raw)
	if err != nil {
		return nil, err
	}
	skew := cfg.ClockSkew
	if skew < 0 {
		skew = 0
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	auth := &OIDCAdminAuthenticator{
		issuer:         iss,
		audience:       aud,
		jwksPath:       cfg.JWKSFile,
		clockSkew:      skew,
		clock:          clock,
		policyRevision: cfg.PolicyRevision,
		removedEpochs:  make(map[string]uint64),
		keysByKID:      make(map[string]parsedJWK, len(keys)),
		keysByHash:     make(map[[32]byte]parsedJWK, len(keys)),
	}
	for _, k := range keys {
		k.kidHash = oidcKidHash(iss, aud, k.kid)
		k.gen = deterministicOIDCCredGen(iss, aud, k.kid, k.alg, k.pub, auth.policyRevision, 0)
		auth.keysByKID[k.kid] = k
		auth.keysByHash[k.kidHash] = k
	}
	return auth, nil
}

// SetPolicyRevision updates the shared monotonic policy revision used to
// derive cross-replica deterministic credential generations (ADR 0065 C3 / H05).
func (a *OIDCAdminAuthenticator) SetPolicyRevision(rev uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.policyRevision = rev
	for kid, k := range a.keysByKID {
		var remEpoch uint64
		if rev == 0 {
			remEpoch = a.removedEpochs[k.kid]
		}
		k.gen = deterministicOIDCCredGen(a.issuer, a.audience, k.kid, k.alg, k.pub, rev, remEpoch)
		a.keysByKID[kid] = k
		a.keysByHash[k.kidHash] = k
	}
	a.mu.Unlock()
}

// AddReloadHook registers a callback invoked after a successful JWKS Reload().
func (a *OIDCAdminAuthenticator) AddReloadHook(fn func()) func() {
	if a == nil || fn == nil {
		return func() {}
	}
	a.mu.Lock()
	a.nextHookID++
	id := a.nextHookID
	a.reloadHooks = append(a.reloadHooks, reloadHookEntry{id: id, fn: fn})
	a.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			filtered := a.reloadHooks[:0]
			for _, h := range a.reloadHooks {
				if h.id != id {
					filtered = append(filtered, h)
				}
			}
			a.reloadHooks = filtered
			a.mu.Unlock()
		})
	}
}

// Reload atomically re-reads the JWKS file, preserving generations for unchanged
// (kid, alg, pubkey) entries and revoking sessions signed by removed keys.
func (a *OIDCAdminAuthenticator) Reload() error {
	if a == nil || a.jwksPath == "" {
		return errors.New("oidc authenticator is not backed by a jwks file")
	}
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	raw, err := secretfile.Read(a.jwksPath, maxEnterpriseJWKSBytes)
	if err != nil {
		return errors.New("reload fleet oidc jwks: invalid or unreadable private mode-0600 file")
	}
	parsed, err := parseJWKSBytes(raw)
	if err != nil {
		return err
	}

	a.mu.Lock()
	present := make(map[string]struct{}, len(parsed))
	for _, k := range parsed {
		present[k.kid] = struct{}{}
	}
	for oldKID := range a.keysByKID {
		if _, stillPresent := present[oldKID]; !stillPresent {
			a.removedEpochs[oldKID]++
		}
	}
	newByKID := make(map[string]parsedJWK, len(parsed))
	newByHash := make(map[[32]byte]parsedJWK, len(parsed))
	for _, k := range parsed {
		k.kidHash = oidcKidHash(a.issuer, a.audience, k.kid)
		if prev, ok := a.keysByKID[k.kid]; ok && prev.alg == k.alg && publicKeysEqual(prev.pub, k.pub) {
			k.gen = prev.gen
		} else {
			if _, existed := a.keysByKID[k.kid]; existed {
				a.removedEpochs[k.kid]++
			}
			var remEpoch uint64
			if a.policyRevision == 0 {
				remEpoch = a.removedEpochs[k.kid]
			}
			k.gen = deterministicOIDCCredGen(a.issuer, a.audience, k.kid, k.alg, k.pub, a.policyRevision, remEpoch)
		}
		newByKID[k.kid] = k
		newByHash[k.kidHash] = k
	}
	a.keysByKID = newByKID
	a.keysByHash = newByHash
	hooks := make([]func(), 0, len(a.reloadHooks))
	for _, h := range a.reloadHooks {
		hooks = append(hooks, h.fn)
	}
	a.mu.Unlock()

	for _, h := range hooks {
		h()
	}
	return nil
}

// Authenticate verifies a compact JWS (header.payload.signature) using pinned
// RS256 / ES256 / EdDSA JWKS keys, strict issuer/audience/time checks, and
// closed Fleet role/scope allowlists.
func (a *OIDCAdminAuthenticator) Authenticate(token string) (AdminPrincipal, bool) {
	if a == nil || token == "" || len(token) > maxEnterpriseJWTBytes {
		return AdminPrincipal{}, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return AdminPrincipal{}, false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return AdminPrincipal{}, false
	}
	var hdr struct {
		Alg  string   `json:"alg"`
		KID  string   `json:"kid"`
		Typ  string   `json:"typ,omitempty"`
		Crit []string `json:"crit,omitempty"`
	}
	hdrDec := json.NewDecoder(bytes.NewReader(hdrBytes))
	hdrDec.DisallowUnknownFields()
	if err := hdrDec.Decode(&hdr); err != nil || len(hdr.Crit) > 0 {
		return AdminPrincipal{}, false
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" && hdr.Alg != "EdDSA" {
		return AdminPrincipal{}, false
	}
	if hdr.KID == "" {
		return AdminPrincipal{}, false
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "JWT") && !strings.EqualFold(hdr.Typ, "at+jwt") {
		return AdminPrincipal{}, false
	}

	a.mu.RLock()
	key, ok := a.keysByKID[hdr.KID]
	a.mu.RUnlock()
	if !ok || key.alg != hdr.Alg {
		return AdminPrincipal{}, false
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return AdminPrincipal{}, false
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !verifyJWSSignature(hdr.Alg, key.pub, signingInput, sigBytes) {
		return AdminPrincipal{}, false
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AdminPrincipal{}, false
	}
	var claims struct {
		Iss    string          `json:"iss"`
		Sub    string          `json:"sub"`
		Aud    json.RawMessage `json:"aud"`
		Exp    int64           `json:"exp"`
		Nbf    int64           `json:"nbf"`
		Iat    int64           `json:"iat"`
		JTI    string          `json:"jti"`
		Role   string          `json:"role"`
		Scopes []string        `json:"scopes"`
		Scope  string          `json:"scope"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return AdminPrincipal{}, false
	}
	if claims.Iss != a.issuer || !audienceContains(claims.Aud, a.audience) {
		return AdminPrincipal{}, false
	}
	if err := validateAdminSubject(claims.Sub); err != nil {
		return AdminPrincipal{}, false
	}
	if strings.TrimSpace(claims.JTI) == "" || len(claims.JTI) > 128 {
		return AdminPrincipal{}, false
	}
	if claims.Role != RoleFleetAdmin {
		return AdminPrincipal{}, false
	}
	now := a.clock().UTC()
	if claims.Exp <= 0 || claims.Iat <= 0 {
		return AdminPrincipal{}, false
	}
	expTime := time.Unix(claims.Exp, 0).UTC()
	iatTime := time.Unix(claims.Iat, 0).UTC()
	if !expTime.After(iatTime) || expTime.Sub(iatTime) > maxEnterpriseOIDCLifetime {
		return AdminPrincipal{}, false
	}
	if !now.Before(expTime.Add(a.clockSkew)) {
		return AdminPrincipal{}, false
	}
	if iatTime.After(now.Add(a.clockSkew)) {
		return AdminPrincipal{}, false
	}
	if claims.Nbf > 0 {
		nbfTime := time.Unix(claims.Nbf, 0).UTC()
		if now.Add(a.clockSkew).Before(nbfTime) {
			return AdminPrincipal{}, false
		}
	}

	rawScopes := append([]string(nil), claims.Scopes...)
	if claims.Scope != "" {
		rawScopes = append(rawScopes, strings.Fields(claims.Scope)...)
	}
	scopes, ok := validateClosedFleetScopes(rawScopes)
	if !ok {
		return AdminPrincipal{}, false
	}
	return AdminPrincipal{
		Subject:              claims.Sub,
		Role:                 RoleFleetAdmin,
		Scopes:               scopes,
		TokenHash:            key.kidHash,
		CredentialGeneration: key.gen,
		ExpiresAt:            expTime, // cap browser session lifetime to upstream JWT exp (H-04)
	}, true
}

// ValidateSessionPrincipal verifies that the signing key (kidHash + gen) used
// to mint the session is still active in the JWKS set.
func (a *OIDCAdminAuthenticator) ValidateSessionPrincipal(tokenHash [32]byte, subject string, credGen uint64) (AdminPrincipal, bool) {
	if a == nil || subject == "" || credGen == 0 {
		return AdminPrincipal{}, false
	}
	a.mu.RLock()
	key, ok := a.keysByHash[tokenHash]
	a.mu.RUnlock()
	if !ok || key.gen != credGen {
		return AdminPrincipal{}, false
	}
	// Preserve session principal metadata when signing key remains valid.
	return AdminPrincipal{
		Subject:              subject,
		Role:                 RoleFleetAdmin,
		TokenHash:            tokenHash,
		CredentialGeneration: credGen,
	}, true
}

// --- Enterprise mTLS Client Certificate Authenticator (ADR 0064) ---

type mtlsPolicyFile struct {
	Version int               `json:"version"`
	Admins  []mtlsAdminRecord `json:"admins"`
}

type mtlsAdminRecord struct {
	Subject    string   `json:"subject"`
	Role       string   `json:"role"`
	SPIFFEID   string   `json:"spiffe_id,omitempty"`
	CertCN     string   `json:"cert_cn,omitempty"`
	CertSHA256 string   `json:"cert_sha256,omitempty"`
	Scopes     []string `json:"scopes"`
}

type storedMTLSAdmin struct {
	spiffeID   string
	certCN     string
	certPin    [32]byte
	hasCertPin bool
	identityID [32]byte
	principal  AdminPrincipal
}

// MTLSAdminAuthenticator maps verified TLS client certificates (SPIFFE URI SAN
// or exact CommonName + optional SHA-256 certificate pin) to Fleet admin
// principals from a strict mode-0600 policy file (ADR 0064).
type MTLSAdminAuthenticator struct {
	path           string
	reloadMu       sync.Mutex
	mu             sync.RWMutex
	policyRevision uint64
	removedEpochs  map[[32]byte]uint64
	nextHookID     uint64
	entries        []storedMTLSAdmin
	reloadHooks    []reloadHookEntry
}

// SetPolicyRevision updates the shared monotonic policy revision used to
// derive cross-replica deterministic credential generations (ADR 0065 C3).
// Copy-on-write slice replacement prevents data races with concurrent readers (N01).
func (a *MTLSAdminAuthenticator) SetPolicyRevision(rev uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.policyRevision = rev
	updated := make([]storedMTLSAdmin, len(a.entries))
	copy(updated, a.entries)
	for i := range updated {
		e := &updated[i]
		var remEpoch uint64
		if rev == 0 {
			remEpoch = a.removedEpochs[e.identityID]
		}
		e.principal.CredentialGeneration = deterministicMTLSCredGen(e.identityID, e.principal.Scopes, rev, remEpoch)
	}
	a.entries = updated
	a.mu.Unlock()
}

// LoadMTLSAdminAuthenticator loads and validates a mode-0600 mTLS admin policy file.
func LoadMTLSAdminAuthenticator(path string) (*MTLSAdminAuthenticator, error) {
	raw, err := secretfile.Read(path, maxEnterpriseMTLSBytes)
	if err != nil {
		return nil, errors.New("load fleet mtls policy: invalid or unreadable private mode-0600 file")
	}
	auth, err := ParseMTLSAdminAuthenticator(raw)
	if err != nil {
		return nil, err
	}
	auth.path = path
	return auth, nil
}

// ParseMTLSAdminAuthenticator parses strict JSON mTLS admin policy bytes.
func ParseMTLSAdminAuthenticator(raw []byte) (*MTLSAdminAuthenticator, error) {
	if len(raw) == 0 || len(raw) > maxEnterpriseMTLSBytes {
		return nil, errors.New("fleet mtls policy file size out of bounds")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc mtlsPolicyFile
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("parse fleet mtls policy: invalid JSON or unknown field")
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, errors.New("parse fleet mtls policy: trailing data")
	}
	if doc.Version != 1 || len(doc.Admins) == 0 || len(doc.Admins) > maxFleetAdmins {
		return nil, errors.New("fleet mtls policy requires version=1 and 1..64 admins")
	}
	entries := make([]storedMTLSAdmin, 0, len(doc.Admins))
	seenSubs := make(map[string]struct{}, len(doc.Admins))
	for i, rec := range doc.Admins {
		if err := validateAdminSubject(rec.Subject); err != nil {
			return nil, fmt.Errorf("mtls admin[%d].subject: %w", i, err)
		}
		if _, dup := seenSubs[rec.Subject]; dup {
			return nil, fmt.Errorf("mtls admin[%d].subject: duplicate subject", i)
		}
		seenSubs[rec.Subject] = struct{}{}
		if rec.Role != RoleFleetAdmin {
			return nil, fmt.Errorf("mtls admin[%d].role: must be %s", i, RoleFleetAdmin)
		}
		spiffe := strings.TrimSpace(rec.SPIFFEID)
		cn := strings.TrimSpace(rec.CertCN)
		if spiffe == "" && cn == "" {
			return nil, fmt.Errorf("mtls admin[%d]: requires spiffe_id or cert_cn", i)
		}
		if spiffe != "" && !strings.HasPrefix(spiffe, "spiffe://") {
			return nil, fmt.Errorf("mtls admin[%d].spiffe_id: must start with spiffe://", i)
		}
		var pin [32]byte
		hasPin := false
		if rec.CertSHA256 != "" {
			if len(rec.CertSHA256) != 64 || rec.CertSHA256 != strings.ToLower(rec.CertSHA256) {
				return nil, fmt.Errorf("mtls admin[%d].cert_sha256: must be 64 lowercase hex chars", i)
			}
			b, err := hex.DecodeString(rec.CertSHA256)
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("mtls admin[%d].cert_sha256: invalid hex", i)
			}
			copy(pin[:], b)
			hasPin = true
		}
		scopes, ok := validateClosedFleetScopes(rec.Scopes)
		if !ok {
			return nil, fmt.Errorf("mtls admin[%d].scopes: invalid or empty scopes", i)
		}
		idHash := sha256.Sum256([]byte(rec.Subject + "\x00" + spiffe + "\x00" + cn + "\x00" + rec.CertSHA256))
		detGen := deterministicMTLSCredGen(idHash, scopes, 0, 0)
		entries = append(entries, storedMTLSAdmin{
			spiffeID:   spiffe,
			certCN:     cn,
			certPin:    pin,
			hasCertPin: hasPin,
			identityID: idHash,
			principal: AdminPrincipal{
				Subject:              rec.Subject,
				Role:                 RoleFleetAdmin,
				Scopes:               scopes,
				TokenHash:            idHash,
				CredentialGeneration: detGen,
			},
		})
	}
	return &MTLSAdminAuthenticator{removedEpochs: make(map[[32]byte]uint64), entries: entries}, nil
}

// Authenticate always returns false because mTLS authenticates via verified
// TLS client certificates rather than Bearer tokens.
func (a *MTLSAdminAuthenticator) Authenticate(_ string) (AdminPrincipal, bool) {
	return AdminPrincipal{}, false
}

// AuthenticateClientCert validates a verified TLS peer leaf certificate against
// pinned SPIFFE URI SAN / Subject CN and optional SHA-256 certificate pin.
func (a *MTLSAdminAuthenticator) AuthenticateClientCert(cert *x509.Certificate) (AdminPrincipal, bool) {
	if a == nil || cert == nil || len(cert.Raw) == 0 {
		return AdminPrincipal{}, false
	}
	certSum := sha256.Sum256(cert.Raw)
	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()

	for i := range entries {
		e := &entries[i]
		if e.spiffeID != "" {
			matchedURI := false
			for _, u := range cert.URIs {
				if u != nil && u.String() == e.spiffeID {
					matchedURI = true
					break
				}
			}
			if !matchedURI {
				continue
			}
		}
		if e.certCN != "" && cert.Subject.CommonName != e.certCN {
			continue
		}
		if e.hasCertPin && subtle.ConstantTimeCompare(e.certPin[:], certSum[:]) != 1 {
			continue
		}
		return AdminPrincipal{
			Subject:              e.principal.Subject,
			Role:                 e.principal.Role,
			Scopes:               append([]string(nil), e.principal.Scopes...),
			TokenHash:            e.identityID,
			CredentialGeneration: e.principal.CredentialGeneration,
			ExpiresAt:            cert.NotAfter.UTC(),
		}, true
	}
	return AdminPrincipal{}, false
}

// ValidateSessionPrincipal re-verifies that the mTLS policy identity is still active.
func (a *MTLSAdminAuthenticator) ValidateSessionPrincipal(tokenHash [32]byte, subject string, credGen uint64) (AdminPrincipal, bool) {
	if a == nil || subject == "" || credGen == 0 {
		return AdminPrincipal{}, false
	}
	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()
	for i := range entries {
		e := &entries[i]
		if subtle.ConstantTimeCompare(e.identityID[:], tokenHash[:]) == 1 &&
			e.principal.Subject == subject &&
			e.principal.CredentialGeneration == credGen {
			return AdminPrincipal{
				Subject:              e.principal.Subject,
				Role:                 e.principal.Role,
				Scopes:               append([]string(nil), e.principal.Scopes...),
				TokenHash:            e.identityID,
				CredentialGeneration: e.principal.CredentialGeneration,
			}, true
		}
	}
	return AdminPrincipal{}, false
}

// AddReloadHook registers a callback invoked after policy Reload().
func (a *MTLSAdminAuthenticator) AddReloadHook(fn func()) func() {
	if a == nil || fn == nil {
		return func() {}
	}
	a.mu.Lock()
	a.nextHookID++
	id := a.nextHookID
	a.reloadHooks = append(a.reloadHooks, reloadHookEntry{id: id, fn: fn})
	a.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			filtered := a.reloadHooks[:0]
			for _, h := range a.reloadHooks {
				if h.id != id {
					filtered = append(filtered, h)
				}
			}
			a.reloadHooks = filtered
			a.mu.Unlock()
		})
	}
}

// Reload atomically reloads the mTLS policy file and notifies hooks.
func (a *MTLSAdminAuthenticator) Reload() error {
	if a == nil || a.path == "" {
		return errors.New("mtls authenticator is not backed by a file")
	}
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	raw, err := secretfile.Read(a.path, maxEnterpriseMTLSBytes)
	if err != nil {
		return errors.New("reload fleet mtls policy: invalid or unreadable private mode-0600 file")
	}
	parsed, err := ParseMTLSAdminAuthenticator(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.removedEpochs == nil {
		a.removedEpochs = make(map[[32]byte]uint64)
	}
	presentIDs := make(map[[32]byte]struct{}, len(parsed.entries))
	for _, e := range parsed.entries {
		presentIDs[e.identityID] = struct{}{}
	}
	prev := make(map[credIdentityKey]uint64, len(a.entries))
	for _, e := range a.entries {
		if _, stillPresent := presentIDs[e.identityID]; !stillPresent {
			a.removedEpochs[e.identityID]++
		}
		prev[credIdentityKey{
			subject:   e.principal.Subject,
			tokenHash: e.identityID,
			scopesKey: strings.Join(e.principal.Scopes, ","),
		}] = e.principal.CredentialGeneration
	}
	for i := range parsed.entries {
		k := credIdentityKey{
			subject:   parsed.entries[i].principal.Subject,
			tokenHash: parsed.entries[i].identityID,
			scopesKey: strings.Join(parsed.entries[i].principal.Scopes, ","),
		}
		if g, ok := prev[k]; ok {
			parsed.entries[i].principal.CredentialGeneration = g
		} else {
			// H05: Do not bump removedEpochs for brand-new identities; when
			// PolicyRevision > 0 (HA mode), rely strictly on shared PolicyRevision
			// so reloaded and freshly booted replicas derive identical generations.
			var remEpoch uint64
			if a.policyRevision == 0 {
				remEpoch = a.removedEpochs[parsed.entries[i].identityID]
			}
			parsed.entries[i].principal.CredentialGeneration = deterministicMTLSCredGen(
				parsed.entries[i].identityID,
				parsed.entries[i].principal.Scopes,
				a.policyRevision,
				remEpoch,
			)
		}
	}
	a.entries = parsed.entries
	hooks := make([]func(), 0, len(a.reloadHooks))
	for _, h := range a.reloadHooks {
		hooks = append(hooks, h.fn)
	}
	a.mu.Unlock()
	for _, h := range hooks {
		h()
	}
	return nil
}

// --- JWS / JWKS helpers (stdlib-only) ---

func parseJWKSBytes(raw []byte) ([]parsedJWK, error) {
	if len(raw) == 0 || len(raw) > maxEnterpriseJWKSBytes {
		return nil, errors.New("jwks size out of bounds")
	}
	var doc jwksFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse jwks: %w", err)
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > 32 {
		return nil, errors.New("jwks must contain 1..32 keys")
	}
	seen := make(map[string]struct{}, len(doc.Keys))
	out := make([]parsedJWK, 0, len(doc.Keys))
	for i, k := range doc.Keys {
		kid := strings.TrimSpace(k.KID)
		if kid == "" || len(kid) > 128 {
			return nil, fmt.Errorf("jwks[%d]: missing or invalid kid", i)
		}
		if _, dup := seen[kid]; dup {
			return nil, fmt.Errorf("jwks[%d]: duplicate kid %q", i, kid)
		}
		seen[kid] = struct{}{}
		if k.Use != "" && k.Use != "sig" {
			return nil, fmt.Errorf("jwks[%d]: unsupported key use %q", i, k.Use)
		}
		var (
			alg string
			pub crypto.PublicKey
		)
		switch k.KTY {
		case "RSA":
			if k.Alg != "" && k.Alg != "RS256" {
				return nil, fmt.Errorf("jwks[%d]: unsupported RSA alg %q", i, k.Alg)
			}
			nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
			if err != nil || len(nBytes) < 256 { // >= 2048-bit RSA
				return nil, fmt.Errorf("jwks[%d]: RSA modulus must be >= 2048 bits", i)
			}
			eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
			if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
				return nil, fmt.Errorf("jwks[%d]: invalid RSA exponent", i)
			}
			eInt := int(new(big.Int).SetBytes(eBytes).Int64())
			if eInt < 3 {
				return nil, fmt.Errorf("jwks[%d]: unsafe RSA exponent", i)
			}
			alg = "RS256"
			pub = &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: eInt}
		case "EC":
			if k.Crv != "P-256" || (k.Alg != "" && k.Alg != "ES256") {
				return nil, fmt.Errorf("jwks[%d]: only P-256 / ES256 EC keys are supported", i)
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
				return nil, fmt.Errorf("jwks[%d]: invalid P-256 coordinates", i)
			}
			x := new(big.Int).SetBytes(xb)
			y := new(big.Int).SetBytes(yb)
			if !elliptic.P256().IsOnCurve(x, y) {
				return nil, fmt.Errorf("jwks[%d]: EC point not on P-256 curve", i)
			}
			alg = "ES256"
			pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		case "OKP":
			if k.Crv != "Ed25519" || (k.Alg != "" && k.Alg != "EdDSA") {
				return nil, fmt.Errorf("jwks[%d]: only Ed25519 / EdDSA OKP keys are supported", i)
			}
			xb, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil || len(xb) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("jwks[%d]: invalid Ed25519 public key", i)
			}
			alg = "EdDSA"
			pub = ed25519.PublicKey(xb)
		default:
			return nil, fmt.Errorf("jwks[%d]: unsupported kty %q", i, k.KTY)
		}
		out = append(out, parsedJWK{
			kid:     kid,
			kidHash: sha256.Sum256([]byte("oidc_kid:" + kid)),
			alg:     alg,
			pub:     pub,
		})
	}
	return out, nil
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) bool {
	switch alg {
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, h[:], sig) == nil
	case "ES256":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		h := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(ecPub, h[:], r, s)
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(edPub, signingInput, sig)
	default:
		return false
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if ea, ok := a.(equaler); ok {
		return ea.Equal(b)
	}
	return false
}

func audienceContains(raw json.RawMessage, want string) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == want
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return slices.Contains(many, want)
	}
	return false
}

func validateClosedFleetScopes(raw []string) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, sc := range raw {
		if !IsValidFleetScope(sc) {
			return nil, false
		}
		if _, dup := seen[sc]; !dup {
			seen[sc] = struct{}{}
			out = append(out, sc)
		}
	}
	slices.Sort(out)
	return out, true
}

func oidcKidHash(issuer, audience, kid string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("oidc_kid_v2\x00"))
	_, _ = h.Write([]byte(issuer))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(audience))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(kid))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func deterministicOIDCCredGen(issuer, audience, kid, alg string, pub crypto.PublicKey, policyRev, removedEpoch uint64) uint64 {
	h := sha256.New()
	_, _ = h.Write([]byte("fleet-oidc-cred-v2\x00"))
	_, _ = h.Write([]byte(issuer))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(audience))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(kid))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(alg))
	_, _ = h.Write([]byte{0})
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		_, _ = h.Write(der)
	}
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], policyRev)
	binary.BigEndian.PutUint64(buf[8:], removedEpoch)
	_, _ = h.Write(buf[:])
	sum := h.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8]) | 1
}

func deterministicMTLSCredGen(identityID [32]byte, scopes []string, policyRev, removedEpoch uint64) uint64 {
	h := sha256.New()
	_, _ = h.Write([]byte("fleet-mtls-cred-v1\x00"))
	_, _ = h.Write(identityID[:])
	_, _ = h.Write([]byte(strings.Join(scopes, ",")))
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], policyRev)
	binary.BigEndian.PutUint64(buf[8:], removedEpoch)
	_, _ = h.Write(buf[:])
	sum := h.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8]) | 1
}

package fleet

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/secretfile"
)

const (
	maxFleetAuthFileBytes = 64 << 10
	maxFleetAdmins        = 64

	RoleFleetAdmin = "fleet_admin"

	// Closed granular Fleet Console scopes (ADR 0059 / ADR 0060).
	// Holding fleet:read NEVER implies any mutating or sensitive-content scope.
	ScopeFleetRead       = "fleet:read"
	ScopeFleetOps        = "fleet:ops"
	ScopeFleetFrame      = "fleet:frame"
	ScopeFleetLive       = "fleet:live"
	ScopeFleetTakeover   = "fleet:takeover"
	ScopeFleetPlayback   = "fleet:playback"
	ScopeFleetBreakGlass = "fleet:breakglass"
)

// IsValidFleetScope reports whether scope belongs to the closed Fleet scope vocabulary.
func IsValidFleetScope(scope string) bool {
	switch scope {
	case ScopeFleetRead, ScopeFleetOps, ScopeFleetFrame, ScopeFleetLive,
		ScopeFleetTakeover, ScopeFleetPlayback, ScopeFleetBreakGlass:
		return true
	default:
		return false
	}
}

// AdminPrincipal represents an authenticated Fleet Console administrator.
type AdminPrincipal struct {
	Subject              string
	Role                 string
	Scopes               []string
	TokenHash            [32]byte
	CredentialGeneration uint64
	ExpiresAt            time.Time // optional upstream credential expiry (e.g. OIDC JWT exp, H-04)
}

// HasScope reports whether p holds scope.
func (p AdminPrincipal) HasScope(scope string) bool {
	return slices.Contains(p.Scopes, scope)
}

type adminCredentialsFile struct {
	Version int                 `json:"version"`
	Admins  []adminCredentialV1 `json:"admins"`
}

type adminCredentialV1 struct {
	Subject     string   `json:"subject"`
	Role        string   `json:"role"`
	TokenSHA256 string   `json:"token_sha256"`
	Scopes      []string `json:"scopes"`
}

type credIdentityKey struct {
	subject   string
	tokenHash [32]byte
	scopesKey string
}

type storedAdmin struct {
	tokenHash [32]byte
	principal AdminPrincipal
}

type reloadHookEntry struct {
	id uint64
	fn func()
}

// AdminAuthenticator verifies dedicated Fleet administrator Bearer tokens
// against SHA-256 digests loaded from a strict mode-0600 JSON credentials file.
//
// Each active (subject, tokenHash) receives a monotonic CredentialGeneration.
// Removing and later re-adding the same token hash — or reassigning it to
// another subject — assigns a brand-new generation, preventing session
// resurrection and identity drift across credential reloads.
type AdminAuthenticator struct {
	path            string
	reloadMu        sync.Mutex // serializes Reload() calls against disk
	mu              sync.RWMutex
	deterministicHA bool
	policyRevision  uint64
	removedEpochs   map[credIdentityKey]uint64
	nextGen         uint64
	nextHookID      uint64
	entries         []storedAdmin
	reloadHooks     []reloadHookEntry
	reloadValidator func(candidateHashes [][32]byte) error
}

// EnableDeterministicHA switches Enterprise bearer_file credential generations
// to deterministic cross-replica digests incorporating policyRevision (ADR 0065 C3).
// Copy-on-write slice replacement prevents data races with concurrent readers (N01).
func (a *AdminAuthenticator) EnableDeterministicHA(policyRevision uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.deterministicHA = true
	a.policyRevision = policyRevision
	updated := make([]storedAdmin, len(a.entries))
	copy(updated, a.entries)
	for i := range updated {
		k := credIdentityKey{
			subject:   updated[i].principal.Subject,
			tokenHash: updated[i].tokenHash,
			scopesKey: strings.Join(updated[i].principal.Scopes, ","),
		}
		updated[i].principal.CredentialGeneration = deterministicBearerCredGen(k, policyRevision, 0)
	}
	a.entries = updated
	a.mu.Unlock()
}

func deterministicBearerCredGen(k credIdentityKey, policyRev, removedEpoch uint64) uint64 {
	h := sha256.New()
	_, _ = h.Write([]byte("fleet-bearer-cred-v1\x00"))
	_, _ = h.Write([]byte(k.subject))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(k.tokenHash[:])
	_, _ = h.Write([]byte(k.scopesKey))
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[:8], policyRev)
	binary.BigEndian.PutUint64(buf[8:], removedEpoch)
	_, _ = h.Write(buf[:])
	sum := h.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8]) | 1
}

// SetReloadValidator installs an optional pre-commit validation callback
// checked before Reload() publishes new Fleet admin credentials (M-10).
func (a *AdminAuthenticator) SetReloadValidator(fn func(candidateHashes [][32]byte) error) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.reloadValidator = fn
	a.mu.Unlock()
}

// LoadAdminAuthenticator reads and strictly validates a mode-0600 Fleet
// administrator credentials file.
func LoadAdminAuthenticator(path string) (*AdminAuthenticator, error) {
	raw, err := secretfile.Read(path, maxFleetAuthFileBytes)
	if err != nil {
		return nil, errors.New("load fleet admin credentials: invalid or unreadable private mode-0600 file")
	}
	auth, err := ParseAdminAuthenticator(raw)
	if err != nil {
		return nil, err
	}
	auth.path = path
	return auth, nil
}

// AddReloadHook registers a callback invoked after a successful Reload() so
// active session stores can immediately evict revoked or modified sessions.
// The returned function unregisters the hook to prevent memory retention (R5).
func (a *AdminAuthenticator) AddReloadHook(fn func()) func() {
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

// Reload atomically re-reads and validates the backing credentials file.
func (a *AdminAuthenticator) Reload() error {
	if a == nil || a.path == "" {
		return errors.New("fleet admin authenticator is not backed by a credentials file")
	}
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	raw, err := secretfile.Read(a.path, maxFleetAuthFileBytes)
	if err != nil {
		return errors.New("reload fleet admin credentials: invalid or unreadable private mode-0600 file")
	}
	parsed, err := ParseAdminAuthenticator(raw)
	if err != nil {
		return err
	}

	a.mu.RLock()
	validator := a.reloadValidator
	a.mu.RUnlock()
	if validator != nil {
		hashes := make([][32]byte, 0, len(parsed.entries))
		for _, e := range parsed.entries {
			hashes = append(hashes, e.tokenHash)
		}
		if err := validator(hashes); err != nil {
			return err
		}
	}

	a.mu.Lock()
	present := make(map[credIdentityKey]struct{}, len(parsed.entries))
	for _, e := range parsed.entries {
		present[credIdentityKey{
			subject:   e.principal.Subject,
			tokenHash: e.tokenHash,
			scopesKey: strings.Join(e.principal.Scopes, ","),
		}] = struct{}{}
	}
	existingGens := make(map[credIdentityKey]uint64, len(a.entries))
	for _, e := range a.entries {
		k := credIdentityKey{
			subject:   e.principal.Subject,
			tokenHash: e.tokenHash,
			scopesKey: strings.Join(e.principal.Scopes, ","),
		}
		if a.deterministicHA {
			if _, stillPresent := present[k]; !stillPresent {
				if a.removedEpochs == nil {
					a.removedEpochs = make(map[credIdentityKey]uint64)
				}
				a.removedEpochs[k]++
			}
		}
		existingGens[k] = e.principal.CredentialGeneration
	}
	for i := range parsed.entries {
		key := credIdentityKey{
			subject:   parsed.entries[i].principal.Subject,
			tokenHash: parsed.entries[i].tokenHash,
			scopesKey: strings.Join(parsed.entries[i].principal.Scopes, ","),
		}
		if prevGen, ok := existingGens[key]; ok {
			parsed.entries[i].principal.CredentialGeneration = prevGen
		} else if a.deterministicHA {
			// H05: In HA mode with shared PolicyRevision, derive purely from
			// (identity, scopes, policyRevision) so reloaded and freshly started
			// replicas compute identical CredentialGeneration; revocations bump policy_revision.
			var remEpoch uint64
			if a.policyRevision == 0 {
				remEpoch = a.removedEpochs[key]
			}
			parsed.entries[i].principal.CredentialGeneration = deterministicBearerCredGen(key, a.policyRevision, remEpoch)
		} else {
			a.nextGen++
			parsed.entries[i].principal.CredentialGeneration = a.nextGen
		}
	}
	a.entries = parsed.entries
	hooks := make([]func(), 0, len(a.reloadHooks))
	for _, h := range a.reloadHooks {
		hooks = append(hooks, h.fn)
	}
	a.mu.Unlock()

	for _, hook := range hooks {
		hook()
	}
	return nil
}

// ParseAdminAuthenticator decodes and validates Fleet credentials JSON bytes.
// Rejects duplicate keys, case-folded key variants (M2), unknown fields, and
// trailing data without echoing untrusted values in error messages (L3).
func ParseAdminAuthenticator(raw []byte) (*AdminAuthenticator, error) {
	if len(raw) == 0 || len(raw) > maxFleetAuthFileBytes {
		return nil, errors.New("fleet admin credentials file size out of bounds")
	}
	if err := validateStrictJSONKeys(raw, map[string]bool{"version": true, "admins": true}, map[string]bool{
		"subject": true, "role": true, "token_sha256": true, "scopes": true,
	}); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc adminCredentialsFile
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("parse fleet admin credentials: invalid JSON schema or unknown field")
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, errors.New("parse fleet admin credentials: unexpected trailing data")
	}
	if doc.Version != 1 {
		return nil, errors.New("parse fleet admin credentials: unsupported credentials version")
	}
	if len(doc.Admins) == 0 || len(doc.Admins) > maxFleetAdmins {
		return nil, fmt.Errorf("fleet admin credentials must contain between 1 and %d admins", maxFleetAdmins)
	}

	entries := make([]storedAdmin, 0, len(doc.Admins))
	seenSubjects := make(map[string]struct{}, len(doc.Admins))
	seenHashes := make(map[[32]byte]struct{}, len(doc.Admins))
	var gen uint64
	for i, rec := range doc.Admins {
		if err := validateAdminSubject(rec.Subject); err != nil {
			return nil, fmt.Errorf("admin[%d].subject: %w", i, err)
		}
		if _, dup := seenSubjects[rec.Subject]; dup {
			return nil, fmt.Errorf("admin[%d].subject: duplicate subject", i)
		}
		seenSubjects[rec.Subject] = struct{}{}

		if rec.Role != RoleFleetAdmin {
			return nil, fmt.Errorf("admin[%d].role: unsupported role (must be %s)", i, RoleFleetAdmin)
		}
		if len(rec.TokenSHA256) != 64 || rec.TokenSHA256 != strings.ToLower(rec.TokenSHA256) {
			return nil, fmt.Errorf("admin[%d].token_sha256: must be 64 lowercase hex characters", i)
		}
		decoded, err := hex.DecodeString(rec.TokenSHA256)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("admin[%d].token_sha256: invalid sha256 hex", i)
		}
		var hash [32]byte
		copy(hash[:], decoded)
		if _, dup := seenHashes[hash]; dup {
			return nil, fmt.Errorf("admin[%d].token_sha256: duplicate token digest", i)
		}
		seenHashes[hash] = struct{}{}

		if len(rec.Scopes) == 0 {
			return nil, fmt.Errorf("admin[%d].scopes: at least one scope is required", i)
		}
		seenScopes := make(map[string]struct{}, len(rec.Scopes))
		scopes := make([]string, 0, len(rec.Scopes))
		for _, sc := range rec.Scopes {
			if !IsValidFleetScope(sc) {
				return nil, fmt.Errorf("admin[%d].scopes: unsupported scope", i)
			}
			if _, dup := seenScopes[sc]; !dup {
				seenScopes[sc] = struct{}{}
				scopes = append(scopes, sc)
			}
		}
		slices.Sort(scopes)

		gen++
		entries = append(entries, storedAdmin{
			tokenHash: hash,
			principal: AdminPrincipal{
				Subject:              rec.Subject,
				Role:                 rec.Role,
				Scopes:               scopes,
				TokenHash:            hash,
				CredentialGeneration: gen,
			},
		})
	}
	return &AdminAuthenticator{nextGen: gen, entries: entries}, nil
}

// validateStrictJSONKeys walks the JSON token stream to reject duplicate keys,
// case-folded key variants, and unexpected keys at both root and nested admin
// objects before Go's case-insensitive struct unmarshaler runs (M2).
func validateStrictJSONKeys(raw []byte, rootAllowed, adminAllowed map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return errors.New("parse fleet admin credentials: invalid JSON syntax")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("parse fleet admin credentials: root document must be a JSON object")
	}
	seenRoot := make(map[string]struct{}, len(rootAllowed))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return errors.New("parse fleet admin credentials: invalid JSON key")
		}
		key, ok := keyTok.(string)
		if !ok || !rootAllowed[key] {
			return errors.New("parse fleet admin credentials: invalid or non-canonical root field")
		}
		lower := strings.ToLower(key)
		if _, dup := seenRoot[lower]; dup {
			return errors.New("parse fleet admin credentials: duplicate root field")
		}
		seenRoot[lower] = struct{}{}

		if key == "admins" {
			arrTok, err := dec.Token()
			if err != nil {
				return errors.New("parse fleet admin credentials: invalid admins field")
			}
			if delim, ok := arrTok.(json.Delim); !ok || delim != '[' {
				return errors.New("parse fleet admin credentials: admins must be a JSON array")
			}
			for dec.More() {
				if err := validateStrictJSONObject(dec, adminAllowed); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return errors.New("parse fleet admin credentials: malformed admins array")
			}
		} else {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return errors.New("parse fleet admin credentials: invalid root field value")
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("parse fleet admin credentials: malformed JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("parse fleet admin credentials: unexpected trailing data")
	}
	return nil
}

func validateStrictJSONObject(dec *json.Decoder, allowed map[string]bool) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("parse fleet admin credentials: invalid admin entry")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("parse fleet admin credentials: admin entry must be a JSON object")
	}
	seen := make(map[string]struct{}, len(allowed))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return errors.New("parse fleet admin credentials: invalid admin field key")
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return errors.New("parse fleet admin credentials: invalid or non-canonical admin field")
		}
		lower := strings.ToLower(key)
		if _, dup := seen[lower]; dup {
			return errors.New("parse fleet admin credentials: duplicate admin field")
		}
		seen[lower] = struct{}{}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return errors.New("parse fleet admin credentials: invalid admin field value")
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("parse fleet admin credentials: malformed admin object")
	}
	return nil
}

// Authenticate validates a raw Fleet administrator token using constant-time
// comparison. Fails closed on nil authenticator or invalid token syntax.
func (a *AdminAuthenticator) Authenticate(token string) (AdminPrincipal, bool) {
	if a == nil || token == "" || len(token) > 4096 || strings.ContainsAny(token, " \t\r\n,") {
		return AdminPrincipal{}, false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x20 || token[i] == 0x7f {
			return AdminPrincipal{}, false
		}
	}
	sum := sha256.Sum256([]byte(token))

	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()

	var matched *AdminPrincipal
	for i := range entries {
		if subtle.ConstantTimeCompare(entries[i].tokenHash[:], sum[:]) == 1 {
			p := entries[i].principal
			matched = &p
		}
	}
	if matched == nil {
		return AdminPrincipal{}, false
	}
	return AdminPrincipal{
		Subject:              matched.Subject,
		Role:                 matched.Role,
		Scopes:               append([]string(nil), matched.Scopes...),
		TokenHash:            matched.TokenHash,
		CredentialGeneration: matched.CredentialGeneration,
	}, true
}

// ValidateSessionPrincipal verifies that a session's bound (tokenHash, subject,
// credentialGeneration) is still active and returns its live principal metadata.
func (a *AdminAuthenticator) ValidateSessionPrincipal(tokenHash [32]byte, subject string, credGen uint64) (AdminPrincipal, bool) {
	if a == nil || subject == "" || credGen == 0 {
		return AdminPrincipal{}, false
	}
	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()

	var matched *AdminPrincipal
	for i := range entries {
		if subtle.ConstantTimeCompare(entries[i].tokenHash[:], tokenHash[:]) == 1 {
			p := entries[i].principal
			matched = &p
		}
	}
	if matched == nil || matched.Subject != subject || matched.CredentialGeneration != credGen {
		return AdminPrincipal{}, false
	}
	return AdminPrincipal{
		Subject:              matched.Subject,
		Role:                 matched.Role,
		Scopes:               append([]string(nil), matched.Scopes...),
		TokenHash:            matched.TokenHash,
		CredentialGeneration: matched.CredentialGeneration,
	}, true
}

// HasActiveTokenHash reports whether tokenHash still belongs to an active entry.
func (a *AdminAuthenticator) HasActiveTokenHash(tokenHash [32]byte) bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()
	matched := false
	for i := range entries {
		if subtle.ConstantTimeCompare(entries[i].tokenHash[:], tokenHash[:]) == 1 {
			matched = true
		}
	}
	return matched
}

// HasAnyTokenHash reports whether any digest in hashes matches an active Fleet
// administrator credential (used at composition time and on Local auth reload
// to enforce disjoint token domains).
func (a *AdminAuthenticator) HasAnyTokenHash(hashes [][32]byte) bool {
	if a == nil || len(hashes) == 0 {
		return false
	}
	a.mu.RLock()
	entries := a.entries
	a.mu.RUnlock()
	for _, h := range hashes {
		for i := range entries {
			if subtle.ConstantTimeCompare(entries[i].tokenHash[:], h[:]) == 1 {
				return true
			}
		}
	}
	return false
}

// CheckDistinctCredentialsFile verifies that fleetPath and otherPath do not
// refer to the same file via path equality, symlink resolution, case-insensitive
// filesystem aliasing, or hardlinks (os.SameFile).
func CheckDistinctCredentialsFile(fleetPath, otherPath string) error {
	fClean := filepath.Clean(strings.TrimSpace(fleetPath))
	oClean := filepath.Clean(strings.TrimSpace(otherPath))
	if fClean == "" || oClean == "" || oClean == "." {
		return nil
	}
	if strings.EqualFold(fClean, oClean) {
		return errors.New("fleet.auth.credentials_file must be distinct from server.api_auth.credentials_file")
	}
	if fEval, err1 := filepath.EvalSymlinks(fClean); err1 == nil {
		if oEval, err2 := filepath.EvalSymlinks(oClean); err2 == nil && strings.EqualFold(fEval, oEval) {
			return errors.New("fleet.auth.credentials_file must not alias server.api_auth.credentials_file via symlink")
		}
	}
	if fInfo, fErr := os.Lstat(fClean); fErr == nil {
		if oInfo, oErr := os.Lstat(oClean); oErr == nil && os.SameFile(fInfo, oInfo) {
			return errors.New("fleet.auth.credentials_file must not alias server.api_auth.credentials_file")
		}
	}
	if fInfo, fErr := os.Stat(fClean); fErr == nil {
		if oInfo, oErr := os.Stat(oClean); oErr == nil && os.SameFile(fInfo, oInfo) {
			return errors.New("fleet.auth.credentials_file must not alias server.api_auth.credentials_file")
		}
	}
	return nil
}

func validateAdminSubject(subject string) error {
	if subject == "" || strings.TrimSpace(subject) != subject || len(subject) > 128 {
		return errors.New("must be 1-128 characters without surrounding whitespace")
	}
	for i := 0; i < len(subject); i++ {
		if subject[i] <= 0x20 || subject[i] >= 0x7f {
			return errors.New("must contain visible ASCII characters only")
		}
	}
	return nil
}

package federation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/secretfile"
)

const (
	delegationVersion       = 1
	maxDelegationTokenBytes = 8 << 10
	maxDelegationTTL        = 60 * time.Second
	maxDelegationClockSkew  = 10 * time.Second
	minDedupTTL             = 120 * time.Second // M15: matches ADR 0065 >= 120s floor
	defaultDedupTTL         = 120 * time.Second
	defaultDedupMaxEntries  = 4096
	maxDedupMaxEntries      = 4096 // M15: matches ADR 0065 4096 entry ceiling
)

// DelegationClaims is the short-lived, target-bound, Ed25519-signed execution
// authorization minted by the central Hub after verifying session, RBAC, CSRF,
// Break-Glass, and durable audit intent (ADR 0065 D3).
type DelegationClaims struct {
	Version          int              `json:"v"`
	Issuer           string           `json:"iss"`
	Audience         string           `json:"aud"`
	OperationID      string           `json:"op_id"`
	Action           string           `json:"act"`
	ActorSubject     string           `json:"sub"`
	SourceEpoch      string           `json:"epoch,omitempty"`
	WorkspaceHandle  string           `json:"ws,omitempty"`
	SlotHandle       string           `json:"slot,omitempty"`
	PeerSessionID    string           `json:"psess,omitempty"`
	RecordingHandle  string           `json:"rec,omitempty"`
	RecordingVersion string           `json:"rec_ver,omitempty"`
	ExpectedWSGen    uint64           `json:"ws_gen,omitempty"`
	ExpectedSlotGen  uint64           `json:"slot_gen,omitempty"`
	AccessMode       fleet.AccessMode `json:"mode,omitempty"`
	ApprovalDigest   string           `json:"appr,omitempty"`
	IssuedAt         int64            `json:"iat"`
	ExpiresAt        int64            `json:"exp"`
}

// DelegationSigner signs short-lived Hub->Peer delegation tokens using Ed25519.
type DelegationSigner struct {
	issuer string
	priv   ed25519.PrivateKey
	ttl    time.Duration
	clock  func() time.Time
}

// NewDelegationSigner constructs an Ed25519 delegation token signer.
func NewDelegationSigner(issuer string, priv ed25519.PrivateKey, ttl time.Duration, clock func() time.Time) (*DelegationSigner, error) {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" || len(issuer) > 128 {
		return nil, errors.New("delegation issuer is required (1..128 chars)")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("delegation private key must be Ed25519")
	}
	if ttl <= 0 || ttl > maxDelegationTTL {
		ttl = maxDelegationTTL
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	cp := make(ed25519.PrivateKey, len(priv))
	copy(cp, priv)
	return &DelegationSigner{issuer: issuer, priv: cp, ttl: ttl, clock: clock}, nil
}

// Sign encodes and signs claims into a compact "<b64url(json)>.<b64url(sig)>" token.
func (s *DelegationSigner) Sign(claims DelegationClaims) (string, error) {
	if s == nil {
		return "", ErrDelegationInvalid
	}
	now := s.clock().UTC()
	claims.Version = delegationVersion
	claims.Issuer = s.issuer
	if claims.Audience == "" || claims.OperationID == "" || claims.Action == "" || claims.ActorSubject == "" {
		return "", fmt.Errorf("%w: missing required delegation claims", ErrDelegationInvalid)
	}
	claims.IssuedAt = now.Unix()
	claims.ExpiresAt = now.Add(s.ttl).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encPayload := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(s.priv, []byte(encPayload))
	encSig := base64.RawURLEncoding.EncodeToString(sig)
	return encPayload + "." + encSig, nil
}

// DelegationVerifier verifies Hub-signed delegation tokens on a Peer.
type DelegationVerifier struct {
	expectedIssuer   string
	expectedAudience string
	pub              ed25519.PublicKey
	clock            func() time.Time
}

// NewDelegationVerifier constructs an Ed25519 delegation verifier bound to one
// trusted Hub issuer and one exact Peer audience.
func NewDelegationVerifier(expectedIssuer, expectedAudience string, pub ed25519.PublicKey, clock func() time.Time) (*DelegationVerifier, error) {
	expectedIssuer = strings.TrimSpace(expectedIssuer)
	expectedAudience = strings.TrimSpace(expectedAudience)
	if expectedIssuer == "" || expectedAudience == "" {
		return nil, errors.New("delegation verifier requires expectedIssuer and expectedAudience")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("delegation public key must be Ed25519")
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	cp := make(ed25519.PublicKey, len(pub))
	copy(cp, pub)
	return &DelegationVerifier{
		expectedIssuer:   expectedIssuer,
		expectedAudience: expectedAudience,
		pub:              cp,
		clock:            clock,
	}, nil
}

// Verify checks Ed25519 signature, strict JSON shape, issuer, audience, action,
// source epoch, and bounded validity window.
func (v *DelegationVerifier) Verify(rawToken, expectedAction, expectedEpoch string) (DelegationClaims, error) {
	if v == nil || rawToken == "" || len(rawToken) > maxDelegationTokenBytes {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	dot := strings.IndexByte(rawToken, '.')
	if dot <= 0 || dot != strings.LastIndexByte(rawToken, '.') {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	encPayload := rawToken[:dot]
	encSig := rawToken[dot+1:]
	sig, err := base64.RawURLEncoding.DecodeString(encSig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	if !ed25519.Verify(v.pub, []byte(encPayload), sig) {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	rawJSON, err := base64.RawURLEncoding.DecodeString(encPayload)
	if err != nil {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	var claims DelegationClaims
	if err := dec.Decode(&claims); err != nil {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	if claims.Version != delegationVersion ||
		claims.Issuer != v.expectedIssuer ||
		claims.Audience != v.expectedAudience ||
		claims.OperationID == "" ||
		claims.ActorSubject == "" {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	if expectedAction != "" && claims.Action != expectedAction {
		return DelegationClaims{}, fmt.Errorf("%w: action mismatch", ErrDelegationInvalid)
	}
	if expectedEpoch != "" && claims.SourceEpoch != expectedEpoch {
		return DelegationClaims{}, ErrEpochMismatch
	}
	now := v.clock().UTC().Unix()
	if claims.IssuedAt > now+int64(maxDelegationClockSkew.Seconds()) {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	if claims.ExpiresAt <= now {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	if claims.ExpiresAt-claims.IssuedAt <= 0 || claims.ExpiresAt-claims.IssuedAt > int64(maxDelegationTTL.Seconds()) {
		return DelegationClaims{}, ErrDelegationInvalid
	}
	return claims, nil
}

// LoadEd25519PrivateKeyFile loads a private mode-0600 Ed25519 key (PKCS#8 PEM or 64-byte hex).
func LoadEd25519PrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("ed25519 private key path must be a clean non-root absolute path")
	}
	raw, err := secretfile.Read(path, 8<<10)
	if err != nil {
		return nil, fmt.Errorf("read delegation private key: %w", err)
	}
	defer clear(raw)
	if block, _ := pem.Decode(raw); block != nil {
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse delegation pkcs8 private key: %w", err)
		}
		edKey, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("delegation private key must be Ed25519")
		}
		return edKey, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.PrivateKeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(decoded), nil
		}
	}
	if len(trimmed) == ed25519.SeedSize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(decoded), nil
		}
	}
	return nil, errors.New("delegation private key must be PKCS#8 PEM or Ed25519 hex")
}

// LoadEd25519PublicKeyFile loads a private mode-0600 Ed25519 public key (PKIX PEM or 32-byte hex).
func LoadEd25519PublicKeyFile(path string) (ed25519.PublicKey, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("ed25519 public key path must be a clean non-root absolute path")
	}
	raw, err := secretfile.Read(path, 8<<10)
	if err != nil {
		return nil, fmt.Errorf("read delegation public key: %w", err)
	}
	defer clear(raw)
	if block, _ := pem.Decode(raw); block != nil {
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse delegation pkix public key: %w", err)
		}
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("delegation public key must be Ed25519")
		}
		return edKey, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.PublicKeySize*2 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == ed25519.PublicKeySize {
			return ed25519.PublicKey(decoded), nil
		}
	}
	return nil, errors.New("delegation public key must be PKIX PEM or Ed25519 hex")
}

type dedupKey struct {
	issuer string
	opID   string
}

type dedupEntry struct {
	expiresAt time.Time
	inFlight  bool
}

// OperationDeduplicator atomically prevents replaying a signed DelegationToken
// within its validity window on a Peer (ADR 0065 C2).
type OperationDeduplicator struct {
	mu         sync.Mutex
	entries    map[dedupKey]dedupEntry
	maxEntries int
	ttl        time.Duration
	clock      func() time.Time
}

// NewOperationDeduplicator constructs a bounded atomic (Issuer, OperationID)
// deduplicator enforcing a minimum retention >= maxDelegationTTL+clockSkew (M15).
func NewOperationDeduplicator(maxEntries int, ttl time.Duration, clock func() time.Time) *OperationDeduplicator {
	if maxEntries <= 0 {
		maxEntries = defaultDedupMaxEntries
	}
	if maxEntries > maxDedupMaxEntries {
		maxEntries = maxDedupMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultDedupTTL
	}
	if ttl < minDedupTTL {
		ttl = minDedupTTL
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &OperationDeduplicator{
		entries:    make(map[dedupKey]dedupEntry),
		maxEntries: maxEntries,
		ttl:        ttl,
		clock:      clock,
	}
}

// Claim atomically reserves (issuer, opID). Returns ErrDuplicateOperation if
// already in-flight or previously consumed within TTL, or fleet.ErrRateLimited
// if the bounded dedup table is saturated with live entries.
func (d *OperationDeduplicator) Claim(issuer, opID string) error {
	if issuer == "" || opID == "" {
		return ErrDelegationInvalid
	}
	now := d.clock().UTC()
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, e := range d.entries {
		if !e.inFlight && !now.Before(e.expiresAt) {
			delete(d.entries, k)
		}
	}
	k := dedupKey{issuer: issuer, opID: opID}
	if _, exists := d.entries[k]; exists {
		return ErrDuplicateOperation
	}
	if len(d.entries) >= d.maxEntries {
		return fleet.ErrRateLimited
	}
	d.entries[k] = dedupEntry{expiresAt: now.Add(d.ttl), inFlight: true}
	return nil
}

// Finish marks a claimed (issuer, opID) as completed and resets retention TTL
// from completion time to block replay throughout the full validity window.
func (d *OperationDeduplicator) Finish(issuer, opID string) {
	now := d.clock().UTC()
	d.mu.Lock()
	defer d.mu.Unlock()
	k := dedupKey{issuer: issuer, opID: opID}
	if e, ok := d.entries[k]; ok {
		e.inFlight = false
		if nextExp := now.Add(d.ttl); nextExp.After(e.expiresAt) {
			e.expiresAt = nextExp
		}
		d.entries[k] = e
	}
}

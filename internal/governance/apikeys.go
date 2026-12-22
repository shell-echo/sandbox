// Package governance implements enterprise control-plane governance primitives:
// Restricted API Keys (action RBAC + template config-override locks + caller
// CIDR allowlists + TTL + policy-preserving key rotation) and Team-level QoS
// tiers & billing tags (ADR 0058).
package governance

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ErrUnauthorized            = errors.New("api key unauthorized or revoked")
	ErrKeyExpired              = errors.New("api key expired")
	ErrCallerIPDenied          = errors.New("caller IP not in api key allowlist")
	ErrActionForbidden         = errors.New("action forbidden for api key role")
	ErrConfigOverrideForbidden = errors.New("runtime configuration override forbidden by restricted api key")
	ErrInvalidGovernanceSpec   = errors.New("invalid governance specification")
)

// KeyRole partitions operational responsibilities inside a Team.
type KeyRole string

const (
	KeyRoleBuilder KeyRole = "builder" // CI/CD: create/update/tag templates
	KeyRoleRuntime KeyRole = "runtime" // Online service: create/connect/destroy sandboxes from approved templates
	KeyRoleOps     KeyRole = "ops"     // Observability: read-only status/logs/metrics
)

// Action names one control-plane API operation.
type Action string

const (
	ActionTemplateBuild  Action = "template:build"
	ActionSandboxCreate  Action = "sandbox:create"
	ActionSandboxConnect Action = "sandbox:connect"
	ActionSandboxDestroy Action = "sandbox:destroy"
	ActionOpsInspect     Action = "ops:inspect"
)

// QoSTier defines Team-inherited compute/hibernation SLA tiers preventing
// per-developer spec/cost drift.
type QoSTier string

const (
	QoSEconomy     QoSTier = "economy"
	QoSDefault     QoSTier = "default"
	QoSPerformance QoSTier = "performance"
)

// ConfigOverrideLocks independently gate whether an API key may override
// template-defined specs when launching a sandbox.
type ConfigOverrideLocks struct {
	AllowResourceOverride bool `json:"allow_resource_override"`
	AllowNetworkOverride  bool `json:"allow_network_override"`
	AllowStorageOverride  bool `json:"allow_storage_override"`
	AllowIAMRoleOverride  bool `json:"allow_iam_role_override"`
}

// LaunchOverrides declares which template defaults a sandbox launch call attempts to override.
type LaunchOverrides struct {
	OverridesResources bool
	OverridesNetwork   bool
	OverridesStorage   bool
	OverridesIAMRole   bool
}

// TeamGovernance defines Team-level inherited QoS and chargeback labels.
type TeamGovernance struct {
	TeamID      string            `json:"team_id"`
	TenantID    string            `json:"tenant_id"`
	QoSTier     QoSTier           `json:"qos_tier"`
	BillingTags map[string]string `json:"billing_tags,omitempty"`
}

// RestrictedAPIKey represents one revocable, policy-bound control-plane key.
// Only the SHA-256 digest of the secret is stored.
type RestrictedAPIKey struct {
	KeyID        string              `json:"key_id"`
	TenantID     string              `json:"tenant_id"`
	TeamID       string              `json:"team_id"`
	Role         KeyRole             `json:"role"`
	Locks        ConfigOverrideLocks `json:"locks"`
	AllowedCIDRs []netip.Prefix      `json:"allowed_cidrs,omitempty"`
	SecretSHA256 string              `json:"-"`
	Disabled     bool                `json:"disabled"`
	CreatedAt    time.Time           `json:"created_at"`
	RotatedAt    *time.Time          `json:"rotated_at,omitempty"`
	ExpiresAt    *time.Time          `json:"expires_at,omitempty"`
}

// IssueKeyRequest configures creation of a new RestrictedAPIKey.
type IssueKeyRequest struct {
	KeyID        string
	TenantID     string
	TeamID       string
	Role         KeyRole
	Locks        ConfigOverrideLocks
	AllowedCIDRs []string
	TTL          time.Duration
}

// KeyStore manages restricted API keys with fail-closed admission and
// policy-preserving secret rotation.
type KeyStore struct {
	mu          sync.RWMutex
	keysByID    map[string]*RestrictedAPIKey
	keyIDByHash map[string]string
	now         func() time.Time
}

// NewKeyStore constructs an empty KeyStore.
func NewKeyStore(now func() time.Time) *KeyStore {
	if now == nil {
		now = time.Now
	}
	return &KeyStore{
		keysByID:    make(map[string]*RestrictedAPIKey),
		keyIDByHash: make(map[string]string),
		now:         now,
	}
}

func randomSecret() (plaintext string, digest string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	plaintext = "sbx_live_" + hex.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(plaintext))
	return plaintext, hex.EncodeToString(sum[:]), nil
}

func hashSecret(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func roleAllowsAction(role KeyRole, action Action) bool {
	switch role {
	case KeyRoleBuilder:
		return action == ActionTemplateBuild || action == ActionOpsInspect
	case KeyRoleRuntime:
		return action == ActionSandboxCreate || action == ActionSandboxConnect || action == ActionSandboxDestroy || action == ActionOpsInspect
	case KeyRoleOps:
		return action == ActionOpsInspect
	default:
		return false
	}
}

const (
	maxGovernanceKeys = 4096
	maxCIDRsPerKey    = 32
	maxGovIDBytes     = 128
)

// Issue mints a new RestrictedAPIKey and returns the one-time plaintext secret
// along with the stored metadata record.
func (s *KeyStore) Issue(req IssueKeyRequest) (plaintext string, key RestrictedAPIKey, err error) {
	req.KeyID = strings.TrimSpace(req.KeyID)
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.TeamID = strings.TrimSpace(req.TeamID)
	if req.KeyID == "" || req.TenantID == "" || req.TeamID == "" ||
		len(req.KeyID) > maxGovIDBytes || len(req.TenantID) > maxGovIDBytes || len(req.TeamID) > maxGovIDBytes {
		return "", RestrictedAPIKey{}, fmt.Errorf("%w: key_id, tenant_id, and team_id must be 1..%d bytes", ErrInvalidGovernanceSpec, maxGovIDBytes)
	}
	if len(req.AllowedCIDRs) > maxCIDRsPerKey {
		return "", RestrictedAPIKey{}, fmt.Errorf("%w: allowed_cidrs exceeds max %d", ErrInvalidGovernanceSpec, maxCIDRsPerKey)
	}
	if req.Role != KeyRoleBuilder && req.Role != KeyRoleRuntime && req.Role != KeyRoleOps {
		return "", RestrictedAPIKey{}, fmt.Errorf("%w: invalid key role %q", ErrInvalidGovernanceSpec, req.Role)
	}
	var cidrs []netip.Prefix
	for _, rawCIDR := range req.AllowedCIDRs {
		p, pErr := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if pErr != nil {
			return "", RestrictedAPIKey{}, fmt.Errorf("%w: invalid CIDR %q: %v", ErrInvalidGovernanceSpec, rawCIDR, pErr)
		}
		cidrs = append(cidrs, p)
	}
	secret, digest, err := randomSecret()
	if err != nil {
		return "", RestrictedAPIKey{}, err
	}

	now := s.now().UTC()
	rec := &RestrictedAPIKey{
		KeyID:        req.KeyID,
		TenantID:     req.TenantID,
		TeamID:       req.TeamID,
		Role:         req.Role,
		Locks:        req.Locks,
		AllowedCIDRs: cidrs,
		SecretSHA256: digest,
		CreatedAt:    now,
	}
	if req.TTL > 0 {
		exp := now.Add(req.TTL)
		rec.ExpiresAt = &exp
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keysByID) >= maxGovernanceKeys {
		return "", RestrictedAPIKey{}, fmt.Errorf("%w: key store capacity (%d) reached", ErrInvalidGovernanceSpec, maxGovernanceKeys)
	}
	if _, exists := s.keysByID[req.KeyID]; exists {
		return "", RestrictedAPIKey{}, fmt.Errorf("%w: key_id %q already exists", ErrInvalidGovernanceSpec, req.KeyID)
	}
	s.keysByID[req.KeyID] = rec
	s.keyIDByHash[digest] = req.KeyID
	out := *rec
	out.AllowedCIDRs = slices.Clone(rec.AllowedCIDRs)
	return secret, out, nil
}

// RotateSecret invalidates the previous key secret immediately and issues a
// fresh secret while preserving role, override locks, CIDR allowlists, and TTL.
func (s *KeyStore) RotateSecret(keyID, tenantID string) (newPlaintext string, updated RestrictedAPIKey, err error) {
	secret, digest, err := randomSecret()
	if err != nil {
		return "", RestrictedAPIKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.keysByID[keyID]
	if !ok || rec.TenantID != tenantID || rec.Disabled {
		return "", RestrictedAPIKey{}, ErrUnauthorized
	}
	delete(s.keyIDByHash, rec.SecretSHA256)
	rec.SecretSHA256 = digest
	now := s.now().UTC()
	rec.RotatedAt = &now
	s.keyIDByHash[digest] = rec.KeyID
	out := *rec
	out.AllowedCIDRs = slices.Clone(rec.AllowedCIDRs)
	return secret, out, nil
}

// Disable immediately revokes a key.
func (s *KeyStore) Disable(keyID, tenantID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.keysByID[keyID]
	if !ok || rec.TenantID != tenantID {
		return ErrUnauthorized
	}
	rec.Disabled = true
	delete(s.keyIDByHash, rec.SecretSHA256)
	return nil
}

// Authorize validates plaintext secret, expiry, caller IP CIDR allowlist,
// action role permission, and template configuration override locks.
func (s *KeyStore) Authorize(plaintext string, callerIP netip.Addr, action Action, overrides LaunchOverrides) (RestrictedAPIKey, error) {
	digest := hashSecret(plaintext)

	s.mu.RLock()
	keyID, ok := s.keyIDByHash[digest]
	if !ok {
		s.mu.RUnlock()
		return RestrictedAPIKey{}, ErrUnauthorized
	}
	rec, exists := s.keysByID[keyID]
	if !exists || rec.Disabled || subtle.ConstantTimeCompare([]byte(rec.SecretSHA256), []byte(digest)) != 1 {
		s.mu.RUnlock()
		return RestrictedAPIKey{}, ErrUnauthorized
	}
	snap := *rec
	snap.AllowedCIDRs = slices.Clone(rec.AllowedCIDRs)
	s.mu.RUnlock()

	if snap.ExpiresAt != nil && !s.now().UTC().Before(*snap.ExpiresAt) {
		return RestrictedAPIKey{}, ErrKeyExpired
	}
	if len(snap.AllowedCIDRs) > 0 {
		if !callerIP.IsValid() {
			return RestrictedAPIKey{}, ErrCallerIPDenied
		}
		matched := false
		for _, p := range snap.AllowedCIDRs {
			if p.Contains(callerIP) {
				matched = true
				break
			}
		}
		if !matched {
			return RestrictedAPIKey{}, ErrCallerIPDenied
		}
	}
	if !roleAllowsAction(snap.Role, action) {
		return RestrictedAPIKey{}, fmt.Errorf("%w: role %q cannot perform %q", ErrActionForbidden, snap.Role, action)
	}
	if overrides.OverridesResources && !snap.Locks.AllowResourceOverride {
		return RestrictedAPIKey{}, fmt.Errorf("%w: resource override blocked", ErrConfigOverrideForbidden)
	}
	if overrides.OverridesNetwork && !snap.Locks.AllowNetworkOverride {
		return RestrictedAPIKey{}, fmt.Errorf("%w: network override blocked", ErrConfigOverrideForbidden)
	}
	if overrides.OverridesStorage && !snap.Locks.AllowStorageOverride {
		return RestrictedAPIKey{}, fmt.Errorf("%w: storage override blocked", ErrConfigOverrideForbidden)
	}
	if overrides.OverridesIAMRole && !snap.Locks.AllowIAMRoleOverride {
		return RestrictedAPIKey{}, fmt.Errorf("%w: iam role override blocked", ErrConfigOverrideForbidden)
	}
	return snap, nil
}

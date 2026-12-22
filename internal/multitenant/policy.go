package multitenant

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var safePrincipalIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$`)

const (
	// DefaultSoloTenantID is the implicit single-tenant identifier used by Solo
	// single-host deployments so personal/small-team setups need zero boilerplate.
	DefaultSoloTenantID = "default-local"

	// NetworkPolicyAirGapped is the canonical policy reference denoting zero
	// outbound network connectivity (NetworkMode="none" / default-deny egress).
	NetworkPolicyAirGapped = "air-gapped"

	defaultSoloDiskQuotaBytes int64 = 10 << 30 // 10 GiB
	maxHardDiskQuotaBytes     int64 = 512 << 30
)

// Principal identifies the authenticated tenant and caller subject on every
// workspace, slot, volume, ControlLease, live connection, and audit record.
type Principal struct {
	TenantID    string
	PrincipalID string
	IsAdmin     bool
}

// Validate checks that both TenantID and PrincipalID are well-formed.
func (p Principal) Validate() error {
	if !safeScopeSegmentPattern.MatchString(p.TenantID) || strings.Contains(p.TenantID, "..") {
		return fmt.Errorf("%w: invalid tenant_id", ErrTenantMismatch)
	}
	if !safePrincipalIDPattern.MatchString(p.PrincipalID) || strings.Contains(p.PrincipalID, "..") {
		return fmt.Errorf("%w: invalid principal_id", ErrTenantMismatch)
	}
	return nil
}

// TenantPolicy defines operator-configured security boundaries for one tenant.
type TenantPolicy struct {
	TenantID                 string
	DefaultIsolationProfile  IsolationProfile
	AllowedIsolationProfiles []IsolationProfile
	DefaultNetworkPolicyRef  string
	AllowedNetworkPolicyRefs []string
	UpstreamProxyRef         string
	DefaultDiskQuotaBytes    int64
	MaxDiskQuotaBytes        int64
	RequireOwnerMatch        bool
}

// Normalized validates and returns a defensive copy of TenantPolicy.
func (p TenantPolicy) Normalized() (TenantPolicy, error) {
	if !safeScopeSegmentPattern.MatchString(p.TenantID) || strings.Contains(p.TenantID, "..") {
		return TenantPolicy{}, fmt.Errorf("%w: invalid tenant_id %q", ErrTenantPolicyDenied, p.TenantID)
	}
	defIso := p.DefaultIsolationProfile
	if defIso == "" {
		defIso = IsolationStandard
	}
	if err := defIso.Validate(); err != nil {
		return TenantPolicy{}, err
	}
	allowedIso := append([]IsolationProfile(nil), p.AllowedIsolationProfiles...)
	if len(allowedIso) == 0 {
		allowedIso = []IsolationProfile{defIso}
	}
	for _, iso := range allowedIso {
		if err := iso.Validate(); err != nil {
			return TenantPolicy{}, err
		}
	}
	if !slices.Contains(allowedIso, defIso) {
		return TenantPolicy{}, fmt.Errorf("%w: default_isolation_profile %q not in allowed_isolation_profiles", ErrTenantPolicyDenied, defIso)
	}

	defNet := strings.TrimSpace(p.DefaultNetworkPolicyRef)
	if defNet == "" {
		defNet = NetworkPolicyAirGapped
	}
	if !safeScopeSegmentPattern.MatchString(defNet) || strings.Contains(defNet, "..") {
		return TenantPolicy{}, fmt.Errorf("%w: invalid default_network_policy_ref %q", ErrTenantPolicyDenied, p.DefaultNetworkPolicyRef)
	}
	allowedNet := make([]string, 0, len(p.AllowedNetworkPolicyRefs)+1)
	for _, ref := range p.AllowedNetworkPolicyRefs {
		trimmed := strings.TrimSpace(ref)
		if trimmed == "" || !safeScopeSegmentPattern.MatchString(trimmed) || strings.Contains(trimmed, "..") {
			return TenantPolicy{}, fmt.Errorf("%w: invalid network_policy_ref %q", ErrTenantPolicyDenied, ref)
		}
		if !slices.Contains(allowedNet, trimmed) {
			allowedNet = append(allowedNet, trimmed)
		}
	}
	if len(allowedNet) == 0 {
		allowedNet = []string{defNet}
	}
	if !slices.Contains(allowedNet, defNet) {
		return TenantPolicy{}, fmt.Errorf("%w: default_network_policy_ref %q not in allowed_network_policy_refs", ErrTenantPolicyDenied, defNet)
	}

	maxDisk := p.MaxDiskQuotaBytes
	if maxDisk <= 0 {
		maxDisk = defaultSoloDiskQuotaBytes
	}
	if maxDisk > maxHardDiskQuotaBytes {
		return TenantPolicy{}, fmt.Errorf("%w: max_disk_quota_bytes exceeds %d", ErrTenantPolicyDenied, maxHardDiskQuotaBytes)
	}
	defDisk := p.DefaultDiskQuotaBytes
	if defDisk <= 0 {
		defDisk = maxDisk
	}
	if defDisk > maxDisk {
		return TenantPolicy{}, fmt.Errorf("%w: default_disk_quota_bytes exceeds max_disk_quota_bytes", ErrTenantPolicyDenied)
	}

	return TenantPolicy{
		TenantID:                 p.TenantID,
		DefaultIsolationProfile:  defIso,
		AllowedIsolationProfiles: allowedIso,
		DefaultNetworkPolicyRef:  defNet,
		AllowedNetworkPolicyRefs: allowedNet,
		UpstreamProxyRef:         strings.TrimSpace(p.UpstreamProxyRef),
		DefaultDiskQuotaBytes:    defDisk,
		MaxDiskQuotaBytes:        maxDisk,
		RequireOwnerMatch:        p.RequireOwnerMatch,
	}, nil
}

// EffectiveWorkspacePolicy is the immutable, admission-verified security
// binding resolved for one workspace creation request.
type EffectiveWorkspacePolicy struct {
	TenantID         string
	PrincipalID      string
	IsolationProfile IsolationProfile
	NetworkPolicyRef string
	UpstreamProxyRef string
	DiskQuotaBytes   int64
}

// WorkspaceAdmissionRequest is evaluated against TenantPolicyCatalog before
// creating compute or storage resources.
type WorkspaceAdmissionRequest struct {
	Principal        Principal
	IsolationProfile string
	NetworkPolicyRef string
	DiskQuotaBytes   int64
}

// PolicyCatalog enforces tenant-scoped isolation, egress policy, and disk quota
// boundaries identically across Solo and Enterprise deployments.
type PolicyCatalog struct {
	soloMode bool
	policies map[string]TenantPolicy
}

// NewSoloPolicyCatalog constructs a zero-ceremony single-tenant policy catalog
// suitable for single-host `sandbox serve` deployments.
func NewSoloPolicyCatalog(defaultTenant string, allowedNetworkRefs []string) (*PolicyCatalog, error) {
	if strings.TrimSpace(defaultTenant) == "" {
		defaultTenant = DefaultSoloTenantID
	}
	refs := []string{NetworkPolicyAirGapped}
	for _, r := range allowedNetworkRefs {
		if trimmed := strings.TrimSpace(r); trimmed != "" && !slices.Contains(refs, trimmed) {
			refs = append(refs, trimmed)
		}
	}
	pol, err := (TenantPolicy{
		TenantID:                 defaultTenant,
		DefaultIsolationProfile:  IsolationStandard,
		AllowedIsolationProfiles: []IsolationProfile{IsolationStandard, IsolationHardened, IsolationMicroVM},
		DefaultNetworkPolicyRef:  NetworkPolicyAirGapped,
		AllowedNetworkPolicyRefs: refs,
		DefaultDiskQuotaBytes:    defaultSoloDiskQuotaBytes,
		MaxDiskQuotaBytes:        defaultSoloDiskQuotaBytes,
	}).Normalized()
	if err != nil {
		return nil, err
	}
	return &PolicyCatalog{
		soloMode: true,
		policies: map[string]TenantPolicy{pol.TenantID: pol},
	}, nil
}

// NewMultiTenantPolicyCatalog constructs a strict fail-closed multi-tenant
// catalog where unlisted tenants are always rejected.
func NewMultiTenantPolicyCatalog(policies []TenantPolicy) (*PolicyCatalog, error) {
	if len(policies) == 0 {
		return nil, fmt.Errorf("%w: at least one tenant policy is required", ErrTenantPolicyDenied)
	}
	byTenant := make(map[string]TenantPolicy, len(policies))
	for _, raw := range policies {
		norm, err := raw.Normalized()
		if err != nil {
			return nil, err
		}
		if _, dup := byTenant[norm.TenantID]; dup {
			return nil, fmt.Errorf("%w: duplicate tenant policy %q", ErrTenantPolicyDenied, norm.TenantID)
		}
		byTenant[norm.TenantID] = norm
	}
	return &PolicyCatalog{
		soloMode: false,
		policies: byTenant,
	}, nil
}

// EvaluateAdmission verifies that the caller's requested isolation_profile,
// network_policy_ref, and disk_quota_bytes are explicitly permitted for their
// tenant. Unlisted tenants, cross-tenant policy refs, and dynamic IP/domain
// injections fail closed.
func (c *PolicyCatalog) EvaluateAdmission(req WorkspaceAdmissionRequest) (EffectiveWorkspacePolicy, error) {
	if err := req.Principal.Validate(); err != nil {
		return EffectiveWorkspacePolicy{}, err
	}
	pol, ok := c.policies[req.Principal.TenantID]
	if !ok {
		return EffectiveWorkspacePolicy{}, fmt.Errorf("%w: tenant %q is not enrolled", ErrTenantPolicyDenied, req.Principal.TenantID)
	}

	iso := pol.DefaultIsolationProfile
	if strings.TrimSpace(req.IsolationProfile) != "" {
		parsed, err := ParseIsolationProfile(req.IsolationProfile)
		if err != nil {
			return EffectiveWorkspacePolicy{}, err
		}
		if !slices.Contains(pol.AllowedIsolationProfiles, parsed) {
			return EffectiveWorkspacePolicy{}, fmt.Errorf("%w: isolation_profile %q is not permitted for tenant %q",
				ErrTenantPolicyDenied, parsed, req.Principal.TenantID)
		}
		iso = parsed
	}

	netRef := pol.DefaultNetworkPolicyRef
	if rawNet := strings.TrimSpace(req.NetworkPolicyRef); rawNet != "" {
		if !safeScopeSegmentPattern.MatchString(rawNet) {
			return EffectiveWorkspacePolicy{}, fmt.Errorf("%w: invalid network_policy_ref %q (dynamic domains/IPs forbidden)",
				ErrTenantPolicyDenied, req.NetworkPolicyRef)
		}
		if !slices.Contains(pol.AllowedNetworkPolicyRefs, rawNet) {
			return EffectiveWorkspacePolicy{}, fmt.Errorf("%w: network_policy_ref %q is not permitted for tenant %q",
				ErrTenantPolicyDenied, rawNet, req.Principal.TenantID)
		}
		netRef = rawNet
	}

	diskBytes := pol.DefaultDiskQuotaBytes
	if req.DiskQuotaBytes < 0 {
		return EffectiveWorkspacePolicy{}, fmt.Errorf("%w: disk_quota_bytes must be non-negative", ErrTenantPolicyDenied)
	}
	if req.DiskQuotaBytes > 0 {
		if req.DiskQuotaBytes > pol.MaxDiskQuotaBytes {
			return EffectiveWorkspacePolicy{}, fmt.Errorf("%w: requested disk_quota_bytes %d exceeds tenant limit %d",
				ErrTenantPolicyDenied, req.DiskQuotaBytes, pol.MaxDiskQuotaBytes)
		}
		diskBytes = req.DiskQuotaBytes
	}

	return EffectiveWorkspacePolicy{
		TenantID:         req.Principal.TenantID,
		PrincipalID:      req.Principal.PrincipalID,
		IsolationProfile: iso,
		NetworkPolicyRef: netRef,
		UpstreamProxyRef: pol.UpstreamProxyRef,
		DiskQuotaBytes:   diskBytes,
	}, nil
}

// AuthorizeResource enforces tenant boundary (always) and principal ownership
// (when RequireOwnerMatch is enabled for the tenant and caller is not admin).
func (c *PolicyCatalog) AuthorizeResource(caller Principal, resourceTenantID, resourceOwnerID string) error {
	if err := caller.Validate(); err != nil {
		return err
	}
	if caller.TenantID != resourceTenantID {
		return ErrTenantMismatch
	}
	pol, ok := c.policies[caller.TenantID]
	if !ok {
		return ErrTenantMismatch
	}
	if pol.RequireOwnerMatch && !caller.IsAdmin && resourceOwnerID != "" && caller.PrincipalID != resourceOwnerID {
		return ErrTenantMismatch
	}
	return nil
}

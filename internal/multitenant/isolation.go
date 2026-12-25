// Package multitenant defines the shared multi-tenant security isolation,
// runtime isolation-profile routing, and per-tenant policy governance model
// used across both Solo single-host deployments and Enterprise multi-tenant
// clusters (ADR 0057 P1).
package multitenant

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// IsolationProfile specifies the required execution isolation tier for a
// workspace or capability slot.
type IsolationProfile string

const (
	// IsolationStandard uses hardened non-root containers (1000:1000, RO rootfs,
	// cap-drop ALL, no-new-privileges, custom seccomp) on the host kernel.
	IsolationStandard IsolationProfile = "standard"
	// IsolationHardened schedules workloads onto a user-space kernel sandbox
	// such as gVisor (Docker oci_runtime="runsc" or Kubernetes RuntimeClass="gvisor").
	IsolationHardened IsolationProfile = "hardened"
	// IsolationMicroVM schedules workloads onto hardware-virtualized microVMs
	// such as Kata Containers / Firecracker (Docker oci_runtime="kata"/"kata-fc"
	// or Kubernetes RuntimeClass="kata-fc").
	IsolationMicroVM IsolationProfile = "microvm"
)

var (
	ErrInvalidIsolationProfile     = errors.New("invalid isolation_profile")
	ErrIsolationRuntimeUnavailable = errors.New("required isolation runtime is not available on this host or cluster")
	ErrTenantPolicyDenied          = errors.New("request denied by tenant security policy")
	ErrTenantMismatch              = errors.New("tenant or principal ownership mismatch")
	ErrInvalidStorageScope         = errors.New("invalid tenant or workspace storage scope")
)

var safeScopeSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Validate checks that p is one of the three supported isolation profiles.
func (p IsolationProfile) Validate() error {
	switch p {
	case IsolationStandard, IsolationHardened, IsolationMicroVM:
		return nil
	default:
		return fmt.Errorf("%w: %q (must be standard, hardened, or microvm)", ErrInvalidIsolationProfile, p)
	}
}

// ParseIsolationProfile normalizes a raw string into an IsolationProfile
// (empty defaults to standard).
func ParseIsolationProfile(raw string) (IsolationProfile, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return IsolationStandard, nil
	}
	p := IsolationProfile(trimmed)
	if err := p.Validate(); err != nil {
		return "", err
	}
	return p, nil
}

// RuntimeCapabilities captures the actually verified runtime isolation engines
// advertised by the active Docker daemon or Kubernetes cluster at startup.
type RuntimeCapabilities struct {
	// DockerRuntimes lists OCI runtime names advertised by Docker Engine Info
	// (e.g. ["runc", "runsc", "kata-runtime"]).
	DockerRuntimes []string
	// K8sRuntimeClasses lists Kubernetes RuntimeClass names verified present in
	// the target cluster (e.g. ["gvisor", "kata-fc"]).
	K8sRuntimeClasses []string
	// PreferredHardenedDockerRuntime overrides the default "runsc".
	PreferredHardenedDockerRuntime string
	// PreferredMicroVMDockerRuntime overrides the default "kata".
	PreferredMicroVMDockerRuntime string
	// PreferredHardenedK8sClass overrides the default "gvisor".
	PreferredHardenedK8sClass string
	// PreferredMicroVMK8sClass overrides the default "kata-fc".
	PreferredMicroVMK8sClass string
}

// ResolveDockerRuntime maps an IsolationProfile to an exact, verified Docker
// OCI runtime name. It ALWAYS fails closed with ErrIsolationRuntimeUnavailable
// when hardened or microvm is requested on a host lacking the required runtime
// (zero silent downgrade to standard/runc).
func (c RuntimeCapabilities) ResolveDockerRuntime(profile IsolationProfile) (string, error) {
	if err := profile.Validate(); err != nil {
		return "", err
	}
	switch profile {
	case IsolationStandard:
		return "", nil
	case IsolationHardened:
		candidates := []string{"runsc"}
		if pref := strings.TrimSpace(c.PreferredHardenedDockerRuntime); pref != "" {
			candidates = []string{pref}
		}
		for _, rt := range candidates {
			if slices.Contains(c.DockerRuntimes, rt) {
				return rt, nil
			}
		}
		return "", fmt.Errorf("%w: isolation_profile=%q requires Docker OCI runtime %v (advertised: %v)",
			ErrIsolationRuntimeUnavailable, profile, candidates, c.DockerRuntimes)
	case IsolationMicroVM:
		candidates := []string{"kata-clh", "kata-runtime", "kata", "kata-qemu"}
		if pref := strings.TrimSpace(c.PreferredMicroVMDockerRuntime); pref != "" {
			candidates = []string{pref}
		}
		for _, rt := range candidates {
			if slices.Contains(c.DockerRuntimes, rt) {
				return rt, nil
			}
		}
		return "", fmt.Errorf("%w: isolation_profile=%q requires Docker microVM OCI runtime %v (advertised: %v)",
			ErrIsolationRuntimeUnavailable, profile, candidates, c.DockerRuntimes)
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidIsolationProfile, profile)
	}
}

// ResolveK8sRuntimeClass maps an IsolationProfile to a verified Kubernetes
// RuntimeClassName. It ALWAYS fails closed when hardened or microvm is
// requested in a cluster lacking that RuntimeClass.
func (c RuntimeCapabilities) ResolveK8sRuntimeClass(profile IsolationProfile) (string, error) {
	if err := profile.Validate(); err != nil {
		return "", err
	}
	switch profile {
	case IsolationStandard:
		return "", nil
	case IsolationHardened:
		want := strings.TrimSpace(c.PreferredHardenedK8sClass)
		if want == "" {
			want = "gvisor"
		}
		if slices.Contains(c.K8sRuntimeClasses, want) {
			return want, nil
		}
		return "", fmt.Errorf("%w: isolation_profile=%q requires Kubernetes RuntimeClass %q (available: %v)",
			ErrIsolationRuntimeUnavailable, profile, want, c.K8sRuntimeClasses)
	case IsolationMicroVM:
		want := strings.TrimSpace(c.PreferredMicroVMK8sClass)
		if want == "" {
			want = "kata-clh"
		}
		if slices.Contains(c.K8sRuntimeClasses, want) {
			return want, nil
		}
		return "", fmt.Errorf("%w: isolation_profile=%q requires Kubernetes RuntimeClass %q (available: %v)",
			ErrIsolationRuntimeUnavailable, profile, want, c.K8sRuntimeClasses)
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidIsolationProfile, profile)
	}
}

// WorkspaceStoragePrefix returns the strictly validated physical storage prefix
// "<tenant_id>/<workspace_id>" used for S3 object keys, PVC naming, and
// tenant-partitioned local volumes, rejecting traversal or delimiter injection.
func WorkspaceStoragePrefix(tenantID, workspaceID string) (string, error) {
	if !safeScopeSegmentPattern.MatchString(tenantID) || strings.Contains(tenantID, "..") {
		return "", fmt.Errorf("%w: invalid tenant_id %q", ErrInvalidStorageScope, tenantID)
	}
	if !safeScopeSegmentPattern.MatchString(workspaceID) || strings.Contains(workspaceID, "..") {
		return "", fmt.Errorf("%w: invalid workspace_id %q", ErrInvalidStorageScope, workspaceID)
	}
	return tenantID + "/" + workspaceID, nil
}

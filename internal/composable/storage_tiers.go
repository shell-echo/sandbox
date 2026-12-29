package composable

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable/planner"
)

const (
	// ToolchainMountRoot holds Tier-1 immutable read-only toolchains and SDKs.
	ToolchainMountRoot = "/opt/sandbox-toolchains"
	// ExtensionMountRoot holds Tier-2 immutable content-addressed extensions.
	ExtensionMountRoot = "/extensions"
	// WorkspaceCacheMountPath holds Tier-3 workspace-private dependency caches.
	WorkspaceCacheMountPath = "/var/cache/sandbox"
	// ExternalVolumeMountRoot holds independent persistent volumes (/volumes).
	ExternalVolumeMountRoot = "/mnt/volumes"

	maxTier1Toolchains = 16
)

var validTierIdent = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ToolchainMount describes a Tier-1 immutable read-only toolchain volume.
type ToolchainMount struct {
	ID       string `json:"id"`
	VolumeID string `json:"volume_id"`
	Digest   string `json:"digest,omitempty"`
}

// ExtensionMount describes a Tier-2 content-addressed read-only extension root.
type ExtensionMount struct {
	Source        string   `json:"source"`
	BundleDigests []string `json:"bundle_digests,omitempty"`
}

// WorkspaceCacheSpec describes a Tier-3 workspace-private dependency cache.
type WorkspaceCacheSpec struct {
	VolumeName string `json:"volume_name"`
}

// StorageTierConfig declares the optional 3-tier mounts associated with a
// Workspace, physically separated from /mnt/user-data so snapshots stay lean.
type StorageTierConfig struct {
	Toolchains []ToolchainMount    `json:"toolchains,omitempty"`
	Extensions *ExtensionMount     `json:"extensions,omitempty"`
	Cache      *WorkspaceCacheSpec `json:"cache,omitempty"`
}

// ResolvedTierMount is one validated, trust-domain-checked container mount
// derived from StorageTierConfig.
type ResolvedTierMount struct {
	Tier     int    `json:"tier"` // 1, 2, or 3
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
	NoExec   bool   `json:"no_exec"`
}

// ResolvedStoragePlan contains the safe mounts and standard cache environment
// variables computed for a specific capability slot and access mode.
type ResolvedStoragePlan struct {
	Mounts []ResolvedTierMount
	Env    map[string]string
}

func validateExtensionSource(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("tier-2 extensions source must not be empty")
	}
	if strings.HasPrefix(s, "/") {
		if filepath.Clean(s) != s || s == "/" || strings.Contains(s, "..") {
			return "", fmt.Errorf("invalid tier-2 extensions host path %q", raw)
		}
		return s, nil
	}
	if err := instance.ValidateVolumeName(s); err != nil {
		return "", fmt.Errorf("invalid tier-2 extensions volume name %q: %w", raw, err)
	}
	return s, nil
}

// PlanStorageTiers enforces ADR 0066 3-tier permission separation fail-closed:
//   - Empty accessMode inherits spec.DefaultAccessMode (failing closed if still
//     invalid or unknown).
//   - Tier 1 (/opt/sandbox-toolchains/<id>): ALWAYS ReadOnly=true.
//   - Tier 2 (/extensions): ALWAYS ReadOnly=true; excluded from untrusted GUI
//     domains (browser/desktop/untrusted_mcp) and view-only slots.
//   - Tier 3 (/var/cache/sandbox): ReadWrite ONLY for dev-rw trust-domain slots
//     with control access AND writable workspace mount mode (MountRW).
func PlanStorageTiers(spec CapabilitySpec, accessMode AccessMode, cfg StorageTierConfig) (ResolvedStoragePlan, error) {
	if accessMode == "" {
		accessMode = spec.DefaultAccessMode
	}
	if !accessMode.IsValid() {
		return ResolvedStoragePlan{}, fmt.Errorf("invalid access_mode %q for storage tier planning", accessMode)
	}
	if len(cfg.Toolchains) > maxTier1Toolchains {
		return ResolvedStoragePlan{}, fmt.Errorf("tier-1 toolchain count %d exceeds maximum %d", len(cfg.Toolchains), maxTier1Toolchains)
	}

	domain := planner.ClassifyTrustDomain(string(spec.Adapter), string(accessMode))
	allowExtensions := domain == planner.TrustDomainDevRW && accessMode == AccessModeControl
	allowRWCache := allowExtensions && (spec.WorkspaceMountMode == "" || spec.WorkspaceMountMode == MountRW)

	plan := ResolvedStoragePlan{
		Env: make(map[string]string),
	}

	seenToolchains := make(map[string]struct{}, len(cfg.Toolchains))
	for _, tc := range cfg.Toolchains {
		id := strings.TrimSpace(tc.ID)
		if !validTierIdent.MatchString(id) {
			return ResolvedStoragePlan{}, fmt.Errorf("invalid tier-1 toolchain id %q", tc.ID)
		}
		volID := strings.TrimSpace(tc.VolumeID)
		if err := instance.ValidateVolumeName(volID); err != nil {
			return ResolvedStoragePlan{}, fmt.Errorf("tier-1 toolchain %q invalid volume_id %q: %w", id, tc.VolumeID, err)
		}
		if _, dup := seenToolchains[id]; dup {
			return ResolvedStoragePlan{}, fmt.Errorf("duplicate tier-1 toolchain id %q", id)
		}
		seenToolchains[id] = struct{}{}
		plan.Mounts = append(plan.Mounts, ResolvedTierMount{
			Tier:     1,
			Source:   volID,
			Target:   path.Join(ToolchainMountRoot, id),
			ReadOnly: true,
			NoExec:   false,
		})
	}

	if cfg.Extensions != nil && strings.TrimSpace(cfg.Extensions.Source) != "" && allowExtensions {
		src, err := validateExtensionSource(cfg.Extensions.Source)
		if err != nil {
			return ResolvedStoragePlan{}, err
		}
		plan.Mounts = append(plan.Mounts, ResolvedTierMount{
			Tier:     2,
			Source:   src,
			Target:   ExtensionMountRoot,
			ReadOnly: true,
			NoExec:   false,
		})
	}

	if cfg.Cache != nil && strings.TrimSpace(cfg.Cache.VolumeName) != "" && allowRWCache {
		volName := strings.TrimSpace(cfg.Cache.VolumeName)
		if err := instance.ValidateVolumeName(volName); err != nil {
			return ResolvedStoragePlan{}, fmt.Errorf("tier-3 cache invalid volume_name %q: %w", cfg.Cache.VolumeName, err)
		}
		plan.Mounts = append(plan.Mounts, ResolvedTierMount{
			Tier:     3,
			Source:   volName,
			Target:   WorkspaceCacheMountPath,
			ReadOnly: false,
			NoExec:   true,
		})
		plan.Env["GOMODCACHE"] = WorkspaceCacheMountPath + "/go/pkg/mod"
		plan.Env["UV_CACHE_DIR"] = WorkspaceCacheMountPath + "/uv"
		plan.Env["PIP_CACHE_DIR"] = WorkspaceCacheMountPath + "/pip"
		plan.Env["PNPM_STORE_DIR"] = WorkspaceCacheMountPath + "/pnpm"
		plan.Env["NPM_CONFIG_CACHE"] = WorkspaceCacheMountPath + "/npm"
	}

	return plan, nil
}

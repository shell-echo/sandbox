//go:build phase6slice6gate

package productphase6gate

import (
	"fmt"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const (
	slice6V2FDLoaderBinaryPath = "/usr/local/bin/phase6-fd-loader"
	slice6V2RoleBinaryPath     = "/usr/local/bin/phase6-role"
)

// slice6V2RoleExecutionSpec binds each of the 82 ProfileV2 principals to its
// authoritative production build target, runtime execution class, verified
// in-image binary path (probed directly on the 15 ARM64 OCI images), and
// network isolation mode.
type slice6V2RoleExecutionSpec struct {
	DeploymentName string
	BuildTarget    string
	ExecutionClass string // "direct", "fd_loader", "composite_control", "composite_scanner", "composite_tls_agent", "browser_published", "desktop_candidate"
	UsesFDLoader   bool
	SocketOnly     bool
	BinaryPath     string
}

func resolveSlice6V2RoleCatalog(profile securityprofile.ProfileV2) ([]slice6V2RoleExecutionSpec, error) {
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("profile validate: %w", err)
	}
	specs := make([]slice6V2RoleExecutionSpec, 0, len(profile.Principals))
	seen := make(map[string]struct{}, len(profile.Principals))
	for _, p := range profile.Principals {
		if _, dup := seen[p.Name]; dup {
			return nil, fmt.Errorf("duplicate principal %s", p.Name)
		}
		seen[p.Name] = struct{}{}
		target, err := securityprofile.Slice6V2ImageTarget(p.Name)
		if err != nil || target == "" {
			return nil, fmt.Errorf("principal %s has no v2 image target: %w", p.Name, err)
		}
		spec := slice6V2RoleExecutionSpec{
			DeploymentName: p.Name,
			BuildTarget:    target,
			SocketOnly:     len(p.Networks) == 0,
		}
		switch p.Name {
		case "provider-docker-control":
			spec.ExecutionClass = "composite_control"
			spec.UsesFDLoader = true
			spec.BinaryPath = slice6V2FDLoaderBinaryPath
		case "provider-artifact-scanner":
			spec.ExecutionClass = "composite_scanner"
			spec.UsesFDLoader = false
			spec.BinaryPath = slice6V2RoleBinaryPath
		case "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent":
			spec.ExecutionClass = "composite_tls_agent"
			spec.UsesFDLoader = true
			spec.BinaryPath = slice6V2FDLoaderBinaryPath
		default:
			switch target {
			case securityprofile.Slice6BrowserPublishedImage:
				spec.ExecutionClass = "browser_published"
				spec.BinaryPath = "/usr/bin/chromium"
			case securityprofile.Slice6DesktopCandidateImage:
				spec.ExecutionClass = "desktop_candidate"
				spec.BinaryPath = slice6V2RoleBinaryPath
			case "break-glass-controller",
				"certificate-controller",
				"egress-policy-state-authority",
				"workload-credential-controller-v2",
				"workload-material-agent",
				"workload-tls-agent":
				spec.ExecutionClass = "fd_loader"
				spec.UsesFDLoader = true
				spec.BinaryPath = slice6V2FDLoaderBinaryPath
			default:
				spec.ExecutionClass = "direct"
				spec.UsesFDLoader = false
				spec.BinaryPath = slice6V2RoleBinaryPath
			}
		}
		specs = append(specs, spec)
	}
	if len(specs) != 82 {
		return nil, fmt.Errorf("resolved %d specs, want 82", len(specs))
	}
	return specs, nil
}

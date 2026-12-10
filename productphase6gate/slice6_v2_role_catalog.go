//go:build phase6slice6gate

package productphase6gate

import (
	"fmt"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// slice6V2RoleExecutionSpec binds each of the 82 ProfileV2 principals to its
// authoritative production build target, runtime execution class, and network
// isolation mode so the live formal gate never uses ad-hoc role guesses.
type slice6V2RoleExecutionSpec struct {
	DeploymentName string
	BuildTarget    string
	ExecutionClass string // "direct", "fd_loader", "composite_control", "composite_scanner", "composite_tls_agent", "browser_published", "desktop_candidate"
	SocketOnly     bool
	BinaryPath     string
}

func resolveSlice6V2RoleCatalog(profile phase6security.ProfileV2) ([]slice6V2RoleExecutionSpec, error) {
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
		target, err := phase6security.Slice6V2ImageTarget(p.Name)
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
			spec.BinaryPath = "/usr/local/bin/provider-docker-control"
		case "provider-artifact-scanner":
			spec.ExecutionClass = "composite_scanner"
			spec.BinaryPath = "/usr/local/bin/provider-artifact-scanner"
		case "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent":
			spec.ExecutionClass = "composite_tls_agent"
			spec.BinaryPath = "/usr/local/bin/workload-tls-agent"
		default:
			switch target {
			case phase6security.Slice6BrowserPublishedImage:
				spec.ExecutionClass = "browser_published"
				spec.BinaryPath = "/usr/bin/chromium"
			case phase6security.Slice6DesktopCandidateImage:
				spec.ExecutionClass = "desktop_candidate"
				spec.BinaryPath = "/usr/local/bin/desktop-broker"
			default:
				if strings.HasSuffix(p.Name, "-tls-agent") || strings.HasSuffix(p.Name, "-material-agent") {
					spec.ExecutionClass = "direct"
				} else if target == "core" || target == "browser-action-ingress" ||
					target == "browser-egress-gateway" || target == "egress-policy-broker" ||
					target == "egress-policy-state-authority" || target == "terminal-broker" ||
					target == "desktop-broker" || target == "browser-executor-backend" ||
					target == "desktop-executor-backend" {
					spec.ExecutionClass = "fd_loader"
				} else {
					spec.ExecutionClass = "direct"
				}
				if target == "core" {
					spec.BinaryPath = "/usr/local/bin/sandbox-runtime"
				} else {
					spec.BinaryPath = "/usr/local/bin/" + target
				}
			}
		}
		specs = append(specs, spec)
	}
	if len(specs) != 82 {
		return nil, fmt.Errorf("resolved %d specs, want 82", len(specs))
	}
	return specs, nil
}

package profilebuilder

import (
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// newPrincipalSkeleton binds the complete reviewed deployment list to one
// fresh run's authorization identities and expected TLS leaf policies. It is
// deliberately incomplete until image, placement, mount, listener, resource
// and external/bootstrap binding succeeds; never launch from this draft.
func newPrincipalSkeleton(runID, environmentDigest, principalProfileDigest string) ([]securityprofile.Principal, error) {
	identities, err := securityprofile.Slice6DesiredAuthorizationPrincipals(runID,
		environmentDigest, principalProfileDigest)
	if err != nil {
		return nil, ErrInvalidPlacement
	}
	names := securityprofile.Slice6DesiredDeploymentNames()
	if len(names) != len(identities)+2 {
		return nil, ErrInvalidPlacement
	}
	principals := make([]securityprofile.Principal, 0, len(names))
	for _, name := range names {
		kind, err := securityprofile.Slice6DesiredDeploymentKind(name)
		if err != nil {
			return nil, ErrInvalidPlacement
		}
		principal := securityprofile.Principal{Name: name, Kind: kind,
			ReadOnlyRootFilesystem: true, NoNewPrivileges: true, DroppedCapabilities: []string{"ALL"},
			DirectEgressBlocked: true}
		if kind == "sandbox" {
			controller := "provider-browser-runtime"
			if name == "desktop-sandbox-runtime" {
				controller = "provider-desktop-runtime"
			} else if name != "browser-sandbox-runtime" {
				return nil, ErrInvalidPlacement
			}
			owner, found := identities[controller]
			if !found {
				return nil, ErrInvalidPlacement
			}
			principal.ControllingPrincipalDigest = owner.Digest()
		} else {
			identity, found := identities[name]
			if !found {
				return nil, ErrInvalidPlacement
			}
			principal.AuthorizationPrincipal = &identity
			principal.PrincipalDigest = identity.Digest()
		}
		principal.TLS, err = securityprofile.Slice6DesiredTLSIdentity(name, principal.PrincipalDigest)
		if err != nil {
			return nil, ErrInvalidPlacement
		}
		principals = append(principals, principal)
	}
	return principals, nil
}

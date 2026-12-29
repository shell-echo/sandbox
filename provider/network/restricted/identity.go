// Package restricted defines the sealed Provider-local identity and policy
// shared by restricted-egress network implementations. It is not a wire API.
package restricted

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
)

const (
	ManagedLabel            = "io.github.shell-echo.sandbox.managed"
	OwnerLabel              = "io.github.shell-echo.sandbox.owner"
	NamespaceLabel          = "io.github.shell-echo.sandbox.namespace"
	ControllerLabel         = "io.github.shell-echo.sandbox.controller-id"
	SandboxLabel            = "io.github.shell-echo.sandbox.provider-sandbox-id"
	BrowserSessionLabel     = "io.github.shell-echo.sandbox.browser-session-id"
	DesktopSessionLabel     = "io.github.shell-echo.sandbox.desktop-session-id"
	CodingAllocationLabel   = "io.github.shell-echo.sandbox.coding-allocation-id"
	RuntimeProfileLabel     = "io.github.shell-echo.sandbox.runtime-profile"
	WorkloadRoleLabel       = "io.github.shell-echo.sandbox.restricted-workload-role"
	WorkloadIdentityLabel   = "io.github.shell-echo.sandbox.restricted-workload-identity"
	WorkloadGenerationLabel = "io.github.shell-echo.sandbox.restricted-workload-generation"
	WorkloadFenceLabel      = "io.github.shell-echo.sandbox.restricted-workload-fence"
	WorkloadLeaseLabel      = "io.github.shell-echo.sandbox.restricted-network-lease"
)

var (
	ErrInvalidIdentity = errors.New("invalid restricted-egress workload identity")
	identifierPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
)

type workloadRole uint8

const (
	roleBrowser workloadRole = iota + 1
	roleDesktop
	roleCoding
)

// Identity is deliberately sealed: callers can construct only Browser,
// Desktop, or Coding identities and cannot inject a role, workload name,
// owner, session label, or runtime profile.
type Identity struct {
	role       workloadRole
	namespace  string
	controller string
	sandbox    string
	session    string
	generation int64
	fence      int64
}

func BrowserIdentity(namespace, controller, sandbox, session string, generation, fence int64) (Identity, error) {
	return newIdentity(roleBrowser, namespace, controller, sandbox, session, generation, fence)
}

func DesktopIdentity(namespace, controller, sandbox, session string, generation, fence int64) (Identity, error) {
	return newIdentity(roleDesktop, namespace, controller, sandbox, session, generation, fence)
}

func CodingIdentity(namespace, controller, sandbox, allocation string, generation, fence int64) (Identity, error) {
	return newIdentity(roleCoding, namespace, controller, sandbox, allocation, generation, fence)
}

func newIdentity(role workloadRole, namespace, controller, sandbox, session string, generation, fence int64) (Identity, error) {
	identity := Identity{role: role, namespace: namespace, controller: controller, sandbox: sandbox, session: session, generation: generation, fence: fence}
	if identity.Validate() != nil {
		return Identity{}, ErrInvalidIdentity
	}
	return identity, nil
}

func (i Identity) Validate() error {
	if (i.role != roleBrowser && i.role != roleDesktop && i.role != roleCoding) || i.generation < 1 || i.fence < 1 {
		return ErrInvalidIdentity
	}
	for _, value := range []string{i.namespace, i.controller, i.sandbox, i.session} {
		if !identifierPattern.MatchString(value) {
			return ErrInvalidIdentity
		}
	}
	return nil
}

func (i Identity) Role() string {
	switch i.role {
	case roleBrowser:
		return "browser"
	case roleDesktop:
		return "desktop"
	case roleCoding:
		return "coding"
	default:
		return ""
	}
}

func (i Identity) Namespace() string  { return i.namespace }
func (i Identity) Controller() string { return i.controller }
func (i Identity) Sandbox() string    { return i.sandbox }
func (i Identity) Session() string    { return i.session }
func (i Identity) Generation() int64  { return i.generation }
func (i Identity) Fence() int64       { return i.fence }

func (i Identity) WorkloadName() string {
	if i.Validate() != nil {
		return ""
	}
	if i.role == roleCoding {
		digest := sha256.Sum256([]byte(i.sandbox))
		return "sandbox-provider-" + hex.EncodeToString(digest[:12])
	}
	digest := sha256.Sum256([]byte(i.sandbox + "\x00" + i.session))
	return "sandbox-" + i.Role() + "-" + hex.EncodeToString(digest[:16])
}

func (i Identity) SessionLabel() string {
	switch i.role {
	case roleBrowser:
		return BrowserSessionLabel
	case roleDesktop:
		return DesktopSessionLabel
	case roleCoding:
		return CodingAllocationLabel
	default:
		return ""
	}
}

func (i Identity) Owner() string {
	switch i.role {
	case roleBrowser:
		return "provider-browser-runtime"
	case roleDesktop:
		return "provider-desktop-runtime"
	case roleCoding:
		return "provider-lifecycle"
	default:
		return ""
	}
}

func (i Identity) RuntimeProfile() string {
	switch i.role {
	case roleBrowser:
		return "sandbox-browser-v1"
	case roleDesktop:
		return "sandbox-desktop-v1"
	case roleCoding:
		return "sandbox-coding-shell-v1"
	default:
		return ""
	}
}

func (i Identity) NetworkPrefix() string {
	switch i.role {
	case roleBrowser:
		return "sandbox-browser-egress-"
	case roleDesktop:
		return "sandbox-desktop-egress-"
	case roleCoding:
		return "sandbox-coding-egress-"
	default:
		return ""
	}
}

func (i Identity) GatewayPrefix() string {
	switch i.role {
	case roleBrowser:
		return "sandbox-browser-gateway-"
	case roleDesktop:
		return "sandbox-desktop-gateway-"
	case roleCoding:
		return "sandbox-coding-gateway-"
	default:
		return ""
	}
}

func (i Identity) LeasePrefix() string {
	switch i.role {
	case roleBrowser:
		return "browser-egress-"
	case roleDesktop:
		return "desktop-egress-"
	case roleCoding:
		return "coding-egress-"
	default:
		return ""
	}
}

func (i Identity) Digest() string {
	if i.Validate() != nil {
		return ""
	}
	value := struct {
		Domain     string `json:"domain"`
		Role       string `json:"role"`
		Namespace  string `json:"namespace"`
		Controller string `json:"controller_id"`
		Sandbox    string `json:"sandbox_id"`
		Session    string `json:"session_id"`
		Generation int64  `json:"generation"`
		Fence      int64  `json:"fence"`
	}{"sandbox/restricted-workload-identity/v1", i.Role(), i.namespace, i.controller, i.sandbox, i.session, i.generation, i.fence}
	document, _ := json.Marshal(value)
	digest := sha256.Sum256(document)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func (i Identity) WorkloadLabels(lease string) map[string]string {
	if i.Validate() != nil || !identifierPattern.MatchString(lease) {
		return nil
	}
	return map[string]string{
		ManagedLabel:            "true",
		OwnerLabel:              i.Owner(),
		NamespaceLabel:          i.namespace,
		ControllerLabel:         i.controller,
		SandboxLabel:            i.sandbox,
		i.SessionLabel():        i.session,
		RuntimeProfileLabel:     i.RuntimeProfile(),
		WorkloadRoleLabel:       i.Role(),
		WorkloadIdentityLabel:   i.Digest(),
		WorkloadGenerationLabel: strconv.FormatInt(i.generation, 10),
		WorkloadFenceLabel:      strconv.FormatInt(i.fence, 10),
		WorkloadLeaseLabel:      lease,
	}
}

// Package docker provisions a fail-closed restricted-egress Docker network
// for one sealed Provider-local Browser or Desktop workload identity.
package docker

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/shell-echo/sandbox/internal/sandboxidentity"
	"github.com/shell-echo/sandbox/provider/network/restricted"
)

const (
	GatewayUser       = "65532:65532"
	GatewayEntrypoint = "/browser-egress-gateway"
	GatewayComponent  = "browser-egress-gateway-v1"
	GatewayPath       = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

	// UplinkRole is the locked ownership label on the shared restricted-egress
	// uplink. Its historical value is retained for Browser compatibility.
	UplinkRole = "browser-egress-uplink"

	maxPolicies        = 64
	maxGatewayMemory   = 1 << 30
	maxGatewayNanoCPUs = 4_000_000_000
	maxGatewayPIDs     = 256
	maxTimeoutSeconds  = 600
)

var (
	ErrInvalidOptions     = errors.New("invalid restricted-network options")
	ErrPolicyUnavailable  = errors.New("egress policy is unavailable")
	ErrOwnershipConflict  = errors.New("restricted-network ownership conflict")
	ErrNetworkUnavailable = errors.New("restricted network is unavailable")
	ErrOutcomeUnknown     = errors.New("restricted-network outcome is unknown")

	privateValuePattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")
	digestPattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	immutableImage      = regexp.MustCompile("^(?:sha256:[0-9a-f]{64}|[A-Za-z0-9][A-Za-z0-9./:_-]*@sha256:[0-9a-f]{64})$")
)

type Options struct {
	Host                    string
	GatewayImage            string
	UplinkNetwork           string
	Supernet                string
	Namespace               string
	ControllerID            string
	Policies                []restricted.Policy
	MemoryBytes             int64
	NanoCPUs                int64
	PidsLimit               int64
	OperationTimeoutSeconds int
	StopTimeoutSeconds      int
}

type Request struct {
	SandboxID       string
	SessionID       string
	Namespace       string
	ControllerID    string
	PolicyReference string
	Generation      int64
	Fence           int64
	// Slot is nonzero only for a Provider-reserved Phase 6 allocation. The
	// caller must bind it to its durable owner-local reservation first.
	Slot sandboxidentity.Slot
}

type Attachment struct {
	DockerName             string
	GatewayContainer       string
	GatewayAddress         string
	LeaseID                string
	PolicyReference        string
	PolicyDigest           string
	WorkloadIdentityDigest string
	EgressGateway          bool
	Public                 bool
	Slot                   sandboxidentity.Slot
}

func (o Options) validate() (map[string]restricted.Policy, error) {
	if !immutableImage.MatchString(o.GatewayImage) || !privateValuePattern.MatchString(o.Namespace) ||
		!privateValuePattern.MatchString(o.ControllerID) || !validDockerName(o.UplinkNetwork) ||
		reservedNetwork(o.UplinkNetwork) || len(o.Policies) == 0 || len(o.Policies) > maxPolicies ||
		o.MemoryBytes <= 0 || o.MemoryBytes > maxGatewayMemory || o.NanoCPUs <= 0 || o.NanoCPUs > maxGatewayNanoCPUs ||
		o.PidsLimit <= 0 || o.PidsLimit > maxGatewayPIDs || o.OperationTimeoutSeconds <= 0 ||
		o.OperationTimeoutSeconds > maxTimeoutSeconds || o.StopTimeoutSeconds < 0 || o.StopTimeoutSeconds > maxTimeoutSeconds {
		return nil, ErrInvalidOptions
	}
	if strings.TrimSpace(o.Supernet) != "" {
		if _, err := parseRFC1918Supernet(o.Supernet); err != nil {
			return nil, fmt.Errorf("%w: invalid supernet", ErrInvalidOptions)
		}
	}
	policies := make(map[string]restricted.Policy, len(o.Policies))
	for _, configured := range o.Policies {
		policy, err := restricted.NormalizePolicy(configured)
		if err != nil || !privateValuePattern.MatchString(policy.Reference) {
			return nil, fmt.Errorf("%w: invalid policy", ErrInvalidOptions)
		}
		if _, exists := policies[policy.Reference]; exists {
			return nil, fmt.Errorf("%w: duplicate policy reference", ErrInvalidOptions)
		}
		policies[policy.Reference] = policy
	}
	return policies, nil
}

func validDockerName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		if (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || (index > 0 && strings.ContainsRune("_.-", character)) {
			continue
		}
		return false
	}
	return true
}

func parseRFC1918Supernet(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 24 {
		return netip.Prefix{}, ErrInvalidOptions
	}
	p = p.Masked()
	for _, rfc := range []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	} {
		if rfc.Contains(p.Addr()) && p.Bits() >= rfc.Bits() {
			return p, nil
		}
	}
	return netip.Prefix{}, ErrInvalidOptions
}

func reservedNetwork(value string) bool {
	switch value {
	case "none", "host", "bridge", "default":
		return true
	default:
		return false
	}
}

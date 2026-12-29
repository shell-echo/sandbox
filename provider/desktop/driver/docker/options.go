// Package docker provides a fail-closed Docker adapter for Provider-local
// Desktop allocations. It is separate from the coding/shell lifecycle driver
// and does not compose Provider routes or a public Gateway.
package docker

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/desktopcandidate"
	"github.com/shell-echo/sandbox/internal/sandboxidentity"
	desktopimage "github.com/shell-echo/sandbox/profiles/desktop/image"
	providerdesktop "github.com/shell-echo/sandbox/provider/desktop"
)

const (
	DesktopRuntimeProfile = desktopimage.ProfileID
	DesktopUser           = "1000:1000"

	maxDesktopAllocations = 1_000
	maxResourceBytes      = 64 << 30
	maxNanoCPUs           = 64_000_000_000
	maxPIDs               = 4_096
	maxTimeoutSeconds     = 600
)

var (
	ErrInvalidDriver      = errors.New("invalid Provider Desktop Docker driver")
	ErrInvalidOptions     = errors.New("invalid Provider Desktop Docker options")
	ErrInvalidProvenance  = errors.New("invalid Provider Desktop image provenance")
	ErrNetworkUnavailable = errors.New("Provider Desktop restricted network is unavailable")
	ErrOwnershipConflict  = errors.New("Provider Desktop runtime ownership conflict")
	ErrInvalidRuntime     = errors.New("invalid Provider Desktop runtime")

	privateValuePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
	networkNamePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

type PullPolicy string

const (
	PullNever        PullPolicy = "never"
	PullIfNotPresent PullPolicy = "if_not_present"
	PullAlways       PullPolicy = "always"
)

type Clock interface{ Now() time.Time }
type ClockFunc func() time.Time

func (f ClockFunc) Now() time.Time { return f() }

type Options struct {
	Host                           string
	Image                          string
	PullPolicy                     PullPolicy
	MemoryBytes                    int64
	NanoCPUs                       int64
	PidsLimit                      int64
	InputsBytes                    int64
	TmpfsBytes                     int64
	WorkspaceBytes                 int64
	OutputsBytes                   int64
	OperationTimeoutSeconds        int
	ProvenanceTimeoutSeconds       int
	PullTimeoutSeconds             int
	StopTimeoutSeconds             int
	DataRoot                       string
	ProductionManifestPath         string
	CandidateManifestPath          string
	Namespace                      string
	ControllerID                   string
	NetworkPolicyReference         string
	AllowedNetworkPolicyReferences []string
	MaxSessionsPerSandbox          int
	MaxSessionsPerController       int
	Clock                          Clock
	BridgeKeyID                    string
	BridgePublicKey                ed25519.PublicKey
}

type ProvenanceVerifier interface {
	Verify(context.Context, desktopimage.Publication) error
}

// NetworkAttachment is adapter-private evidence returned by a mandatory
// restricted-egress provisioner. DockerName and LeaseID are never projected to
// Provider or Gateway clients.
type NetworkAttachment struct {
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

func (a NetworkAttachment) validate(allowedPolicies ...string) error {
	resolver, resolverErr := netip.ParseAddr(a.GatewayAddress)
	if !networkNamePattern.MatchString(a.DockerName) || !networkNamePattern.MatchString(a.GatewayContainer) ||
		!privateValuePattern.MatchString(a.LeaseID) || len(allowedPolicies) == 0 || !slices.Contains(allowedPolicies, a.PolicyReference) ||
		!digestPattern.MatchString(a.PolicyDigest) || !digestPattern.MatchString(a.WorkloadIdentityDigest) || resolverErr != nil || !resolver.Is4() || !resolver.IsPrivate() ||
		!a.EgressGateway || a.Public || (a.Slot != (sandboxidentity.Slot{}) && a.Slot.Validate() != nil) {
		return ErrNetworkUnavailable
	}
	switch a.DockerName {
	case "none", "host", "bridge", "default":
		return ErrNetworkUnavailable
	}
	return nil
}

type NetworkRequest struct {
	SandboxID        string
	DesktopSessionID string
	Namespace        string
	ControllerID     string
	PolicyReference  string
	Generation       int64
	FencingToken     int64
	Slot             sandboxidentity.Slot
}

type RestrictedNetwork interface {
	Ready(context.Context, string) error
	// Acquire must be idempotent for the request identity. An error means no
	// lease was acquired; successful results must remain inspectable and
	// releasable after Provider process reconstruction.
	Acquire(context.Context, NetworkRequest) (NetworkAttachment, error)
	Inspect(context.Context, NetworkAttachment) error
	Release(context.Context, NetworkAttachment) error
}

func (o Options) validate() error {
	publication := desktopimage.LockedPublication()
	if o.Image != publication.Image() || !filepath.IsAbs(o.ProductionManifestPath) || o.CandidateManifestPath != "" {
		return fmt.Errorf("%w: image does not match the locked publication", ErrInvalidOptions)
	}
	return o.validateCommon()
}

func (o Options) validateCandidate(candidate desktopcandidate.Manifest) error {
	if candidate.Validate() != nil || o.Image != candidate.ImageDigest || o.PullPolicy != PullNever ||
		!filepath.IsAbs(o.CandidateManifestPath) || o.ProductionManifestPath != "" {
		return fmt.Errorf("%w: image does not match the local candidate", ErrInvalidOptions)
	}
	return o.validateCommon()
}

func (o Options) validateCommon() error {
	switch o.PullPolicy {
	case PullNever, PullIfNotPresent, PullAlways:
	default:
		return fmt.Errorf("%w: unsupported pull policy", ErrInvalidOptions)
	}
	for _, value := range []int64{o.MemoryBytes, o.InputsBytes, o.TmpfsBytes, o.WorkspaceBytes, o.OutputsBytes} {
		if value <= 0 || value > maxResourceBytes {
			return fmt.Errorf("%w: invalid byte limit", ErrInvalidOptions)
		}
	}
	if o.InputsBytes > o.MemoryBytes || o.TmpfsBytes > o.MemoryBytes || o.WorkspaceBytes > o.MemoryBytes || o.OutputsBytes > o.MemoryBytes ||
		o.NanoCPUs <= 0 || o.NanoCPUs > maxNanoCPUs || o.PidsLimit <= 0 || o.PidsLimit > maxPIDs {
		return fmt.Errorf("%w: invalid resource limits", ErrInvalidOptions)
	}
	if o.OperationTimeoutSeconds <= 0 || o.OperationTimeoutSeconds > maxTimeoutSeconds ||
		o.ProvenanceTimeoutSeconds <= 0 || o.ProvenanceTimeoutSeconds > maxTimeoutSeconds ||
		o.PullTimeoutSeconds <= 0 || o.PullTimeoutSeconds > maxTimeoutSeconds ||
		o.StopTimeoutSeconds < 0 || o.StopTimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("%w: invalid timeouts", ErrInvalidOptions)
	}
	if strings.TrimSpace(o.DataRoot) == "" {
		return fmt.Errorf("%w: state path is required", ErrInvalidOptions)
	}
	if !privateValuePattern.MatchString(o.Namespace) || !privateValuePattern.MatchString(o.ControllerID) || !privateValuePattern.MatchString(o.NetworkPolicyReference) {
		return fmt.Errorf("%w: invalid ownership or network policy identity", ErrInvalidOptions)
	}
	if len(o.AllowedNetworkPolicyReferences) > 0 {
		if len(o.AllowedNetworkPolicyReferences) > 64 {
			return fmt.Errorf("%w: too many network policies", ErrInvalidOptions)
		}
		seen := make(map[string]struct{}, len(o.AllowedNetworkPolicyReferences))
		for _, ref := range o.AllowedNetworkPolicyReferences {
			if !privateValuePattern.MatchString(ref) {
				return fmt.Errorf("%w: invalid allowed network policy reference", ErrInvalidOptions)
			}
			seen[ref] = struct{}{}
		}
		if _, ok := seen[o.NetworkPolicyReference]; !ok {
			return fmt.Errorf("%w: primary network_policy_reference must be included in allowed policies", ErrInvalidOptions)
		}
	}
	if o.MaxSessionsPerSandbox != 1 ||
		o.MaxSessionsPerController < o.MaxSessionsPerSandbox || o.MaxSessionsPerController > maxDesktopAllocations || o.Clock == nil {
		return fmt.Errorf("%w: invalid capacity or clock", ErrInvalidOptions)
	}
	if (o.BridgeKeyID == "") != (len(o.BridgePublicKey) == 0) || (o.BridgeKeyID != "" && (!privateValuePattern.MatchString(o.BridgeKeyID) || len(o.BridgePublicKey) != ed25519.PublicKeySize)) {
		return fmt.Errorf("%w: invalid Desktop bridge verification authority", ErrInvalidOptions)
	}
	return nil
}

func (o Options) policyReferences() []string {
	if len(o.AllowedNetworkPolicyReferences) == 0 {
		return []string{o.NetworkPolicyReference}
	}
	return o.AllowedNetworkPolicyReferences
}

func (o Options) allowsNetworkPolicy(ref string) bool {
	return slices.Contains(o.policyReferences(), ref)
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return context.Canceled
	}
	return ctx.Err()
}

func allocationContextError(ctx context.Context, cause error) error {
	if errors.Is(cause, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return contextError(ctx)
}

func allocationUnknown(ctx context.Context, cause error) error {
	if err := allocationContextError(ctx, cause); err != nil {
		return errors.Join(providerdesktop.ErrAllocationUnknown, err)
	}
	return providerdesktop.ErrAllocationUnknown
}

func safeContextError(public error, ctx context.Context, cause error) error {
	if contextErr := allocationContextError(ctx, cause); contextErr != nil {
		return errors.Join(public, contextErr)
	}
	return public
}

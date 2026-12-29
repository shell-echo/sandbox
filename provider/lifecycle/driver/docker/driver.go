// Package docker provides a Docker-backed Provider lifecycle adapter. It is
// independent from the local /instances Docker driver and its models.
package docker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"

	"github.com/shell-echo/sandbox/provider/lifecycle"
	"github.com/shell-echo/sandbox/provider/lifecycle/coordinator"
	"github.com/shell-echo/sandbox/provider/network/restricted"
)

const (
	CodingShellRuntimeProfile = "sandbox-coding-shell-v1"

	managedLabel            = "io.github.shell-echo.sandbox.managed"
	ownerLabel              = "io.github.shell-echo.sandbox.owner"
	sandboxLabel            = "io.github.shell-echo.sandbox.provider-sandbox-id"
	namespaceLabel          = "io.github.shell-echo.sandbox.namespace"
	controllerLabel         = "io.github.shell-echo.sandbox.controller-id"
	runtimeProfileLabel     = "io.github.shell-echo.sandbox.runtime-profile"
	generationLabel         = "io.github.shell-echo.sandbox.generation"
	specDigestLabel         = "io.github.shell-echo.sandbox.provider-spec-digest"
	providerOwner           = "provider-lifecycle"
	containerPrefix         = "sandbox-provider-"
	connectTimeout          = 10 * time.Second
	networkAttachmentFile   = "network-attachment.json"
	maxNetworkAttachmentLen = 16 << 10
)

// CodingNetworkRequest describes one opt-in restricted-egress gateway lease for
// a non-v3 Docker Coding sandbox.
type CodingNetworkRequest struct {
	SandboxID       string
	AllocationID    string
	Namespace       string
	ControllerID    string
	PolicyReference string
	Generation      int64
	Fence           int64
}

// CodingNetworkAttachment records the Provider-local per-sandbox internal
// network and gateway binding persisted durably under the sandbox mount root.
type CodingNetworkAttachment struct {
	AllocationID           string `json:"allocation_id"`
	DockerName             string `json:"docker_name"`
	GatewayContainer       string `json:"gateway_container"`
	GatewayAddress         string `json:"gateway_address"`
	LeaseID                string `json:"lease_id"`
	PolicyReference        string `json:"policy_reference"`
	PolicyDigest           string `json:"policy_digest"`
	WorkloadIdentityDigest string `json:"workload_identity_digest"`
	Generation             int64  `json:"generation"`
	Fence                  int64  `json:"fence"`
	EgressGateway          bool   `json:"egress_gateway"`
	Public                 bool   `json:"public"`
}

func (a CodingNetworkAttachment) validate(expectedPolicy string) error {
	addr, err := netip.ParseAddr(a.GatewayAddress)
	if a.DockerName == "" || a.DockerName == "none" || a.DockerName == "host" || a.DockerName == "bridge" || a.DockerName == "default" ||
		a.GatewayContainer == "" || a.LeaseID == "" || a.AllocationID == "" ||
		!a.EgressGateway || a.Public || a.Generation < 1 || a.Fence < 1 ||
		err != nil || !addr.Is4() || !addr.IsPrivate() ||
		lifecycle.ValidateDigest(a.PolicyDigest) != nil || lifecycle.ValidateDigest(a.WorkloadIdentityDigest) != nil ||
		(expectedPolicy != "" && a.PolicyReference != expectedPolicy) ||
		lifecycle.ValidateIdentifier(a.PolicyReference) != nil {
		return ErrInvalidRuntime
	}
	return nil
}

// RestrictedNetwork abstracts the optional Provider-local Coding restricted
// egress provisioner (wired strictly on non-v3 opt-in Coding deployments).
type RestrictedNetwork interface {
	Ready(ctx context.Context, policyReference string) error
	Acquire(ctx context.Context, req CodingNetworkRequest) (CodingNetworkAttachment, error)
	Inspect(ctx context.Context, att CodingNetworkAttachment) error
	Release(ctx context.Context, att CodingNetworkAttachment) error
}

var (
	ErrInvalidDriver     = errors.New("invalid Provider Docker lifecycle driver")
	ErrInvalidOptions    = errors.New("invalid Provider Docker lifecycle options")
	ErrOwnershipConflict = errors.New("Provider runtime ownership conflict")
	ErrInvalidRuntime    = errors.New("invalid Provider runtime observation")
)

type PullPolicy string

const (
	PullNever        PullPolicy = "never"
	PullIfNotPresent PullPolicy = "if_not_present"
	PullAlways       PullPolicy = "always"
)

// Options are process-owned development settings for the Provider adapter.
// The image must be pinned by sha256 and User must be a numeric non-root uid:gid.
type Options struct {
	Host                    string
	Image                   string
	Architecture            string
	PullPolicy              PullPolicy
	MemoryBytes             int64
	NanoCPUs                int64
	PidsLimit               int64
	TmpfsBytes              int64
	OperationTimeoutSeconds int
	PullTimeoutSeconds      int
	StopTimeoutSeconds      int
	User                    string
	Command                 []string
	DataRoot                string
	Namespace               string
	ControllerID            string
	RestrictedNetwork       RestrictedNetwork
	AllowedNetworkPolicies  []string
}

func (o Options) validate() (int, int, error) {
	if !isSHA256PinnedImage(o.Image) {
		return 0, 0, fmt.Errorf("%w: image must be pinned by sha256 digest", ErrInvalidOptions)
	}
	if o.Architecture != "" && o.Architecture != "amd64" && o.Architecture != "arm64" {
		return 0, 0, fmt.Errorf("%w: unsupported architecture %q", ErrInvalidOptions, o.Architecture)
	}
	switch o.PullPolicy {
	case PullNever, PullIfNotPresent, PullAlways:
	default:
		return 0, 0, fmt.Errorf("%w: unsupported pull policy", ErrInvalidOptions)
	}
	if o.MemoryBytes <= 0 || o.NanoCPUs <= 0 || o.PidsLimit <= 0 || o.TmpfsBytes <= 0 {
		return 0, 0, fmt.Errorf("%w: resource limits must be positive", ErrInvalidOptions)
	}
	if o.OperationTimeoutSeconds <= 0 || o.PullTimeoutSeconds <= 0 || o.StopTimeoutSeconds < 0 {
		return 0, 0, fmt.Errorf("%w: invalid operation timeout", ErrInvalidOptions)
	}
	if len(o.Command) == 0 {
		return 0, 0, fmt.Errorf("%w: command is required", ErrInvalidOptions)
	}
	if strings.TrimSpace(o.DataRoot) == "" {
		return 0, 0, fmt.Errorf("%w: data root is required", ErrInvalidOptions)
	}
	if !validOwnershipValue(o.Namespace) || !validOwnershipValue(o.ControllerID) {
		return 0, 0, fmt.Errorf("%w: invalid namespace or controller ID", ErrInvalidOptions)
	}
	if o.RestrictedNetwork != nil {
		if len(o.AllowedNetworkPolicies) == 0 || len(o.AllowedNetworkPolicies) > 64 {
			return 0, 0, fmt.Errorf("%w: restricted network requires 1..64 allowed policies", ErrInvalidOptions)
		}
		for _, ref := range o.AllowedNetworkPolicies {
			if lifecycle.ValidateIdentifier(ref) != nil {
				return 0, 0, fmt.Errorf("%w: invalid allowed network policy reference", ErrInvalidOptions)
			}
		}
	} else if len(o.AllowedNetworkPolicies) > 0 {
		return 0, 0, fmt.Errorf("%w: allowed network policies require a restricted network provisioner", ErrInvalidOptions)
	}
	uid, gid, err := parseNumericUser(o.User)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

// Driver creates only Provider-owned resources and returns backend-neutral
// lifecycle observations. It provides single-controller development evidence.
type Driver struct {
	engine            engine
	options           Options
	restrictedNetwork RestrictedNetwork
	dataRoot          string
	uid               int
	gid               int
	execMu            sync.Mutex
	execCaptures      map[string]chan struct{}
}

func New(ctx context.Context, options Options) (*Driver, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	backend, err := newMobyEngine(options.Host)
	if err != nil {
		return nil, fmt.Errorf("create Provider Docker client: %w", ErrInvalidDriver)
	}
	driver, err := newDriverWithStartupVerify(ctx, backend, options)
	if err != nil {
		_ = backend.close()
		return nil, err
	}
	return driver, nil
}

func newDriverWithStartupVerify(ctx context.Context, backend engine, options Options) (*Driver, error) {
	driver, err := newDriver(backend, options)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	err = backend.ping(pingCtx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("connect to Provider Docker engine: %w", ErrInvalidDriver)
	}
	if options.PullPolicy == PullNever && options.Architecture != "" {
		verifyCtx, verifyCancel := context.WithTimeout(ctx, connectTimeout)
		err = driver.verifyImageArchitecture(verifyCtx)
		verifyCancel()
		if err != nil {
			return nil, fmt.Errorf("verify Provider runtime image architecture: %w", err)
		}
	}
	if driver.restrictedNetwork != nil {
		netCtx, netCancel := context.WithTimeout(ctx, connectTimeout)
		for _, ref := range driver.options.AllowedNetworkPolicies {
			if err := driver.restrictedNetwork.Ready(netCtx, ref); err != nil {
				netCancel()
				return nil, fmt.Errorf("verify Provider Coding restricted network %q: %w", ref, ErrInvalidDriver)
			}
		}
		netCancel()
	}
	return driver, nil
}

func (d *Driver) verifyImageArchitecture(ctx context.Context) error {
	if d == nil || d.options.Architecture == "" {
		return nil
	}
	inspector, ok := d.engine.(imageArchitectureEngine)
	if !ok {
		return fmt.Errorf("%w: runtime engine cannot verify image architecture", ErrInvalidDriver)
	}
	arch, err := inspector.imageArchitecture(ctx, d.options.Image)
	if err != nil {
		if cerrdefs.IsNotFound(err) || cerrdefs.IsInvalidArgument(err) {
			return fmt.Errorf("%w: runtime image unavailable for architecture verification", ErrInvalidRuntime)
		}
		return err
	}
	if arch != d.options.Architecture {
		return fmt.Errorf("%w: runtime image architecture %q does not match configured %q", ErrInvalidRuntime, arch, d.options.Architecture)
	}
	return nil
}

func newDriver(backend engine, options Options) (*Driver, error) {
	if backend == nil {
		return nil, fmt.Errorf("%w: engine is required", ErrInvalidDriver)
	}
	uid, gid, err := options.validate()
	if err != nil {
		return nil, err
	}
	root, err := prepareDataRoot(options.DataRoot)
	if err != nil {
		return nil, err
	}
	options.Command = append([]string(nil), options.Command...)
	options.AllowedNetworkPolicies = append([]string(nil), options.AllowedNetworkPolicies...)
	return &Driver{engine: backend, options: options, restrictedNetwork: options.RestrictedNetwork, dataRoot: root, uid: uid, gid: gid, execCaptures: make(map[string]chan struct{})}, nil
}

func (d *Driver) Create(ctx context.Context, sandbox lifecycle.Sandbox) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if d == nil || d.engine == nil {
		return ErrInvalidDriver
	}
	if err := sandbox.Validate(); err != nil {
		return err
	}
	if sandbox.RuntimeProfile != CodingShellRuntimeProfile {
		return fmt.Errorf("%w: unsupported runtime profile", ErrInvalidDriver)
	}
	if sandbox.Network.Mode == lifecycle.NetworkRestricted {
		return d.createRestricted(ctx, sandbox)
	}
	inspectCtx, inspectCancel := d.operationContext(ctx)
	info, found, err := d.inspectOwned(inspectCtx, sandbox)
	if err != nil {
		inspectCancel()
		return err
	}
	if found {
		if info.networkMode != "" && info.networkMode != "none" {
			inspectCancel()
			return ErrOwnershipConflict
		}
		if err := d.verifyImageArchitecture(inspectCtx); err != nil {
			inspectCancel()
			return fmt.Errorf("verify Provider runtime image: %w", err)
		}
		err := d.startAndConfirm(inspectCtx, sandbox, info)
		inspectCancel()
		return err
	}
	inspectCancel()

	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(d.options.PullTimeoutSeconds)*time.Second)
	err = d.engine.ensureImage(pullCtx, d.options.Image, d.options.PullPolicy)
	if err == nil {
		err = d.verifyImageArchitecture(pullCtx)
	}
	pullCancel()
	if err != nil {
		return fmt.Errorf("prepare Provider runtime image: %w", err)
	}
	paths, err := d.prepareMounts(sandbox.ID)
	if err != nil {
		return err
	}

	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	if err := contextError(operationCtx); err != nil {
		return err
	}
	info, found, err = d.inspectOwned(operationCtx, sandbox)
	if err != nil {
		return err
	}
	if !found {
		request, requestErr := d.createRequest(sandbox, paths, nil)
		if requestErr != nil {
			return requestErr
		}
		if err := contextError(operationCtx); err != nil {
			return err
		}
		if _, createErr := d.engine.create(operationCtx, request); createErr != nil {
			if cerrdefs.IsInvalidArgument(createErr) || cerrdefs.IsPermissionDenied(createErr) || cerrdefs.IsNotFound(createErr) {
				return ErrInvalidRuntime
			}
			if !cerrdefs.IsConflict(createErr) {
				return unknownRuntime(operationCtx)
			}
		}
		info, found, err = d.inspectOwned(operationCtx, sandbox)
		if err != nil {
			return err
		}
		if !found {
			return unknownRuntime(operationCtx)
		}
	}
	return d.startAndConfirm(operationCtx, sandbox, info)
}

func (d *Driver) createRestricted(ctx context.Context, sandbox lifecycle.Sandbox) error {
	if d.restrictedNetwork == nil || !slices.Contains(d.options.AllowedNetworkPolicies, sandbox.Network.PolicyReference) {
		return fmt.Errorf("%w: restricted coding network policy %q is not enabled", ErrInvalidDriver, sandbox.Network.PolicyReference)
	}
	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(d.options.PullTimeoutSeconds)*time.Second)
	err := d.engine.ensureImage(pullCtx, d.options.Image, d.options.PullPolicy)
	if err == nil {
		err = d.verifyImageArchitecture(pullCtx)
	}
	pullCancel()
	if err != nil {
		return fmt.Errorf("prepare Provider runtime image: %w", err)
	}
	paths, err := d.prepareMounts(sandbox.ID)
	if err != nil {
		return err
	}

	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	if err := contextError(operationCtx); err != nil {
		return err
	}

	allocID := fmt.Sprintf("gen-%d", sandbox.Generation)
	att, err := d.restrictedNetwork.Acquire(operationCtx, CodingNetworkRequest{
		SandboxID:       sandbox.ID,
		AllocationID:    allocID,
		Namespace:       d.options.Namespace,
		ControllerID:    d.options.ControllerID,
		PolicyReference: sandbox.Network.PolicyReference,
		Generation:      int64(sandbox.Generation),
		Fence:           1,
	})
	if err != nil {
		return unknownRuntime(operationCtx)
	}
	att.AllocationID = allocID
	att.Generation = int64(sandbox.Generation)
	att.Fence = 1
	if err := d.verifyAttachmentOwnership(sandbox.ID, att); err != nil {
		return ErrOwnershipConflict
	}
	compContext := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	}
	releaseAndCleanAttachment := func() error {
		cCtx, cCancel := compContext()
		defer cCancel()
		if relErr := d.restrictedNetwork.Release(cCtx, att); relErr != nil {
			return relErr
		}
		_ = removeNetworkAttachment(paths)
		return nil
	}
	if err := att.validate(sandbox.Network.PolicyReference); err != nil {
		cCtx, cCancel := compContext()
		_ = d.restrictedNetwork.Release(cCtx, att)
		cCancel()
		return ErrInvalidRuntime
	}
	if err := saveNetworkAttachment(paths, att); err != nil {
		cCtx, cCancel := compContext()
		_ = d.restrictedNetwork.Release(cCtx, att)
		cCancel()
		return err
	}

	// Restricted coding containers MUST match a network-bound specDigest and
	// NEVER accept a legacy network-unaware digest.
	expectedDigest, err := d.restrictedSpecDigest(sandbox, att.PolicyDigest)
	if err != nil {
		return err
	}
	info, found, err := d.inspectOwnedWithDigests(operationCtx, sandbox.ID, expectedDigest)
	if err != nil {
		return err
	}
	if found {
		if info.networkMode != att.DockerName {
			return ErrOwnershipConflict
		}
		if err := d.startAndConfirmWithDigests(operationCtx, sandbox.ID, info, expectedDigest); err != nil {
			return err
		}
		if err := d.restrictedNetwork.Inspect(operationCtx, att); err != nil {
			return unknownRuntime(operationCtx)
		}
		return nil
	}

	request, requestErr := d.createRequest(sandbox, paths, &att)
	if requestErr != nil {
		if relErr := releaseAndCleanAttachment(); relErr != nil {
			return unknownRuntime(ctx)
		}
		return requestErr
	}
	if _, createErr := d.engine.create(operationCtx, request); createErr != nil {
		if cerrdefs.IsInvalidArgument(createErr) || cerrdefs.IsPermissionDenied(createErr) || cerrdefs.IsNotFound(createErr) {
			if relErr := releaseAndCleanAttachment(); relErr != nil {
				return unknownRuntime(ctx)
			}
			return ErrInvalidRuntime
		}
		if !cerrdefs.IsConflict(createErr) {
			return unknownRuntime(operationCtx)
		}
	}
	info, found, err = d.inspectOwnedWithDigests(operationCtx, sandbox.ID, expectedDigest)
	if err != nil {
		return err
	}
	if !found {
		return unknownRuntime(operationCtx)
	}
	if info.networkMode != att.DockerName {
		return ErrOwnershipConflict
	}
	compensateContainerAndNetwork := func(primaryErr error) error {
		cCtx, cCancel := compContext()
		defer cCancel()
		rmErr := d.engine.remove(cCtx, info.id)
		if rmErr != nil && !cerrdefs.IsNotFound(rmErr) {
			// Preserve network-attachment.json so subsequent Remove() can finish teardown.
			return unknownRuntime(ctx)
		}
		if relErr := d.restrictedNetwork.Release(cCtx, att); relErr != nil {
			// Preserve network-attachment.json so subsequent Remove() can release the gateway/network.
			return unknownRuntime(ctx)
		}
		_ = removeNetworkAttachment(paths)
		return primaryErr
	}
	if err := d.startAndConfirmWithDigests(operationCtx, sandbox.ID, info, expectedDigest); err != nil {
		return compensateContainerAndNetwork(err)
	}
	if err := d.restrictedNetwork.Inspect(operationCtx, att); err != nil {
		return compensateContainerAndNetwork(unknownRuntime(operationCtx))
	}
	return nil
}

func (d *Driver) startAndConfirm(ctx context.Context, sandbox lifecycle.Sandbox, info containerInfo) error {
	digest, err := d.specDigest(sandbox)
	if err != nil {
		return err
	}
	legacyDigest, err := d.legacySpecDigest(sandbox)
	if err != nil {
		return err
	}
	return d.startAndConfirmWithDigests(ctx, sandbox.ID, info, digest, legacyDigest)
}

func (d *Driver) startAndConfirmWithDigests(ctx context.Context, sandboxID string, info containerInfo, allowedDigests ...string) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if info.running && info.status == "running" {
		return nil
	}
	if info.dead || info.paused || info.restarting {
		return ErrInvalidRuntime
	}
	if err := d.engine.start(ctx, info.id); err != nil {
		return unknownRuntime(ctx)
	}
	confirmed, found, err := d.inspectOwnedWithDigests(ctx, sandboxID, allowedDigests...)
	if err != nil {
		return err
	}
	if !found || !confirmed.running || confirmed.status != "running" {
		return unknownRuntime(ctx)
	}
	return nil
}

func (d *Driver) Inspect(ctx context.Context, sandboxID string) (coordinator.RuntimeObservation, error) {
	if err := contextError(ctx); err != nil {
		return coordinator.RuntimeObservation{}, err
	}
	if d == nil || d.engine == nil {
		return coordinator.RuntimeObservation{}, ErrInvalidDriver
	}
	if err := lifecycle.ValidateIdentifier(sandboxID); err != nil {
		return coordinator.RuntimeObservation{}, err
	}
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, found, err := d.inspectOwnedID(operationCtx, sandboxID)
	if err != nil {
		return coordinator.RuntimeObservation{}, err
	}
	att, hasAtt, attErr := d.loadSandboxNetworkAttachment(sandboxID)
	if attErr != nil {
		return coordinator.RuntimeObservation{}, ErrInvalidRuntime
	}
	if hasAtt {
		if err := d.verifyAttachmentOwnership(sandboxID, att); err != nil {
			return coordinator.RuntimeObservation{}, err
		}
	}
	if !found {
		if hasAtt {
			// Residual restricted-egress attachment remains on disk (for example,
			// container removal succeeded while network Release failed). Report
			// non-absent so termination invokes Remove() to release the gateway,
			// internal network, and staged credentials before marking terminated.
			return coordinator.RuntimeObservation{State: coordinator.RuntimeProvisioning}, nil
		}
		return coordinator.RuntimeObservation{State: coordinator.RuntimeAbsent}, nil
	}
	if hasAtt {
		if info.networkMode != att.DockerName {
			return coordinator.RuntimeObservation{}, ErrOwnershipConflict
		}
	} else if info.networkMode != "" && info.networkMode != "none" {
		return coordinator.RuntimeObservation{}, ErrOwnershipConflict
	}
	switch {
	case info.running && info.status == "running" && !info.paused && !info.restarting && !info.dead:
		if hasAtt {
			if d.restrictedNetwork == nil {
				return coordinator.RuntimeObservation{}, ErrInvalidRuntime
			}
			if err := d.restrictedNetwork.Inspect(operationCtx, att); err != nil {
				return coordinator.RuntimeObservation{}, ErrInvalidRuntime
			}
		}
		return coordinator.RuntimeObservation{State: coordinator.RuntimeReady}, nil
	case info.running && info.paused && !info.restarting && !info.dead:
		return coordinator.RuntimeObservation{State: coordinator.RuntimeSuspended}, nil
	case !info.running && info.status == "created":
		return coordinator.RuntimeObservation{State: coordinator.RuntimeProvisioning}, nil
	case info.restarting:
		return coordinator.RuntimeObservation{State: coordinator.RuntimeProvisioning}, nil
	default:
		return coordinator.RuntimeObservation{}, ErrInvalidRuntime
	}
}

// InspectForTermination implements coordinator.TerminationPresenceInspector.
// It enforces full ownership and attachment integrity checks while reporting
// owned sandboxes with unhealthy/paused auxiliary gateways (or exited
// containers / residual network attachments) as non-absent so termination can
// invoke Remove() instead of getting wedged in OperationOutcomeUnknown.
func (d *Driver) InspectForTermination(ctx context.Context, sandboxID string) (coordinator.RuntimeObservation, error) {
	if err := contextError(ctx); err != nil {
		return coordinator.RuntimeObservation{}, err
	}
	if d == nil || d.engine == nil {
		return coordinator.RuntimeObservation{}, ErrInvalidDriver
	}
	if err := lifecycle.ValidateIdentifier(sandboxID); err != nil {
		return coordinator.RuntimeObservation{}, err
	}
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, found, err := d.inspectOwnedID(operationCtx, sandboxID)
	if err != nil {
		return coordinator.RuntimeObservation{}, err
	}
	att, hasAtt, attErr := d.loadSandboxNetworkAttachment(sandboxID)
	if attErr != nil {
		return coordinator.RuntimeObservation{}, ErrInvalidRuntime
	}
	if hasAtt {
		if err := d.verifyAttachmentOwnership(sandboxID, att); err != nil {
			return coordinator.RuntimeObservation{}, err
		}
	}
	if !found {
		if hasAtt {
			return coordinator.RuntimeObservation{State: coordinator.RuntimeProvisioning}, nil
		}
		return coordinator.RuntimeObservation{State: coordinator.RuntimeAbsent}, nil
	}
	if hasAtt {
		if info.networkMode != att.DockerName {
			return coordinator.RuntimeObservation{}, ErrOwnershipConflict
		}
	} else if info.networkMode != "" && info.networkMode != "none" {
		return coordinator.RuntimeObservation{}, ErrOwnershipConflict
	}
	return coordinator.RuntimeObservation{State: coordinator.RuntimeProvisioning}, nil
}

func (d *Driver) Suspend(ctx context.Context, sandboxID string) error {
	return d.controlState(ctx, sandboxID, true)
}

func (d *Driver) Resume(ctx context.Context, sandboxID string) error {
	return d.controlState(ctx, sandboxID, false)
}

func (d *Driver) controlState(ctx context.Context, sandboxID string, suspend bool) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if d == nil || d.engine == nil {
		return ErrInvalidDriver
	}
	if err := lifecycle.ValidateIdentifier(sandboxID); err != nil {
		return err
	}
	controller, ok := d.engine.(lifecycleControlEngine)
	if !ok {
		return ErrInvalidDriver
	}
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, found, err := d.inspectOwnedID(operationCtx, sandboxID)
	if err != nil {
		return err
	}
	if !found {
		return ErrInvalidRuntime
	}
	var (
		att    CodingNetworkAttachment
		hasAtt bool
	)
	if !suspend {
		var attErr error
		att, hasAtt, attErr = d.loadSandboxNetworkAttachment(sandboxID)
		if attErr != nil {
			return ErrInvalidRuntime
		}
		if hasAtt {
			if err := d.verifyAttachmentOwnership(sandboxID, att); err != nil {
				return err
			}
			if info.networkMode != att.DockerName {
				return ErrOwnershipConflict
			}
			if d.restrictedNetwork == nil || d.restrictedNetwork.Inspect(operationCtx, att) != nil {
				return ErrInvalidRuntime
			}
		} else if info.networkMode != "" && info.networkMode != "none" {
			return ErrOwnershipConflict
		}
	}
	if suspend && info.running && info.paused {
		return nil
	}
	if !suspend && info.running && !info.paused && info.status == "running" {
		return nil
	}
	if !info.running || info.dead || info.restarting || (suspend && info.paused) || (!suspend && !info.paused) {
		return ErrInvalidRuntime
	}
	if suspend {
		err = controller.pause(operationCtx, info.id)
	} else {
		err = controller.unpause(operationCtx, info.id)
	}
	if err != nil {
		return unknownRuntime(operationCtx)
	}
	rollbackResumePause := func(primaryErr error) error {
		compCtx, compCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer compCancel()
		if pauseErr := controller.pause(compCtx, info.id); pauseErr != nil {
			return unknownRuntime(ctx)
		}
		rolled, rFound, rErr := d.inspectOwnedID(compCtx, sandboxID)
		if rErr != nil || !rFound || !rolled.running || !rolled.paused {
			return unknownRuntime(ctx)
		}
		return primaryErr
	}
	confirmed, found, err := d.inspectOwnedID(operationCtx, sandboxID)
	if err != nil || !found || !confirmed.running || confirmed.dead || confirmed.restarting || confirmed.paused != suspend {
		if !suspend && hasAtt {
			return rollbackResumePause(unknownRuntime(operationCtx))
		}
		return unknownRuntime(operationCtx)
	}
	if !suspend && hasAtt {
		if d.restrictedNetwork == nil || d.restrictedNetwork.Inspect(operationCtx, att) != nil {
			return rollbackResumePause(ErrInvalidRuntime)
		}
	}
	return nil
}

// Remove is idempotent and deletes only a resource with the exact Provider
// ownership labels, releases any persisted restricted-egress gateway/network,
// and removes its deterministic mount root.
func (d *Driver) Remove(ctx context.Context, sandboxID string) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if d == nil || d.engine == nil {
		return ErrInvalidDriver
	}
	if err := lifecycle.ValidateIdentifier(sandboxID); err != nil {
		return err
	}
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	att, hasAtt, attErr := d.loadSandboxNetworkAttachment(sandboxID)
	if attErr != nil {
		return ErrInvalidRuntime
	}
	if hasAtt {
		if err := d.verifyAttachmentOwnership(sandboxID, att); err != nil {
			return err
		}
	}
	info, found, err := d.inspectOwnedID(operationCtx, sandboxID)
	if err != nil {
		return err
	}
	if found {
		if err := d.engine.remove(operationCtx, info.id); err != nil && !cerrdefs.IsNotFound(err) {
			return unknownRuntime(operationCtx)
		}
	}
	if hasAtt {
		if d.restrictedNetwork == nil {
			return ErrInvalidDriver
		}
		if err := d.restrictedNetwork.Release(operationCtx, att); err != nil {
			return unknownRuntime(operationCtx)
		}
	}
	return d.removeMounts(sandboxID)
}

func (d *Driver) verifyAttachmentOwnership(sandboxID string, att CodingNetworkAttachment) error {
	identity, err := restricted.CodingIdentity(d.options.Namespace, d.options.ControllerID, sandboxID, att.AllocationID, att.Generation, att.Fence)
	if err != nil || identity.Digest() != att.WorkloadIdentityDigest {
		return ErrOwnershipConflict
	}
	return nil
}

func (d *Driver) Close() error {
	if d == nil || d.engine == nil {
		return nil
	}
	return d.engine.close()
}

type mountPaths struct {
	root      string
	inputs    string
	workspace string
	outputs   string
}

func (d *Driver) prepareMounts(sandboxID string) (mountPaths, error) {
	paths, err := d.mountPaths(sandboxID)
	if err != nil {
		return mountPaths{}, err
	}
	if err := ensureDirectory(paths.root, 0o700, -1, -1); err != nil {
		return mountPaths{}, fmt.Errorf("prepare Provider mount root: %w", err)
	}
	// Docker Desktop does not consistently preserve host uid/gid ownership for
	// bind mounts. The hashed parent remains 0700; only its guest-mounted leaves
	// are world-readable or writable so the configured numeric user works across
	// native Linux and development VMs.
	for _, directory := range []struct {
		path string
		mode os.FileMode
	}{{paths.inputs, 0o555}, {paths.workspace, 0o777}, {paths.outputs, 0o777}} {
		if err := ensureDirectory(directory.path, directory.mode, d.uid, d.gid); err != nil {
			return mountPaths{}, fmt.Errorf("prepare Provider mount: %w", err)
		}
	}
	return paths, nil
}

func (d *Driver) removeMounts(sandboxID string) error {
	paths, err := d.mountPaths(sandboxID)
	if err != nil {
		return err
	}
	if err := makeMountTreeRemovable(paths.root); err != nil {
		return fmt.Errorf("prepare Provider mounts for removal: %w", err)
	}
	if err := os.RemoveAll(paths.root); err != nil {
		return fmt.Errorf("remove Provider mounts: %w", err)
	}
	return nil
}

func makeMountTreeRemovable(root string) error {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("Provider mount root is not a real directory")
	}
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return err
		}
		return os.Chmod(path, entryInfo.Mode().Perm()|0o700)
	})
}

func (d *Driver) mountPaths(sandboxID string) (mountPaths, error) {
	if err := lifecycle.ValidateIdentifier(sandboxID); err != nil {
		return mountPaths{}, err
	}
	sum := sha256.Sum256([]byte(sandboxID))
	root := filepath.Join(d.dataRoot, hex.EncodeToString(sum[:]))
	return mountPaths{
		root: root, inputs: filepath.Join(root, "inputs"),
		workspace: filepath.Join(root, "workspace"), outputs: filepath.Join(root, "outputs"),
	}, nil
}

func (d *Driver) createRequest(sandbox lifecycle.Sandbox, paths mountPaths, att *CodingNetworkAttachment) (createRequest, error) {
	var (
		digest string
		err    error
	)
	if att != nil {
		digest, err = d.restrictedSpecDigest(sandbox, att.PolicyDigest)
	} else {
		digest, err = d.specDigest(sandbox)
	}
	if err != nil {
		return createRequest{}, err
	}
	labels := map[string]string{
		managedLabel: "true", ownerLabel: providerOwner, sandboxLabel: sandbox.ID,
		namespaceLabel: d.options.Namespace, controllerLabel: d.options.ControllerID,
		runtimeProfileLabel: sandbox.RuntimeProfile, generationLabel: strconv.FormatUint(sandbox.Generation, 10),
		specDigestLabel: digest,
	}
	netMode := "none"
	var dns []string
	if att != nil {
		netMode = att.DockerName
		dns = []string{att.GatewayAddress}
		labels[restricted.CodingAllocationLabel] = att.AllocationID
		labels[restricted.WorkloadRoleLabel] = "coding"
		labels[restricted.WorkloadIdentityLabel] = att.WorkloadIdentityDigest
		labels[restricted.WorkloadGenerationLabel] = strconv.FormatInt(att.Generation, 10)
		labels[restricted.WorkloadFenceLabel] = strconv.FormatInt(att.Fence, 10)
		labels[restricted.WorkloadLeaseLabel] = att.LeaseID
	}
	init := true
	return createRequest{
		name: containerName(sandbox.ID), image: d.options.Image,
		command: append([]string(nil), d.options.Command...), user: d.options.User,
		workingDirectory: "/workspace", readonly: true, init: &init,
		networkMode: netMode, dns: dns,
		memoryBytes: d.options.MemoryBytes, nanoCPUs: d.options.NanoCPUs,
		pidsLimit: d.options.PidsLimit, stopTimeout: d.options.StopTimeoutSeconds,
		tmpfs: map[string]string{
			"/tmp": fmt.Sprintf("rw,noexec,nosuid,nodev,size=%d,mode=1777", d.options.TmpfsBytes),
		},
		mounts: []bindMount{
			{source: paths.inputs, target: "/inputs", readonly: true},
			{source: paths.workspace, target: "/workspace"},
			{source: paths.outputs, target: "/outputs"},
		},
		labels: labels,
	}, nil
}

func (d *Driver) restrictedSpecDigest(sandbox lifecycle.Sandbox, policyDigest string) (string, error) {
	value := struct {
		SchemaVersion         string
		SandboxID             string
		TenantID              string
		WorkOrderID           string
		WorkspaceID           string
		ProviderRevisionID    string
		RuntimeProfile        string
		SandboxSlotKey        string
		NetworkMode           string
		NetworkPolicyRef      string
		NetworkPolicyDigest   string
		EgressGatewayRequired bool
		Image                 string
		Architecture          string
		User                  string
		Command               []string
		Memory                int64
		CPU                   int64
		PIDs                  int64
		Tmpfs                 int64
	}{
		SchemaVersion: "sandbox.provider-coding-restricted/v1",
		SandboxID:     sandbox.ID, TenantID: sandbox.TenantID, WorkOrderID: sandbox.WorkOrderID,
		WorkspaceID: sandbox.WorkspaceID, ProviderRevisionID: sandbox.ProviderRevisionID,
		RuntimeProfile: sandbox.RuntimeProfile, SandboxSlotKey: sandbox.SandboxSlotKey,
		NetworkMode: string(sandbox.Network.Mode), NetworkPolicyRef: sandbox.Network.PolicyReference,
		NetworkPolicyDigest: policyDigest, EgressGatewayRequired: sandbox.Network.EgressGatewayRequired,
		Image: d.options.Image, Architecture: d.options.Architecture, User: d.options.User, Command: d.options.Command,
		Memory: d.options.MemoryBytes, CPU: d.options.NanoCPUs,
		PIDs: d.options.PidsLimit, Tmpfs: d.options.TmpfsBytes,
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode Provider restricted coding runtime identity: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func saveNetworkAttachment(paths mountPaths, att CodingNetworkAttachment) error {
	if err := att.validate(""); err != nil {
		return err
	}
	target := filepath.Join(paths.root, networkAttachmentFile)
	tmp, err := os.CreateTemp(paths.root, ".network-attachment-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := json.NewEncoder(tmp).Encode(att); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmpPath, target)
}

func removeNetworkAttachment(paths mountPaths) error {
	err := os.Remove(filepath.Join(paths.root, networkAttachmentFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (d *Driver) loadSandboxNetworkAttachment(sandboxID string) (CodingNetworkAttachment, bool, error) {
	paths, err := d.mountPaths(sandboxID)
	if err != nil {
		return CodingNetworkAttachment{}, false, err
	}
	file, err := os.Open(filepath.Join(paths.root, networkAttachmentFile))
	if errors.Is(err, os.ErrNotExist) {
		return CodingNetworkAttachment{}, false, nil
	}
	if err != nil {
		return CodingNetworkAttachment{}, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxNetworkAttachmentLen {
		return CodingNetworkAttachment{}, false, ErrInvalidRuntime
	}
	dec := json.NewDecoder(io.LimitReader(file, maxNetworkAttachmentLen+1))
	dec.DisallowUnknownFields()
	var att CodingNetworkAttachment
	if err := dec.Decode(&att); err != nil {
		return CodingNetworkAttachment{}, false, ErrInvalidRuntime
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return CodingNetworkAttachment{}, false, ErrInvalidRuntime
	}
	if err := att.validate(""); err != nil {
		return CodingNetworkAttachment{}, false, err
	}
	return att, true, nil
}

func (d *Driver) inspectOwned(ctx context.Context, sandbox lifecycle.Sandbox) (containerInfo, bool, error) {
	digest, err := d.specDigest(sandbox)
	if err != nil {
		return containerInfo{}, false, err
	}
	legacyDigest, err := d.legacySpecDigest(sandbox)
	if err != nil {
		return containerInfo{}, false, err
	}
	return d.inspectOwnedWithDigests(ctx, sandbox.ID, digest, legacyDigest)
}

func (d *Driver) inspectOwnedID(ctx context.Context, sandboxID string) (containerInfo, bool, error) {
	return d.inspectOwnedWithDigests(ctx, sandboxID)
}

func (d *Driver) inspectOwnedWithDigests(ctx context.Context, sandboxID string, allowedDigests ...string) (containerInfo, bool, error) {
	info, err := d.engine.inspect(ctx, containerName(sandboxID))
	if cerrdefs.IsNotFound(err) {
		return containerInfo{}, false, nil
	}
	if err != nil {
		return containerInfo{}, false, unknownRuntime(ctx)
	}
	labels := info.labels
	if labels[managedLabel] != "true" || labels[ownerLabel] != providerOwner ||
		labels[sandboxLabel] != sandboxID || labels[namespaceLabel] != d.options.Namespace ||
		labels[controllerLabel] != d.options.ControllerID || labels[runtimeProfileLabel] != CodingShellRuntimeProfile ||
		lifecycle.ValidateDigest(labels[specDigestLabel]) != nil {
		return containerInfo{}, false, ErrOwnershipConflict
	}
	if len(allowedDigests) > 0 {
		matched := false
		for _, expected := range allowedDigests {
			if expected != "" && labels[specDigestLabel] == expected {
				matched = true
				break
			}
		}
		if !matched {
			return containerInfo{}, false, ErrOwnershipConflict
		}
	}
	return info, true, nil
}

// legacySpecDigest preserves compatibility with containers created before
// Architecture was included in specDigest; Create still runs
// verifyImageArchitecture on matched containers before starting.
func (d *Driver) legacySpecDigest(sandbox lifecycle.Sandbox) (string, error) {
	value := struct {
		SandboxID          string
		TenantID           string
		WorkOrderID        string
		WorkspaceID        string
		ProviderRevisionID string
		RuntimeProfile     string
		SandboxSlotKey     string
		Image              string
		User               string
		Command            []string
		Memory             int64
		CPU                int64
		PIDs               int64
		Tmpfs              int64
	}{
		SandboxID: sandbox.ID, TenantID: sandbox.TenantID, WorkOrderID: sandbox.WorkOrderID,
		WorkspaceID: sandbox.WorkspaceID, ProviderRevisionID: sandbox.ProviderRevisionID,
		RuntimeProfile: sandbox.RuntimeProfile, SandboxSlotKey: sandbox.SandboxSlotKey,
		Image: d.options.Image, User: d.options.User, Command: d.options.Command,
		Memory: d.options.MemoryBytes, CPU: d.options.NanoCPUs,
		PIDs: d.options.PidsLimit, Tmpfs: d.options.TmpfsBytes,
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode Provider legacy runtime identity: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (d *Driver) specDigest(sandbox lifecycle.Sandbox) (string, error) {
	value := struct {
		SandboxID          string
		TenantID           string
		WorkOrderID        string
		WorkspaceID        string
		ProviderRevisionID string
		RuntimeProfile     string
		SandboxSlotKey     string
		Image              string
		Architecture       string
		User               string
		Command            []string
		Memory             int64
		CPU                int64
		PIDs               int64
		Tmpfs              int64
	}{
		SandboxID: sandbox.ID, TenantID: sandbox.TenantID, WorkOrderID: sandbox.WorkOrderID,
		WorkspaceID: sandbox.WorkspaceID, ProviderRevisionID: sandbox.ProviderRevisionID,
		RuntimeProfile: sandbox.RuntimeProfile, SandboxSlotKey: sandbox.SandboxSlotKey,
		Image: d.options.Image, Architecture: d.options.Architecture, User: d.options.User, Command: d.options.Command,
		Memory: d.options.MemoryBytes, CPU: d.options.NanoCPUs,
		PIDs: d.options.PidsLimit, Tmpfs: d.options.TmpfsBytes,
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode Provider runtime identity: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (d *Driver) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, time.Duration(d.options.OperationTimeoutSeconds)*time.Second)
}

func prepareDataRoot(configured string) (string, error) {
	absolute, err := filepath.Abs(configured)
	if err != nil {
		return "", fmt.Errorf("%w: resolve data root", ErrInvalidOptions)
	}
	clean := filepath.Clean(absolute)
	if clean == string(filepath.Separator) {
		return "", fmt.Errorf("%w: data root must not be filesystem root", ErrInvalidOptions)
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return "", fmt.Errorf("prepare Provider data root: %w", err)
	}
	if err := ensureDirectory(clean, 0o700, -1, -1); err != nil {
		return "", fmt.Errorf("prepare Provider data root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("resolve Provider data root: %w", err)
	}
	return resolved, nil
}

func ensureDirectory(path string, mode os.FileMode, uid, gid int) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, mode); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("path is not a real directory")
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func parseNumericUser(value string) (int, int, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%w: user must be numeric uid:gid", ErrInvalidOptions)
	}
	uid64, uidErr := strconv.ParseUint(parts[0], 10, 31)
	gid64, gidErr := strconv.ParseUint(parts[1], 10, 31)
	if uidErr != nil || gidErr != nil || uid64 == 0 || gid64 == 0 {
		return 0, 0, fmt.Errorf("%w: user must be numeric non-root uid:gid", ErrInvalidOptions)
	}
	return int(uid64), int(gid64), nil
}

func validOwnershipValue(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func isSHA256PinnedImage(image string) bool {
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return false
	}
	digested, ok := named.(reference.Digested)
	return ok && digested.Digest().Algorithm() == digest.SHA256 && digested.Digest().Validate() == nil
}

func containerName(sandboxID string) string {
	sum := sha256.Sum256([]byte(sandboxID))
	return containerPrefix + hex.EncodeToString(sum[:12])
}

func unknownRuntime(ctx context.Context) error {
	if err := contextError(ctx); err != nil {
		return errors.Join(coordinator.ErrUnknownRuntime, err)
	}
	return coordinator.ErrUnknownRuntime
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return context.Canceled
	}
	return ctx.Err()
}

var (
	_ coordinator.Driver        = (*Driver)(nil)
	_ coordinator.OrphanCleaner = (*Driver)(nil)
)

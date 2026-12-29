package docker

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressgateway"
	"github.com/shell-echo/sandbox/internal/egressproxy"
)

const (
	// EgressGatewayNetworkPrefix namespaces all managed per-slot internal=true bridges.
	EgressGatewayNetworkPrefix = "sandbox-egnet-"
	// EgressGatewayContainerPrefix namespaces all managed per-slot gateway containers.
	EgressGatewayContainerPrefix = "sandbox-egw-"
	// ResourceKindEgressGateway marks Docker resources owned by EgressGatewayProvisioner.
	ResourceKindEgressGateway = "egress-gateway"

	LabelEgressLeaseID      = "sandbox.egress.lease-id"
	LabelEgressPolicyRef    = "sandbox.egress.policy-ref"
	LabelEgressPolicyDigest = "sandbox.egress.policy-digest"

	DefaultEgressSupernet      = "10.200.0.0/16"
	defaultSubnetQuarantine    = 5 * time.Second
	defaultGatewayMemoryBytes  = 64 << 20
	defaultGatewayNanoCPUs     = 500_000_000
	defaultGatewayPidsLimit    = 128
	defaultGatewayDrainSec     = 3
	defaultGatewayReadyWait    = 10 * time.Second
	maxSubnetProbeAttempts     = 64
	egressGatewayUID           = uint32(65532)
	egressGatewayGID           = uint32(65532)
	containerUpstreamCredsPath = "/run/sandbox-egress/upstream.creds"
	containerUpstreamCAPath    = "/run/sandbox-egress/upstream-ca.pem"
	maxGatewayAuditLineBytes   = 16 << 10
)

// EgressPolicySecretMounts specifies optional host-side secret/CA file paths
// bound read-only into per-slot gateway containers for policies with a
// corporate upstream proxy. They are never serialized into env vars or labels.
type EgressPolicySecretMounts struct {
	UpstreamCredentialsFile string
	UpstreamCAFile          string
}

var (
	// ErrEgressOwnershipConflict indicates a gateway container or internal
	// network has drifted labels or unmanaged endpoints; teardown halts fail-closed.
	ErrEgressOwnershipConflict = errors.New("egress gateway ownership conflict")
	// ErrEgressSubnetExhausted indicates no collision-free /29 subnet could be allocated.
	ErrEgressSubnetExhausted = errors.New("egress gateway supernet exhausted")
)

// SlotSubnet describes one carved /29 per-slot internal bridge subnet:
//
//	.0 network, .1 Docker bridge gateway, .2 egress gateway container,
//	.3 workload slot container, .4-.6 reserved, .7 broadcast.
type SlotSubnet struct {
	Prefix        netip.Prefix
	BridgeGateway netip.Addr
	GatewayIP     netip.Addr
	WorkloadIP    netip.Addr
}

// SubnetAllocator carves collision-free /29 subnets from a dedicated RFC1918
// supernet with active lease tracking and post-release quarantine (ADR 0056).
type SubnetAllocator struct {
	mu          sync.Mutex
	supernet    netip.Prefix
	baseAddr    uint32
	totalSlots  uint32
	quarantine  time.Duration
	active      map[netip.Prefix]struct{}
	quarantined map[netip.Prefix]time.Time
	now         func() time.Time
}

// NewSubnetAllocator validates supernet (RFC1918 IPv4 with prefix <= /24) and
// constructs a deterministic /29 allocator.
func NewSubnetAllocator(supernet string, quarantine time.Duration) (*SubnetAllocator, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(supernet))
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 24 {
		return nil, fmt.Errorf("invalid egress supernet %q: must be an IPv4 CIDR between /8 and /24", supernet)
	}
	p = p.Masked()
	if !isRFC1918Prefix(p) {
		return nil, fmt.Errorf("egress supernet %q must be contained within RFC1918 private space", supernet)
	}
	if quarantine <= 0 {
		quarantine = defaultSubnetQuarantine
	}
	b := p.Addr().As4()
	base := binary.BigEndian.Uint32(b[:])
	totalSlots := uint32(1) << uint(29-p.Bits())
	return &SubnetAllocator{
		supernet:    p,
		baseAddr:    base,
		totalSlots:  totalSlots,
		quarantine:  quarantine,
		active:      make(map[netip.Prefix]struct{}),
		quarantined: make(map[netip.Prefix]time.Time),
		now:         time.Now,
	}, nil
}

func isRFC1918Prefix(p netip.Prefix) bool {
	rfc1918 := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	for _, r := range rfc1918 {
		if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
			return true
		}
	}
	return false
}

// Allocate selects a /29 subnet that does not overlap any existing Docker/host
// prefix in occupied, any active allocation, or any unexpired quarantine entry.
func (a *SubnetAllocator) Allocate(seedKey string, occupied []netip.Prefix) (SlotSubnet, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now()
	for p, until := range a.quarantined {
		if !now.Before(until) {
			delete(a.quarantined, p)
		}
	}

	sum := sha256.Sum256([]byte(seedKey))
	start := binary.BigEndian.Uint32(sum[:4]) % a.totalSlots
	limit := a.totalSlots
	if limit > maxSubnetProbeAttempts {
		limit = maxSubnetProbeAttempts
	}

	for attempt := uint32(0); attempt < limit; attempt++ {
		idx := (start + attempt) % a.totalSlots
		netUint := a.baseAddr + idx*8
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], netUint)
		prefix := netip.PrefixFrom(netip.AddrFrom4(raw), 29)
		if _, inUse := a.active[prefix]; inUse {
			continue
		}
		if _, cooling := a.quarantined[prefix]; cooling {
			continue
		}
		if overlapsAny(prefix, occupied) {
			continue
		}
		a.active[prefix] = struct{}{}
		return buildSlotSubnet(prefix, netUint), nil
	}
	return SlotSubnet{}, ErrEgressSubnetExhausted
}

// Release frees prefix from active leases and places it into short quarantine.
func (a *SubnetAllocator) Release(prefix netip.Prefix) {
	if !prefix.IsValid() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.active, prefix)
	a.quarantined[prefix] = a.now().Add(a.quarantine)
}

func buildSlotSubnet(prefix netip.Prefix, base uint32) SlotSubnet {
	addrAt := func(offset uint32) netip.Addr {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+offset)
		return netip.AddrFrom4(b)
	}
	return SlotSubnet{
		Prefix:        prefix,
		BridgeGateway: addrAt(1),
		GatewayIP:     addrAt(2),
		WorkloadIP:    addrAt(3),
	}
}

func overlapsAny(candidate netip.Prefix, occupied []netip.Prefix) bool {
	for _, p := range occupied {
		if p.IsValid() && candidate.Overlaps(p) {
			return true
		}
	}
	return false
}

// SlotGatewayRequest describes one per-slot transparent egress gateway lease.
type SlotGatewayRequest struct {
	SlotID         string
	SlotGeneration uint64
	TenantID       string
	WorkspaceID    string
	PolicyRef      string
}

// SlotGatewayAttachment is the persisted, verified binding returned by
// StartSlotGateway and passed into workload container creation and teardown.
type SlotGatewayAttachment struct {
	NetworkName      string `json:"network_name"`
	GatewayContainer string `json:"gateway_container"`
	GatewayAddress   string `json:"gateway_address"`
	WorkloadAddress  string `json:"workload_address"`
	Subnet           string `json:"subnet"`
	LeaseID          string `json:"lease_id"`
	PolicyRef        string `json:"policy_ref"`
	PolicyDigest     string `json:"policy_digest"`
}

// EgressGatewayOptions configures EgressGatewayProvisioner.
type EgressGatewayOptions struct {
	DockerHost          string
	GatewayImage        string
	PullPolicy          PullPolicy
	UplinkNetwork       string
	Supernet            string
	Namespace           string
	ControllerID        string
	MemoryBytes         int64
	NanoCPUs            int64
	PidsLimit           int64
	DrainTimeoutSeconds int
	ReadyTimeout        time.Duration
	QuarantineDuration  time.Duration
	Policies            map[string]egresscore.CompiledPolicy
	PolicyMounts        map[string]EgressPolicySecretMounts
	AuditSink           egresscore.AuditSink
	CredsStagingDir     string
}

type egressNetworkInfo struct {
	id         string
	name       string
	driver     string
	internal   bool
	enableIPv6 bool
	labels     map[string]string
	subnets    []netip.Prefix
	containers []string
}

type egressContainerInfo struct {
	id      string
	name    string
	running bool
	health  string
	labels  map[string]string
}

type gatewayContainerCreateReq struct {
	name            string
	image           string
	internalNetwork string
	internalAddress netip.Addr
	env             []string
	labels          map[string]string
	mounts          []mount.Mount
	memoryBytes     int64
	nanoCPUs        int64
	pidsLimit       int64
	stopTimeoutSec  int
}

type egressGatewayEngine interface {
	listNetworks(ctx context.Context) ([]egressNetworkInfo, error)
	inspectNetwork(ctx context.Context, name string) (egressNetworkInfo, error)
	createInternalNetwork(ctx context.Context, name string, subnet SlotSubnet, labels map[string]string) error
	removeNetwork(ctx context.Context, name string) error
	ensureImage(ctx context.Context, image string, policy PullPolicy) error
	createGatewayContainer(ctx context.Context, req gatewayContainerCreateReq) error
	connectNetwork(ctx context.Context, networkName, containerName string, gwPriority int) error
	disconnectNetwork(ctx context.Context, networkName, containerName string, force bool) error
	startContainer(ctx context.Context, name string) error
	stopContainer(ctx context.Context, name string, timeoutSeconds int) error
	inspectContainer(ctx context.Context, name string) (egressContainerInfo, error)
	listGatewayContainers(ctx context.Context) ([]egressContainerInfo, error)
	removeContainer(ctx context.Context, name string) error
	streamContainerStderr(ctx context.Context, name string) (io.ReadCloser, error)
	close() error
}

// EgressGatewayProvisioner provisions and revokes per-slot /29 internal=true
// networks and unprivileged transparent egress gateway containers on Docker
// (works identically on native Linux Docker and macOS Docker Desktop).
type auditStreamHandle struct {
	cancel context.CancelFunc
}

type EgressGatewayProvisioner struct {
	engine          egressGatewayEngine
	allocator       *SubnetAllocator
	image           string
	pullPolicy      PullPolicy
	uplink          string
	namespace       string
	controllerID    string
	memoryBytes     int64
	nanoCPUs        int64
	pidsLimit       int64
	drainSec        int
	readyTimeout    time.Duration
	policies        map[string]egresscore.CompiledPolicy
	policyMounts    map[string]EgressPolicySecretMounts
	auditSink       egresscore.AuditSink
	readyPoll       time.Duration
	credsStagingDir string
	credsChown      func(string, int, int) error

	streamMu   sync.Mutex
	logStreams map[string]*auditStreamHandle
}

// NewEgressGatewayProvisioner validates options, verifies the dedicated uplink
// network exists and is not default/host/none/internal/IPv6, and returns a
// ready provisioner.
func NewEgressGatewayProvisioner(ctx context.Context, opts EgressGatewayOptions) (*EgressGatewayProvisioner, error) {
	eng, err := newMobyEgressGatewayEngine(opts.DockerHost)
	if err != nil {
		return nil, err
	}
	prov, err := newEgressGatewayProvisionerWithEngine(ctx, eng, opts)
	if err != nil {
		_ = eng.close()
		return nil, err
	}
	return prov, nil
}

func newEgressGatewayProvisionerWithEngine(ctx context.Context, eng egressGatewayEngine, opts EgressGatewayOptions) (*EgressGatewayProvisioner, error) {
	if eng == nil {
		return nil, errors.New("egress gateway engine is required")
	}
	if strings.TrimSpace(opts.GatewayImage) == "" {
		return nil, errors.New("egress gateway image is required")
	}
	uplink := strings.TrimSpace(opts.UplinkNetwork)
	if uplink == "" || uplink == "bridge" || uplink == "host" || uplink == "none" {
		return nil, fmt.Errorf("dedicated operator-owned uplink_network is required (got %q)", opts.UplinkNetwork)
	}
	if !validOwnershipValue(opts.Namespace) || !validOwnershipValue(opts.ControllerID) {
		return nil, errors.New("valid namespace and controller_id are required for egress gateway provisioner")
	}
	supernet := strings.TrimSpace(opts.Supernet)
	if supernet == "" {
		supernet = DefaultEgressSupernet
	}
	alloc, err := NewSubnetAllocator(supernet, opts.QuarantineDuration)
	if err != nil {
		return nil, err
	}
	// Fail closed if the dedicated uplink network is missing, internal, or IPv6-enabled.
	uplinkInfo, err := eng.inspectNetwork(ctx, uplink)
	if err != nil {
		return nil, fmt.Errorf("inspect dedicated uplink_network %q: %w", uplink, err)
	}
	if uplinkInfo.driver != "bridge" {
		return nil, fmt.Errorf("uplink_network %q must use driver \"bridge\" (got %q)", uplink, uplinkInfo.driver)
	}
	if uplinkInfo.internal {
		return nil, fmt.Errorf("uplink_network %q must not be internal=true", uplink)
	}
	if uplinkInfo.enableIPv6 {
		return nil, fmt.Errorf("uplink_network %q must disable IPv6 until full IPv6 egress policy is enabled", uplink)
	}

	mem := opts.MemoryBytes
	if mem <= 0 {
		mem = defaultGatewayMemoryBytes
	}
	cpus := opts.NanoCPUs
	if cpus <= 0 {
		cpus = defaultGatewayNanoCPUs
	}
	pids := opts.PidsLimit
	if pids <= 0 {
		pids = defaultGatewayPidsLimit
	}
	drainSec := opts.DrainTimeoutSeconds
	if drainSec <= 0 {
		drainSec = defaultGatewayDrainSec
	}
	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = defaultGatewayReadyWait
	}
	pullPol := opts.PullPolicy
	if pullPol == "" {
		pullPol = PullIfNotPresent
	}
	pols := make(map[string]egresscore.CompiledPolicy, len(opts.Policies))
	for k, v := range opts.Policies {
		pols[k] = v
	}
	mounts := make(map[string]EgressPolicySecretMounts, len(opts.PolicyMounts))
	for k, v := range opts.PolicyMounts {
		mounts[k] = v
	}

	stagingDir := strings.TrimSpace(opts.CredsStagingDir)
	if stagingDir == "" {
		dirHash := sha256.Sum256([]byte(opts.Namespace + "\x00" + opts.ControllerID))
		stagingDir = filepath.Join(os.TempDir(), "sandbox-egw-creds-"+hex.EncodeToString(dirHash[:8]))
	}
	return &EgressGatewayProvisioner{
		engine:          eng,
		allocator:       alloc,
		image:           strings.TrimSpace(opts.GatewayImage),
		pullPolicy:      pullPol,
		uplink:          uplink,
		namespace:       opts.Namespace,
		controllerID:    opts.ControllerID,
		memoryBytes:     mem,
		nanoCPUs:        cpus,
		pidsLimit:       pids,
		drainSec:        drainSec,
		readyTimeout:    readyTimeout,
		policies:        pols,
		policyMounts:    mounts,
		auditSink:       opts.AuditSink,
		readyPoll:       50 * time.Millisecond,
		credsStagingDir: stagingDir,
		credsChown:      os.Chown,
		logStreams:      make(map[string]*auditStreamHandle),
	}, nil
}

// Close cancels active audit log streamers and releases underlying Docker
// client resources.
func (p *EgressGatewayProvisioner) Close() error {
	if p == nil {
		return nil
	}
	p.streamMu.Lock()
	handles := make([]*auditStreamHandle, 0, len(p.logStreams))
	for k, h := range p.logStreams {
		delete(p.logStreams, k)
		handles = append(handles, h)
	}
	p.streamMu.Unlock()
	for _, h := range handles {
		h.cancel()
	}
	if p.engine == nil {
		return nil
	}
	return p.engine.close()
}

func (p *EgressGatewayProvisioner) stagedCredsPath(gwName string) string {
	return filepath.Join(p.credsStagingDir, gwName+".creds")
}

func gatewayResourceToken(namespace, slotID string, slotGen uint64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", namespace, slotID, slotGen)))
	return hex.EncodeToString(sum[:8])
}

// StartSlotGateway allocates a collision-free /29 internal=true network,
// starts the hardened transparent egress gateway container attached to both
// the internal bridge and dedicated uplink, and waits for fast readiness.
func (p *EgressGatewayProvisioner) StartSlotGateway(ctx context.Context, req SlotGatewayRequest) (SlotGatewayAttachment, error) {
	if err := instance.ValidateID(req.SlotID); err != nil || req.SlotGeneration == 0 {
		return SlotGatewayAttachment{}, fmt.Errorf("%w: valid slot_id and positive slot_generation are required", instance.ErrInvalidSpec)
	}
	compiled, ok := p.policies[req.PolicyRef]
	if !ok {
		return SlotGatewayAttachment{}, fmt.Errorf("%w: unknown network policy %q", egresscore.ErrInvalidPolicy, req.PolicyRef)
	}

	if err := p.engine.ensureImage(ctx, p.image, p.pullPolicy); err != nil {
		return SlotGatewayAttachment{}, fmt.Errorf("prepare egress gateway image %q: %w", p.image, err)
	}

	existingNets, err := p.engine.listNetworks(ctx)
	if err != nil {
		return SlotGatewayAttachment{}, fmt.Errorf("list Docker networks for IPAM check: %w", err)
	}
	var occupied []netip.Prefix
	for _, n := range existingNets {
		occupied = append(occupied, n.subnets...)
	}
	occupied = append(occupied, collectHostInterfaceSubnets()...)

	tok := gatewayResourceToken(p.namespace, req.SlotID, req.SlotGeneration)
	netName := EgressGatewayNetworkPrefix + tok
	gwName := EgressGatewayContainerPrefix + tok
	leaseID := fmt.Sprintf("eglease-%s-%d", tok, req.SlotGeneration)

	labels := map[string]string{
		managedLabel:            "true",
		resourceKindLabel:       ResourceKindEgressGateway,
		namespaceLabel:          p.namespace,
		controllerLabel:         p.controllerID,
		LabelComposableSlotID:   req.SlotID,
		LabelComposableSlotGen:  strconv.FormatUint(req.SlotGeneration, 10),
		LabelEgressLeaseID:      leaseID,
		LabelEgressPolicyRef:    compiled.Ref(),
		LabelEgressPolicyDigest: compiled.Digest(),
	}

	const maxCreateRetries = 4
	var subnet SlotSubnet
	for attempt := 0; attempt < maxCreateRetries; attempt++ {
		var allocErr error
		subnet, allocErr = p.allocator.Allocate(leaseID, occupied)
		if allocErr != nil {
			return SlotGatewayAttachment{}, allocErr
		}
		createErr := p.engine.createInternalNetwork(ctx, netName, subnet, labels)
		if createErr == nil {
			break
		}
		// If another process or host route raced on this /29 subnet, quarantine
		// the colliding CIDR and retry deterministically with the next slot.
		if isSubnetCollisionError(createErr) && attempt+1 < maxCreateRetries {
			occupied = append(occupied, subnet.Prefix)
			p.allocator.Release(subnet.Prefix)
			continue
		}
		p.allocator.Release(subnet.Prefix)
		return SlotGatewayAttachment{}, fmt.Errorf("create internal egress network: %w", createErr)
	}
	cleanupNetwork := func() error {
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rmErr := p.engine.removeNetwork(cCtx, netName); rmErr != nil && !cerrdefs.IsNotFound(rmErr) {
			return rmErr
		}
		if _, inspectErr := p.engine.inspectNetwork(cCtx, netName); inspectErr == nil {
			return fmt.Errorf("internal egress network %q still present after removal", netName)
		} else if !cerrdefs.IsNotFound(inspectErr) {
			return inspectErr
		}
		p.allocator.Release(subnet.Prefix)
		return nil
	}

	// Verify actual IPAM after Docker network creation.
	netInfo, err := p.engine.inspectNetwork(ctx, netName)
	if err != nil || !netInfo.internal || !slices.Contains(netInfo.subnets, subnet.Prefix) {
		if netErr := cleanupNetwork(); netErr != nil {
			return SlotGatewayAttachment{}, fmt.Errorf("%w: verify created internal egress network IPAM: %v (cleanup network: %v)", egresscore.ErrOutcomeUnknown, err, netErr)
		}
		return SlotGatewayAttachment{}, fmt.Errorf("verify created internal egress network IPAM: %v", err)
	}

	var gwMounts []mount.Mount
	var gwCredsPath, gwCAPath, stagedCreds string
	cleanupStagedAndNetwork := func(primaryErr error) error {
		if stagedCreds != "" {
			if cErr := egressproxy.RemoveStagedCredentials(stagedCreds); cErr != nil {
				// Preserve the internal network & subnet allocation as a retry anchor
				// for SweepOrphanedGateways if staged credential cleanup fails.
				return fmt.Errorf("%w: %v (remove staged credentials: %v)", egresscore.ErrOutcomeUnknown, primaryErr, cErr)
			}
		}
		if netErr := cleanupNetwork(); netErr != nil {
			return fmt.Errorf("%w: %v (remove internal network: %v)", egresscore.ErrOutcomeUnknown, primaryErr, netErr)
		}
		return primaryErr
	}
	if secretMounts, hasMounts := p.policyMounts[req.PolicyRef]; hasMounts {
		if credsSrc := strings.TrimSpace(secretMounts.UpstreamCredentialsFile); credsSrc != "" {
			mountSrc, staged, err := egressproxy.StageCredentialsForGatewayWithChown(credsSrc, p.stagedCredsPath(gwName), egressGatewayUID, egressGatewayGID, p.credsChown)
			if err != nil {
				if netErr := cleanupNetwork(); netErr != nil {
					return SlotGatewayAttachment{}, fmt.Errorf("%w: prepare upstream_proxy_credentials_file: %v (cleanup network: %v)", egresscore.ErrOutcomeUnknown, err, netErr)
				}
				return SlotGatewayAttachment{}, fmt.Errorf("prepare upstream_proxy_credentials_file: %w", err)
			}
			if staged {
				stagedCreds = mountSrc
			}
			gwMounts = append(gwMounts, mount.Mount{
				Type:     mount.TypeBind,
				Source:   mountSrc,
				Target:   containerUpstreamCredsPath,
				ReadOnly: true,
			})
			gwCredsPath = containerUpstreamCredsPath
		}
		if caSrc := strings.TrimSpace(secretMounts.UpstreamCAFile); caSrc != "" {
			if _, err := egressproxy.LoadCACertPoolFile(caSrc); err != nil {
				return SlotGatewayAttachment{}, cleanupStagedAndNetwork(fmt.Errorf("validate upstream_proxy_ca_file: %w", err))
			}
			if err := egressproxy.VerifyReadableBy(caSrc, egressGatewayUID, egressGatewayGID); err != nil {
				return SlotGatewayAttachment{}, cleanupStagedAndNetwork(fmt.Errorf("verify upstream_proxy_ca_file readability: %w", err))
			}
			gwMounts = append(gwMounts, mount.Mount{
				Type:     mount.TypeBind,
				Source:   caSrc,
				Target:   containerUpstreamCAPath,
				ReadOnly: true,
			})
			gwCAPath = containerUpstreamCAPath
		}
	}

	summary := compiled.Summary()
	encodedCfg, err := egressgateway.EncodeConfig(egressgateway.Config{
		GatewayAddress:          subnet.GatewayIP.String(),
		LeaseID:                 leaseID,
		TenantID:                req.TenantID,
		WorkspaceID:             req.WorkspaceID,
		SlotID:                  req.SlotID,
		DrainTimeoutSeconds:     p.drainSec,
		UpstreamCredentialsFile: gwCredsPath,
		UpstreamCAFile:          gwCAPath,
		Policy: egresscore.PolicySpec{
			Ref:            compiled.Ref(),
			Transport:      egresscore.TransportRestrictedGateway,
			Mode:           compiled.Mode(),
			AllowedHosts:   summary.AllowedHosts,
			DeniedHosts:    summary.DeniedHosts,
			AllowedPorts:   summary.AllowedPorts,
			AllowRedirects: compiled.AllowRedirects(),
			Upstream:       compiled.Upstream(),
			Limits:         compiled.Limits(),
		},
	})
	if err != nil {
		return SlotGatewayAttachment{}, cleanupStagedAndNetwork(fmt.Errorf("encode egress gateway config: %w", err))
	}

	if err := p.engine.createGatewayContainer(ctx, gatewayContainerCreateReq{
		name:            gwName,
		image:           p.image,
		internalNetwork: netName,
		internalAddress: subnet.GatewayIP,
		env:             []string{egressgateway.ConfigEnvironment + "=" + encodedCfg},
		labels:          labels,
		mounts:          gwMounts,
		memoryBytes:     p.memoryBytes,
		nanoCPUs:        p.nanoCPUs,
		pidsLimit:       p.pidsLimit,
		stopTimeoutSec:  p.drainSec,
	}); err != nil {
		// Confirm the container is genuinely NotFound before deleting staged
		// credentials or the internal network; if Docker created the container
		// before a timeout/response loss (or inspect fails), retain resources
		// for SweepOrphanedGateways and return ErrOutcomeUnknown.
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_, inspectErr := p.engine.inspectContainer(cCtx, gwName)
		cancel()
		if !cerrdefs.IsNotFound(inspectErr) {
			return SlotGatewayAttachment{}, fmt.Errorf("%w: create egress gateway container: %v (confirm absent: %v)", egresscore.ErrOutcomeUnknown, err, inspectErr)
		}
		return SlotGatewayAttachment{}, cleanupStagedAndNetwork(fmt.Errorf("create egress gateway container: %w", err))
	}
	cleanupAll := func(primaryErr error) error {
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rmErr := p.engine.removeContainer(cCtx, gwName); rmErr != nil && !cerrdefs.IsNotFound(rmErr) {
			return fmt.Errorf("%w: %v (remove gateway container: %v)", egresscore.ErrOutcomeUnknown, primaryErr, rmErr)
		}
		if _, inspectErr := p.engine.inspectContainer(cCtx, gwName); inspectErr == nil || !cerrdefs.IsNotFound(inspectErr) {
			return fmt.Errorf("%w: %v (confirm gateway container absent: %v)", egresscore.ErrOutcomeUnknown, primaryErr, inspectErr)
		}
		return cleanupStagedAndNetwork(primaryErr)
	}

	if err := p.engine.connectNetwork(ctx, p.uplink, gwName, 1); err != nil {
		return SlotGatewayAttachment{}, cleanupAll(fmt.Errorf("connect egress gateway to uplink %q: %w", p.uplink, err))
	}
	if err := p.engine.startContainer(ctx, gwName); err != nil {
		return SlotGatewayAttachment{}, cleanupAll(fmt.Errorf("start egress gateway container: %w", err))
	}

	if err := p.waitGatewayReady(ctx, gwName); err != nil {
		return SlotGatewayAttachment{}, cleanupAll(fmt.Errorf("egress gateway readiness failed: %w", err))
	}

	p.startAuditStreamer(gwName, req, leaseID)

	return SlotGatewayAttachment{
		NetworkName:      netName,
		GatewayContainer: gwName,
		GatewayAddress:   subnet.GatewayIP.String(),
		WorkloadAddress:  subnet.WorkloadIP.String(),
		Subnet:           subnet.Prefix.String(),
		LeaseID:          leaseID,
		PolicyRef:        compiled.Ref(),
		PolicyDigest:     compiled.Digest(),
	}, nil
}

func (p *EgressGatewayProvisioner) startAuditStreamer(gwName string, req SlotGatewayRequest, leaseID string) {
	if p == nil || p.auditSink == nil || p.engine == nil {
		return
	}
	streamCtx, cancel := context.WithCancel(context.Background())
	handle := &auditStreamHandle{cancel: cancel}
	p.streamMu.Lock()
	if prev, ok := p.logStreams[gwName]; ok {
		prev.cancel()
	}
	p.logStreams[gwName] = handle
	p.streamMu.Unlock()

	go func() {
		defer func() {
			cancel()
			p.streamMu.Lock()
			if cur, ok := p.logStreams[gwName]; ok && cur == handle {
				delete(p.logStreams, gwName)
			}
			p.streamMu.Unlock()
		}()
		rc, err := p.engine.streamContainerStderr(streamCtx, gwName)
		if err != nil || rc == nil {
			return
		}
		defer func() { _ = rc.Close() }()
		scanner := bufio.NewScanner(rc)
		scanner.Buffer(make([]byte, 4096), maxGatewayAuditLineBytes)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || line[0] != '{' {
				continue
			}
			var ev egresscore.AuditEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				continue
			}
			if ev.PolicyRef == "" || ev.Decision == "" {
				continue
			}
			if ev.TenantID == "" {
				ev.TenantID = req.TenantID
			}
			if ev.WorkspaceID == "" {
				ev.WorkspaceID = req.WorkspaceID
			}
			if ev.SlotID == "" {
				ev.SlotID = req.SlotID
			}
			if ev.LeaseID == "" {
				ev.LeaseID = leaseID
			}
			_ = p.auditSink.Emit(streamCtx, ev)
		}
	}()
}

func (p *EgressGatewayProvisioner) stopAuditStreamer(gwName string) {
	if p == nil || gwName == "" {
		return
	}
	p.streamMu.Lock()
	if handle, ok := p.logStreams[gwName]; ok {
		delete(p.logStreams, gwName)
		handle.cancel()
	}
	p.streamMu.Unlock()
}

func (p *EgressGatewayProvisioner) waitGatewayReady(ctx context.Context, gwName string) error {
	waitCtx, cancel := context.WithTimeout(ctx, p.readyTimeout)
	defer cancel()

	ticker := time.NewTicker(p.readyPoll)
	defer ticker.Stop()

	for {
		info, err := p.engine.inspectContainer(waitCtx, gwName)
		if err != nil {
			return err
		}
		if !info.running {
			return errors.New("egress gateway container exited during startup")
		}
		switch strings.ToLower(strings.TrimSpace(info.health)) {
		case "healthy":
			return nil
		case "unhealthy":
			return errors.New("egress gateway container reported unhealthy")
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-ticker.C:
		}
	}
}

// StopSlotGateway executes the ADR 0056 teardown state machine:
//
//	verify ownership -> disconnect uplink -> ContainerStop(SIGTERM bounded drain)
//	-> remove container -> verify no foreign endpoints -> remove internal network
//	-> confirm Absent -> quarantine /29 subnet.
func (p *EgressGatewayProvisioner) StopSlotGateway(ctx context.Context, att SlotGatewayAttachment) error {
	if p == nil || p.engine == nil {
		return nil
	}
	if strings.TrimSpace(att.GatewayContainer) == "" && strings.TrimSpace(att.NetworkName) == "" {
		return nil
	}

	if att.GatewayContainer != "" {
		cInfo, err := p.engine.inspectContainer(ctx, att.GatewayContainer)
		if err != nil {
			if !cerrdefs.IsNotFound(err) {
				return fmt.Errorf("%w: inspect gateway container: %v", egresscore.ErrOutcomeUnknown, err)
			}
		} else {
			if !p.ownsAttachmentLabels(cInfo.labels, att) {
				return fmt.Errorf("%w: gateway container %q ownership mismatch", ErrEgressOwnershipConflict, att.GatewayContainer)
			}
			// Fail closed on ambiguous uplink disconnect errors (ignore only not-found/not-connected).
			if dErr := p.engine.disconnectNetwork(ctx, p.uplink, att.GatewayContainer, true); dErr != nil && !isNotConnectedOrNotFoundError(dErr) {
				return fmt.Errorf("%w: disconnect gateway uplink: %v", egresscore.ErrOutcomeUnknown, dErr)
			}
			if err := p.engine.stopContainer(ctx, att.GatewayContainer, p.drainSec); err != nil && !cerrdefs.IsNotFound(err) {
				return fmt.Errorf("%w: stop gateway container: %v", egresscore.ErrOutcomeUnknown, err)
			}
			if err := p.engine.removeContainer(ctx, att.GatewayContainer); err != nil && !cerrdefs.IsNotFound(err) {
				return fmt.Errorf("%w: remove gateway container: %v", egresscore.ErrOutcomeUnknown, err)
			}
		}
		// Confirm container Absent before stopping its audit stream or deleting staged creds.
		if _, err := p.engine.inspectContainer(ctx, att.GatewayContainer); err == nil {
			return fmt.Errorf("%w: gateway container %q still present after removal", egresscore.ErrOutcomeUnknown, att.GatewayContainer)
		} else if !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("%w: verify gateway container absent: %v", egresscore.ErrOutcomeUnknown, err)
		}
		p.stopAuditStreamer(att.GatewayContainer)
		if cErr := egressproxy.RemoveStagedCredentials(p.stagedCredsPath(att.GatewayContainer)); cErr != nil {
			return fmt.Errorf("%w: remove staged gateway credentials: %v", egresscore.ErrOutcomeUnknown, cErr)
		}
	}

	if att.NetworkName != "" {
		nInfo, err := p.engine.inspectNetwork(ctx, att.NetworkName)
		if err != nil {
			if !cerrdefs.IsNotFound(err) {
				return fmt.Errorf("%w: inspect internal network: %v", egresscore.ErrOutcomeUnknown, err)
			}
		} else {
			if !p.ownsAttachmentLabels(nInfo.labels, att) {
				return fmt.Errorf("%w: internal network %q ownership mismatch", ErrEgressOwnershipConflict, att.NetworkName)
			}
			if len(nInfo.containers) > 0 {
				return fmt.Errorf("%w: internal network %q still has attached containers %v", ErrEgressOwnershipConflict, att.NetworkName, nInfo.containers)
			}
			if err := p.engine.removeNetwork(ctx, att.NetworkName); err != nil && !cerrdefs.IsNotFound(err) {
				return fmt.Errorf("%w: remove internal network: %v", egresscore.ErrOutcomeUnknown, err)
			}
		}
		// Confirm network Absent.
		if _, err := p.engine.inspectNetwork(ctx, att.NetworkName); err == nil {
			return fmt.Errorf("%w: internal network %q still present after removal", egresscore.ErrOutcomeUnknown, att.NetworkName)
		} else if !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("%w: verify internal network absent: %v", egresscore.ErrOutcomeUnknown, err)
		}
	}

	if att.Subnet != "" {
		if prefix, err := netip.ParsePrefix(att.Subnet); err == nil {
			p.allocator.Release(prefix)
		}
	}
	return nil
}

// Revoke implements egresscore.Revoker for Docker per-slot gateways.
func (p *EgressGatewayProvisioner) Revoke(ctx context.Context, target egresscore.Target, _ egresscore.Reason) (egresscore.Receipt, error) {
	if target.SlotID == "" || target.Generation == 0 {
		return egresscore.Receipt{}, egresscore.ErrInvalidPolicy
	}
	tok := gatewayResourceToken(p.namespace, target.SlotID, target.Generation)
	att := SlotGatewayAttachment{
		NetworkName:      EgressGatewayNetworkPrefix + tok,
		GatewayContainer: EgressGatewayContainerPrefix + tok,
		LeaseID:          target.LeaseID,
	}
	if err := p.StopSlotGateway(ctx, att); err != nil {
		return egresscore.Receipt{}, err
	}
	return egresscore.Receipt{
		LeaseID:         target.LeaseID,
		Generation:      target.Generation,
		Fence:           target.Fence,
		DrainedAt:       time.Now().UTC(),
		ConfirmedAbsent: true,
	}, nil
}

func (p *EgressGatewayProvisioner) ownsLabels(labels map[string]string) bool {
	return labels[managedLabel] == "true" &&
		labels[resourceKindLabel] == ResourceKindEgressGateway &&
		labels[namespaceLabel] == p.namespace &&
		labels[controllerLabel] == p.controllerID
}

func (p *EgressGatewayProvisioner) ownsAttachmentLabels(labels map[string]string, att SlotGatewayAttachment) bool {
	if !p.ownsLabels(labels) {
		return false
	}
	if att.LeaseID != "" && labels[LabelEgressLeaseID] != att.LeaseID {
		return false
	}
	if att.PolicyDigest != "" && labels[LabelEgressPolicyDigest] != att.PolicyDigest {
		return false
	}
	return true
}

func isNotConnectedOrNotFoundError(err error) bool {
	if err == nil || cerrdefs.IsNotFound(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "is not connected") || strings.Contains(msg, "not found")
}

func isSubnetCollisionError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "pool overlaps") || strings.Contains(msg, "overlap") || strings.Contains(msg, "already exists")
}

func collectHostInterfaceSubnets() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet == nil || ipNet.IP == nil {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil {
			continue
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 || ones < 8 {
			continue
		}
		addr, ok := netip.AddrFromSlice(v4)
		if !ok {
			continue
		}
		out = append(out, netip.PrefixFrom(addr, ones).Masked())
	}
	return out
}

// SweepOrphanedGateways scans Docker containers and internal networks owned by
// this (namespace, controller_id) and safely tears down any egress gateway or
// /29 internal bridge whose lease_id is NOT in activeLeaseIDs (fail-closed if
// foreign containers remain attached to an internal network).
func (p *EgressGatewayProvisioner) SweepOrphanedGateways(ctx context.Context, activeLeaseIDs map[string]struct{}) (removedContainers int, removedNetworks int, err error) {
	if p == nil || p.engine == nil {
		return 0, 0, nil
	}
	var errs []error

	containers, cErr := p.engine.listGatewayContainers(ctx)
	if cErr != nil {
		return 0, 0, fmt.Errorf("list managed egress gateways: %w", cErr)
	}
	for _, c := range containers {
		if !p.ownsLabels(c.labels) {
			continue
		}
		leaseID := c.labels[LabelEgressLeaseID]
		if _, active := activeLeaseIDs[leaseID]; active && leaseID != "" {
			continue
		}
		if dErr := p.engine.disconnectNetwork(ctx, p.uplink, c.name, true); dErr != nil && !isNotConnectedOrNotFoundError(dErr) {
			errs = append(errs, fmt.Errorf("%w: disconnect orphaned gateway %q uplink: %v", egresscore.ErrOutcomeUnknown, c.name, dErr))
			continue
		}
		if sErr := p.engine.stopContainer(ctx, c.name, p.drainSec); sErr != nil && !cerrdefs.IsNotFound(sErr) {
			errs = append(errs, fmt.Errorf("%w: stop orphaned gateway %q: %v", egresscore.ErrOutcomeUnknown, c.name, sErr))
			continue
		}
		if rErr := p.engine.removeContainer(ctx, c.name); rErr != nil && !cerrdefs.IsNotFound(rErr) {
			errs = append(errs, fmt.Errorf("%w: remove orphaned gateway %q: %v", egresscore.ErrOutcomeUnknown, c.name, rErr))
			continue
		}
		p.stopAuditStreamer(c.name)
		if cErr := egressproxy.RemoveStagedCredentials(p.stagedCredsPath(c.name)); cErr != nil {
			errs = append(errs, fmt.Errorf("%w: remove staged credentials for orphaned gateway %q: %v", egresscore.ErrOutcomeUnknown, c.name, cErr))
			continue
		}
		removedContainers++
	}

	networks, nErr := p.engine.listNetworks(ctx)
	if nErr != nil {
		errs = append(errs, fmt.Errorf("list Docker networks for orphan sweep: %w", nErr))
		return removedContainers, 0, errors.Join(errs...)
	}
	for _, n := range networks {
		if !p.ownsLabels(n.labels) {
			continue
		}
		leaseID := n.labels[LabelEgressLeaseID]
		if _, active := activeLeaseIDs[leaseID]; active && leaseID != "" {
			continue
		}
		inspected, iErr := p.engine.inspectNetwork(ctx, n.name)
		if iErr != nil {
			if cerrdefs.IsNotFound(iErr) {
				continue
			}
			errs = append(errs, fmt.Errorf("%w: inspect orphaned network %q: %v", egresscore.ErrOutcomeUnknown, n.name, iErr))
			continue
		}
		if len(inspected.containers) > 0 {
			errs = append(errs, fmt.Errorf("%w: orphaned internal network %q still has attached containers %v", ErrEgressOwnershipConflict, n.name, inspected.containers))
			continue
		}
		// Verify the paired gateway container is genuinely Absent and clean up any
		// staged credentials BEFORE removing the orphaned internal network; if
		// container inspect transiently fails, preserve the network so a future
		// sweep retries credential cleanup cleanly.
		if strings.HasPrefix(n.name, EgressGatewayNetworkPrefix) {
			gwName := EgressGatewayContainerPrefix + strings.TrimPrefix(n.name, EgressGatewayNetworkPrefix)
			_, cInspectErr := p.engine.inspectContainer(ctx, gwName)
			if cInspectErr == nil {
				errs = append(errs, fmt.Errorf("%w: orphaned gateway container %q still exists for network %q", ErrEgressOwnershipConflict, gwName, n.name))
				continue
			}
			if !cerrdefs.IsNotFound(cInspectErr) {
				errs = append(errs, fmt.Errorf("%w: inspect gateway container %q before removing network %q: %v", egresscore.ErrOutcomeUnknown, gwName, n.name, cInspectErr))
				continue
			}
			p.stopAuditStreamer(gwName)
			if cErr := egressproxy.RemoveStagedCredentials(p.stagedCredsPath(gwName)); cErr != nil {
				errs = append(errs, fmt.Errorf("%w: remove staged credentials for orphaned network %q: %v", egresscore.ErrOutcomeUnknown, n.name, cErr))
				continue
			}
		}
		if rErr := p.engine.removeNetwork(ctx, n.name); rErr != nil && !cerrdefs.IsNotFound(rErr) {
			errs = append(errs, fmt.Errorf("%w: remove orphaned internal network %q: %v", egresscore.ErrOutcomeUnknown, n.name, rErr))
			continue
		}
		for _, sub := range inspected.subnets {
			p.allocator.Release(sub)
		}
		removedNetworks++
	}
	return removedContainers, removedNetworks, errors.Join(errs...)
}

// --- Moby Docker Engine adapter ---

type mobyEgressGatewayEngine struct {
	client *client.Client
}

func newMobyEgressGatewayEngine(host string) (*mobyEgressGatewayEngine, error) {
	opts := []client.Opt{client.FromEnv}
	if strings.TrimSpace(host) != "" {
		opts = append(opts, client.WithHost(strings.TrimSpace(host)))
	}
	c, err := client.New(opts...)
	if err != nil {
		return nil, err
	}
	return &mobyEgressGatewayEngine{client: c}, nil
}

func (e *mobyEgressGatewayEngine) close() error { return e.client.Close() }

func (e *mobyEgressGatewayEngine) ensureImage(ctx context.Context, image string, policy PullPolicy) error {
	if policy == PullNever || policy == PullIfNotPresent {
		if _, err := e.client.ImageInspect(ctx, image); err == nil {
			return nil
		} else if policy == PullNever || !cerrdefs.IsNotFound(err) {
			return err
		}
	}
	resp, err := e.client.ImagePull(ctx, image, client.ImagePullOptions{})
	if err != nil {
		return err
	}
	defer resp.Close()
	return resp.Wait(ctx)
}

func (e *mobyEgressGatewayEngine) listNetworks(ctx context.Context) ([]egressNetworkInfo, error) {
	res, err := e.client.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]egressNetworkInfo, 0, len(res.Items))
	for _, n := range res.Items {
		info := egressNetworkInfo{
			id:         n.ID,
			name:       n.Name,
			driver:     n.Driver,
			internal:   n.Internal,
			enableIPv6: n.EnableIPv6,
			labels:     n.Labels,
		}
		for _, cfg := range n.IPAM.Config {
			if cfg.Subnet.IsValid() {
				info.subnets = append(info.subnets, cfg.Subnet)
			}
		}
		out = append(out, info)
	}
	return out, nil
}

func (e *mobyEgressGatewayEngine) inspectNetwork(ctx context.Context, name string) (egressNetworkInfo, error) {
	res, err := e.client.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
	if err != nil {
		return egressNetworkInfo{}, err
	}
	v := res.Network
	info := egressNetworkInfo{
		id:         v.ID,
		name:       v.Name,
		driver:     v.Driver,
		internal:   v.Internal,
		enableIPv6: v.EnableIPv6,
		labels:     v.Labels,
	}
	for _, cfg := range v.IPAM.Config {
		if cfg.Subnet.IsValid() {
			info.subnets = append(info.subnets, cfg.Subnet)
		}
	}
	for _, ep := range v.Containers {
		info.containers = append(info.containers, ep.Name)
	}
	slices.Sort(info.containers)
	return info, nil
}

func (e *mobyEgressGatewayEngine) createInternalNetwork(ctx context.Context, name string, subnet SlotSubnet, labels map[string]string) error {
	enableIPv4, enableIPv6 := true, false
	_, err := e.client.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver:     "bridge",
		Scope:      "local",
		EnableIPv4: &enableIPv4,
		EnableIPv6: &enableIPv6,
		Internal:   true,
		Attachable: false,
		Ingress:    false,
		Labels:     labels,
		// Per-slot /29 internal bridge holds strictly 2 containers (this slot's
		// workload + its own egress gateway). enable_icc=true is required for
		// workload -> own-gateway traffic; peer slots are isolated on separate
		// /29 bridges, while the shared uplink disables ICC.
		Options: map[string]string{"com.docker.network.bridge.enable_icc": "true"},
		IPAM: &network.IPAM{
			Driver: "default",
			Config: []network.IPAMConfig{{
				Subnet:  subnet.Prefix,
				Gateway: subnet.BridgeGateway,
			}},
		},
	})
	return err
}

func (e *mobyEgressGatewayEngine) removeNetwork(ctx context.Context, name string) error {
	_, err := e.client.NetworkRemove(ctx, name, client.NetworkRemoveOptions{})
	return err
}

func (e *mobyEgressGatewayEngine) createGatewayContainer(ctx context.Context, req gatewayContainerCreateReq) error {
	pids := req.pidsLimit
	stopTimeout := req.stopTimeoutSec
	_, err := e.client.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: req.name,
		Config: &container.Config{
			Image:       req.image,
			User:        "65532:65532",
			Env:         req.env,
			Labels:      req.labels,
			StopTimeout: &stopTimeout,
		},
		HostConfig: &container.HostConfig{
			NetworkMode:    container.NetworkMode(req.internalNetwork),
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
			AutoRemove:     false,
			Mounts:         req.mounts,
			Sysctls:        map[string]string{"net.ipv4.ip_unprivileged_port_start": "0"},
			Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=16777216,mode=1777"},
			LogConfig:      container.LogConfig{Type: "local", Config: map[string]string{"max-size": "10m", "max-file": "3"}},
			Resources: container.Resources{
				Memory:     req.memoryBytes,
				MemorySwap: req.memoryBytes,
				NanoCPUs:   req.nanoCPUs,
				PidsLimit:  &pids,
			},
		},
		NetworkingConfig: &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				req.internalNetwork: {IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: req.internalAddress}},
			},
		},
	})
	return err
}

func (e *mobyEgressGatewayEngine) connectNetwork(ctx context.Context, networkName, containerName string, gwPriority int) error {
	_, err := e.client.NetworkConnect(ctx, networkName, client.NetworkConnectOptions{
		Container:      containerName,
		EndpointConfig: &network.EndpointSettings{GwPriority: gwPriority},
	})
	return err
}

func (e *mobyEgressGatewayEngine) disconnectNetwork(ctx context.Context, networkName, containerName string, force bool) error {
	_, err := e.client.NetworkDisconnect(ctx, networkName, client.NetworkDisconnectOptions{
		Container: containerName,
		Force:     force,
	})
	return err
}

func (e *mobyEgressGatewayEngine) startContainer(ctx context.Context, name string) error {
	_, err := e.client.ContainerStart(ctx, name, client.ContainerStartOptions{})
	return err
}

func (e *mobyEgressGatewayEngine) stopContainer(ctx context.Context, name string, timeoutSeconds int) error {
	_, err := e.client.ContainerStop(ctx, name, client.ContainerStopOptions{Timeout: &timeoutSeconds})
	return err
}

func (e *mobyEgressGatewayEngine) inspectContainer(ctx context.Context, name string) (egressContainerInfo, error) {
	res, err := e.client.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		return egressContainerInfo{}, err
	}
	v := res.Container
	if v.Config == nil || v.State == nil {
		return egressContainerInfo{}, errors.New("incomplete gateway container inspect response")
	}
	health := ""
	if v.State.Health != nil {
		health = string(v.State.Health.Status)
	}
	return egressContainerInfo{
		id:      v.ID,
		name:    v.Name,
		running: v.State.Running,
		health:  health,
		labels:  v.Config.Labels,
	}, nil
}

func (e *mobyEgressGatewayEngine) listGatewayContainers(ctx context.Context) ([]egressContainerInfo, error) {
	f := make(client.Filters)
	f.Add("label", managedLabel+"=true")
	f.Add("label", resourceKindLabel+"="+ResourceKindEgressGateway)
	res, err := e.client.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: f})
	if err != nil {
		return nil, err
	}
	out := make([]egressContainerInfo, 0, len(res.Items))
	for _, c := range res.Items {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, egressContainerInfo{
			id:      c.ID,
			name:    name,
			running: c.State == "running",
			labels:  c.Labels,
		})
	}
	return out, nil
}

func (e *mobyEgressGatewayEngine) removeContainer(ctx context.Context, name string) error {
	_, err := e.client.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
	return err
}

func (e *mobyEgressGatewayEngine) streamContainerStderr(ctx context.Context, name string) (io.ReadCloser, error) {
	rc, err := e.client.ContainerLogs(ctx, name, client.ContainerLogsOptions{
		ShowStderr: true,
		Follow:     true,
		Tail:       "100",
	})
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = rc.Close() }()
		_, copyErr := stdcopy.StdCopy(io.Discard, pw, rc)
		_ = pw.CloseWithError(copyErr)
	}()
	return pr, nil
}

var _ egresscore.Revoker = (*EgressGatewayProvisioner)(nil)

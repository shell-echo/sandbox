// Package kubernetes implements the horizontally scalable Enterprise
// Kubernetes Pod execution backend for sandbox slots (ADR 0057 P2).
//
// Design invariants:
//   - Zero host ports, zero hostNetwork/hostPID/hostIPC, non-root 1000:1000,
//     ReadOnlyRootFilesystem, AllowPrivilegeEscalation=false, cap-drop ALL,
//     AutomountServiceAccountToken=false, explicit ephemeral-storage requests
//     and limits, and server-derived/verified workspace PVC binding (no subPath).
//   - Maps capability classes to dedicated node pools (coding / gui / microvm)
//     via NodeSelector + Tolerations + RuntimeClassName (gvisor / kata-clh).
//   - Fails closed on empty/unknown isolation_profile, missing RuntimeClass,
//     missing network_policy_ref, or mismatched workspace PVC ownership.
//   - Resolves verified internal Pod routing coordinates for stateless
//     horizontally scalable Live Gateways.
package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	LabelManaged          = "sandbox.shell-echo.io/managed"
	LabelControllerID     = "sandbox.shell-echo.io/controller-id"
	LabelTenantHash       = "sandbox.shell-echo.io/tenant-hash"
	LabelWorkspaceHash    = "sandbox.shell-echo.io/workspace-hash"
	LabelSlotHash         = "sandbox.shell-echo.io/slot-hash"
	LabelSlotID           = "sandbox.shell-echo.io/slot-id"
	LabelSlotGeneration   = "sandbox.shell-echo.io/slot-generation"
	LabelCapabilityID     = "sandbox.shell-echo.io/capability-id"
	LabelIsolationProfile = "sandbox.shell-echo.io/isolation-profile"
	LabelNetworkPolicyRef = "sandbox.shell-echo.io/network-policy-ref"
	LabelNodePool         = "sandbox.shell-echo.io/pool"

	defaultEphemeralStorageBytes int64 = 2 << 30 // 2 GiB
	maxEphemeralStorageBytes     int64 = 512 << 30
)

var (
	validNetworkPolicyRefPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	validK8sLabelValuePattern    = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$`)
)

type SlotPoolClass string

const (
	PoolCoding  SlotPoolClass = "coding"
	PoolGUI     SlotPoolClass = "gui"
	PoolMicroVM SlotPoolClass = "microvm"
)

var (
	ErrInvalidPodPlan               = errors.New("invalid kubernetes slot pod plan")
	ErrPodNotFound                  = errors.New("kubernetes slot pod not found")
	ErrPodAlreadyExists             = errors.New("kubernetes slot pod already exists")
	ErrPodNotRunning                = errors.New("kubernetes slot pod is not running")
	ErrPodTerminal                  = errors.New("kubernetes slot pod is in terminal phase")
	ErrContainerRestarted           = errors.New("kubernetes slot pod container restarted in-place")
	ErrPodUIDMismatch               = errors.New("kubernetes pod uid precondition mismatch")
	ErrPreconditionUnsupported      = errors.New("kubernetes pod client does not support atomic uid preconditions")
	ErrRuntimePodUnsupported        = errors.New("kubernetes pod client does not support multi-container runtime pods")
	ErrPodAlreadyActive             = errors.New("kubernetes slot pod is still active")
	ErrOwnershipMismatch            = errors.New("kubernetes pod ownership or generation mismatch")
	ErrIdentityAnchorMissing        = errors.New("kubernetes slot creation-time identity anchor missing")
	ErrIsolationMismatch            = errors.New("kubernetes pod runtimeclass does not match expected isolation profile")
	ErrRuntimeClassHandlerUntrusted = errors.New("kubernetes runtimeclass handler does not match required isolation engine")
	ErrPVCOwnership                 = errors.New("kubernetes workspace pvc ownership or capacity verification failed")
	ErrPodListTruncated             = errors.New("kubernetes pod list exceeded pagination ceiling")
	ErrRuntimeClassListTruncated    = errors.New("kubernetes runtimeclass list exceeded pagination ceiling")
	ErrResponseTooLarge             = errors.New("kubernetes api response exceeded size ceiling")
	ErrAPIAuthDenied                = errors.New("kubernetes api authentication or authorization denied")
	ErrClusterUnhealthy             = errors.New("kubernetes cluster api health check failed")
)

// RuntimeClassInfo carries both the Kubernetes RuntimeClass name and its
// underlying OCI handler so discovery can reject misconfigured handlers (H-02).
type RuntimeClassInfo struct {
	Name    string
	Handler string
}

// Toleration models a Kubernetes taint toleration for dedicated node pools.
type Toleration struct {
	Key      string `json:"key"`
	Operator string `json:"operator"`
	Value    string `json:"value,omitempty"`
	Effect   string `json:"effect"`
}

// NodePoolSpec maps one capability pool class to Kubernetes scheduling affinity.
type NodePoolSpec struct {
	NodeSelector map[string]string
	Tolerations  []Toleration
}

// DefaultNodePools returns standard Enterprise scheduling rules separating
// high-density CPU coding slots, high-memory GUI slots, and microVM nodes.
func DefaultNodePools() map[SlotPoolClass]NodePoolSpec {
	return map[SlotPoolClass]NodePoolSpec{
		PoolCoding: {
			NodeSelector: map[string]string{LabelNodePool: "coding"},
			Tolerations: []Toleration{
				{Key: LabelNodePool, Operator: "Equal", Value: "coding", Effect: "NoSchedule"},
			},
		},
		PoolGUI: {
			NodeSelector: map[string]string{LabelNodePool: "gui"},
			Tolerations: []Toleration{
				{Key: LabelNodePool, Operator: "Equal", Value: "gui", Effect: "NoSchedule"},
			},
		},
		PoolMicroVM: {
			NodeSelector: map[string]string{LabelNodePool: "microvm"},
			Tolerations: []Toleration{
				{Key: LabelNodePool, Operator: "Equal", Value: "microvm", Effect: "NoSchedule"},
			},
		},
	}
}

// PodSecurityContext is the enforced container/pod security baseline.
type PodSecurityContext struct {
	RunAsNonRoot             bool     `json:"run_as_non_root"`
	RunAsUser                int64    `json:"run_as_user"`
	RunAsGroup               int64    `json:"run_as_group"`
	FSGroup                  int64    `json:"fs_group"`
	ReadOnlyRootFilesystem   bool     `json:"read_only_root_filesystem"`
	AllowPrivilegeEscalation bool     `json:"allow_privilege_escalation"`
	CapabilitiesDrop         []string `json:"capabilities_drop"`
	SeccompProfileType       string   `json:"seccomp_profile_type"`
	SeccompLocalhostProfile  string   `json:"seccomp_localhost_profile,omitempty"`
}

// PodSpec is the transport-neutral Kubernetes Pod specification emitted by Driver.
// Notice subPath is intentionally omitted so workspace PVCs can never mount
// arbitrary subtrees (also forbidden for Kata microVMs).
type PodSpec struct {
	Name                         string             `json:"name"`
	Namespace                    string             `json:"namespace"`
	Labels                       map[string]string  `json:"labels"`
	RestartPolicy                string             `json:"restart_policy"`
	ShareProcessNamespace        bool               `json:"share_process_namespace"`
	RuntimeClassName             string             `json:"runtime_class_name,omitempty"`
	NetworkPolicyRef             string             `json:"network_policy_ref"`
	NodeSelector                 map[string]string  `json:"node_selector,omitempty"`
	Tolerations                  []Toleration       `json:"tolerations,omitempty"`
	AutomountServiceAccountToken bool               `json:"automount_service_account_token"`
	HostNetwork                  bool               `json:"host_network"`
	HostPID                      bool               `json:"host_pid"`
	HostIPC                      bool               `json:"host_ipc"`
	Image                        string             `json:"image"`
	Command                      []string           `json:"command"`
	Env                          map[string]string  `json:"env,omitempty"`
	WorkingDir                   string             `json:"working_dir"`
	NanoCPUs                     int64              `json:"nano_cpus"`
	MemoryBytes                  int64              `json:"memory_bytes"`
	EphemeralStorageRequestBytes int64              `json:"ephemeral_storage_request_bytes"`
	EphemeralStorageLimitBytes   int64              `json:"ephemeral_storage_limit_bytes"`
	WorkspacePVCName             string             `json:"workspace_pvc_name,omitempty"`
	WorkspacePVCCapacityBytes    int64              `json:"workspace_pvc_capacity_bytes,omitempty"`
	WorkspaceMountPath           string             `json:"workspace_mount_path,omitempty"`
	WorkspaceReadOnly            bool               `json:"workspace_read_only,omitempty"`
	TmpfsSizeBytes               int64              `json:"tmpfs_size_bytes"`
	SecurityContext              PodSecurityContext `json:"security_context"`
}

// PodStatus captures observed Kubernetes Pod state for inspection & gateway routing.
type PodStatus struct {
	UID                   string
	Name                  string
	Namespace             string
	Labels                map[string]string
	Phase                 string // "Pending" | "Running" | "Succeeded" | "Failed"
	PodIP                 string
	NodeName              string
	RuntimeClassName      string
	SupervisorPort        int
	MemoryLimitBytes      int64
	CreatedAt             time.Time
	StartedAt             time.Time
	ReadyTransitionAt     time.Time
	DeletionTimestamp     string
	NotReady              bool
	ContainerRestartCount int32
	WaitingReason         string
	TerminatedReason      string
}

// IsTerminal reports whether the Pod has reached a terminal Kubernetes phase.
func (s PodStatus) IsTerminal() bool {
	return s.Phase == "Succeeded" || s.Phase == "Failed"
}

// PodClient is the narrow port to Kubernetes Pod APIs (in-cluster REST or fake).
type PodClient interface {
	CreatePod(ctx context.Context, spec PodSpec) error
	GetPod(ctx context.Context, namespace, name string) (PodStatus, error)
	DeletePod(ctx context.Context, namespace, name string) error
	ListManagedPods(ctx context.Context, namespace, controllerID string) ([]PodStatus, error)
}

// RuntimePodClient is an optional focused capability interface implemented by
// Kubernetes clients that submit multi-container RuntimePodSpecs (ADR 0063).
type RuntimePodClient interface {
	CreateRuntimePod(ctx context.Context, spec RuntimePodSpec) error
}

// RuntimePodUIDClient is an optional focused capability interface that returns
// the Kubernetes API-server-assigned metadata.uid on Pod creation so the
// controller can anchor trusted Pod identity immediately (H-04).
type RuntimePodUIDClient interface {
	CreateRuntimePodWithUID(ctx context.Context, spec RuntimePodSpec) (string, error)
}

// ClusterCapabilitiesDiscoverer is an optional focused capability interface
// for discovering live cluster RuntimeClasses and API readiness fail-closed.
type ClusterCapabilitiesDiscoverer interface {
	CheckAPIHealth(ctx context.Context) error
	ListRuntimeClasses(ctx context.Context) ([]string, error)
}

// RuntimeClassInfoDiscoverer extends ClusterCapabilitiesDiscoverer with
// handler-aware RuntimeClass inspection so misconfigured handlers fail closed (H-02).
type RuntimeClassInfoDiscoverer interface {
	ListRuntimeClassInfos(ctx context.Context) ([]RuntimeClassInfo, error)
}

// SlotIdentityAnchor binds a slot generation to its API-server-assigned Pod
// UID, verified RuntimeClass, isolation profile, and supervisor identity (H-03, H-04).
type SlotIdentityAnchor struct {
	PodUID           string
	RuntimeClassName string
	IsolationProfile multitenant.IsolationProfile
	InstanceID       string
	BootGeneration   string
}

type slotBindingKey struct {
	tenantID    string
	workspaceID string
	slotID      string
	slotGen     uint64
}

// SupervisorEndpoint holds private internal routing coordinates for a verified
// Running+Ready multi-container sandbox-pod-runtime Pod (never exposed in
// public API DTOs; PodUID pins mutual Ed25519 RPC against IP reuse, ADR 0063).
type SupervisorEndpoint struct {
	PodUID           string
	NodeName         string
	PodIP            string
	Port             int
	RuntimeClassName string
}

// ClusterHealth summarizes verified live Kubernetes API and isolation capabilities.
type ClusterHealth struct {
	Healthy          bool
	RuntimeClasses   []string
	SupportsHardened bool
	SupportsMicroVM  bool
	ObservedAt       time.Time
}

// ClusterInventory captures a read-only point-in-time snapshot of all Pods
// managed by this controller for sanitized Fleet observation (ADR 0063).
type ClusterInventory struct {
	ObservedAt time.Time
	Degraded   bool
	Pods       []PodStatus
}

// PreconditionedPodDeleter is an optional focused capability interface for
// Kubernetes clients that support atomic API-server UID precondition deletes
// (metav1.Preconditions{UID: &expectedUID}) so a stale cleanup can never
// delete a newly created Pod that reused the same name.
type PreconditionedPodDeleter interface {
	DeletePodWithPreconditions(ctx context.Context, namespace, name, expectedUID string) error
}

// PVCVerifier optionally validates that a workspace PVC exists in the target
// namespace, carries matching managed/tenant/workspace ownership labels, and
// does not exceed the authorized capacity limit before Pod submission.
type PVCVerifier interface {
	VerifyWorkspacePVC(ctx context.Context, namespace, pvcName, tenantHash, workspaceHash string, maxCapacityBytes int64) error
}

// SlotPlan describes one tenant capability slot to schedule as a hardened Pod.
type SlotPlan struct {
	TenantID                  string
	WorkspaceID               string
	SlotID                    string
	SlotGeneration            uint64
	CapabilityID              string
	IsolationProfile          multitenant.IsolationProfile // required; empty fails closed
	NetworkPolicyRef          string                       // required; authorized tenant network policy ref
	Image                     string
	Command                   []string
	Env                       map[string]string
	WorkingDir                string
	NanoCPUs                  int64
	MemoryBytes               int64
	EphemeralStorageBytes     int64
	TmpfsSizeBytes            int64
	MountWorkspacePVC         bool   // true to bind server-derived tenant/workspace PVC
	WorkspacePVCName          string // optional override; MUST match DeterministicWorkspacePVCName(TenantID, WorkspaceID)
	WorkspacePVCCapacityBytes int64  // required positive capacity ceiling when mounting workspace PVC
	WorkspaceReadOnly         bool
	NeedsChromiumSeccomp      bool
	ChromiumSeccompLocalhost  string // e.g. "profiles/chromium-seccomp.json"
}

// LivePodEndpoint holds private internal routing coordinates for stateless
// Live Gateways (never exposed in public API DTOs).
type LivePodEndpoint struct {
	PodUID       string
	NodeName     string
	PodIP        string
	RFBPort      int
	TerminalPort int
}

// Config configures the Enterprise Kubernetes Pod execution driver.
type Config struct {
	Namespace             string
	ControllerID          string
	Client                PodClient
	PVCVerifier           PVCVerifier
	RuntimeCapabilities   multitenant.RuntimeCapabilities
	NodePools             map[SlotPoolClass]NodePoolSpec
	RequireIdentityAnchor bool // fail closed in ResolveSupervisorEndpoint/ResolveRestoreEndpoint if no creation-time anchor was registered/hydrated (H-01)
}

type slotWaterKey struct {
	tenantID    string
	workspaceID string
	slotID      string
}

type slotOpLock struct {
	mu   sync.Mutex
	refs int
}

// Driver orchestrates hardened multi-tenant capability slot Pods on Kubernetes.
type Driver struct {
	namespace             string
	controllerID          string
	client                PodClient
	pvcVerifier           PVCVerifier
	requireIdentityAnchor bool
	discoverMu            sync.Mutex
	capsMu                sync.RWMutex
	runtimeCaps           multitenant.RuntimeCapabilities
	capsVerifiedAt        time.Time
	nodePools             map[SlotPoolClass]NodePoolSpec
	bindingsMu            sync.RWMutex
	bindings              map[slotBindingKey]SlotIdentityAnchor
	slotHighWater         map[slotWaterKey]uint64
	slotOpLocksMu         sync.Mutex
	slotOpLocks           map[slotWaterKey]*slotOpLock
}

func (d *Driver) lockSlotOp(tenantID, workspaceID, slotID string) func() {
	key := slotWaterKey{tenantID: tenantID, workspaceID: workspaceID, slotID: slotID}
	d.slotOpLocksMu.Lock()
	if d.slotOpLocks == nil {
		d.slotOpLocks = make(map[slotWaterKey]*slotOpLock)
	}
	entry := d.slotOpLocks[key]
	if entry == nil {
		entry = &slotOpLock{}
		d.slotOpLocks[key] = entry
	}
	entry.refs++
	d.slotOpLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		d.slotOpLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && d.slotOpLocks[key] == entry {
			delete(d.slotOpLocks, key)
		}
		d.slotOpLocksMu.Unlock()
	}
}

func NewDriver(cfg Config) (*Driver, error) {
	ns := strings.TrimSpace(cfg.Namespace)
	ctrl := strings.TrimSpace(cfg.ControllerID)
	if ns == "" || ctrl == "" || cfg.Client == nil {
		return nil, fmt.Errorf("%w: namespace, controller_id, and pod client are required", ErrInvalidPodPlan)
	}
	if !isRFC1123Label(ns) {
		return nil, fmt.Errorf("%w: invalid kubernetes namespace %q", ErrInvalidPodPlan, ns)
	}
	if !isValidK8sLabelValue(ctrl) {
		return nil, fmt.Errorf("%w: invalid kubernetes controller_id label value %q", ErrInvalidPodPlan, ctrl)
	}
	caps := cloneRuntimeCapabilities(cfg.RuntimeCapabilities)
	hardenedClass := strings.TrimSpace(caps.PreferredHardenedK8sClass)
	if hardenedClass == "" {
		hardenedClass = "gvisor"
	}
	microClass := strings.TrimSpace(caps.PreferredMicroVMK8sClass)
	if microClass == "" {
		microClass = "kata-clh"
	}
	if hardenedClass == microClass {
		return nil, fmt.Errorf("%w: hardened and microvm RuntimeClasses must be distinct (%q)", ErrInvalidPodPlan, hardenedClass)
	}
	pools := cloneNodePools(cfg.NodePools)
	if len(pools) == 0 {
		pools = DefaultNodePools()
	}
	return &Driver{
		namespace:             ns,
		controllerID:          ctrl,
		client:                cfg.Client,
		pvcVerifier:           cfg.PVCVerifier,
		requireIdentityAnchor: cfg.RequireIdentityAnchor,
		runtimeCaps:           caps,
		nodePools:             pools,
		bindings:              make(map[slotBindingKey]SlotIdentityAnchor),
	}, nil
}

func cloneRuntimeCapabilities(in multitenant.RuntimeCapabilities) multitenant.RuntimeCapabilities {
	out := in
	if in.DockerRuntimes != nil {
		out.DockerRuntimes = append([]string(nil), in.DockerRuntimes...)
	}
	if in.K8sRuntimeClasses != nil {
		out.K8sRuntimeClasses = append([]string(nil), in.K8sRuntimeClasses...)
	}
	return out
}

func cloneNodePools(in map[SlotPoolClass]NodePoolSpec) map[SlotPoolClass]NodePoolSpec {
	if len(in) == 0 {
		return nil
	}
	out := make(map[SlotPoolClass]NodePoolSpec, len(in))
	for cls, spec := range in {
		var sel map[string]string
		if len(spec.NodeSelector) > 0 {
			sel = make(map[string]string, len(spec.NodeSelector))
			for k, v := range spec.NodeSelector {
				sel[k] = v
			}
		}
		out[cls] = NodePoolSpec{
			NodeSelector: sel,
			Tolerations:  append([]Toleration(nil), spec.Tolerations...),
		}
	}
	return out
}

// RegisterSlotAnchor records a trusted creation-time Pod identity anchor (for
// example when hydrating state from an authoritative control-plane store, H-04).
func (d *Driver) RegisterSlotAnchor(tenantID, workspaceID, slotID string, slotGen uint64, anchor SlotIdentityAnchor) error {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	if slotGen == 0 || strings.TrimSpace(anchor.PodUID) == "" {
		return fmt.Errorf("%w: slot_generation and pod_uid are required for slot anchor", ErrInvalidPodPlan)
	}
	if err := anchor.IsolationProfile.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	anchor.PodUID = strings.TrimSpace(anchor.PodUID)
	anchor.RuntimeClassName = strings.TrimSpace(anchor.RuntimeClassName)
	anchor.InstanceID = strings.TrimSpace(anchor.InstanceID)
	anchor.BootGeneration = strings.TrimSpace(anchor.BootGeneration)
	// H-01: When strict identity anchoring is enabled, reject incomplete anchors
	// missing InstanceID or BootGeneration fail-closed.
	if d.requireIdentityAnchor && (anchor.InstanceID == "" || anchor.BootGeneration == "") {
		return fmt.Errorf("%w: instance_id and boot_generation are required for strict slot identity anchor", ErrInvalidPodPlan)
	}
	d.bindingsMu.Lock()
	if d.slotHighWater == nil {
		d.slotHighWater = make(map[slotWaterKey]uint64)
	}
	wKey := slotWaterKey{tenantID: tenantID, workspaceID: workspaceID, slotID: slotID}
	if hw := d.slotHighWater[wKey]; slotGen < hw {
		d.bindingsMu.Unlock()
		return fmt.Errorf("%w: slot_generation %d regresses below high-water %d", ErrOwnershipMismatch, slotGen, hw)
	}
	bKey := slotBindingKey{
		tenantID:    tenantID,
		workspaceID: workspaceID,
		slotID:      slotID,
		slotGen:     slotGen,
	}
	if existing, exists := d.bindings[bKey]; exists {
		if existing != anchor {
			d.bindingsMu.Unlock()
			return fmt.Errorf("%w: conflicting slot identity anchor overwrite for generation %d", ErrOwnershipMismatch, slotGen)
		}
		d.bindingsMu.Unlock()
		return nil
	}
	// M-10: Prune older generations for the same slot so long-lived control
	// planes do not accumulate historical identity anchors unboundedly.
	for k := range d.bindings {
		if k.tenantID == tenantID && k.workspaceID == workspaceID && k.slotID == slotID && k.slotGen < slotGen {
			delete(d.bindings, k)
		}
	}
	d.bindings[bKey] = anchor
	if slotGen > d.slotHighWater[wKey] {
		d.slotHighWater[wKey] = slotGen
	}
	d.bindingsMu.Unlock()
	return nil
}

func (d *Driver) reserveMonotonicSlotGen(tenantID, workspaceID, slotID string, slotGen uint64) error {
	if slotGen == 0 {
		return fmt.Errorf("%w: slot_generation must be positive", ErrInvalidPodPlan)
	}
	wKey := slotWaterKey{tenantID: tenantID, workspaceID: workspaceID, slotID: slotID}
	d.bindingsMu.Lock()
	defer d.bindingsMu.Unlock()
	if d.slotHighWater == nil {
		d.slotHighWater = make(map[slotWaterKey]uint64)
	}
	if hw := d.slotHighWater[wKey]; slotGen < hw {
		return fmt.Errorf("%w: stale slot_generation %d < high-water %d", ErrOwnershipMismatch, slotGen, hw)
	}
	if slotGen > d.slotHighWater[wKey] {
		d.slotHighWater[wKey] = slotGen
	}
	return nil
}

// LookupSlotAnchor returns the registered creation-time SlotIdentityAnchor for
// the exact slot generation, if present (H-01).
func (d *Driver) LookupSlotAnchor(tenantID, workspaceID, slotID string, slotGen uint64) (SlotIdentityAnchor, bool) {
	return d.lookupSlotAnchor(tenantID, workspaceID, slotID, slotGen)
}

func (d *Driver) lookupSlotAnchor(tenantID, workspaceID, slotID string, slotGen uint64) (SlotIdentityAnchor, bool) {
	d.bindingsMu.RLock()
	anchor, ok := d.bindings[slotBindingKey{
		tenantID:    tenantID,
		workspaceID: workspaceID,
		slotID:      slotID,
		slotGen:     slotGen,
	}]
	d.bindingsMu.RUnlock()
	return anchor, ok
}

// PoolClassForSlot selects the target Kubernetes node pool based on isolation
// profile and capability type.
func PoolClassForSlot(capabilityID string, profile multitenant.IsolationProfile) SlotPoolClass {
	if profile == multitenant.IsolationMicroVM {
		return PoolMicroVM
	}
	switch strings.ToLower(strings.TrimSpace(capabilityID)) {
	case "desktop", "browser", "full":
		return PoolGUI
	default:
		return PoolCoding
	}
}

func stableShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func (d *Driver) resolveK8sRuntimeClass(iso multitenant.IsolationProfile) (string, error) {
	d.capsMu.RLock()
	caps := d.runtimeCaps
	d.capsMu.RUnlock()
	return caps.ResolveK8sRuntimeClass(iso)
}

func isTrustedHardenedHandler(handler string) bool {
	switch strings.ToLower(strings.TrimSpace(handler)) {
	case "runsc", "gvisor", "runsc-kvm", "runsc-ptrace", "runsc-systrap":
		return true
	default:
		return false
	}
}

func isTrustedMicroVMHandler(handler string) bool {
	switch strings.ToLower(strings.TrimSpace(handler)) {
	case "kata", "kata-clh", "kata-fc", "kata-qemu", "kata-runtime", "firecracker":
		return true
	default:
		return false
	}
}

// DiscoverAndVerifyCluster probes Kubernetes /readyz and discovers live
// node.k8s.io/v1 RuntimeClasses, verifying handler mappings so hardened/microvm
// scheduling never silently downgrades onto a misconfigured runtime (H-02, M-01, H-12).
func (d *Driver) DiscoverAndVerifyCluster(ctx context.Context) (ClusterHealth, error) {
	d.discoverMu.Lock()
	defer d.discoverMu.Unlock()

	discoverer, ok := d.client.(ClusterCapabilitiesDiscoverer)
	if !ok {
		return ClusterHealth{Healthy: false, ObservedAt: time.Now().UTC()},
			fmt.Errorf("%w: pod client does not support cluster capability discovery", ErrClusterUnhealthy)
	}
	if err := discoverer.CheckAPIHealth(ctx); err != nil {
		d.capsMu.Lock()
		d.runtimeCaps.K8sRuntimeClasses = nil
		d.capsVerifiedAt = time.Time{}
		d.capsMu.Unlock()
		return ClusterHealth{Healthy: false, ObservedAt: time.Now().UTC()}, err
	}

	d.capsMu.RLock()
	hardenedName := strings.TrimSpace(d.runtimeCaps.PreferredHardenedK8sClass)
	if hardenedName == "" {
		hardenedName = "gvisor"
	}
	microName := strings.TrimSpace(d.runtimeCaps.PreferredMicroVMK8sClass)
	if microName == "" {
		microName = "kata-clh"
	}
	d.capsMu.RUnlock()

	infoDisc, hasInfo := d.client.(RuntimeClassInfoDiscoverer)
	if !hasInfo {
		d.capsMu.Lock()
		d.runtimeCaps.K8sRuntimeClasses = nil
		d.capsVerifiedAt = time.Time{}
		d.capsMu.Unlock()
		return ClusterHealth{Healthy: false, ObservedAt: time.Now().UTC()},
			fmt.Errorf("%w: pod client lacks RuntimeClass handler verification support", ErrRuntimeClassHandlerUntrusted)
	}
	infos, err := infoDisc.ListRuntimeClassInfos(ctx)
	if err != nil {
		d.capsMu.Lock()
		d.runtimeCaps.K8sRuntimeClasses = nil
		d.capsVerifiedAt = time.Time{}
		d.capsMu.Unlock()
		return ClusterHealth{Healthy: false, ObservedAt: time.Now().UTC()}, err
	}
	var verifiedClasses []string
	for _, rc := range infos {
		switch rc.Name {
		case hardenedName:
			if !isTrustedHardenedHandler(rc.Handler) {
				d.capsMu.Lock()
				d.runtimeCaps.K8sRuntimeClasses = nil
				d.capsVerifiedAt = time.Time{}
				d.capsMu.Unlock()
				return ClusterHealth{Healthy: false, ObservedAt: time.Now().UTC()},
					fmt.Errorf("%w: hardened RuntimeClass %q has untrusted handler %q", ErrRuntimeClassHandlerUntrusted, rc.Name, rc.Handler)
			}
			verifiedClasses = append(verifiedClasses, rc.Name)
		case microName:
			if !isTrustedMicroVMHandler(rc.Handler) {
				d.capsMu.Lock()
				d.runtimeCaps.K8sRuntimeClasses = nil
				d.capsVerifiedAt = time.Time{}
				d.capsMu.Unlock()
				return ClusterHealth{Healthy: false, ObservedAt: time.Now().UTC()},
					fmt.Errorf("%w: microvm RuntimeClass %q has untrusted handler %q", ErrRuntimeClassHandlerUntrusted, rc.Name, rc.Handler)
			}
			verifiedClasses = append(verifiedClasses, rc.Name)
		default:
			verifiedClasses = append(verifiedClasses, rc.Name)
		}
	}

	verifiedAt := time.Now().UTC()
	d.capsMu.Lock()
	d.runtimeCaps.K8sRuntimeClasses = append([]string(nil), verifiedClasses...)
	d.capsVerifiedAt = verifiedAt
	caps := cloneRuntimeCapabilities(d.runtimeCaps)
	d.capsMu.Unlock()

	_, hardenedErr := caps.ResolveK8sRuntimeClass(multitenant.IsolationHardened)
	_, microErr := caps.ResolveK8sRuntimeClass(multitenant.IsolationMicroVM)
	return ClusterHealth{
		Healthy:          true,
		RuntimeClasses:   verifiedClasses,
		SupportsHardened: hardenedErr == nil,
		SupportsMicroVM:  microErr == nil,
		ObservedAt:       verifiedAt,
	}, nil
}

// SupportsIsolationProfile reports whether the driver's verified cluster
// capabilities currently support the given isolation profile (M-06).
func (d *Driver) SupportsIsolationProfile(profile multitenant.IsolationProfile) error {
	_, err := d.resolveK8sRuntimeClass(profile)
	return err
}

func slotOwnershipHash(tenantID, workspaceID, slotID string) string {
	return stableShortHash(tenantID + "\x00" + workspaceID + "\x00" + slotID)
}

// podNameForOwnedSlot derives a deterministic, collision-free, valid RFC 1123
// DNS label (<= 63 chars) bound to the case-sensitive (tenantID, workspaceID,
// slotID) ownership tuple so distinct tenants or differently cased IDs can
// never collide in a shared namespace (H-05).
func podNameForOwnedSlot(tenantID, workspaceID, slotID string) string {
	hash := slotOwnershipHash(tenantID, workspaceID, slotID)
	lower := strings.ToLower(slotID)
	var b strings.Builder
	b.WriteString("sbx-")
	for i := 0; i < len(lower) && b.Len() < 42; i++ {
		c := lower[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	prefix := strings.TrimRight(b.String(), "-")
	if prefix == "" || prefix == "sbx" {
		prefix = "sbx-slot"
	}
	return prefix + "-" + hash
}

func isValidK8sLabelValue(s string) bool {
	return s != "" && len(s) <= 63 && validK8sLabelValuePattern.MatchString(s)
}

// safeLabelSlotID produces a valid Kubernetes label value (<= 63 chars,
// alphanumeric start & end) for slotID, hashing long or edge-punctuated IDs (H-06).
func safeLabelSlotID(slotID string) string {
	if isValidK8sLabelValue(slotID) {
		return slotID
	}
	var b strings.Builder
	for i := 0; i < len(slotID) && b.Len() < 44; i++ {
		c := slotID[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlnum || ((c == '-' || c == '_' || c == '.') && b.Len() > 0) {
			b.WriteByte(c)
		}
	}
	prefix := strings.TrimRight(b.String(), "-_.")
	if prefix == "" {
		prefix = "slot"
	}
	return prefix + "-" + stableShortHash(slotID)
}

func validatePodLabels(labels map[string]string) error {
	for k, v := range labels {
		if !isValidK8sLabelValue(v) {
			return fmt.Errorf("%w: invalid kubernetes label %s=%q", ErrInvalidPodPlan, k, v)
		}
	}
	return nil
}

func isRFC1123Label(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if (i == 0 || i == len(s)-1) && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '-' {
			return false
		}
	}
	return true
}

// DeterministicWorkspacePVCName derives the sole authorized PVC name for a
// (tenant_id, workspace_id) pair, preventing cross-tenant PVC mount spoofing.
func DeterministicWorkspacePVCName(tenantID, workspaceID string) string {
	return "sbx-ws-" + stableShortHash(tenantID) + "-" + stableShortHash(tenantID+"/"+workspaceID)
}

// BuildPodSpec compiles and validates a hardened PodSpec for plan, enforcing
// fail-closed IsolationProfile, RuntimeClass, NetworkPolicyRef, ephemeral
// storage bounds, deterministic PVC binding, and zero-privilege SecurityContext.
func (d *Driver) BuildPodSpec(plan SlotPlan) (PodSpec, error) {
	if _, err := multitenant.WorkspaceStoragePrefix(plan.TenantID, plan.WorkspaceID); err != nil {
		return PodSpec{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	if err := instance.ValidateID(plan.SlotID); err != nil {
		return PodSpec{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	if plan.SlotGeneration == 0 || strings.TrimSpace(plan.CapabilityID) == "" ||
		strings.TrimSpace(plan.Image) == "" || len(plan.Command) == 0 {
		return PodSpec{}, fmt.Errorf("%w: slot_generation, capability_id, image, and command are required", ErrInvalidPodPlan)
	}
	if plan.NanoCPUs <= 0 || plan.MemoryBytes <= 0 {
		return PodSpec{}, fmt.Errorf("%w: positive CPU and memory limits are required", ErrInvalidPodPlan)
	}
	// Fail closed: never silently default an empty isolation profile to standard.
	if strings.TrimSpace(string(plan.IsolationProfile)) == "" {
		return PodSpec{}, fmt.Errorf("%w: isolation_profile is required (no silent default)", ErrInvalidPodPlan)
	}
	iso, err := multitenant.ParseIsolationProfile(string(plan.IsolationProfile))
	if err != nil {
		return PodSpec{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	runtimeClass, err := d.resolveK8sRuntimeClass(iso)
	if err != nil {
		return PodSpec{}, err
	}

	netRef := strings.TrimSpace(plan.NetworkPolicyRef)
	if netRef == "" || !validNetworkPolicyRefPattern.MatchString(netRef) || strings.Contains(netRef, "..") {
		return PodSpec{}, fmt.Errorf("%w: valid network_policy_ref is required", ErrInvalidPodPlan)
	}

	ephemeral := plan.EphemeralStorageBytes
	if ephemeral == 0 {
		ephemeral = defaultEphemeralStorageBytes
	}
	if ephemeral < 0 || ephemeral > maxEphemeralStorageBytes {
		return PodSpec{}, fmt.Errorf("%w: ephemeral_storage_bytes %d out of bounds", ErrInvalidPodPlan, ephemeral)
	}
	tmpfsBytes := plan.TmpfsSizeBytes
	if tmpfsBytes <= 0 {
		tmpfsBytes = 256 << 20
	}

	// Enforce server-derived deterministic PVC ownership binding and capacity.
	pvcName := ""
	pvcCap := int64(0)
	if plan.MountWorkspacePVC || strings.TrimSpace(plan.WorkspacePVCName) != "" {
		expectedPVC := DeterministicWorkspacePVCName(plan.TenantID, plan.WorkspaceID)
		supplied := strings.TrimSpace(plan.WorkspacePVCName)
		if supplied != "" && supplied != expectedPVC {
			return PodSpec{}, fmt.Errorf("%w: workspace_pvc_name %q does not match authorized tenant/workspace PVC %q", ErrPVCOwnership, supplied, expectedPVC)
		}
		if plan.WorkspacePVCCapacityBytes <= 0 || plan.WorkspacePVCCapacityBytes > maxEphemeralStorageBytes {
			return PodSpec{}, fmt.Errorf("%w: workspace_pvc_capacity_bytes %d must be positive and within bounds", ErrInvalidPodPlan, plan.WorkspacePVCCapacityBytes)
		}
		pvcName = expectedPVC
		pvcCap = plan.WorkspacePVCCapacityBytes
	}

	poolClass := PoolClassForSlot(plan.CapabilityID, iso)
	pool := d.nodePools[poolClass]
	nodeSel := make(map[string]string, len(pool.NodeSelector))
	for k, v := range pool.NodeSelector {
		nodeSel[k] = v
	}

	seccompType := "RuntimeDefault"
	seccompPath := ""
	if plan.NeedsChromiumSeccomp {
		if strings.TrimSpace(plan.ChromiumSeccompLocalhost) == "" {
			return PodSpec{}, fmt.Errorf("%w: chromium seccomp localhost profile path is required", ErrInvalidPodPlan)
		}
		seccompType = "Localhost"
		seccompPath = strings.TrimSpace(plan.ChromiumSeccompLocalhost)
	}

	envCopy := make(map[string]string, len(plan.Env))
	for k, v := range plan.Env {
		envCopy[k] = v
	}

	workDir := strings.TrimSpace(plan.WorkingDir)
	if workDir == "" {
		workDir = instance.WorkspaceTargetPath
	}

	tenantHash := stableShortHash(plan.TenantID)
	workspaceHash := stableShortHash(plan.TenantID + "/" + plan.WorkspaceID)
	sHash := slotOwnershipHash(plan.TenantID, plan.WorkspaceID, plan.SlotID)
	labels := map[string]string{
		LabelManaged:          "true",
		LabelControllerID:     d.controllerID,
		LabelTenantHash:       tenantHash,
		LabelWorkspaceHash:    workspaceHash,
		LabelSlotHash:         sHash,
		LabelSlotID:           safeLabelSlotID(plan.SlotID),
		LabelSlotGeneration:   strconv.FormatUint(plan.SlotGeneration, 10),
		LabelCapabilityID:     strings.TrimSpace(plan.CapabilityID),
		LabelIsolationProfile: string(iso),
		LabelNetworkPolicyRef: netRef,
		LabelNodePool:         string(poolClass),
	}
	if err := validatePodLabels(labels); err != nil {
		return PodSpec{}, err
	}

	spec := PodSpec{
		Name:                         podNameForOwnedSlot(plan.TenantID, plan.WorkspaceID, plan.SlotID),
		Namespace:                    d.namespace,
		RestartPolicy:                "Never",
		ShareProcessNamespace:        false,
		RuntimeClassName:             runtimeClass,
		NetworkPolicyRef:             netRef,
		NodeSelector:                 nodeSel,
		Tolerations:                  append([]Toleration(nil), pool.Tolerations...),
		AutomountServiceAccountToken: false,
		HostNetwork:                  false,
		HostPID:                      false,
		HostIPC:                      false,
		Image:                        plan.Image,
		Command:                      append([]string(nil), plan.Command...),
		Env:                          envCopy,
		WorkingDir:                   workDir,
		NanoCPUs:                     plan.NanoCPUs,
		MemoryBytes:                  plan.MemoryBytes,
		EphemeralStorageRequestBytes: ephemeral,
		EphemeralStorageLimitBytes:   ephemeral,
		WorkspacePVCName:             pvcName,
		WorkspacePVCCapacityBytes:    pvcCap,
		WorkspaceMountPath:           instance.WorkspaceTargetPath,
		WorkspaceReadOnly:            plan.WorkspaceReadOnly,
		TmpfsSizeBytes:               tmpfsBytes,
		Labels:                       labels,
		SecurityContext: PodSecurityContext{
			RunAsNonRoot:             true,
			RunAsUser:                1000,
			RunAsGroup:               1000,
			FSGroup:                  1000,
			ReadOnlyRootFilesystem:   true,
			AllowPrivilegeEscalation: false,
			CapabilitiesDrop:         []string{"ALL"},
			SeccompProfileType:       seccompType,
			SeccompLocalhostProfile:  seccompPath,
		},
	}
	return spec, nil
}

// CreateSlotPod compiles, verifies workspace PVC ownership (failing closed if
// a PVC is requested without a configured PVCVerifier, H-08), and submits a
// hardened Pod for the capability slot.
func (d *Driver) CreateSlotPod(ctx context.Context, plan SlotPlan) (PodSpec, error) {
	spec, err := d.BuildPodSpec(plan)
	if err != nil {
		return PodSpec{}, err
	}
	unlock := d.lockSlotOp(plan.TenantID, plan.WorkspaceID, plan.SlotID)
	defer unlock()
	if err := d.reserveMonotonicSlotGen(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration); err != nil {
		return PodSpec{}, err
	}
	if spec.WorkspacePVCName != "" {
		if d.pvcVerifier == nil {
			return PodSpec{}, fmt.Errorf("%w: workspace PVC verification required but no PVCVerifier configured", ErrPVCOwnership)
		}
		if err := d.pvcVerifier.VerifyWorkspacePVC(
			ctx,
			spec.Namespace,
			spec.WorkspacePVCName,
			spec.Labels[LabelTenantHash],
			spec.Labels[LabelWorkspaceHash],
			spec.WorkspacePVCCapacityBytes,
		); err != nil {
			return PodSpec{}, fmt.Errorf("%w: %v", ErrPVCOwnership, err)
		}
	}
	if err := d.client.CreatePod(ctx, spec); err != nil {
		return PodSpec{}, err
	}
	return spec, nil
}

// DeleteSlotPodWithUID removes the tenant/workspace/slot-owned Pod ONLY via
// atomic Kubernetes API UID preconditions (PreconditionedPodDeleter), failing
// closed if ownership inputs are invalid, expectedUID is empty, or the client
// lacks atomic precondition support (H-05).
func (d *Driver) DeleteSlotPodWithUID(ctx context.Context, tenantID, workspaceID, slotID, expectedUID string) error {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	expectedUID = strings.TrimSpace(expectedUID)
	if expectedUID == "" {
		return fmt.Errorf("%w: expected pod uid is required", ErrPodUIDMismatch)
	}
	deleter, ok := d.client.(PreconditionedPodDeleter)
	if !ok {
		return ErrPreconditionUnsupported
	}
	if err := deleter.DeletePodWithPreconditions(ctx, d.namespace, podNameForOwnedSlot(tenantID, workspaceID, slotID), expectedUID); err != nil {
		return err
	}
	// M-10: Prune any cached identity anchor matching the deleted Pod UID.
	d.bindingsMu.Lock()
	for k, a := range d.bindings {
		if k.tenantID == tenantID && k.workspaceID == workspaceID && k.slotID == slotID && a.PodUID == expectedUID {
			delete(d.bindings, k)
		}
	}
	d.bindingsMu.Unlock()
	return nil
}

// waitPodUIDRemoved waits for an asynchronously deleted Pod UID to disappear
// before creating a replacement Pod, guarding against concurrent replacement
// with a different UID or newer generation (H-07).
func (d *Driver) waitPodUIDRemoved(ctx context.Context, podName, oldUID string, replacementGen uint64) error {
	backoff := 25 * time.Millisecond
	const maxBackoff = 500 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := d.client.GetPod(ctx, d.namespace, podName)
		if errors.Is(err, ErrPodNotFound) {
			return nil
		}
		if err != nil {
			if errors.Is(err, ErrAPIAuthDenied) {
				return err
			}
		} else if st.UID != oldUID {
			if gen, pErr := strconv.ParseUint(st.Labels[LabelSlotGeneration], 10, 64); pErr == nil && gen >= replacementGen {
				return fmt.Errorf("%w: concurrent replacement pod %s (gen=%d) already exists", ErrPodAlreadyExists, st.UID, gen)
			}
			return fmt.Errorf("%w: pod uid changed during delete wait (%q -> %q)", ErrPodUIDMismatch, oldUID, st.UID)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (d *Driver) verifyPodOwnershipLabels(st PodStatus, tenantID, workspaceID, slotID string, slotGen uint64) error {
	if st.Labels[LabelManaged] != "true" ||
		st.Labels[LabelControllerID] != d.controllerID ||
		st.Labels[LabelTenantHash] != stableShortHash(tenantID) ||
		st.Labels[LabelWorkspaceHash] != stableShortHash(tenantID+"/"+workspaceID) ||
		st.Labels[LabelSlotID] != safeLabelSlotID(slotID) {
		return ErrOwnershipMismatch
	}
	if h := st.Labels[LabelSlotHash]; h != "" && h != slotOwnershipHash(tenantID, workspaceID, slotID) {
		return ErrOwnershipMismatch
	}
	if slotGen > 0 && st.Labels[LabelSlotGeneration] != strconv.FormatUint(slotGen, 10) {
		return ErrOwnershipMismatch
	}
	return nil
}

// ReplaceTerminalSlotPod validates the replacement SlotPlan (including PVC
// ownership) BEFORE touching any existing Pod, verifies ownership labels on
// the existing Pod, deletes it ONLY if terminal using atomic UID preconditions,
// waits for the terminating UID to disappear, and submits the replacement Pod.
func (d *Driver) ReplaceTerminalSlotPod(ctx context.Context, plan SlotPlan) (PodSpec, error) {
	// Validate replacement plan and PVC ownership BEFORE deleting the old Pod (P0-17).
	spec, err := d.BuildPodSpec(plan)
	if err != nil {
		return PodSpec{}, err
	}
	unlock := d.lockSlotOp(plan.TenantID, plan.WorkspaceID, plan.SlotID)
	defer unlock()
	if spec.WorkspacePVCName != "" {
		if d.pvcVerifier == nil {
			return PodSpec{}, fmt.Errorf("%w: workspace PVC verification required but no PVCVerifier configured", ErrPVCOwnership)
		}
		if err := d.pvcVerifier.VerifyWorkspacePVC(
			ctx,
			spec.Namespace,
			spec.WorkspacePVCName,
			spec.Labels[LabelTenantHash],
			spec.Labels[LabelWorkspaceHash],
			spec.WorkspacePVCCapacityBytes,
		); err != nil {
			return PodSpec{}, fmt.Errorf("%w: %v", ErrPVCOwnership, err)
		}
	}

	st, err := d.client.GetPod(ctx, d.namespace, spec.Name)
	if err != nil {
		if errors.Is(err, ErrPodNotFound) {
			if err := d.reserveMonotonicSlotGen(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration); err != nil {
				return PodSpec{}, err
			}
			if cErr := d.client.CreatePod(ctx, spec); cErr != nil {
				return PodSpec{}, cErr
			}
			return spec, nil
		}
		return PodSpec{}, err
	}

	// Verify ownership AND monotonic slot generation so a stale plan can NEVER
	// delete a newer generation Pod, and only replace true terminal Pods (P0-17).
	if err := d.verifyPodOwnershipLabels(st, plan.TenantID, plan.WorkspaceID, plan.SlotID, 0); err != nil {
		return PodSpec{}, err
	}
	if prevGen, pErr := strconv.ParseUint(st.Labels[LabelSlotGeneration], 10, 64); pErr != nil || plan.SlotGeneration <= prevGen {
		return PodSpec{}, ErrOwnershipMismatch
	}
	if !st.IsTerminal() {
		return PodSpec{}, fmt.Errorf("%w: pod %s is in non-terminal phase %q", ErrPodAlreadyActive, st.Name, st.Phase)
	}
	if strings.TrimSpace(st.UID) == "" {
		return PodSpec{}, fmt.Errorf("%w: existing terminal pod missing uid", ErrPodUIDMismatch)
	}
	if err := d.reserveMonotonicSlotGen(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration); err != nil {
		return PodSpec{}, err
	}
	if err := d.DeleteSlotPodWithUID(ctx, plan.TenantID, plan.WorkspaceID, plan.SlotID, st.UID); err != nil && !errors.Is(err, ErrPodNotFound) {
		return PodSpec{}, err
	}
	if err := d.waitPodUIDRemoved(ctx, spec.Name, st.UID, plan.SlotGeneration); err != nil {
		return PodSpec{}, err
	}
	if err := d.client.CreatePod(ctx, spec); err != nil {
		return PodSpec{}, err
	}
	return spec, nil
}

// ResolveLiveEndpoint verifies exact controller, tenant, workspace, slot ID,
// slot generation ownership, non-terminating/non-terminal ready state, valid
// Pod IP, and zero in-place container restarts before returning private routing
// coordinates.
func (d *Driver) ResolveLiveEndpoint(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (LivePodEndpoint, error) {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return LivePodEndpoint{}, err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return LivePodEndpoint{}, err
	}
	st, err := d.client.GetPod(ctx, d.namespace, podNameForOwnedSlot(tenantID, workspaceID, slotID))
	if err != nil {
		return LivePodEndpoint{}, err
	}
	if err := d.verifyPodOwnershipLabels(st, tenantID, workspaceID, slotID, slotGen); err != nil {
		return LivePodEndpoint{}, err
	}
	if st.IsTerminal() {
		return LivePodEndpoint{}, fmt.Errorf("%w: %w (phase=%s)", ErrPodNotRunning, ErrPodTerminal, st.Phase)
	}
	if st.ContainerRestartCount > 0 {
		return LivePodEndpoint{}, fmt.Errorf("%w: %w (restarts=%d)", ErrPodNotRunning, ErrContainerRestarted, st.ContainerRestartCount)
	}
	if strings.TrimSpace(st.DeletionTimestamp) != "" || st.NotReady {
		return LivePodEndpoint{}, ErrPodNotRunning
	}
	if st.Phase != "Running" || strings.TrimSpace(st.UID) == "" {
		return LivePodEndpoint{}, ErrPodNotRunning
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(st.PodIP))
	if err != nil || !ip.IsValid() {
		return LivePodEndpoint{}, ErrPodNotRunning
	}
	return LivePodEndpoint{
		PodUID:       st.UID,
		NodeName:     st.NodeName,
		PodIP:        ip.String(),
		RFBPort:      5900,
		TerminalPort: 7681,
	}, nil
}

func (d *Driver) createRuntimePodAnchored(ctx context.Context, plan RuntimePodPlan, spec RuntimePodSpec) (string, error) {
	uidClient, hasUID := d.client.(RuntimePodUIDClient)
	if hasUID {
		uid, err := uidClient.CreateRuntimePodWithUID(ctx, spec)
		if err != nil {
			return "", err
		}
		uid = strings.TrimSpace(uid)
		if uid == "" {
			return "", fmt.Errorf("%w: kubernetes api did not return metadata.uid on pod creation", ErrPodUIDMismatch)
		}
		iso, _ := multitenant.ParseIsolationProfile(string(plan.IsolationProfile))
		if regErr := d.RegisterSlotAnchor(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration, SlotIdentityAnchor{
			PodUID:           uid,
			RuntimeClassName: spec.RuntimeClassName,
			IsolationProfile: iso,
			InstanceID:       plan.InstanceID,
			BootGeneration:   plan.BootGeneration,
		}); regErr != nil {
			delErr := d.DeleteSlotPodWithUID(context.WithoutCancel(ctx), plan.TenantID, plan.WorkspaceID, plan.SlotID, uid)
			return "", errors.Join(regErr, delErr)
		}
		return uid, nil
	}
	rtClient, ok := d.client.(RuntimePodClient)
	if !ok {
		return "", ErrRuntimePodUnsupported
	}
	if err := rtClient.CreateRuntimePod(ctx, spec); err != nil {
		return "", err
	}
	return "", nil
}

// CreateRuntimeSlotPod compiles and submits a hardened multi-container
// RuntimePodSpec, returning the compiled spec and Kubernetes API-server-assigned
// Pod UID while recording a trusted creation-time SlotIdentityAnchor (H-04, ADR 0063).
func (d *Driver) CreateRuntimeSlotPod(ctx context.Context, plan RuntimePodPlan) (RuntimePodSpec, string, error) {
	if _, ok := d.client.(RuntimePodClient); !ok {
		if _, okUID := d.client.(RuntimePodUIDClient); !okUID {
			return RuntimePodSpec{}, "", ErrRuntimePodUnsupported
		}
	}
	spec, err := d.BuildRuntimePodSpec(plan)
	if err != nil {
		return RuntimePodSpec{}, "", err
	}
	unlock := d.lockSlotOp(plan.TenantID, plan.WorkspaceID, plan.SlotID)
	defer unlock()
	if err := d.reserveMonotonicSlotGen(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration); err != nil {
		return RuntimePodSpec{}, "", err
	}
	uid, err := d.createRuntimePodAnchored(ctx, plan, spec)
	if err != nil {
		return RuntimePodSpec{}, "", err
	}
	return spec, uid, nil
}

// ReplaceTerminalRuntimeSlotPod validates the replacement RuntimePodPlan BEFORE
// touching any existing Pod, verifies ownership and strictly monotonic
// SlotGeneration, deletes the terminal Pod via atomic preconditions.uid, waits
// for the terminating UID to disappear, and submits the replacement
// multi-container RuntimePodSpec with a new creation-time identity anchor (H-04, H-07).
func (d *Driver) ReplaceTerminalRuntimeSlotPod(ctx context.Context, plan RuntimePodPlan) (RuntimePodSpec, string, error) {
	if _, ok := d.client.(RuntimePodClient); !ok {
		if _, okUID := d.client.(RuntimePodUIDClient); !okUID {
			return RuntimePodSpec{}, "", ErrRuntimePodUnsupported
		}
	}
	spec, err := d.BuildRuntimePodSpec(plan)
	if err != nil {
		return RuntimePodSpec{}, "", err
	}
	unlock := d.lockSlotOp(plan.TenantID, plan.WorkspaceID, plan.SlotID)
	defer unlock()
	st, err := d.client.GetPod(ctx, d.namespace, spec.Name)
	if err != nil {
		if errors.Is(err, ErrPodNotFound) {
			if err := d.reserveMonotonicSlotGen(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration); err != nil {
				return RuntimePodSpec{}, "", err
			}
			uid, cErr := d.createRuntimePodAnchored(ctx, plan, spec)
			if cErr != nil {
				return RuntimePodSpec{}, "", cErr
			}
			return spec, uid, nil
		}
		return RuntimePodSpec{}, "", err
	}
	if err := d.verifyPodOwnershipLabels(st, plan.TenantID, plan.WorkspaceID, plan.SlotID, 0); err != nil {
		return RuntimePodSpec{}, "", err
	}
	if prevGen, pErr := strconv.ParseUint(st.Labels[LabelSlotGeneration], 10, 64); pErr != nil || plan.SlotGeneration <= prevGen {
		return RuntimePodSpec{}, "", ErrOwnershipMismatch
	}
	if !st.IsTerminal() {
		return RuntimePodSpec{}, "", fmt.Errorf("%w: pod %s is in non-terminal phase %q", ErrPodAlreadyActive, st.Name, st.Phase)
	}
	if strings.TrimSpace(st.UID) == "" {
		return RuntimePodSpec{}, "", fmt.Errorf("%w: existing terminal pod missing uid", ErrPodUIDMismatch)
	}
	if err := d.reserveMonotonicSlotGen(plan.TenantID, plan.WorkspaceID, plan.SlotID, plan.SlotGeneration); err != nil {
		return RuntimePodSpec{}, "", err
	}
	if err := d.DeleteSlotPodWithUID(ctx, plan.TenantID, plan.WorkspaceID, plan.SlotID, st.UID); err != nil && !errors.Is(err, ErrPodNotFound) {
		return RuntimePodSpec{}, "", err
	}
	if err := d.waitPodUIDRemoved(ctx, spec.Name, st.UID, plan.SlotGeneration); err != nil {
		return RuntimePodSpec{}, "", err
	}
	uid, err := d.createRuntimePodAnchored(ctx, plan, spec)
	if err != nil {
		return RuntimePodSpec{}, "", err
	}
	return spec, uid, nil
}

func (d *Driver) resolvePodSupervisorEndpoint(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, requireReady bool) (SupervisorEndpoint, error) {
	if err := ctx.Err(); err != nil {
		return SupervisorEndpoint{}, err
	}
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return SupervisorEndpoint{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	if err := instance.ValidateID(slotID); err != nil {
		return SupervisorEndpoint{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	if slotGen == 0 {
		return SupervisorEndpoint{}, fmt.Errorf("%w: slot_generation must be positive", ErrInvalidPodPlan)
	}
	st, err := d.client.GetPod(ctx, d.namespace, podNameForOwnedSlot(tenantID, workspaceID, slotID))
	if err != nil {
		return SupervisorEndpoint{}, err
	}
	if err := d.verifyPodOwnershipLabels(st, tenantID, workspaceID, slotID, slotGen); err != nil {
		return SupervisorEndpoint{}, err
	}
	// Verify actual RuntimeClassName matches the Pod's isolation profile and
	// trusted cluster capabilities so a mis-admitted Pod is never executed (H-03).
	isoRaw := strings.TrimSpace(st.Labels[LabelIsolationProfile])
	if isoRaw == "" {
		return SupervisorEndpoint{}, ErrIsolationMismatch
	}
	iso, err := multitenant.ParseIsolationProfile(isoRaw)
	if err != nil {
		return SupervisorEndpoint{}, fmt.Errorf("%w: %v", ErrIsolationMismatch, err)
	}
	expectedRC, err := d.resolveK8sRuntimeClass(iso)
	if err != nil {
		return SupervisorEndpoint{}, fmt.Errorf("%w: %v", ErrIsolationMismatch, err)
	}
	if strings.TrimSpace(st.RuntimeClassName) != expectedRC {
		return SupervisorEndpoint{}, fmt.Errorf("%w: pod runtimeClassName=%q does not match expected %q for profile %q",
			ErrIsolationMismatch, st.RuntimeClassName, expectedRC, iso)
	}
	// Verify creation-time identity anchor (mandatory when RequireIdentityAnchor is enabled, H-01).
	if anchor, ok := d.lookupSlotAnchor(tenantID, workspaceID, slotID, slotGen); ok {
		if st.UID != anchor.PodUID {
			return SupervisorEndpoint{}, fmt.Errorf("%w: observed pod uid %q != anchored uid %q", ErrPodUIDMismatch, st.UID, anchor.PodUID)
		}
		if strings.TrimSpace(st.RuntimeClassName) != anchor.RuntimeClassName || iso != anchor.IsolationProfile {
			return SupervisorEndpoint{}, fmt.Errorf("%w: observed runtimeClass/profile (%q,%q) != anchored (%q,%q)",
				ErrIsolationMismatch, st.RuntimeClassName, iso, anchor.RuntimeClassName, anchor.IsolationProfile)
		}
	} else if d.requireIdentityAnchor {
		return SupervisorEndpoint{}, fmt.Errorf("%w: no anchor registered for slot %q generation %d", ErrIdentityAnchorMissing, slotID, slotGen)
	}
	if st.IsTerminal() {
		return SupervisorEndpoint{}, fmt.Errorf("%w: %w (phase=%s)", ErrPodNotRunning, ErrPodTerminal, st.Phase)
	}
	if st.ContainerRestartCount > 0 {
		return SupervisorEndpoint{}, fmt.Errorf("%w: %w (restarts=%d)", ErrPodNotRunning, ErrContainerRestarted, st.ContainerRestartCount)
	}
	if strings.TrimSpace(st.DeletionTimestamp) != "" {
		return SupervisorEndpoint{}, ErrPodNotRunning
	}
	if requireReady && st.NotReady {
		return SupervisorEndpoint{}, ErrPodNotRunning
	}
	if st.Phase != "Running" || strings.TrimSpace(st.UID) == "" {
		return SupervisorEndpoint{}, ErrPodNotRunning
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(st.PodIP))
	if err != nil || !ip.IsValid() {
		return SupervisorEndpoint{}, ErrPodNotRunning
	}
	port := st.SupervisorPort
	if port <= 0 {
		port = 8443
	}
	if port < 1 || port > 65535 {
		return SupervisorEndpoint{}, fmt.Errorf("%w: invalid supervisor port %d", ErrInvalidPodPlan, port)
	}
	return SupervisorEndpoint{
		PodUID:           st.UID,
		NodeName:         st.NodeName,
		PodIP:            ip.String(),
		Port:             port,
		RuntimeClassName: st.RuntimeClassName,
	}, nil
}

// ResolveSupervisorEndpoint verifies exact ownership labels, RuntimeClass
// isolation fidelity, trusted creation-time Pod UID anchor, non-terminal
// Running+Ready state, zero container restarts, and valid PodIP before
// returning private in-cluster supervisor routing coordinates (ADR 0063).
func (d *Driver) ResolveSupervisorEndpoint(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (SupervisorEndpoint, error) {
	return d.resolvePodSupervisorEndpoint(ctx, tenantID, workspaceID, slotID, slotGen, true)
}

// ResolveRestoreEndpoint verifies ownership, RuntimeClass, creation-time UID
// anchor, Running phase, zero restarts, and non-terminating status WITHOUT
// requiring Kubernetes Ready=True, breaking the boot/restore readiness deadlock
// when supervisor starts in StateRestoreReady (C-01).
func (d *Driver) ResolveRestoreEndpoint(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (SupervisorEndpoint, error) {
	return d.resolvePodSupervisorEndpoint(ctx, tenantID, workspaceID, slotID, slotGen, false)
}

func isPermanentWaitError(err error) bool {
	return errors.Is(err, ErrPodTerminal) ||
		errors.Is(err, ErrContainerRestarted) ||
		errors.Is(err, ErrOwnershipMismatch) ||
		errors.Is(err, ErrPodUIDMismatch) ||
		errors.Is(err, ErrIsolationMismatch) ||
		errors.Is(err, ErrInvalidPodPlan) ||
		errors.Is(err, ErrAPIAuthDenied) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

func (d *Driver) waitSupervisorEndpoint(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, pollInterval time.Duration, requireReady bool) (SupervisorEndpoint, error) {
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	maxBackoff := pollInterval * 8
	if maxBackoff < 2*time.Second {
		maxBackoff = 2 * time.Second
	}
	backoff := pollInterval
	for {
		if err := ctx.Err(); err != nil {
			return SupervisorEndpoint{}, err
		}
		ep, err := d.resolvePodSupervisorEndpoint(ctx, tenantID, workspaceID, slotID, slotGen, requireReady)
		if err == nil {
			return ep, nil
		}
		if isPermanentWaitError(err) {
			return SupervisorEndpoint{}, err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return SupervisorEndpoint{}, ctx.Err()
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// WaitSupervisorReady polls ResolveSupervisorEndpoint until the Pod reaches
// Running+Ready, failing fast on terminal phases, container restarts,
// ownership/UID/isolation mismatches, API auth errors, or ctx cancellation (M-02).
func (d *Driver) WaitSupervisorReady(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, pollInterval time.Duration) (SupervisorEndpoint, error) {
	return d.waitSupervisorEndpoint(ctx, tenantID, workspaceID, slotID, slotGen, pollInterval, true)
}

// WaitRestoreReady polls ResolveRestoreEndpoint until the Pod is Running with a
// valid IP and verified identity so the restore client can probe /restore-ready,
// hydrate the workspace, and transition supervisor to StateReady (C-01).
func (d *Driver) WaitRestoreReady(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, pollInterval time.Duration) (SupervisorEndpoint, error) {
	return d.waitSupervisorEndpoint(ctx, tenantID, workspaceID, slotID, slotGen, pollInterval, false)
}

// ObserveClusterInventory reads all managed Pods for this controller without
// mutating workload activity or runtime state (ADR 0063).
func (d *Driver) ObserveClusterInventory(ctx context.Context) (ClusterInventory, error) {
	now := time.Now().UTC()
	degraded := false
	if discoverer, ok := d.client.(ClusterCapabilitiesDiscoverer); ok {
		if err := discoverer.CheckAPIHealth(ctx); err != nil {
			degraded = true
		}
	}
	pods, err := d.client.ListManagedPods(ctx, d.namespace, d.controllerID)
	if err != nil {
		if errors.Is(err, ErrPodListTruncated) {
			degraded = true
		} else {
			return ClusterInventory{ObservedAt: now, Degraded: true}, err
		}
	}
	slices.SortFunc(pods, func(a, b PodStatus) int {
		return strings.Compare(a.Name, b.Name)
	})
	return ClusterInventory{
		ObservedAt: now,
		Degraded:   degraded,
		Pods:       pods,
	}, nil
}

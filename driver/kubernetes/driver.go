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
	"regexp"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	LabelManaged          = "sandbox.shell-echo.io/managed"
	LabelControllerID     = "sandbox.shell-echo.io/controller-id"
	LabelTenantHash       = "sandbox.shell-echo.io/tenant-hash"
	LabelWorkspaceHash    = "sandbox.shell-echo.io/workspace-hash"
	LabelSlotID           = "sandbox.shell-echo.io/slot-id"
	LabelSlotGeneration   = "sandbox.shell-echo.io/slot-generation"
	LabelCapabilityID     = "sandbox.shell-echo.io/capability-id"
	LabelIsolationProfile = "sandbox.shell-echo.io/isolation-profile"
	LabelNetworkPolicyRef = "sandbox.shell-echo.io/network-policy-ref"
	LabelNodePool         = "sandbox.shell-echo.io/pool"

	defaultEphemeralStorageBytes int64 = 2 << 30 // 2 GiB
	maxEphemeralStorageBytes     int64 = 512 << 30
)

var validNetworkPolicyRefPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

type SlotPoolClass string

const (
	PoolCoding  SlotPoolClass = "coding"
	PoolGUI     SlotPoolClass = "gui"
	PoolMicroVM SlotPoolClass = "microvm"
)

var (
	ErrInvalidPodPlan          = errors.New("invalid kubernetes slot pod plan")
	ErrPodNotFound             = errors.New("kubernetes slot pod not found")
	ErrPodNotRunning           = errors.New("kubernetes slot pod is not running")
	ErrPodTerminal             = errors.New("kubernetes slot pod is in terminal phase")
	ErrContainerRestarted      = errors.New("kubernetes slot pod container restarted in-place")
	ErrPodUIDMismatch          = errors.New("kubernetes pod uid precondition mismatch")
	ErrPreconditionUnsupported = errors.New("kubernetes pod client does not support atomic uid preconditions")
	ErrPodAlreadyActive        = errors.New("kubernetes slot pod is still active")
	ErrOwnershipMismatch       = errors.New("kubernetes pod ownership or generation mismatch")
	ErrPVCOwnership            = errors.New("kubernetes workspace pvc ownership or capacity verification failed")
)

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
	DeletionTimestamp     string
	NotReady              bool
	ContainerRestartCount int32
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
	Namespace           string
	ControllerID        string
	Client              PodClient
	PVCVerifier         PVCVerifier
	RuntimeCapabilities multitenant.RuntimeCapabilities
	NodePools           map[SlotPoolClass]NodePoolSpec
}

// Driver orchestrates hardened multi-tenant capability slot Pods on Kubernetes.
type Driver struct {
	namespace    string
	controllerID string
	client       PodClient
	pvcVerifier  PVCVerifier
	runtimeCaps  multitenant.RuntimeCapabilities
	nodePools    map[SlotPoolClass]NodePoolSpec
}

func NewDriver(cfg Config) (*Driver, error) {
	if strings.TrimSpace(cfg.Namespace) == "" || strings.TrimSpace(cfg.ControllerID) == "" || cfg.Client == nil {
		return nil, fmt.Errorf("%w: namespace, controller_id, and pod client are required", ErrInvalidPodPlan)
	}
	pools := cfg.NodePools
	if len(pools) == 0 {
		pools = DefaultNodePools()
	}
	return &Driver{
		namespace:    strings.TrimSpace(cfg.Namespace),
		controllerID: strings.TrimSpace(cfg.ControllerID),
		client:       cfg.Client,
		pvcVerifier:  cfg.PVCVerifier,
		runtimeCaps:  cfg.RuntimeCapabilities,
		nodePools:    pools,
	}, nil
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

func podNameForSlot(slotID string) string {
	return "sbx-" + strings.ToLower(slotID)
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
	runtimeClass, err := d.runtimeCaps.ResolveK8sRuntimeClass(iso)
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

	spec := PodSpec{
		Name:                         podNameForSlot(plan.SlotID),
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
		Labels: map[string]string{
			LabelManaged:          "true",
			LabelControllerID:     d.controllerID,
			LabelTenantHash:       tenantHash,
			LabelWorkspaceHash:    workspaceHash,
			LabelSlotID:           plan.SlotID,
			LabelSlotGeneration:   strconv.FormatUint(plan.SlotGeneration, 10),
			LabelCapabilityID:     plan.CapabilityID,
			LabelIsolationProfile: string(iso),
			LabelNetworkPolicyRef: netRef,
			LabelNodePool:         string(poolClass),
		},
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

// CreateSlotPod compiles, verifies workspace PVC ownership (when configured),
// and submits a hardened Pod for the capability slot.
func (d *Driver) CreateSlotPod(ctx context.Context, plan SlotPlan) (PodSpec, error) {
	spec, err := d.BuildPodSpec(plan)
	if err != nil {
		return PodSpec{}, err
	}
	if spec.WorkspacePVCName != "" && d.pvcVerifier != nil {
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

// DeleteSlotPod removes the slot Pod cleanly.
func (d *Driver) DeleteSlotPod(ctx context.Context, slotID string) error {
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	return d.client.DeletePod(ctx, d.namespace, podNameForSlot(slotID))
}

// DeleteSlotPodWithUID removes the slot Pod ONLY via atomic Kubernetes API
// UID preconditions (PreconditionedPodDeleter), failing closed if the client
// lacks atomic precondition support or expectedUID is empty.
func (d *Driver) DeleteSlotPodWithUID(ctx context.Context, slotID, expectedUID string) error {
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
	return deleter.DeletePodWithPreconditions(ctx, d.namespace, podNameForSlot(slotID), expectedUID)
}

// ReplaceTerminalSlotPod validates the replacement SlotPlan (including PVC
// ownership) BEFORE touching any existing Pod, verifies ownership labels on
// the existing Pod, deletes it ONLY if terminal or in-place restarted using
// atomic UID preconditions, and submits the replacement Pod.
func (d *Driver) ReplaceTerminalSlotPod(ctx context.Context, plan SlotPlan) (PodSpec, error) {
	// Validate replacement plan and PVC ownership BEFORE deleting the old Pod (P0-17).
	spec, err := d.BuildPodSpec(plan)
	if err != nil {
		return PodSpec{}, err
	}
	if spec.WorkspacePVCName != "" && d.pvcVerifier != nil {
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
			if cErr := d.client.CreatePod(ctx, spec); cErr != nil {
				return PodSpec{}, cErr
			}
			return spec, nil
		}
		return PodSpec{}, err
	}

	// Verify ownership AND monotonic slot generation so a stale plan can NEVER
	// delete a newer generation Pod, and only replace true terminal Pods (P0-17).
	if st.Labels[LabelManaged] != "true" ||
		st.Labels[LabelControllerID] != d.controllerID ||
		st.Labels[LabelTenantHash] != spec.Labels[LabelTenantHash] ||
		st.Labels[LabelWorkspaceHash] != spec.Labels[LabelWorkspaceHash] ||
		st.Labels[LabelSlotID] != plan.SlotID {
		return PodSpec{}, ErrOwnershipMismatch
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
	if err := d.DeleteSlotPodWithUID(ctx, plan.SlotID, st.UID); err != nil {
		return PodSpec{}, err
	}
	if err := d.client.CreatePod(ctx, spec); err != nil {
		return PodSpec{}, err
	}
	return spec, nil
}

// ResolveLiveEndpoint verifies exact controller, tenant, workspace, slot ID,
// slot generation ownership, non-terminating/non-terminal ready state, and
// zero in-place container restarts before returning private routing coordinates.
func (d *Driver) ResolveLiveEndpoint(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (LivePodEndpoint, error) {
	if _, err := multitenant.WorkspaceStoragePrefix(tenantID, workspaceID); err != nil {
		return LivePodEndpoint{}, err
	}
	if err := instance.ValidateID(slotID); err != nil {
		return LivePodEndpoint{}, err
	}
	st, err := d.client.GetPod(ctx, d.namespace, podNameForSlot(slotID))
	if err != nil {
		return LivePodEndpoint{}, err
	}
	if st.Labels[LabelManaged] != "true" ||
		st.Labels[LabelControllerID] != d.controllerID ||
		st.Labels[LabelTenantHash] != stableShortHash(tenantID) ||
		st.Labels[LabelWorkspaceHash] != stableShortHash(tenantID+"/"+workspaceID) ||
		st.Labels[LabelSlotID] != slotID ||
		st.Labels[LabelSlotGeneration] != strconv.FormatUint(slotGen, 10) {
		return LivePodEndpoint{}, ErrOwnershipMismatch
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
	if st.Phase != "Running" || strings.TrimSpace(st.PodIP) == "" || strings.TrimSpace(st.UID) == "" {
		return LivePodEndpoint{}, ErrPodNotRunning
	}
	return LivePodEndpoint{
		PodUID:       st.UID,
		NodeName:     st.NodeName,
		PodIP:        st.PodIP,
		RFBPort:      5900,
		TerminalPort: 7681,
	}, nil
}

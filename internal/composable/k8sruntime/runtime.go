package k8sruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/planner"
	"github.com/shell-echo/sandbox/internal/multitenant"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podext "github.com/shell-echo/sandbox/podruntime/extensions"
)

const (
	defaultPollInterval   = 50 * time.Millisecond
	defaultReadyTimeout   = 60 * time.Second
	defaultNetworkPolicy  = "airgapped"
	defaultRuntimeBinary  = "/usr/local/bin/sandbox-pod-runtime"
	defaultBrowserSeccomp = "sandbox/chromium-seccomp.json"
)

// SecretProvisioner prepares per-slot Kubernetes Secrets holding supervisor
// Ed25519 keys, bootstrap token, and optional TLS keypair before Pod creation.
type SecretProvisioner interface {
	EnsureSlotSecrets(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, instanceID, bootGen string) (SlotSecrets, error)
	CleanupSlotSecrets(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) error
}

// SlotSecrets names the distinct K8s Secrets mounted into a RuntimePod.
type SlotSecrets struct {
	SupervisorAuthSecretName       string
	BootstrapTokenSecretName       string
	SupervisorTLSSecretName        string
	SupervisorTLSRequireClientAuth bool
}

// DevRWHostSlot describes an existing Ready dev-rw Pod (typically coding) in
// the same Workspace eligible for non-disruptive co-located IDE/Jupyter process
// activation or stateless external view attachment.
type DevRWHostSlot struct {
	SlotID         string
	SlotGeneration uint64
	RuntimeData    K8sRuntimeData
}

// HostSlotLookup resolves the active Ready dev-rw host slot for a workspace.
type HostSlotLookup func(ctx context.Context, tenantID, workspaceID string) (DevRWHostSlot, bool, error)

// DevRWBackendController starts and stops an on-demand IDE/Jupyter backend
// inside an existing Ready dev-rw Pod over a container-private UDS without
// restarting or rolling the Pod (ADR 0066 Invariant #2).
type DevRWBackendController interface {
	StartBackend(ctx context.Context, cli *podclient.Client, host DevRWHostSlot, req composable.AllocationRequest, socketPath string) error
	StopBackend(ctx context.Context, cli *podclient.Client, hostSlotID string, slotID string, slotGen uint64) error
}

// RefLoader resolves a persisted composable.RuntimeRef for slotID from the
// authoritative StateStore on cache miss (multi-replica HA anchor hydration).
// Returning a non-nil error distinguishes storage failures from a genuinely
// absent slot so callers fail closed rather than treating DB outages as missing Pods.
type RefLoader func(ctx context.Context, slotID string) (*composable.RuntimeRef, bool, error)

// Config configures the Kubernetes composable SlotRuntime adapter.
type Config struct {
	Driver                  *k8sdriver.Driver
	Executor                *k8sdriver.RuntimePodExecutor
	Secrets                 SecretProvisioner
	HostLookup              HostSlotLookup
	DevRWBackends           DevRWBackendController
	RefLoader               RefLoader
	DefaultIsolationProfile multitenant.IsolationProfile
	DefaultNetworkPolicyRef string
	RuntimeBinaryPath       string
	BrowserSeccompLocalhost string
	ProjectedMountPath      string
	PollInterval            time.Duration
	ReadyTimeout            time.Duration
}

// Runtime adapts driver/kubernetes (ADR 0063 RuntimePod) and podruntime/client
// to internal/composable's SlotRuntime and ExtensionRuntime ports (ADR 0066).
type Runtime struct {
	driver             *k8sdriver.Driver
	executor           *k8sdriver.RuntimePodExecutor
	secrets            SecretProvisioner
	hostLookup         HostSlotLookup
	devRWBackends      DevRWBackendController
	defaultIso         multitenant.IsolationProfile
	defaultNetRef      string
	runtimeBinPath     string
	browserSeccomp     string
	projectedMountPath string
	pollInterval       time.Duration
	readyTimeout       time.Duration

	mu          sync.RWMutex
	refLoader   RefLoader
	virtualRefs map[string]K8sRuntimeData // non-Pod attachments (dev_rw_process, external_view) indexed by slotID
	podRefs     map[string]K8sRuntimeData // known peer/prepared Pods indexed by slotID for InspectLiveSlot
}

// New constructs a validated Kubernetes composable SlotRuntime adapter.
func New(cfg Config) (*Runtime, error) {
	if cfg.Driver == nil {
		return nil, errors.New("k8sruntime requires driver/kubernetes.Driver")
	}
	if cfg.Secrets == nil {
		return nil, errors.New("k8sruntime requires SecretProvisioner")
	}
	iso := cfg.DefaultIsolationProfile
	if iso == "" {
		iso = multitenant.IsolationHardened
	}
	netRef := strings.TrimSpace(cfg.DefaultNetworkPolicyRef)
	if netRef == "" {
		netRef = defaultNetworkPolicy
	}
	binPath := strings.TrimSpace(cfg.RuntimeBinaryPath)
	if binPath == "" {
		binPath = defaultRuntimeBinary
	}
	browserSeccomp := strings.TrimSpace(cfg.BrowserSeccompLocalhost)
	if browserSeccomp == "" {
		browserSeccomp = defaultBrowserSeccomp
	}
	projectedMountPath, err := instance.ValidateProjectedMountPath(cfg.ProjectedMountPath)
	if err != nil {
		return nil, fmt.Errorf("invalid k8sruntime projected_mount_path: %w", err)
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}
	timeout := cfg.ReadyTimeout
	if timeout <= 0 {
		timeout = defaultReadyTimeout
	}
	return &Runtime{
		driver:             cfg.Driver,
		executor:           cfg.Executor,
		secrets:            cfg.Secrets,
		hostLookup:         cfg.HostLookup,
		devRWBackends:      cfg.DevRWBackends,
		refLoader:          cfg.RefLoader,
		defaultIso:         iso,
		defaultNetRef:      netRef,
		runtimeBinPath:     binPath,
		browserSeccomp:     browserSeccomp,
		projectedMountPath: projectedMountPath,
		pollInterval:       poll,
		readyTimeout:       timeout,
		virtualRefs:        make(map[string]K8sRuntimeData),
		podRefs:            make(map[string]K8sRuntimeData),
	}, nil
}

func (r *Runtime) effectiveProjectedMountPath() string {
	if r == nil || r.projectedMountPath == "" {
		return instance.DefaultProjectedTargetPath
	}
	return r.projectedMountPath
}

// SetRefLoader installs a lazy StateStore RuntimeRef lookup used by multi-replica
// HA nodes to hydrate SlotIdentityAnchors and Pod metadata on local cache miss.
func (r *Runtime) SetRefLoader(loader RefLoader) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.refLoader = loader
	r.mu.Unlock()
}

// EnsureAnchor decodes ref, caches its metadata locally, and idempotently
// registers its SlotIdentityAnchor in driver/kubernetes so HA peer replicas
// verify PodUID/InstanceID/BootGeneration parity seamlessly (ADR 0066 H-5).
func (r *Runtime) EnsureAnchor(ref *composable.RuntimeRef) (K8sRuntimeData, error) {
	data, err := DecodeRuntimeRef(ref)
	if err != nil {
		return K8sRuntimeData{}, err
	}
	r.mu.Lock()
	if data.AttachmentMode == AttachmentPeerPod {
		r.podRefs[data.SlotID] = data
	} else {
		r.virtualRefs[data.SlotID] = data
	}
	r.mu.Unlock()

	if data.AttachmentMode == AttachmentPeerPod && data.PodUID != "" {
		if err := r.driver.RegisterSlotAnchor(
			data.TenantID,
			data.WorkspaceID,
			data.SlotID,
			data.SlotGeneration,
			k8sdriver.SlotIdentityAnchor{
				PodUID:           data.PodUID,
				RuntimeClassName: data.RuntimeClassName,
				IsolationProfile: multitenant.IsolationProfile(data.IsolationProfile),
				InstanceID:       data.InstanceID,
				BootGeneration:   data.BootGeneration,
			},
		); err != nil {
			return K8sRuntimeData{}, fmt.Errorf("register slot anchor %s: %w", data.SlotID, err)
		}
	}
	return data, nil
}

func (r *Runtime) ensureHostPodAnchor(data K8sRuntimeData) error {
	if data.PodUID == "" {
		return nil
	}
	if err := r.driver.RegisterSlotAnchor(
		data.TenantID,
		data.WorkspaceID,
		data.SlotID,
		data.SlotGeneration,
		k8sdriver.SlotIdentityAnchor{
			PodUID:           data.PodUID,
			RuntimeClassName: data.RuntimeClassName,
			IsolationProfile: multitenant.IsolationProfile(data.IsolationProfile),
			InstanceID:       data.InstanceID,
			BootGeneration:   data.BootGeneration,
		},
	); err != nil {
		return err
	}
	r.mu.Lock()
	r.podRefs[data.SlotID] = data
	r.mu.Unlock()
	return nil
}

func (r *Runtime) loadRef(ctx context.Context, slotID string) (K8sRuntimeData, bool, error) {
	if slotID == "" {
		return K8sRuntimeData{}, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.RLock()
	loader := r.refLoader
	r.mu.RUnlock()
	if loader == nil {
		return K8sRuntimeData{}, false, nil
	}
	ref, ok, err := loader(ctx, slotID)
	if err != nil {
		return K8sRuntimeData{}, false, err
	}
	if !ok || ref == nil || ref.Driver != RuntimeDriverName {
		return K8sRuntimeData{}, false, nil
	}
	data, err := r.EnsureAnchor(ref)
	if err != nil {
		return K8sRuntimeData{}, false, err
	}
	return data, true, nil
}

func (r *Runtime) ensureHostRefLoaded(ctx context.Context, hostSlotID string) error {
	if hostSlotID == "" {
		return nil
	}
	r.mu.RLock()
	_, ok := r.podRefs[hostSlotID]
	r.mu.RUnlock()
	if ok {
		return nil
	}
	if _, _, err := r.loadRef(ctx, hostSlotID); err != nil {
		return fmt.Errorf("load host slot %s ref: %w", hostSlotID, err)
	}
	return nil
}

func randomHexToken(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// RestoreIdentityAnchors re-registers persisted SlotIdentityAnchors into
// driver/kubernetes after a controller restart so Production RuntimePodExecutor
// enforces PodUID/InstanceID/BootGeneration parity seamlessly across restarts.
func (r *Runtime) RestoreIdentityAnchors(slots []composable.PersistedSlot) error {
	var errs []error
	for _, s := range slots {
		if s.RuntimeRef == nil || s.RuntimeRef.Driver != RuntimeDriverName {
			continue
		}
		if _, err := r.EnsureAnchor(s.RuntimeRef); err != nil {
			errs = append(errs, fmt.Errorf("restore anchor for slot %s: %w", s.SlotID, err))
		}
	}
	return errors.Join(errs...)
}

// Allocate activates one capability slot in Kubernetes using non-disruptive
// trust-domain placement (ADR 0066):
//   - view-only web vscode -> stateless external view (0 containers).
//   - dev-rw web capabilities (vscode/jupyter control) -> on-demand backend
//     inside existing dev-rw Pod over private UDS (zero Pod Roll).
//   - coding, browser, desktop, untrusted MCP -> isolated Peer RuntimePod.
func (r *Runtime) Allocate(ctx context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	effectiveMode := req.AccessMode
	if !effectiveMode.IsValid() {
		effectiveMode = req.Spec.DefaultAccessMode
		if !effectiveMode.IsValid() {
			effectiveMode = composable.AccessModeControl
		}
	}

	domain := planner.ClassifyTrustDomain(string(req.Spec.Adapter), string(effectiveMode))

	// Path 1: Stateless read-only external view strictly for web_vscode(view) -> 0 extra containers (M-1).
	if domain == planner.TrustDomainViewOnly && req.Spec.Adapter == composable.AdapterWebVSCode {
		return r.allocateExternalView(ctx, req)
	}

	// Path 2: Non-disruptive co-located dev-rw IDE/Jupyter backend inside an
	// existing Ready dev-rw Pod (zero Pod Roll, zero PTY/kernel interruption).
	if domain == planner.TrustDomainDevRW && req.Spec.Adapter.IsWeb() && r.hostLookup != nil {
		host, found, err := r.hostLookup(ctx, req.TenantID, req.WorkspaceID)
		if err != nil {
			return composable.AllocationResult{}, fmt.Errorf("lookup dev-rw host slot: %w", err)
		}
		if found {
			return r.allocateDevRWProcess(ctx, req, host)
		}
		return composable.AllocationResult{}, fmt.Errorf("%w: no ready dev-rw host slot in workspace %q (attach coding first or opt in to recreate)", ErrWorkspaceRecreateRequired, req.WorkspaceID)
	}

	// Path 3: Isolated Peer RuntimePod (coding, browser, desktop, untrusted MCP).
	return r.allocatePeerPod(ctx, req, effectiveMode, true)
}

func (r *Runtime) allocateExternalView(ctx context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	if r.hostLookup == nil {
		return composable.AllocationResult{}, fmt.Errorf("%w: host lookup not configured for external view", ErrHostSlotUnavailable)
	}
	host, found, err := r.hostLookup(ctx, req.TenantID, req.WorkspaceID)
	if err != nil {
		return composable.AllocationResult{}, err
	}
	if !found || host.RuntimeData.PodUID == "" {
		return composable.AllocationResult{}, fmt.Errorf("%w: no ready dev-rw Pod for read-only view", ErrHostSlotUnavailable)
	}
	if err := r.ensureHostPodAnchor(host.RuntimeData); err != nil {
		return composable.AllocationResult{}, fmt.Errorf("anchor dev-rw host pod for external view: %w", err)
	}
	// Verify peer identity on host Pod before returning Ready view slot.
	if r.executor != nil {
		if _, _, err := r.executor.ClientForSlot(ctx, req.TenantID, req.WorkspaceID, host.SlotID, host.SlotGeneration); err != nil {
			return composable.AllocationResult{}, fmt.Errorf("verify dev-rw host pod for external view: %w", err)
		}
	}
	data := K8sRuntimeData{
		TenantID:         req.TenantID,
		WorkspaceID:      req.WorkspaceID,
		SlotID:           req.SlotID,
		SlotGeneration:   req.SlotGeneration,
		CapabilityID:     req.Spec.ID,
		SpecDigest:       req.Spec.SpecDigest,
		PodUID:           host.RuntimeData.PodUID,
		PodName:          host.RuntimeData.PodName,
		Namespace:        host.RuntimeData.Namespace,
		RuntimeClassName: host.RuntimeData.RuntimeClassName,
		IsolationProfile: host.RuntimeData.IsolationProfile,
		InstanceID:       host.RuntimeData.InstanceID,
		BootGeneration:   host.RuntimeData.BootGeneration,
		AttachmentMode:   AttachmentExternalView,
		HostSlotID:       host.SlotID,
		HostSlotGen:      host.SlotGeneration,
	}
	ref, err := EncodeRuntimeRef(data)
	if err != nil {
		return composable.AllocationResult{}, err
	}
	r.mu.Lock()
	r.virtualRefs[req.SlotID] = data
	r.mu.Unlock()
	return composable.AllocationResult{
		SlotID:       req.SlotID,
		ResourceKind: composable.ResourceKindComposableSlot,
		RuntimeRef:   ref,
	}, nil
}

func (r *Runtime) allocateDevRWProcess(ctx context.Context, req composable.AllocationRequest, host DevRWHostSlot) (composable.AllocationResult, error) {
	if r.executor == nil || r.devRWBackends == nil {
		return composable.AllocationResult{}, fmt.Errorf("%w: dev-rw process backend controller not configured", ErrWorkspaceRecreateRequired)
	}
	if err := r.ensureHostPodAnchor(host.RuntimeData); err != nil {
		return composable.AllocationResult{}, fmt.Errorf("anchor dev-rw host pod before process attach: %w", err)
	}
	cli, _, err := r.executor.ClientForSlot(ctx, req.TenantID, req.WorkspaceID, host.SlotID, host.SlotGeneration)
	if err != nil {
		return composable.AllocationResult{}, fmt.Errorf("verify dev-rw host pod before process attach: %w", err)
	}
	socketPath := fmt.Sprintf("/run/sandbox/cap-%s.sock", req.SlotID)
	if err := r.devRWBackends.StartBackend(ctx, cli, host, req, socketPath); err != nil {
		return composable.AllocationResult{}, fmt.Errorf("start co-located dev-rw backend %q: %w", req.Spec.ID, err)
	}
	data := K8sRuntimeData{
		TenantID:         req.TenantID,
		WorkspaceID:      req.WorkspaceID,
		SlotID:           req.SlotID,
		SlotGeneration:   req.SlotGeneration,
		CapabilityID:     req.Spec.ID,
		SpecDigest:       req.Spec.SpecDigest,
		PodUID:           host.RuntimeData.PodUID,
		PodName:          host.RuntimeData.PodName,
		Namespace:        host.RuntimeData.Namespace,
		RuntimeClassName: host.RuntimeData.RuntimeClassName,
		IsolationProfile: host.RuntimeData.IsolationProfile,
		InstanceID:       host.RuntimeData.InstanceID,
		BootGeneration:   host.RuntimeData.BootGeneration,
		AttachmentMode:   AttachmentDevRWProcess,
		HostSlotID:       host.SlotID,
		HostSlotGen:      host.SlotGeneration,
		ServiceSocket:    socketPath,
	}
	ref, err := EncodeRuntimeRef(data)
	if err != nil {
		_ = r.devRWBackends.StopBackend(context.WithoutCancel(ctx), cli, host.SlotID, req.SlotID, req.SlotGeneration)
		return composable.AllocationResult{}, err
	}
	r.mu.Lock()
	r.virtualRefs[req.SlotID] = data
	r.mu.Unlock()
	return composable.AllocationResult{
		SlotID:       req.SlotID,
		ResourceKind: composable.ResourceKindComposableSlot,
		RuntimeRef:   ref,
	}, nil
}

func (r *Runtime) allocatePeerPod(ctx context.Context, req composable.AllocationRequest, effectiveMode composable.AccessMode, initialReady bool) (composable.AllocationResult, error) {
	instRand, err := randomHexToken(8)
	if err != nil {
		return composable.AllocationResult{}, fmt.Errorf("generate instance_id: %w", err)
	}
	bootRand, err := randomHexToken(8)
	if err != nil {
		return composable.AllocationResult{}, fmt.Errorf("generate boot_generation: %w", err)
	}
	instanceID := "inst-" + instRand
	bootGen := "boot-" + bootRand

	secrets, err := r.secrets.EnsureSlotSecrets(ctx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration, instanceID, bootGen)
	if err != nil {
		return composable.AllocationResult{}, fmt.Errorf("provision slot secrets: %w", err)
	}

	netRef := strings.TrimSpace(req.NetworkPolicyRef)
	if netRef == "" {
		netRef = r.defaultNetRef
	}
	enableBrowser := req.Spec.ID == composable.PresetBrowser || req.Spec.Adapter == composable.AdapterCDP
	browserSeccomp := ""
	if enableBrowser {
		browserSeccomp = r.browserSeccomp
	}
	projectedMountPath, projectedSizeLimitBytes, err := resolveProjectedSizeLimitBytes(req.Spec.Tmpfs, r.effectiveProjectedMountPath())
	if err != nil {
		_ = r.secrets.CleanupSlotSecrets(context.WithoutCancel(ctx), req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration)
		return composable.AllocationResult{}, fmt.Errorf("invalid projected tmpfs config: %w", err)
	}
	plan := k8sdriver.RuntimePodPlan{
		TenantID:                       req.TenantID,
		WorkspaceID:                    req.WorkspaceID,
		SlotID:                         req.SlotID,
		SlotGeneration:                 req.SlotGeneration,
		InstanceID:                     instanceID,
		BootGeneration:                 bootGen,
		CapabilityID:                   req.Spec.ID,
		IsolationProfile:               r.defaultIso,
		NetworkPolicyRef:               netRef,
		Image:                          req.Spec.Image,
		RuntimeBinaryPath:              r.runtimeBinPath,
		SupervisorAuthSecretName:       secrets.SupervisorAuthSecretName,
		BootstrapTokenSecretName:       secrets.BootstrapTokenSecretName,
		SupervisorTLSSecretName:        secrets.SupervisorTLSSecretName,
		SupervisorTLSRequireClientAuth: secrets.SupervisorTLSRequireClientAuth,
		InitialReady:                   initialReady,
		EnableBrowser:                  enableBrowser,
		AccessMode:                     string(effectiveMode),
		WorkerNanoCPUs:                 req.Spec.NanoCPUs,
		WorkerMemoryBytes:              req.Spec.MemoryBytes,
		ProjectedSizeLimitBytes:        projectedSizeLimitBytes,
		ProjectedMountPath:             projectedMountPath,
		BrowserSeccompLocalhost:        browserSeccomp,
		WorkerEnv:                      req.Spec.Clone().Env,
	}

	podSpec, podUID, err := r.driver.CreateRuntimeSlotPod(ctx, plan)
	if err != nil {
		_ = r.secrets.CleanupSlotSecrets(context.WithoutCancel(ctx), req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration)
		return composable.AllocationResult{}, fmt.Errorf("create runtime slot pod: %w", err)
	}
	if strings.TrimSpace(podUID) == "" {
		return composable.AllocationResult{}, errors.New("create runtime slot pod returned empty pod uid; refusing unanchored pod")
	}

	data := K8sRuntimeData{
		TenantID:         req.TenantID,
		WorkspaceID:      req.WorkspaceID,
		SlotID:           req.SlotID,
		SlotGeneration:   req.SlotGeneration,
		CapabilityID:     req.Spec.ID,
		SpecDigest:       req.Spec.SpecDigest,
		PodUID:           podUID,
		PodName:          podSpec.Name,
		Namespace:        podSpec.Namespace,
		RuntimeClassName: podSpec.RuntimeClassName,
		IsolationProfile: string(r.defaultIso),
		InstanceID:       instanceID,
		BootGeneration:   bootGen,
		AttachmentMode:   AttachmentPeerPod,
		Prepared:         !initialReady,
	}
	// Record podRefs immediately so any cleanup failure still leaves the Pod
	// visible to DestroySlot/InspectLiveSlot (ADR 0066 H-4 / H02).
	r.mu.Lock()
	r.podRefs[req.SlotID] = data
	r.mu.Unlock()

	cleanupPodOnFail := func(rootErr error) (composable.AllocationResult, error) {
		compCtx, compCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer compCancel()
		delErr := r.driver.DeleteSlotPodWithUID(compCtx, req.TenantID, req.WorkspaceID, req.SlotID, podUID)
		if errors.Is(delErr, k8sdriver.ErrPodNotFound) {
			delErr = nil
		}
		if delErr == nil {
			secErr := r.secrets.CleanupSlotSecrets(compCtx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration)
			r.mu.Lock()
			delete(r.podRefs, req.SlotID)
			r.mu.Unlock()
			if secErr != nil {
				return composable.AllocationResult{}, errors.Join(rootErr, fmt.Errorf("cleanup slot secrets: %w", secErr))
			}
			return composable.AllocationResult{}, rootErr
		}
		// Pod deletion failed: preserve podRefs & return partial RuntimeRef so
		// Manager's compensation / OutcomeUnknown tracks the surviving Pod!
		partial := composable.AllocationResult{
			SlotID:       req.SlotID,
			ResourceKind: composable.ResourceKindComposableSlot,
		}
		if encodedRef, encErr := EncodeRuntimeRef(data); encErr == nil {
			partial.RuntimeRef = encodedRef
		}
		return partial, errors.Join(rootErr, fmt.Errorf("delete failed runtime slot pod: %w", delErr))
	}

	waitCtx, cancel := context.WithTimeout(ctx, r.readyTimeout)
	defer cancel()

	var waitErr error
	if initialReady {
		_, waitErr = r.driver.WaitSupervisorReady(waitCtx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration, r.pollInterval)
	} else {
		_, waitErr = r.driver.WaitRestoreReady(waitCtx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration, r.pollInterval)
	}
	if waitErr != nil {
		return cleanupPodOnFail(fmt.Errorf("wait runtime slot pod ready: %w", waitErr))
	}

	// Verify peer identity zero-body handshake before publishing SlotReady / SlotPrepared.
	if r.executor != nil {
		var verifyErr error
		if initialReady {
			_, _, verifyErr = r.executor.ClientForSlot(waitCtx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration)
		} else {
			_, _, verifyErr = r.executor.RestoreClientForSlot(waitCtx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration)
		}
		if verifyErr != nil {
			return cleanupPodOnFail(fmt.Errorf("verify runtime slot pod peer identity: %w", verifyErr))
		}
	}

	ref, err := EncodeRuntimeRef(data)
	if err != nil {
		return cleanupPodOnFail(err)
	}
	return composable.AllocationResult{
		SlotID:       req.SlotID,
		ResourceKind: composable.ResourceKindComposableSlot,
		RuntimeRef:   ref,
	}, nil
}

// PrepareWorkspaceSlot pre-warms a workspace-bound SlotPrepared RuntimePod
// in ADR 0063 StateRestoreReady (bound to exact TenantID, WorkspaceID,
// NetworkPolicyRef, and IsolationProfile from birth — zero cross-tenant risk,
// zero CNI label-patch race).
func (r *Runtime) PrepareWorkspaceSlot(ctx context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	effectiveMode := req.AccessMode
	if !effectiveMode.IsValid() {
		effectiveMode = req.Spec.DefaultAccessMode
		if !effectiveMode.IsValid() {
			effectiveMode = composable.AccessModeControl
		}
	}
	return r.allocatePeerPod(ctx, req, effectiveMode, false)
}

// PromotePreparedSlot transitions a workspace-bound SlotPrepared Pod from
// StateRestoreReady to StateReady after configuring its workspace epoch. Any
// failure destroys the Pod atomically by PodUID so a tainted Pod is never reused.
func (r *Runtime) PromotePreparedSlot(
	ctx context.Context,
	ref *composable.RuntimeRef,
	epoch, baseWorkRev, observedUploadsRev int64,
) (*composable.RuntimeRef, error) {
	if r.executor == nil {
		return nil, errors.New("k8sruntime requires RuntimePodExecutor to promote SlotPrepared")
	}
	data, err := r.EnsureAnchor(ref)
	if err != nil {
		return nil, err
	}
	if data.AttachmentMode != AttachmentPeerPod || !data.Prepared || data.PodUID == "" {
		return nil, fmt.Errorf("%w: runtime ref is not a prepared peer pod", ErrInvalidRuntimeRef)
	}

	destroyOnFail := func(rootErr error) (*composable.RuntimeRef, error) {
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		delErr := r.driver.DeleteSlotPodWithUID(cCtx, data.TenantID, data.WorkspaceID, data.SlotID, data.PodUID)
		if errors.Is(delErr, k8sdriver.ErrPodNotFound) {
			delErr = nil
		}
		if delErr == nil {
			secErr := r.secrets.CleanupSlotSecrets(cCtx, data.TenantID, data.WorkspaceID, data.SlotID, data.SlotGeneration)
			r.mu.Lock()
			delete(r.podRefs, data.SlotID)
			r.mu.Unlock()
			if secErr != nil {
				return nil, errors.Join(rootErr, fmt.Errorf("cleanup prepared pod secrets: %w", secErr))
			}
			return nil, rootErr
		}
		return nil, errors.Join(rootErr, fmt.Errorf("delete failed prepared pod: %w", delErr))
	}

	restoreCli, ep, err := r.executor.RestoreClientForSlot(ctx, data.TenantID, data.WorkspaceID, data.SlotID, data.SlotGeneration)
	if err != nil {
		return destroyOnFail(fmt.Errorf("connect prepared pod restore client: %w", err))
	}
	if ep.PodUID != data.PodUID {
		return destroyOnFail(fmt.Errorf("%w: prepared pod uid drifted (%q != %q)", k8sdriver.ErrPodUIDMismatch, ep.PodUID, data.PodUID))
	}
	if _, err := restoreCli.ConfigureEpoch(ctx, data.WorkspaceID, epoch, baseWorkRev, observedUploadsRev, true); err != nil {
		return destroyOnFail(fmt.Errorf("configure prepared pod workspace epoch: %w", err))
	}
	if err := restoreCli.SetStateReady(ctx); err != nil {
		return destroyOnFail(fmt.Errorf("promote prepared pod to ready: %w", err))
	}
	waitCtx, cancel := context.WithTimeout(ctx, r.readyTimeout)
	defer cancel()
	if _, err := r.driver.WaitSupervisorReady(waitCtx, data.TenantID, data.WorkspaceID, data.SlotID, data.SlotGeneration, r.pollInterval); err != nil {
		return destroyOnFail(fmt.Errorf("wait promoted pod ready: %w", err))
	}

	data.Prepared = false
	nextRef, err := EncodeRuntimeRef(data)
	if err != nil {
		return destroyOnFail(err)
	}
	r.mu.Lock()
	r.podRefs[data.SlotID] = data
	r.mu.Unlock()
	return nextRef, nil
}

// DestroySlot tears down a slot according to its persisted AttachmentMode:
//   - external_view: clears metadata only (0 Pods touched).
//   - dev_rw_process: stops ONLY the co-located backend process inside the host
//     Pod without killing or rolling the host Pod!
//   - peer_pod: atomically deletes the Pod using DeleteSlotPodWithUID
//     (metav1.Preconditions{UID}) and cleans up per-slot secrets ONLY after the
//     Pod is confirmed deleted or absent (ADR 0066 C-3 / H03).
func (r *Runtime) DestroySlot(ctx context.Context, slotID string, req composable.DestroySlotRequest) error {
	var (
		data    K8sRuntimeData
		hasData bool
	)
	if req.RuntimeRef != nil {
		decoded, err := r.EnsureAnchor(req.RuntimeRef)
		if err != nil {
			return err
		}
		data = decoded
		hasData = true
	} else {
		r.mu.RLock()
		if v, ok := r.virtualRefs[slotID]; ok {
			data = v
			hasData = true
		} else if p, ok := r.podRefs[slotID]; ok {
			data = p
			hasData = true
		}
		r.mu.RUnlock()
		if !hasData {
			loaded, ok, err := r.loadRef(ctx, slotID)
			if err != nil {
				return err
			}
			if ok {
				data = loaded
				hasData = true
			}
		}
	}
	if !hasData {
		return nil
	}

	switch data.AttachmentMode {
	case AttachmentExternalView:
		r.mu.Lock()
		delete(r.virtualRefs, slotID)
		r.mu.Unlock()
		return nil

	case AttachmentDevRWProcess:
		if r.executor == nil || r.devRWBackends == nil || data.HostSlotID == "" {
			return errors.New("k8sruntime cannot stop dev-rw backend: executor, backend controller, or host_slot_id unavailable")
		}
		if err := r.ensureHostRefLoaded(ctx, data.HostSlotID); err != nil {
			return err
		}
		cli, _, err := r.executor.ClientForSlot(ctx, data.TenantID, data.WorkspaceID, data.HostSlotID, data.HostSlotGen)
		if err != nil {
			if errors.Is(err, k8sdriver.ErrPodNotFound) || errors.Is(err, k8sdriver.ErrPodTerminal) {
				r.mu.Lock()
				delete(r.virtualRefs, slotID)
				r.mu.Unlock()
				return nil
			}
			return fmt.Errorf("connect dev-rw host pod %s to stop backend %s: %w", data.HostSlotID, slotID, err)
		}
		if stopErr := r.devRWBackends.StopBackend(ctx, cli, data.HostSlotID, slotID, data.SlotGeneration); stopErr != nil {
			return fmt.Errorf("stop co-located dev-rw backend %s: %w", slotID, stopErr)
		}
		r.mu.Lock()
		delete(r.virtualRefs, slotID)
		r.mu.Unlock()
		return nil

	default: // AttachmentPeerPod
		delErr := r.driver.DeleteSlotPodWithUID(ctx, data.TenantID, data.WorkspaceID, slotID, data.PodUID)
		if errors.Is(delErr, k8sdriver.ErrPodNotFound) {
			delErr = nil
		}
		if delErr != nil {
			// Do NOT delete secrets or podRefs while the Pod may still be alive!
			return delErr
		}
		secErr := r.secrets.CleanupSlotSecrets(context.WithoutCancel(ctx), data.TenantID, data.WorkspaceID, slotID, data.SlotGeneration)
		r.mu.Lock()
		delete(r.podRefs, slotID)
		r.mu.Unlock()
		return secErr
	}
}

// ListLiveSlots returns observed running/present slots from Kubernetes cluster
// inventory, failing closed whenever inventory observation is degraded.
func (r *Runtime) ListLiveSlots(ctx context.Context) ([]composable.RuntimeSlotInfo, error) {
	inv, err := r.driver.ObserveClusterInventory(ctx)
	if err != nil {
		return nil, err
	}
	if inv.Degraded {
		return nil, errors.New("kubernetes cluster inventory is degraded; refusing incomplete reconciliation")
	}
	out := make([]composable.RuntimeSlotInfo, 0, len(inv.Pods))
	for _, p := range inv.Pods {
		slotID := p.Labels[k8sdriver.LabelSlotID]
		if slotID == "" {
			continue
		}
		gen, _ := strconv.ParseUint(p.Labels[k8sdriver.LabelSlotGeneration], 10, 64)
		r.mu.RLock()
		known, ok := r.podRefs[slotID]
		r.mu.RUnlock()
		if !ok {
			loaded, found, lErr := r.loadRef(ctx, slotID)
			if lErr != nil {
				return nil, fmt.Errorf("load runtime ref for slot %s: %w", slotID, lErr)
			}
			if found {
				known = loaded
			}
		}
		wsKeyHash := ""
		if known.WorkspaceID != "" {
			wsKeyHash = composable.WorkspaceKeyHash(known.TenantID, known.WorkspaceID)
		}
		out = append(out, composable.RuntimeSlotInfo{
			SlotID:           slotID,
			ResourceKind:     composable.ResourceKindComposableSlot,
			Present:          true,
			Running:          p.Phase == "Running",
			SlotGeneration:   gen,
			CapabilityID:     p.Labels[k8sdriver.LabelCapabilityID],
			SpecDigest:       known.SpecDigest,
			WorkspaceKeyHash: wsKeyHash,
		})
	}
	return out, nil
}

func isDefinitivePodHealthMismatch(err error) bool {
	return errors.Is(err, k8sdriver.ErrPodTerminal) ||
		errors.Is(err, k8sdriver.ErrContainerRestarted) ||
		errors.Is(err, k8sdriver.ErrPodUIDMismatch) ||
		errors.Is(err, k8sdriver.ErrOwnershipMismatch) ||
		errors.Is(err, k8sdriver.ErrIsolationMismatch) ||
		errors.Is(err, k8sdriver.ErrPodNotRunning)
}

// InspectLiveSlot inspects one slot by reconciling its attachment mode against
// the live Kubernetes Pod UID and Running state. Transient Kubernetes API /
// network / auth errors are returned as non-nil errors so Manager marks
// SlotOutcomeUnknown rather than destroying healthy Pods (ADR 0066 C-2).
func (r *Runtime) InspectLiveSlot(ctx context.Context, slotID string) (composable.RuntimeSlotInfo, error) {
	r.mu.RLock()
	vData, isVirtual := r.virtualRefs[slotID]
	pData, isPod := r.podRefs[slotID]
	r.mu.RUnlock()

	if !isVirtual && !isPod {
		loaded, ok, err := r.loadRef(ctx, slotID)
		if err != nil {
			return composable.RuntimeSlotInfo{}, err
		}
		if !ok {
			return composable.RuntimeSlotInfo{SlotID: slotID, Present: false}, nil
		}
		if loaded.AttachmentMode == AttachmentPeerPod {
			pData = loaded
			isPod = true
		} else {
			vData = loaded
			isVirtual = true
		}
	}

	target := pData
	if isVirtual {
		target = vData
	}

	targetSlotID := target.SlotID
	targetSlotGen := target.SlotGeneration
	if isVirtual && target.HostSlotID != "" {
		targetSlotID = target.HostSlotID
		targetSlotGen = target.HostSlotGen
		if err := r.ensureHostRefLoaded(ctx, target.HostSlotID); err != nil {
			return composable.RuntimeSlotInfo{}, err
		}
	}

	wsKeyHash := composable.WorkspaceKeyHash(target.TenantID, target.WorkspaceID)
	ep, err := r.driver.ResolveSupervisorEndpoint(ctx, target.TenantID, target.WorkspaceID, targetSlotID, targetSlotGen)
	if err != nil {
		if errors.Is(err, k8sdriver.ErrPodNotFound) {
			return composable.RuntimeSlotInfo{SlotID: slotID, Present: false}, nil
		}
		if isDefinitivePodHealthMismatch(err) {
			return composable.RuntimeSlotInfo{
				SlotID:           slotID,
				ResourceKind:     composable.ResourceKindComposableSlot,
				Present:          true,
				Running:          false,
				WorkspaceKeyHash: wsKeyHash,
				SlotGeneration:   target.SlotGeneration,
				CapabilityID:     target.CapabilityID,
				SpecDigest:       target.SpecDigest,
			}, nil
		}
		return composable.RuntimeSlotInfo{}, fmt.Errorf("inspect kubernetes slot %s: %w", slotID, err)
	}
	uidOK := target.PodUID == "" || ep.PodUID == target.PodUID
	return composable.RuntimeSlotInfo{
		SlotID:           slotID,
		ResourceKind:     composable.ResourceKindComposableSlot,
		Present:          uidOK,
		Running:          uidOK,
		WorkspaceKeyHash: wsKeyHash,
		SlotGeneration:   target.SlotGeneration,
		CapabilityID:     target.CapabilityID,
		SpecDigest:       target.SpecDigest,
	}, nil
}

// InstallExtension implements composable.ExtensionRuntime by pushing a Tier-2
// content-addressed read-only extension bundle to the slot's supervisor over
// Pod-UID-pinned mutual Ed25519 RPC without restarting the Pod.
func (r *Runtime) InstallExtension(ctx context.Context, _ string, ref *composable.RuntimeRef, spec composable.ExtensionBundleSpec) (string, error) {
	if r.executor == nil {
		return "", errors.New("k8sruntime requires RuntimePodExecutor for extension installation")
	}
	data, err := r.EnsureAnchor(ref)
	if err != nil {
		return "", err
	}
	targetSlotID := data.SlotID
	targetSlotGen := data.SlotGeneration
	if data.HostSlotID != "" {
		targetSlotID = data.HostSlotID
		targetSlotGen = data.HostSlotGen
		if err := r.ensureHostRefLoaded(ctx, data.HostSlotID); err != nil {
			return "", err
		}
	}
	cli, _, err := r.executor.ClientForSlot(ctx, data.TenantID, data.WorkspaceID, targetSlotID, targetSlotGen)
	if err != nil {
		return "", err
	}
	files := make([]podext.BundleFile, 0, len(spec.Files))
	for _, f := range spec.Files {
		files = append(files, podext.BundleFile{
			Path:       f.Path,
			Executable: f.Executable,
			SHA256:     f.SHA256,
			Content:    f.Content,
		})
	}
	info, err := cli.InstallExtension(ctx, podext.InstallRequest{
		Name:        spec.Name,
		Version:     spec.Version,
		Description: spec.Description,
		Provenance:  spec.Provenance,
		Entrypoints: spec.Entrypoints,
		Env:         spec.Env,
		Files:       files,
	})
	if err != nil {
		return "", err
	}
	return info.BundleSHA256, nil
}

// RemoveExtension implements composable.ExtensionRuntime by removing an
// installed Tier-2 extension bundle via the slot's supervisor.
func (r *Runtime) RemoveExtension(ctx context.Context, _ string, ref *composable.RuntimeRef, name string) error {
	if r.executor == nil {
		return errors.New("k8sruntime requires RuntimePodExecutor for extension removal")
	}
	data, err := r.EnsureAnchor(ref)
	if err != nil {
		return err
	}
	targetSlotID := data.SlotID
	targetSlotGen := data.SlotGeneration
	if data.HostSlotID != "" {
		targetSlotID = data.HostSlotID
		targetSlotGen = data.HostSlotGen
		if err := r.ensureHostRefLoaded(ctx, data.HostSlotID); err != nil {
			return err
		}
	}
	cli, _, err := r.executor.ClientForSlot(ctx, data.TenantID, data.WorkspaceID, targetSlotID, targetSlotGen)
	if err != nil {
		return err
	}
	return cli.RemoveExtension(ctx, name)
}

func resolveProjectedSizeLimitBytes(tmpfs map[string]string, configuredMountPath string) (mountPath string, sizeBytes int64, err error) {
	if len(tmpfs) == 0 {
		return "", 0, nil
	}
	preferred := instance.EffectiveProjectedMountPath(configuredMountPath)
	raw, ok := tmpfs[preferred]
	if ok {
		mountPath = preferred
	} else {
		var matches []string
		for k := range tmpfs {
			if strings.TrimSpace(k) == "" {
				continue
			}
			if norm, vErr := instance.ValidateProjectedMountPath(k); vErr == nil && norm == k {
				matches = append(matches, k)
			}
		}
		if len(matches) == 0 {
			return "", 0, nil
		}
		slices.Sort(matches)
		if len(matches) > 1 {
			return "", 0, fmt.Errorf("multiple projected tmpfs mounts configured: %s", strings.Join(matches, ", "))
		}
		mountPath = matches[0]
		raw = tmpfs[mountPath]
	}
	sizeBytes = k8sdriver.DefaultProjectedSizeLimitBytes
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if !strings.HasPrefix(tok, "size=") {
			continue
		}
		parsed, err := parseProjectedTmpfsSize(strings.TrimSpace(strings.TrimPrefix(tok, "size=")))
		if err != nil {
			return "", 0, err
		}
		sizeBytes = parsed
	}
	if sizeBytes < k8sdriver.MinProjectedSizeLimitBytes || sizeBytes > k8sdriver.MaxProjectedSizeLimitBytes {
		return "", 0, fmt.Errorf("projected tmpfs size %d must be between %d and %d bytes",
			sizeBytes, k8sdriver.MinProjectedSizeLimitBytes, k8sdriver.MaxProjectedSizeLimitBytes)
	}
	return mountPath, sizeBytes, nil
}

func parseProjectedTmpfsSize(raw string) (int64, error) {
	if raw == "" {
		return 0, errors.New("empty projected tmpfs size")
	}
	lower := strings.ToLower(raw)
	mult := int64(1)
	numStr := lower
	switch {
	case strings.HasSuffix(lower, "ki"):
		mult = 1 << 10
		numStr = strings.TrimSuffix(lower, "ki")
	case strings.HasSuffix(lower, "k"):
		mult = 1 << 10
		numStr = strings.TrimSuffix(lower, "k")
	case strings.HasSuffix(lower, "mi"):
		mult = 1 << 20
		numStr = strings.TrimSuffix(lower, "mi")
	case strings.HasSuffix(lower, "m"):
		mult = 1 << 20
		numStr = strings.TrimSuffix(lower, "m")
	case strings.HasSuffix(lower, "gi"):
		mult = 1 << 30
		numStr = strings.TrimSuffix(lower, "gi")
	case strings.HasSuffix(lower, "g"):
		mult = 1 << 30
		numStr = strings.TrimSuffix(lower, "g")
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 || n > (1<<40)/mult {
		return 0, fmt.Errorf("invalid projected tmpfs size %q", raw)
	}
	return n * mult, nil
}

var (
	_ composable.SlotRuntime      = (*Runtime)(nil)
	_ composable.ExtensionRuntime = (*Runtime)(nil)
)

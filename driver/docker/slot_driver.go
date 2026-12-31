package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/mount"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/instance"
)

// SocketContainerTargetDir is the fixed container mount target for per-slot
// host-controlled Unix Domain Socket directories.
const (
	SocketContainerTargetDir        = "/run/sandbox-cap"
	SlotShimContainerTargetPath     = "/run/sandbox-shim"
	EgressSocketContainerTargetDir  = "/run/sandbox-egress"
	EgressBridgeContainerTargetPath = "/run/sandbox-egress-bridge"
)

// SlotCreatePlan is a compiled, server-validated execution plan for one
// Composable capability slot container. It never exposes arbitrary Docker
// HostConfig fields to callers.
type SlotCreatePlan struct {
	SlotID                 string
	WorkspaceKeyHash       string
	SessionID              string
	SlotGeneration         uint64
	CapabilityID           string
	SpecDigest             string
	Image                  string
	Command                []string
	Env                    []string
	WorkingDirectory       string
	User                   string
	MemoryBytes            int64
	NanoCPUs               int64
	PidsLimit              int64
	Tmpfs                  map[string]string
	WorkspaceMount         *instance.WorkspaceMountPlan
	SocketHostDir          string
	SlotShimHostPath       string
	EgressSocketHostDir    string
	EgressBridgeHostPath   string
	EgressBridgePort       int
	RestrictedNetworkName  string
	RestrictedNetworkDNS   string
	RestrictedNetworkIP    string
	SeccompProfile         string
	OCIRuntime             string // optional per-slot isolation override (e.g. runsc, kata-clh)
	DiskQuotaBytes         int64  // optional container writable-layer quota via Docker StorageOpt size (requires verified engine quota support)
	WorkspaceQuotaEnforced bool   // caller attestation that writable /mnt/user-data volume/bind has an independent filesystem/project/driver quota
}

// SlotObservation captures the runtime status, PID, ownership labels, and
// workspace mount evidence of a Composable slot container.
type SlotObservation struct {
	SlotID            string
	Present           bool
	Running           bool
	Status            string
	ContainerPID      int
	ExitCode          int
	OOMKilled         bool
	Labels            map[string]string
	WorkspaceEvidence instance.WorkspaceMountEvidence
}

// ManagedSlotResource represents one discovered Composable or WarmIdle container.
type ManagedSlotResource struct {
	SlotID           string
	ResourceKind     string
	Running          bool
	WorkspaceKeyHash string
	SessionID        string
	SlotGeneration   uint64
	CapabilityID     string
	SpecDigest       string
	CreatedAt        time.Time
	Labels           map[string]string
}

func (p SlotCreatePlan) validate() error {
	if err := instance.ValidateID(p.SlotID); err != nil {
		return fmt.Errorf("invalid slot_id: %w", err)
	}
	if p.CapabilityID == "" || p.SpecDigest == "" || p.SlotGeneration == 0 {
		return errors.New("capability_id, spec_digest, and positive slot_generation are required")
	}
	if p.Image == "" || len(p.Command) == 0 {
		return errors.New("image and command are required")
	}
	if p.User == "" {
		return errors.New("non-root numeric user is required")
	}
	if p.MemoryBytes <= 0 || p.NanoCPUs <= 0 || p.PidsLimit <= 0 {
		return errors.New("positive memory, CPU, and PID limits are required")
	}
	if p.OCIRuntime != "" && !isAllowedOCIRuntime(p.OCIRuntime) {
		return fmt.Errorf("invalid slot oci_runtime %q", p.OCIRuntime)
	}
	if p.DiskQuotaBytes < 0 || p.DiskQuotaBytes > (512<<30) {
		return fmt.Errorf("disk_quota_bytes %d out of bounds (0..512GiB)", p.DiskQuotaBytes)
	}
	if p.WorkspaceMount != nil {
		if p.WorkspaceMount.Target != instance.WorkspaceTargetPath || p.WorkspaceMount.Source == "" {
			return errors.New("invalid workspace mount plan")
		}
		if p.WorkspaceMount.Kind != instance.WorkspaceMountVolume && p.WorkspaceMount.Kind != instance.WorkspaceMountBind {
			return fmt.Errorf("unsupported workspace mount kind %q", p.WorkspaceMount.Kind)
		}
		for k := range p.WorkspaceMount.Labels {
			if !strings.HasPrefix(k, workspaceLabelPrefix) {
				return fmt.Errorf("workspace mount label %q outside reserved prefix", k)
			}
		}
	}
	if p.SocketHostDir != "" {
		if !filepath.IsAbs(p.SocketHostDir) || filepath.Clean(p.SocketHostDir) != p.SocketHostDir || p.SocketHostDir == "/" {
			return errors.New("socket_host_dir must be a clean non-root absolute path")
		}
	}
	if p.SlotShimHostPath != "" {
		if !filepath.IsAbs(p.SlotShimHostPath) || filepath.Clean(p.SlotShimHostPath) != p.SlotShimHostPath || p.SlotShimHostPath == "/" {
			return errors.New("slot_shim_host_path must be a clean non-root absolute path")
		}
	}
	if p.EgressSocketHostDir != "" {
		if !filepath.IsAbs(p.EgressSocketHostDir) || filepath.Clean(p.EgressSocketHostDir) != p.EgressSocketHostDir || p.EgressSocketHostDir == "/" {
			return errors.New("egress_socket_host_dir must be a clean non-root absolute path")
		}
	}
	if p.EgressBridgeHostPath != "" {
		if p.EgressSocketHostDir == "" {
			return errors.New("egress_bridge_host_path requires egress_socket_host_dir")
		}
		if !filepath.IsAbs(p.EgressBridgeHostPath) || filepath.Clean(p.EgressBridgeHostPath) != p.EgressBridgeHostPath || p.EgressBridgeHostPath == "/" {
			return errors.New("egress_bridge_host_path must be a clean non-root absolute path")
		}
		if p.EgressBridgePort < 1024 || p.EgressBridgePort > 65535 {
			return errors.New("egress_bridge_port must be between 1024 and 65535")
		}
	}
	if p.RestrictedNetworkName != "" {
		if !strings.HasPrefix(p.RestrictedNetworkName, EgressGatewayNetworkPrefix) {
			return fmt.Errorf("restricted_network_name %q must use managed prefix %q", p.RestrictedNetworkName, EgressGatewayNetworkPrefix)
		}
		if p.EgressSocketHostDir != "" || p.EgressBridgeHostPath != "" {
			return errors.New("restricted_network_name cannot be combined with UDS egress mounts")
		}
		dnsAddr, err := netip.ParseAddr(strings.TrimSpace(p.RestrictedNetworkDNS))
		if err != nil || !dnsAddr.Is4() || !dnsAddr.IsPrivate() {
			return errors.New("restricted_network_dns must be a private IPv4 address")
		}
		if p.RestrictedNetworkIP != "" {
			ipAddr, err := netip.ParseAddr(strings.TrimSpace(p.RestrictedNetworkIP))
			if err != nil || !ipAddr.Is4() || !ipAddr.IsPrivate() {
				return errors.New("restricted_network_ip must be a private IPv4 address")
			}
		}
	} else if p.RestrictedNetworkDNS != "" || p.RestrictedNetworkIP != "" {
		return errors.New("restricted_network_dns and restricted_network_ip require restricted_network_name")
	}
	if len(p.Env) > capabilities.MaxEnvEntries+8 {
		return errors.New("env entry count exceeds limit")
	}
	expectedBridgeProxyURL := ""
	if p.EgressBridgeHostPath != "" {
		expectedBridgeProxyURL = fmt.Sprintf("http://127.0.0.1:%d", p.EgressBridgePort)
	}
	for _, entry := range p.Env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return fmt.Errorf("invalid env entry %q", entry)
		}
		if k == "SANDBOX_ACCESS_MODE" {
			if v != "view" && v != "control" {
				return fmt.Errorf("invalid SANDBOX_ACCESS_MODE value %q", v)
			}
			continue
		}
		if k == "SANDBOX_EGRESS_SOCKET" {
			if v != EgressSocketContainerTargetDir+"/egress.sock" {
				return fmt.Errorf("invalid SANDBOX_EGRESS_SOCKET value %q", v)
			}
			continue
		}
		if expectedBridgeProxyURL != "" {
			switch k {
			case "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy":
				if v != expectedBridgeProxyURL {
					return fmt.Errorf("invalid %s value %q", k, v)
				}
				continue
			case "NO_PROXY", "no_proxy":
				if v != "localhost,127.0.0.1,::1" {
					return fmt.Errorf("invalid %s value %q", k, v)
				}
				continue
			}
		}
		if err := capabilities.ValidateEnvEntry(k, v); err != nil {
			return err
		}
	}
	return nil
}

// InspectPlatformInfo queries Docker Engine OS and security options for
// startup platform boundary checks (P0-04).
func (d *Driver) InspectPlatformInfo(ctx context.Context) (PlatformInfo, error) {
	querier, ok := d.engine.(platformInfoEngine)
	if !ok {
		return PlatformInfo{}, errors.New("docker engine does not support platform info inspection")
	}
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	return querier.info(opCtx)
}

// CreateComposableSlot prepares the capability image (respecting pull policy),
// creates an isolated read-only/cap-drop-ALL/network-none container with
// private composable-slot ownership labels, and starts it.
func (d *Driver) CreateComposableSlot(ctx context.Context, plan SlotCreatePlan) error {
	if err := plan.validate(); err != nil {
		return fmt.Errorf("%w: %v", instance.ErrInvalidSpec, err)
	}

	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(d.options.PullTimeoutSeconds)*time.Second)
	err := d.engine.ensureImage(pullCtx, plan.Image, d.options.PullPolicy)
	pullCancel()
	if err != nil {
		return fmt.Errorf("prepare capability image %q: %w", plan.Image, err)
	}

	labels := map[string]string{
		managedLabel:                "true",
		resourceKindLabel:           ResourceKindComposableSlot,
		namespaceLabel:              d.options.Namespace,
		controllerLabel:             d.options.ControllerID,
		LabelComposableSlotID:       plan.SlotID,
		LabelComposableSlotGen:      strconv.FormatUint(plan.SlotGeneration, 10),
		LabelComposableCapabilityID: plan.CapabilityID,
		LabelComposableSpecDigest:   plan.SpecDigest,
	}
	if plan.WorkspaceKeyHash != "" {
		labels[LabelComposableWorkspaceHash] = plan.WorkspaceKeyHash
	}
	if plan.SessionID != "" {
		labels[LabelComposableSessionID] = plan.SessionID
	}
	var mountCopy *instance.WorkspaceMountPlan
	if plan.WorkspaceMount != nil {
		cp := *plan.WorkspaceMount
		mountCopy = &cp
		for k, v := range plan.WorkspaceMount.Labels {
			if strings.HasPrefix(k, workspaceLabelPrefix) {
				labels[k] = v
			}
		}
	}

	var extraMounts []mount.Mount
	if plan.SocketHostDir != "" {
		extraMounts = append(extraMounts, mount.Mount{
			Type:        mount.TypeBind,
			Source:      plan.SocketHostDir,
			Target:      SocketContainerTargetDir,
			BindOptions: &mount.BindOptions{Propagation: mount.PropagationRPrivate},
		})
	}
	if plan.SlotShimHostPath != "" {
		extraMounts = append(extraMounts, mount.Mount{
			Type:        mount.TypeBind,
			Source:      plan.SlotShimHostPath,
			Target:      SlotShimContainerTargetPath,
			ReadOnly:    true,
			BindOptions: &mount.BindOptions{Propagation: mount.PropagationRPrivate},
		})
	}
	if plan.EgressSocketHostDir != "" {
		extraMounts = append(extraMounts, mount.Mount{
			Type:        mount.TypeBind,
			Source:      plan.EgressSocketHostDir,
			Target:      EgressSocketContainerTargetDir,
			BindOptions: &mount.BindOptions{Propagation: mount.PropagationRPrivate},
		})
	}
	if d.options.ExecBrokerBinary != "" {
		extraMounts = append(extraMounts, mount.Mount{
			Type:        mount.TypeBind,
			Source:      d.options.ExecBrokerBinary,
			Target:      ExecBrokerContainerTargetPath,
			ReadOnly:    true,
			BindOptions: &mount.BindOptions{Propagation: mount.PropagationRPrivate},
		})
	}

	var entrypoint []string
	var command []string
	if plan.EgressBridgeHostPath != "" {
		extraMounts = append(extraMounts, mount.Mount{
			Type:        mount.TypeBind,
			Source:      plan.EgressBridgeHostPath,
			Target:      EgressBridgeContainerTargetPath,
			ReadOnly:    true,
			BindOptions: &mount.BindOptions{Propagation: mount.PropagationRPrivate},
		})
		entrypoint = []string{
			EgressBridgeContainerTargetPath,
			"--listen", fmt.Sprintf("127.0.0.1:%d", plan.EgressBridgePort),
			"--socket", EgressSocketContainerTargetDir + "/egress.sock",
			"--exec", "--",
		}
		command = append([]string(nil), plan.Command...)
	} else {
		// Override image ENTRYPOINT directly with plan.Command and leave Cmd empty
		// so images that define ENTRYPOINT and reject extra CLI args (such as the
		// locked browser-runtime and desktop-runtime images) do not receive their
		// own binary path as $1.
		entrypoint = append([]string(nil), plan.Command...)
	}

	tmpfsInput := plan.Tmpfs
	if len(tmpfsInput) == 0 {
		tmpfsInput = map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"}
	}
	if plan.SlotShimHostPath != "" && plan.SocketHostDir == "" {
		// Cross-kernel docker_exec_mux mode (ADR 0066): keep ReadonlyRootfs=true
		// and unmodified Web IDE images (vscode/jupyter) working without host
		// UDS bind mounts by provisioning a private workload-owned tmpfs at
		// /run/sandbox-cap before applyWorkloadTmpfsOwnership stamps uid/gid,
		// while always preserving writable /tmp!
		cloned := make(map[string]string, len(tmpfsInput)+1)
		for k, v := range tmpfsInput {
			cloned[k] = v
		}
		if _, exists := cloned[SocketContainerTargetDir]; !exists {
			cloned[SocketContainerTargetDir] = "rw,noexec,nosuid,nodev,size=4m,mode=0700"
		}
		tmpfsInput = cloned
	}
	tmpfsCopy := applyWorkloadTmpfsOwnership(tmpfsInput, plan.User)

	initProc := true
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	if mountCopy != nil && mountCopy.Kind == instance.WorkspaceMountVolume {
		if prep, ok := d.engine.(workspaceVolumePreparer); ok {
			if err := prep.prepareWorkspaceVolumeOwnership(opCtx, plan.Image, mountCopy.Source, mountCopy.Target, plan.User, d.options.Namespace, d.options.ControllerID); err != nil {
				return fmt.Errorf("prepare workspace volume ownership: %w", err)
			}
		}
	}
	effectiveRuntime := d.options.OCIRuntime
	var cachedPlatformInfo *PlatformInfo
	queryPlatformInfo := func() (PlatformInfo, error) {
		if cachedPlatformInfo != nil {
			return *cachedPlatformInfo, nil
		}
		querier, ok := d.engine.(platformInfoEngine)
		if !ok {
			return PlatformInfo{}, errors.New("docker engine does not support platform capability inspection")
		}
		pInfo, infoErr := querier.info(opCtx)
		if infoErr != nil {
			return PlatformInfo{}, infoErr
		}
		cachedPlatformInfo = &pInfo
		return pInfo, nil
	}
	if plan.OCIRuntime != "" {
		// Fail closed: never allow per-slot OCI runtime overrides when Docker
		// Engine runtime registration cannot be verified.
		pInfo, infoErr := queryPlatformInfo()
		if infoErr != nil {
			return fmt.Errorf("verify slot oci_runtime %q: %w", plan.OCIRuntime, infoErr)
		}
		if !slices.Contains(pInfo.Runtimes, plan.OCIRuntime) {
			return fmt.Errorf("slot oci_runtime %q is not registered on Docker Engine (available: %v)", plan.OCIRuntime, pInfo.Runtimes)
		}
		effectiveRuntime = plan.OCIRuntime
	}
	var storageOpt map[string]string
	if plan.DiskQuotaBytes > 0 {
		// Docker HostConfig.StorageOpt["size"] ONLY bounds the container's
		// writable layer; it does NOT bound separate /mnt/user-data volumes or
		// bind mounts. Fail closed unless the caller attests independent
		// volume/project quota enforcement for writable workspace mounts.
		if mountCopy != nil && !mountCopy.ReadOnly && !plan.WorkspaceQuotaEnforced {
			return errors.New("disk_quota_bytes requires independent workspace volume/project quota enforcement for writable /mnt/user-data mounts")
		}
		pInfo, infoErr := queryPlatformInfo()
		if infoErr != nil {
			return fmt.Errorf("verify storage-opt quota support: %w", infoErr)
		}
		if !pInfo.StorageOptSizeSupported {
			return fmt.Errorf("docker storage driver %q does not advertise verified storage-opt size quota support (fail-closed)", pInfo.StorageDriver)
		}
		storageOpt = map[string]string{
			"size": formatDockerStorageOptSize(plan.DiskQuotaBytes),
		}
	}
	_, err = d.engine.create(opCtx, createRequest{
		name:                  containerName(plan.SlotID),
		runtime:               effectiveRuntime,
		image:                 plan.Image,
		entrypoint:            entrypoint,
		command:               command,
		env:                   append([]string(nil), plan.Env...),
		workingDir:            plan.WorkingDirectory,
		memoryBytes:           plan.MemoryBytes,
		nanoCPUs:              plan.NanoCPUs,
		pidsLimit:             plan.PidsLimit,
		stopTimeout:           d.options.StopTimeoutSeconds,
		init:                  &initProc,
		user:                  plan.User,
		readonly:              true,
		tmpfs:                 tmpfsCopy,
		storageOpt:            storageOpt,
		workspaceMount:        mountCopy,
		extraMounts:           extraMounts,
		restrictedNetworkName: plan.RestrictedNetworkName,
		restrictedNetworkDNS:  plan.RestrictedNetworkDNS,
		restrictedNetworkIP:   plan.RestrictedNetworkIP,
		seccompProfile:        plan.SeccompProfile,
		labels:                labels,
	})
	if err != nil {
		return fmt.Errorf("create composable slot container: %w", err)
	}

	if err := d.startResourceByKind(ctx, plan.SlotID, ResourceKindComposableSlot); err != nil {
		_ = d.removeResourceByKind(context.WithoutCancel(ctx), plan.SlotID, ResourceKindComposableSlot)
		return fmt.Errorf("start composable slot container: %w", err)
	}
	return nil
}

// InspectComposableSlot inspects a composable-slot container verifying exact
// controller, namespace, resource-kind, and slot-id ownership.
func (d *Driver) InspectComposableSlot(ctx context.Context, slotID string) (SlotObservation, error) {
	return d.InspectSlotByKind(ctx, slotID, ResourceKindComposableSlot)
}

// InspectSlotByKind inspects either a composable-slot or warm-idle container
// verifying controller, namespace, resource-kind, and slot-id ownership (P0-7).
func (d *Driver) InspectSlotByKind(ctx context.Context, slotID, resourceKind string) (SlotObservation, error) {
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return SlotObservation{}, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectResourceByKind(operationCtx, slotID, resourceKind)
	if errors.Is(err, instance.ErrNotFound) && !errors.Is(err, instance.ErrOwnershipMismatch) {
		return SlotObservation{SlotID: slotID, Present: false}, nil
	}
	if err != nil {
		return SlotObservation{}, err
	}

	labelsCopy := make(map[string]string, len(info.labels))
	for k, v := range info.labels {
		labelsCopy[k] = v
	}

	evidence := instance.WorkspaceMountEvidence{
		Labels: make(map[string]string),
	}
	for k, v := range info.labels {
		if strings.HasPrefix(k, workspaceLabelPrefix) {
			evidence.Labels[k] = v
		}
	}
	workspacePrefix := instance.WorkspaceTargetPath + "/"
	for _, m := range info.mounts {
		if m.destination == instance.WorkspaceTargetPath {
			if !evidence.Present {
				evidence.Present = true
				evidence.Kind = m.kind
				evidence.Source = m.source
				evidence.Target = m.destination
				evidence.ReadWrite = m.rw
			} else {
				evidence.ExtraWorkspaceMounts++
			}
		} else if strings.HasPrefix(m.destination, workspacePrefix) {
			evidence.ExtraWorkspaceMounts++
		}
	}

	return SlotObservation{
		SlotID:            slotID,
		Present:           true,
		Running:           info.running && info.status == "running",
		Status:            info.status,
		ContainerPID:      info.pid,
		ExitCode:          info.exitCode,
		OOMKilled:         info.oomKilled,
		Labels:            labelsCopy,
		WorkspaceEvidence: evidence,
	}, nil
}

// ExecComposableSlot runs a bounded command inside a running, owned composable
// slot container (verifying exact composable/warm resource-kind ownership).
func (d *Driver) ExecComposableSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.ExecResult, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return instance.ExecResult{}, err
	}
	if err := req.Validate(); err != nil {
		return instance.ExecResult{}, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return instance.ExecResult{}, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	runner, hasExec := d.engine.(execEngine)
	if !hasExec && d.brokerPool == nil {
		return instance.ExecResult{}, instance.ErrExecUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return instance.ExecResult{}, err
	}
	if !info.running {
		return instance.ExecResult{}, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	// Pass empty user so Docker executes under the slot container's own
	// configured non-root User.
	if res, brokerErr, handled := d.tryExecViaBroker(ctx, info, "", req); handled {
		return res, brokerErr
	}
	if !hasExec {
		return instance.ExecResult{}, instance.ErrExecUnsupported
	}
	return runner.exec(ctx, info.id, "", req)
}

// ExecComposableSlotStream runs a bounded command inside a running, owned
// composable slot container and streams demultiplexed stdout and stderr chunks
// in real time. Context cancellation triggers SANDBOX_EXEC_TAG reaping inside
// the container.
func (d *Driver) ExecComposableSlotStream(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return 0, err
	}
	if err := req.Validate(); err != nil {
		return 0, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return 0, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	runner, hasStream := d.engine.(streamExecEngine)
	if hasStream || d.brokerPool != nil {
		info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
		if err != nil {
			return 0, err
		}
		if !info.running {
			return 0, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
		}
		if code, brokerErr, handled := d.tryExecStreamViaBroker(ctx, info, "", req, stdout, stderr); handled {
			return code, brokerErr
		}
		if hasStream {
			return runner.execStream(ctx, info.id, "", req, stdout, stderr)
		}
	}
	res, err := d.ExecComposableSlot(ctx, slotID, resourceKind, req)
	if err != nil {
		return 0, err
	}
	if res.Stdout != "" {
		_, _ = io.WriteString(stdout, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(stderr, res.Stderr)
	}
	return res.ExitCode, nil
}

// StartInteractiveComposableSlot attaches a bidirectional stdin/stdout/stderr
// process inside a running, owned composable slot container (powering sub-5ms
// stateful Python code interpreter contexts without Jupyter overhead).
func (d *Driver) StartInteractiveComposableSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	runner, ok := d.engine.(interactiveExecEngine)
	if !ok {
		return nil, instance.ErrCodeInterpreterUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	return runner.startInteractiveExec(ctx, info.id, "", req)
}

// StopAndRemoveComposableSlot gracefully stops (best effort) and forcefully
// removes an owned composable-slot container idempotently.
func (d *Driver) StopAndRemoveComposableSlot(ctx context.Context, slotID string) error {
	return d.StopAndRemoveSlotByKind(ctx, slotID, ResourceKindComposableSlot)
}

// StopAndRemoveSlotByKind stops and removes either a composable-slot or
// warm-idle container verifying exact resource-kind ownership (P0-7).
func (d *Driver) StopAndRemoveSlotByKind(ctx context.Context, slotID, resourceKind string) error {
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	stopDuration := time.Duration(d.options.StopTimeoutSeconds+d.options.OperationTimeoutSeconds) * time.Second
	opCtx, cancel := context.WithTimeout(ctx, stopDuration)
	defer cancel()

	info, err := d.inspectResourceByKind(opCtx, slotID, resourceKind)
	if errors.Is(err, instance.ErrOwnershipMismatch) {
		return err
	}
	if errors.Is(err, instance.ErrNotFound) {
		d.clearPrevCPU(slotID)
		return nil
	}
	if err != nil {
		return err
	}
	if d.brokerPool != nil {
		d.brokerPool.evictContainer(info.id)
	}
	d.clearPrevCPU(slotID)
	if info.running {
		_ = d.engine.stop(opCtx, info.id, d.options.StopTimeoutSeconds)
	}
	if err := d.engine.remove(opCtx, info.id); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("remove %s container: %w", resourceKind, err)
	}
	return nil
}

// applyWorkloadTmpfsOwnership ensures non-sticky user-private tmpfs mounts
// (such as /home/sandbox/.config, .local, .cache, .jupyter, .ipython) receive
// explicit uid=<uid>,gid=<gid> options derived from the validated numeric
// workload User so non-root processes can write under ReadonlyRootfs=true (P0-11).
func applyWorkloadTmpfsOwnership(in map[string]string, user string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	uid, gid, hasNumeric := parseNumericUIDGID(user)
	out := make(map[string]string, len(in))
	for mountPath, opts := range in {
		if hasNumeric && !strings.Contains(opts, "mode=1777") && !strings.Contains(opts, "uid=") && !strings.Contains(opts, "gid=") {
			if opts != "" {
				opts = opts + ","
			}
			opts = fmt.Sprintf("%suid=%d,gid=%d", opts, uid, gid)
		}
		out[mountPath] = opts
	}
	return out
}

func formatDockerStorageOptSize(bytes int64) string {
	switch {
	case bytes%(1<<30) == 0:
		return strconv.FormatInt(bytes/(1<<30), 10) + "G"
	case bytes%(1<<20) == 0:
		return strconv.FormatInt(bytes/(1<<20), 10) + "M"
	case bytes%(1<<10) == 0:
		return strconv.FormatInt(bytes/(1<<10), 10) + "K"
	default:
		return strconv.FormatInt(bytes, 10) + "B"
	}
}

func parseNumericUIDGID(user string) (uint64, uint64, bool) {
	parts := strings.Split(user, ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	uid, err1 := strconv.ParseUint(parts[0], 10, 32)
	gid, err2 := strconv.ParseUint(parts[1], 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
		return 0, 0, false
	}
	return uid, gid, true
}

// ListComposableSlots returns all containers managed by this controller with
// resource-kind == composable-slot.
func (d *Driver) ListComposableSlots(ctx context.Context) ([]ManagedSlotResource, error) {
	return d.listResourcesByKind(ctx, ResourceKindComposableSlot)
}

// ListWarmIdleSlots returns all containers managed by this controller with
// resource-kind == warm-idle.
func (d *Driver) ListWarmIdleSlots(ctx context.Context) ([]ManagedSlotResource, error) {
	return d.listResourcesByKind(ctx, ResourceKindWarmIdle)
}

// SweepOrphanedVolumePrepContainers removes any non-running ephemeral
// volume-prep carrier containers owned by this controller and namespace that
// may have been left behind by an abrupt SIGKILL/OOM crash.
func (d *Driver) SweepOrphanedVolumePrepContainers(ctx context.Context) error {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	containers, err := d.engine.listManaged(opCtx, d.options.Namespace, d.options.ControllerID)
	if err != nil {
		return fmt.Errorf("list managed docker containers (%s): %w", ResourceKindVolumePrep, err)
	}
	var errs []error
	for _, c := range containers {
		if c.labels[resourceKindLabel] != ResourceKindVolumePrep || c.running {
			continue
		}
		if rmErr := d.engine.remove(opCtx, c.id); rmErr != nil && !cerrdefs.IsNotFound(rmErr) {
			errs = append(errs, fmt.Errorf("remove orphaned volume-prep carrier %s: %w", c.id, rmErr))
		}
	}
	return errors.Join(errs...)
}

func (d *Driver) listResourcesByKind(ctx context.Context, kind string) ([]ManagedSlotResource, error) {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	containers, err := d.engine.listManaged(opCtx, d.options.Namespace, d.options.ControllerID)
	if err != nil {
		return nil, fmt.Errorf("list managed docker containers (%s): %w", kind, err)
	}
	out := make([]ManagedSlotResource, 0)
	for _, c := range containers {
		if c.labels[resourceKindLabel] != kind {
			continue
		}
		slotID := c.labels[LabelComposableSlotID]
		if slotID == "" {
			// P0-04: Never silently omit a managed composable/warm container lacking
			// its slot ID label; report an incomplete inventory so startup recovery
			// refuses to release orphaned WorkspaceSessions.
			return nil, fmt.Errorf("incomplete managed %s container inventory: missing %s label", kind, LabelComposableSlotID)
		}
		gen, _ := strconv.ParseUint(c.labels[LabelComposableSlotGen], 10, 64)
		cpLabels := make(map[string]string, len(c.labels))
		for k, v := range c.labels {
			cpLabels[k] = v
		}
		out = append(out, ManagedSlotResource{
			SlotID:           slotID,
			ResourceKind:     kind,
			Running:          c.running,
			WorkspaceKeyHash: c.labels[LabelComposableWorkspaceHash],
			SessionID:        c.labels[LabelComposableSessionID],
			SlotGeneration:   gen,
			CapabilityID:     c.labels[LabelComposableCapabilityID],
			SpecDigest:       c.labels[LabelComposableSpecDigest],
			CreatedAt:        c.createdAt,
			Labels:           cpLabels,
		})
	}
	slices.SortFunc(out, func(a, b ManagedSlotResource) int { return strings.Compare(a.SlotID, b.SlotID) })
	return out, nil
}

func (d *Driver) inspectResourceByKind(ctx context.Context, id, expectedKind string) (containerInfo, error) {
	if err := instance.ValidateID(id); err != nil {
		return containerInfo{}, err
	}
	info, err := d.engine.inspect(ctx, containerName(id))
	if err != nil {
		return containerInfo{}, translateNotFound("inspect docker container", err)
	}
	if info.labels[managedLabel] != "true" ||
		info.labels[resourceKindLabel] != expectedKind ||
		info.labels[LabelComposableSlotID] != id ||
		info.labels[namespaceLabel] != d.options.Namespace ||
		info.labels[controllerLabel] != d.options.ControllerID {
		return containerInfo{}, fmt.Errorf("%w: docker container %q is not owned as %s",
			errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch), containerName(id), expectedKind)
	}
	return info, nil
}

func (d *Driver) startResourceByKind(ctx context.Context, id, expectedKind string) error {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectResourceByKind(opCtx, id, expectedKind)
	if err != nil {
		return err
	}
	if err := d.engine.start(opCtx, info.id); err != nil {
		return translateNotFound("start docker container", err)
	}
	return nil
}

func (d *Driver) removeResourceByKind(ctx context.Context, id, expectedKind string) error {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectResourceByKind(opCtx, id, expectedKind)
	if errors.Is(err, instance.ErrOwnershipMismatch) {
		return err
	}
	if errors.Is(err, instance.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := d.engine.remove(opCtx, info.id); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("remove docker container: %w", err)
	}
	return nil
}

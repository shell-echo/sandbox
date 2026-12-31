package applecontainer

import (
	"context"
	"errors"
	"fmt"
	"io"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

const (
	// SocketContainerTargetDir is the container-local directory where web
	// capabilities listen on cap.sock inside the microVM under exec_mux mode.
	SocketContainerTargetDir = "/run/sandbox-cap"
	// SlotShimContainerTargetPath is the read-only bind-mount path for the
	// static Linux sandbox-slot-shim binary inside microVM web/preview slots.
	SlotShimContainerTargetPath = "/run/sandbox-shim"
)

// SlotCreatePlan is a server-validated execution plan for one Composable
// capability slot container running as an Apple Container microVM.
type SlotCreatePlan struct {
	SlotID                string
	WorkspaceKeyHash      string
	SessionID             string
	SlotGeneration        uint64
	CapabilityID          string
	SpecDigest            string
	Image                 string
	Command               []string
	Env                   []string
	WorkingDirectory      string
	User                  string
	MemoryBytes           int64
	NanoCPUs              int64
	PidsLimit             int64
	Tmpfs                 map[string]string
	WorkspaceMount        *instance.WorkspaceMountPlan
	SlotTransport         string // "" or "exec_mux" / "docker_exec_mux"; "linux_uds" fails closed!
	SocketHostDir         string // MUST be empty; host UDS fails closed on microVM kernel boundary
	SlotShimHostPath      string
	EgressSocketHostDir   string // fails closed on Apple Container
	EgressBridgeHostPath  string // fails closed on Apple Container
	EgressBridgePort      int
	RestrictedNetworkName string // fails closed on Apple Container
	RestrictedNetworkDNS  string
	RestrictedNetworkIP   string
}

// SlotObservation captures the runtime status, ownership labels, and workspace
// mount evidence of an Apple Container Composable slot microVM.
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

// ManagedSlotResource represents one discovered Composable or WarmIdle microVM.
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
	if err := validateImageRef(p.Image); err != nil {
		return err
	}
	if len(p.Command) == 0 || strings.TrimSpace(p.Command[0]) == "" {
		return errors.New("command is required")
	}
	for _, arg := range p.Command {
		if strings.ContainsRune(arg, 0) {
			return errors.New("command must not contain NUL bytes")
		}
	}
	if _, _, ok := parseNumericUIDGID(p.User); !ok {
		return errors.New("non-root numeric user is required")
	}
	if p.MemoryBytes <= 0 || p.MemoryBytes > maxMemoryBytes || p.NanoCPUs <= 0 || p.PidsLimit <= 0 {
		return errors.New("positive bounded memory, CPU, and PID limits are required")
	}
	if p.WorkingDirectory != "" {
		if !strings.HasPrefix(p.WorkingDirectory, "/") || strings.Contains(p.WorkingDirectory, "..") || strings.ContainsAny(p.WorkingDirectory, "\x00\r\n") {
			return errors.New("working_directory must be a clean absolute path")
		}
	}
	// Fail closed on host-kernel linux_uds transport because Apple Container
	// runs each workload inside a separate Linux microVM kernel (no shared host
	// PID namespace or SO_PEERCRED across VirtioFS).
	transport := strings.ToLower(strings.TrimSpace(p.SlotTransport))
	if transport == "linux_uds" || p.SocketHostDir != "" {
		return fmt.Errorf("%w: linux_uds transport is unsupported on apple_container (separate Linux microVM kernel cannot satisfy host SO_PEERCRED); use exec_mux with slot_shim_binary", ErrUnsupportedFeature)
	}
	switch transport {
	case "", "exec_mux", "docker_exec_mux":
	default:
		return fmt.Errorf("%w: unsupported slot transport %q on apple_container", ErrUnsupportedFeature, p.SlotTransport)
	}
	if p.EgressSocketHostDir != "" || p.EgressBridgeHostPath != "" || p.RestrictedNetworkName != "" || p.RestrictedNetworkDNS != "" || p.RestrictedNetworkIP != "" {
		return fmt.Errorf("%w: host UDS egress and Docker restricted bridge networks are unsupported on apple_container", ErrUnsupportedFeature)
	}
	if p.SlotShimHostPath != "" {
		if err := validateCleanHostPath(p.SlotShimHostPath, "slot_shim_host_path"); err != nil {
			return err
		}
	}
	if p.WorkspaceMount != nil {
		if err := validateWorkspaceMountPlan(*p.WorkspaceMount); err != nil {
			return err
		}
	}
	if len(p.Tmpfs) > capabilities.MaxTmpfsMounts {
		return errors.New("tmpfs mount count exceeds limit")
	}
	for mountPath := range p.Tmpfs {
		if !isSafeContainerTmpfsPath(mountPath) {
			return fmt.Errorf("invalid tmpfs mount path %q", mountPath)
		}
	}
	if len(p.Env) > capabilities.MaxEnvEntries+8 {
		return errors.New("env entry count exceeds limit")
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
		if err := capabilities.ValidateEnvEntry(k, v); err != nil {
			return err
		}
	}
	return nil
}

func isSafeContainerTmpfsPath(p string) bool {
	if p == "" || len(p) > capabilities.MaxTmpfsPathBytes || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, ",\x00\r\n") {
		return false
	}
	clean := pathpkg.Clean(p)
	return clean == p && clean != "/" && !strings.Contains(p, "..")
}

// CreateComposableSlot prepares the capability OCI image (including external
// sandbox.capability/v1 plugin images), creates an isolated hardened microVM
// with composable-slot ownership labels, and starts it.
func (d *Driver) CreateComposableSlot(ctx context.Context, plan SlotCreatePlan) error {
	if err := plan.validate(); err != nil {
		if errors.Is(err, ErrUnsupportedFeature) {
			return err
		}
		return fmt.Errorf("%w: %v", instance.ErrInvalidSpec, err)
	}

	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(d.cfg.PullTimeoutSeconds)*time.Second)
	err := d.cli.ensureImage(pullCtx, plan.Image, d.cfg.PullPolicy, d.cfg.Arch)
	pullCancel()
	if err != nil {
		return fmt.Errorf("prepare capability image: %w", err)
	}

	name := containerName(plan.SlotID)
	labels := map[string]string{
		LabelManaged:                "true",
		LabelResourceKind:           ResourceKindComposableSlot,
		LabelNamespace:              d.cfg.Namespace,
		LabelControllerID:           d.cfg.ControllerID,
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

	var extraMounts []string
	var extraTmpfs []string
	shimPath := plan.SlotShimHostPath
	if shimPath == "" && strings.EqualFold(strings.TrimSpace(plan.SlotTransport), "exec_mux") {
		shimPath = d.cfg.SlotShimBinary
	}
	if shimPath != "" {
		extraMounts = append(extraMounts, formatMountSpec("bind", shimPath, SlotShimContainerTargetPath, true))
		extraTmpfs = append(extraTmpfs, SocketContainerTargetDir)
	}

	projectedTarget := d.projectedMountPath()
	wantProjected := d.cfg.ProjectedTmpfsBytes > 0
	for mountPath := range plan.Tmpfs {
		if mountPath == projectedTarget {
			wantProjected = true
			continue
		}
		if mountPath == "/tmp" {
			continue
		}
		extraTmpfs = append(extraTmpfs, mountPath)
	}

	var projectedHostDir string
	projectedMode := "disabled"
	if wantProjected {
		if d.cfg.ProjectedBackingRoot != "" {
			dir, mkErr := d.prepareProjectedBackingDir(name)
			if mkErr != nil {
				return fmt.Errorf("prepare slot projected backing directory: %w", mkErr)
			}
			projectedHostDir = dir
			projectedMode = "host_dir"
		} else {
			projectedMode = "tmpfs"
		}
	}
	labels[LabelProjectedMode] = projectedMode

	cpus := int((plan.NanoCPUs + 1_000_000_000 - 1) / 1_000_000_000)
	if cpus < 1 {
		cpus = 1
	}
	if cpus > maxAllowedCPUs {
		cpus = maxAllowedCPUs
	}

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	args := buildBaseCreateArgs(baseCreateSpec{
		Name:               name,
		User:               plan.User,
		CPUs:               cpus,
		MemoryBytes:        plan.MemoryBytes,
		PIDsLimit:          plan.PidsLimit,
		Arch:               d.cfg.Arch,
		Rosetta:            d.cfg.Rosetta,
		WorkingDir:         plan.WorkingDirectory,
		Env:                append([]string(nil), plan.Env...),
		Labels:             labels,
		WorkspaceMount:     mountCopy,
		ProjectedMountPath: projectedTarget,
		ProjectedHostDir:   projectedHostDir,
		ProjectedTmpfs:     projectedMode == "tmpfs",
		ExtraTmpfs:         extraTmpfs,
		ExtraMounts:        extraMounts,
		Image:              plan.Image,
		Command:            plan.Command,
	})
	if err := d.cli.create(opCtx, args); err != nil {
		d.cleanupProjectedBackingDir(name)
		return fmt.Errorf("create composable slot container: %w", err)
	}
	if err := d.StartComposableSlot(ctx, plan.SlotID); err != nil {
		_ = d.RemoveComposableSlot(context.WithoutCancel(ctx), plan.SlotID)
		return fmt.Errorf("start composable slot container: %w", err)
	}
	return nil
}

// StartComposableSlot boots an owned composable-slot microVM.
func (d *Driver) StartComposableSlot(ctx context.Context, slotID string) error {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectResourceByKind(opCtx, slotID, ResourceKindComposableSlot)
	if err != nil {
		return err
	}
	return d.cli.start(opCtx, rec.Name)
}

// StopComposableSlot gracefully stops an owned composable-slot microVM.
func (d *Driver) StopComposableSlot(ctx context.Context, slotID string) error {
	stopDur := time.Duration(d.cfg.StopTimeoutSeconds+d.cfg.OperationTimeoutSeconds) * time.Second
	opCtx, cancel := context.WithTimeout(ctx, stopDur)
	defer cancel()
	rec, err := d.inspectResourceByKind(opCtx, slotID, ResourceKindComposableSlot)
	if err != nil {
		return err
	}
	return d.cli.stop(opCtx, rec.Name, d.cfg.StopTimeoutSeconds)
}

// RemoveComposableSlot forcefully removes an owned composable-slot microVM
// idempotently and cleans up its private projected host directory if any.
func (d *Driver) RemoveComposableSlot(ctx context.Context, slotID string) error {
	return d.StopAndRemoveSlotByKind(ctx, slotID, ResourceKindComposableSlot)
}

// StopAndRemoveComposableSlot gracefully stops (best effort) and removes an
// owned composable-slot microVM idempotently (parity with driver/docker).
func (d *Driver) StopAndRemoveComposableSlot(ctx context.Context, slotID string) error {
	return d.StopAndRemoveSlotByKind(ctx, slotID, ResourceKindComposableSlot)
}

// StopAndRemoveSlotByKind stops and removes either a composable-slot or
// warm-idle microVM verifying exact resource-kind ownership.
func (d *Driver) StopAndRemoveSlotByKind(ctx context.Context, slotID, resourceKind string) error {
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	stopDur := time.Duration(d.cfg.StopTimeoutSeconds+d.cfg.OperationTimeoutSeconds) * time.Second
	opCtx, cancel := context.WithTimeout(ctx, stopDur)
	defer cancel()

	rec, err := d.inspectResourceByKind(opCtx, slotID, resourceKind)
	if errors.Is(err, instance.ErrOwnershipMismatch) {
		return err
	}
	name := containerName(slotID)
	if errors.Is(err, instance.ErrNotFound) {
		d.cleanupProjectedBackingDir(name)
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Running {
		_ = d.cli.stop(opCtx, rec.Name, d.cfg.StopTimeoutSeconds)
	}
	if err := d.cli.deleteForce(opCtx, rec.Name); err != nil {
		return err
	}
	d.cleanupProjectedBackingDir(name)
	return nil
}

// InspectComposableSlot inspects a composable-slot microVM verifying exact
// controller, namespace, resource-kind, and slot-id ownership.
func (d *Driver) InspectComposableSlot(ctx context.Context, slotID string) (SlotObservation, error) {
	return d.InspectSlotByKind(ctx, slotID, ResourceKindComposableSlot)
}

// InspectSlotByKind inspects either a composable-slot or warm-idle microVM.
func (d *Driver) InspectSlotByKind(ctx context.Context, slotID, resourceKind string) (SlotObservation, error) {
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return SlotObservation{}, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectResourceByKind(opCtx, slotID, resourceKind)
	if errors.Is(err, instance.ErrNotFound) && !errors.Is(err, instance.ErrOwnershipMismatch) {
		return SlotObservation{SlotID: slotID, Present: false}, nil
	}
	if err != nil {
		return SlotObservation{}, err
	}
	labelsCopy := make(map[string]string, len(rec.Labels))
	for k, v := range rec.Labels {
		labelsCopy[k] = v
	}
	return SlotObservation{
		SlotID:            slotID,
		Present:           true,
		Running:           rec.Running,
		Status:            rec.Status,
		ExitCode:          rec.ExitCode,
		OOMKilled:         rec.OOMKilled,
		Labels:            labelsCopy,
		WorkspaceEvidence: buildWorkspaceMountEvidence(rec),
	}, nil
}

// ExecComposableSlot runs a bounded command inside a running, owned composable
// slot microVM.
func (d *Driver) ExecComposableSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.ExecResult, error) {
	stdout := posixio.NewBoundedBuffer(instance.MaxExecOutputBytes)
	stderr := posixio.NewBoundedBuffer(instance.MaxExecOutputBytes)
	exitCode, err := d.ExecComposableSlotStream(ctx, slotID, resourceKind, req, stdout, stderr)
	if err != nil {
		return instance.ExecResult{}, err
	}
	return instance.ExecResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
	}, nil
}

// ExecComposableSlotStream runs a bounded command inside a running, owned
// composable slot microVM and streams stdout/stderr chunks in real time.
func (d *Driver) ExecComposableSlotStream(
	ctx context.Context,
	slotID, resourceKind string,
	req instance.ExecRequest,
	stdout, stderr io.Writer,
) (int, error) {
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
	rec, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return 0, err
	}
	if !rec.Running {
		return 0, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	// Pass empty user so `container exec` runs under the slot's configured non-root user.
	return d.execStreamTarget(ctx, rec.Name, "", req, stdout, stderr)
}

// StartInteractiveComposableSlot attaches a bidirectional command inside a
// running, owned composable slot microVM.
func (d *Driver) StartInteractiveComposableSlot(
	ctx context.Context,
	slotID, resourceKind string,
	req instance.ExecRequest,
) (instance.InteractiveExecProcess, error) {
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
	rec, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !rec.Running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	return d.startInteractiveTarget(ctx, rec.Name, "", req)
}

// ListComposableSlots returns all managed microVMs with resource_kind == composable-slot.
func (d *Driver) ListComposableSlots(ctx context.Context) ([]ManagedSlotResource, error) {
	return d.listResourcesByKind(ctx, ResourceKindComposableSlot)
}

// ListWarmIdleSlots returns all managed microVMs with resource_kind == warm-idle.
func (d *Driver) ListWarmIdleSlots(ctx context.Context) ([]ManagedSlotResource, error) {
	return d.listResourcesByKind(ctx, ResourceKindWarmIdle)
}

func (d *Driver) listResourcesByKind(ctx context.Context, kind string) ([]ManagedSlotResource, error) {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	records, err := d.cli.listAll(opCtx)
	if err != nil {
		return nil, err
	}
	out := make([]ManagedSlotResource, 0)
	for _, rec := range records {
		if !d.isOwnedContainer(rec.Labels) || rec.Labels[LabelResourceKind] != kind {
			continue
		}
		slotID := rec.Labels[LabelComposableSlotID]
		if slotID == "" {
			return nil, fmt.Errorf("incomplete managed %s container inventory: missing %s label", kind, LabelComposableSlotID)
		}
		gen, _ := strconv.ParseUint(rec.Labels[LabelComposableSlotGen], 10, 64)
		cpLabels := make(map[string]string, len(rec.Labels))
		for k, v := range rec.Labels {
			cpLabels[k] = v
		}
		out = append(out, ManagedSlotResource{
			SlotID:           slotID,
			ResourceKind:     kind,
			Running:          rec.Running,
			WorkspaceKeyHash: rec.Labels[LabelComposableWorkspaceHash],
			SessionID:        rec.Labels[LabelComposableSessionID],
			SlotGeneration:   gen,
			CapabilityID:     rec.Labels[LabelComposableCapabilityID],
			SpecDigest:       rec.Labels[LabelComposableSpecDigest],
			CreatedAt:        rec.CreatedAt,
			Labels:           cpLabels,
		})
	}
	slices.SortFunc(out, func(a, b ManagedSlotResource) int {
		return strings.Compare(a.SlotID, b.SlotID)
	})
	return out, nil
}

func (d *Driver) inspectResourceByKind(ctx context.Context, id, expectedKind string) (containerRecord, error) {
	if err := instance.ValidateID(id); err != nil {
		return containerRecord{}, err
	}
	rec, err := d.cli.inspect(ctx, containerName(id))
	if err != nil {
		return containerRecord{}, err
	}
	if !d.isOwnedContainer(rec.Labels) ||
		rec.Labels[LabelResourceKind] != expectedKind ||
		rec.Labels[LabelComposableSlotID] != id {
		return containerRecord{}, fmt.Errorf("%w: apple container %q is not owned as %s",
			errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch), containerName(id), expectedKind)
	}
	return rec, nil
}

package applecontainer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	// Ownership and classification labels applied to every managed microVM.
	LabelManaged       = "sandbox.managed"
	LabelControllerID  = "sandbox.controller_id"
	LabelInstanceID    = "sandbox.instance_id"
	LabelNamespace     = "sandbox.namespace"
	LabelResourceKind  = "sandbox.resource_kind"
	LabelWorkload      = "sandbox.workload"
	LabelName          = "sandbox.name"
	LabelProjectedMode = "sandbox.projected_mount_mode"

	// ResourceKind values separating /instances from /composable domains.
	ResourceKindInstance       = "instance"
	ResourceKindWarmIdle       = "warm-idle"
	ResourceKindComposableSlot = "composable-slot"

	// Composable slot recovery labels (never host paths, endpoints, or secrets).
	LabelComposableWorkspaceHash = "sandbox.workspace_key_hash"
	LabelComposableSessionID     = "sandbox.session_id"
	LabelComposableSlotID        = "sandbox.slot_id"
	LabelComposableSlotGen       = "sandbox.slot_generation"
	LabelComposableCapabilityID  = "sandbox.capability_id"
	LabelComposableSpecDigest    = "sandbox.spec_digest"

	workspaceLabelPrefix = "io.github.shell-echo.sandbox.workspace."
	containerPrefix      = "sandbox-"
	healthCheckTimeout   = 10 * time.Second

	// Default resource and timeout bounds for Apple Container microVMs.
	DefaultImage                  = "alpine:3.24"
	DefaultUser                   = "65532:65532"
	DefaultNamespace              = "default"
	DefaultCPUs                   = 1
	DefaultMemoryBytes      int64 = 512 << 20
	DefaultPIDsLimit        int64 = 256
	DefaultOperationTimeout       = 30
	DefaultPullTimeout            = 300
	DefaultStopTimeout            = 10
	DefaultNetworkMode            = "none"
	MinProjectedTmpfsBytes  int64 = 1 << 20   // 1 MiB
	MaxProjectedTmpfsBytes  int64 = 256 << 20 // 256 MiB
	maxAllowedCPUs                = 64
	maxMemoryBytes          int64 = 256 << 30
)

// PullPolicy controls when configured OCI images are pulled via `container image pull`.
type PullPolicy string

const (
	PullNever        PullPolicy = "never"
	PullIfNotPresent PullPolicy = "if_not_present"
	PullAlways       PullPolicy = "always"
)

// Config configures the Apple Container microVM runtime driver.
type Config struct {
	BinaryPath              string
	Image                   string
	PullPolicy              PullPolicy
	CPUs                    int
	MemoryBytes             int64
	PIDsLimit               int64
	User                    string
	Command                 []string
	Arch                    string
	Rosetta                 bool
	Namespace               string
	ControllerID            string
	ProjectedTmpfsBytes     int64
	ProjectedMountPath      string
	ProjectedBackingRoot    string
	SlotShimBinary          string
	ExecBrokerBinary        string
	NetworkMode             string
	OperationTimeoutSeconds int
	PullTimeoutSeconds      int
	StopTimeoutSeconds      int
}

func (c Config) normalized() Config {
	out := c
	if strings.TrimSpace(out.BinaryPath) == "" {
		out.BinaryPath = DefaultBinaryPath
	}
	if out.PullPolicy == "" {
		out.PullPolicy = PullIfNotPresent
	}
	if out.CPUs == 0 {
		out.CPUs = DefaultCPUs
	}
	if strings.TrimSpace(out.NetworkMode) == "" {
		out.NetworkMode = DefaultNetworkMode
	}
	if out.OperationTimeoutSeconds == 0 {
		out.OperationTimeoutSeconds = DefaultOperationTimeout
	}
	if out.PullTimeoutSeconds == 0 {
		out.PullTimeoutSeconds = DefaultPullTimeout
	}
	if out.StopTimeoutSeconds == 0 {
		out.StopTimeoutSeconds = DefaultStopTimeout
	}
	if len(out.Command) > 0 {
		out.Command = append([]string(nil), out.Command...)
	}
	if strings.TrimSpace(out.ProjectedMountPath) == "" {
		out.ProjectedMountPath = instance.DefaultProjectedTargetPath
	}
	return out
}

func (c Config) validate() error {
	if strings.ContainsAny(c.BinaryPath, "\x00\r\n") {
		return errors.New("apple container binary_path contains forbidden control characters")
	}
	if err := validateImageRef(c.Image); err != nil {
		return err
	}
	switch c.PullPolicy {
	case PullNever, PullIfNotPresent, PullAlways:
	default:
		return fmt.Errorf("invalid apple container pull policy %q", c.PullPolicy)
	}
	if c.CPUs <= 0 || c.CPUs > maxAllowedCPUs {
		return fmt.Errorf("apple container cpus must be between 1 and %d", maxAllowedCPUs)
	}
	if c.MemoryBytes <= 0 || c.MemoryBytes > maxMemoryBytes {
		return errors.New("apple container memory_bytes must be positive and bounded")
	}
	if c.PIDsLimit <= 0 {
		return errors.New("apple container pids_limit must be greater than zero")
	}
	if _, _, ok := parseNumericUIDGID(c.User); !ok {
		return errors.New("apple container user must be a non-root numeric uid:gid")
	}
	if len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return errors.New("apple container command is required")
	}
	for _, arg := range c.Command {
		if strings.ContainsRune(arg, 0) {
			return errors.New("apple container command must not contain NUL bytes")
		}
	}
	switch strings.TrimSpace(c.Arch) {
	case "", "arm64", "amd64":
	default:
		return fmt.Errorf("unsupported apple container arch %q (supported: arm64, amd64)", c.Arch)
	}
	if c.NetworkMode != "none" {
		return fmt.Errorf("unsupported apple container network_mode %q (only \"none\" is permitted)", c.NetworkMode)
	}
	if !validOwnershipValue(c.Namespace) {
		return errors.New("apple container namespace must contain 1-63 letters, digits, dots, underscores, or hyphens")
	}
	if !validOwnershipValue(c.ControllerID) {
		return errors.New("apple container controller_id must contain 1-63 letters, digits, dots, underscores, or hyphens")
	}
	if c.ProjectedTmpfsBytes != 0 && (c.ProjectedTmpfsBytes < MinProjectedTmpfsBytes || c.ProjectedTmpfsBytes > MaxProjectedTmpfsBytes) {
		return fmt.Errorf("apple container projected_tmpfs_bytes must be 0 or between %d and %d", MinProjectedTmpfsBytes, MaxProjectedTmpfsBytes)
	}
	if _, err := instance.ValidateProjectedMountPath(c.ProjectedMountPath); err != nil {
		return fmt.Errorf("apple container projected_mount_path: %w", err)
	}
	if c.ProjectedBackingRoot != "" {
		if err := validateCleanHostPath(c.ProjectedBackingRoot, "projected_backing_root"); err != nil {
			return err
		}
	}
	if c.SlotShimBinary != "" {
		if err := validateCleanHostPath(c.SlotShimBinary, "slot_shim_binary"); err != nil {
			return err
		}
	}
	if c.ExecBrokerBinary != "" {
		if err := validateCleanHostPath(c.ExecBrokerBinary, "exec_broker_binary"); err != nil {
			return err
		}
	}
	if c.OperationTimeoutSeconds <= 0 {
		return errors.New("apple container operation_timeout_seconds must be greater than zero")
	}
	if c.PullTimeoutSeconds <= 0 {
		return errors.New("apple container pull_timeout_seconds must be greater than zero")
	}
	if c.StopTimeoutSeconds < 0 {
		return errors.New("apple container stop_timeout_seconds must not be negative")
	}
	return nil
}

// Driver manages Apple Container microVMs for both /instances and /composable
// slots without owning instance metadata or lifecycle policy.
type Driver struct {
	cfg          Config
	cli          *cliClient
	fileCounters instance.FileTransferCounters

	telemetryMu sync.Mutex
	cachedVer   string
	verLoadedAt time.Time
	statsCache  statsCacheState
	prevCPU     map[string]cpuSample
	now         func() time.Time
}

// New validates cfg, constructs an OSCommandRunner for cfg.BinaryPath, and
// fails fast if the Apple Container apiserver is not running. It never
// auto-starts the apiserver or downloads Linux kernels.
func New(ctx context.Context, cfg Config) (*Driver, error) {
	norm := cfg.normalized()
	return NewWithRunner(ctx, norm, OSCommandRunner{BinaryPath: norm.BinaryPath})
}

// NewWithRunner constructs a Driver backed by an injected CommandRunner and
// verifies daemon readiness via HealthCheck.
func NewWithRunner(ctx context.Context, cfg Config, runner CommandRunner) (*Driver, error) {
	if runner == nil {
		return nil, errors.New("apple container command runner is required")
	}
	norm := cfg.normalized()
	if err := norm.validate(); err != nil {
		return nil, err
	}
	norm.ProjectedMountPath = instance.EffectiveProjectedMountPath(norm.ProjectedMountPath)
	d := &Driver{
		cfg:     norm,
		cli:     &cliClient{runner: runner},
		prevCPU: make(map[string]cpuSample),
		now:     time.Now,
	}
	if err := d.HealthCheck(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Driver) projectedMountPath() string {
	if d == nil {
		return instance.DefaultProjectedTargetPath
	}
	return instance.EffectiveProjectedMountPath(d.cfg.ProjectedMountPath)
}

// HealthCheck verifies that Apple Container system services are running via
// `container system status`. It fails fast with ErrDaemonNotRunning when the
// daemon is stopped and NEVER auto-starts services or downloads kernels.
func (d *Driver) HealthCheck(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hcCtx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()
	status, err := d.cli.systemStatus(hcCtx)
	if err != nil {
		return err
	}
	if !status.Running {
		return ErrDaemonNotRunning
	}
	return nil
}

// Create creates a hardened, stopped Apple Container microVM for an instance.
func (d *Driver) Create(ctx context.Context, id string, spec instance.Spec) error {
	return d.createInternal(ctx, id, spec, nil)
}

// CreateWithWorkspace creates a hardened, stopped Apple Container microVM with
// a server-planned /mnt/user-data bind or Apple volume mount and workspace
// recovery labels.
func (d *Driver) CreateWithWorkspace(ctx context.Context, id string, spec instance.Spec, mountPlan instance.WorkspaceMountPlan) error {
	if err := validateWorkspaceMountPlan(mountPlan); err != nil {
		return fmt.Errorf("%w: %v", instance.ErrInvalidSpec, err)
	}
	planCopy := mountPlan
	return d.createInternal(ctx, id, spec, &planCopy)
}

func (d *Driver) createInternal(ctx context.Context, id string, spec instance.Spec, mountPlan *instance.WorkspaceMountPlan) error {
	if err := instance.ValidateID(id); err != nil {
		return err
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(d.cfg.PullTimeoutSeconds)*time.Second)
	err := d.cli.ensureImage(pullCtx, d.cfg.Image, d.cfg.PullPolicy, d.cfg.Arch)
	pullCancel()
	if err != nil {
		return fmt.Errorf("prepare apple container image: %w", err)
	}

	name := containerName(id)
	labels := map[string]string{
		LabelManaged:      "true",
		LabelResourceKind: ResourceKindInstance,
		LabelInstanceID:   id,
		LabelWorkload:     string(spec.Workload),
		LabelName:         spec.Name,
		LabelNamespace:    d.cfg.Namespace,
		LabelControllerID: d.cfg.ControllerID,
	}
	if mountPlan != nil {
		for k, v := range mountPlan.Labels {
			if strings.HasPrefix(k, workspaceLabelPrefix) {
				labels[k] = v
			}
		}
	}

	var projectedHostDir string
	projectedMode := "disabled"
	if d.cfg.ProjectedTmpfsBytes > 0 {
		if d.cfg.ProjectedBackingRoot != "" {
			dir, mkErr := d.prepareProjectedBackingDir(name)
			if mkErr != nil {
				return fmt.Errorf("prepare projected backing directory: %w", mkErr)
			}
			projectedHostDir = dir
			projectedMode = "host_dir"
		} else {
			projectedMode = "tmpfs"
		}
	}
	labels[LabelProjectedMode] = projectedMode

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	// Ensure standalone legacy WorkspaceVolume exists when no WorkspaceMountPlan is passed.
	if mountPlan == nil && spec.WorkspaceVolume != "" {
		present, vErr := d.cli.volumeInspect(opCtx, spec.WorkspaceVolume)
		if vErr != nil {
			d.cleanupProjectedBackingDir(name)
			return fmt.Errorf("inspect workspace volume: %w", vErr)
		}
		if !present {
			if cErr := d.cli.volumeCreate(opCtx, spec.WorkspaceVolume, map[string]string{
				LabelManaged:      "true",
				LabelNamespace:    d.cfg.Namespace,
				LabelControllerID: d.cfg.ControllerID,
			}, ""); cErr != nil {
				d.cleanupProjectedBackingDir(name)
				return fmt.Errorf("create workspace volume: %w", cErr)
			}
		}
	}

	args := buildBaseCreateArgs(baseCreateSpec{
		Name:               name,
		User:               d.cfg.User,
		CPUs:               d.cfg.CPUs,
		MemoryBytes:        d.cfg.MemoryBytes,
		PIDsLimit:          d.cfg.PIDsLimit,
		Arch:               d.cfg.Arch,
		Rosetta:            d.cfg.Rosetta,
		Labels:             labels,
		WorkspaceMount:     mountPlan,
		WorkspaceVolume:    spec.WorkspaceVolume,
		ProjectedMountPath: d.projectedMountPath(),
		ProjectedHostDir:   projectedHostDir,
		ProjectedTmpfs:     projectedMode == "tmpfs",
		Image:              d.cfg.Image,
		Command:            d.cfg.Command,
	})
	if err := d.cli.create(opCtx, args); err != nil {
		d.cleanupProjectedBackingDir(name)
		return err
	}
	return nil
}

// InspectWorkspaceMount returns observed /mnt/user-data mount configuration
// and workspace recovery labels for an owned instance microVM.
func (d *Driver) InspectWorkspaceMount(ctx context.Context, id string) (instance.WorkspaceMountEvidence, error) {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectOwned(opCtx, id)
	if err != nil {
		return instance.WorkspaceMountEvidence{}, err
	}
	return buildWorkspaceMountEvidence(rec), nil
}

// List discovers all managed /instances microVMs belonging to this controller
// and namespace, strictly excluding composable-slot and warm-idle containers.
func (d *Driver) List(ctx context.Context) ([]instance.RuntimeResource, error) {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	records, err := d.cli.listAll(opCtx)
	if err != nil {
		return nil, err
	}
	resources := make([]instance.RuntimeResource, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, rec := range records {
		if !d.isOwnedContainer(rec.Labels) || !isInstanceContainer(rec.Labels) {
			continue
		}
		id := rec.Labels[LabelInstanceID]
		spec := instance.Spec{
			Name:     rec.Labels[LabelName],
			Workload: instance.WorkloadType(rec.Labels[LabelWorkload]),
		}
		if err := instance.ValidateID(id); err != nil {
			return nil, fmt.Errorf("managed apple container has invalid instance ID: %w", err)
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("duplicate managed apple container instance ID %q", id)
		}
		if err := spec.Validate(); err != nil {
			return nil, fmt.Errorf("managed apple container %q has invalid metadata: %w", id, err)
		}
		seen[id] = struct{}{}
		resources = append(resources, instance.RuntimeResource{
			ID:        id,
			Spec:      spec,
			CreatedAt: rec.CreatedAt,
		})
	}
	slices.SortFunc(resources, func(a, b instance.RuntimeResource) int {
		return strings.Compare(a.ID, b.ID)
	})
	return resources, nil
}

// Inspect returns the observed lifecycle state of an owned instance microVM.
func (d *Driver) Inspect(ctx context.Context, id string) (instance.RuntimeObservation, error) {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectOwned(opCtx, id)
	if err != nil {
		return instance.RuntimeObservation{}, err
	}
	switch rec.Status {
	case "running":
		return instance.RuntimeObservation{State: instance.RuntimeRunning}, nil
	case "stopped", "created", "exited":
		reason := instance.RuntimeStopReasonNone
		if rec.OOMKilled {
			reason = instance.RuntimeStopReasonOOMKilled
		}
		return instance.RuntimeObservation{
			State:      instance.RuntimeStopped,
			ExitCode:   rec.ExitCode,
			StopReason: reason,
		}, nil
	default:
		return instance.RuntimeObservation{}, fmt.Errorf("%w: apple container state %q", instance.ErrInvalidRuntime, rec.Status)
	}
}

// Start boots a stopped owned instance microVM.
func (d *Driver) Start(ctx context.Context, id string) error {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectOwned(opCtx, id)
	if err != nil {
		return err
	}
	return d.cli.start(opCtx, rec.Name)
}

// Stop gracefully stops an owned instance microVM.
func (d *Driver) Stop(ctx context.Context, id string) error {
	stopDur := time.Duration(d.cfg.StopTimeoutSeconds+d.cfg.OperationTimeoutSeconds) * time.Second
	opCtx, cancel := context.WithTimeout(ctx, stopDur)
	defer cancel()
	rec, err := d.inspectOwned(opCtx, id)
	if err != nil {
		return err
	}
	return d.cli.stop(opCtx, rec.Name, d.cfg.StopTimeoutSeconds)
}

// Kill delivers signal to an owned instance microVM via `container kill -s`.
func (d *Driver) Kill(ctx context.Context, id, signal string) error {
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectOwned(opCtx, id)
	if err != nil {
		return err
	}
	return d.cli.kill(opCtx, rec.Name, signal)
}

// Remove forcefully removes an owned instance microVM idempotently and cleans
// up any private per-container projected mount backing directory.
func (d *Driver) Remove(ctx context.Context, id string) error {
	if err := instance.ValidateID(id); err != nil {
		return err
	}
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	rec, err := d.inspectOwned(opCtx, id)
	if errors.Is(err, instance.ErrOwnershipMismatch) {
		return err
	}
	name := containerName(id)
	if errors.Is(err, instance.ErrNotFound) {
		d.cleanupProjectedBackingDir(name)
		return nil
	}
	if err != nil {
		return err
	}
	if err := d.cli.deleteForce(opCtx, rec.Name); err != nil {
		return err
	}
	d.cleanupProjectedBackingDir(name)
	return nil
}

// CreateVolume creates a named Apple Container volume via `container volume create`.
func (d *Driver) CreateVolume(ctx context.Context, name string, labels map[string]string, sizeSpec string) error {
	if err := instance.ValidateVolumeName(name); err != nil {
		return err
	}
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	return d.cli.volumeCreate(opCtx, name, labels, sizeSpec)
}

// InspectVolume reports whether a named Apple Container volume exists.
func (d *Driver) InspectVolume(ctx context.Context, name string) (bool, error) {
	if err := instance.ValidateVolumeName(name); err != nil {
		return false, err
	}
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	return d.cli.volumeInspect(opCtx, name)
}

// DeleteVolume deletes a named Apple Container volume idempotently.
func (d *Driver) DeleteVolume(ctx context.Context, name string) error {
	if err := instance.ValidateVolumeName(name); err != nil {
		return err
	}
	opCtx, cancel := d.operationContext(ctx)
	defer cancel()
	return d.cli.volumeDelete(opCtx, name)
}

// Close releases driver-local resources (no persistent sockets are held).
func (d *Driver) Close() error {
	return nil
}

func (d *Driver) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, time.Duration(d.cfg.OperationTimeoutSeconds)*time.Second)
}

func (d *Driver) isOwnedContainer(labels map[string]string) bool {
	return labels[LabelManaged] == "true" &&
		labels[LabelNamespace] == d.cfg.Namespace &&
		labels[LabelControllerID] == d.cfg.ControllerID
}

func (d *Driver) inspectOwned(ctx context.Context, id string) (containerRecord, error) {
	if err := instance.ValidateID(id); err != nil {
		return containerRecord{}, err
	}
	rec, err := d.cli.inspect(ctx, containerName(id))
	if err != nil {
		return containerRecord{}, err
	}
	if !d.isOwnedContainer(rec.Labels) || rec.Labels[LabelInstanceID] != id || !isInstanceContainer(rec.Labels) {
		return containerRecord{}, fmt.Errorf("%w: apple container %q is not owned by this instance",
			errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch), containerName(id))
	}
	return rec, nil
}

func (d *Driver) prepareProjectedBackingDir(name string) (string, error) {
	root := d.cfg.ProjectedBackingRoot
	if root == "" {
		return "", errors.New("projected_backing_root is not configured")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", errors.New("failed to initialize projected backing root")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("projected backing root must be a non-symlink directory")
	}
	dir := filepath.Join(root, name)
	if filepath.Dir(dir) != root || strings.Contains(name, string(filepath.Separator)) || strings.Contains(name, "..") {
		return "", errors.New("invalid projected backing directory target")
	}
	if existing, statErr := os.Lstat(dir); statErr == nil {
		if existing.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("refusing symlink at projected backing path")
		}
		if err := os.RemoveAll(dir); err != nil {
			return "", errors.New("failed to reset projected backing directory")
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", errors.New("failed to create projected backing directory")
	}
	// Enforce explicit 0755 regardless of process umask so the non-root UID
	// inside the Linux microVM can create and atomically swap projected subtrees.
	if err := os.Chmod(dir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return "", errors.New("failed to set permissions on projected backing directory")
	}
	return dir, nil
}

func (d *Driver) cleanupProjectedBackingDir(name string) {
	root := d.cfg.ProjectedBackingRoot
	if root == "" || name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		return
	}
	dir := filepath.Join(root, name)
	if filepath.Dir(dir) != root {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return
	}
	_ = os.RemoveAll(dir)
}

type baseCreateSpec struct {
	Name               string
	User               string
	CPUs               int
	MemoryBytes        int64
	PIDsLimit          int64
	Arch               string
	Rosetta            bool
	WorkingDir         string
	Env                []string
	Labels             map[string]string
	WorkspaceMount     *instance.WorkspaceMountPlan
	WorkspaceVolume    string
	ProjectedMountPath string
	ProjectedHostDir   string
	ProjectedTmpfs     bool
	ExtraTmpfs         []string
	ExtraMounts        []string
	Image              string
	Command            []string
}

func buildBaseCreateArgs(s baseCreateSpec) []string {
	args := []string{
		"--name", s.Name,
		"--read-only",
		"--cap-drop", "ALL",
		"--init",
		"--user", s.User,
		"--cpus", strconv.Itoa(max(1, s.CPUs)),
		"--memory", formatAppleMemoryArg(s.MemoryBytes),
		"--ulimit", fmt.Sprintf("nproc=%d:%d", s.PIDsLimit, s.PIDsLimit),
		"--network", "none",
		"--no-dns",
		"--tmpfs", "/tmp",
	}
	if s.Arch != "" {
		args = append(args, "--arch", s.Arch, "--os", "linux")
	}
	if s.Rosetta {
		args = append(args, "--rosetta")
	}
	if s.WorkingDir != "" {
		args = append(args, "--workdir", s.WorkingDir)
	}
	for _, kv := range s.Env {
		args = append(args, "-e", kv)
	}
	projectedTarget := instance.EffectiveProjectedMountPath(s.ProjectedMountPath)
	if s.ProjectedHostDir != "" {
		args = append(args, "--mount", formatMountSpec("bind", s.ProjectedHostDir, projectedTarget, false))
	} else if s.ProjectedTmpfs {
		args = append(args, "--tmpfs", projectedTarget)
	}
	seenTmpfs := map[string]struct{}{"/tmp": {}}
	if s.ProjectedTmpfs || s.ProjectedHostDir != "" {
		seenTmpfs[projectedTarget] = struct{}{}
	}
	sortedTmpfs := append([]string(nil), s.ExtraTmpfs...)
	slices.Sort(sortedTmpfs)
	for _, p := range sortedTmpfs {
		if _, dup := seenTmpfs[p]; dup {
			continue
		}
		seenTmpfs[p] = struct{}{}
		args = append(args, "--tmpfs", p)
	}
	if s.WorkspaceMount != nil {
		mType := "bind"
		if s.WorkspaceMount.Kind == instance.WorkspaceMountVolume {
			mType = "volume"
		}
		args = append(args, "--mount", formatMountSpec(mType, s.WorkspaceMount.Source, s.WorkspaceMount.Target, s.WorkspaceMount.ReadOnly))
	} else if s.WorkspaceVolume != "" {
		args = append(args, "--mount", formatMountSpec("volume", s.WorkspaceVolume, instance.WorkspaceTargetPath, false))
	}
	for _, m := range s.ExtraMounts {
		args = append(args, "--mount", m)
	}
	for _, kv := range sortedLabelArgs(s.Labels) {
		args = append(args, "--label", kv)
	}
	if len(s.Command) > 0 {
		args = append(args, "--entrypoint", s.Command[0])
	}
	args = append(args, s.Image)
	if len(s.Command) > 1 {
		args = append(args, s.Command[1:]...)
	}
	return args
}

func formatMountSpec(mountType, source, target string, readOnly bool) string {
	spec := fmt.Sprintf("type=%s,source=%s,target=%s", mountType, source, target)
	if readOnly {
		spec += ",readonly"
	}
	return spec
}

func formatAppleMemoryArg(bytes int64) string {
	mb := (bytes + (1 << 20) - 1) / (1 << 20)
	if mb < 1 {
		mb = 1
	}
	return strconv.FormatInt(mb, 10) + "M"
}

func sortedLabelArgs(labels map[string]string) []string {
	if len(labels) == 0 {
		return nil
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+labels[k])
	}
	return out
}

func buildWorkspaceMountEvidence(rec containerRecord) instance.WorkspaceMountEvidence {
	evidence := instance.WorkspaceMountEvidence{
		Labels: make(map[string]string),
	}
	for k, v := range rec.Labels {
		if strings.HasPrefix(k, workspaceLabelPrefix) {
			evidence.Labels[k] = v
		}
	}
	wsPrefix := instance.WorkspaceTargetPath + "/"
	for _, m := range rec.Mounts {
		if m.Destination == instance.WorkspaceTargetPath {
			if !evidence.Present {
				evidence.Present = true
				evidence.Kind = m.Kind
				evidence.Source = m.Source
				evidence.Target = m.Destination
				evidence.ReadWrite = m.ReadWrite
			} else {
				evidence.ExtraWorkspaceMounts++
			}
		} else if strings.HasPrefix(m.Destination, wsPrefix) {
			evidence.ExtraWorkspaceMounts++
		}
	}
	return evidence
}

func validateWorkspaceMountPlan(plan instance.WorkspaceMountPlan) error {
	if plan.Target != instance.WorkspaceTargetPath || plan.Source == "" {
		return errors.New("invalid workspace mount plan")
	}
	if strings.ContainsAny(plan.Source, ",\x00\r\n") {
		return errors.New("workspace mount source contains forbidden characters")
	}
	switch plan.Kind {
	case instance.WorkspaceMountBind:
		if err := validateCleanHostPath(plan.Source, "workspace bind source"); err != nil {
			return err
		}
	case instance.WorkspaceMountVolume:
		if err := instance.ValidateVolumeName(plan.Source); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported workspace mount kind %q", plan.Kind)
	}
	for k := range plan.Labels {
		if !strings.HasPrefix(k, workspaceLabelPrefix) {
			return fmt.Errorf("workspace mount label %q outside reserved prefix", k)
		}
	}
	return nil
}

func validateImageRef(image string) error {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" || trimmed != image {
		return errors.New("apple container image is required")
	}
	if strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return errors.New("apple container image contains invalid characters")
	}
	return nil
}

func validateCleanHostPath(p, field string) error {
	if strings.ContainsAny(p, ",\x00\r\n") {
		return fmt.Errorf("%s contains forbidden characters", field)
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return fmt.Errorf("%s must be a clean non-root absolute path", field)
	}
	return nil
}

func isInstanceContainer(labels map[string]string) bool {
	if kind := labels[LabelResourceKind]; kind != "" {
		return kind == ResourceKindInstance
	}
	if labels[LabelComposableSlotID] != "" || labels[LabelComposableSessionID] != "" || labels[LabelComposableCapabilityID] != "" {
		return false
	}
	if strings.HasPrefix(labels[LabelInstanceID], "warm-") {
		return false
	}
	return true
}

func validOwnershipValue(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	for _, c := range value {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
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

func containerName(id string) string {
	return containerPrefix + id
}

var (
	_ instance.Driver               = (*Driver)(nil)
	_ instance.WorkspaceMountDriver = (*Driver)(nil)
)

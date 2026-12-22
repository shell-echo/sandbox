// Package docker implements instance.Driver using the Docker Engine API.
package docker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"

	"github.com/shell-echo/sandbox/instance"
)

const (
	managedLabel         = "io.github.shell-echo.sandbox.managed"
	instanceLabel        = "io.github.shell-echo.sandbox.instance-id"
	workloadLabel        = "io.github.shell-echo.sandbox.workload"
	nameLabel            = "io.github.shell-echo.sandbox.name"
	namespaceLabel       = "io.github.shell-echo.sandbox.namespace"
	controllerLabel      = "io.github.shell-echo.sandbox.controller-id"
	resourceKindLabel    = "io.github.shell-echo.sandbox.resource-kind"
	workspaceLabelPrefix = "io.github.shell-echo.sandbox.workspace."
	containerPrefix      = "sandbox-"
	connectTimeout       = 10 * time.Second

	// Private Docker resource-kind classification (P0-02).
	ResourceKindInstance       = "instance"
	ResourceKindWarmIdle       = "warm-idle"
	ResourceKindComposableSlot = "composable-slot"

	// Private Composable recovery labels (never host paths, raw endpoints, or secrets).
	LabelComposableWorkspaceHash = "io.github.shell-echo.sandbox.workspace-key-hash"
	LabelComposableSessionID     = "io.github.shell-echo.sandbox.session-id"
	LabelComposableSlotID        = "io.github.shell-echo.sandbox.slot-id"
	LabelComposableSlotGen       = "io.github.shell-echo.sandbox.slot-generation"
	LabelComposableCapabilityID  = "io.github.shell-echo.sandbox.capability-id"
	LabelComposableSpecDigest    = "io.github.shell-echo.sandbox.spec-digest"
)

// PullPolicy controls when the configured runtime image is pulled.
type PullPolicy string

const (
	PullNever        PullPolicy = "never"
	PullIfNotPresent PullPolicy = "if_not_present"
	PullAlways       PullPolicy = "always"
)

// Options configures Docker-backed runtime resources.
type Options struct {
	Host                    string
	OCIRuntime              string
	Image                   string
	PullPolicy              PullPolicy
	MemoryBytes             int64
	NanoCPUs                int64
	PidsLimit               int64
	OperationTimeoutSeconds int
	PullTimeoutSeconds      int
	StopTimeoutSeconds      int
	User                    string
	Command                 []string
	Namespace               string
	ControllerID            string
}

func isAllowedOCIRuntime(name string) bool {
	switch name {
	case "", "runc", "runsc", "kata", "kata-runtime", "kata-qemu", "kata-qemu-runtime-rs", "kata-clh", "kata-clh-runtime-rs", "kata-dragonball", "kata-fc", "sysbox-runc":
		return true
	default:
		return false
	}
}

func (o Options) validate() error {
	if !isAllowedOCIRuntime(o.OCIRuntime) {
		return fmt.Errorf("invalid docker oci_runtime %q", o.OCIRuntime)
	}
	if o.Image == "" {
		return errors.New("docker image is required")
	}
	switch o.PullPolicy {
	case PullNever, PullIfNotPresent, PullAlways:
	default:
		return fmt.Errorf("invalid docker pull policy %q", o.PullPolicy)
	}
	if o.MemoryBytes <= 0 {
		return errors.New("docker memory limit must be greater than zero")
	}
	if o.NanoCPUs <= 0 {
		return errors.New("docker CPU limit must be greater than zero")
	}
	if o.PidsLimit <= 0 {
		return errors.New("docker PID limit must be greater than zero")
	}
	if o.OperationTimeoutSeconds <= 0 {
		return errors.New("docker operation timeout must be greater than zero")
	}
	if o.PullTimeoutSeconds <= 0 {
		return errors.New("docker pull timeout must be greater than zero")
	}
	if o.StopTimeoutSeconds < 0 {
		return errors.New("docker stop timeout must not be negative")
	}
	if o.User == "" {
		return errors.New("docker user is required")
	}
	if len(o.Command) == 0 {
		return errors.New("docker command is required")
	}
	if !validOwnershipValue(o.Namespace) {
		return errors.New("docker namespace must contain 1-63 letters, digits, dots, underscores, or hyphens")
	}
	if !validOwnershipValue(o.ControllerID) {
		return errors.New("docker controller ID must contain 1-63 letters, digits, dots, underscores, or hyphens")
	}
	return nil
}

// Driver manages Docker containers without owning instance metadata or
// lifecycle policy. It verifies ownership labels before every mutation.
type Driver struct {
	engine  engine
	options Options
}

// New connects to Docker Engine, negotiates a compatible API version, and
// fails fast when the selected daemon is unavailable or is not a Linux engine.
func New(ctx context.Context, options Options) (*Driver, error) {
	if err := options.validate(); err != nil {
		return nil, err
	}
	engine, err := newMobyEngine(options.Host)
	if err != nil {
		return nil, fmt.Errorf("create docker client: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	err = engine.ping(pingCtx)
	cancel()
	if err != nil {
		_ = engine.close()
		return nil, fmt.Errorf("connect to docker engine: %w", err)
	}
	drv := &Driver{engine: engine, options: options}
	if err := drv.verifyConfiguredOCIRuntime(ctx); err != nil {
		_ = engine.close()
		return nil, err
	}
	return drv, nil
}

// OCIRuntime returns the configured OCI runtime override (empty when using the
// Docker daemon's default runtime).
func (d *Driver) OCIRuntime() string {
	return d.options.OCIRuntime
}

func (d *Driver) verifyConfiguredOCIRuntime(ctx context.Context) error {
	if d.options.OCIRuntime == "" {
		return nil
	}
	infoCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	pInfo, err := d.InspectPlatformInfo(infoCtx)
	if err != nil {
		return fmt.Errorf("verify configured docker oci_runtime %q: %w", d.options.OCIRuntime, err)
	}
	if !slices.Contains(pInfo.Runtimes, d.options.OCIRuntime) {
		return fmt.Errorf("configured docker oci_runtime %q is not registered on Docker Engine (available: %v)", d.options.OCIRuntime, pInfo.Runtimes)
	}
	return nil
}

func newDriver(engine engine, options Options) (*Driver, error) {
	if engine == nil {
		return nil, errors.New("docker engine is required")
	}
	if err := options.validate(); err != nil {
		return nil, err
	}
	return &Driver{engine: engine, options: options}, nil
}

func (d *Driver) Create(ctx context.Context, id string, spec instance.Spec) error {
	return d.createInternal(ctx, id, spec, nil)
}

// CreateWithWorkspace creates a container with a server-validated workspace
// mount plan (named volume or bind mount) and private workspace recovery labels.
func (d *Driver) CreateWithWorkspace(ctx context.Context, id string, spec instance.Spec, mountPlan instance.WorkspaceMountPlan) error {
	if mountPlan.Target != instance.WorkspaceTargetPath || mountPlan.Source == "" {
		return fmt.Errorf("%w: invalid workspace mount plan", instance.ErrInvalidSpec)
	}
	if mountPlan.Kind != instance.WorkspaceMountVolume && mountPlan.Kind != instance.WorkspaceMountBind {
		return fmt.Errorf("%w: unsupported workspace mount kind %q", instance.ErrInvalidSpec, mountPlan.Kind)
	}
	for k := range mountPlan.Labels {
		if !strings.HasPrefix(k, workspaceLabelPrefix) {
			return fmt.Errorf("%w: workspace mount label %q outside reserved prefix", instance.ErrInvalidSpec, k)
		}
	}
	planCopy := mountPlan
	return d.createInternal(ctx, id, spec, &planCopy)
}

func (d *Driver) createInternal(ctx context.Context, id string, spec instance.Spec, mountPlan *instance.WorkspaceMountPlan) error {
	if err := instance.ValidateID(id); err != nil {
		return err
	}
	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(d.options.PullTimeoutSeconds)*time.Second)
	err := d.engine.ensureImage(pullCtx, d.options.Image, d.options.PullPolicy)
	pullCancel()
	if err != nil {
		return fmt.Errorf("prepare docker image %q: %w", d.options.Image, err)
	}
	labels := map[string]string{
		managedLabel:      "true",
		resourceKindLabel: ResourceKindInstance,
		instanceLabel:     id,
		workloadLabel:     string(spec.Workload),
		nameLabel:         spec.Name,
		namespaceLabel:    d.options.Namespace,
		controllerLabel:   d.options.ControllerID,
	}
	if mountPlan != nil {
		for k, v := range mountPlan.Labels {
			if strings.HasPrefix(k, workspaceLabelPrefix) {
				labels[k] = v
			}
		}
	}
	init := true
	request := createRequest{
		name:            containerName(id),
		runtime:         d.options.OCIRuntime,
		image:           d.options.Image,
		command:         append([]string(nil), d.options.Command...),
		memoryBytes:     d.options.MemoryBytes,
		nanoCPUs:        d.options.NanoCPUs,
		pidsLimit:       d.options.PidsLimit,
		stopTimeout:     d.options.StopTimeoutSeconds,
		init:            &init,
		user:            d.options.User,
		readonly:        true,
		tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"},
		workspaceVolume: spec.WorkspaceVolume,
		workspaceMount:  mountPlan,
		labels:          labels,
	}
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	if prep, ok := d.engine.(workspaceVolumePreparer); ok {
		volName := ""
		volTarget := instance.WorkspaceTargetPath
		if mountPlan != nil && mountPlan.Kind == instance.WorkspaceMountVolume && !mountPlan.ReadOnly {
			volName = mountPlan.Source
			volTarget = mountPlan.Target
		} else if mountPlan == nil && spec.WorkspaceVolume != "" {
			volName = spec.WorkspaceVolume
		}
		if volName != "" {
			if err := prep.prepareWorkspaceVolumeOwnership(operationCtx, d.options.Image, volName, volTarget, d.options.User, d.options.Namespace, d.options.ControllerID); err != nil {
				return fmt.Errorf("prepare workspace volume ownership: %w", err)
			}
		}
	}
	if _, err := d.engine.create(operationCtx, request); err != nil {
		return fmt.Errorf("create docker container: %w", err)
	}
	return nil
}

// InspectWorkspaceMount returns the observed workspace mount and private
// workspace recovery labels for an owned container.
func (d *Driver) InspectWorkspaceMount(ctx context.Context, id string) (instance.WorkspaceMountEvidence, error) {
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectOwned(operationCtx, id)
	if err != nil {
		return instance.WorkspaceMountEvidence{}, err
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
	return evidence, nil
}

func (d *Driver) List(ctx context.Context) ([]instance.RuntimeResource, error) {
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	containers, err := d.engine.listManaged(operationCtx, d.options.Namespace, d.options.ControllerID)
	if err != nil {
		return nil, fmt.Errorf("list managed docker containers: %w", err)
	}
	resources := make([]instance.RuntimeResource, 0, len(containers))
	seen := make(map[string]struct{}, len(containers))
	for _, container := range containers {
		if !isInstanceContainer(container.labels) {
			// Skip warm-idle, composable-slot, and unrecognized resource kinds so
			// ordinary /instances recovery never adopts or mutates them (P0-02).
			continue
		}
		id := container.labels[instanceLabel]
		spec := instance.Spec{
			Name: container.labels[nameLabel], Workload: instance.WorkloadType(container.labels[workloadLabel]),
		}
		if err := instance.ValidateID(id); err != nil {
			return nil, fmt.Errorf("managed docker container has invalid instance ID: %w", err)
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("duplicate managed docker instance ID %q", id)
		}
		if err := spec.Validate(); err != nil {
			return nil, fmt.Errorf("managed docker container %q has invalid metadata: %w", id, err)
		}
		seen[id] = struct{}{}
		resources = append(resources, instance.RuntimeResource{ID: id, Spec: spec, CreatedAt: container.createdAt})
	}
	slices.SortFunc(resources, func(a, b instance.RuntimeResource) int { return strings.Compare(a.ID, b.ID) })
	return resources, nil
}

func (d *Driver) Inspect(ctx context.Context, id string) (instance.RuntimeObservation, error) {
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectOwned(operationCtx, id)
	if err != nil {
		return instance.RuntimeObservation{}, err
	}
	if info.dead || info.paused || info.restarting {
		return instance.RuntimeObservation{}, fmt.Errorf("%w: docker container state %q", instance.ErrInvalidRuntime, info.status)
	}
	if info.running && info.status == "running" {
		return instance.RuntimeObservation{State: instance.RuntimeRunning}, nil
	}
	if !info.running && (info.status == "created" || info.status == "exited") {
		stopReason := instance.RuntimeStopReasonNone
		switch {
		case info.oomKilled:
			stopReason = instance.RuntimeStopReasonOOMKilled
		case info.error != "":
			stopReason = instance.RuntimeStopReasonRuntimeError
		}
		return instance.RuntimeObservation{
			State: instance.RuntimeStopped, ExitCode: info.exitCode, StopReason: stopReason,
		}, nil
	}
	return instance.RuntimeObservation{}, fmt.Errorf("%w: docker container state %q", instance.ErrInvalidRuntime, info.status)
}

func (d *Driver) Start(ctx context.Context, id string) error {
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectOwned(operationCtx, id)
	if err != nil {
		return err
	}
	if err := d.engine.start(operationCtx, info.id); err != nil {
		return translateNotFound("start docker container", err)
	}
	return nil
}

func (d *Driver) Stop(ctx context.Context, id string) error {
	stopDuration := time.Duration(d.options.StopTimeoutSeconds+d.options.OperationTimeoutSeconds) * time.Second
	operationCtx, cancel := context.WithTimeout(ctx, stopDuration)
	defer cancel()
	info, err := d.inspectOwned(operationCtx, id)
	if err != nil {
		return err
	}
	if err := d.engine.stop(operationCtx, info.id, d.options.StopTimeoutSeconds); err != nil {
		return translateNotFound("stop docker container", err)
	}
	return nil
}

func (d *Driver) Remove(ctx context.Context, id string) error {
	operationCtx, cancel := d.operationContext(ctx)
	defer cancel()
	info, err := d.inspectOwned(operationCtx, id)
	if errors.Is(err, instance.ErrOwnershipMismatch) {
		return err
	}
	if errors.Is(err, instance.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := d.engine.remove(operationCtx, info.id); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("remove docker container: %w", err)
	}
	return nil
}

func (d *Driver) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, time.Duration(d.options.OperationTimeoutSeconds)*time.Second)
}

// Close releases idle Docker client connections after the server stops.
func (d *Driver) Close() error {
	return d.engine.close()
}

func (d *Driver) inspectOwned(ctx context.Context, id string) (containerInfo, error) {
	if err := instance.ValidateID(id); err != nil {
		return containerInfo{}, err
	}
	info, err := d.engine.inspect(ctx, containerName(id))
	if err != nil {
		return containerInfo{}, translateNotFound("inspect docker container", err)
	}
	if info.labels[managedLabel] != "true" || info.labels[instanceLabel] != id ||
		info.labels[namespaceLabel] != d.options.Namespace || info.labels[controllerLabel] != d.options.ControllerID ||
		!isInstanceContainer(info.labels) {
		return containerInfo{}, fmt.Errorf("%w: docker container %q is not owned by this instance", errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch), containerName(id))
	}
	return info, nil
}

// isInstanceContainer classifies whether a managed container belongs to the
// /instances domain. Containers carrying resource-kind != "instance" (such as
// warm-idle, composable-slot, or unknown values) are strictly excluded. Legacy
// containers without resource-kind remain compatible only if they carry no
// warm-idle or composable indicators.
func isInstanceContainer(labels map[string]string) bool {
	if kind := labels[resourceKindLabel]; kind != "" {
		return kind == ResourceKindInstance
	}
	if labels[LabelComposableSlotID] != "" || labels[LabelComposableSessionID] != "" || labels[LabelComposableCapabilityID] != "" {
		return false
	}
	if strings.HasPrefix(labels[instanceLabel], "warm-") {
		return false
	}
	return true
}

func validOwnershipValue(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func translateNotFound(operation string, err error) error {
	if cerrdefs.IsNotFound(err) {
		return fmt.Errorf("%s: %w", operation, errors.Join(instance.ErrNotFound, err))
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func containerName(id string) string {
	return containerPrefix + id
}

var _ instance.Driver = (*Driver)(nil)
var _ instance.WorkspaceMountDriver = (*Driver)(nil)

package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/internal/warmpool"
)

// WarmPoolProfileSpec overrides image and resource limits for one pre-warmed
// sandbox profile while keeping non-root, read-only rootfs, cap-drop ALL, and
// network-none standby invariants.
type WarmPoolProfileSpec struct {
	Image            string
	Command          []string
	Env              []string
	WorkingDirectory string
	User             string
	MemoryBytes      int64
	NanoCPUs         int64
	PidsLimit        int64
	Tmpfs            map[string]string
	SpecDigest       string
}

type networkConnector interface {
	connectNetwork(ctx context.Context, containerID, networkID string) error
}

func (e *mobyEngine) connectNetwork(ctx context.Context, containerID, networkID string) error {
	_, err := e.client.NetworkConnect(ctx, networkID, client.NetworkConnectOptions{
		Container: containerID,
	})
	return err
}

// WarmPoolBackend bridges internal/warmpool to Docker Engine via Driver.
type WarmPoolBackend struct {
	driver   *Driver
	profiles map[string]WarmPoolProfileSpec
}

// NewWarmPoolBackend constructs a Docker-backed warmpool.Backend.
func NewWarmPoolBackend(driver *Driver, profiles map[string]WarmPoolProfileSpec) (*WarmPoolBackend, error) {
	if driver == nil {
		return nil, errors.New("docker driver is required")
	}
	copied := make(map[string]WarmPoolProfileSpec, len(profiles))
	for k, v := range profiles {
		if k == "" || v.Image == "" {
			return nil, fmt.Errorf("invalid warm pool profile %q: image is required", k)
		}
		copied[k] = v
	}
	return &WarmPoolBackend{driver: driver, profiles: copied}, nil
}

// CreateIdle creates and starts a tenant-free, network-isolated standby container.
func (b *WarmPoolBackend) CreateIdle(ctx context.Context, profile string) (warmpool.IdleSlot, error) {
	spec, ok := b.profiles[profile]
	if !ok {
		return warmpool.IdleSlot{}, fmt.Errorf("%w: %s", warmpool.ErrUnsupportedScope, profile)
	}
	id, err := randomWarmID(profile)
	if err != nil {
		return warmpool.IdleSlot{}, err
	}
	pullCtx, pullCancel := context.WithTimeout(ctx, time.Duration(b.driver.options.PullTimeoutSeconds)*time.Second)
	err = b.driver.engine.ensureImage(pullCtx, spec.Image, b.driver.options.PullPolicy)
	pullCancel()
	if err != nil {
		return warmpool.IdleSlot{}, fmt.Errorf("prepare warm image %q: %w", spec.Image, err)
	}

	mem := spec.MemoryBytes
	if mem <= 0 {
		mem = b.driver.options.MemoryBytes
	}
	cpus := spec.NanoCPUs
	if cpus <= 0 {
		cpus = b.driver.options.NanoCPUs
	}
	pids := spec.PidsLimit
	if pids <= 0 {
		pids = b.driver.options.PidsLimit
	}
	cmd := spec.Command
	if len(cmd) == 0 {
		cmd = b.driver.options.Command
	}

	user := spec.User
	if user == "" {
		user = b.driver.options.User
	}
	tmpfs := applyWorkloadTmpfsOwnership(spec.Tmpfs, user)
	if len(tmpfs) == 0 {
		tmpfs = map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"}
	}

	initProc := true
	opCtx, cancel := b.driver.operationContext(ctx)
	defer cancel()
	labels := map[string]string{
		managedLabel:                "true",
		resourceKindLabel:           ResourceKindWarmIdle,
		LabelComposableSlotID:       id,
		LabelComposableCapabilityID: profile,
		namespaceLabel:              b.driver.options.Namespace,
		controllerLabel:             b.driver.options.ControllerID,
	}
	if spec.SpecDigest != "" {
		labels[LabelComposableSpecDigest] = spec.SpecDigest
	}
	_, err = b.driver.engine.create(opCtx, createRequest{
		name:        containerName(id),
		runtime:     b.driver.options.OCIRuntime,
		image:       spec.Image,
		command:     append([]string(nil), cmd...),
		env:         append([]string(nil), spec.Env...),
		workingDir:  spec.WorkingDirectory,
		memoryBytes: mem,
		nanoCPUs:    cpus,
		pidsLimit:   pids,
		stopTimeout: b.driver.options.StopTimeoutSeconds,
		init:        &initProc,
		user:        user,
		readonly:    true,
		tmpfs:       tmpfs,
		labels:      labels,
	})
	if err != nil {
		if ctx.Err() != nil || opCtx.Err() != nil {
			rmCtx, rmCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_ = b.driver.removeResourceByKind(rmCtx, id, ResourceKindWarmIdle)
			rmCancel()
		}
		return warmpool.IdleSlot{}, fmt.Errorf("create warm container: %w", err)
	}
	if err := b.driver.startResourceByKind(ctx, id, ResourceKindWarmIdle); err != nil {
		rmCtx, rmCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = b.driver.removeResourceByKind(rmCtx, id, ResourceKindWarmIdle)
		rmCancel()
		return warmpool.IdleSlot{}, fmt.Errorf("start warm container: %w", err)
	}
	return warmpool.IdleSlot{
		ID:              id,
		Profile:         profile,
		CreatedAt:       time.Now().UTC(),
		NetworkIsolated: true,
		TenantFree:      true,
	}, nil
}

// AttachTenant verifies ownership and optionally attaches the claimed container
// to a tenant-scoped restricted Docker network.
func (b *WarmPoolBackend) AttachTenant(ctx context.Context, slot warmpool.IdleSlot, binding warmpool.TenantBinding) error {
	info, err := b.driver.inspectResourceByKind(ctx, slot.ID, ResourceKindWarmIdle)
	if err != nil {
		return err
	}
	if !info.running {
		return fmt.Errorf("warm container %q is no longer running", slot.ID)
	}
	if binding.NetworkID != "" {
		conn, ok := b.driver.engine.(networkConnector)
		if !ok {
			return errors.New("docker engine does not support network attach")
		}
		opCtx, cancel := b.driver.operationContext(ctx)
		defer cancel()
		if err := conn.connectNetwork(opCtx, info.id, binding.NetworkID); err != nil {
			return fmt.Errorf("attach tenant network: %w", err)
		}
	}
	return nil
}

// Destroy forcefully tears down a warm or claimed container idempotently.
func (b *WarmPoolBackend) Destroy(ctx context.Context, id string) error {
	return b.driver.removeResourceByKind(ctx, id, ResourceKindWarmIdle)
}

func randomWarmID(profile string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("warm-%s-%s", profile, hex.EncodeToString(raw[:])), nil
}

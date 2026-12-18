package composable

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

// ErrSlotExecUnsupported is returned when the configured composable runtime
// cannot execute commands inside attached capability slots.
var ErrSlotExecUnsupported = errors.New("workspace slot command execution is not supported by the active runtime")

// SlotExecutor is a focused optional capability interface implemented by
// runtime drivers that can execute bounded commands inside a running
// composable capability slot container.
type SlotExecutor interface {
	ExecInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.ExecResult, error)
}

// EnsureCapabilityResult reports the outcome of an idempotent plug-and-play
// capability ensure call on a running Workspace.
type EnsureCapabilityResult struct {
	WorkspaceID         string     `json:"workspace_id"`
	WorkspaceGeneration uint64     `json:"workspace_generation"`
	RequestedCapability Capability `json:"requested_capability"`
	ProvidedBy          Capability `json:"provided_by"`
	Reused              bool       `json:"reused"`
	Slot                Slot       `json:"slot"`
}

// WorkspaceExecResult wraps a bounded command execution routed transparently
// through a Workspace capability slot (auto-attaching the capability plugin on
// first use if not already present).
type WorkspaceExecResult struct {
	WorkspaceID         string              `json:"workspace_id"`
	WorkspaceGeneration uint64              `json:"workspace_generation"`
	Capability          Capability          `json:"capability"`
	ProvidedBy          Capability          `json:"provided_by"`
	SlotID              string              `json:"slot_id"`
	AutoAttached        bool                `json:"auto_attached"`
	Result              instance.ExecResult `json:"result"`
}

// ReapedSlot records one idle plugin slot automatically detached by the idle
// slot reclaimer.
type ReapedSlot struct {
	TenantID    string     `json:"tenant_id"`
	WorkspaceID string     `json:"workspace_id"`
	Capability  Capability `json:"capability"`
	IdleFor     time.Duration
}

// WithSlotExecutor wires optional in-slot command execution for Workspace-level
// auto-routed exec calls (POST /composable/workspaces/:id/exec).
func WithSlotExecutor(exec SlotExecutor) ManagerOption {
	return func(m *Manager) {
		if exec != nil {
			m.slotExec = exec
		}
	}
}

func slotActivityKey(tenantID, workspaceID string, capID Capability) string {
	return WorkspaceStoreKey(tenantID, workspaceID) + "\x00" + string(capID)
}

// TouchSlotActivity refreshes the last-used timestamp of a slot so active
// plugin capabilities are not reclaimed by the idle reclaimer.
func (m *Manager) TouchSlotActivity(tenantID, workspaceID string, capID Capability) {
	if workspaceID == "" || capID == "" {
		return
	}
	now := m.clock().UTC()
	m.mu.Lock()
	if m.slotActivity == nil {
		m.slotActivity = make(map[string]time.Time)
	}
	m.slotActivity[slotActivityKey(tenantID, workspaceID, capID)] = now
	m.mu.Unlock()
}

func (m *Manager) clearSlotActivity(tenantID, workspaceID string, capID Capability) {
	m.mu.Lock()
	delete(m.slotActivity, slotActivityKey(tenantID, workspaceID, capID))
	m.mu.Unlock()
}

func (m *Manager) clearWorkspaceActivity(tenantID, workspaceID string) {
	prefix := WorkspaceStoreKey(tenantID, workspaceID) + "\x00"
	m.mu.Lock()
	for k := range m.slotActivity {
		if strings.HasPrefix(k, prefix) {
			delete(m.slotActivity, k)
		}
	}
	m.mu.Unlock()
}

// EnsureCapabilityForTenant guarantees that capability capName is available on
// a running Workspace owned by tenantID—reusing an existing direct slot or a
// running composite slot whose composite_provides covers capName, or hot-
// attaching capName as a plug-in slot on the shared WorkspaceSession if needed.
func (m *Manager) EnsureCapabilityForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capName Capability,
	requestedMode AccessMode,
) (EnsureCapabilityResult, error) {
	if err := m.checkRecovered(); err != nil {
		return EnsureCapabilityResult{}, err
	}
	if err := capName.Validate(); err != nil {
		return EnsureCapabilityResult{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if requestedMode != "" && !requestedMode.IsValid() {
		return EnsureCapabilityResult{}, fmt.Errorf("%w: invalid access_mode %q (must be view or control)", ErrInvalidWorkspace, requestedMode)
	}

	ws, exists, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil {
		return EnsureCapabilityResult{}, err
	}
	if !exists || (tenantID != "" && ws.TenantID != tenantID) {
		return EnsureCapabilityResult{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return EnsureCapabilityResult{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return EnsureCapabilityResult{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}

	// 1. Direct slot reuse if already attached and ready.
	if direct, ok := ws.Slots[string(capName)]; ok && direct.State == SlotReady {
		if requestedMode != "" && direct.EffectiveAccessMode() != requestedMode {
			return EnsureCapabilityResult{}, fmt.Errorf(
				"%w: slot %q is already attached in access_mode=%s (detach before switching to %s)",
				ErrWorkspaceBusy, capName, direct.EffectiveAccessMode(), requestedMode,
			)
		}
		m.TouchSlotActivity(ws.TenantID, ws.ID, capName)
		return EnsureCapabilityResult{
			WorkspaceID:         ws.ID,
			WorkspaceGeneration: ws.Generation,
			RequestedCapability: capName,
			ProvidedBy:          capName,
			Reused:              true,
			Slot:                slotFromPersisted(direct),
		}, nil
	}

	// 2. Composite slot reuse (e.g. "full" providing "coding", "browser", "desktop")
	// so callers do not spawn duplicate containers when an attached composite
	// slot already delivers the requested capability.
	slotKeys := make([]string, 0, len(ws.Slots))
	for k := range ws.Slots {
		slotKeys = append(slotKeys, k)
	}
	slices.Sort(slotKeys)
	for _, k := range slotKeys {
		candidate := ws.Slots[k]
		if candidate == nil || candidate.State != SlotReady {
			continue
		}
		spec, ok := m.registry.Get(candidate.CapabilityID)
		if !ok || !slices.Contains(spec.CompositeProvides, string(capName)) {
			continue
		}
		if requestedMode != "" && candidate.EffectiveAccessMode() != requestedMode {
			continue
		}
		providerCap := Capability(candidate.CapabilityID)
		m.TouchSlotActivity(ws.TenantID, ws.ID, providerCap)
		return EnsureCapabilityResult{
			WorkspaceID:         ws.ID,
			WorkspaceGeneration: ws.Generation,
			RequestedCapability: capName,
			ProvidedBy:          providerCap,
			Reused:              true,
			Slot:                slotFromPersisted(candidate),
		}, nil
	}

	// 3. On-demand plug-in attach onto the running Workspace's shared session.
	slot, err := m.AttachSlotWithAccessMode(ctx, ws.TenantID, ws.ID, ws.Generation, capName, requestedMode)
	if err != nil {
		return EnsureCapabilityResult{}, err
	}
	m.TouchSlotActivity(ws.TenantID, ws.ID, capName)
	return EnsureCapabilityResult{
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		RequestedCapability: capName,
		ProvidedBy:          capName,
		Reused:              false,
		Slot:                slot,
	}, nil
}

// ExecInWorkspaceForTenant executes a bounded command inside a running
// Workspace by automatically ensuring the target capability slot (defaulting to
// "coding") is attached—reusing an existing direct or composite slot, or
// plugging it in on demand—and routing execution into that slot container.
func (m *Manager) ExecInWorkspaceForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.ExecRequest,
) (WorkspaceExecResult, error) {
	if m.slotExec == nil {
		return WorkspaceExecResult{}, ErrSlotExecUnsupported
	}
	if err := req.Validate(); err != nil {
		return WorkspaceExecResult{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	targetCap := capability
	if strings.TrimSpace(string(targetCap)) == "" {
		targetCap = CapabilityCoding
	}

	ensured, err := m.EnsureCapabilityForTenant(ctx, tenantID, workspaceID, expectedWSGen, targetCap, AccessModeControl)
	if err != nil {
		return WorkspaceExecResult{}, err
	}

	// Only exec-capable slots (AdapterExec, or a composite slot declaring
	// "coding" in composite_provides) may accept arbitrary shell commands.
	providerSpec, ok := m.registry.Get(string(ensured.ProvidedBy))
	if !ok {
		return WorkspaceExecResult{}, fmt.Errorf("%w: capability %q not found in registry", ErrInvalidWorkspace, ensured.ProvidedBy)
	}
	execAllowed := providerSpec.Adapter == AdapterExec || slices.Contains(providerSpec.CompositeProvides, PresetCoding)
	if !execAllowed {
		return WorkspaceExecResult{}, fmt.Errorf("%w: capability %q (adapter %s) does not support command execution", ErrInvalidWorkspace, ensured.ProvidedBy, providerSpec.Adapter)
	}

	execCtx, cancel := context.WithTimeout(ctx, req.Timeout())
	defer cancel()
	execRes, err := m.slotExec.ExecInSlot(execCtx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, req)
	if err != nil {
		return WorkspaceExecResult{}, err
	}
	m.TouchSlotActivity(tenantID, workspaceID, ensured.ProvidedBy)
	return WorkspaceExecResult{
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Capability:          targetCap,
		ProvidedBy:          ensured.ProvidedBy,
		SlotID:              ensured.Slot.SlotID,
		AutoAttached:        !ensured.Reused,
		Result:              execRes,
	}, nil
}

// ReapIdleSlots detaches ready capability slots that have been idle longer than
// idleTTL, skipping any capabilities listed in protectedCaps (e.g. the
// lightweight base "coding" slot). Persisted Workspace files in /mnt/user-data
// remain untouched and any reaped plugin can be transparently re-attached later.
func (m *Manager) ReapIdleSlots(ctx context.Context, idleTTL time.Duration, protectedCaps []Capability) ([]ReapedSlot, error) {
	if idleTTL <= 0 {
		return nil, nil
	}
	if err := m.checkRecovered(); err != nil {
		return nil, err
	}
	protected := make(map[Capability]struct{}, len(protectedCaps))
	for _, c := range protectedCaps {
		protected[c] = struct{}{}
	}

	now := m.clock().UTC()
	workspaces, err := m.store.ListWorkspacesIfHealthy()
	if err != nil {
		return nil, err
	}

	type candidate struct {
		tenantID    string
		workspaceID string
		wsGen       uint64
		capID       Capability
		idleFor     time.Duration
	}
	var toReap []candidate

	m.mu.Lock()
	for _, ws := range workspaces {
		if ws == nil || ws.State != WorkspaceReady {
			continue
		}
		for _, slot := range ws.Slots {
			if slot == nil || slot.State != SlotReady {
				continue
			}
			capID := Capability(slot.CapabilityID)
			if _, isProtected := protected[capID]; isProtected {
				continue
			}
			lastUsed := slot.CreatedAt
			if tracked, ok := m.slotActivity[slotActivityKey(ws.TenantID, ws.ID, capID)]; ok && tracked.After(lastUsed) {
				lastUsed = tracked
			}
			idleFor := now.Sub(lastUsed)
			if idleFor >= idleTTL {
				toReap = append(toReap, candidate{
					tenantID:    ws.TenantID,
					workspaceID: ws.ID,
					wsGen:       ws.Generation,
					capID:       capID,
					idleFor:     idleFor,
				})
			}
		}
	}
	m.mu.Unlock()

	var (
		reaped []ReapedSlot
		errs   []error
	)
	for _, item := range toReap {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if err := m.DetachSlotForTenant(ctx, item.tenantID, item.workspaceID, item.wsGen, item.capID); err != nil {
			if errors.Is(err, ErrSlotMissing) || errors.Is(err, ErrWorkspaceMissing) || errors.Is(err, ErrStaleGeneration) {
				continue
			}
			errs = append(errs, fmt.Errorf("reap idle slot %s/%s: %w", item.workspaceID, item.capID, err))
			continue
		}
		reaped = append(reaped, ReapedSlot{
			TenantID:    item.tenantID,
			WorkspaceID: item.workspaceID,
			Capability:  item.capID,
			IdleFor:     item.idleFor,
		})
	}
	return reaped, errors.Join(errs...)
}

// StartIdleReaper runs ReapIdleSlots periodically until ctx is cancelled.
func (m *Manager) StartIdleReaper(ctx context.Context, interval, idleTTL time.Duration, protectedCaps []Capability) {
	if interval <= 0 || idleTTL <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = m.ReapIdleSlots(ctx, idleTTL, protectedCaps)
			}
		}
	}()
}

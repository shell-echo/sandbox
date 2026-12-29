package composable

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

// ErrWorkspaceCodeUnsupported is returned when the active composable runtime
// cannot attach interactive processes for stateful code interpreter contexts.
var ErrWorkspaceCodeUnsupported = errors.New("workspace code interpreter is not supported by the active runtime")

// SlotInteractiveExecutor is a focused optional capability interface
// implemented by runtime drivers that can start bidirectional interactive
// processes inside running composable slots (powering sub-5ms stateful Python
// code interpreter contexts without Jupyter overhead).
type SlotInteractiveExecutor interface {
	StartInteractiveInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.InteractiveExecProcess, error)
}

// WorkspaceCodeContextInfo describes one persistent stateful code interpreter
// context hosted inside a composable Workspace's capability slot.
type WorkspaceCodeContextInfo struct {
	ContextID           string     `json:"context_id"`
	WorkspaceID         string     `json:"workspace_id"`
	WorkspaceGeneration uint64     `json:"workspace_generation"`
	Capability          Capability `json:"capability"`
	ProvidedBy          Capability `json:"provided_by"`
	SlotID              string     `json:"slot_id"`
	AutoAttached        bool       `json:"auto_attached,omitempty"`
	Language            string     `json:"language"`
	RuntimeVersion      string     `json:"runtime_version,omitempty"`
	Cwd                 string     `json:"cwd,omitempty"`
	ExecutionCount      int        `json:"execution_count"`
	CreatedAt           time.Time  `json:"created_at"`
	LastUsedAt          time.Time  `json:"last_used_at"`
}

// WorkspaceCodeExecutionResult is the structured output of executing a code
// cell inside a composable Workspace's persistent Python kernel.
type WorkspaceCodeExecutionResult struct {
	ContextID       string                       `json:"context_id"`
	WorkspaceID     string                       `json:"workspace_id"`
	Capability      Capability                   `json:"capability"`
	ProvidedBy      Capability                   `json:"provided_by"`
	SlotID          string                       `json:"slot_id"`
	ExecutionCount  int                          `json:"execution_count"`
	Result          string                       `json:"result,omitempty"`
	Stdout          string                       `json:"stdout"`
	Stderr          string                       `json:"stderr"`
	Truncated       bool                         `json:"truncated,omitempty"`
	TimedOut        bool                         `json:"timed_out,omitempty"`
	KernelRestarted bool                         `json:"kernel_restarted,omitempty"`
	DisplayData     []instance.CodeDisplayItem   `json:"display_data,omitempty"`
	Error           *instance.CodeExecutionError `json:"error,omitempty"`
	DurationMS      int64                        `json:"duration_ms"`
}

type slotCodeBinding struct {
	tenantID    string
	workspaceID string
	wsGen       uint64
	capability  Capability
	providedBy  Capability
	slotID      string
	slotGen     uint64
	kind        string
}

type slotInteractiveBridge struct {
	exec  SlotInteractiveExecutor
	mu    sync.RWMutex
	kinds map[string]string
}

func (b *slotInteractiveBridge) registerKind(slotID, kind string) {
	b.mu.Lock()
	b.kinds[slotID] = kind
	b.mu.Unlock()
}

func (b *slotInteractiveBridge) unregisterKind(slotID string) {
	b.mu.Lock()
	delete(b.kinds, slotID)
	b.mu.Unlock()
}

func (b *slotInteractiveBridge) clearAll() {
	b.mu.Lock()
	clear(b.kinds)
	b.mu.Unlock()
}

func (b *slotInteractiveBridge) StartInteractiveExec(ctx context.Context, slotID string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	b.mu.RLock()
	kind := b.kinds[slotID]
	b.mu.RUnlock()
	return b.exec.StartInteractiveInSlot(ctx, slotID, kind, req)
}

// WithSlotInteractiveExecutor enables Workspace-level stateful Python code
// interpreter contexts (/composable/workspaces/:id/code/contexts).
func WithSlotInteractiveExecutor(exec SlotInteractiveExecutor) ManagerOption {
	return func(m *Manager) {
		if exec != nil {
			m.slotInteractive = &slotInteractiveBridge{
				exec:  exec,
				kinds: make(map[string]string),
			}
		}
	}
}

func (m *Manager) ensureCodePool() (*instance.CodeKernelPool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slotInteractive == nil {
		return nil, ErrWorkspaceCodeUnsupported
	}
	if m.codePool == nil {
		pool := instance.NewCodeKernelPool(m.slotInteractive, m.clock)
		pool.SetOnEvict(func(slotID, contextID string) {
			m.mu.Lock()
			delete(m.codeBindings, contextID)
			remaining := false
			for _, b := range m.codeBindings {
				if b.slotID == slotID {
					remaining = true
					break
				}
			}
			bridge := m.slotInteractive
			m.mu.Unlock()
			if !remaining && bridge != nil {
				bridge.unregisterKind(slotID)
			}
		})
		m.codePool = pool
	}
	if m.codeBindings == nil {
		m.codeBindings = make(map[string]slotCodeBinding)
	}
	return m.codePool, nil
}

func (m *Manager) closeCodeContextsForSlot(slotID string) {
	if slotID == "" {
		return
	}
	m.mu.Lock()
	pool := m.codePool
	bridge := m.slotInteractive
	for ctxID, b := range m.codeBindings {
		if b.slotID == slotID {
			delete(m.codeBindings, ctxID)
		}
	}
	m.mu.Unlock()
	if pool != nil {
		pool.CloseTarget(slotID)
	}
	if bridge != nil {
		bridge.unregisterKind(slotID)
	}
}

func (m *Manager) closeCodeContextsForWorkspace(tenantID, workspaceID string) {
	wsKey := WorkspaceStoreKey(tenantID, workspaceID)
	m.mu.Lock()
	pool := m.codePool
	bridge := m.slotInteractive
	var slotIDs []string
	seen := make(map[string]struct{})
	for ctxID, b := range m.codeBindings {
		if WorkspaceStoreKey(b.tenantID, b.workspaceID) == wsKey {
			delete(m.codeBindings, ctxID)
			if _, dup := seen[b.slotID]; !dup {
				seen[b.slotID] = struct{}{}
				slotIDs = append(slotIDs, b.slotID)
			}
		}
	}
	m.mu.Unlock()
	for _, sid := range slotIDs {
		if pool != nil {
			pool.CloseTarget(sid)
		}
		if bridge != nil {
			bridge.unregisterKind(sid)
		}
	}
}

// CloseCodeContexts terminates every active stateful Python kernel managed by
// this Manager (called during graceful shutdown before closing the allocator
// and store).
func (m *Manager) CloseCodeContexts() {
	m.mu.Lock()
	pool := m.codePool
	bridge := m.slotInteractive
	clear(m.codeBindings)
	m.mu.Unlock()
	if pool != nil {
		pool.CloseAll()
	}
	if bridge != nil {
		bridge.clearAll()
	}
}

// CreateWorkspaceCodeContextForTenant starts a persistent stateful Python code
// interpreter context inside a running Workspace, automatically plugging in the
// target exec-capable capability slot (default "coding", or reusing "full") if
// not yet attached.
func (m *Manager) CreateWorkspaceCodeContextForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	spec instance.CodeContextSpec,
) (WorkspaceCodeContextInfo, error) {
	pool, err := m.ensureCodePool()
	if err != nil {
		return WorkspaceCodeContextInfo{}, err
	}
	if err := spec.Validate(); err != nil {
		return WorkspaceCodeContextInfo{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	targetCap := capability
	if strings.TrimSpace(string(targetCap)) == "" {
		targetCap = CapabilityCoding
	}
	if err := targetCap.Validate(); err != nil {
		return WorkspaceCodeContextInfo{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	// Pre-check exec eligibility BEFORE EnsureCapabilityForTenant so non-exec
	// capabilities (browser/desktop/vscode) can never spawn leaked containers.
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(targetCap))
	if err != nil {
		return WorkspaceCodeContextInfo{}, err
	}
	if err := validateExecControlSpec(targetSpec, "code interpreter contexts"); err != nil {
		return WorkspaceCodeContextInfo{}, err
	}

	ensured, err := m.EnsureCapabilityForTenant(ctx, tenantID, workspaceID, expectedWSGen, targetCap, AccessModeControl)
	if err != nil {
		return WorkspaceCodeContextInfo{}, err
	}

	providerSpec, err := m.Registry().GetEnabled(string(ensured.ProvidedBy))
	if err != nil {
		return WorkspaceCodeContextInfo{}, err
	}
	if err := validateExecControlSpec(providerSpec, "code interpreter contexts"); err != nil {
		return WorkspaceCodeContextInfo{}, err
	}

	unpin, ok := m.tryPinSlot(ensured.Slot.SlotID)
	if !ok {
		return WorkspaceCodeContextInfo{}, ErrSlotMissing
	}
	defer unpin()
	if !m.isSlotReadyInStore(ensured.TenantID, ensured.WorkspaceID, ensured.WorkspaceGeneration, ensured.ProvidedBy, ensured.Slot.SlotID, ensured.Slot.SlotGeneration) {
		return WorkspaceCodeContextInfo{}, ErrSlotMissing
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)

	m.slotInteractive.registerKind(ensured.Slot.SlotID, ensured.Slot.ResourceKind)
	info, err := pool.Create(ctx, ensured.Slot.SlotID, spec)
	if err != nil {
		if len(pool.List(ensured.Slot.SlotID)) == 0 {
			m.slotInteractive.unregisterKind(ensured.Slot.SlotID)
		}
		return WorkspaceCodeContextInfo{}, mapCodePoolError(err)
	}

	// Re-verify the owning workspace and slot did not detach or get destroyed
	// concurrently during kernel startup before committing the binding.
	wsCur, exists, checkErr := m.store.GetWorkspaceForTenantIfHealthy(ensured.TenantID, ensured.WorkspaceID)
	slotStillLive := checkErr == nil && exists && wsCur.State == WorkspaceReady && wsCur.Generation == ensured.WorkspaceGeneration
	if slotStillLive {
		s, ok := wsCur.Slots[string(ensured.ProvidedBy)]
		slotStillLive = ok && s != nil && s.State == SlotReady && s.SlotID == ensured.Slot.SlotID
	}
	if !slotStillLive {
		_ = pool.Delete(ensured.Slot.SlotID, info.ContextID)
		if len(pool.List(ensured.Slot.SlotID)) == 0 {
			m.slotInteractive.unregisterKind(ensured.Slot.SlotID)
		}
		return WorkspaceCodeContextInfo{}, ErrSlotMissing
	}

	m.mu.Lock()
	m.codeBindings[info.ContextID] = slotCodeBinding{
		tenantID:    ensured.TenantID,
		workspaceID: ensured.WorkspaceID,
		wsGen:       ensured.WorkspaceGeneration,
		capability:  targetCap,
		providedBy:  ensured.ProvidedBy,
		slotID:      ensured.Slot.SlotID,
		slotGen:     ensured.Slot.SlotGeneration,
		kind:        ensured.Slot.ResourceKind,
	}
	m.mu.Unlock()
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)

	return WorkspaceCodeContextInfo{
		ContextID:           info.ContextID,
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Capability:          targetCap,
		ProvidedBy:          ensured.ProvidedBy,
		SlotID:              ensured.Slot.SlotID,
		AutoAttached:        !ensured.Reused,
		Language:            info.Language,
		RuntimeVersion:      info.RuntimeVersion,
		Cwd:                 info.Cwd,
		ExecutionCount:      info.ExecutionCount,
		CreatedAt:           info.CreatedAt,
		LastUsedAt:          info.LastUsedAt,
	}, nil
}

// ListWorkspaceCodeContextsForTenant lists active stateful code interpreter
// contexts owned by tenantID inside workspaceID.
func (m *Manager) ListWorkspaceCodeContextsForTenant(tenantID, workspaceID string) ([]WorkspaceCodeContextInfo, error) {
	pool, err := m.ensureCodePool()
	if err != nil {
		return nil, err
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return nil, err
	}
	wsKey := WorkspaceStoreKey(ws.TenantID, ws.ID)

	m.mu.Lock()
	bindings := make(map[string]slotCodeBinding)
	slotIDs := make(map[string]struct{})
	for ctxID, b := range m.codeBindings {
		if WorkspaceStoreKey(b.tenantID, b.workspaceID) == wsKey {
			bindings[ctxID] = b
			slotIDs[b.slotID] = struct{}{}
		}
	}
	m.mu.Unlock()

	out := make([]WorkspaceCodeContextInfo, 0, len(bindings))
	for sid := range slotIDs {
		for _, info := range pool.List(sid) {
			b, ok := bindings[info.ContextID]
			if !ok {
				continue
			}
			out = append(out, WorkspaceCodeContextInfo{
				ContextID:           info.ContextID,
				WorkspaceID:         ws.ID,
				WorkspaceGeneration: ws.Generation,
				Capability:          b.capability,
				ProvidedBy:          b.providedBy,
				SlotID:              b.slotID,
				Language:            info.Language,
				RuntimeVersion:      info.RuntimeVersion,
				Cwd:                 info.Cwd,
				ExecutionCount:      info.ExecutionCount,
				CreatedAt:           info.CreatedAt,
				LastUsedAt:          info.LastUsedAt,
			})
		}
	}
	slices.SortFunc(out, func(a, b WorkspaceCodeContextInfo) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ContextID, b.ContextID)
	})
	return out, nil
}

func (m *Manager) lookupWorkspaceCodeBinding(tenantID, workspaceID, contextID string) (slotCodeBinding, WorkspaceState, error) {
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return slotCodeBinding{}, WorkspaceState{}, err
	}
	if ws.State != WorkspaceReady {
		return slotCodeBinding{}, WorkspaceState{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	m.mu.Lock()
	b, ok := m.codeBindings[contextID]
	m.mu.Unlock()
	if !ok || WorkspaceStoreKey(b.tenantID, b.workspaceID) != WorkspaceStoreKey(ws.TenantID, ws.ID) {
		return slotCodeBinding{}, WorkspaceState{}, fmt.Errorf("%w: code context %q", instance.ErrNotFound, contextID)
	}
	slot, slotExists := ws.Slots[b.providedBy]
	if !slotExists || slot.State != SlotReady || slot.SlotID != b.slotID {
		return slotCodeBinding{}, WorkspaceState{}, ErrSlotMissing
	}
	return b, ws, nil
}

// ExecuteWorkspaceCodeForTenant runs one code cell inside a persistent Python
// kernel belonging to tenantID's workspaceID.
func (m *Manager) ExecuteWorkspaceCodeForTenant(
	ctx context.Context,
	tenantID, workspaceID, contextID string,
	req instance.CodeExecuteRequest,
) (WorkspaceCodeExecutionResult, error) {
	pool, err := m.ensureCodePool()
	if err != nil {
		return WorkspaceCodeExecutionResult{}, err
	}
	b, ws, err := m.lookupWorkspaceCodeBinding(tenantID, workspaceID, contextID)
	if err != nil {
		return WorkspaceCodeExecutionResult{}, err
	}
	unpin, ok := m.tryPinSlot(b.slotID)
	if !ok {
		return WorkspaceCodeExecutionResult{}, ErrSlotMissing
	}
	defer unpin()
	if !m.isSlotReadyInStore(ws.TenantID, ws.ID, ws.Generation, b.providedBy, b.slotID, b.slotGen) {
		return WorkspaceCodeExecutionResult{}, ErrSlotMissing
	}
	m.TouchSlotActivity(ws.TenantID, ws.ID, b.providedBy)

	res, err := pool.Execute(ctx, b.slotID, contextID, req)
	if err != nil {
		if errors.Is(err, instance.ErrNotFound) {
			m.mu.Lock()
			delete(m.codeBindings, contextID)
			m.mu.Unlock()
		}
		return WorkspaceCodeExecutionResult{}, mapCodePoolError(err)
	}
	m.TouchSlotActivity(ws.TenantID, ws.ID, b.providedBy)
	return WorkspaceCodeExecutionResult{
		ContextID:       res.ContextID,
		WorkspaceID:     ws.ID,
		Capability:      b.capability,
		ProvidedBy:      b.providedBy,
		SlotID:          b.slotID,
		ExecutionCount:  res.ExecutionCount,
		Result:          res.Result,
		Stdout:          res.Stdout,
		Stderr:          res.Stderr,
		Truncated:       res.Truncated,
		TimedOut:        res.TimedOut,
		KernelRestarted: res.KernelRestarted,
		DisplayData:     res.DisplayData,
		Error:           res.Error,
		DurationMS:      res.DurationMS,
	}, nil
}

// ResetWorkspaceCodeContextForTenant restarts the underlying Python kernel for
// contextID, clearing memory state while keeping the context and slot alive.
func (m *Manager) ResetWorkspaceCodeContextForTenant(
	ctx context.Context,
	tenantID, workspaceID, contextID string,
) (WorkspaceCodeContextInfo, error) {
	pool, err := m.ensureCodePool()
	if err != nil {
		return WorkspaceCodeContextInfo{}, err
	}
	b, ws, err := m.lookupWorkspaceCodeBinding(tenantID, workspaceID, contextID)
	if err != nil {
		return WorkspaceCodeContextInfo{}, err
	}
	unpin, ok := m.tryPinSlot(b.slotID)
	if !ok {
		return WorkspaceCodeContextInfo{}, ErrSlotMissing
	}
	defer unpin()
	if !m.isSlotReadyInStore(ws.TenantID, ws.ID, ws.Generation, b.providedBy, b.slotID, b.slotGen) {
		return WorkspaceCodeContextInfo{}, ErrSlotMissing
	}
	m.TouchSlotActivity(ws.TenantID, ws.ID, b.providedBy)

	info, err := pool.Reset(ctx, b.slotID, contextID)
	if err != nil {
		if errors.Is(err, instance.ErrNotFound) {
			m.mu.Lock()
			delete(m.codeBindings, contextID)
			m.mu.Unlock()
		}
		return WorkspaceCodeContextInfo{}, mapCodePoolError(err)
	}
	m.TouchSlotActivity(ws.TenantID, ws.ID, b.providedBy)
	return WorkspaceCodeContextInfo{
		ContextID:           info.ContextID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          b.capability,
		ProvidedBy:          b.providedBy,
		SlotID:              b.slotID,
		Language:            info.Language,
		RuntimeVersion:      info.RuntimeVersion,
		Cwd:                 info.Cwd,
		ExecutionCount:      info.ExecutionCount,
		CreatedAt:           info.CreatedAt,
		LastUsedAt:          info.LastUsedAt,
	}, nil
}

// DeleteWorkspaceCodeContextForTenant terminates and removes contextID.
func (m *Manager) DeleteWorkspaceCodeContextForTenant(tenantID, workspaceID, contextID string) error {
	pool, err := m.ensureCodePool()
	if err != nil {
		return err
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return err
	}
	m.mu.Lock()
	b, ok := m.codeBindings[contextID]
	if ok && WorkspaceStoreKey(b.tenantID, b.workspaceID) == WorkspaceStoreKey(ws.TenantID, ws.ID) {
		delete(m.codeBindings, contextID)
	} else {
		ok = false
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: code context %q", instance.ErrNotFound, contextID)
	}
	if err := pool.Delete(b.slotID, contextID); err != nil {
		return mapCodePoolError(err)
	}
	if len(pool.List(b.slotID)) == 0 && m.slotInteractive != nil {
		m.slotInteractive.unregisterKind(b.slotID)
	}
	return nil
}

func mapCodePoolError(err error) error {
	switch {
	case errors.Is(err, instance.ErrCodeInterpreterUnsupported):
		return ErrWorkspaceCodeUnsupported
	case errors.Is(err, instance.ErrInvalidSpec):
		return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	case errors.Is(err, instance.ErrLimitExceeded):
		return fmt.Errorf("%w: %v", ErrCapacityExceeded, err)
	default:
		return err
	}
}

package composable

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable/planner"
)

// ErrSlotExecUnsupported is returned when the configured composable runtime
// cannot execute commands inside attached capability slots.
var ErrSlotExecUnsupported = errors.New("workspace slot command execution is not supported by the active runtime")

var errSlotNotIdle = errors.New("slot is active or superseded and cannot be reaped")

// SlotExecutor is a focused optional capability interface implemented by
// runtime drivers that can execute bounded commands inside a running
// composable capability slot container.
type SlotExecutor interface {
	ExecInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.ExecResult, error)
}

// EnsureCapabilityResult reports the outcome of an idempotent plug-and-play
// capability ensure call on a running Workspace.
type EnsureCapabilityResult struct {
	TenantID            string     `json:"-"`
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

// WithSlotActivityProbe registers an external probe (e.g. Web Gateway's or Live
// Authority's HasActiveSlot) that reports whether a slot currently holds live
// connections so the idle slot reaper never tears down an active session.
// Multiple WithSlotActivityProbe options are logically ORed together.
func WithSlotActivityProbe(probe func(slotID string, slotGen uint64) bool) ManagerOption {
	return func(m *Manager) {
		if probe == nil {
			return
		}
		if m.slotActiveProbe == nil {
			m.slotActiveProbe = probe
			return
		}
		prev := m.slotActiveProbe
		m.slotActiveProbe = func(slotID string, slotGen uint64) bool {
			return prev(slotID, slotGen) || probe(slotID, slotGen)
		}
	}
}

func isExecCapableSpec(spec CapabilitySpec) bool {
	return spec.Adapter == AdapterExec || slices.Contains(spec.CompositeProvides, PresetCoding)
}

func validateExecControlSpec(spec CapabilitySpec, purpose string) error {
	if !isExecCapableSpec(spec) {
		return fmt.Errorf("%w: capability %q (adapter %s) does not support %s", ErrInvalidWorkspace, spec.ID, spec.Adapter, purpose)
	}
	if !spec.SupportsAccessMode(AccessModeControl) {
		return fmt.Errorf("%w: capability %q does not support access_mode %q", ErrInvalidWorkspace, spec.ID, AccessModeControl)
	}
	return nil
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

func (m *Manager) clearReapingSlot(slotID string) {
	if slotID == "" {
		return
	}
	m.mu.Lock()
	delete(m.reapingSlots, slotID)
	m.mu.Unlock()
}

func (m *Manager) isSlotReadyInStore(tenantID, workspaceID string, wsGen uint64, capID Capability, slotID string, slotGen uint64) bool {
	wsCur, exists, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil || !exists || wsCur.State != WorkspaceReady || wsCur.Generation != wsGen {
		return false
	}
	s, ok := wsCur.Slots[string(capID)]
	if !ok || s == nil || s.State != SlotReady || s.SlotID != slotID {
		return false
	}
	if slotGen != 0 && s.SlotGeneration != slotGen {
		return false
	}
	return true
}

// tryPinSlotForGen atomically rejects slots already admitted to idle
// reclamation under m.mu, increments the local pin count, and acquires an
// optional distributed HA slot pin.
func (m *Manager) tryPinSlotForGen(ctx context.Context, slotID string, slotGen uint64, holderID string) (func(), bool) {
	if m == nil || slotID == "" {
		return func() {}, true
	}
	unpinLocal, ok := m.tryPinSlot(slotID)
	if !ok {
		return nil, false
	}
	hasRemote := false
	if m.haCoord != nil && slotGen > 0 {
		if holderID == "" {
			if id, err := randomSlotID(); err == nil {
				holderID = "pin-" + id
			} else {
				holderID = fmt.Sprintf("pin-%d", m.clock().UnixNano())
			}
		}
		if err := m.haCoord.AcquireSlotPin(ctx, slotID, slotGen, holderID, 0); err == nil {
			hasRemote = true
		}
	}
	var released bool
	return func() {
		if released {
			return
		}
		released = true
		unpinLocal()
		if hasRemote {
			_ = m.haCoord.ReleaseSlotPin(context.Background(), slotID, slotGen, holderID)
		}
	}, true
}

// PinSlotForGen increments both the in-memory idle-reaper pin count AND (when
// an HA coordinator is configured) a distributed PostgreSQL slot pin so peer
// replicas' idle reapers never tear down a slot while a remote exec/stream is
// active (ADR 0066 M04).
func (m *Manager) PinSlotForGen(ctx context.Context, slotID string, slotGen uint64, holderID string) func() {
	if m == nil || slotID == "" {
		return func() {}
	}
	unpinLocal := m.pinSlot(slotID)
	hasRemote := false
	if m.haCoord != nil && slotGen > 0 {
		if holderID == "" {
			if id, err := randomSlotID(); err == nil {
				holderID = "pin-" + id
			} else {
				holderID = fmt.Sprintf("pin-%d", m.clock().UnixNano())
			}
		}
		if err := m.haCoord.AcquireSlotPin(ctx, slotID, slotGen, holderID, 0); err == nil {
			hasRemote = true
		}
	}
	var released bool
	return func() {
		if released {
			return
		}
		released = true
		unpinLocal()
		if hasRemote {
			_ = m.haCoord.ReleaseSlotPin(context.Background(), slotID, slotGen, holderID)
		}
	}
}

// PinSlot increments the in-memory idle-reaper pin count for slotID and
// returns an idempotent unpin function. Used by bounded long-running slot
// consumers (such as active bypass recordings) to prevent idle reclamation
// while capture is active.
func (m *Manager) PinSlot(slotID string) func() {
	if m == nil {
		return func() {}
	}
	return m.pinSlot(slotID)
}

func (m *Manager) tryPinSlot(slotID string) (func(), bool) {
	if slotID == "" {
		return func() {}, true
	}
	m.mu.Lock()
	if _, reaping := m.reapingSlots[slotID]; reaping {
		m.mu.Unlock()
		return nil, false
	}
	if m.slotPins == nil {
		m.slotPins = make(map[string]int)
	}
	m.slotPins[slotID]++
	m.mu.Unlock()
	released := false
	return func() {
		m.mu.Lock()
		if !released {
			released = true
			if n := m.slotPins[slotID]; n <= 1 {
				delete(m.slotPins, slotID)
			} else {
				m.slotPins[slotID] = n - 1
			}
		}
		m.mu.Unlock()
	}, true
}

func (m *Manager) pinSlot(slotID string) func() {
	if slotID == "" {
		return func() {}
	}
	m.mu.Lock()
	if m.slotPins == nil {
		m.slotPins = make(map[string]int)
	}
	m.slotPins[slotID]++
	m.mu.Unlock()
	released := false
	return func() {
		m.mu.Lock()
		if !released {
			released = true
			if n := m.slotPins[slotID]; n <= 1 {
				delete(m.slotPins, slotID)
			} else {
				m.slotPins[slotID] = n - 1
			}
		}
		m.mu.Unlock()
	}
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
// running enabled composite slot whose composite_provides covers capName, or
// hot-attaching capName as a plug-in slot on the shared WorkspaceSession.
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
	// Fail closed on unknown or disabled capabilities before checking direct or
	// composite slots (preserving P0-06 Registry invariants).
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(capName))
	if err != nil {
		return EnsureCapabilityResult{}, err
	}
	if requestedMode != "" {
		if !requestedMode.IsValid() {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: invalid access_mode %q (must be view or control)", ErrInvalidWorkspace, requestedMode)
		}
		if !targetSpec.SupportsAccessMode(requestedMode) {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: capability %q does not support access_mode %q", ErrInvalidWorkspace, targetSpec.ID, requestedMode)
		}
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

	// Delegate deterministic activation selection (direct reuse -> composite reuse
	// -> on-demand cold attach) to the pure planner package (ADR 0066).
	readyCandidates := make([]planner.ReadySlotCandidate, 0, len(ws.Slots))
	for _, candidate := range ws.Slots {
		if candidate == nil || candidate.State != SlotReady {
			continue
		}
		spec, enabledErr := reg.GetEnabled(candidate.CapabilityID)
		mode := candidate.EffectiveAccessMode()
		readyCandidates = append(readyCandidates, planner.ReadySlotCandidate{
			CapabilityID:      candidate.CapabilityID,
			AccessMode:        string(mode),
			CompositeProvides: spec.CompositeProvides,
			// Composite providers must remain enabled AND continue supporting
			// their persisted slot access_mode after live Registry reloads.
			Enabled: enabledErr == nil && spec.SupportsAccessMode(mode),
		})
	}
	plan, planErr := planner.PlanActivation(planner.ActivationInput{
		RequestedCapability: string(capName),
		RequestedAccessMode: string(requestedMode),
		ReadySlots:          readyCandidates,
	})
	if planErr != nil {
		if errors.Is(planErr, planner.ErrAccessModeConflict) {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: %v", ErrWorkspaceBusy, planErr)
		}
		if errors.Is(planErr, planner.ErrAmbiguousProvider) {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: %v", ErrAmbiguousProvider, planErr)
		}
		return EnsureCapabilityResult{}, planErr
	}
	if plan.Reused {
		providerCap := Capability(plan.ProvidedBy)
		providerSlot := ws.Slots[plan.ProvidedBy]
		if plan.Kind == planner.ActivateReuse && !targetSpec.SupportsAccessMode(providerSlot.EffectiveAccessMode()) {
			return EnsureCapabilityResult{}, fmt.Errorf(
				"%w: slot %q is attached in access_mode=%s which is no longer supported; detach before reusing",
				ErrWorkspaceBusy, targetSpec.ID, providerSlot.EffectiveAccessMode(),
			)
		}
		m.mu.Lock()
		ensureHook := m.testHookBeforeEnsureReuse
		m.mu.Unlock()
		if ensureHook != nil {
			ensureHook(providerCap)
		}
		unpin, ok := m.tryPinSlot(providerSlot.SlotID)
		if !ok {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: slot %q is being reclaimed", ErrWorkspaceBusy, providerCap)
		}
		defer unpin()
		if !m.isSlotReadyInStore(ws.TenantID, ws.ID, ws.Generation, providerCap, providerSlot.SlotID, providerSlot.SlotGeneration) {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: slot %q is no longer ready", ErrWorkspaceBusy, providerCap)
		}
		m.TouchSlotActivity(ws.TenantID, ws.ID, providerCap)
		return EnsureCapabilityResult{
			TenantID:            ws.TenantID,
			WorkspaceID:         ws.ID,
			WorkspaceGeneration: ws.Generation,
			RequestedCapability: capName,
			ProvidedBy:          providerCap,
			Reused:              true,
			Slot:                slotFromPersisted(providerSlot),
		}, nil
	}

	// 3. On-demand plug-in attach onto the running Workspace's shared session.
	slot, err := m.AttachSlotWithAccessMode(ctx, ws.TenantID, ws.ID, ws.Generation, capName, requestedMode)
	if err != nil {
		return EnsureCapabilityResult{}, err
	}
	m.TouchSlotActivity(ws.TenantID, ws.ID, capName)
	return EnsureCapabilityResult{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		RequestedCapability: capName,
		ProvidedBy:          capName,
		Reused:              false,
		Slot:                slot,
	}, nil
}

// ExecInWorkspaceForTenant executes a bounded command inside a running
// Workspace by automatically ensuring the target exec-capable slot (defaulting
// to "coding") is attached—reusing an existing direct or composite slot, or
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
	if err := targetCap.Validate(); err != nil {
		return WorkspaceExecResult{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	// Pre-check exec eligibility BEFORE EnsureCapabilityForTenant so non-exec
	// capabilities (browser/desktop/vscode) can never spawn leaked containers.
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(targetCap))
	if err != nil {
		return WorkspaceExecResult{}, err
	}
	if err := validateExecControlSpec(targetSpec, "command execution"); err != nil {
		return WorkspaceExecResult{}, err
	}

	ensured, err := m.EnsureCapabilityForTenant(ctx, tenantID, workspaceID, expectedWSGen, targetCap, AccessModeControl)
	if err != nil {
		return WorkspaceExecResult{}, err
	}

	providerSpec, err := m.Registry().GetEnabled(string(ensured.ProvidedBy))
	if err != nil {
		return WorkspaceExecResult{}, err
	}
	if err := validateExecControlSpec(providerSpec, "command execution"); err != nil {
		return WorkspaceExecResult{}, err
	}

	unpin, ok := m.tryPinSlotForGen(ctx, ensured.Slot.SlotID, ensured.Slot.SlotGeneration, "")
	if !ok {
		return WorkspaceExecResult{}, ErrSlotMissing
	}
	defer unpin()
	if !m.isSlotReadyInStore(ensured.TenantID, ensured.WorkspaceID, ensured.WorkspaceGeneration, ensured.ProvidedBy, ensured.Slot.SlotID, ensured.Slot.SlotGeneration) {
		return WorkspaceExecResult{}, ErrSlotMissing
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)

	execCtx, cancel := context.WithTimeout(ctx, req.Timeout())
	defer cancel()
	execRes, err := m.slotExec.ExecInSlot(execCtx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, req)
	if err != nil {
		return WorkspaceExecResult{}, err
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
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

// effectiveSlotIdleTTL resolves the effective idle reclamation threshold for
// capID when the idle reaper is enabled (defaultIdleTTL > 0). A positive
// per-capability IdleDetachTTL overrides defaultIdleTTL for that capability
// (either shorter or longer); otherwise defaultIdleTTL applies.
func effectiveSlotIdleTTL(reg *Registry, capID string, defaultIdleTTL time.Duration) time.Duration {
	if defaultIdleTTL <= 0 {
		return 0
	}
	if ttl, ok := reg.IdleDetachTTL(capID); ok && ttl > 0 {
		return ttl
	}
	return defaultIdleTTL
}

// detachSlotIfIdle verifies under the Store transaction and leaf lock m.mu
// that (expectedSlotID, expectedSlotGen) is still Ready, has no active external
// Gateway/Live/Recording streams (probed outside m.mu), has no local pins, and
// remains idle past its effective TTL (linearized under m.mu with
// ReloadRegistry publication) before atomically marking the slot in
// m.reapingSlots (blocking concurrent tryPinSlot admissions) and transitioning
// persisted state to SlotRemoving.
func (m *Manager) detachSlotIfIdle(
	ctx context.Context,
	tenantID, workspaceID string,
	wsGen uint64,
	capName Capability,
	expectedSlotID string,
	expectedSlotGen uint64,
	idleTTL time.Duration,
) (bool, error) {
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		if errors.Is(err, ErrWorkspaceBusy) {
			return false, nil
		}
		return false, err
	}
	defer releaseOp()

	// Check distributed slot pins BEFORE transitioning to SlotRemoving so an
	// idle reaper on Replica B never tears down a slot pinned by a live exec or
	// proxy stream on Replica A (ADR 0066 M04). Fail closed on DB errors.
	if m.haCoord != nil {
		pinned, pinErr := m.haCoord.HasActiveSlotPins(ctx, expectedSlotID, expectedSlotGen)
		if pinErr != nil {
			return false, fmt.Errorf("check HA slot pins for %s: %w", expectedSlotID, pinErr)
		}
		if pinned {
			return false, nil
		}
	}

	capID := string(capName)
	var (
		wsTenantID    string
		wsOwner       string
		sessID        string
		target        *PersistedSlot
		markedReaping bool
	)
	defer func() {
		if markedReaping {
			m.clearReapingSlot(expectedSlotID)
		}
	}()

	err = m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			return ErrWorkspaceMissing
		}
		if ws.Generation != wsGen {
			return ErrStaleGeneration
		}
		if ws.State != WorkspaceReady {
			return ErrWorkspaceBusy
		}
		slot, exists := ws.Slots[capID]
		if !exists || slot == nil || slot.State != SlotReady {
			return ErrSlotMissing
		}
		if slot.SlotID != expectedSlotID || slot.SlotGeneration != expectedSlotGen {
			return errSlotNotIdle
		}
		// Never reap a host slot while dependent slots still reference it (H05).
		for otherCap, other := range ws.Slots {
			if other == nil || otherCap == capID || other.State == SlotRemoved {
				continue
			}
			if other.RuntimeRef != nil && other.RuntimeRef.HostSlotID != "" && other.RuntimeRef.HostSlotID == slot.SlotID {
				return errSlotNotIdle
			}
		}

		// Probe external streams (Gateway/Live/Recording/PreviewBroker) outside m.mu.
		m.mu.Lock()
		probe := m.slotActiveProbe
		hook := m.testHookBeforeIdleDecision
		m.mu.Unlock()
		if probe != nil && probe(expectedSlotID, expectedSlotGen) {
			return errSlotNotIdle
		}
		if hook != nil {
			hook(capName)
		}

		// Atomically verify pins, activity, and effective TTL (linearized with
		// ReloadRegistry under m.mu) and mark expectedSlotID as reaping before
		// releasing m.mu so no concurrent consumer can admit a new pin.
		now := m.clock().UTC()
		m.mu.Lock()
		pinned := m.slotPins[expectedSlotID] > 0
		lastUsed := slot.CreatedAt
		if tracked, ok := m.slotActivity[slotActivityKey(ws.TenantID, ws.ID, capName)]; ok && tracked.After(lastUsed) {
			lastUsed = tracked
		}
		effectiveTTL := effectiveSlotIdleTTL(m.Registry(), capID, idleTTL)
		if effectiveTTL <= 0 || pinned || now.Sub(lastUsed) < effectiveTTL {
			m.mu.Unlock()
			return errSlotNotIdle
		}
		if m.reapingSlots == nil {
			m.reapingSlots = make(map[string]struct{})
		}
		m.reapingSlots[expectedSlotID] = struct{}{}
		markedReaping = true
		m.mu.Unlock()

		wsTenantID = ws.TenantID
		wsOwner = ws.OwnerSubject
		sessID = ws.SessionID
		slot.State = SlotRemoving
		if slot.TeardownStartedAt.IsZero() {
			slot.TeardownStartedAt = now
		}
		slot.UpdatedAt = now
		ws.UpdatedAt = now
		target = cloneSlot(slot)
		return nil
	})
	if err != nil {
		if errors.Is(err, errSlotNotIdle) {
			return false, nil
		}
		return false, err
	}

	storeCtx := context.WithoutCancel(ctx)
	if err := m.teardownSlot(ctx, storeCtx, slotTeardownContext{
		TenantID:     wsTenantID,
		OwnerSubject: wsOwner,
		WorkspaceID:  workspaceID,
		WorkspaceGen: wsGen,
		SessionID:    sessID,
	}, target, slotTeardownOptions{
		RevokeLive:     true,
		EmitUsage:      true,
		ReleaseQuota:   true,
		QuotaCommitted: true,
		DestroyErrCode: "idle_reap_destroy_failed",
		UsageErrCode:   "usage_meter_failed",
		ErrPrefix:      fmt.Sprintf("reap idle %s slot", capID),
		TeardownAt:     m.clock().UTC(),
	}); err != nil {
		return false, err
	}
	return true, nil
}

// ReapIdleSlots detaches ready capability slots that have been idle longer than
// their effective TTL (per-capability IdleDetachTTL when > 0, otherwise global
// idleTTL), skipping any capabilities listed in protectedCaps (e.g. the
// lightweight base "coding" slot), any slot with in-flight exec/code pins, and
// any slot with active Web Gateway connections. Passing idleTTL <= 0 disables
// reaping.
func (m *Manager) ReapIdleSlots(ctx context.Context, idleTTL time.Duration, protectedCaps []Capability) ([]ReapedSlot, error) {
	if idleTTL <= 0 {
		return nil, nil
	}
	if err := m.checkRecovered(); err != nil {
		return nil, err
	}
	m.reapMu.Lock()
	defer m.reapMu.Unlock()

	protected := make(map[Capability]struct{}, len(protectedCaps))
	for _, c := range protectedCaps {
		protected[c] = struct{}{}
	}

	reg := m.Registry()
	now := m.clock().UTC()
	workspaces, err := m.store.ListWorkspacesIfHealthy()
	if err != nil {
		return nil, err
	}

	// Snapshot in-memory pins, activity, and probe reference under a brief lock,
	// then release m.mu BEFORE invoking external probes or scanning workspaces
	// to avoid lock inversion (matching observe.go).
	m.mu.Lock()
	probe := m.slotActiveProbe
	pinsCopy := make(map[string]int, len(m.slotPins))
	for k, v := range m.slotPins {
		pinsCopy[k] = v
	}
	activityCopy := make(map[string]time.Time, len(m.slotActivity))
	for k, v := range m.slotActivity {
		activityCopy[k] = v
	}
	m.mu.Unlock()

	type candidate struct {
		tenantID    string
		workspaceID string
		wsGen       uint64
		capID       Capability
		slotID      string
		slotGen     uint64
		idleFor     time.Duration
	}
	var toReap []candidate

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
			if pinsCopy[slot.SlotID] > 0 {
				continue
			}
			if probe != nil && probe(slot.SlotID, slot.SlotGeneration) {
				continue
			}
			slotTTL := effectiveSlotIdleTTL(reg, slot.CapabilityID, idleTTL)
			if slotTTL <= 0 {
				continue
			}
			lastUsed := slot.CreatedAt
			if tracked, ok := activityCopy[slotActivityKey(ws.TenantID, ws.ID, capID)]; ok && tracked.After(lastUsed) {
				lastUsed = tracked
			}
			idleFor := now.Sub(lastUsed)
			if idleFor >= slotTTL {
				toReap = append(toReap, candidate{
					tenantID:    ws.TenantID,
					workspaceID: ws.ID,
					wsGen:       ws.Generation,
					capID:       capID,
					slotID:      slot.SlotID,
					slotGen:     slot.SlotGeneration,
					idleFor:     idleFor,
				})
			}
		}
	}

	var (
		reaped []ReapedSlot
		errs   []error
	)
	for _, item := range toReap {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		didReap, err := m.detachSlotIfIdle(ctx, item.tenantID, item.workspaceID, item.wsGen, item.capID, item.slotID, item.slotGen, idleTTL)
		if err != nil {
			if errors.Is(err, ErrSlotMissing) || errors.Is(err, ErrWorkspaceMissing) || errors.Is(err, ErrStaleGeneration) || errors.Is(err, ErrWorkspaceBusy) {
				continue
			}
			errs = append(errs, fmt.Errorf("reap idle slot %s/%s: %w", item.workspaceID, item.capID, err))
			continue
		}
		if !didReap {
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

// StartIdleReaper runs ReapIdleSlots periodically on a fixed interval until the
// returned stop function is called or ctx is cancelled. Calling the returned
// stop function cancels the loop and blocks until any in-flight sweep exits.
func (m *Manager) StartIdleReaper(ctx context.Context, interval, idleTTL time.Duration, protectedCaps []Capability) func() {
	if interval <= 0 || idleTTL <= 0 {
		return func() {}
	}
	return m.StartAdaptiveIdleReaper(ctx, idleTTL, protectedCaps, func(*Registry, time.Duration) time.Duration {
		return interval
	})
}

// StartAdaptiveIdleReaper runs ReapIdleSlots periodically and dynamically
// resets the running ticker whenever ReloadRegistry publishes a new Registry
// whose computed sweep interval differs from the current interval.
func (m *Manager) StartAdaptiveIdleReaper(
	ctx context.Context,
	idleTTL time.Duration,
	protectedCaps []Capability,
	intervalFn func(*Registry, time.Duration) time.Duration,
) func() {
	if idleTTL <= 0 || intervalFn == nil {
		return func() {}
	}
	runCtx, cancel := context.WithCancel(ctx)
	notify := make(chan struct{}, 1)
	// Subscribe to reloadNotify AND snapshot the initial Registry in the same
	// m.mu critical section so a concurrent ReloadRegistry between initial
	// interval computation and subscription can never be missed.
	m.mu.Lock()
	if m.reloadNotify == nil {
		m.reloadNotify = make(map[chan struct{}]struct{})
	}
	m.reloadNotify[notify] = struct{}{}
	initialReg := m.Registry()
	m.mu.Unlock()

	curInterval := intervalFn(initialReg, idleTTL)
	if curInterval <= 0 {
		m.mu.Lock()
		delete(m.reloadNotify, notify)
		m.mu.Unlock()
		cancel()
		return func() {}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			m.mu.Lock()
			delete(m.reloadNotify, notify)
			m.mu.Unlock()
		}()
		ticker := time.NewTicker(curInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-notify:
				nextInterval := intervalFn(m.Registry(), idleTTL)
				if nextInterval > 0 && nextInterval != curInterval {
					curInterval = nextInterval
					ticker.Reset(curInterval)
				}
			case <-ticker.C:
				_, _ = m.ReapIdleSlots(runCtx, idleTTL, protectedCaps)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

package composable

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

func (m *Manager) lockWorkspaceSession(key string) func() {
	m.sessionLocksMu.Lock()
	lk := m.sessionLocks[key]
	if lk == nil {
		lk = &wsSessionLock{}
		m.sessionLocks[key] = lk
	}
	lk.refs++
	m.sessionLocksMu.Unlock()

	lk.mu.Lock()
	return func() {
		lk.mu.Unlock()
		m.sessionLocksMu.Lock()
		lk.refs--
		if lk.refs == 0 {
			delete(m.sessionLocks, key)
		}
		m.sessionLocksMu.Unlock()
	}
}

func (m *Manager) registerInFlightAlloc(tenantID, wsID string, wsGen uint64, parent context.Context) (context.Context, func()) {
	allocCtx, cancel := context.WithCancel(parent)
	h := &inflightAllocHandle{cancel: cancel, done: make(chan struct{})}
	key := wsAllocKey{tenantID: tenantID, workspaceID: wsID, wsGen: wsGen}

	m.mu.Lock()
	if m.activeAlloc[key] == nil {
		m.activeAlloc[key] = make(map[*inflightAllocHandle]struct{})
	}
	m.activeAlloc[key][h] = struct{}{}
	m.mu.Unlock()

	return allocCtx, func() {
		cancel()
		m.mu.Lock()
		if set := m.activeAlloc[key]; set != nil {
			delete(set, h)
			if len(set) == 0 {
				delete(m.activeAlloc, key)
			}
		}
		m.mu.Unlock()
		close(h.done)
	}
}

func (m *Manager) cancelAndWaitInFlightAllocs(tenantID, wsID string, wsGen uint64) {
	key := wsAllocKey{tenantID: tenantID, workspaceID: wsID, wsGen: wsGen}
	m.mu.Lock()
	var handles []*inflightAllocHandle
	if set := m.activeAlloc[key]; set != nil {
		for h := range set {
			handles = append(handles, h)
		}
	}
	m.mu.Unlock()

	for _, h := range handles {
		h.cancel()
	}
	for _, h := range handles {
		<-h.done
	}
}

func (m *Manager) waitRemoteWorkspaceOpsZero(ctx context.Context, tenantID, workspaceID string, wsGen uint64) error {
	if m.haCoord == nil {
		return nil
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		n, err := m.haCoord.CountActiveWorkspaceOps(ctx, tenantID, workspaceID, wsGen)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %d remote workspace operations still active", ctx.Err(), n)
		case <-ticker.C:
		}
	}
}

// CreateWorkspace creates a durable Workspace, persists Creating intent FIRST
// (before acquiring any WorkspaceSession), lazily opens a WorkspaceSession ONLY
// if any capability requires a workspace mount (P0-4, P1-03), allocates all
// requested initial slots, and publishes WorkspaceReady only after all succeed.
func (m *Manager) CreateWorkspace(ctx context.Context, spec WorkspaceSpec) (WorkspaceState, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceState{}, err
	}
	if err := spec.Validate(); err != nil {
		return WorkspaceState{}, err
	}
	resolvedTenant, releaseOp, err := m.enterWorkspaceOperation(ctx, spec.TenantID, spec.ID)
	if err != nil {
		return WorkspaceState{}, err
	}
	defer releaseOp()
	spec.TenantID = resolvedTenant
	releaseHALease, err := m.acquireWorkspaceHALeaseIfUnowned(ctx, spec.TenantID, spec.ID)
	if err != nil {
		return WorkspaceState{}, err
	}
	defer releaseHALease()
	if spec.NetworkPolicyRef != "" {
		if _, ok := m.networkPolicies[spec.NetworkPolicyRef]; !ok {
			return WorkspaceState{}, fmt.Errorf("%w: unknown network_policy_ref %q", ErrInvalidWorkspace, spec.NetworkPolicyRef)
		}
		if !m.egressEnabled {
			return WorkspaceState{}, ErrNetworkPolicyUnsupported
		}
	}

	reg := m.Registry()
	policy := reg.Policy()
	seen := make(map[Capability]struct{}, len(spec.Capabilities))
	var uniqueSpecs []CapabilitySpec
	var requestedMem int64
	needsStorageMount := false
	for _, capName := range spec.Capabilities {
		if _, dup := seen[capName]; dup {
			continue
		}
		seen[capName] = struct{}{}
		compiled, err := reg.GetEnabled(string(capName))
		if err != nil {
			return WorkspaceState{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
		uniqueSpecs = append(uniqueSpecs, compiled)
		requestedMem += compiled.MemoryBytes
		if compiled.WorkspaceMountMode != MountNone {
			needsStorageMount = true
		}
	}
	if len(uniqueSpecs) > policy.MaxWorkspaceSlots {
		return WorkspaceState{}, fmt.Errorf("%w: initial slot count %d exceeds workspace ceiling %d", ErrCapacityExceeded, len(uniqueSpecs), policy.MaxWorkspaceSlots)
	}
	if requestedMem > policy.MaxWorkspaceMemoryBytes {
		return WorkspaceState{}, fmt.Errorf("%w: initial memory %d exceeds workspace ceiling %d", ErrCapacityExceeded, requestedMem, policy.MaxWorkspaceMemoryBytes)
	}

	vol := spec.SharedVolume
	if m.sessionHook == nil && vol == "" {
		vol = "ws-" + spec.ID
	}

	// Step 1: Persist WorkspaceCreating FIRST before opening any storage Session (P0-4).
	now := m.clock()
	wsKey := WorkspaceStoreKey(spec.TenantID, spec.ID)
	var wsGen uint64
	err = m.store.TransactFullIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error {
		if _, exists := wss[wsKey]; exists {
			return ErrWorkspaceExists
		}
		totalSlots, totalMem := aggregateUsage(wss, len(quarantined))
		if totalSlots+len(uniqueSpecs) > policy.MaxTotalSlots {
			return fmt.Errorf("%w: total slot ceiling %d exceeded", ErrCapacityExceeded, policy.MaxTotalSlots)
		}
		if totalMem+requestedMem > policy.MaxTotalMemoryBytes {
			return fmt.Errorf("%w: total memory ceiling %d exceeded", ErrCapacityExceeded, policy.MaxTotalMemoryBytes)
		}
		prevGen := nextGen[wsKey]
		if legacyGen := nextGen[spec.ID]; legacyGen > prevGen {
			prevGen = legacyGen
		}
		if prevGen == math.MaxUint64 {
			return fmt.Errorf("%w: workspace generation overflow", ErrWorkspaceBusy)
		}
		wsGen = prevGen + 1
		nextGen[wsKey] = wsGen
		wss[wsKey] = &PersistedWorkspace{
			ID:                 spec.ID,
			OwnerSubject:       spec.OwnerSubject,
			TenantID:           spec.TenantID,
			Generation:         wsGen,
			SharedVolume:       vol,
			NetworkID:          spec.NetworkID,
			NetworkPolicyRef:   spec.NetworkPolicyRef,
			QuotaReservationID: workspaceQuotaReservationID(spec.TenantID, spec.ID, wsGen),
			State:              WorkspaceCreating,
			NextSlotGen:        0,
			Slots:              make(map[string]*PersistedSlot, len(uniqueSpecs)),
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		return nil
	})
	if err != nil {
		return WorkspaceState{}, err
	}

	// Reserve workspace-tier quota before opening storage or runtime slots (ADR 0061).
	if qErr := m.reserveWorkspaceQuota(ctx, spec.TenantID, spec.OwnerSubject, spec.ID, wsGen); qErr != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return WorkspaceState{}, errors.Join(qErr, compErr)
	}

	// Step 2: Open WorkspaceSession lazily ONLY if an initial capability mounts the workspace (P1-03).
	if needsStorageMount {
		sessCtx, unregisterSess := m.registerInFlightAlloc(spec.TenantID, spec.ID, wsGen, ctx)
		_, _, sessErr := m.ensureWorkspaceSession(sessCtx, spec.TenantID, spec.ID, wsGen, true)
		unregisterSess()
		if sessErr != nil {
			compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
			return WorkspaceState{}, errors.Join(fmt.Errorf("open workspace session: %w", sessErr), compErr)
		}
	}

	// Step 3: Allocate every initial slot.
	for _, capSpec := range uniqueSpecs {
		if _, err := m.allocateSlotForWorkspace(ctx, spec.TenantID, spec.ID, wsGen, capSpec, capSpec.DefaultAccessMode, true); err != nil {
			compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
			return WorkspaceState{}, errors.Join(fmt.Errorf("attach initial %s slot: %w", capSpec.ID, err), compErr)
		}
	}

	// H1: Commit workspace quota BEFORE publishing WorkspaceReady so expired
	// reservations or store failures fail closed and roll back cleanly!
	if qErr := m.commitWorkspaceQuota(ctx, spec.TenantID, spec.ID, wsGen); qErr != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return WorkspaceState{}, errors.Join(fmt.Errorf("commit workspace quota: %w", qErr), compErr)
	}

	// Step 4: Publish WorkspaceReady only after ALL initial slots and quota commit succeed.
	if err := m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != wsGen || cur.State != WorkspaceCreating {
			return ErrStaleGeneration
		}
		cur.State = WorkspaceReady
		cur.UpdatedAt = m.clock()
		return nil
	}); err != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return WorkspaceState{}, errors.Join(err, compErr)
	}
	m.observeWorkspaceActivated()

	return m.snapshotExactForTenant(spec.TenantID, spec.ID)
}

func (m *Manager) ensureWorkspaceSession(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, allowCreating bool) (string, string, error) {
	if m.sessionHook == nil {
		ws, ok, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
		if err != nil {
			return "", "", err
		}
		if !ok || ws.TenantID != tenantID || ws.Generation != expectedWSGen {
			return "", "", ErrStaleGeneration
		}
		return "", ws.SharedVolume, nil
	}

	wsInit, ok, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
	if err != nil {
		return "", "", err
	}
	if !ok || wsInit.TenantID != tenantID {
		return "", "", ErrWorkspaceMissing
	}
	wsKey := WorkspaceStoreKey(wsInit.TenantID, workspaceID)
	unlockSession := m.lockWorkspaceSession(wsKey)
	defer unlockSession()

	ws, ok, err := m.store.GetWorkspaceExactIfHealthy(wsInit.TenantID, workspaceID)
	if err != nil {
		return "", "", err
	}
	if !ok || ws.TenantID != tenantID {
		return "", "", ErrWorkspaceMissing
	}
	if ws.Generation != expectedWSGen {
		return "", "", ErrStaleGeneration
	}
	if ws.State != WorkspaceReady && !(allowCreating && ws.State == WorkspaceCreating) {
		return "", "", fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID != "" {
		return ws.SessionID, ws.SharedVolume, nil
	}

	sessID, physVol, err := m.sessionHook.OpenSession(ctx, ws.ID, ws.OwnerSubject, ws.TenantID)
	if err != nil {
		return "", "", err
	}

	err = m.store.TransactIfHealthy(context.WithoutCancel(ctx), func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != expectedWSGen || (tenantID != "" && cur.TenantID != tenantID) {
			return ErrStaleGeneration
		}
		if cur.State != WorkspaceReady && !(allowCreating && cur.State == WorkspaceCreating) {
			return ErrStaleGeneration
		}
		if cur.SessionID != "" {
			return ErrStaleGeneration
		}
		cur.SessionID = sessID
		cur.SharedVolume = physVol
		cur.UpdatedAt = m.clock()
		return nil
	})
	if err != nil {
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
		_ = m.sessionHook.CloseSession(compCtx, sessID)
		cancel()
		return "", "", err
	}
	return sessID, physVol, nil
}

func (m *Manager) rollbackCreatingWorkspace(ctx context.Context, tenantID, workspaceID string, wsGen uint64) error {
	compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
	defer cancel()

	wsKey := WorkspaceStoreKey(tenantID, workspaceID)
	var errs []error
	// Transition to Destroying FIRST and wait for any in-flight allocations to drain (P0-3, P1-B).
	if err := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != wsGen {
			return nil
		}
		cur.State = WorkspaceDestroying
		cur.UpdatedAt = m.clock()
		return nil
	}); err != nil {
		errs = append(errs, fmt.Errorf("rollback transition destroying: %w", err))
	}

	m.cancelAndWaitInFlightAllocs(tenantID, workspaceID, wsGen)

	var (
		ws     *PersistedWorkspace
		exists bool
	)
	if reader, ok := m.store.(ErrorAwareStateReader); ok {
		var readErr error
		ws, exists, readErr = reader.GetWorkspaceExactContext(compCtx, tenantID, workspaceID)
		if readErr != nil {
			errs = append(errs, fmt.Errorf("rollback read workspace: %w", readErr))
			return errors.Join(errs...)
		}
	} else {
		ws, exists = m.store.GetWorkspaceExact(tenantID, workspaceID)
	}
	if !exists || ws.Generation != wsGen {
		return errors.Join(errs...)
	}
	sessionID := ws.SessionID
	var slotsToClean []*PersistedSlot
	for _, s := range ws.Slots {
		if s.State != SlotRemoved {
			slotsToClean = append(slotsToClean, cloneSlot(s))
		}
	}

	tdWS := slotTeardownContext{
		TenantID:     tenantID,
		OwnerSubject: ws.OwnerSubject,
		WorkspaceID:  workspaceID,
		WorkspaceGen: wsGen,
		SessionID:    sessionID,
	}
	for _, s := range slotsToClean {
		if err := m.teardownSlot(compCtx, compCtx, tdWS, s, slotTeardownOptions{
			RevokeLive:     true,
			EmitUsage:      false,
			ReleaseQuota:   true,
			IgnoreQuotaErr: true,
			QuotaCommitted: s.State == SlotReady,
			DestroyErrCode: "rollback_destroy_failed",
			ErrPrefix:      fmt.Sprintf("rollback slot %s", s.SlotID),
		}); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		if tErr := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
				cur.State = WorkspaceOutcomeUnknown
				cur.UpdatedAt = m.clock()
			}
			return nil
		}); tErr != nil {
			errs = append(errs, tErr)
		}
		return errors.Join(errs...)
	}
	if m.sessionHook != nil && sessionID != "" {
		if err := m.sessionHook.CloseSession(compCtx, sessionID); err != nil {
			errs = append(errs, fmt.Errorf("rollback close session: %w", err))
			if tErr := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
					cur.State = WorkspaceOutcomeUnknown
					cur.UpdatedAt = m.clock()
				}
				return nil
			}); tErr != nil {
				errs = append(errs, tErr)
			}
			return errors.Join(errs...)
		}
	}
	if err := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
			delete(wss, wsKey)
		}
		return nil
	}); err != nil {
		return err
	}
	m.ClearWorkspaceTelemetry(tenantID, workspaceID)
	_ = m.releaseWorkspaceQuota(compCtx, tenantID, workspaceID, wsGen, false)
	return nil
}

// DestroyWorkspaceOptions tunes workspace teardown behavior.
type DestroyWorkspaceOptions struct {
	// PreserveSnapshots keeps verified workspace snapshots intact during compute
	// teardown even when CascadeDeleteOnWorkspaceDestroy is enabled (used by
	// single-generation cold hibernation, ADR 0062).
	PreserveSnapshots bool
}

// DestroyWorkspace tears down every attached slot and closes the WorkspaceSession.
func (m *Manager) DestroyWorkspace(ctx context.Context, workspaceID string) error {
	return m.DestroyWorkspaceForTenant(ctx, "", workspaceID, 0)
}

// DestroyWorkspaceForTenant atomically checks tenant ownership and expected
// generation, blocks new allocations, cancels and WAITS for every in-flight
// allocation to complete (P0-3), tears down all remaining slots, and releases
// the WorkspaceSession ONLY when zero non-removed slots remain.
func (m *Manager) DestroyWorkspaceForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64) error {
	return m.DestroyWorkspaceWithOptions(ctx, tenantID, workspaceID, expectedWSGen, DestroyWorkspaceOptions{})
}

// DestroyWorkspaceWithOptions executes DestroyWorkspaceForTenant with optional
// teardown flags such as PreserveSnapshots for cold hibernation (ADR 0062).
func (m *Manager) DestroyWorkspaceWithOptions(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, opts DestroyWorkspaceOptions) error {
	if err := m.checkRecovered(); err != nil {
		return err
	}
	callerTenant := tenantID
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	defer releaseOp()
	releaseHALease, err := m.acquireWorkspaceHALeaseIfUnowned(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	defer releaseHALease()
	var (
		wsKey      string
		wsTenantID string
		wsOwner    string
		wsGen      uint64
		wsQuotaID  string
		wasReadyWS bool
	)
	err = m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		key, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			if callerTenant != "" {
				return ErrWorkspaceMissing
			}
			return nil
		}
		if expectedWSGen != 0 && ws.Generation != expectedWSGen {
			return ErrStaleGeneration
		}
		if ws.State == WorkspaceDestroying || ws.State == WorkspaceRestoring {
			return fmt.Errorf("%w: workspace %q is currently %s", ErrWorkspaceBusy, workspaceID, ws.State)
		}
		wasReadyWS = ws.State == WorkspaceReady
		now := m.clock().UTC()
		ws.State = WorkspaceDestroying
		ws.UpdatedAt = now
		for _, s := range ws.Slots {
			if s.State != SlotRemoved && s.TeardownStartedAt.IsZero() {
				s.TeardownStartedAt = now
			}
		}
		wsKey = key
		wsTenantID = ws.TenantID
		wsOwner = ws.OwnerSubject
		wsGen = ws.Generation
		wsQuotaID = ws.QuotaReservationID
		return nil
	})
	if err != nil {
		return err
	}
	if wsGen == 0 {
		return nil
	}

	// P0-3 barrier: cancel AND wait for all in-flight Allocate calls (including
	// their runtime calls & compensation) BEFORE tearing down or closing Session!
	m.cancelAndWaitInFlightAllocs(wsTenantID, workspaceID, wsGen)

	// Once WorkspaceDestroying is committed, bound external I/O with destroyCtx
	// while keeping store state commits/fallbacks on storeCtx (WithoutCancel) so
	// an external timeout at 30s can still persist OutcomeUnknown for retry.
	storeCtx := context.WithoutCancel(ctx)
	destroyCtx, destroyCancel := context.WithTimeout(storeCtx, 30*time.Second)
	defer destroyCancel()

	// Cross-replica P0-3 barrier: request cancellation of any remote in-flight
	// operations on this workspace generation and wait for them to settle before
	// tearing down slots or closing the WorkspaceSession (ADR 0066 C-4).
	if m.haCoord != nil {
		if _, cErr := m.haCoord.RequestCancelWorkspaceOps(destroyCtx, wsTenantID, workspaceID, wsGen); cErr != nil {
			_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen && cur.State == WorkspaceDestroying {
					cur.State = WorkspaceOutcomeUnknown
					cur.UpdatedAt = m.clock()
				}
				return nil
			})
			return fmt.Errorf("request cancel remote workspace ops: %w", cErr)
		}
		if wErr := m.waitRemoteWorkspaceOpsZero(destroyCtx, wsTenantID, workspaceID, wsGen); wErr != nil {
			_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen && cur.State == WorkspaceDestroying {
					cur.State = WorkspaceOutcomeUnknown
					cur.UpdatedAt = m.clock()
				}
				return nil
			})
			return fmt.Errorf("wait for remote workspace ops to settle: %w", wErr)
		}
	}

	// Re-snapshot remaining slots after all in-flight allocations settled.
	var (
		sessID string
		slots  []*PersistedSlot
	)
	err = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		ws, ok := wss[wsKey]
		if !ok || ws.Generation != wsGen {
			return nil
		}
		sessID = ws.SessionID
		now := m.clock().UTC()
		for _, s := range ws.Slots {
			if s.State != SlotRemoved {
				s.State = SlotRemoving
				if s.TeardownStartedAt.IsZero() {
					s.TeardownStartedAt = now
				}
				s.UpdatedAt = now
				slots = append(slots, cloneSlot(s))
			}
		}
		ws.UpdatedAt = now
		return nil
	})
	if err != nil {
		_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen && cur.State == WorkspaceDestroying {
				cur.State = WorkspaceOutcomeUnknown
				cur.UpdatedAt = m.clock()
			}
			return nil
		})
		return err
	}
	slices.SortFunc(slots, func(a, b *PersistedSlot) int { return strings.Compare(a.CapabilityID, b.CapabilityID) })

	teardownAt := m.clock().UTC()
	tdWS := slotTeardownContext{
		TenantID:     wsTenantID,
		OwnerSubject: wsOwner,
		WorkspaceID:  workspaceID,
		WorkspaceGen: wsGen,
		SessionID:    sessID,
	}
	var errs []error
	for _, s := range slots {
		if err := m.teardownSlot(destroyCtx, storeCtx, tdWS, s, slotTeardownOptions{
			RevokeLive:     true,
			EmitUsage:      true,
			ReleaseQuota:   true,
			QuotaCommitted: !s.ReadyAt.IsZero(),
			DestroyErrCode: "destroy_workspace_slot_failed",
			UsageErrCode:   "usage_meter_failed",
			ErrPrefix:      fmt.Sprintf("destroy slot %s (%s)", s.SlotID, s.CapabilityID),
			TeardownAt:     teardownAt,
		}); err != nil {
			errs = append(errs, err)
		}
	}

	// Verify ZERO non-removed slots remain before closing Session!
	var (
		curWS   *PersistedWorkspace
		curOK   bool
		readErr error
	)
	if reader, hasReader := m.store.(ErrorAwareStateReader); hasReader {
		curWS, curOK, readErr = reader.GetWorkspaceExactContext(storeCtx, wsTenantID, workspaceID)
		if readErr != nil {
			errs = append(errs, fmt.Errorf("verify remaining slots before session close: %w", readErr))
		}
	} else {
		curWS, curOK = m.store.GetWorkspaceExact(wsTenantID, workspaceID)
	}
	if readErr == nil && curOK && curWS.Generation == wsGen {
		for _, s := range curWS.Slots {
			if s.State != SlotRemoved {
				errs = append(errs, fmt.Errorf("slot %s (%s) still in state %s", s.SlotID, s.CapabilityID, s.State))
			}
		}
	}

	if len(errs) > 0 {
		_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
				cur.State = WorkspaceOutcomeUnknown
				cur.UpdatedAt = m.clock()
			}
			return nil
		})
		return errors.Join(errs...)
	}

	if m.sessionHook != nil && sessID != "" {
		if err := m.sessionHook.CloseSession(destroyCtx, sessID); err != nil {
			_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
					cur.State = WorkspaceOutcomeUnknown
					cur.UpdatedAt = m.clock()
				}
				return nil
			})
			return fmt.Errorf("close workspace session: %w", err)
		}
	}

	m.closeCodeContextsForWorkspace(wsTenantID, workspaceID)
	m.clearWorkspaceActivity(wsTenantID, workspaceID)
	m.ClearWorkspaceTelemetry(wsTenantID, workspaceID)
	if m.egressEvents != nil {
		m.egressEvents.ClearWorkspace(wsTenantID, workspaceID)
	}
	if m.snapshotPolicy.CascadeDeleteOnWorkspaceDestroy && !opts.PreserveSnapshots {
		m.DeleteWorkspaceSnapshotsForTenant(wsTenantID, workspaceID)
	}
	if err := m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
			delete(wss, wsKey)
		}
		return nil
	}); err != nil {
		return err
	}
	if rErr := m.releaseWorkspaceQuotaByID(storeCtx, wsTenantID, workspaceID, wsGen, wsQuotaID, wasReadyWS); rErr != nil {
		return fmt.Errorf("release workspace quota: %w", rErr)
	}
	return nil
}

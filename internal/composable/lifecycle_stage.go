package composable

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/shell-echo/sandbox/instance"
)

type lifecycleOpTokenKey struct{}

// WithLifecycleOpToken binds an acquired workspace lifecycle ownership token to
// ctx so internal calls made by hibernation or erasure coordinators pass
// Manager's per-workspace admission guard while concurrent external mutations
// are rejected with ErrWorkspaceBusy (H4).
func WithLifecycleOpToken(ctx context.Context, token string) context.Context {
	if token == "" {
		return ctx
	}
	return context.WithValue(ctx, lifecycleOpTokenKey{}, token)
}

func lifecycleOpTokenFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tok, _ := ctx.Value(lifecycleOpTokenKey{}).(string)
	return tok
}

// AcquireLifecycleOwner acquires exclusive lifecycle admission for
// (tenantID, workspaceID) across Hibernate, Hydrate, Erase, CreateWorkspace,
// DestroyWorkspace, and AttachSlot (H4). Returns ErrWorkspaceBusy immediately
// if another lifecycle operation already owns this workspace.
func (m *Manager) AcquireLifecycleOwner(ctx context.Context, tenantID, workspaceID string) (string, func(), error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	wsKey := WorkspaceStoreKey(tenantID, workspaceID)
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", nil, fmt.Errorf("generate lifecycle op token: %w", err)
	}
	tok := hex.EncodeToString(rnd[:])

	m.mu.Lock()
	if m.lifecycleOwners == nil {
		m.lifecycleOwners = make(map[string]string)
	}
	if _, held := m.lifecycleOwners[wsKey]; held {
		m.mu.Unlock()
		return "", nil, fmt.Errorf("%w: workspace %q has an active lifecycle transition", ErrWorkspaceBusy, workspaceID)
	}
	m.lifecycleOwners[wsKey] = tok
	m.mu.Unlock()

	released := false
	release := func() {
		m.mu.Lock()
		if !released && m.lifecycleOwners[wsKey] == tok {
			delete(m.lifecycleOwners, wsKey)
			released = true
		}
		m.mu.Unlock()
	}
	return tok, release, nil
}

func (m *Manager) checkLifecycleAdmission(ctx context.Context, tenantID, workspaceID string) error {
	wsKey := WorkspaceStoreKey(tenantID, workspaceID)
	m.mu.Lock()
	owner := m.lifecycleOwners[wsKey]
	m.mu.Unlock()
	if owner == "" {
		return nil
	}
	if lifecycleOpTokenFromContext(ctx) == owner {
		return nil
	}
	return fmt.Errorf("%w: workspace %q is locked by an in-progress lifecycle operation", ErrWorkspaceBusy, workspaceID)
}

// StagedSlotSpec specifies an exact capability and access mode to restore
// during staged hydration so read-only slots never silently upgrade (H6).
type StagedSlotSpec struct {
	Capability Capability
	AccessMode AccessMode
}

// CreateWorkspaceStaged provisions storage session and workspace-tier quota in
// WorkspaceCreating state WITHOUT publishing WorkspaceReady or attaching slots,
// so hydration can restore snapshot data and run resume-policy checks before
// exposing the workspace to normal callers (H5, C3, M6).
func (m *Manager) CreateWorkspaceStaged(ctx context.Context, spec WorkspaceSpec) (uint64, error) {
	if err := m.checkRecovered(); err != nil {
		return 0, err
	}
	if err := m.checkLifecycleAdmission(ctx, spec.TenantID, spec.ID); err != nil {
		return 0, err
	}
	if spec.ID == "" {
		return 0, fmt.Errorf("%w: workspace id is required", ErrInvalidWorkspace)
	}
	if err := instance.ValidateID(spec.ID); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if spec.NetworkPolicyRef != "" {
		if _, ok := m.networkPolicies[spec.NetworkPolicyRef]; !ok {
			return 0, fmt.Errorf("%w: unknown network_policy_ref %q", ErrInvalidWorkspace, spec.NetworkPolicyRef)
		}
		if !m.egressEnabled {
			return 0, ErrNetworkPolicyUnsupported
		}
	}
	vol := spec.SharedVolume
	if m.sessionHook == nil && vol == "" {
		vol = "ws-" + spec.ID
	}

	now := m.clock()
	wsKey := WorkspaceStoreKey(spec.TenantID, spec.ID)
	var wsGen uint64
	err := m.store.TransactFullIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, nextGen map[string]uint64, _ map[string]QuarantinedSlotRecord) error {
		if _, exists := wss[wsKey]; exists {
			return ErrWorkspaceExists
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
			Slots:              make(map[string]*PersistedSlot),
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		return nil
	})
	if err != nil {
		return 0, err
	}

	if qErr := m.reserveWorkspaceQuota(ctx, spec.TenantID, spec.OwnerSubject, spec.ID, wsGen); qErr != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return 0, errors.Join(qErr, compErr)
	}

	// Open the storage WorkspaceSession while still in WorkspaceCreating so
	// RestoreSnapshotStaged can write /mnt/user-data before publishing READY.
	if m.sessionHook != nil {
		sessCtx, unregisterSess := m.registerInFlightAlloc(spec.TenantID, spec.ID, wsGen, ctx)
		_, _, sessErr := m.ensureWorkspaceSession(sessCtx, spec.TenantID, spec.ID, wsGen, true)
		unregisterSess()
		if sessErr != nil {
			compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
			return 0, errors.Join(fmt.Errorf("open staged workspace session: %w", sessErr), compErr)
		}
	}
	return wsGen, nil
}

// RestoreSnapshotStaged restores a verified snapshot into a staged
// WorkspaceCreating workspace without exposing WorkspaceReady or bumping its
// generation (H5, C3).
func (m *Manager) RestoreSnapshotStaged(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, snapshotID string) (WorkspaceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if err := m.checkRecovered(); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if err := m.checkLifecycleAdmission(ctx, tenantID, workspaceID); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if !m.SupportsSnapshots() {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}
	if expectedWSGen == 0 {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: expected_generation is required for staged restore", ErrInvalidWorkspace)
	}
	plain, rec, err := m.readVerifiedSnapshotBytes(tenantID, snapshotID)
	if err != nil {
		return WorkspaceSnapshot{}, err
	}

	unlockSession := m.lockWorkspaceSession(WorkspaceStoreKey(tenantID, workspaceID))
	defer unlockSession()

	ws, ok := m.store.GetWorkspaceForTenant(tenantID, workspaceID)
	if !ok {
		return WorkspaceSnapshot{}, ErrWorkspaceMissing
	}
	if ws.Generation != expectedWSGen {
		return WorkspaceSnapshot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceCreating {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q is in state %s (expected creating)", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID == "" {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}
	if err := m.snapshotter.RestoreSession(ctx, ws.SessionID, bytes.NewReader(plain)); err != nil {
		return WorkspaceSnapshot{}, err
	}
	return rec, nil
}

// PublishHydratedWorkspace attaches the exact persisted capabilities & access
// modes (never upgrading view -> control, H6), commits workspace-tier quota,
// and atomically transitions WorkspaceCreating -> WorkspaceReady (H5).
func (m *Manager) PublishHydratedWorkspace(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, slots []StagedSlotSpec) (WorkspaceState, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceState{}, err
	}
	if err := m.checkLifecycleAdmission(ctx, tenantID, workspaceID); err != nil {
		return WorkspaceState{}, err
	}
	if expectedWSGen == 0 {
		return WorkspaceState{}, fmt.Errorf("%w: expected_generation is required", ErrInvalidWorkspace)
	}

	reg := m.Registry()
	type resolvedSlot struct {
		spec CapabilitySpec
		mode AccessMode
	}
	resolved := make([]resolvedSlot, 0, len(slots))
	seen := make(map[Capability]struct{}, len(slots))
	for _, s := range slots {
		if _, dup := seen[s.Capability]; dup {
			continue
		}
		seen[s.Capability] = struct{}{}
		compiled, err := reg.GetEnabled(string(s.Capability))
		if err != nil {
			return WorkspaceState{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
		mode := s.AccessMode
		if !mode.IsValid() {
			mode = compiled.DefaultAccessMode
		}
		if !compiled.SupportsAccessMode(mode) {
			return WorkspaceState{}, fmt.Errorf("%w: capability %q no longer supports persisted access_mode %q", ErrInvalidWorkspace, compiled.ID, mode)
		}
		resolved = append(resolved, resolvedSlot{spec: compiled, mode: mode})
	}

	for _, r := range resolved {
		if _, err := m.allocateSlotForWorkspace(ctx, tenantID, workspaceID, expectedWSGen, r.spec, r.mode, true); err != nil {
			return WorkspaceState{}, fmt.Errorf("hydrate attach %s slot: %w", r.spec.ID, err)
		}
	}

	if qErr := m.commitWorkspaceQuota(ctx, tenantID, workspaceID, expectedWSGen); qErr != nil {
		return WorkspaceState{}, fmt.Errorf("commit hydrated workspace quota: %w", qErr)
	}

	wsKey := WorkspaceStoreKey(tenantID, workspaceID)
	if err := m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != expectedWSGen || cur.State != WorkspaceCreating {
			return ErrStaleGeneration
		}
		cur.State = WorkspaceReady
		cur.UpdatedAt = m.clock()
		return nil
	}); err != nil {
		return WorkspaceState{}, err
	}
	m.observeWorkspaceActivated()
	return m.SnapshotForTenant(tenantID, workspaceID)
}

// Package composable orchestrates Workspace-centric composable sandbox slots.
// A Workspace owns a tenant-isolated shared volume (/mnt/user-data) while
// individual capabilities (coding, browser, desktop, or full) can be combined
// at creation, hot-attached or lazily attached from a warm pool on demand, and
// independently detached to release resources without disrupting sibling slots.
package composable

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/shell-echo/sandbox-runtime/instance"
	"github.com/shell-echo/sandbox-runtime/internal/warmpool"
)

// Capability identifies an independently attachable execution profile.
type Capability string

const (
	CapabilityCoding  Capability = "coding"
	CapabilityBrowser Capability = "browser"
	CapabilityDesktop Capability = "desktop"
	CapabilityFull    Capability = "full"
)

// Validate checks that c is one of the known composable capability profiles.
func (c Capability) Validate() error {
	switch c {
	case CapabilityCoding, CapabilityBrowser, CapabilityDesktop, CapabilityFull:
		return nil
	default:
		return fmt.Errorf("unsupported capability %q", c)
	}
}

var (
	ErrInvalidWorkspace = errors.New("invalid composable workspace request")
	ErrWorkspaceExists  = errors.New("workspace already exists")
	ErrWorkspaceMissing = errors.New("workspace not found")
	ErrSlotMissing      = errors.New("capability slot not attached")
)

// WorkspaceSpec declares initial capability composition for one Workspace.
type WorkspaceSpec struct {
	ID           string
	TenantID     string
	Capabilities []Capability
	SharedVolume string
	NetworkID    string
}

// Validate checks workspace identity, shared volume name, and capabilities.
func (s WorkspaceSpec) Validate() error {
	if err := instance.ValidateID(s.ID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if s.TenantID == "" {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}
	if len(s.Capabilities) == 0 {
		return fmt.Errorf("%w: at least one capability is required", ErrInvalidWorkspace)
	}
	for _, capName := range s.Capabilities {
		if err := capName.Validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
	}
	if s.SharedVolume != "" {
		if err := instance.ValidateVolumeName(s.SharedVolume); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
	}
	return nil
}

// Slot records one attached execution container bound to a Workspace.
type Slot struct {
	Capability Capability
	SlotID     string
	WarmHit    bool
}

// WorkspaceState is a safe snapshot of a Workspace and its attached Slots.
type WorkspaceState struct {
	ID           string
	TenantID     string
	SharedVolume string
	Slots        map[Capability]Slot
}

// SlotAllocator abstracts Warm Pool (or direct runtime) slot allocation.
type SlotAllocator interface {
	Claim(ctx context.Context, profile string, binding warmpool.TenantBinding) (warmpool.ClaimedSlot, error)
	Destroy(ctx context.Context, id string) error
}

// Manager coordinates Workspace lifecycles, hot-attach/detach, and lazy routing.
type Manager struct {
	allocator SlotAllocator

	mu         sync.RWMutex
	workspaces map[string]*workspaceEntry
}

type workspaceEntry struct {
	id           string
	tenantID     string
	sharedVolume string
	networkID    string
	slots        map[Capability]Slot
}

// NewManager creates a composable Workspace manager backed by allocator.
func NewManager(allocator SlotAllocator) (*Manager, error) {
	if allocator == nil {
		return nil, errors.New("slot allocator is required")
	}
	return &Manager{
		allocator:  allocator,
		workspaces: make(map[string]*workspaceEntry),
	}, nil
}

// CreateWorkspace creates a Workspace and claims its requested initial slots.
// If any initial slot fails to attach, already-claimed slots are destroyed.
func (m *Manager) CreateWorkspace(ctx context.Context, spec WorkspaceSpec) (WorkspaceState, error) {
	if err := spec.Validate(); err != nil {
		return WorkspaceState{}, err
	}
	vol := spec.SharedVolume
	if vol == "" {
		vol = "ws-" + spec.ID
	}

	m.mu.Lock()
	if _, exists := m.workspaces[spec.ID]; exists {
		m.mu.Unlock()
		return WorkspaceState{}, ErrWorkspaceExists
	}
	entry := &workspaceEntry{
		id:           spec.ID,
		tenantID:     spec.TenantID,
		sharedVolume: vol,
		networkID:    spec.NetworkID,
		slots:        make(map[Capability]Slot),
	}
	m.workspaces[spec.ID] = entry
	m.mu.Unlock()

	seen := make(map[Capability]struct{}, len(spec.Capabilities))
	var claimedIDs []string
	for _, capName := range spec.Capabilities {
		if _, dup := seen[capName]; dup {
			continue
		}
		seen[capName] = struct{}{}
		claimed, err := m.allocator.Claim(ctx, string(capName), warmpool.TenantBinding{
			TenantID:  spec.TenantID,
			SandboxID: fmt.Sprintf("%s-%s", spec.ID, capName),
			NetworkID: spec.NetworkID,
			ConfigRef: vol,
		})
		if err != nil {
			for _, id := range claimedIDs {
				_ = m.allocator.Destroy(ctx, id)
			}
			m.mu.Lock()
			delete(m.workspaces, spec.ID)
			m.mu.Unlock()
			return WorkspaceState{}, fmt.Errorf("attach initial %s slot: %w", capName, err)
		}
		claimedIDs = append(claimedIDs, claimed.ID)
		m.mu.Lock()
		entry.slots[capName] = Slot{Capability: capName, SlotID: claimed.ID, WarmHit: claimed.WarmHit}
		m.mu.Unlock()
	}

	return m.Snapshot(spec.ID)
}

// AttachSlot hot-attaches an additional capability to an existing Workspace.
// Calling AttachSlot for an already-attached capability is idempotent.
func (m *Manager) AttachSlot(ctx context.Context, workspaceID string, capName Capability) (Slot, error) {
	if err := capName.Validate(); err != nil {
		return Slot{}, err
	}
	m.mu.RLock()
	entry, ok := m.workspaces[workspaceID]
	if !ok {
		m.mu.RUnlock()
		return Slot{}, ErrWorkspaceMissing
	}
	if existing, exists := entry.slots[capName]; exists {
		m.mu.RUnlock()
		return existing, nil
	}
	tenantID, vol, netID := entry.tenantID, entry.sharedVolume, entry.networkID
	m.mu.RUnlock()

	claimed, err := m.allocator.Claim(ctx, string(capName), warmpool.TenantBinding{
		TenantID:  tenantID,
		SandboxID: fmt.Sprintf("%s-%s", workspaceID, capName),
		NetworkID: netID,
		ConfigRef: vol,
	})
	if err != nil {
		return Slot{}, fmt.Errorf("hot-attach %s slot: %w", capName, err)
	}
	slot := Slot{Capability: capName, SlotID: claimed.ID, WarmHit: claimed.WarmHit}

	m.mu.Lock()
	defer m.mu.Unlock()
	current, stillExists := m.workspaces[workspaceID]
	if !stillExists {
		_ = m.allocator.Destroy(ctx, claimed.ID)
		return Slot{}, ErrWorkspaceMissing
	}
	if raced, exists := current.slots[capName]; exists {
		_ = m.allocator.Destroy(ctx, claimed.ID)
		return raced, nil
	}
	current.slots[capName] = slot
	return slot, nil
}

// DetachSlot removes and destroys a single capability slot from a Workspace
// without affecting sibling slots or the shared Workspace volume.
func (m *Manager) DetachSlot(ctx context.Context, workspaceID string, capName Capability) error {
	m.mu.Lock()
	entry, ok := m.workspaces[workspaceID]
	if !ok {
		m.mu.Unlock()
		return ErrWorkspaceMissing
	}
	slot, exists := entry.slots[capName]
	if !exists {
		m.mu.Unlock()
		return ErrSlotMissing
	}
	delete(entry.slots, capName)
	m.mu.Unlock()
	return m.allocator.Destroy(ctx, slot.SlotID)
}

// ResolveForAction returns the active Slot handling capName for workspaceID.
// If the Workspace runs the composite "full" profile, all capabilities route to
// the single "full" slot. Otherwise, if capName is not yet attached and
// lazyAttach is true, it hot-attaches capName on demand from the Warm Pool.
func (m *Manager) ResolveForAction(ctx context.Context, workspaceID string, capName Capability, lazyAttach bool) (Slot, error) {
	if err := capName.Validate(); err != nil {
		return Slot{}, err
	}
	m.mu.RLock()
	entry, ok := m.workspaces[workspaceID]
	if !ok {
		m.mu.RUnlock()
		return Slot{}, ErrWorkspaceMissing
	}
	if fullSlot, hasFull := entry.slots[CapabilityFull]; hasFull {
		m.mu.RUnlock()
		return fullSlot, nil
	}
	if direct, hasDirect := entry.slots[capName]; hasDirect {
		m.mu.RUnlock()
		return direct, nil
	}
	m.mu.RUnlock()
	if !lazyAttach {
		return Slot{}, ErrSlotMissing
	}
	return m.AttachSlot(ctx, workspaceID, capName)
}

// Snapshot returns an isolated copy of a Workspace's attached slots.
func (m *Manager) Snapshot(workspaceID string) (WorkspaceState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.workspaces[workspaceID]
	if !ok {
		return WorkspaceState{}, ErrWorkspaceMissing
	}
	slots := make(map[Capability]Slot, len(entry.slots))
	for k, v := range entry.slots {
		slots[k] = v
	}
	return WorkspaceState{
		ID:           entry.id,
		TenantID:     entry.tenantID,
		SharedVolume: entry.sharedVolume,
		Slots:        slots,
	}, nil
}

// DestroyWorkspace tears down every attached slot and removes the Workspace.
func (m *Manager) DestroyWorkspace(ctx context.Context, workspaceID string) error {
	m.mu.Lock()
	entry, ok := m.workspaces[workspaceID]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	delete(m.workspaces, workspaceID)
	slots := make([]Slot, 0, len(entry.slots))
	for _, s := range entry.slots {
		slots = append(slots, s)
	}
	m.mu.Unlock()

	var firstErr error
	for _, s := range slots {
		if err := m.allocator.Destroy(ctx, s.SlotID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

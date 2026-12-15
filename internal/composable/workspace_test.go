package composable

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/warmpool"
)

type memPoolBackend struct {
	mu      sync.Mutex
	seq     atomic.Int64
	active  map[string]warmpool.TenantBinding
	created map[string]string
}

func newMemPoolBackend() *memPoolBackend {
	return &memPoolBackend{
		active:  make(map[string]warmpool.TenantBinding),
		created: make(map[string]string),
	}
}

func (b *memPoolBackend) CreateIdle(_ context.Context, profile string) (warmpool.IdleSlot, error) {
	id := fmt.Sprintf("%s-%d", profile, b.seq.Add(1))
	b.mu.Lock()
	b.created[id] = profile
	b.mu.Unlock()
	return warmpool.IdleSlot{ID: id, Profile: profile, CreatedAt: time.Now(), NetworkIsolated: true, TenantFree: true}, nil
}

func (b *memPoolBackend) AttachTenant(_ context.Context, slot warmpool.IdleSlot, binding warmpool.TenantBinding) error {
	b.mu.Lock()
	b.active[slot.ID] = binding
	b.mu.Unlock()
	return nil
}

func (b *memPoolBackend) Destroy(_ context.Context, id string) error {
	b.mu.Lock()
	delete(b.active, id)
	delete(b.created, id)
	b.mu.Unlock()
	return nil
}

func TestComposableWorkspaceHotAttachLazyRoutingAndFullMode(t *testing.T) {
	backend := newMemPoolBackend()
	pool, err := warmpool.New(warmpool.Config{
		Profiles: []warmpool.ProfileConfig{
			{Profile: "coding", MinReady: 1, MaxIdle: 2, MaxAge: 5 * time.Minute},
			{Profile: "browser", MinReady: 1, MaxIdle: 2, MaxAge: 5 * time.Minute},
			{Profile: "desktop", MinReady: 0, MaxIdle: 1, MaxAge: 5 * time.Minute},
			{Profile: "full", MinReady: 1, MaxIdle: 1, MaxAge: 5 * time.Minute},
		},
		ReplenishInterval: time.Hour,
	}, backend)
	if err != nil {
		t.Fatalf("warmpool.New: %v", err)
	}
	defer func() { _ = pool.Close(context.Background()) }()
	pool.ReplenishOnce(context.Background())

	mgr, err := NewManager(pool)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Start lightweight coding-only workspace.
	ws, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID:           "ws-alpha",
		TenantID:     "tenant-1",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if len(ws.Slots) != 1 || !ws.Slots[CapabilityCoding].WarmHit {
		t.Fatalf("unexpected initial coding workspace: %+v", ws)
	}

	// 2. Lazy-attach browser slot on first browser action, sharing ws-ws-alpha volume.
	browserSlot, err := mgr.ResolveForAction(context.Background(), "ws-alpha", CapabilityBrowser, true)
	if err != nil {
		t.Fatalf("ResolveForAction lazy browser: %v", err)
	}
	if !browserSlot.WarmHit {
		t.Fatal("expected warm hit for lazy-attached browser slot")
	}
	backend.mu.Lock()
	codingVol := backend.active[ws.Slots[CapabilityCoding].SlotID].ConfigRef
	browserVol := backend.active[browserSlot.SlotID].ConfigRef
	backend.mu.Unlock()
	if codingVol != browserVol || codingVol != "ws-ws-alpha" {
		t.Fatalf("shared volume mismatch: coding=%q browser=%q", codingVol, browserVol)
	}

	// 3. Hot-detach browser to reclaim RAM while coding stays alive.
	if err := mgr.DetachSlot(context.Background(), "ws-alpha", CapabilityBrowser); err != nil {
		t.Fatalf("DetachSlot browser: %v", err)
	}
	if _, err := mgr.ResolveForAction(context.Background(), "ws-alpha", CapabilityCoding, false); err != nil {
		t.Fatalf("coding slot should remain active after browser detach: %v", err)
	}

	// 4. Composite "full" workspace routes coding, browser, and desktop to one slot.
	fullWS, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID:           "ws-full",
		TenantID:     "tenant-2",
		Capabilities: []Capability{CapabilityFull},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace full: %v", err)
	}
	fullID := fullWS.Slots[CapabilityFull].SlotID
	for _, capName := range []Capability{CapabilityCoding, CapabilityBrowser, CapabilityDesktop} {
		resolved, err := mgr.ResolveForAction(context.Background(), "ws-full", capName, false)
		if err != nil || resolved.SlotID != fullID {
			t.Fatalf("full workspace resolve(%s) = (%+v, %v), want slot %q", capName, resolved, err, fullID)
		}
	}

	// 5. Destroy both workspaces -> zero active containers left.
	if err := mgr.DestroyWorkspace(context.Background(), "ws-alpha"); err != nil {
		t.Fatalf("DestroyWorkspace ws-alpha: %v", err)
	}
	if err := mgr.DestroyWorkspace(context.Background(), "ws-full"); err != nil {
		t.Fatalf("DestroyWorkspace ws-full: %v", err)
	}
	backend.mu.Lock()
	remaining := len(backend.active)
	backend.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 active slots after destroy, got %d", remaining)
	}
}

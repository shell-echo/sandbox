package composable

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/warmpool"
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
			{Profile: "python-ml", MinReady: 0, MaxIdle: 1, MaxAge: 5 * time.Minute},
		},
		ReplenishInterval: time.Hour,
	}, backend)
	if err != nil {
		t.Fatalf("warmpool.New: %v", err)
	}
	defer func() { _ = pool.Close(context.Background()) }()
	pool.ReplenishOnce(context.Background())

	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding:  {Enabled: boolPtr(true)},
			PresetBrowser: {Enabled: boolPtr(true)},
			PresetDesktop: {Enabled: boolPtr(true)},
			PresetFull:    {Enabled: boolPtr(true)},
			"python-ml": {
				Enabled: boolPtr(true),
				Image:   "python:3.12-slim",
				Command: []string{"/bin/sh", "-c", "sleep 3600"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	mgr, err := NewManager(pool, WithRegistry(reg))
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

	// 2b. Declarative custom capability works without any hardcoded enum changes.
	mlSlot, err := mgr.AttachSlot(context.Background(), "ws-alpha", Capability("python-ml"))
	if err != nil {
		t.Fatalf("AttachSlot custom python-ml: %v", err)
	}
	if mlSlot.Capability != Capability("python-ml") {
		t.Fatalf("unexpected custom slot: %+v", mlSlot)
	}

	// 2c. Disabled vscode capability is strictly rejected via Attach and ResolveForAction.
	if _, err := mgr.AttachSlot(context.Background(), "ws-alpha", CapabilityVSCode); !errors.Is(err, ErrCapabilityDisabled) {
		t.Fatalf("expected ErrCapabilityDisabled for disabled vscode attach, got %v", err)
	}
	if _, err := mgr.ResolveForAction(context.Background(), "ws-alpha", CapabilityVSCode, true); !errors.Is(err, ErrCapabilityDisabled) {
		t.Fatalf("expected ErrCapabilityDisabled for disabled vscode resolve, got %v", err)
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
	// Disabled vscode is NOT routed through composite "full".
	if _, err := mgr.ResolveForAction(context.Background(), "ws-full", CapabilityVSCode, false); !errors.Is(err, ErrCapabilityDisabled) {
		t.Fatalf("full workspace must reject disabled vscode, got %v", err)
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

func TestWithNetworkPoliciesPreservesModeAndDeepCopies(t *testing.T) {
	in := []NetworkPolicySummary{
		{
			Ref:            "public-research",
			Mode:           config.NetworkPolicyModePublicWeb,
			DeniedHosts:    []string{"internal.example.com", "*.corp.example.org"},
			AllowedPorts:   []int{80, 443},
			AllowRedirects: true,
		},
		{
			Ref:          "default-allowlist",
			AllowedHosts: []string{"pypi.org"},
			AllowedPorts: []int{443},
		},
	}
	mgr, err := NewManager(nil, WithRichAllocator(frameStubRichAllocator{}), WithNetworkPolicies(in, true))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Mutate caller-owned slices after option registration to confirm deep copy.
	in[0].DeniedHosts[0] = "mutated.example.com"
	in[0].AllowedPorts[0] = 9999
	in[1].AllowedHosts[0] = "mutated.pypi.org"

	got := mgr.ListNetworkPolicies()
	if len(got) != 2 {
		t.Fatalf("expected 2 policies, got %d: %+v", len(got), got)
	}
	// Sorted by ref: default-allowlist, public-research.
	if got[0].Ref != "default-allowlist" || got[0].Mode != config.NetworkPolicyModeAllowlist || !slices.Equal(got[0].AllowedHosts, []string{"pypi.org"}) {
		t.Fatalf("unexpected allowlist summary: %+v", got[0])
	}
	if got[1].Ref != "public-research" || got[1].Mode != config.NetworkPolicyModePublicWeb ||
		!slices.Equal(got[1].DeniedHosts, []string{"internal.example.com", "*.corp.example.org"}) ||
		!slices.Equal(got[1].AllowedPorts, []int{80, 443}) || !got[1].AllowRedirects {
		t.Fatalf("unexpected public_web summary: %+v", got[1])
	}
}

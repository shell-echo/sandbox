//go:build ignore

// Runnable demo of Workspace-centric Composable Slots + Warm Pool.
// Run from repository root:
//
//	go run ./examples/demo/go_composable_demo.go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/warmpool"
)

type demoBackend struct {
	mu     sync.Mutex
	seq    atomic.Int64
	active map[string]warmpool.TenantBinding
}

func (b *demoBackend) CreateIdle(_ context.Context, profile string) (warmpool.IdleSlot, error) {
	id := fmt.Sprintf("%s-%02d", profile, b.seq.Add(1))
	return warmpool.IdleSlot{
		ID:              id,
		Profile:         profile,
		CreatedAt:       time.Now(),
		NetworkIsolated: true,
		TenantFree:      true,
	}, nil
}

func (b *demoBackend) AttachTenant(_ context.Context, slot warmpool.IdleSlot, binding warmpool.TenantBinding) error {
	b.mu.Lock()
	b.active[slot.ID] = binding
	b.mu.Unlock()
	return nil
}

func (b *demoBackend) Destroy(_ context.Context, id string) error {
	b.mu.Lock()
	delete(b.active, id)
	b.mu.Unlock()
	return nil
}

func main() {
	ctx := context.Background()
	backend := &demoBackend{active: make(map[string]warmpool.TenantBinding)}

	pool, err := warmpool.New(warmpool.Config{
		Profiles: []warmpool.ProfileConfig{
			{Profile: "coding", MinReady: 2, MaxIdle: 4, MaxAge: 10 * time.Minute},
			{Profile: "browser", MinReady: 1, MaxIdle: 2, MaxAge: 10 * time.Minute},
			{Profile: "vscode", MinReady: 0, MaxIdle: 0}, // 0/0 pure on-demand: zero standby containers
		},
		ReplenishInterval: time.Hour,
	}, backend)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = pool.Close(ctx) }()

	// 1. Pre-warm tenant-free, network-none standby containers (vscode stays at 0).
	pool.ReplenishOnce(ctx)
	fmt.Printf("1) Warm pool ready counts: %v\n", pool.Stats().ReadyByProfile)

	// Enable coding, browser, and on-demand vscode; leave jupyter disabled (default).
	enabled := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding:  {Enabled: &enabled},
			composable.PresetBrowser: {Enabled: &enabled},
			composable.PresetVSCode:  {Enabled: &enabled},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	mgr, err := composable.NewManager(pool, composable.WithRegistry(reg))
	if err != nil {
		log.Fatal(err)
	}

	// 2. Start a lightweight coding-only workspace (instant warm hit).
	ws, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "demo-ws-1",
		TenantID:     "tenant-demo",
		Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		log.Fatal(err)
	}
	codingSlot := ws.Slots[composable.CapabilityCoding]
	fmt.Printf("2) Created workspace %q (gen=%d, shared volume=%s): coding slot=%s warm_hit=%v\n",
		ws.ID, ws.Generation, ws.SharedVolume, codingSlot.SlotID, codingSlot.WarmHit)

	// 3. Disabled optional capability (jupyter) fails closed with zero resident resources.
	if _, err := mgr.AttachSlot(ctx, ws.ID, composable.CapabilityJupyter); !errors.Is(err, composable.ErrCapabilityDisabled) {
		log.Fatalf("expected disabled jupyter to fail closed, got %v", err)
	}
	fmt.Printf("3) Default-disabled jupyter rejected fail-closed (zero containers created)\n")

	// 4. Hot-attach browser (warm hit) and on-demand vscode (0/0) sharing the workspace.
	browserSlot, err := mgr.ResolveForAction(ctx, ws.ID, composable.CapabilityBrowser, true)
	if err != nil {
		log.Fatal(err)
	}
	vscodeSlot, err := mgr.AttachSlot(ctx, ws.ID, composable.CapabilityVSCode)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("4) Hot-attached browser=%s (warm_hit=%v) and on-demand vscode=%s (warm_hit=%v)\n",
		browserSlot.SlotID, browserSlot.WarmHit, vscodeSlot.SlotID, vscodeSlot.WarmHit)

	// 5. Detach browser & vscode to reclaim RAM while coding remains active.
	if err := mgr.DetachSlot(ctx, ws.ID, composable.CapabilityBrowser); err != nil {
		log.Fatal(err)
	}
	if err := mgr.DetachSlot(ctx, ws.ID, composable.CapabilityVSCode); err != nil {
		log.Fatal(err)
	}
	stillCoding, err := mgr.ResolveForAction(ctx, ws.ID, composable.CapabilityCoding, false)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("5) Detached browser & vscode to reclaim RAM; coding slot=%s remains active\n", stillCoding.SlotID)

	// 6. Destroy workspace cleanly -> zero active containers left.
	if err := mgr.DestroyWorkspace(ctx, ws.ID); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("6) Destroyed workspace %q; active containers remaining=%d\n", ws.ID, len(backend.active))
}

package docker

import (
	"context"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/warmpool"
)

func TestDockerWarmPoolBackendLifecycleWithFakeEngine(t *testing.T) {
	eng := newFakeEngine()
	opts := Options{
		Image:                   "alpine:3.23",
		PullPolicy:              PullNever,
		MemoryBytes:             128 << 20,
		NanoCPUs:                500_000_000,
		PidsLimit:               64,
		OperationTimeoutSeconds: 10,
		PullTimeoutSeconds:      30,
		StopTimeoutSeconds:      5,
		User:                    "1000:1000",
		Command:                 []string{"/bin/sh", "-c", "sleep 60"},
		Namespace:               "test-ns",
		ControllerID:            "ctrl-1",
	}
	drv, err := newDriver(eng, opts)
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}

	backend, err := NewWarmPoolBackend(drv, map[string]WarmPoolProfileSpec{
		"coding-shell": {Image: "alpine:3.23", MemoryBytes: 128 << 20, NanoCPUs: 500_000_000, PidsLimit: 64},
	})
	if err != nil {
		t.Fatalf("NewWarmPoolBackend: %v", err)
	}

	pool, err := warmpool.New(warmpool.Config{
		Profiles: []warmpool.ProfileConfig{
			{Profile: "coding-shell", MinReady: 2, MaxIdle: 3, MaxAge: 5 * time.Minute},
		},
		ReplenishInterval: time.Hour,
	}, backend)
	if err != nil {
		t.Fatalf("warmpool.New: %v", err)
	}
	defer func() { _ = pool.Close(context.Background()) }()

	pool.ReplenishOnce(context.Background())
	if got := pool.Stats().ReadyByProfile["coding-shell"]; got != 2 {
		t.Fatalf("ready=%d want 2", got)
	}

	claimed, err := pool.Claim(context.Background(), "coding-shell", warmpool.TenantBinding{
		TenantID:  "tenant-a",
		SandboxID: "sb-1",
	})
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if !claimed.WarmHit {
		t.Fatal("expected warm hit from replenished Docker pool")
	}
	if err := pool.Destroy(context.Background(), claimed.ID); err != nil {
		t.Fatalf("Destroy claimed slot: %v", err)
	}
}

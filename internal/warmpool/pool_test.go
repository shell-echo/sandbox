package warmpool

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeBackend struct {
	mu         sync.Mutex
	seq        atomic.Int64
	active     map[string]IdleSlot
	bound      map[string]TenantBinding
	destroyed  map[string]int
	unsafeNext bool
	failAttach bool
	clock      func() time.Time
}

func newFakeBackend(clock func() time.Time) *fakeBackend {
	return &fakeBackend{
		active:    make(map[string]IdleSlot),
		bound:     make(map[string]TenantBinding),
		destroyed: make(map[string]int),
		clock:     clock,
	}
}

func (b *fakeBackend) CreateIdle(_ context.Context, profile string) (IdleSlot, error) {
	id := fmt.Sprintf("%s-%d", profile, b.seq.Add(1))
	b.mu.Lock()
	defer b.mu.Unlock()
	slot := IdleSlot{
		ID:              id,
		Profile:         profile,
		CreatedAt:       b.clock(),
		NetworkIsolated: !b.unsafeNext,
		TenantFree:      !b.unsafeNext,
	}
	b.unsafeNext = false
	b.active[id] = slot
	return slot, nil
}

func (b *fakeBackend) AttachTenant(_ context.Context, slot IdleSlot, binding TenantBinding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failAttach {
		return errors.New("attach denied")
	}
	if _, already := b.bound[slot.ID]; already {
		return errors.New("slot reused across tenants")
	}
	b.bound[slot.ID] = binding
	return nil
}

func (b *fakeBackend) Destroy(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.active, id)
	b.destroyed[id]++
	return nil
}

func TestWarmPoolConcurrentClaimsNeverDoubleAllocateAndCleanlyClose(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	backend := newFakeBackend(clock)
	pool, err := New(Config{
		Profiles: []ProfileConfig{
			{Profile: "coding-shell", MinReady: 4, MaxIdle: 6, MaxAge: 5 * time.Minute},
			{Profile: "browser", MinReady: 2, MaxIdle: 3, MaxAge: 5 * time.Minute},
		},
		ReplenishInterval: time.Hour,
		Clock:             clock,
	}, backend)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pool.ReplenishOnce(context.Background())
	stats := pool.Stats()
	if stats.ReadyByProfile["coding-shell"] != 4 || stats.ReadyByProfile["browser"] != 2 {
		t.Fatalf("unexpected replenished counts: %+v", stats)
	}

	const workers = 8
	results := make(chan ClaimedSlot, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			claimed, claimErr := pool.Claim(context.Background(), "coding-shell", TenantBinding{
				TenantID:  fmt.Sprintf("tenant-%d", idx),
				SandboxID: fmt.Sprintf("sb-%d", idx),
			})
			if claimErr != nil {
				errs <- claimErr
				return
			}
			results <- claimed
		}(i)
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("Claim error: %v", err)
	}

	seenIDs := make(map[string]struct{})
	warmHits := 0
	for claimed := range results {
		if _, dup := seenIDs[claimed.ID]; dup {
			t.Fatalf("duplicate claimed slot ID %q", claimed.ID)
		}
		seenIDs[claimed.ID] = struct{}{}
		if claimed.WarmHit {
			warmHits++
		}
	}
	if len(seenIDs) != workers || warmHits != 4 {
		t.Fatalf("claimed=%d warmHits=%d want 8 and 4", len(seenIDs), warmHits)
	}

	// Remaining idle browser slots must be destroyed on Close.
	if err := pool.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := len(backend.active); got != workers {
		t.Fatalf("remaining active containers=%d want %d (only claimed ones)", got, workers)
	}
}

func TestWarmPoolEvictsExpiredSlotsAndRejectsUnsafeOrFailedAttach(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	backend := newFakeBackend(clock)
	pool, err := New(Config{
		Profiles: []ProfileConfig{
			{Profile: "browser", MinReady: 1, MaxIdle: 2, MaxAge: time.Minute},
		},
		ReplenishInterval: time.Hour,
		Clock:             clock,
	}, backend)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = pool.Close(context.Background()) }()

	pool.ReplenishOnce(context.Background())
	// Advance clock past MaxAge -> old slot must be evicted and cold fallback used.
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()

	claimed, err := pool.Claim(context.Background(), "browser", TenantBinding{TenantID: "t1", SandboxID: "s1"})
	if err != nil {
		t.Fatalf("Claim after expiry: %v", err)
	}
	if claimed.WarmHit {
		t.Fatal("expired slot must not be served as warm hit")
	}
	if pool.Stats().ExpiredRecycled != 1 {
		t.Fatalf("ExpiredRecycled=%d want 1", pool.Stats().ExpiredRecycled)
	}

	// Unsafe idle slot (not network-isolated/tenant-free) must be rejected and destroyed.
	backend.mu.Lock()
	backend.unsafeNext = true
	backend.mu.Unlock()
	if _, err := pool.Claim(context.Background(), "browser", TenantBinding{TenantID: "t2", SandboxID: "s2"}); !errors.Is(err, ErrUnsafeIdleSlot) {
		t.Fatalf("expected ErrUnsafeIdleSlot, got %v", err)
	}

	// Failed AttachTenant must destroy the slot rather than leak or recycle it.
	pool.ReplenishOnce(context.Background())
	backend.mu.Lock()
	backend.failAttach = true
	backend.mu.Unlock()
	if _, err := pool.Claim(context.Background(), "browser", TenantBinding{TenantID: "t3", SandboxID: "s3"}); err == nil {
		t.Fatal("expected attach failure")
	}
	if pool.Stats().ReadyByProfile["browser"] != 0 {
		t.Fatal("failed attach slot must not be returned to pool")
	}
}

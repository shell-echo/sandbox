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

type blockingFailDestroyBackend struct {
	mu            sync.Mutex
	attachEntered chan struct{}
	releaseAttach chan struct{}
	failDestroy   bool
	destroyed     map[string]int
	seq           atomic.Int64
	clock         func() time.Time
}

func (b *blockingFailDestroyBackend) CreateIdle(_ context.Context, profile string) (IdleSlot, error) {
	return IdleSlot{
		ID:              fmt.Sprintf("%s-%d", profile, b.seq.Add(1)),
		Profile:         profile,
		CreatedAt:       b.clock(),
		NetworkIsolated: true,
		TenantFree:      true,
	}, nil
}

func (b *blockingFailDestroyBackend) AttachTenant(_ context.Context, _ IdleSlot, _ TenantBinding) error {
	if b.attachEntered != nil {
		close(b.attachEntered)
		<-b.releaseAttach
	}
	return errors.New("attach failed")
}

func (b *blockingFailDestroyBackend) Destroy(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failDestroy {
		return errors.New("destroy transiently unavailable")
	}
	if b.destroyed == nil {
		b.destroyed = make(map[string]int)
	}
	b.destroyed[id]++
	return nil
}

func TestWarmPoolCloseWaitsForInFlightClaimAndCapsColdBacklog(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// 1. Close must wait for in-flight Claim so failed teardown is never stranded,
	//    and failed Destroy during Close remains observable & retryable.
	b := &blockingFailDestroyBackend{
		attachEntered: make(chan struct{}),
		releaseAttach: make(chan struct{}),
		failDestroy:   true,
		clock:         clock,
	}
	pool, err := New(Config{
		Profiles:   []ProfileConfig{{Profile: "coding", MinReady: 0, MaxIdle: 1, MaxAge: time.Minute}},
		Clock:      clock,
		DeferStart: true,
	}, b)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	claimDone := make(chan error, 1)
	go func() {
		_, err := pool.Claim(context.Background(), "coding", TenantBinding{TenantID: "t1", SandboxID: "s1"})
		claimDone <- err
	}()
	<-b.attachEntered

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- pool.Close(context.Background())
	}()
	// Give Close time to reach opsWG.Wait(); it must NOT return before Claim settles.
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned prematurely while Claim was still in flight: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(b.releaseAttach)
	if err := <-claimDone; err == nil {
		t.Fatal("expected Claim to fail on AttachTenant error")
	}
	if err := <-closeDone; err == nil {
		t.Fatal("expected first Close to report Destroy failure")
	}
	pending := pool.PendingDestroyIDs()
	if len(pending) != 1 || pending[0] != "coding-1" {
		t.Fatalf("expected coding-1 retained in PendingDestroyIDs, got %v", pending)
	}

	// Retry Close after backend recovers: must drain coding-1 cleanly.
	b.mu.Lock()
	b.failDestroy = false
	b.mu.Unlock()
	if err := pool.Close(context.Background()); err != nil {
		t.Fatalf("retry Close after backend recovery: %v", err)
	}
	if got := pool.PendingDestroyIDs(); len(got) != 0 {
		t.Fatalf("expected empty PendingDestroyIDs after retry Close, got %v", got)
	}
	if b.destroyed["coding-1"] != 1 {
		t.Fatalf("expected coding-1 destroyed once, got %d", b.destroyed["coding-1"])
	}

	// 2. Claim cold fallback must fail closed when destroy backlog is saturated.
	b2 := &blockingFailDestroyBackend{failDestroy: true, clock: clock}
	pool2, err := New(Config{
		Profiles:   []ProfileConfig{{Profile: "coding", MinReady: 0, MaxIdle: 1, MaxAge: time.Minute}},
		Clock:      clock,
		DeferStart: true,
	}, b2)
	if err != nil {
		t.Fatalf("New pool2: %v", err)
	}
	pool2.mu.Lock()
	for i := 0; i < maxPendingDestroyQueue; i++ {
		pool2.pendingDestroy = append(pool2.pendingDestroy, fmt.Sprintf("stuck-%d", i))
	}
	pool2.mu.Unlock()
	if _, err := pool2.Claim(context.Background(), "coding", TenantBinding{TenantID: "t1", SandboxID: "s2"}); !errors.Is(err, ErrDestroyBacklogSaturated) {
		t.Fatalf("expected ErrDestroyBacklogSaturated on saturated cold Claim, got %v", err)
	}

	// 3. Even while ReplenishOnce pops pendingDestroy for in-flight retries,
	//    concurrent cold Claim must STILL observe pendingDestroyInFlight pressure.
	destroyStarted := make(chan struct{}, 1)
	releaseDestroy := make(chan struct{})
	b3 := &blockingDestroyRetryBackend{
		destroyStarted: destroyStarted,
		releaseDestroy: releaseDestroy,
		clock:          clock,
	}
	pool3, err := New(Config{
		Profiles:   []ProfileConfig{{Profile: "coding", MinReady: 0, MaxIdle: 1, MaxAge: time.Minute}},
		Clock:      clock,
		DeferStart: true,
	}, b3)
	if err != nil {
		t.Fatalf("New pool3: %v", err)
	}
	pool3.mu.Lock()
	for i := 0; i < maxPendingDestroyQueue; i++ {
		pool3.pendingDestroy = append(pool3.pendingDestroy, fmt.Sprintf("retry-%d", i))
	}
	pool3.mu.Unlock()
	repDone := make(chan struct{})
	go func() {
		pool3.ReplenishOnce(context.Background())
		close(repDone)
	}()
	<-destroyStarted
	if _, err := pool3.Claim(context.Background(), "coding", TenantBinding{TenantID: "t1", SandboxID: "s3"}); !errors.Is(err, ErrDestroyBacklogSaturated) {
		close(releaseDestroy)
		<-repDone
		t.Fatalf("expected ErrDestroyBacklogSaturated while ReplenishOnce retries saturated backlog, got %v", err)
	}
	close(releaseDestroy)
	<-repDone

	// 4. M-02 & M-R04: Close must wait for an in-flight manual ReplenishOnce() call via opsWG,
	//    including when ReplenishOnce is still inside p.clock() before backend destroy.
	clockEntered := make(chan struct{}, 1)
	releaseClock := make(chan struct{})
	var clockOnce sync.Once
	blockingClock := func() time.Time {
		clockOnce.Do(func() {
			clockEntered <- struct{}{}
			<-releaseClock
		})
		return clock()
	}
	pool4, err := New(Config{
		Profiles:   []ProfileConfig{{Profile: "coding", MinReady: 0, MaxIdle: 1, MaxAge: time.Minute}},
		Clock:      blockingClock,
		DeferStart: true,
	}, &blockingDestroyRetryBackend{
		destroyStarted: make(chan struct{}, 1),
		releaseDestroy: make(chan struct{}),
		clock:          clock,
	})
	if err != nil {
		t.Fatalf("New pool4: %v", err)
	}

	rep4Done := make(chan struct{})
	go func() {
		pool4.ReplenishOnce(context.Background())
		close(rep4Done)
	}()
	<-clockEntered

	close4Done := make(chan error, 1)
	go func() {
		close4Done <- pool4.Close(context.Background())
	}()
	select {
	case err := <-close4Done:
		close(releaseClock)
		<-rep4Done
		t.Fatalf("M-02/M-R04: Close returned prematurely while manual ReplenishOnce was still in flight: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(releaseClock)
	<-rep4Done
	if err := <-close4Done; err != nil {
		t.Fatalf("M-02/M-R04: expected clean Close after manual ReplenishOnce exited, got %v", err)
	}
}

type blockingDestroyRetryBackend struct {
	destroyStarted chan struct{}
	releaseDestroy chan struct{}
	once           sync.Once
	clock          func() time.Time
}

func (b *blockingDestroyRetryBackend) CreateIdle(_ context.Context, profile string) (IdleSlot, error) {
	return IdleSlot{ID: profile + "-cold", Profile: profile, CreatedAt: b.clock(), NetworkIsolated: true, TenantFree: true}, nil
}

func (b *blockingDestroyRetryBackend) AttachTenant(_ context.Context, _ IdleSlot, _ TenantBinding) error {
	return nil
}

func (b *blockingDestroyRetryBackend) Destroy(_ context.Context, _ string) error {
	b.once.Do(func() {
		b.destroyStarted <- struct{}{}
	})
	<-b.releaseDestroy
	return errors.New("still failing")
}

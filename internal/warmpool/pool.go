// Package warmpool maintains pre-warmed, tenant-free, network-isolated sandbox
// containers to reduce perceived sandbox startup latency from seconds to ~100ms
// without compromising tenant isolation. Claimed containers are strictly
// single-use and are never returned to the pool after tenant binding.
package warmpool

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrInvalidConfig           = errors.New("invalid warm pool configuration")
	ErrPoolClosed              = errors.New("warm pool is closed")
	ErrUnsafeIdleSlot          = errors.New("idle warm pool slot must be tenant-free and network-isolated")
	ErrUnsupportedScope        = errors.New("unknown warm pool profile")
	ErrDestroyBacklogSaturated = errors.New("warm pool destroy backlog saturated")
)

// IdleSlot represents a pre-warmed container before any tenant binding.
type IdleSlot struct {
	ID              string
	Profile         string
	CreatedAt       time.Time
	NetworkIsolated bool
	TenantFree      bool
}

// TenantBinding describes the per-tenant network and credential material
// attached when an IdleSlot is atomically claimed for a single sandbox.
type TenantBinding struct {
	TenantID  string
	SandboxID string
	NetworkID string
	ConfigRef string
}

// ClaimedSlot represents a single-use sandbox bound to one tenant.
type ClaimedSlot struct {
	ID        string
	Profile   string
	Binding   TenantBinding
	WarmHit   bool
	ClaimedAt time.Time
}

// Backend creates, binds, and destroys underlying runtime containers.
type Backend interface {
	CreateIdle(ctx context.Context, profile string) (IdleSlot, error)
	AttachTenant(ctx context.Context, slot IdleSlot, binding TenantBinding) error
	Destroy(ctx context.Context, id string) error
}

// ProfileConfig bounds pool size and idle lifetime for one sandbox profile.
type ProfileConfig struct {
	Profile  string
	MinReady int
	MaxIdle  int
	MaxAge   time.Duration
}

// Config configures a multi-profile warm pool.
type Config struct {
	Profiles          []ProfileConfig
	ReplenishInterval time.Duration
	Clock             func() time.Time
	DeferStart        bool
}

// Stats captures low-cardinality pool counters for observability.
type Stats struct {
	ReadyByProfile  map[string]int
	ClaimHits       uint64
	ColdFallbacks   uint64
	ExpiredRecycled uint64
	CreateErrors    uint64
	PendingDestroy  int
}

type profileState struct {
	cfg   ProfileConfig
	slots []IdleSlot
}

// Pool manages pre-warmed single-use sandbox slots across profiles.
type Pool struct {
	backend           Backend
	clock             func() time.Time
	replenishInterval time.Duration
	hasWarmReplenish  bool

	mu                     sync.Mutex
	started                bool
	closed                 bool
	profiles               map[string]*profileState
	pendingDestroy         []string
	pendingDestroyInFlight int

	claimHits       uint64
	coldFallbacks   uint64
	expiredRecycled uint64
	createErrors    uint64

	stopCh chan struct{}
	wg     sync.WaitGroup
	opsWG  sync.WaitGroup
}

// New constructs and starts a validated Pool.
func New(cfg Config, backend Backend) (*Pool, error) {
	if backend == nil || len(cfg.Profiles) == 0 {
		return nil, ErrInvalidConfig
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	interval := cfg.ReplenishInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}

	profiles := make(map[string]*profileState, len(cfg.Profiles))
	hasWarmReplenish := false
	for _, pc := range cfg.Profiles {
		if pc.Profile == "" || pc.MinReady < 0 || pc.MaxIdle < pc.MinReady {
			return nil, fmt.Errorf("%w: invalid profile %q", ErrInvalidConfig, pc.Profile)
		}
		if pc.MaxIdle > 0 {
			if pc.MaxAge <= 0 {
				return nil, fmt.Errorf("%w: invalid profile %q max_age", ErrInvalidConfig, pc.Profile)
			}
			if pc.MinReady > 0 {
				hasWarmReplenish = true
			}
		}
		if _, dup := profiles[pc.Profile]; dup {
			return nil, fmt.Errorf("%w: duplicate profile %q", ErrInvalidConfig, pc.Profile)
		}
		profiles[pc.Profile] = &profileState{cfg: pc}
	}

	p := &Pool{
		backend:           backend,
		clock:             clock,
		replenishInterval: interval,
		hasWarmReplenish:  hasWarmReplenish,
		profiles:          profiles,
		stopCh:            make(chan struct{}),
	}
	if !cfg.DeferStart {
		p.Start()
	}
	return p, nil
}

// Start begins the background replenish loop if any profile has MinReady > 0.
// Safe to call once (or idempotently) after startup recovery completes.
func (p *Pool) Start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.started || !p.hasWarmReplenish {
		return
	}
	p.started = true
	p.wg.Add(1)
	go p.replenishLoop(p.replenishInterval)
}

// ReplenishOnce evicts expired idle slots and refills each profile up to MinReady.
func (p *Pool) ReplenishOnce(ctx context.Context) {
	if ctx == nil || ctx.Err() != nil {
		return
	}
	var toDestroy []string
	var deficit []string

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.opsWG.Add(1)
	defer p.opsWG.Done()
	p.mu.Unlock()

	now := p.clock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if len(p.pendingDestroy) > 0 {
		toDestroy = append(toDestroy, p.pendingDestroy...)
		p.pendingDestroy = nil
	}
	for name, st := range p.profiles {
		kept := st.slots[:0]
		for _, slot := range st.slots {
			if now.Sub(slot.CreatedAt) >= st.cfg.MaxAge {
				toDestroy = append(toDestroy, slot.ID)
				p.expiredRecycled++
				continue
			}
			kept = append(kept, slot)
		}
		st.slots = kept
		for i := len(st.slots); i < st.cfg.MinReady; i++ {
			deficit = append(deficit, name)
		}
	}
	// Keep in-flight destroy retries accounted for under the backlog limit so
	// concurrent Claim cold-starts cannot bypass back-pressure while retries run.
	p.pendingDestroyInFlight += len(toDestroy)
	p.mu.Unlock()

	for i, id := range toDestroy {
		p.destroyOrEnqueue(ctx, id)
		p.mu.Lock()
		p.pendingDestroyInFlight--
		p.mu.Unlock()
		_ = i
	}
	for _, name := range deficit {
		if ctx.Err() != nil {
			return
		}
		// Back-pressure: halt further idle scaling whenever pendingDestroy is
		// saturated so we never spawn unbounded containers while teardown fails.
		p.mu.Lock()
		saturated := len(p.pendingDestroy)+p.pendingDestroyInFlight >= maxPendingDestroyQueue
		p.mu.Unlock()
		if saturated {
			return
		}
		slot, err := p.createValidatedIdle(ctx, name)
		if err != nil {
			p.mu.Lock()
			p.createErrors++
			p.mu.Unlock()
			continue
		}
		p.mu.Lock()
		st := p.profiles[name]
		if p.closed || len(st.slots) >= st.cfg.MaxIdle {
			p.mu.Unlock()
			rmCtx, rmCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			p.destroyOrEnqueue(rmCtx, slot.ID)
			rmCancel()
			continue
		}
		st.slots = append(st.slots, slot)
		p.mu.Unlock()
	}
}

// Claim atomically claims one clean pre-warmed slot (or falls back to cold
// creation when empty) and binds it to a single tenant.
func (p *Pool) Claim(ctx context.Context, profile string, binding TenantBinding) (ClaimedSlot, error) {
	if ctx == nil {
		return ClaimedSlot{}, ErrInvalidConfig
	}
	if binding.TenantID == "" || binding.SandboxID == "" {
		return ClaimedSlot{}, fmt.Errorf("%w: tenant_id and sandbox_id are required", ErrInvalidConfig)
	}

	var slot IdleSlot
	var warmHit bool
	var expired []string
	now := p.clock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ClaimedSlot{}, ErrPoolClosed
	}
	st, ok := p.profiles[profile]
	if !ok {
		p.mu.Unlock()
		return ClaimedSlot{}, fmt.Errorf("%w: %s", ErrUnsupportedScope, profile)
	}
	p.opsWG.Add(1)
	defer p.opsWG.Done()
	for len(st.slots) > 0 {
		candidate := st.slots[0]
		st.slots = st.slots[1:]
		if now.Sub(candidate.CreatedAt) >= st.cfg.MaxAge {
			expired = append(expired, candidate.ID)
			p.expiredRecycled++
			continue
		}
		slot = candidate
		warmHit = true
		p.claimHits++
		break
	}
	backlogSaturated := !warmHit && len(p.pendingDestroy)+p.pendingDestroyInFlight >= maxPendingDestroyQueue
	if !warmHit && !backlogSaturated {
		p.coldFallbacks++
	}
	p.mu.Unlock()

	for _, id := range expired {
		p.destroyOrEnqueue(ctx, id)
	}
	if backlogSaturated {
		return ClaimedSlot{}, ErrDestroyBacklogSaturated
	}

	if !warmHit {
		var err error
		slot, err = p.createValidatedIdle(ctx, profile)
		if err != nil {
			p.mu.Lock()
			p.createErrors++
			p.mu.Unlock()
			return ClaimedSlot{}, err
		}
	}

	if err := p.backend.AttachTenant(ctx, slot, binding); err != nil {
		// Fail closed: destroy slot rather than returning it to the pool.
		rmCtx, rmCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		p.destroyOrEnqueue(rmCtx, slot.ID)
		rmCancel()
		return ClaimedSlot{}, err
	}

	return ClaimedSlot{
		ID:        slot.ID,
		Profile:   profile,
		Binding:   binding,
		WarmHit:   warmHit,
		ClaimedAt: p.clock(),
	}, nil
}

// Destroy terminates a claimed sandbox container. Claimed containers are never
// recycled back into the pool.
func (p *Pool) Destroy(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidConfig
	}
	return p.backend.Destroy(ctx, id)
}

// Stats returns a point-in-time snapshot of pool metrics.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	ready := make(map[string]int, len(p.profiles))
	for name, st := range p.profiles {
		ready[name] = len(st.slots)
	}
	return Stats{
		ReadyByProfile:  ready,
		ClaimHits:       p.claimHits,
		ColdFallbacks:   p.coldFallbacks,
		ExpiredRecycled: p.expiredRecycled,
		CreateErrors:    p.createErrors,
		PendingDestroy:  len(p.pendingDestroy),
	}
}

// PendingDestroyIDs returns a defensive snapshot of any slot IDs whose
// teardown still requires retry (including after a partial Close failure).
func (p *Pool) PendingDestroyIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pendingDestroy) == 0 {
		return nil
	}
	out := make([]string, len(p.pendingDestroy))
	copy(out, p.pendingDestroy)
	return out
}

// Close stops background replenishment, waits for all in-flight Claim and
// replenish operations to settle, and destroys every idle and pending-destroy
// container. If any destroy fails, the failed IDs are preserved in the pending
// destroy backlog and subsequent Close calls retry them.
func (p *Pool) Close(ctx context.Context) error {
	p.mu.Lock()
	firstClose := !p.closed
	p.closed = true
	var remaining []string
	if len(p.pendingDestroy) > 0 {
		remaining = append(remaining, p.pendingDestroy...)
		p.pendingDestroy = nil
	}
	for _, st := range p.profiles {
		for _, slot := range st.slots {
			remaining = append(remaining, slot.ID)
		}
		st.slots = nil
	}
	if firstClose {
		close(p.stopCh)
	}
	p.mu.Unlock()

	// Wait for BOTH background replenishers and any in-flight Claim operations
	// before draining pendingDestroy so no late enqueue can be stranded.
	p.wg.Wait()
	p.opsWG.Wait()

	p.mu.Lock()
	if len(p.pendingDestroy) > 0 {
		remaining = append(remaining, p.pendingDestroy...)
		p.pendingDestroy = nil
	}
	p.mu.Unlock()

	var (
		firstErr error
		failed   []string
	)
	seen := make(map[string]struct{}, len(remaining))
	for _, id := range remaining {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if err := p.backend.Destroy(ctx, id); err != nil {
			failed = append(failed, id)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if len(failed) > 0 {
		p.mu.Lock()
		for _, id := range failed {
			exists := false
			for _, cur := range p.pendingDestroy {
				if cur == id {
					exists = true
					break
				}
			}
			if !exists {
				p.pendingDestroy = append(p.pendingDestroy, id)
			}
		}
		p.mu.Unlock()
	}
	return firstErr
}

const maxPendingDestroyQueue = 256

func (p *Pool) destroyOrEnqueue(ctx context.Context, id string) {
	if id == "" {
		return
	}
	if err := p.backend.Destroy(ctx, id); err == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, existing := range p.pendingDestroy {
		if existing == id {
			return
		}
	}
	p.pendingDestroy = append(p.pendingDestroy, id)
}

func (p *Pool) createValidatedIdle(ctx context.Context, profile string) (IdleSlot, error) {
	slot, err := p.backend.CreateIdle(ctx, profile)
	if err != nil {
		return IdleSlot{}, err
	}
	if slot.ID == "" || !slot.NetworkIsolated || !slot.TenantFree {
		if slot.ID != "" {
			p.destroyOrEnqueue(ctx, slot.ID)
		}
		return IdleSlot{}, ErrUnsafeIdleSlot
	}
	if slot.CreatedAt.IsZero() {
		slot.CreatedAt = p.clock()
	}
	slot.Profile = profile
	return slot, nil
}

func (p *Pool) replenishLoop(interval time.Duration) {
	defer p.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), interval)
			p.ReplenishOnce(ctx)
			cancel()
		}
	}
}

package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

type slotTransportKey struct {
	slotID  string
	slotGen uint64
}

type cancelCloser struct {
	mu      sync.Mutex
	done    bool
	aborted bool
	cancel  context.CancelFunc
	onAbort func()
}

func (c *cancelCloser) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done || c.aborted {
		return nil
	}
	c.aborted = true
	if c.cancel != nil {
		c.cancel()
	}
	if c.onAbort != nil {
		c.onAbort()
	}
	return nil
}

// Finish synchronizes HTTP handler completion with any concurrent revocation
// callback (P1-02): if Close() is already executing onAbort (ResponseController
// deadlines), Finish blocks until it completes; otherwise Finish marks done=true
// so any subsequent Close() is a no-op and never touches ResponseWriter after
// ServeHTTP returns.
func (c *cancelCloser) Finish() {
	c.mu.Lock()
	c.done = true
	c.mu.Unlock()
}

const (
	defaultRevokedRetention    = 15 * time.Minute
	opportunisticPruneMinCount = 1024
	maxOpportunisticPruneEvery = time.Minute
)

// ActiveConnRegistry indexes all live WebSocket connections AND active HTTP
// proxy streams by BOTH BrowserSession ID and (slotID, slotGen), and maintains
// an isolated per-(slotID, slotGen) *http.Transport so upstream connections are
// never pooled across slots or generations (P0-05, P1-E).
type ActiveConnRegistry struct {
	maxPerSlot       int
	revokedRetention time.Duration
	clock            func() time.Time

	mu             sync.Mutex
	closed         bool
	bySession      map[string]map[io.Closer]struct{}
	bySlot         map[slotTransportKey]map[io.Closer]struct{}
	wsCountBySlot  map[slotTransportKey]int
	transports     map[slotTransportKey]*http.Transport
	revokedSession map[string]time.Time
	revokedSlot    map[slotTransportKey]time.Time
	lastPrune      time.Time
	wg             sync.WaitGroup
}

// NewActiveConnRegistry creates a bounded connection & transport registry.
func NewActiveConnRegistry(maxPerSlot int) *ActiveConnRegistry {
	return NewActiveConnRegistryWithOptions(maxPerSlot, defaultRevokedRetention, nil)
}

// NewActiveConnRegistryWithOptions creates a bounded connection & transport
// registry with configurable revocation-tombstone retention and clock.
func NewActiveConnRegistryWithOptions(maxPerSlot int, revokedRetention time.Duration, clock func() time.Time) *ActiveConnRegistry {
	if maxPerSlot <= 0 {
		maxPerSlot = 32
	}
	if revokedRetention <= 0 {
		revokedRetention = defaultRevokedRetention
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &ActiveConnRegistry{
		maxPerSlot:       maxPerSlot,
		revokedRetention: revokedRetention,
		clock:            clock,
		bySession:        make(map[string]map[io.Closer]struct{}),
		bySlot:           make(map[slotTransportKey]map[io.Closer]struct{}),
		wsCountBySlot:    make(map[slotTransportKey]int),
		transports:       make(map[slotTransportKey]*http.Transport),
		revokedSession:   make(map[string]time.Time),
		revokedSlot:      make(map[slotTransportKey]time.Time),
	}
}

// Register tracks an active hijacked/WebSocket connection subject to
// MaxConnectionsPerSlot. Returns false if the session/slot is already revoked
// or exceeds MaxConnectionsPerSlot.
func (r *ActiveConnRegistry) Register(sessionID, slotID string, slotGen uint64, conn io.Closer) (unregister func(), ok bool) {
	return r.registerCloser(sessionID, slotID, slotGen, conn, true)
}

// RegisterHTTPStream tracks an active HTTP proxy request's cancel func and
// optional downstream I/O deadline abort callback so revoking a BrowserSession
// or Slot immediately aborts BOTH upstream fetches and stalled downstream
// writes without disrupting other sessions on the same slot (P1-E, P1-02).
func (r *ActiveConnRegistry) RegisterHTTPStream(sessionID, slotID string, slotGen uint64, cancel context.CancelFunc, onAbort func()) (unregister func(), ok bool) {
	if cancel == nil {
		return func() {}, false
	}
	cc := &cancelCloser{cancel: cancel, onAbort: onAbort}
	unreg, allowed := r.registerCloser(sessionID, slotID, slotGen, cc, false)
	if !allowed {
		return func() {}, false
	}
	var finishOnce sync.Once
	return func() {
		finishOnce.Do(func() {
			cc.Finish()
			unreg()
		})
	}, true
}

func (r *ActiveConnRegistry) registerCloser(sessionID, slotID string, slotGen uint64, conn io.Closer, countTowardsWSLimit bool) (unregister func(), ok bool) {
	if conn == nil || sessionID == "" || slotID == "" {
		return func() {}, false
	}
	sk := slotTransportKey{slotID: slotID, slotGen: slotGen}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return func() {}, false
	}
	if _, rev := r.revokedSession[sessionID]; rev {
		return func() {}, false
	}
	if _, rev := r.revokedSlot[sk]; rev {
		return func() {}, false
	}
	if countTowardsWSLimit && r.wsCountBySlot[sk] >= r.maxPerSlot {
		return func() {}, false
	}
	if r.bySession[sessionID] == nil {
		r.bySession[sessionID] = make(map[io.Closer]struct{})
	}
	if r.bySlot[sk] == nil {
		r.bySlot[sk] = make(map[io.Closer]struct{})
	}
	r.bySession[sessionID][conn] = struct{}{}
	r.bySlot[sk][conn] = struct{}{}
	if countTowardsWSLimit {
		r.wsCountBySlot[sk]++
	}
	r.wg.Add(1)

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if set := r.bySession[sessionID]; set != nil {
				delete(set, conn)
				if len(set) == 0 {
					delete(r.bySession, sessionID)
				}
			}
			if set := r.bySlot[sk]; set != nil {
				delete(set, conn)
				if len(set) == 0 {
					delete(r.bySlot, sk)
				}
			}
			if countTowardsWSLimit {
				if r.wsCountBySlot[sk] > 1 {
					r.wsCountBySlot[sk]--
				} else {
					delete(r.wsCountBySlot, sk)
				}
			}
			r.mu.Unlock()
			r.wg.Done()
		})
	}, true
}

// TransportForSlot returns (or lazily creates) a dedicated *http.Transport
// pinned exclusively to (slotID, slotGen). Refuses closed registries or
// revoked slot generations (P1-09, P1-10).
func (r *ActiveConnRegistry) TransportForSlot(slotID string, slotGen uint64, idleTimeout time.Duration, dialFn func(ctx context.Context) (net.Conn, error)) (*http.Transport, error) {
	sk := slotTransportKey{slotID: slotID, slotGen: slotGen}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrSlotUnavailable
	}
	if _, rev := r.revokedSlot[sk]; rev {
		return nil, ErrSlotUnavailable
	}
	if tr, exists := r.transports[sk]; exists {
		return tr, nil
	}
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialFn(ctx)
		},
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       idleTimeout,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	}
	r.transports[sk] = tr
	return tr, nil
}

// RevokeSession immediately closes every active connection bound to sessionID.
func (r *ActiveConnRegistry) RevokeSession(sessionID string) int {
	now := r.clock()
	r.mu.Lock()
	r.revokedSession[sessionID] = now
	var toClose []io.Closer
	if set := r.bySession[sessionID]; set != nil {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(r.bySession, sessionID)
	}
	if r.shouldOpportunisticPruneLocked(now) {
		r.pruneRevokedLocked(now)
	}
	r.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// RevokeSlot immediately closes every active connection and idle upstream UDS
// transport bound to (slotID, slotGen). If slotGen == 0, all generations of
// slotID are terminated.
func (r *ActiveConnRegistry) RevokeSlot(slotID string, slotGen uint64) int {
	now := r.clock()
	r.mu.Lock()
	var toClose []io.Closer
	var transports []*http.Transport

	if slotGen != 0 {
		sk := slotTransportKey{slotID: slotID, slotGen: slotGen}
		r.revokedSlot[sk] = now
	}
	for sk, set := range r.bySlot {
		if sk.slotID == slotID && (slotGen == 0 || sk.slotGen == slotGen) {
			r.revokedSlot[sk] = now
			for c := range set {
				toClose = append(toClose, c)
			}
			delete(r.bySlot, sk)
		}
	}
	for sk, tr := range r.transports {
		if sk.slotID == slotID && (slotGen == 0 || sk.slotGen == slotGen) {
			transports = append(transports, tr)
			delete(r.transports, sk)
		}
	}
	if r.shouldOpportunisticPruneLocked(now) {
		r.pruneRevokedLocked(now)
	}
	r.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
	return len(toClose)
}

// HasActiveSlot reports whether any live HTTP stream or WebSocket connection is
// currently registered for (slotID, slotGen).
func (r *ActiveConnRegistry) HasActiveSlot(slotID string, slotGen uint64) bool {
	if slotID == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slotGen != 0 {
		return len(r.bySlot[slotTransportKey{slotID: slotID, slotGen: slotGen}]) > 0
	}
	for sk, set := range r.bySlot {
		if sk.slotID == slotID && len(set) > 0 {
			return true
		}
	}
	return false
}

// PruneRevoked reclaims expired session and slot revocation tombstones whose
// retention window has elapsed, preventing unbounded memory growth in
// long-running controllers while preserving race fencing for live sessions.
func (r *ActiveConnRegistry) PruneRevoked() int {
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pruneRevokedLocked(now)
}

func (r *ActiveConnRegistry) shouldOpportunisticPruneLocked(now time.Time) bool {
	if len(r.revokedSession)+len(r.revokedSlot) < opportunisticPruneMinCount {
		return false
	}
	interval := r.revokedRetention / 4
	if interval > maxOpportunisticPruneEvery {
		interval = maxOpportunisticPruneEvery
	}
	if interval < time.Second {
		interval = time.Second
	}
	return r.lastPrune.IsZero() || now.Sub(r.lastPrune) >= interval
}

func (r *ActiveConnRegistry) pruneRevokedLocked(now time.Time) int {
	r.lastPrune = now
	cutoff := now.Add(-r.revokedRetention)
	pruned := 0
	for sid, revokedAt := range r.revokedSession {
		if revokedAt.Before(cutoff) && len(r.bySession[sid]) == 0 {
			delete(r.revokedSession, sid)
			pruned++
		}
	}
	for sk, revokedAt := range r.revokedSlot {
		if revokedAt.Before(cutoff) && len(r.bySlot[sk]) == 0 && r.transports[sk] == nil {
			delete(r.revokedSlot, sk)
			pruned++
		}
	}
	return pruned
}

// BeginClose permanently closes the registry against new registrations and
// transports and immediately signals every active WebSocket connection, HTTP
// stream, and idle transport to terminate without blocking (P1-10, P1-02).
func (r *ActiveConnRegistry) BeginClose() {
	r.mu.Lock()
	r.closed = true
	var toClose []io.Closer
	var transports []*http.Transport
	for sk, set := range r.bySlot {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(r.bySlot, sk)
	}
	r.bySession = make(map[string]map[io.Closer]struct{})
	for sk, tr := range r.transports {
		transports = append(transports, tr)
		delete(r.transports, sk)
	}
	r.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
}

// Wait waits for all tracked proxy goroutines to exit, bounded by ctx (P1-02).
func (r *ActiveConnRegistry) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CloseAll initiates shutdown via BeginClose and waits bounded by ctx.
func (r *ActiveConnRegistry) CloseAll(ctx context.Context) error {
	r.BeginClose()
	if ctx == nil {
		ctx = context.Background()
	}
	return r.Wait(ctx)
}

package egresscore

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// TokenBucket implements a monotonic-clock, context-cancellable token bucket
// rate limiter suitable for both byte bandwidth throttling and QPS limiting.
type TokenBucket struct {
	mu       sync.Mutex
	rate     float64 // tokens per second
	burst    float64 // maximum accumulated tokens
	tokens   float64
	lastTime time.Time
	now      func() time.Time
}

// NewTokenBucket constructs a TokenBucket with the given per-second rate and
// burst ceiling. If burst < 1, it defaults to rate.
func NewTokenBucket(ratePerSec, burst int64) *TokenBucket {
	return newTokenBucketWithClock(ratePerSec, burst, time.Now)
}

func newTokenBucketWithClock(ratePerSec, burst int64, clock func() time.Time) *TokenBucket {
	if clock == nil {
		clock = time.Now
	}
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	if burst <= 0 {
		burst = ratePerSec
	}
	return &TokenBucket{
		rate:     float64(ratePerSec),
		burst:    float64(burst),
		tokens:   float64(burst),
		lastTime: clock(),
		now:      clock,
	}
}

func (b *TokenBucket) refillLocked(now time.Time) {
	if now.After(b.lastTime) {
		elapsed := now.Sub(b.lastTime).Seconds()
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.lastTime = now
	}
}

// Allow attempts to consume n tokens without blocking.
func (b *TokenBucket) Allow(n int64) bool {
	if b == nil || n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked(b.now())
	need := float64(n)
	if b.tokens < need {
		return false
	}
	b.tokens -= need
	return true
}

// Wait blocks until n tokens are available or ctx is canceled. Large n values
// exceeding burst are consumed in bounded chunks so callers never deadlock.
func (b *TokenBucket) Wait(ctx context.Context, n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	remaining := float64(n)
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.mu.Lock()
		b.refillLocked(b.now())
		chunk := remaining
		if chunk > b.burst {
			chunk = b.burst
		}
		if b.tokens >= chunk {
			b.tokens -= chunk
			remaining -= chunk
			b.mu.Unlock()
			continue
		}
		deficit := chunk - b.tokens
		waitDur := time.Duration((deficit / b.rate) * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		b.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

// QPSLimiter enforces non-blocking per-second request rate limits (e.g. DNS
// queries and new tunnel establishments).
type QPSLimiter struct {
	bucket *TokenBucket
}

// NewQPSLimiter creates a QPSLimiter allowing qps requests/second with a 1s burst.
func NewQPSLimiter(qps int) *QPSLimiter {
	if qps <= 0 {
		return &QPSLimiter{}
	}
	return &QPSLimiter{bucket: NewTokenBucket(int64(qps), int64(qps))}
}

// Allow reports whether one operation is permitted under the QPS budget.
func (l *QPSLimiter) Allow() bool {
	if l == nil || l.bucket == nil {
		return true
	}
	return l.bucket.Allow(1)
}

// SlotByteBudget enforces a cumulative, process-scoped byte ceiling shared
// across all concurrent and sequential HTTP/TLS tunnels of one slot lease.
// It is safe for concurrent use and supports monotonic limit tightening while
// preserving already-consumed bytes.
type SlotByteBudget struct {
	mu    sync.Mutex
	limit int64
	used  int64
}

// NewSlotByteBudget constructs a cumulative byte budget. A non-positive limit
// represents an unbounded budget (no cumulative cap).
func NewSlotByteBudget(limit int64) *SlotByteBudget {
	if limit < 0 {
		limit = 0
	}
	return &SlotByteBudget{limit: limit}
}

// Reserve atomically claims n bytes from the cumulative slot budget.
// Returns false if claiming n bytes would exceed the active limit.
func (b *SlotByteBudget) Reserve(n int64) bool {
	if b == nil || n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		b.used += n
		return true
	}
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

// Refund releases n previously reserved bytes (e.g., on short write or cancel).
func (b *SlotByteBudget) Refund(n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
}

// Used returns total bytes consumed so far.
func (b *SlotByteBudget) Used() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Limit returns the current cumulative byte cap (0 = unbounded).
func (b *SlotByteBudget) Limit() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit
}

// Remaining returns remaining bytes available before hitting the cap (-1 if unbounded).
func (b *SlotByteBudget) Remaining() int64 {
	if b == nil {
		return -1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		return -1
	}
	if b.used >= b.limit {
		return 0
	}
	return b.limit - b.used
}

// TightenLimit monotonically reduces the active byte cap while retaining all
// previously consumed bytes.
func (b *SlotByteBudget) TightenLimit(newLimit int64) {
	if b == nil || newLimit <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit == 0 || newLimit < b.limit {
		b.limit = newLimit
	}
}

// MeterConfig configures byte caps, bandwidth throttling, and idle deadlines
// on a MeteredConn wrapping an outbound tunnel connection.
type MeterConfig struct {
	Ctx            context.Context
	MaxTotalBytes  int64
	MaxTxBytes     int64
	MaxRxBytes     int64
	BytesPerSecond int64
	IdleTimeout    time.Duration
	SlotBudget     *SlotByteBudget
	OnQuotaExceed  func(direction string, tx, rx int64)
}

// MeteredConn wraps an upstream net.Conn to enforce exact TX/RX/total byte
// caps, optional cumulative per-slot byte caps, context-cancellable token-bucket
// throttling, and sliding idle deadlines across HTTP, TLS, CONNECT, and
// WebSocket streams.
type MeteredConn struct {
	net.Conn
	ctx           context.Context
	maxTotal      int64
	maxTx         int64
	maxRx         int64
	idleTimeout   time.Duration
	txLimiter     *TokenBucket
	rxLimiter     *TokenBucket
	slotBudget    *SlotByteBudget
	onQuotaExceed func(direction string, tx, rx int64)

	budgetMu   sync.Mutex
	txBytes    atomic.Int64
	rxBytes    atomic.Int64
	exceedOnce sync.Once
}

// NewMeteredConn wraps conn with byte accounting, quota caps, and optional
// bandwidth throttling.
func NewMeteredConn(conn net.Conn, cfg MeterConfig) *MeteredConn {
	ctx := cfg.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	var txLim, rxLim *TokenBucket
	if cfg.BytesPerSecond > 0 {
		burst := cfg.BytesPerSecond
		if burst < 16<<10 {
			burst = 16 << 10
		}
		txLim = NewTokenBucket(cfg.BytesPerSecond, burst)
		rxLim = NewTokenBucket(cfg.BytesPerSecond, burst)
	}
	return &MeteredConn{
		Conn:          conn,
		ctx:           ctx,
		maxTotal:      cfg.MaxTotalBytes,
		maxTx:         cfg.MaxTxBytes,
		maxRx:         cfg.MaxRxBytes,
		idleTimeout:   cfg.IdleTimeout,
		txLimiter:     txLim,
		rxLimiter:     rxLim,
		slotBudget:    cfg.SlotBudget,
		onQuotaExceed: cfg.OnQuotaExceed,
	}
}

// Stats returns the cumulative outbound (tx) and inbound (rx) bytes observed.
func (m *MeteredConn) Stats() (tx int64, rx int64) {
	return m.txBytes.Load(), m.rxBytes.Load()
}

func (m *MeteredConn) failQuota(direction string) error {
	m.exceedOnce.Do(func() {
		if m.onQuotaExceed != nil {
			m.onQuotaExceed(direction, m.txBytes.Load(), m.rxBytes.Load())
		}
		_ = m.Conn.Close()
	})
	return ErrQuotaExceeded
}

// Read meters inbound upstream bytes (rx) and enforces rx/total caps,
// cumulative slot byte caps, and bandwidth limits.
func (m *MeteredConn) Read(p []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		_ = m.Conn.Close()
		return 0, err
	}
	if m.idleTimeout > 0 {
		_ = m.Conn.SetReadDeadline(time.Now().Add(m.idleTimeout))
	}
	n, err := m.Conn.Read(p)
	if n > 0 {
		m.budgetMu.Lock()
		rx := m.rxBytes.Add(int64(n))
		tx := m.txBytes.Load()
		over := (m.maxRx > 0 && rx > m.maxRx) || (m.maxTotal > 0 && tx+rx > m.maxTotal)
		if !over && m.slotBudget != nil && !m.slotBudget.Reserve(int64(n)) {
			over = true
		}
		m.budgetMu.Unlock()
		if over {
			return 0, m.failQuota("rx")
		}
		if m.rxLimiter != nil {
			if waitErr := m.rxLimiter.Wait(m.ctx, int64(n)); waitErr != nil {
				_ = m.Conn.Close()
				return 0, waitErr
			}
		}
	}
	return n, err
}

// Write meters outbound bytes (tx) and atomically reserves tx/total and
// cumulative slot byte budgets BEFORE forwarding over the wire so concurrent
// writers cannot bypass limits.
func (m *MeteredConn) Write(p []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		_ = m.Conn.Close()
		return 0, err
	}
	reserved := int64(len(p))
	if reserved > 0 {
		m.budgetMu.Lock()
		curTx := m.txBytes.Load()
		curRx := m.rxBytes.Load()
		newTx := curTx + reserved
		if (m.maxTx > 0 && newTx > m.maxTx) || (m.maxTotal > 0 && newTx+curRx > m.maxTotal) {
			m.budgetMu.Unlock()
			return 0, m.failQuota("tx")
		}
		if m.slotBudget != nil && !m.slotBudget.Reserve(reserved) {
			m.budgetMu.Unlock()
			return 0, m.failQuota("tx")
		}
		m.txBytes.Store(newTx)
		m.budgetMu.Unlock()

		if m.txLimiter != nil {
			if waitErr := m.txLimiter.Wait(m.ctx, reserved); waitErr != nil {
				m.budgetMu.Lock()
				m.txBytes.Add(-reserved)
				if m.slotBudget != nil {
					m.slotBudget.Refund(reserved)
				}
				m.budgetMu.Unlock()
				_ = m.Conn.Close()
				return 0, waitErr
			}
		}
	}
	if m.idleTimeout > 0 {
		_ = m.Conn.SetWriteDeadline(time.Now().Add(m.idleTimeout))
	}
	n, err := m.Conn.Write(p)
	if unused := reserved - int64(n); unused > 0 {
		m.budgetMu.Lock()
		m.txBytes.Add(-unused)
		if m.slotBudget != nil {
			m.slotBudget.Refund(unused)
		}
		m.budgetMu.Unlock()
	}
	return n, err
}

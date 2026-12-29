// Package valkeynotify provides an OPTIONAL soft-state Valkey/Redis Pub/Sub
// fan-out and activity write-coalescing accelerator for multi-replica HA
// deployments (ADR 0066 Invariant #5). Correctness NEVER depends on Valkey.
package valkeynotify

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

const (
	defaultRevocationChannel = "sandbox:composable:revocations"
	defaultPublishQueueSize  = 256
)

// RevocationEvent signals peer replicas to immediately drop cached Gateway,
// Live, or PreviewBroker connections for a revoked slot or workspace.
type RevocationEvent struct {
	OriginReplicaID     string    `json:"origin_replica_id,omitempty"`
	TenantID            string    `json:"tenant_id,omitempty"`
	WorkspaceID         string    `json:"workspace_id,omitempty"`
	WorkspaceGeneration uint64    `json:"workspace_generation,omitempty"`
	SlotID              string    `json:"slot_id,omitempty"`
	SlotGeneration      uint64    `json:"slot_generation,omitempty"`
	Reason              string    `json:"reason,omitempty"`
	EmittedAt           time.Time `json:"emitted_at"`
}

// Config configures the optional soft-state Valkey notifier.
type Config struct {
	ReplicaID               string
	Channel                 string
	PublishTimeout          time.Duration
	PublishQueueSize        int
	ActivityCoalesceWindow  time.Duration
	MaxTrackedActivitySlots int
}

// Notifier performs non-blocking best-effort cross-replica revocation Pub/Sub
// fan-out and local activity-touch write coalescing. A nil client operates
// safely as a no-op.
type Notifier struct {
	client         goredis.UniversalClient
	replicaID      string
	channel        string
	publishTimeout time.Duration
	coalesceWindow time.Duration
	maxTracked     int
	publishErrors  atomic.Int64

	pubMu     sync.RWMutex
	pubClosed bool
	pubCh     chan []byte
	pubCancel context.CancelFunc
	pubDone   chan struct{}

	actMu       sync.Mutex
	lastTouched map[string]time.Time
}

// New constructs a soft-state Notifier (nil client enables zero-Valkey mode).
func New(client goredis.UniversalClient, cfg Config) *Notifier {
	if cfg.Channel == "" {
		cfg.Channel = defaultRevocationChannel
	}
	if cfg.PublishTimeout <= 0 {
		cfg.PublishTimeout = 250 * time.Millisecond
	}
	if cfg.PublishQueueSize <= 0 {
		cfg.PublishQueueSize = defaultPublishQueueSize
	}
	if cfg.ActivityCoalesceWindow <= 0 {
		cfg.ActivityCoalesceWindow = 5 * time.Second
	}
	if cfg.MaxTrackedActivitySlots <= 0 {
		cfg.MaxTrackedActivitySlots = 4096
	}
	n := &Notifier{
		client:         client,
		replicaID:      cfg.ReplicaID,
		channel:        cfg.Channel,
		publishTimeout: cfg.PublishTimeout,
		coalesceWindow: cfg.ActivityCoalesceWindow,
		maxTracked:     cfg.MaxTrackedActivitySlots,
		lastTouched:    make(map[string]time.Time),
	}
	if client != nil {
		pubCtx, cancel := context.WithCancel(context.Background())
		n.pubCh = make(chan []byte, cfg.PublishQueueSize)
		n.pubCancel = cancel
		n.pubDone = make(chan struct{})
		go n.publishLoop(pubCtx)
	}
	return n
}

func (n *Notifier) publishLoop(ctx context.Context) {
	defer close(n.pubDone)
	for {
		select {
		case <-ctx.Done():
			return
		case raw, ok := <-n.pubCh:
			if !ok {
				return
			}
			pubCtx, cancel := context.WithTimeout(ctx, n.publishTimeout)
			if err := n.client.Publish(pubCtx, n.channel, raw).Err(); err != nil {
				n.publishErrors.Add(1)
			}
			cancel()
		}
	}
}

func (n *Notifier) Enabled() bool { return n != nil && n.client != nil }

func (n *Notifier) PublishErrors() int64 {
	if n == nil {
		return 0
	}
	return n.publishErrors.Load()
}

// Close stops the asynchronous publish worker cleanly.
func (n *Notifier) Close() error {
	if n == nil || n.pubCancel == nil {
		return nil
	}
	n.pubMu.Lock()
	if n.pubClosed {
		n.pubMu.Unlock()
		return nil
	}
	n.pubClosed = true
	n.pubCancel()
	close(n.pubCh)
	n.pubMu.Unlock()
	<-n.pubDone
	return nil
}

// PublishRevocation enqueues ev non-blockingly for cross-replica fan-out so a
// slow or unreachable Valkey NEVER blocks PG-authoritative control-plane paths (H-10).
func (n *Notifier) PublishRevocation(_ context.Context, ev RevocationEvent) {
	if !n.Enabled() {
		return
	}
	if ev.OriginReplicaID == "" {
		ev.OriginReplicaID = n.replicaID
	}
	if ev.EmittedAt.IsZero() {
		ev.EmittedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		n.publishErrors.Add(1)
		return
	}
	n.pubMu.RLock()
	defer n.pubMu.RUnlock()
	if n.pubClosed {
		n.publishErrors.Add(1)
		return
	}
	select {
	case n.pubCh <- raw:
	default:
		n.publishErrors.Add(1)
	}
}

// SubscribeRevocations listens for peer revocation events until ctx cancels,
// reconnecting with bounded exponential backoff on transient Valkey disconnects (M-3).
func (n *Notifier) SubscribeRevocations(ctx context.Context, handler func(RevocationEvent)) {
	if !n.Enabled() || handler == nil {
		return
	}
	backoff := 100 * time.Millisecond
	const maxBackoff = 5 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		ps := n.client.Subscribe(ctx, n.channel)
		ch := ps.Channel()
		closed := false
		for !closed {
			select {
			case <-ctx.Done():
				_ = ps.Close()
				return
			case msg, ok := <-ch:
				if !ok {
					closed = true
					break
				}
				backoff = 100 * time.Millisecond
				var ev RevocationEvent
				if json.Unmarshal([]byte(msg.Payload), &ev) == nil {
					if n.replicaID != "" && ev.OriginReplicaID == n.replicaID {
						continue
					}
					handler(ev)
				}
			}
		}
		_ = ps.Close()
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff = min(backoff*2, maxBackoff)
		}
	}
}

// ShouldFlushActivity coalesces rapid touches into at most one PG update per window.
func (n *Notifier) ShouldFlushActivity(slotKey string, now time.Time) bool {
	if n == nil || slotKey == "" {
		return true
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	n.actMu.Lock()
	defer n.actMu.Unlock()
	if prev, ok := n.lastTouched[slotKey]; ok && now.Sub(prev) < n.coalesceWindow {
		return false
	}
	if len(n.lastTouched) >= n.maxTracked {
		clear(n.lastTouched)
	}
	n.lastTouched[slotKey] = now
	return true
}

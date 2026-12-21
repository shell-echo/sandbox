package egresscore

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Decision records the policy outcome of an egress DNS or connection attempt.
type Decision string

const (
	DecisionAllow         Decision = "allow"
	DecisionDeny          Decision = "deny"
	DecisionRevoke        Decision = "revoke"
	DecisionQuotaExceeded Decision = "quota_exceeded"
	DecisionError         Decision = "error"
)

// AuditEvent is a strictly sanitized, bounded structured egress audit record.
// It never includes URL paths, query strings, request headers, cookies, or secrets.
type AuditEvent struct {
	Timestamp    time.Time `json:"timestamp"`
	TenantID     string    `json:"tenant_id,omitempty"`
	WorkspaceID  string    `json:"workspace_id,omitempty"`
	SandboxID    string    `json:"sandbox_id,omitempty"`
	SlotID       string    `json:"slot_id,omitempty"`
	LeaseID      string    `json:"lease_id,omitempty"`
	PolicyRef    string    `json:"policy_ref"`
	PolicyDigest string    `json:"policy_digest,omitempty"`
	Mode         Mode      `json:"mode"`
	Proto        string    `json:"proto"` // dns, http, tls, connect
	Host         string    `json:"host,omitempty"`
	Port         uint16    `json:"port,omitempty"`
	SNI          string    `json:"sni,omitempty"`
	Decision     Decision  `json:"decision"`
	Reason       string    `json:"reason"`
	BytesTx      int64     `json:"bytes_tx,omitempty"`
	BytesRx      int64     `json:"bytes_rx,omitempty"`
	DurationMs   int64     `json:"duration_ms,omitempty"`
}

// AuditSink persists or forwards sanitized egress audit events.
type AuditSink interface {
	Emit(ctx context.Context, event AuditEvent) error
}

// MetricKind categorizes strictly low-cardinality Prometheus metrics.
type MetricKind string

const (
	MetricConnection      MetricKind = "connection"
	MetricActiveTunnel    MetricKind = "active_tunnel"
	MetricBytes           MetricKind = "bytes"
	MetricDenial          MetricKind = "denial"
	MetricDNSQuery        MetricKind = "dns_query"
	MetricQuotaExhaustion MetricKind = "quota_exhaustion"
	MetricCleanupFailure  MetricKind = "cleanup_failure"
)

// MetricEvent carries strictly low-cardinality labels (never tenant, workspace,
// sandbox, slot, or full hostname).
type MetricEvent struct {
	Kind      MetricKind
	Mode      Mode
	Proto     string
	Decision  Decision
	Reason    string
	Direction string // tx | rx
	Scope     string // tunnel | slot | workspace | tenant
	Resource  string // container | network | lease
	Value     int64
}

// MetricsRecorder receives low-cardinality operational metrics from egresscore.
type MetricsRecorder interface {
	Record(event MetricEvent)
}

// BoundedAuditQueue decouples latency-sensitive network forwarding goroutines
// from slow audit sinks while prioritizing critical security events (deny,
// revoke, quota_exceeded, error) over high-volume allow traffic.
type BoundedAuditQueue struct {
	sink     AuditSink
	critical chan AuditEvent
	normal   chan AuditEvent

	mu     sync.Mutex
	closed bool

	done            chan struct{}
	droppedAllow    atomic.Int64
	droppedCritical atomic.Int64
	sinkErrors      atomic.Int64
}

// NewBoundedAuditQueue creates and starts a background worker draining critical
// and normal audit queues into sink.
func NewBoundedAuditQueue(sink AuditSink, criticalCap, normalCap int) *BoundedAuditQueue {
	if criticalCap <= 0 {
		criticalCap = 256
	}
	if normalCap <= 0 {
		normalCap = 1024
	}
	q := &BoundedAuditQueue{
		sink:     sink,
		critical: make(chan AuditEvent, criticalCap),
		normal:   make(chan AuditEvent, normalCap),
		done:     make(chan struct{}),
	}
	go q.run()
	return q
}

// Enqueue submits an audit event without blocking the caller. Critical events
// are routed to a dedicated high-priority buffer so allow bursts cannot starve
// deny/revoke/quota records.
func (q *BoundedAuditQueue) Enqueue(event AuditEvent) {
	if q == nil {
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	if isCriticalDecision(event.Decision) {
		select {
		case q.critical <- event:
		default:
			q.droppedCritical.Add(1)
		}
	} else {
		select {
		case q.normal <- event:
		default:
			q.droppedAllow.Add(1)
		}
	}
	q.mu.Unlock()
}

func isCriticalDecision(d Decision) bool {
	return d != DecisionAllow
}

func (q *BoundedAuditQueue) emitOne(event AuditEvent) {
	if q.sink == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := q.sink.Emit(ctx, event); err != nil {
		q.sinkErrors.Add(1)
	}
}

func (q *BoundedAuditQueue) run() {
	defer close(q.done)
	critCh := q.critical
	normCh := q.normal
	for critCh != nil || normCh != nil {
		// Prioritize critical events whenever both queues have items.
		if critCh != nil {
			select {
			case ev, ok := <-critCh:
				if !ok {
					critCh = nil
					continue
				}
				q.emitOne(ev)
				continue
			default:
			}
		}
		select {
		case ev, ok := <-critCh:
			if !ok {
				critCh = nil
				continue
			}
			q.emitOne(ev)
		case ev, ok := <-normCh:
			if !ok {
				normCh = nil
				continue
			}
			q.emitOne(ev)
		}
	}
}

// FlushAndClose stops accepting new events and waits until all queued events
// are emitted or ctx expires (used during gateway SIGTERM drain).
func (q *BoundedAuditQueue) FlushAndClose(ctx context.Context) error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.critical)
		close(q.normal)
	}
	q.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-q.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DroppedAllow returns the count of normal allow events dropped due to saturation.
func (q *BoundedAuditQueue) DroppedAllow() int64 { return q.droppedAllow.Load() }

// DroppedCritical returns the count of critical events dropped due to saturation.
func (q *BoundedAuditQueue) DroppedCritical() int64 { return q.droppedCritical.Load() }

// SinkErrors returns the count of AuditSink.Emit failures observed.
func (q *BoundedAuditQueue) SinkErrors() int64 { return q.sinkErrors.Load() }

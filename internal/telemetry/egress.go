package telemetry

import (
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

// EgressMetricsRecorder implements egresscore.MetricsRecorder using strictly
// bounded, low-cardinality Prometheus label allowlists (ADR 0056). High-
// cardinality fields (tenant_id, workspace_id, slot_id, host) are never
// accepted as Prometheus labels.
type EgressMetricsRecorder struct {
	mu               sync.Mutex
	connections      map[string]int64
	activeTunnels    map[string]int64
	bytes            map[string]int64
	denials          map[string]int64
	dnsQueries       map[string]int64
	quotaExhaustions map[string]int64
	cleanupFailures  map[string]int64
}

// NewEgressMetricsRecorder creates a thread-safe low-cardinality egress metrics recorder.
func NewEgressMetricsRecorder() *EgressMetricsRecorder {
	return &EgressMetricsRecorder{
		connections:      make(map[string]int64),
		activeTunnels:    make(map[string]int64),
		bytes:            make(map[string]int64),
		denials:          make(map[string]int64),
		dnsQueries:       make(map[string]int64),
		quotaExhaustions: make(map[string]int64),
		cleanupFailures:  make(map[string]int64),
	}
}

// Record updates the corresponding bounded counter or gauge.
func (r *EgressMetricsRecorder) Record(ev egresscore.MetricEvent) {
	if r == nil {
		return
	}
	mode := sanitizeEgressMode(string(ev.Mode))
	proto := sanitizeEgressProto(ev.Proto)
	decision := sanitizeEgressDecision(string(ev.Decision))
	reason := sanitizeEgressReason(ev.Reason)

	r.mu.Lock()
	defer r.mu.Unlock()

	switch ev.Kind {
	case egresscore.MetricConnection:
		key := fmt.Sprintf(`mode=%q,proto=%q,decision=%q,reason=%q`, mode, proto, decision, reason)
		r.connections[key] += positiveOrOne(ev.Value)
	case egresscore.MetricActiveTunnel:
		key := fmt.Sprintf(`mode=%q,proto=%q`, mode, proto)
		r.activeTunnels[key] += ev.Value
		if r.activeTunnels[key] < 0 {
			r.activeTunnels[key] = 0
		}
	case egresscore.MetricBytes:
		if ev.Value <= 0 {
			return
		}
		dir := sanitizeEgressDirection(ev.Direction)
		key := fmt.Sprintf(`direction=%q,mode=%q,proto=%q`, dir, mode, proto)
		r.bytes[key] += ev.Value
	case egresscore.MetricDenial:
		key := fmt.Sprintf(`mode=%q,reason=%q`, mode, reason)
		r.denials[key] += positiveOrOne(ev.Value)
	case egresscore.MetricDNSQuery:
		key := fmt.Sprintf(`decision=%q,reason=%q`, decision, reason)
		r.dnsQueries[key] += positiveOrOne(ev.Value)
	case egresscore.MetricQuotaExhaustion:
		scope := sanitizeEgressScope(ev.Scope)
		kind := sanitizeEgressReason(ev.Reason)
		key := fmt.Sprintf(`scope=%q,kind=%q`, scope, kind)
		r.quotaExhaustions[key] += positiveOrOne(ev.Value)
	case egresscore.MetricCleanupFailure:
		res := sanitizeEgressResource(ev.Resource)
		key := fmt.Sprintf(`resource=%q`, res)
		r.cleanupFailures[key] += positiveOrOne(ev.Value)
	}
}

// WritePrometheus writes deterministic Prometheus text exposition for all
// recorded low-cardinality egress metrics.
func (r *EgressMetricsRecorder) WritePrometheus(w io.Writer) error {
	if r == nil || w == nil {
		return ErrInvalidMetric
	}
	r.mu.Lock()
	conns := cloneInt64Map(r.connections)
	active := cloneInt64Map(r.activeTunnels)
	bytesMap := cloneInt64Map(r.bytes)
	denials := cloneInt64Map(r.denials)
	dns := cloneInt64Map(r.dnsQueries)
	quotas := cloneInt64Map(r.quotaExhaustions)
	cleanups := cloneInt64Map(r.cleanupFailures)
	r.mu.Unlock()

	sections := []struct {
		name  string
		mtype string
		data  map[string]int64
	}{
		{"sandbox_egress_connections_total", "counter", conns},
		{"sandbox_egress_active_tunnels", "gauge", active},
		{"sandbox_egress_bytes_total", "counter", bytesMap},
		{"sandbox_egress_denials_total", "counter", denials},
		{"sandbox_egress_dns_queries_total", "counter", dns},
		{"sandbox_egress_quota_exhaustions_total", "counter", quotas},
		{"sandbox_egress_cleanup_failures_total", "counter", cleanups},
	}
	for _, sec := range sections {
		if len(sec.data) == 0 {
			continue
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s %s\n", sec.name, sec.mtype); err != nil {
			return err
		}
		keys := make([]string, 0, len(sec.data))
		for k := range sec.data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "%s{%s} %d\n", sec.name, k, sec.data[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

func positiveOrOne(v int64) int64 {
	if v <= 0 {
		return 1
	}
	return v
}

func cloneInt64Map(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func sanitizeEgressMode(v string) string {
	switch v {
	case "allowlist", "public_web":
		return v
	default:
		return "other"
	}
}

func sanitizeEgressProto(v string) string {
	switch v {
	case "dns", "http", "tls", "connect", "gateway", "api_relay":
		return v
	default:
		return "other"
	}
}

func sanitizeEgressDecision(v string) string {
	switch v {
	case "allow", "deny", "revoke", "quota_exceeded", "error":
		return v
	default:
		return "other"
	}
}

func sanitizeEgressReason(v string) string {
	switch v {
	case "ok", "policy_match", "policy_denied", "blocked_ip_or_dns", "missing_or_invalid_sni",
		"invalid_http_request", "invalid_request", "invalid_path", "invalid_query",
		"method_denied", "path_denied", "upgrade_denied", "expect_denied",
		"redirect_denied", "redirect_blocked", "dns_qps_limit", "connect_qps_limit",
		"qps_exceeded", "concurrency_exceeded", "tunnel_concurrency_limit", "pending_tls_limit",
		"byte_quota_exceeded", "request_limit_exceeded", "response_limit_exceeded",
		"secret_unavailable", "upstream_denied", "upstream_timeout", "idle_timeout",
		"client_canceled", "stream_error", "upstream_error",
		"lease_revoked", "gateway_shutdown", "upstream_unavailable", "upstream_dial_failed":
		return v
	default:
		return "other"
	}
}

func sanitizeEgressDirection(v string) string {
	switch v {
	case "tx", "rx":
		return v
	default:
		return "other"
	}
}

func sanitizeEgressScope(v string) string {
	switch v {
	case "tunnel", "slot", "workspace", "tenant":
		return v
	default:
		return "other"
	}
}

func sanitizeEgressResource(v string) string {
	switch v {
	case "container", "network", "lease":
		return v
	default:
		return "other"
	}
}

var _ egresscore.MetricsRecorder = (*EgressMetricsRecorder)(nil)

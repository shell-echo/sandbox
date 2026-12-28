package telemetry

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

func TestEgressMetricsRecorderLowCardinalityAndExposition(t *testing.T) {
	rec := NewEgressMetricsRecorder()

	rec.Record(egresscore.MetricEvent{
		Kind:     egresscore.MetricConnection,
		Mode:     egresscore.ModePublicWeb,
		Proto:    "tls",
		Decision: egresscore.DecisionAllow,
		Reason:   "policy_match",
		Value:    1,
	})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: egresscore.ModePublicWeb, Proto: "tls", Value: 1})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: egresscore.ModePublicWeb, Proto: "tls", Value: -1})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricActiveTunnel, Mode: egresscore.ModePublicWeb, Proto: "tls", Value: -1}) // must clamp at 0
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: egresscore.ModePublicWeb, Proto: "tls", Direction: "tx", Value: 1024})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricBytes, Mode: egresscore.ModePublicWeb, Proto: "tls", Direction: "rx", Value: 2048})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricDenial, Mode: egresscore.ModeAllowlist, Reason: "policy_denied", Value: 1})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricDNSQuery, Decision: egresscore.DecisionDeny, Reason: "policy_denied", Value: 1})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricQuotaExhaustion, Scope: "tunnel", Reason: "byte_quota_exceeded", Value: 1})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricQuotaExhaustion, Scope: "slot", Reason: "pending_tls_limit", Value: 2})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricQuotaExhaustion, Scope: "slot", Reason: "untrusted-secret-reason", Value: 1})
	rec.Record(egresscore.MetricEvent{Kind: egresscore.MetricCleanupFailure, Resource: "network", Value: 1})

	// High-cardinality / untrusted label values MUST collapse to "other".
	rec.Record(egresscore.MetricEvent{
		Kind:   egresscore.MetricDenial,
		Mode:   egresscore.Mode("tenant-secret-123"),
		Reason: "secret-host.example.com?token=abc",
		Value:  1,
	})

	var buf bytes.Buffer
	if err := rec.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		`sandbox_egress_connections_total{mode="public_web",proto="tls",decision="allow",reason="policy_match"} 1`,
		`sandbox_egress_active_tunnels{mode="public_web",proto="tls"} 0`,
		`sandbox_egress_bytes_total{direction="tx",mode="public_web",proto="tls"} 1024`,
		`sandbox_egress_bytes_total{direction="rx",mode="public_web",proto="tls"} 2048`,
		`sandbox_egress_denials_total{mode="allowlist",reason="policy_denied"} 1`,
		`sandbox_egress_denials_total{mode="other",reason="other"} 1`,
		`sandbox_egress_dns_queries_total{decision="deny",reason="policy_denied"} 1`,
		`sandbox_egress_quota_exhaustions_total{scope="tunnel",kind="byte_quota_exceeded"} 1`,
		`sandbox_egress_quota_exhaustions_total{scope="slot",kind="pending_tls_limit"} 2`,
		`sandbox_egress_quota_exhaustions_total{scope="slot",kind="other"} 1`,
		`sandbox_egress_cleanup_failures_total{resource="network"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("Prometheus output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "tenant-secret-123") || strings.Contains(out, "secret-host.example.com") || strings.Contains(out, "token=abc") {
		t.Fatalf("high-cardinality or secret string leaked into Prometheus output:\n%s", out)
	}
}

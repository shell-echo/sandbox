package telemetry

import (
	"errors"
	"math"
	"testing"
	"time"
)

func TestTraceParentContinuityAcrossBoundaries(t *testing.T) {
	rootHeader := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	root, err := ParseTraceParent(rootHeader)
	if err != nil {
		t.Fatalf("ParseTraceParent() = %v", err)
	}
	hop1, err := root.NewChildSpan()
	if err != nil {
		t.Fatalf("hop1 NewChildSpan() = %v", err)
	}
	hop2, err := hop1.NewChildSpan()
	if err != nil {
		t.Fatalf("hop2 NewChildSpan() = %v", err)
	}
	if hop1.TraceID != root.TraceID || hop2.TraceID != root.TraceID {
		t.Fatalf("trace continuity broken: root=%s hop1=%s hop2=%s", root.TraceID, hop1.TraceID, hop2.TraceID)
	}
	if hop1.SpanID == root.SpanID || hop2.SpanID == hop1.SpanID {
		t.Fatalf("expected distinct child span IDs")
	}

	for _, bad := range []string{
		"",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Inject: 1",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	} {
		if _, err := ParseTraceParent(bad); !errors.Is(err, ErrInvalidTraceParent) {
			t.Fatalf("ParseTraceParent(%q) err = %v, want ErrInvalidTraceParent", bad, err)
		}
	}
}

func TestDashboardCalculationAlertInjectionAndNonClaimingWindow(t *testing.T) {
	slos := FrozenPhase6SLOs()
	panels := make([]DashboardPanelMetric, 0, len(slos))
	for _, slo := range slos {
		// Healthy baseline observation
		m, err := ComputeDashboardMetric(slo, WindowObservation{TotalEvents: 1000, BadEvents: 0}, WindowObservation{TotalEvents: 10000, BadEvents: 1})
		if err != nil {
			t.Fatalf("ComputeDashboardMetric(%s) = %v", slo.Name, err)
		}
		if m.AlertSeverity != AlertOK || math.Abs(m.ObservedAvailability-0.9999) > 1e-9 {
			t.Fatalf("unexpected healthy metric for %s: %+v", slo.Name, m)
		}
		panels = append(panels, m)
	}

	// Alert injection: 5% errors across both short and long windows must page.
	injected, err := ComputeDashboardMetric(slos[0], WindowObservation{TotalEvents: 1000, BadEvents: 50}, WindowObservation{TotalEvents: 10000, BadEvents: 500})
	if err != nil {
		t.Fatalf("alert injection ComputeDashboardMetric() = %v", err)
	}
	if injected.AlertSeverity != AlertPage || injected.ErrorBudgetRemaining != 0 {
		t.Fatalf("expected AlertPage and 0 remaining budget under fault injection, got %+v", injected)
	}

	now := time.Now().UTC()
	receipt := MeasurementWindowReceipt{
		Version:                 1,
		RunID:                   "slice10-window-20261215",
		WindowStart:             now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		WindowFinish:            now.Format(time.RFC3339Nano),
		PrivacyAuditPassed:      true,
		CardinalityBounded:      true,
		TraceContinuityVerified: true,
		AlertInjectionVerified:  true,
		Panels:                  panels,
		NonClaims:               []string{"initial measurement window is component telemetry evidence and makes no production SLA claim"},
	}
	receipt.ReceiptDigest = receipt.CanonicalDigest()
	if err := receipt.Validate(); err != nil {
		t.Fatalf("receipt.Validate() = %v", err)
	}

	// Missing non-claims must fail closed.
	missingNC := receipt
	missingNC.NonClaims = nil
	missingNC.ReceiptDigest = missingNC.CanonicalDigest()
	if err := missingNC.Validate(); !errors.Is(err, ErrInvalidMeasurementWindow) {
		t.Fatalf("missing NonClaims err = %v, want ErrInvalidMeasurementWindow", err)
	}
}

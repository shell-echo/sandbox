package telemetry

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFrozenPhase6SLOsAndRegistryAreValid(t *testing.T) {
	slos := FrozenPhase6SLOs()
	if len(slos) != 9 {
		t.Fatalf("FrozenPhase6SLOs len = %d, want 9", len(slos))
	}
	seen := make(map[string]struct{}, len(slos))
	for _, slo := range slos {
		if err := slo.Validate(); err != nil {
			t.Fatalf("SLO %q invalid: %v", slo.Name, err)
		}
		if _, dup := seen[slo.Name]; dup {
			t.Fatalf("duplicate SLO %q", slo.Name)
		}
		seen[slo.Name] = struct{}{}
	}
	reg, err := NewPhase6Registry()
	if err != nil {
		t.Fatalf("NewPhase6Registry: %v", err)
	}
	if err := reg.Inc("sandbox_runtime_storage_failures_total"); err != nil {
		t.Fatalf("Inc: %v", err)
	}
	var out strings.Builder
	if err := reg.WritePrometheus(&out); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	if !strings.Contains(out.String(), "sandbox_runtime_storage_failures_total 1\n") {
		t.Fatalf("missing counter in output: %s", out.String())
	}
}

func TestEvaluateBurnRateMultiWindowAlertsAndFailClosed(t *testing.T) {
	slo := FrozenPhase6SLOs()[0] // 99.9% => error budget = 0.001

	// Zero traffic does not false-page.
	res, err := EvaluateBurnRate(slo, WindowObservation{}, WindowObservation{})
	if err != nil || res.Severity != AlertOK {
		t.Fatalf("zero traffic = (%+v, %v), want AlertOK", res, err)
	}

	// Single short-window spike without long-window confirmation stays OK.
	res, err = EvaluateBurnRate(slo, WindowObservation{TotalEvents: 100, BadEvents: 5}, WindowObservation{TotalEvents: 10000, BadEvents: 5})
	if err != nil || res.Severity != AlertOK {
		t.Fatalf("short spike only = (%+v, %v), want AlertOK", res, err)
	}

	// Both windows >= 6x burn (0.008 / 0.001 = 8x) => AlertTicket.
	res, err = EvaluateBurnRate(slo, WindowObservation{TotalEvents: 1000, BadEvents: 8}, WindowObservation{TotalEvents: 10000, BadEvents: 80})
	if err != nil || res.Severity != AlertTicket {
		t.Fatalf("slow burn = (%+v, %v), want AlertTicket", res, err)
	}

	// Both windows >= 14.4x burn (0.02 / 0.001 = 20x) => AlertPage.
	res, err = EvaluateBurnRate(slo, WindowObservation{TotalEvents: 1000, BadEvents: 20}, WindowObservation{TotalEvents: 10000, BadEvents: 200})
	if err != nil || res.Severity != AlertPage {
		t.Fatalf("fast burn = (%+v, %v), want AlertPage", res, err)
	}

	// BadEvents > TotalEvents fails closed.
	if _, err := EvaluateBurnRate(slo, WindowObservation{TotalEvents: 5, BadEvents: 6}, WindowObservation{}); !errors.Is(err, ErrInvalidSLO) {
		t.Fatalf("invalid observation err = %v, want ErrInvalidSLO", err)
	}

	// Invalid SLO definition fails closed.
	bad := SLO{Name: "bad", Domain: "availability", TargetAvailability: 1.0, ShortWindow: time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0}
	if _, err := EvaluateBurnRate(bad, WindowObservation{}, WindowObservation{}); !errors.Is(err, ErrInvalidSLO) {
		t.Fatalf("invalid SLO err = %v, want ErrInvalidSLO", err)
	}
}

func TestSanitizeLogFieldsRedactsSecretsStripsControlsAndBoundsValues(t *testing.T) {
	in := map[string]string{
		"role":           "product-runtime\r\nforged=1",
		"access_token":   "bearer-secret-123",
		"postgres_dsn":   "postgres://user:pass@host/db",
		"host_path":      "/var/lib/secret/file",
		"backend_id":     "container-999",
		"long_field":     strings.Repeat("a", 400),
		"INVALID-KEY!!!": "dropped",
	}
	out := SanitizeLogFields(in)
	if out["role"] != "product-runtimeforged=1" {
		t.Fatalf("control chars not stripped: %q", out["role"])
	}
	for _, k := range []string{"access_token", "postgres_dsn", "host_path", "backend_id"} {
		if out[k] != "[REDACTED]" {
			t.Fatalf("sensitive field %q = %q, want [REDACTED]", k, out[k])
		}
	}
	if len(out["long_field"]) != maxSafeLogValueLen {
		t.Fatalf("long_field len = %d, want %d", len(out["long_field"]), maxSafeLogValueLen)
	}
	if _, exists := out["INVALID-KEY!!!"]; exists {
		t.Fatal("invalid key was not dropped")
	}
}

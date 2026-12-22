package telemetry

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestPlatformMetricsLowCardinalityAndUsageMeteringIdempotency(t *testing.T) {
	pm := NewPlatformMetricsRecorder()
	pm.AddActiveWorkspaces(3)
	pm.AddActiveSlot("desktop", "microvm", 1)
	pm.AddActiveSlot("untrusted-tenant-id-injection", "evil", 1)
	pm.RecordHibernation("hibernate", "ok")
	pm.RecordQuotaRejection("tenant", "gui_slots")
	pm.AddLiveConnection("product-rfb.v1", 2)

	var buf bytes.Buffer
	if err := pm.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "untrusted-tenant-id-injection") || strings.Contains(out, "evil") {
		t.Fatalf("Prometheus output leaked unbounded label values:\n%s", out)
	}
	if !strings.Contains(out, `sandbox_live_connections_active{protocol="product-rfb.v1"} 2`) {
		t.Fatalf("missing RFB live connection gauge in:\n%s", out)
	}

	meter := NewUsageMeter(100)
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ev := UsageEvent{
		EventID:             "ev-1",
		IdempotencyKey:      "tenant-a:ws-1:gen1:1200",
		TenantID:            "tenant-a",
		PrincipalID:         "alice",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 1,
		WindowStart:         t0,
		WindowEnd:           t0.Add(time.Minute),
		CPUCoreSeconds:      120,
		MemoryGiBSeconds:    240,
		GUISlotSeconds:      60,
		StorageBytes:        1 << 30,
		EgressBytes:         5 << 20,
	}
	ok, err := meter.Record(ev)
	if err != nil || !ok {
		t.Fatalf("first Record = (%v, %v)", ok, err)
	}
	// Duplicate idempotency key must be ignored (no double billing!).
	ok2, err := meter.Record(ev)
	if err != nil || ok2 {
		t.Fatalf("duplicate Record = (%v, %v), want (false, nil)", ok2, err)
	}
	sumA := meter.SummarizeByTenant("tenant-a")
	if sumA.EventCount != 1 || sumA.CPUCoreSeconds != 120 || sumA.EgressBytes != 5<<20 {
		t.Fatalf("unexpected tenant-a summary: %+v", sumA)
	}
	sumB := meter.SummarizeByTenant("tenant-b")
	if sumB.EventCount != 0 {
		t.Fatalf("cross-tenant bleed in usage summary: %+v", sumB)
	}
}

func TestUsageMeterRejectsNonFiniteScopesDedupeFailsClosedOnFullAndDetectsOverflow(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	base := UsageEvent{
		EventID:             "ev-1",
		IdempotencyKey:      "same-key",
		TenantID:            "tenant-a",
		PrincipalID:         "alice",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 1,
		WindowStart:         t0,
		WindowEnd:           t0.Add(time.Minute),
		CPUCoreSeconds:      10,
		MemoryGiBSeconds:    20,
		GUISlotSeconds:      5,
	}

	// 1. NaN / +Inf / -Inf must be rejected.
	meter := NewUsageMeter(2)
	for _, bad := range []UsageEvent{
		func() UsageEvent { e := base; e.CPUCoreSeconds = math.NaN(); return e }(),
		func() UsageEvent { e := base; e.MemoryGiBSeconds = math.Inf(1); return e }(),
		func() UsageEvent { e := base; e.GUISlotSeconds = math.Inf(-1); return e }(),
	} {
		if _, err := meter.Record(bad); err == nil {
			t.Fatalf("expected error for non-finite UsageEvent %+v", bad)
		}
	}

	// 2. Dedupe key is tenant/workspace/generation scoped so tenant-b can reuse "same-key".
	evA := base
	evA.EgressBytes = math.MaxInt64 - 5
	if ok, err := meter.Record(evA); err != nil || !ok {
		t.Fatalf("Record evA = (%v, %v)", ok, err)
	}
	evB := base
	evB.TenantID = "tenant-b"
	evB.EventID = "ev-2"
	if ok, err := meter.Record(evB); err != nil || !ok {
		t.Fatalf("Record evB with same IdempotencyKey in another tenant = (%v, %v), want (true, nil)", ok, err)
	}

	// 3. Buffer full fails closed with ErrMeterBufferFull (never evicts seen keys).
	ev3 := base
	ev3.EventID = "ev-3"
	ev3.IdempotencyKey = "key-3"
	if _, err := meter.Record(ev3); !errors.Is(err, ErrMeterBufferFull) {
		t.Fatalf("expected ErrMeterBufferFull, got %v", err)
	}
	// Replay of evA is still recognized as duplicate, not double-billed.
	if ok, err := meter.Record(evA); err != nil || ok {
		t.Fatalf("replay of evA after buffer full = (%v, %v), want (false, nil)", ok, err)
	}

	// 4. EgressBytes overflow in SummarizeByTenant flags SummaryOverflowed instead of wrapping negative.
	meter2 := NewUsageMeter(10)
	_, _ = meter2.Record(evA)
	evA2 := evA
	evA2.EventID = "ev-a2"
	evA2.IdempotencyKey = "key-a2"
	evA2.EgressBytes = 100
	_, _ = meter2.Record(evA2)
	sum := meter2.SummarizeByTenant("tenant-a")
	if !sum.Overflow || sum.EgressBytes < 0 {
		t.Fatalf("expected Overflow=true without negative wrap, got %+v", sum)
	}
}

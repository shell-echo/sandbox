package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlatformMetricsLowCardinalityAndUsageMeteringIdempotency(t *testing.T) {
	pm := NewPlatformMetricsRecorder()
	pm.AddActiveWorkspaces(3)
	pm.AddActiveSlot("desktop", "microvm", 1)
	pm.AddActiveSlot("coding-data", "standard", 2)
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
	if !strings.Contains(out, `sandbox_slots_active{capability="coding-data",isolation_profile="standard"} 2`) {
		t.Fatalf("missing coding-data slot gauge in:\n%s", out)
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

func TestUsageMeterDurableWALReplayPartialTailCompactionAndSecurity(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "usage.wal.jsonl")
	t0 := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)

	// Symlink & mode-0644 WAL rejected fail-closed.
	target := filepath.Join(dir, "real.wal")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "link.wal")
	if err := os.Symlink(target, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenUsageMeter(UsageMeterConfig{FilePath: sym}); !errors.Is(err, ErrMeterStoreCorrupted) {
		t.Fatalf("expected ErrMeterStoreCorrupted on symlink WAL, got %v", err)
	}
	badPerm := filepath.Join(dir, "bad.wal")
	if err := os.WriteFile(badPerm, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenUsageMeter(UsageMeterConfig{FilePath: badPerm}); !errors.Is(err, ErrMeterStoreCorrupted) {
		t.Fatalf("expected ErrMeterStoreCorrupted on mode-0644 WAL, got %v", err)
	}

	m1, err := OpenUsageMeter(UsageMeterConfig{
		MaxPendingEvents: 2,
		MaxDedupeKeys:    8,
		FilePath:         walPath,
	})
	if err != nil {
		t.Fatalf("OpenUsageMeter 1: %v", err)
	}
	mkEv := func(i int) UsageEvent {
		return UsageEvent{
			EventID:             fmt.Sprintf("ev-%d", i),
			IdempotencyKey:      fmt.Sprintf("key-%d", i),
			TenantID:            "tenant-a",
			PrincipalID:         "alice",
			WorkspaceID:         "ws-1",
			WorkspaceGeneration: 1,
			WindowStart:         t0,
			WindowEnd:           t0.Add(time.Minute),
			CPUCoreSeconds:      float64(i * 10),
			MemoryGiBSeconds:    float64(i * 20),
			GUISlotSeconds:      float64(i * 5),
		}
	}
	if ok, err := m1.Record(mkEv(1)); err != nil || !ok {
		t.Fatalf("Record 1: (%v, %v)", ok, err)
	}
	if ok, err := m1.Record(mkEv(2)); err != nil || !ok {
		t.Fatalf("Record 2: (%v, %v)", ok, err)
	}
	// Buffer full (2/2) fails closed until downstream acknowledges!
	if _, err := m1.Record(mkEv(3)); !errors.Is(err, ErrMeterBufferFull) {
		t.Fatalf("expected ErrMeterBufferFull at 2/2, got %v", err)
	}

	// Cursor ReadAfter + AcknowledgeUpTo compacts WAL & frees capacity while retaining dedupe!
	batch, nextSeq, hasMore := m1.ReadAfter(0, 1)
	if len(batch) != 1 || batch[0].Seq != 1 || nextSeq != 1 || !hasMore {
		t.Fatalf("ReadAfter(0, 1) = (%d, next=%d, more=%v)", len(batch), nextSeq, hasMore)
	}
	if err := m1.AcknowledgeUpTo(1); err != nil {
		t.Fatalf("AcknowledgeUpTo(1): %v", err)
	}
	// Event 1 replay is STILL deduplicated after ack & compaction!
	if ok, err := m1.Record(mkEv(1)); err != nil || ok {
		t.Fatalf("replayed acknowledged event 1 must dedupe: (%v, %v)", ok, err)
	}
	// Event 3 now succeeds!
	if ok, err := m1.Record(mkEv(3)); err != nil || !ok {
		t.Fatalf("Record 3 after compaction: (%v, %v)", ok, err)
	}
	if _, err := OpenUsageMeter(UsageMeterConfig{FilePath: walPath}); !errors.Is(err, ErrMeterStoreCorrupted) {
		t.Fatalf("expected second concurrent UsageMeter on same WAL to fail flock (H4), got %v", err)
	}
	// H3: Non-WAL mode-0600 file (e.g. credentials JSON without trailing newline)
	// MUST NEVER be truncated even when AllowPartialTailRecovery=true!
	credLike := filepath.Join(dir, "fake-creds.json")
	credPayload := `{"version":1,"admins":[{"subject":"root"}]}`
	if err := os.WriteFile(credLike, []byte(credPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenUsageMeter(UsageMeterConfig{FilePath: credLike, AllowPartialTailRecovery: true}); !errors.Is(err, ErrMeterStoreCorrupted) {
		t.Fatalf("expected non-WAL file to be rejected (H3), got %v", err)
	}
	afterCred, err := os.ReadFile(credLike)
	if err != nil || string(afterCred) != credPayload {
		t.Fatalf("H3 regression: non-WAL file was mutated/truncated! got=%q", string(afterCred))
	}

	if err := m1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate mid-write crash: append a truncated partial JSON tail without newline!
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"kind":"event","seq":4,"event":{"event_id":"partial`)
	_ = f.Close()

	// Strict mode without AllowPartialTailRecovery fails closed.
	if _, err := OpenUsageMeter(UsageMeterConfig{FilePath: walPath, AllowPartialTailRecovery: false}); !errors.Is(err, ErrMeterStoreCorrupted) {
		t.Fatalf("expected ErrMeterStoreCorrupted on partial tail when recovery disabled, got %v", err)
	}

	// With AllowPartialTailRecovery=true, partial tail is cleanly truncated and events 2 & 3 + dedupe for 1 survive!
	m2, err := OpenUsageMeter(UsageMeterConfig{
		MaxPendingEvents:         10,
		MaxDedupeKeys:            8,
		FilePath:                 walPath,
		AllowPartialTailRecovery: true,
	})
	if err != nil {
		t.Fatalf("OpenUsageMeter 2: %v", err)
	}
	defer func() { _ = m2.Close() }()

	stats := m2.Stats()
	if stats.PendingEvents != 2 || stats.AckedSeq != 1 || stats.LastSeq != 3 || !stats.StoreHealthy {
		t.Fatalf("unexpected post-recovery stats: %+v", stats)
	}
	if ok, err := m2.Record(mkEv(1)); err != nil || ok {
		t.Fatalf("post-recovery replay of acked event 1 must still dedupe: (%v, %v)", ok, err)
	}
	if ok, err := m2.Record(mkEv(4)); err != nil || !ok {
		t.Fatalf("post-recovery Record 4: (%v, %v)", ok, err)
	}
	if m2.Stats().LastSeq != 4 {
		t.Fatalf("expected LastSeq=4, got %+v", m2.Stats())
	}
}

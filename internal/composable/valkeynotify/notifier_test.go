package valkeynotify

import (
	"context"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

func TestNotifierZeroValkeyAndBestEffortOutageSafety(t *testing.T) {
	// 1. Nil client (zero-Valkey deployment) works safely as no-op + activity coalescer.
	noop := New(nil, Config{ActivityCoalesceWindow: 5 * time.Second})
	if noop.Enabled() {
		t.Fatal("expected nil client notifier to report Enabled()=false")
	}
	noop.PublishRevocation(context.Background(), RevocationEvent{SlotID: "slot-1", SlotGeneration: 1})
	if noop.PublishErrors() != 0 {
		t.Fatalf("expected 0 errors on noop publish, got %d", noop.PublishErrors())
	}

	t0 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if !noop.ShouldFlushActivity("slot-1", t0) {
		t.Fatal("first activity touch should flush")
	}
	if noop.ShouldFlushActivity("slot-1", t0.Add(2*time.Second)) {
		t.Fatal("activity touch within coalesce window should be coalesced")
	}
	if !noop.ShouldFlushActivity("slot-1", t0.Add(6*time.Second)) {
		t.Fatal("activity touch after coalesce window should flush")
	}

	// 2. Unreachable Valkey client records error counter without panicking or blocking!
	deadClient := goredis.NewClient(&goredis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 50 * time.Millisecond,
		MaxRetries:  0,
	})
	defer deadClient.Close()

	n := New(deadClient, Config{PublishTimeout: 100 * time.Millisecond, ReplicaID: "rep-1"})
	defer n.Close()
	if !n.Enabled() {
		t.Fatal("expected non-nil client Enabled()=true")
	}
	start := time.Now()
	n.PublishRevocation(context.Background(), RevocationEvent{SlotID: "slot-2", SlotGeneration: 3})
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("PublishRevocation blocked caller for %v during Valkey outage (must be non-blocking)", elapsed)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if n.PublishErrors() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected 1 best-effort async publish error against dead Valkey, got %d", n.PublishErrors())
}

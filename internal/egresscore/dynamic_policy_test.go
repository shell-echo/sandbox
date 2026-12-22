package egresscore

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestDynamicPolicyControllerPhaseTighteningDrainsViolatingTunnels(t *testing.T) {
	phase1, err := Compile(PolicySpec{
		Ref:          "phase-1-install",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"pypi.org", "api.example.com"},
		AllowedPorts: []uint16{443},
	})
	if err != nil {
		t.Fatalf("Compile phase1: %v", err)
	}
	phase2, err := Compile(PolicySpec{
		Ref:          "phase-2-analysis",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{443},
	})
	if err != nil {
		t.Fatalf("Compile phase2: %v", err)
	}
	wider, err := Compile(PolicySpec{
		Ref:          "wider",
		Transport:    TransportRestrictedGateway,
		Mode:         ModePublicWeb,
		AllowedPorts: []uint16{443},
	})
	if err != nil {
		t.Fatalf("Compile wider: %v", err)
	}

	ctrl, err := NewDynamicPolicyController(&phase1, true)
	if err != nil {
		t.Fatalf("NewDynamicPolicyController: %v", err)
	}

	var pypiCancelled, apiCancelled atomic.Bool
	if _, err := ctrl.TrackTunnel("pypi.org", 443, func() { pypiCancelled.Store(true) }); err != nil {
		t.Fatalf("TrackTunnel pypi: %v", err)
	}
	if _, err := ctrl.TrackTunnel("api.example.com", 443, func() { apiCancelled.Store(true) }); err != nil {
		t.Fatalf("TrackTunnel api: %v", err)
	}

	// Stale version rejected.
	if _, err := ctrl.UpdatePolicy(1, &phase2); !errors.Is(err, ErrStalePolicyVersion) {
		t.Fatalf("expected ErrStalePolicyVersion, got %v", err)
	}
	// Widening rejected in narrowing-only mode.
	if _, err := ctrl.UpdatePolicy(2, &wider); !errors.Is(err, ErrPolicyWideningForbidden) {
		t.Fatalf("expected ErrPolicyWideningForbidden, got %v", err)
	}

	// Tightening to phase2 drains pypi.org while preserving api.example.com.
	drained, err := ctrl.UpdatePolicy(2, &phase2)
	if err != nil || drained != 1 {
		t.Fatalf("UpdatePolicy(phase2) = (%d, %v), want (1, nil)", drained, err)
	}
	if !pypiCancelled.Load() || apiCancelled.Load() {
		t.Fatalf("expected pypi cancelled=%v api cancelled=%v", pypiCancelled.Load(), apiCancelled.Load())
	}
}

func TestUnknownDomainApprovalBrokerSuspendApproveAndTimeout(t *testing.T) {
	broker := NewUnknownDomainApprovalBroker(150*time.Millisecond, nil)

	// 1. Timeout fails closed with ErrDenied.
	outcome, err := broker.RequestApproval(context.Background(), "tenant-a", "ws-1", "slot-1", "unknown.example.org", 443)
	if outcome != ApprovalTimedOutDenied || !errors.Is(err, ErrDenied) {
		t.Fatalf("expected timeout fail-closed, got (%s, %v)", outcome, err)
	}

	// 2. Live human ApproveSession unblocks caller and caches session allow.
	done := make(chan ApprovalOutcome, 1)
	go func() {
		o, reqErr := broker.RequestApproval(context.Background(), "tenant-a", "ws-1", "slot-1", "docs.vendor.dev", 443)
		if reqErr != nil {
			done <- ApprovalDeny
			return
		}
		done <- o
	}()

	var pending []PendingDomainApproval
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		pending = broker.ListPending("tenant-a")
		if len(pending) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(pending) != 1 || pending[0].Host != "docs.vendor.dev" {
		t.Fatalf("expected 1 pending approval for docs.vendor.dev, got %+v", pending)
	}
	// Cross-tenant operator cannot view or decide tenant-a's approval.
	if len(broker.ListPending("tenant-b")) != 0 {
		t.Fatalf("cross-tenant leak in ListPending")
	}
	if _, err := broker.Decide(pending[0].ApprovalID, "tenant-b", ApprovalAllowOnce, "mallory"); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound on cross-tenant Decide, got %v", err)
	}

	if _, err := broker.Decide(pending[0].ApprovalID, "tenant-a", ApprovalAllowSession, "alice"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if got := <-done; got != ApprovalAllowSession {
		t.Fatalf("expected ApprovalAllowSession, got %s", got)
	}

	// Subsequent call hits session allow cache immediately.
	cachedOutcome, err := broker.RequestApproval(context.Background(), "tenant-a", "ws-1", "slot-1", "docs.vendor.dev", 443)
	if err != nil || cachedOutcome != ApprovalAllowSession {
		t.Fatalf("expected immediate session-cached allow, got (%s, %v)", cachedOutcome, err)
	}
}

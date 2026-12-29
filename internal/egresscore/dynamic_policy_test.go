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

	// Tightening to airgap (TransportNone) is allowed and drains remaining tunnels.
	airgap, err := Compile(PolicySpec{
		Ref:       "phase-3-airgap",
		Transport: TransportNone,
	})
	if err != nil {
		t.Fatalf("Compile airgap: %v", err)
	}
	drained, err = ctrl.UpdatePolicy(3, &airgap)
	if err != nil || drained != 1 {
		t.Fatalf("UpdatePolicy(airgap) = (%d, %v), want (1, nil)", drained, err)
	}
	if !apiCancelled.Load() {
		t.Fatal("expected api.example.com cancelled on airgap transition")
	}
}

func TestIsPolicyNarrowingRejectsBypassesAndTightensLimits(t *testing.T) {
	base, err := Compile(PolicySpec{
		Ref:            "base",
		Transport:      TransportRestrictedGateway,
		Mode:           ModeAllowlist,
		AllowedHosts:   []string{"sub.example.com", "api.example.com"},
		DeniedHosts:    []string{"evil.example.com"},
		AllowedPorts:   []uint16{443},
		AllowRedirects: false,
		Limits: Limits{
			MaxTunnelBytesTotal: 10 << 20,
			MaxSlotBytesTotal:   50 << 20,
			MaxConnectQPS:       20,
		},
	})
	if err != nil {
		t.Fatalf("Compile base: %v", err)
	}

	// 1. Exact -> wildcard widening ("sub.example.com" -> "*.example.com") MUST be rejected.
	exactToWild, err := Compile(PolicySpec{
		Ref:          "exact-to-wild",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"*.example.com"},
		DeniedHosts:  []string{"evil.example.com"},
		AllowedPorts: []uint16{443},
		Limits:       base.Limits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if isPolicyNarrowing(&base, &exactToWild) {
		t.Fatal("exact->wildcard widening must be rejected")
	}

	// 2. Removing denied_hosts MUST be rejected.
	unblockDenied, err := Compile(PolicySpec{
		Ref:          "unblock-denied",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{443},
		Limits:       base.Limits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if isPolicyNarrowing(&base, &unblockDenied) {
		t.Fatal("removing denied_hosts must be rejected")
	}

	// 3. Enabling redirects or raising limits MUST be rejected.
	widerRedirect, err := Compile(PolicySpec{
		Ref:            "wider-redir",
		Transport:      TransportRestrictedGateway,
		Mode:           ModeAllowlist,
		AllowedHosts:   []string{"api.example.com"},
		DeniedHosts:    []string{"evil.example.com"},
		AllowedPorts:   []uint16{443},
		AllowRedirects: true,
		Limits:         base.Limits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if isPolicyNarrowing(&base, &widerRedirect) {
		t.Fatal("widening allow_redirects must be rejected")
	}

	widerLimit := base.Limits()
	widerLimit.MaxSlotBytesTotal = 100 << 20
	widerSlotCap, err := Compile(PolicySpec{
		Ref:          "wider-slot-cap",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		DeniedHosts:  []string{"evil.example.com"},
		AllowedPorts: []uint16{443},
		Limits:       widerLimit,
	})
	if err != nil {
		t.Fatal(err)
	}
	if isPolicyNarrowing(&base, &widerSlotCap) {
		t.Fatal("widening MaxSlotBytesTotal must be rejected")
	}

	// 4. Strictly tighter limits MUST be accepted and drain active tunnels.
	tightLimit := base.Limits()
	tightLimit.MaxTunnelBytesTotal = 2 << 20
	tightLimit.MaxTunnelBytesTx = 2 << 20
	tightLimit.MaxTunnelBytesRx = 2 << 20
	tighter, err := Compile(PolicySpec{
		Ref:          "tighter",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		DeniedHosts:  []string{"evil.example.com", "more.example.com"},
		AllowedPorts: []uint16{443},
		Limits:       tightLimit,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !isPolicyNarrowing(&base, &tighter) {
		t.Fatal("strictly tighter policy should be admitted as narrowing")
	}
	ctrl, err := NewDynamicPolicyController(&base, true)
	if err != nil {
		t.Fatal(err)
	}
	var cancelled atomic.Bool
	if _, err := ctrl.TrackTunnel("api.example.com", 443, func() { cancelled.Store(true) }); err != nil {
		t.Fatal(err)
	}
	drained, err := ctrl.UpdatePolicy(2, &tighter)
	if err != nil || drained != 1 || !cancelled.Load() {
		t.Fatalf("expected active tunnel cancelled on limit tightening, got drained=%d err=%v cancelled=%v", drained, err, cancelled.Load())
	}
}

func TestUnknownDomainApprovalBrokerHardening(t *testing.T) {
	broker := NewUnknownDomainApprovalBroker(200*time.Millisecond, nil)

	// Invalid / internal hosts fail immediately without creating pending entries.
	for _, bad := range []string{"127.0.0.1", "metadata.google.internal", "db.corp", "localhost"} {
		if _, err := broker.RequestApproval(context.Background(), "t1", "ws1", "slot1", bad, 443); !errors.Is(err, ErrDenied) {
			t.Fatalf("expected ErrDenied for invalid host %q, got %v", bad, err)
		}
	}
	if len(broker.ListPending("t1")) != 0 {
		t.Fatal("invalid hosts must not create pending approvals")
	}

	// AllowOnce must grant only a single concurrent waiter.
	resCh := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := broker.RequestApproval(context.Background(), "t1", "ws1", "slot1", "once.example.org", 443)
			resCh <- err
		}()
	}
	deadline := time.Now().Add(time.Second)
	var pending []PendingDomainApproval
	for time.Now().Before(deadline) {
		pending = broker.ListPending("t1")
		if len(pending) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 coalesced pending approval, got %d", len(pending))
	}
	if _, err := broker.Decide(pending[0].ApprovalID, "t1", ApprovalAllowOnce, "ops"); err != nil {
		t.Fatal(err)
	}
	e1, e2 := <-resCh, <-resCh
	allowedCount := 0
	deniedCount := 0
	for _, e := range []error{e1, e2} {
		if e == nil {
			allowedCount++
		} else if errors.Is(e, ErrDenied) {
			deniedCount++
		}
	}
	if allowedCount != 1 || deniedCount != 1 {
		t.Fatalf("AllowOnce with 2 concurrent waiters want 1 allow + 1 deny, got %v / %v", e1, e2)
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

package egresscore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubResolver struct {
	answers map[string][]net.IPAddr
	calls   atomic.Int32
}

func (r *stubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.calls.Add(1)
	if ips, ok := r.answers[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

type stubDialer struct {
	mu     sync.Mutex
	dialed []string
	connFn func(address string) (net.Conn, error)
}

func (d *stubDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, address)
	fn := d.connFn
	d.mu.Unlock()
	if fn != nil {
		return fn(address)
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestCompileCanonicalPolicyDigestAndModes(t *testing.T) {
	// 1. Order-independent canonical PolicyDigest across duplicate/unsorted inputs.
	p1, err := Compile(PolicySpec{
		Ref:            "dev-allow",
		Transport:      TransportRestrictedGateway,
		Mode:           ModeAllowlist,
		AllowedHosts:   []string{"docs.python.org", "*.github.com", "DOCS.PYTHON.ORG"},
		DeniedHosts:    []string{"evil.github.com", "*.internal.github.com"},
		AllowedPorts:   []uint16{443, 80, 443},
		AllowRedirects: true,
	})
	if err != nil {
		t.Fatalf("Compile p1: %v", err)
	}
	p2, err := Compile(PolicySpec{
		Ref:            "dev-allow",
		Transport:      TransportRestrictedGateway,
		Mode:           ModeAllowlist,
		AllowedHosts:   []string{"*.github.com", "docs.python.org"},
		DeniedHosts:    []string{"*.internal.github.com", "evil.github.com"},
		AllowedPorts:   []uint16{80, 443},
		AllowRedirects: true,
	})
	if err != nil {
		t.Fatalf("Compile p2: %v", err)
	}
	if p1.Digest() != p2.Digest() || !strings.HasPrefix(p1.Digest(), "sha256:") {
		t.Fatalf("expected identical canonical sha256 digests: p1=%q p2=%q", p1.Digest(), p2.Digest())
	}

	// Host admission: denied takes precedence over allowed wildcard.
	if !p1.AllowsHostPort("docs.python.org", 443) || !p1.AllowsHostPort("api.github.com", 443) {
		t.Fatal("expected allowed exact and wildcard hosts permitted")
	}
	if p1.AllowsHostPort("github.com", 443) {
		t.Fatal("wildcard *.github.com must not match bare apex github.com")
	}
	if p1.AllowsHostPort("evil.github.com", 443) || p1.AllowsHostPort("a.internal.github.com", 443) {
		t.Fatal("denied_hosts must override allowed wildcards")
	}
	if p1.AllowsHostPort("1.1.1.1", 443) || p1.AllowsHostPort("localhost", 443) || p1.AllowsHostPort("foo.internal", 443) {
		t.Fatal("IP literals and internal suffixes must always be denied")
	}

	// 2. Public web mode rejects allowed_hosts, enforces denied_hosts and internal suffixes.
	if _, err := Compile(PolicySpec{
		Ref:          "bad-pub",
		Mode:         ModePublicWeb,
		AllowedHosts: []string{"example.com"},
	}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected public_web with allowed_hosts rejected, got %v", err)
	}
	pub, err := Compile(PolicySpec{
		Ref:            "pub-research",
		Transport:      TransportRestrictedGateway,
		Mode:           ModePublicWeb,
		DeniedHosts:    []string{"secret.example.com", "*.corp.example.org"},
		AllowRedirects: true,
	})
	if err != nil {
		t.Fatalf("Compile pub: %v", err)
	}
	if !pub.AllowsHostPort("wikipedia.org", 443) || !pub.AllowsHostPort("wikipedia.org", 80) {
		t.Fatal("public_web should allow public FQDNs on default [80,443]")
	}
	if pub.AllowsHostPort("secret.example.com", 443) || pub.AllowsHostPort("db.corp.example.org", 443) || pub.AllowsHostPort("svc.cluster.local", 443) {
		t.Fatal("public_web must block denied_hosts and reserved internal suffixes")
	}
	if pub.Summary().Digest != pub.Digest() || !slices.Equal(pub.Summary().AllowedPorts, []uint16{80, 443}) {
		t.Fatalf("unexpected public_web summary: %+v", pub.Summary())
	}

	// 3. restricted_gateway rejects unlisted non-80/443 ports; uds_proxy permits custom ports.
	if _, err := Compile(PolicySpec{
		Ref:          "gw-bad-port",
		Transport:    TransportRestrictedGateway,
		Mode:         ModePublicWeb,
		AllowedPorts: []uint16{8443},
	}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected restricted_gateway non-80/443 port rejected, got %v", err)
	}
	if _, err := Compile(PolicySpec{
		Ref:          "uds-custom-port",
		Transport:    TransportUDSProxy,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{8443},
	}); err != nil {
		t.Fatalf("expected uds_proxy custom port accepted, got %v", err)
	}

	// 4. TransportNone forbids hosts/ports/upstream and denies all destinations.
	nonePol, err := Compile(PolicySpec{Ref: "airgapped", Transport: TransportNone})
	if err != nil {
		t.Fatalf("Compile none: %v", err)
	}
	if nonePol.AllowsHost("example.com") {
		t.Fatal("transport=none must deny all hosts")
	}
	if _, err := Compile(PolicySpec{Ref: "bad-none", Transport: TransportNone, AllowedHosts: []string{"example.com"}}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected transport=none with allowed_hosts rejected, got %v", err)
	}
}

func TestUpstreamPlacementAndDigestSensitivity(t *testing.T) {
	// host_uds is valid ONLY for uds_proxy.
	if _, err := Compile(PolicySpec{
		Ref:       "gw-host-uds",
		Transport: TransportRestrictedGateway,
		Mode:      ModePublicWeb,
		Upstream:  &UpstreamSpec{Placement: UpstreamHostUDS, Scheme: "http", Host: "127.0.0.1", Port: 7890},
	}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected host_uds rejected for restricted_gateway, got %v", err)
	}

	// restricted_gateway rejects loopback / localhost / host.docker.internal in control_plane/network placements.
	for _, badHost := range []string{"127.0.0.1", "::1", "localhost", "host.docker.internal", "169.254.169.254"} {
		if _, err := Compile(PolicySpec{
			Ref:       "gw-loopback",
			Transport: TransportRestrictedGateway,
			Mode:      ModePublicWeb,
			Upstream:  &UpstreamSpec{Placement: UpstreamControlPlane, Scheme: "http", Host: badHost, Port: 3128},
		}); !errors.Is(err, ErrInvalidPolicy) {
			t.Fatalf("expected restricted_gateway upstream host %q rejected, got %v", badHost, err)
		}
	}

	// Changing ResolveDNS MUST change PolicyDigest, and Summary must never leak Upstream.
	a, err := Compile(PolicySpec{
		Ref:       "corp",
		Transport: TransportRestrictedGateway,
		Mode:      ModePublicWeb,
		Upstream:  &UpstreamSpec{Placement: UpstreamControlPlane, Scheme: "https", Host: "proxy.corp-egress.example", Port: 3128, ResolveDNS: false},
	})
	if err != nil {
		t.Fatalf("Compile a: %v", err)
	}
	b, err := Compile(PolicySpec{
		Ref:       "corp",
		Transport: TransportRestrictedGateway,
		Mode:      ModePublicWeb,
		Upstream:  &UpstreamSpec{Placement: UpstreamControlPlane, Scheme: "https", Host: "proxy.corp-egress.example", Port: 3128, ResolveDNS: true},
	})
	if err != nil {
		t.Fatalf("Compile b: %v", err)
	}
	if a.Digest() == b.Digest() {
		t.Fatal("upstream_resolve_dns change must alter PolicyDigest")
	}
}

func TestDialContextSingleResolutionAndBlockedIPRanges(t *testing.T) {
	pol, err := Compile(PolicySpec{
		Ref:       "pub",
		Transport: TransportRestrictedGateway,
		Mode:      ModePublicWeb,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Public answer dials ONLY the validated IP literal.
	res := &stubResolver{answers: map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}}
	dialer := &stubDialer{}
	conn, err := pol.DialContext(context.Background(), res, dialer, "EXAMPLE.COM.", 443)
	if err != nil {
		t.Fatalf("DialContext public failed: %v", err)
	}
	_ = conn.Close()
	if res.calls.Load() != 1 {
		t.Fatalf("expected single DNS lookup, got %d", res.calls.Load())
	}
	if len(dialer.dialed) != 1 || dialer.dialed[0] != "93.184.216.34:443" {
		t.Fatalf("expected direct IP literal dial, got %v", dialer.dialed)
	}

	// Mixed answer set containing ANY blocked IP (private, metadata, NAT64, ULA, link-local) MUST reject entire lookup.
	blockedCases := map[string]net.IP{
		"rfc1918":         net.ParseIP("10.0.0.5"),
		"metadata":        net.ParseIP("169.254.169.254"),
		"loopback":        net.ParseIP("127.0.0.1"),
		"nat64":           net.ParseIP("64:ff9b::10.0.0.1"),
		"ula":             net.ParseIP("fd00::1"),
		"ipv6-link-local": net.ParseIP("fe80::1"),
	}
	for name, badIP := range blockedCases {
		resMixed := &stubResolver{answers: map[string][]net.IPAddr{
			"rebind.example.com": {
				{IP: net.ParseIP("93.184.216.34")},
				{IP: badIP},
			},
		}}
		d := &stubDialer{}
		if _, err := pol.DialContext(context.Background(), resMixed, d, "rebind.example.com", 443); !errors.Is(err, ErrDenied) {
			t.Fatalf("case %s: expected ErrDenied, got %v", name, err)
		}
		if len(d.dialed) != 0 {
			t.Fatalf("case %s: dialer must never be invoked for blocked answer set: %v", name, d.dialed)
		}
	}

	// ValidateResolvedAddr explicitly rejects IPv4-mapped IPv6 (::ffff:...) while allowing native IPv4/IPv6 public addresses.
	if err := ValidateResolvedAddr(netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Fatalf("expected public IPv4 allowed, got %v", err)
	}
	if err := ValidateResolvedAddr(netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")); err != nil {
		t.Fatalf("expected public IPv6 allowed, got %v", err)
	}
	if err := ValidateResolvedAddr(netip.MustParseAddr("::ffff:93.184.216.34")); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected IPv4-mapped IPv6 rejected, got %v", err)
	}

	// Redirect validation checks scheme, userinfo, port, and denied_hosts.
	base, _ := url.Parse("https://example.com/start")
	if pol.AllowsRedirect(base, "https://other.example.org/ok") {
		t.Fatal("AllowRedirects=false must deny redirects")
	}
	polRedir, _ := Compile(PolicySpec{
		Ref:            "pub-redir",
		Transport:      TransportRestrictedGateway,
		Mode:           ModePublicWeb,
		DeniedHosts:    []string{"blocked.example.com"},
		AllowRedirects: true,
	})
	if !polRedir.AllowsRedirect(base, "https://allowed.example.org/page") {
		t.Fatal("expected valid public redirect allowed")
	}
	for _, badLoc := range []string{
		"https://blocked.example.com/x",
		"https://user:pass@allowed.example.org/x",
		"http://169.254.169.254/latest/meta-data",
		"file:///etc/passwd",
		"https://allowed.example.org:8443/x",
	} {
		if polRedir.AllowsRedirect(base, badLoc) {
			t.Fatalf("expected redirect %q denied", badLoc)
		}
	}
}

func TestMeteredConnQuotasAndContextCancellation(t *testing.T) {
	// 1. TX byte cap blocks oversized writes BEFORE sending on the wire.
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	var exceededDir atomic.Value
	mc := NewMeteredConn(clientSide, MeterConfig{
		MaxTotalBytes: 16,
		MaxTxBytes:    10,
		OnQuotaExceed: func(dir string, _, _ int64) { exceededDir.Store(dir) },
	})

	go func() {
		_, _ = io.Copy(io.Discard, serverSide)
	}()

	if _, err := mc.Write([]byte("123456")); err != nil {
		t.Fatalf("first write within quota failed: %v", err)
	}
	if _, err := mc.Write([]byte("78901")); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on tx overflow, got %v", err)
	}
	if exceededDir.Load() != "tx" {
		t.Fatalf("expected tx exceed callback, got %v", exceededDir.Load())
	}

	// 2. RX byte cap enforces inbound limit and closes connection.
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	mc2 := NewMeteredConn(c2, MeterConfig{MaxTotalBytes: 100, MaxRxBytes: 8})
	go func() {
		_, _ = s2.Write([]byte("1234567890"))
	}()
	buf := make([]byte, 16)
	if _, err := mc2.Read(buf); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on rx overflow, got %v", err)
	}
	tx, rx := mc2.Stats()
	if tx != 0 || rx != 10 {
		t.Fatalf("unexpected stats tx=%d rx=%d", tx, rx)
	}

	// 3. Bandwidth throttling respects context cancellation immediately.
	ctx, cancel := context.WithCancel(context.Background())
	c3, s3 := net.Pipe()
	defer c3.Close()
	defer s3.Close()
	go func() { _, _ = io.Copy(io.Discard, s3) }()

	mc3 := NewMeteredConn(c3, MeterConfig{
		Ctx:            ctx,
		BytesPerSecond: 100, // 100 B/s -> burst clamped to 16KiB, so write >32KiB must wait
	})
	payload := bytes.Repeat([]byte("a"), 40<<10)
	errCh := make(chan error, 1)
	go func() {
		_, err := mc3.Write(payload)
		errCh <- err
	}()
	time.Sleep(25 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from throttled write, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("throttled write did not abort on context cancellation")
	}
}

func TestQPSLimiterAndTunnelRegistryRevocation(t *testing.T) {
	// QPS limiter burst + refill via deterministic clock.
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tb := newTokenBucketWithClock(2, 2, func() time.Time { return now })
	if !tb.Allow(1) || !tb.Allow(1) || tb.Allow(1) {
		t.Fatal("expected exact 2-token burst before throttling")
	}
	now = now.Add(500 * time.Millisecond)
	if !tb.Allow(1) {
		t.Fatal("expected 1 token refilled after 500ms at 2/s")
	}

	// TunnelRegistry: concurrency caps + fence-monotonic Revoke.
	reg := NewTunnelRegistry(3)
	var canceled atomic.Int32
	target1 := Target{LeaseID: "lease-a", Generation: 1, Fence: 1}
	id1, err := reg.Register(target1, 2, func() { canceled.Add(1) })
	if err != nil {
		t.Fatalf("Register 1: %v", err)
	}
	_, err = reg.Register(target1, 2, func() { canceled.Add(1) })
	if err != nil {
		t.Fatalf("Register 2: %v", err)
	}
	// Per-lease limit reached.
	if _, err := reg.Register(target1, 2, func() {}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected per-lease ErrQuotaExceeded, got %v", err)
	}
	// Global limit reached after 1 tunnel on lease-b.
	targetB := Target{LeaseID: "lease-b", Generation: 1, Fence: 1}
	if _, err := reg.Register(targetB, 2, func() { canceled.Add(10) }); err != nil {
		t.Fatalf("Register lease-b: %v", err)
	}
	if _, err := reg.Register(targetB, 2, func() {}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected global ErrQuotaExceeded, got %v", err)
	}

	// Revoke lease-a at fence 1 -> cancels both lease-a tunnels, leaves lease-b untouched.
	receipt := reg.Revoke(target1, ReasonLeaseRevoked)
	if receipt.ClosedTunnels != 2 || canceled.Load() != 2 {
		t.Fatalf("expected 2 lease-a tunnels closed, receipt=%+v canceled=%d", receipt, canceled.Load())
	}
	if reg.ActiveForLease("lease-a") != 0 || reg.ActiveForLease("lease-b") != 1 {
		t.Fatalf("unexpected active counts after revoke: a=%d b=%d", reg.ActiveForLease("lease-a"), reg.ActiveForLease("lease-b"))
	}
	// Stale fence registration rejected; higher fence allowed on renewed lease.
	if _, err := reg.Register(target1, 2, func() {}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked for stale fence, got %v", err)
	}
	renewed := target1
	renewed.Fence = 2
	idRenewed, err := reg.Register(renewed, 2, func() { canceled.Add(100) })
	if err != nil {
		t.Fatalf("expected higher fence admitted, got %v", err)
	}
	reg.Unregister("lease-a", id1) // safe idempotent unregister of already-revoked tunnel
	reg.Unregister("lease-a", idRenewed)

	// CloseAll tears down remaining lease-b tunnel and blocks new registrations.
	if closed := reg.CloseAll(); closed != 1 || reg.ActiveCount() != 0 {
		t.Fatalf("expected CloseAll to close 1 tunnel, closed=%d active=%d", closed, reg.ActiveCount())
	}
	if _, err := reg.Register(Target{LeaseID: "lease-c", Fence: 1}, 2, func() {}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked after CloseAll, got %v", err)
	}
}

type blockingAuditSink struct {
	mu      sync.Mutex
	gate    chan struct{}
	events  []AuditEvent
	failErr error
}

func (s *blockingAuditSink) Emit(ctx context.Context, ev AuditEvent) error {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	s.events = append(s.events, ev)
	err := s.failErr
	s.mu.Unlock()
	return err
}

func TestBoundedAuditQueuePrioritizesCriticalAndDrainsCleanly(t *testing.T) {
	gate := make(chan struct{})
	sink := &blockingAuditSink{gate: gate}
	q := NewBoundedAuditQueue(sink, 4, 2)

	// Enqueue one event that the worker picks up and blocks on, then flood allow + critical events.
	q.Enqueue(AuditEvent{PolicyRef: "p", Mode: ModePublicWeb, Proto: "tls", Decision: DecisionAllow, Reason: "first"})
	time.Sleep(15 * time.Millisecond)

	for i := 0; i < 10; i++ {
		q.Enqueue(AuditEvent{PolicyRef: "p", Mode: ModePublicWeb, Proto: "tls", Decision: DecisionAllow, Reason: "flood"})
	}
	q.Enqueue(AuditEvent{PolicyRef: "p", Mode: ModePublicWeb, Proto: "tls", Decision: DecisionDeny, Reason: "blocked_ip"})
	q.Enqueue(AuditEvent{PolicyRef: "p", Mode: ModePublicWeb, Proto: "tls", Decision: DecisionRevoke, Reason: "lease_revoked"})

	if q.DroppedAllow() == 0 {
		t.Fatal("expected excess allow events dropped under saturation")
	}
	if q.DroppedCritical() != 0 {
		t.Fatalf("critical events must not be dropped during allow flood, dropped=%d", q.DroppedCritical())
	}

	close(gate)
	flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := q.FlushAndClose(flushCtx); err != nil {
		t.Fatalf("FlushAndClose: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	// Verify both critical events were emitted immediately after the initial blocked event.
	if len(sink.events) < 3 {
		t.Fatalf("expected at least 3 emitted events, got %d", len(sink.events))
	}
	if sink.events[1].Decision != DecisionDeny || sink.events[2].Decision != DecisionRevoke {
		t.Fatalf("expected critical deny/revoke prioritized ahead of queued allow events, got %+v", sink.events)
	}
}

func TestWildcardPublicSuffixGuardAndRelayOriginTransport(t *testing.T) {
	// Multi-tenant / public-suffix roots must be rejected in allowlist wildcards.
	for _, unsafe := range []string{"*.co.uk", "*.github.io", "*.s3.amazonaws.com", "*.cloudfront.net"} {
		if _, err := Compile(PolicySpec{
			Ref:          "unsafe-wild",
			Transport:    TransportRestrictedGateway,
			Mode:         ModeAllowlist,
			AllowedHosts: []string{unsafe},
			AllowedPorts: []uint16{443},
		}); !errors.Is(err, ErrInvalidPolicy) {
			t.Fatalf("expected ErrInvalidPolicy for unsafe wildcard %q, got %v", unsafe, err)
		}
	}
	// Denying a multi-tenant suffix in denied_hosts remains permitted.
	if _, err := Compile(PolicySpec{
		Ref:          "deny-pages",
		Transport:    TransportRestrictedGateway,
		Mode:         ModePublicWeb,
		DeniedHosts:  []string{"*.github.io", "*.cloudfront.net"},
		AllowedPorts: []uint16{443},
	}); err != nil {
		t.Fatalf("denied_hosts should permit public-suffix wildcards: %v", err)
	}
	// TransportRelayOrigin admits explicit non-80/443 HTTPS ports while TransportRestrictedGateway rejects them.
	if _, err := Compile(PolicySpec{
		Ref:          "relay-8443",
		Transport:    TransportRelayOrigin,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{8443},
	}); err != nil {
		t.Fatalf("TransportRelayOrigin should allow port 8443: %v", err)
	}
	if _, err := Compile(PolicySpec{
		Ref:          "gw-8443",
		Transport:    TransportRestrictedGateway,
		Mode:         ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{8443},
	}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("TransportRestrictedGateway must keep rejecting port 8443, got %v", err)
	}
}

func TestSlotByteBudgetEnforcesCumulativeCapAcrossTunnels(t *testing.T) {
	budget := NewSlotByteBudget(128)
	// Tunnel 1 writes 80 bytes (within per-tunnel 1024 cap and within 128 slot cap).
	c1a, c1b := net.Pipe()
	defer c1a.Close()
	defer c1b.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			if _, err := c1b.Read(buf); err != nil {
				return
			}
		}
	}()
	m1 := NewMeteredConn(c1a, MeterConfig{MaxTotalBytes: 1024, SlotBudget: budget})
	if _, err := m1.Write(make([]byte, 80)); err != nil {
		t.Fatalf("tunnel 1 write 80 bytes failed: %v", err)
	}

	// Tunnel 2 attempts 60 bytes -> cumulative 140 > 128 -> must fail with ErrQuotaExceeded!
	c2a, c2b := net.Pipe()
	defer c2a.Close()
	defer c2b.Close()
	m2 := NewMeteredConn(c2a, MeterConfig{MaxTotalBytes: 1024, SlotBudget: budget})
	if _, err := m2.Write(make([]byte, 60)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("tunnel 2 exceeding cumulative slot budget want ErrQuotaExceeded, got %v", err)
	}
	if budget.Used() != 80 || budget.Remaining() != 48 {
		t.Fatalf("unexpected slot budget accounting: used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
}

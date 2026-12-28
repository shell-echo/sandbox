package egressgateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

type testResolver struct {
	answers map[string][]net.IPAddr
}

func (r testResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := r.answers[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

type redirectDialer struct {
	targetAddr string
}

func (d redirectDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.targetAddr)
}

type recordingAuditSink struct {
	mu     sync.Mutex
	events []egresscore.AuditEvent
}

func (s *recordingAuditSink) Emit(_ context.Context, ev egresscore.AuditEvent) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func (s *recordingAuditSink) snapshot() []egresscore.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]egresscore.AuditEvent, len(s.events))
	copy(out, s.events)
	return out
}

func buildDNSQuery(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parseDNSHeaderAndAnswers(t *testing.T, raw []byte) (dnsmessage.RCode, []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		t.Fatalf("parse dns header: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skip questions: %v", err)
	}
	ans, err := p.AllAnswers()
	if err != nil {
		t.Fatalf("read answers: %v", err)
	}
	return hdr.RCode, ans
}

func TestGatewayDNS_PublicWebDeniedHostsAndQPS(t *testing.T) {
	sink := &recordingAuditSink{}
	srv, err := New(Config{
		GatewayAddress: "10.200.0.2",
		LeaseID:        "lease-dns-1",
		Policy: egresscore.PolicySpec{
			Ref:         "public-research",
			Mode:        egresscore.ModePublicWeb,
			DeniedHosts: []string{"blocked.example.com", "*.corp.example.org"},
			Limits:      egresscore.Limits{MaxDNSQPS: 3},
		},
	}, Options{Audit: sink})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = srv.auditQueue.FlushAndClose(context.Background()) }()

	// 1. Allowed public domain A query returns gateway private IP.
	resp, ok := srv.handleDNSQuery(buildDNSQuery(t, "example.com.", dnsmessage.TypeA))
	if !ok {
		t.Fatal("expected DNS response")
	}
	rcode, ans := parseDNSHeaderAndAnswers(t, resp)
	if rcode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("expected 1 A answer for example.com, got rcode=%v ans=%v", rcode, ans)
	}
	if got := ans[0].Body.(*dnsmessage.AResource).A; got != [4]byte{10, 200, 0, 2} {
		t.Fatalf("A answer = %v, want 10.200.0.2", got)
	}

	// 2. Allowed domain AAAA returns NOERROR with empty answers (no IPv6 bypass).
	resp6, _ := srv.handleDNSQuery(buildDNSQuery(t, "example.com.", dnsmessage.TypeAAAA))
	rcode6, ans6 := parseDNSHeaderAndAnswers(t, resp6)
	if rcode6 != dnsmessage.RCodeSuccess || len(ans6) != 0 {
		t.Fatalf("expected empty NOERROR for AAAA, got rcode=%v ans=%d", rcode6, len(ans6))
	}

	// 3. Denied host returns REFUSED.
	respDeny, _ := srv.handleDNSQuery(buildDNSQuery(t, "blocked.example.com.", dnsmessage.TypeA))
	rcodeDeny, _ := parseDNSHeaderAndAnswers(t, respDeny)
	if rcodeDeny != dnsmessage.RCodeRefused {
		t.Fatalf("expected REFUSED for denied host, got %v", rcodeDeny)
	}

	// 4. 4th immediate query exceeds MaxDNSQPS=3 and returns REFUSED.
	respQPS, _ := srv.handleDNSQuery(buildDNSQuery(t, "wikipedia.org.", dnsmessage.TypeA))
	rcodeQPS, _ := parseDNSHeaderAndAnswers(t, respQPS)
	if rcodeQPS != dnsmessage.RCodeRefused {
		t.Fatalf("expected REFUSED on DNS QPS limit, got %v", rcodeQPS)
	}
}

func makeSelfSignedTLSConfig(t *testing.T, dnsName string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}}, pool
}

func TestGatewayHTTP_TLS_SNI_ByteQuota_AndGracefulDrain(t *testing.T) {
	// Upstream HTTP server (also tests redirect denial).
	httpUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir-bad" {
			http.Redirect(w, r, "http://blocked.example.com/secret", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("HTTP-OK:" + r.Host))
	}))
	defer httpUp.Close()
	httpUpURL, _ := url.Parse(httpUp.URL)

	// Upstream TLS server for allowed.example.com.
	tlsCfg, pool := makeSelfSignedTLSConfig(t, "allowed.example.com")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 32)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if string(buf[:n]) == "HOLD" {
					// Hold open until gateway drain closes the tunnel.
					_, _ = conn.Write([]byte("HELD"))
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				_, _ = conn.Write([]byte("TLS-ECHO:" + string(buf[:n])))
			}(c)
		}
	}()

	// Route :80 to httpUp and :443 to tlsLn via custom dialer.
	dualDialer := &struct {
		httpAddr string
		tlsAddr  string
	}{httpAddr: httpUpURL.Host, tlsAddr: tlsLn.Addr().String()}

	resolver := testResolver{answers: map[string][]net.IPAddr{
		"allowed.example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}}
	sink := &recordingAuditSink{}

	srv, err := New(Config{
		GatewayAddress:      "10.200.0.2",
		LeaseID:             "lease-full-1",
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-1",
		SlotID:              "slot-1",
		DrainTimeoutSeconds: 2,
		Policy: egresscore.PolicySpec{
			Ref:            "allow-demo",
			Mode:           egresscore.ModeAllowlist,
			AllowedHosts:   []string{"allowed.example.com"},
			AllowedPorts:   []uint16{80, 443},
			AllowRedirects: true,
		},
	}, Options{
		Resolver: resolver,
		Dialer: dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			var nd net.Dialer
			if strings.HasSuffix(address, ":80") {
				return nd.DialContext(ctx, network, dualDialer.httpAddr)
			}
			return nd.DialContext(ctx, network, dualDialer.tlsAddr)
		}),
		Audit: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gwTLSLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn)
	}()

	// 1. Transparent HTTP allowed host succeeds; disallowed host and disallowed redirect return 403.
	req, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/ok", nil)
	req.Host = "allowed.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP allowed failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "HTTP-OK:allowed.example.com" {
		t.Fatalf("HTTP allowed got %d %q", resp.StatusCode, string(body))
	}

	reqBad, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/ok", nil)
	reqBad.Host = "evil.example.com"
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatalf("HTTP denied failed: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed host, got %d", respBad.StatusCode)
	}

	reqRedir, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/redir-bad", nil)
	reqRedir.Host = "allowed.example.com"
	respRedir, err := http.DefaultClient.Do(reqRedir)
	if err != nil {
		t.Fatalf("HTTP redir failed: %v", err)
	}
	_ = respRedir.Body.Close()
	if respRedir.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-policy redirect, got %d", respRedir.StatusCode)
	}

	// 2. Transparent TLS SNI allowed succeeds end-to-end; disallowed SNI fails handshake.
	tlsClient, err := tls.Dial("tcp", gwTLSLn.Addr().String(), &tls.Config{
		ServerName: "allowed.example.com",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("TLS allowed dial failed: %v", err)
	}
	_, _ = tlsClient.Write([]byte("PING"))
	reply := make([]byte, 32)
	n, err := tlsClient.Read(reply)
	if err != nil || string(reply[:n]) != "TLS-ECHO:PING" {
		t.Fatalf("TLS echo got %q err=%v", string(reply[:n]), err)
	}
	_ = tlsClient.Close()

	if _, err := tls.Dial("tcp", gwTLSLn.Addr().String(), &tls.Config{
		ServerName:         "evil.example.com",
		InsecureSkipVerify: true,
	}); err == nil {
		t.Fatal("expected TLS handshake rejected for disallowed SNI")
	}

	// 3. Open a long-lived TLS tunnel, cancel server context (SIGTERM drain), verify instant teardown + audit flush!
	heldConn, err := tls.Dial("tcp", gwTLSLn.Addr().String(), &tls.Config{
		ServerName: "allowed.example.com",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("TLS hold dial failed: %v", err)
	}
	defer heldConn.Close()
	_, _ = heldConn.Write([]byte("HOLD"))
	ack := make([]byte, 4)
	if _, err := io.ReadFull(heldConn, ack); err != nil || string(ack) != "HELD" {
		t.Fatalf("expected HELD ack, got %q err=%v", string(ack), err)
	}

	cancel()
	select {
	case <-srvDone:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway did not finish graceful drain after cancel")
	}

	// Held TLS connection must receive EOF/close promptly.
	_ = heldConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := heldConn.Read(make([]byte, 8)); err == nil {
		t.Fatal("expected active TLS tunnel closed during gateway drain")
	}

	// Audit sink must contain flushed deny + shutdown revoke events.
	events := sink.snapshot()
	var sawDeny, sawRevoke bool
	for _, ev := range events {
		if ev.Decision == egresscore.DecisionDeny {
			sawDeny = true
		}
		if ev.Decision == egresscore.DecisionRevoke && ev.Reason == string(egresscore.ReasonGatewayShutdown) {
			sawRevoke = true
		}
	}
	if !sawDeny || !sawRevoke {
		t.Fatalf("expected flushed deny and shutdown revoke audit events, got %+v", events)
	}
}

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

type testMetricsRecorder struct {
	mu     sync.Mutex
	events []egresscore.MetricEvent
}

func (m *testMetricsRecorder) Record(ev egresscore.MetricEvent) {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
}

func TestGatewayTLS_ByteQuotaAuditSanitizationAndMetrics(t *testing.T) {
	// Upstream HTTP server echoes OK; request will carry sensitive query + Authorization + Cookie.
	httpUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer httpUp.Close()
	httpUpURL, _ := url.Parse(httpUp.URL)

	// Upstream TLS server sends 16 KiB response to trigger small tunnel byte cap.
	tlsCfg, pool := makeSelfSignedTLSConfig(t, "quota.example.com")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 16)
				_, _ = conn.Read(buf)
				_, _ = conn.Write(bytes.Repeat([]byte("X"), 16<<10))
			}(c)
		}
	}()

	sink := &recordingAuditSink{}
	metrics := &testMetricsRecorder{}
	srv, err := New(Config{
		GatewayAddress: "127.0.0.1", // also verifies K8s shared-netns loopback binding
		LeaseID:        "lease-quota-1",
		Policy: egresscore.PolicySpec{
			Ref:          "quota-test",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"quota.example.com"},
			AllowedPorts: []uint16{80, 443},
			Limits: egresscore.Limits{
				MaxTunnelBytesTotal: 4096, // small enough to trigger on 16 KiB TLS reply
			},
		},
	}, Options{
		Resolver: testResolver{answers: map[string][]net.IPAddr{
			"quota.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		Dialer: dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			var nd net.Dialer
			if strings.HasSuffix(address, ":80") {
				return nd.DialContext(ctx, network, httpUpURL.Host)
			}
			return nd.DialContext(ctx, network, tlsLn.Addr().String())
		}),
		Audit:   sink,
		Metrics: metrics,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	udpPC, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	dnsTCP, _ := net.Listen("tcp4", "127.0.0.1:0")
	httpLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	gwTLSLn, _ := net.Listen("tcp4", "127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn) }()

	// 1. HTTP request with secret query/headers -> audit MUST NOT contain any secret!
	req, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/v1/secret?api_key=TOPSECRET_QUERY", nil)
	req.Host = "quota.example.com"
	req.Header.Set("Authorization", "Bearer TOPSECRET_BEARER")
	req.Header.Set("Cookie", "session=TOPSECRET_COOKIE")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// 2. TLS transfer exceeding 4 KiB total byte quota -> truncated cleanly & recorded as quota_exceeded.
	tlsClient, err := tls.Dial("tcp", gwTLSLn.Addr().String(), &tls.Config{
		ServerName: "quota.example.com",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	_, _ = tlsClient.Write([]byte("GO"))
	gotBytes, _ := io.ReadAll(tlsClient)
	_ = tlsClient.Close()
	if len(gotBytes) >= 16<<10 {
		t.Fatalf("expected TLS stream cut by 4 KiB byte quota, received %d bytes", len(gotBytes))
	}

	cancel()
	<-done

	events := sink.snapshot()
	rawAudit, _ := json.Marshal(events)
	auditJSON := string(rawAudit)
	for _, secret := range []string{"TOPSECRET_QUERY", "TOPSECRET_BEARER", "TOPSECRET_COOKIE", "/v1/secret"} {
		if strings.Contains(auditJSON, secret) {
			t.Fatalf("audit JSON leaked %q: %s", secret, auditJSON)
		}
	}
	var sawQuotaAudit bool
	for _, ev := range events {
		if ev.Decision == egresscore.DecisionQuotaExceeded && ev.Reason == "byte_quota_exceeded" {
			sawQuotaAudit = true
		}
	}
	if !sawQuotaAudit {
		t.Fatalf("expected byte_quota_exceeded audit event, got %+v", events)
	}

	// Verify active tunnel metric balanced back to 0 and quota exhaustion recorded.
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	var activeSum int64
	var sawQuotaMetric bool
	for _, ev := range metrics.events {
		if ev.Kind == egresscore.MetricActiveTunnel {
			activeSum += ev.Value
		}
		if ev.Kind == egresscore.MetricQuotaExhaustion && ev.Reason == "byte_quota_exceeded" {
			sawQuotaMetric = true
		}
	}
	if activeSum != 0 {
		t.Fatalf("active tunnel gauge leaked: net=%d", activeSum)
	}
	if !sawQuotaMetric {
		t.Fatalf("expected quota_exhaustion metric recorded, got %+v", metrics.events)
	}
}

func startTestGatewayListeners(t *testing.T) (net.PacketConn, net.Listener, net.Listener, net.Listener) {
	t.Helper()
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpPC.Close()
		t.Fatal(err)
	}
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpPC.Close()
		_ = dnsTCP.Close()
		t.Fatal(err)
	}
	tlsLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpPC.Close()
		_ = dnsTCP.Close()
		_ = httpLn.Close()
		t.Fatal(err)
	}
	return udpPC, dnsTCP, httpLn, tlsLn
}

func waitChan(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func assertConnClosedNotTimeout(t *testing.T, conn net.Conn, label string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err := conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatalf("%s unexpectedly remained open", label)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("%s timed out instead of being closed promptly: %v", label, err)
	}
}

type acceptNotifyListener struct {
	net.Listener
	accepted chan struct{}
}

func (l *acceptNotifyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.accepted != nil {
		select {
		case l.accepted <- struct{}{}:
		default:
		}
	}
	return c, err
}

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestGatewayTLS_PendingLimitRateLimitedAuditRecoveryAndImmediateShutdown(t *testing.T) {
	tlsCfg, pool := makeSelfSignedTLSConfig(t, "allowed.example.com")
	upLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 16)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte("OK:" + string(buf[:n])))
			}(c)
		}
	}()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	sink := &recordingAuditSink{}
	metrics := &testMetricsRecorder{}
	srv, err := New(Config{
		GatewayAddress:      "127.0.0.1",
		LeaseID:             "lease-pending-1",
		DrainTimeoutSeconds: 2,
		Policy: egresscore.PolicySpec{
			Ref:          "pending-test",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"allowed.example.com"},
			AllowedPorts: []uint16{80, 443},
			Limits:       egresscore.Limits{MaxConnectQPS: 100},
		},
	}, Options{
		Resolver: testResolver{answers: map[string][]net.IPAddr{
			"allowed.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		Dialer:  redirectDialer{targetAddr: upLn.Addr().String()},
		Audit:   sink,
		Metrics: metrics,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.maxPendingTLS = 2
	srv.now = getNow
	admittedCh := make(chan struct{}, 16)
	releasedCh := make(chan struct{}, 16)
	srv.onTLSAdmit = func() { admittedCh <- struct{}{} }
	srv.onPendingRelease = func() { releasedCh <- struct{}{} }

	udpPC, dnsTCP, httpLn, gwTLSLn := startTestGatewayListeners(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn) }()

	// Occupy both pending TLS slots with raw TCP connections that send no ClientHello.
	slow1, err := net.DialTimeout("tcp", gwTLSLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial slow1: %v", err)
	}
	defer slow1.Close()
	waitChan(t, admittedCh, "slow1 TLS admit")

	slow2, err := net.DialTimeout("tcp", gwTLSLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial slow2: %v", err)
	}
	defer slow2.Close()
	waitChan(t, admittedCh, "slow2 TLS admit")

	// Excess connections beyond maxPendingTLS must be rejected/closed promptly (never timeout).
	const burstCount = 5
	rejectedObserved := 0
	for i := 0; i < burstCount; i++ {
		extra, err := net.DialTimeout("tcp", gwTLSLn.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial excess %d failed: %v", i, err)
		}
		assertConnClosedNotTimeout(t, extra, "excess pending TLS conn")
		_ = extra.Close()
		rejectedObserved++
	}
	if rejectedObserved != burstCount {
		t.Fatalf("rejectedObserved = %d, want %d", rejectedObserved, burstCount)
	}

	// Advance fake clock past the 1s audit rate-limit window and trigger 1 more rejection.
	advanceClock(pendingAuditMinInterval + 100*time.Millisecond)
	extraAfterWindow, err := net.DialTimeout("tcp", gwTLSLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial excess after window failed: %v", err)
	}
	assertConnClosedNotTimeout(t, extraAfterWindow, "excess pending TLS conn after window")
	_ = extraAfterWindow.Close()

	// Closing one slow pending connection frees capacity; wait deterministically
	// for server-side pending slot release before executing a single recovery handshake.
	_ = slow1.Close()
	waitChan(t, releasedCh, "slow1 pending TLS slot release")

	tlsClient, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", gwTLSLn.Addr().String(), &tls.Config{
		ServerName: "allowed.example.com",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("valid TLS connection failed after pending slot release: %v", err)
	}
	_ = tlsClient.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = tlsClient.Write([]byte("HI"))
	reply := make([]byte, 16)
	n, err := tlsClient.Read(reply)
	_ = tlsClient.Close()
	if err != nil || string(reply[:n]) != "OK:HI" {
		t.Fatalf("valid TLS echo after recovery = %q err=%v", string(reply[:n]), err)
	}

	// Cancel gateway while slow2 is still stuck pre-ClientHello; shutdown must
	// close slow2 immediately (not wait for proxyHeaderTimeout) and exit promptly.
	shutdownStart := time.Now()
	cancel()
	select {
	case srvErr := <-srvDone:
		if !errors.Is(srvErr, context.Canceled) {
			t.Fatalf("ServeListeners returned unexpected error on cancel: %v", srvErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListeners did not exit promptly with pending TLS connection open")
	}
	if elapsed := time.Since(shutdownStart); elapsed >= proxyHeaderTimeout/2 {
		t.Fatalf("shutdown waited too long (%v) for pending pre-ClientHello socket", elapsed)
	}

	assertConnClosedNotTimeout(t, slow2, "pending pre-ClientHello socket after shutdown")

	// Rate limiting: 5 rejections in window 1 + 1 rejection in window 2 => exactly 2 audit events,
	// with BytesTx=0 (never overloaded with rejection count), while metrics count all 6 rejections.
	var pendingAudits int
	for _, ev := range sink.snapshot() {
		if ev.Decision == egresscore.DecisionQuotaExceeded && ev.Reason == "pending_tls_limit" {
			pendingAudits++
			if ev.BytesTx != 0 {
				t.Fatalf("pending_tls_limit audit must not overload BytesTx, got %d", ev.BytesTx)
			}
		}
	}
	if pendingAudits != 2 {
		t.Fatalf("expected exactly 2 rate-limited pending_tls_limit audits across 2 windows, got %d", pendingAudits)
	}
	metrics.mu.Lock()
	var pendingMetrics int64
	for _, ev := range metrics.events {
		if ev.Kind == egresscore.MetricQuotaExhaustion && ev.Reason == "pending_tls_limit" {
			pendingMetrics += ev.Value
		}
	}
	metrics.mu.Unlock()
	if pendingMetrics != burstCount+1 {
		t.Fatalf("expected %d pending_tls_limit metric increments, got %d", burstCount+1, pendingMetrics)
	}
}

func TestGatewayTLS_DeterministicDialCancelRaceAndHTTPDrainAudit(t *testing.T) {
	dialEntered := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	var releaseDialOnce sync.Once
	releaseDialFn := func() { releaseDialOnce.Do(func() { close(releaseDial) }) }
	t.Cleanup(releaseDialFn)

	testDone := make(chan struct{})
	t.Cleanup(func() { close(testDone) })

	var trackedUp *closeTrackingConn
	var trackedPeer net.Conn
	var upMu sync.Mutex

	httpBlocked := make(chan struct{}, 1)
	httpUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case httpBlocked <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-testDone:
		case <-time.After(3 * time.Second):
		}
	}))
	defer httpUp.Close()
	httpUpURL, _ := url.Parse(httpUp.URL)

	sink := &recordingAuditSink{}
	srv, err := New(Config{
		GatewayAddress:      "127.0.0.1",
		LeaseID:             "lease-handoff-1",
		DrainTimeoutSeconds: 2,
		Policy: egresscore.PolicySpec{
			Ref:          "handoff-test",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"race.example.com"},
			AllowedPorts: []uint16{80, 443},
			Limits:       egresscore.Limits{MaxConnectQPS: 100, MaxTunnelsPerSlot: 8},
		},
	}, Options{
		Resolver: testResolver{answers: map[string][]net.IPAddr{
			"race.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		Dialer: dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasSuffix(address, ":80") {
				var nd net.Dialer
				return nd.DialContext(ctx, network, httpUpURL.Host)
			}
			dialEntered <- struct{}{}
			// Wait until shutdown teardown() has explicitly completed (upClosed=true),
			// then return a live upstream conn to prove late DialContext results are closed.
			select {
			case <-releaseDial:
			case <-time.After(3 * time.Second):
				return nil, errors.New("test releaseDial timeout")
			}
			c1, c2 := net.Pipe()
			tc := &closeTrackingConn{Conn: c1}
			upMu.Lock()
			trackedUp = tc
			trackedPeer = c2
			upMu.Unlock()
			return tc, nil
		}),
		Audit: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	teardownDone := make(chan struct{}, 4)
	srv.onTLSTeardown = func() {
		select {
		case teardownDone <- struct{}{}:
		default:
		}
	}
	defer func() {
		upMu.Lock()
		p := trackedPeer
		upMu.Unlock()
		if p != nil {
			_ = p.Close()
		}
	}()

	udpPC, dnsTCP, httpLn, gwTLSLn := startTestGatewayListeners(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn) }()

	// 1. Start a TLS handshake whose DialContext will pause AFTER TunnelRegistry.Register.
	var clientWG sync.WaitGroup
	clientWG.Add(1)
	go func() {
		defer clientWG.Done()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", gwTLSLn.Addr().String(), &tls.Config{
			ServerName:         "race.example.com",
			InsecureSkipVerify: true,
		})
		if err == nil {
			_ = c.Close()
		}
	}()
	waitChan(t, dialEntered, "TLS DialContext entered after tunnel registration")
	if got := srv.tunnels.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount during in-flight TLS dial = %d, want 1", got)
	}

	// 2. Also start an in-flight HTTP request blocked at upstream to verify H-01
	// (ServeListeners waits for HTTP error handling + audit before FlushAndClose).
	httpClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	clientWG.Add(1)
	go func() {
		defer clientWG.Done()
		req, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/slow", nil)
		req.Host = "race.example.com"
		resp, err := httpClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	waitChan(t, httpBlocked, "in-flight HTTP request reaching upstream")

	// 3. Cancel gateway while BOTH TLS DialContext and HTTP handler are mid-flight,
	// wait deterministically for teardown() to finish (upClosed=true), then release DialContext.
	cancel()
	waitChan(t, teardownDone, "TLS teardown callback completed")
	releaseDialFn()

	var srvErr error
	select {
	case srvErr = <-srvDone:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListeners hung waiting for TLS dial + HTTP handler drain")
	}
	if !errors.Is(srvErr, context.Canceled) {
		t.Fatalf("ServeListeners returned %v, want context.Canceled", srvErr)
	}
	clientWG.Wait()

	upMu.Lock()
	up := trackedUp
	upMu.Unlock()
	if up == nil || !up.closed.Load() {
		t.Fatalf("late DialContext upstream connection was not closed after teardown (up=%v)", up)
	}
	if got := srv.tunnels.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount after shutdown = %d, want 0", got)
	}

	// Verify the in-flight HTTP handler's error audit was flushed strictly BEFORE gateway_shutdown.
	events := sink.snapshot()
	httpIdx, shutdownIdx := -1, -1
	for idx, ev := range events {
		if ev.Proto == "http" && ev.Host == "race.example.com" &&
			ev.Decision == egresscore.DecisionError && ev.Reason == "upstream_unavailable" && httpIdx == -1 {
			httpIdx = idx
		}
		if ev.Proto == "gateway" && ev.Decision == egresscore.DecisionRevoke &&
			ev.Reason == string(egresscore.ReasonGatewayShutdown) && shutdownIdx == -1 {
			shutdownIdx = idx
		}
	}
	if httpIdx == -1 || shutdownIdx == -1 || httpIdx >= shutdownIdx {
		t.Fatalf("expected HTTP upstream_unavailable audit before gateway_shutdown (httpIdx=%d, shutdownIdx=%d), got %+v", httpIdx, shutdownIdx, events)
	}
}

func TestGatewayShutdown_WorkerDrainTimeoutSurfacesErrorAndAudit(t *testing.T) {
	dialEntered := make(chan struct{}, 1)
	unblockDial := make(chan struct{})
	var unblockOnce sync.Once
	unblockFn := func() { unblockOnce.Do(func() { close(unblockDial) }) }
	t.Cleanup(unblockFn)

	sink := &recordingAuditSink{}
	srv, err := New(Config{
		GatewayAddress:      "127.0.0.1",
		LeaseID:             "lease-drain-timeout-1",
		DrainTimeoutSeconds: 1,
		Policy: egresscore.PolicySpec{
			Ref:          "drain-timeout",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"slow.example.com"},
			AllowedPorts: []uint16{80, 443},
			Limits:       egresscore.Limits{MaxConnectQPS: 100, MaxTunnelsPerSlot: 8},
		},
	}, Options{
		Resolver: testResolver{answers: map[string][]net.IPAddr{
			"slow.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		Dialer: dialerFunc(func(_ context.Context, _, _ string) (net.Conn, error) {
			dialEntered <- struct{}{}
			select {
			case <-unblockDial:
			case <-time.After(3 * time.Second):
			}
			return nil, errors.New("stuck dial aborted")
		}),
		Audit: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.drainTimeoutOverride = 220 * time.Millisecond

	udpPC, dnsTCP, httpLn, gwTLSLn := startTestGatewayListeners(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn) }()

	go func() {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", gwTLSLn.Addr().String(), &tls.Config{
			ServerName:         "slow.example.com",
			InsecureSkipVerify: true,
		})
		if err == nil {
			_ = c.Close()
		}
	}()
	waitChan(t, dialEntered, "stuck TLS DialContext")

	shutStart := time.Now()
	cancel()
	var srvErr error
	select {
	case srvErr = <-srvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListeners did not respect bounded drainTimeoutOverride")
	}
	unblockFn()

	if elapsed := time.Since(shutStart); elapsed > time.Second {
		t.Fatalf("bounded drain took %v, expected <= 1s", elapsed)
	}
	if !errors.Is(srvErr, ErrWorkerDrainTimeout) {
		t.Fatalf("ServeListeners error = %v, want ErrWorkerDrainTimeout", srvErr)
	}
	if errors.Is(srvErr, context.Canceled) {
		t.Fatalf("drain timeout error must not wrap context.Canceled (CLI would swallow it): %v", srvErr)
	}

	var sawDrainTimeout, sawShutdown bool
	for _, ev := range sink.snapshot() {
		if ev.Proto == "gateway" && ev.Decision == egresscore.DecisionError && ev.Reason == "worker_drain_timeout" {
			sawDrainTimeout = true
		}
		if ev.Proto == "gateway" && ev.Decision == egresscore.DecisionRevoke && ev.Reason == string(egresscore.ReasonGatewayShutdown) {
			sawShutdown = true
		}
	}
	if !sawDrainTimeout || !sawShutdown {
		t.Fatalf("expected worker_drain_timeout and gateway_shutdown audits, got %+v", sink.snapshot())
	}
}

func TestGatewayHTTP_BoundedListenerRecoveryAndCancelWhenSaturated(t *testing.T) {
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	httpUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte("OK"))
	}))
	defer httpUp.Close()
	httpUpURL, _ := url.Parse(httpUp.URL)

	srv, err := New(Config{
		GatewayAddress:      "127.0.0.1",
		LeaseID:             "lease-http-limit-1",
		DrainTimeoutSeconds: 2,
		Policy: egresscore.PolicySpec{
			Ref:          "http-limit",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"allowed.example.com"},
			AllowedPorts: []uint16{80, 443},
			Limits:       egresscore.Limits{MaxConnectQPS: 100, MaxTunnelsPerSlot: 16},
		},
	}, Options{
		Resolver: testResolver{answers: map[string][]net.IPAddr{
			"allowed.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		Dialer: redirectDialer{targetAddr: httpUpURL.Host},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.maxHTTPConns = 2

	udpPC, dnsTCP, rawHTTPLn, gwTLSLn := startTestGatewayListeners(t)
	httpAccepted := make(chan struct{}, 16)
	httpLn := &acceptNotifyListener{Listener: rawHTTPLn, accepted: httpAccepted}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn) }()

	makeClient := func() *http.Client {
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	}

	// Fill both HTTP listener slots with in-flight requests.
	var holdWG sync.WaitGroup
	for i := 0; i < 2; i++ {
		holdWG.Add(1)
		go func() {
			defer holdWG.Done()
			req, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/hold", nil)
			req.Host = "allowed.example.com"
			resp, err := makeClient().Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
		waitChan(t, entered, "held HTTP request")
		waitChan(t, httpAccepted, "held HTTP Accept")
	}

	// A 3rd HTTP request MUST wait while maxHTTPConns=2 slots are occupied.
	thirdRespCh := make(chan *http.Response, 1)
	thirdErrCh := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/fast", nil)
		req.Host = "allowed.example.com"
		resp, err := makeClient().Do(req)
		if err != nil {
			thirdErrCh <- err
			return
		}
		thirdRespCh <- resp
	}()
	select {
	case resp := <-thirdRespCh:
		_ = resp.Body.Close()
		t.Fatal("third concurrent HTTP request bypassed maxHTTPConns=2 LimitListener")
	case err := <-thirdErrCh:
		t.Fatalf("third HTTP request failed before slot release: %v", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Releasing the saturated slots unblocks the 3rd HTTP request cleanly.
	close(release)
	holdWG.Wait()
	select {
	case respOK := <-thirdRespCh:
		body, _ := io.ReadAll(respOK.Body)
		_ = respOK.Body.Close()
		if respOK.StatusCode != http.StatusOK || string(body) != "OK" {
			t.Fatalf("HTTP recovery got %d %q", respOK.StatusCode, string(body))
		}
	case err := <-thirdErrCh:
		t.Fatalf("HTTP recovery request failed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("third HTTP request did not recover after slot release")
	}
	waitChan(t, httpAccepted, "3rd HTTP Accept")

	// Saturate both HTTP listener slots again and confirm server-side Accept on both
	// BEFORE canceling ctx, proving LimitListener.Close wakes a truly saturated Accept.
	raw1, err := net.DialTimeout("tcp", httpLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial raw1: %v", err)
	}
	defer raw1.Close()
	waitChan(t, httpAccepted, "raw1 HTTP Accept")

	raw2, err := net.DialTimeout("tcp", httpLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial raw2: %v", err)
	}
	defer raw2.Close()
	waitChan(t, httpAccepted, "raw2 HTTP Accept")

	cancel()
	select {
	case srvErr := <-srvDone:
		if !errors.Is(srvErr, context.Canceled) {
			t.Fatalf("ServeListeners returned unexpected error on saturated HTTP cancel: %v", srvErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListeners hung on saturated HTTP LimitListener during cancel")
	}
}

type hookAuditSink struct {
	onEmit func(egresscore.AuditEvent)
}

func (h hookAuditSink) Emit(_ context.Context, ev egresscore.AuditEvent) error {
	if h.onEmit != nil {
		h.onEmit(ev)
	}
	return nil
}

func TestGatewayTLS_ReleasesPendingSlotBeforeEmittingAudit(t *testing.T) {
	var released atomic.Int64
	auditSawRelease := make(chan bool, 4)
	auditDenied := make(chan egresscore.AuditEvent, 4)

	sink := hookAuditSink{
		onEmit: func(ev egresscore.AuditEvent) {
			switch ev.Reason {
			case "missing_or_invalid_sni":
				auditSawRelease <- (released.Load() >= 1)
			case "policy_denied":
				auditDenied <- ev
			case "pending_tls_limit":
				auditDenied <- ev
			}
		},
	}

	srv, err := New(Config{
		GatewayAddress: "127.0.0.1",
		LeaseID:        "lease-release-order",
		Policy: egresscore.PolicySpec{
			Ref:          "allowlist-release-order",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"allowed.example.test"},
			AllowedPorts: []uint16{443},
			Limits: egresscore.Limits{
				MaxConnectQPS: 100,
			},
		},
	}, Options{
		Audit: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.maxPendingTLS = 1
	admittedCh := make(chan struct{}, 4)
	srv.onTLSAdmit = func() { admittedCh <- struct{}{} }
	srv.onPendingRelease = func() { released.Add(1) }

	udpPC, dnsTCP, httpLn, gwTLSLn := startTestGatewayListeners(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, udpPC, dnsTCP, httpLn, gwTLSLn) }()

	// Occupy the single pending TLS slot, close it, and verify ReleasePending
	// strictly happened-before missing_or_invalid_sni reached AuditSink.Emit.
	slow, err := net.DialTimeout("tcp", gwTLSLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	waitChan(t, admittedCh, "slow TLS admit")
	_ = slow.Close()

	select {
	case alreadyReleased := <-auditSawRelease:
		if !alreadyReleased {
			t.Fatal("missing_or_invalid_sni audit was emitted before pending TLS slot release completed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for missing_or_invalid_sni audit")
	}

	// Immediately send a single TLS ClientHello on the 1-slot gateway; because
	// slot release happened-before the audit event, it must be admitted and reach
	// policy_denied rather than pending_tls_limit.
	tlsConn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", gwTLSLn.Addr().String(), &tls.Config{
		ServerName:         "blocked.example.test",
		InsecureSkipVerify: true,
	})
	if err == nil {
		_ = tlsConn.Close()
		t.Fatal("expected blocked.example.test TLS handshake to fail")
	}

	select {
	case ev := <-auditDenied:
		if ev.Reason != "policy_denied" || ev.Host != "blocked.example.test" {
			t.Fatalf("expected policy_denied after slot release audit barrier, got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for policy_denied audit")
	}

	cancel()
	select {
	case srvErr := <-srvDone:
		if !errors.Is(srvErr, context.Canceled) {
			t.Fatalf("ServeListeners returned unexpected error: %v", srvErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListeners did not exit promptly")
	}
}

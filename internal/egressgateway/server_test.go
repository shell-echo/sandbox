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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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

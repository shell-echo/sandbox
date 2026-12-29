package egressgateway

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

func TestUnprivilegedListenAndAdvertisedAddressWithHealthcheck(t *testing.T) {
	cfg := Config{
		ListenAddress:     "127.0.0.1",
		AdvertisedAddress: "10.96.42.10",
		DNSPort:           15353,
		HTTPPort:          18080,
		HTTPSPort:         18443,
		LeaseID:           "k8s-shared-tier-1",
		Policy: egresscore.PolicySpec{
			Ref:          "tier-allowlist",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"api.example.com"},
			AllowedPorts: []uint16{80, 443},
		},
	}
	norm, err := Normalize(cfg)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if norm.EffectiveListenAddress() != "127.0.0.1" || norm.EffectiveAdvertisedAddress() != "10.96.42.10" {
		t.Fatalf("unexpected effective addresses: listen=%s adv=%s", norm.EffectiveListenAddress(), norm.EffectiveAdvertisedAddress())
	}
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Build a synthetic DNS A query and verify answer returns AdvertisedAddress (10.96.42.10).
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("api.example.com."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	query, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := srv.handleDNSQuery(query)
	if !ok {
		t.Fatal("expected DNS response")
	}
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		t.Fatal(err)
	}
	_ = p.SkipAllQuestions()
	hdr, err := p.AnswerHeader()
	if err != nil || hdr.Type != dnsmessage.TypeA {
		t.Fatalf("expected TypeA answer, got hdr=%+v err=%v", hdr, err)
	}
	a, err := p.AResource()
	if err != nil {
		t.Fatal(err)
	}
	if got := net.IP(a.A[:]).String(); got != "10.96.42.10" {
		t.Fatalf("DNS A answer = %s, want AdvertisedAddress 10.96.42.10", got)
	}

	// Verify distinct ports validation.
	dupCfg := cfg
	dupCfg.HTTPPort = 15353
	if _, err := Normalize(dupCfg); err == nil {
		t.Fatal("expected duplicate listener ports to fail Normalize")
	}
}

func TestGatewayHTTPDuplicateLocationAndConnectionHeaderScrub(t *testing.T) {
	// Raw HTTP/1.1 mock upstream so Connection-nominated headers are emitted verbatim.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mode string
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, readErr := http.ReadRequest(bufio.NewReader(conn))
				if readErr != nil {
					return
				}
				if req.Header.Get("X-Hop-Secret") != "" {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleak")
					return
				}
				if mode == "dup-loc" {
					_, _ = io.WriteString(conn, "HTTP/1.1 302 Found\r\nLocation: http://api.example.com/a\r\nLocation: http://evil.example.org/b\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: X-Internal-Hop\r\nX-Internal-Hop: must-strip\r\nX-Safe: keep-me\r\nContent-Length: 2\r\n\r\nok")
			}(c)
		}
	}()
	upAddr := ln.Addr().String()

	srv, err := New(Config{
		GatewayAddress: "127.0.0.1",
		LeaseID:        "lease-http-hardening",
		Policy: egresscore.PolicySpec{
			Ref:            "p-http",
			Mode:           egresscore.ModeAllowlist,
			AllowedHosts:   []string{"api.example.com"},
			AllowedPorts:   []uint16{80, 443},
			AllowRedirects: true,
		},
	}, Options{
		Resolver: staticResolver{"api.example.com": {net.ParseIP("93.184.216.34")}},
		Dialer: dialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Upgrade header rejected fail-closed.
	recUp := httptest.NewRecorder()
	reqUp := httptest.NewRequest(http.MethodGet, "/ws", nil)
	reqUp.Host = "api.example.com"
	reqUp.Header.Set("Upgrade", "websocket")
	srv.serveHTTP(recUp, reqUp)
	if recUp.Code != http.StatusForbidden {
		t.Fatalf("Upgrade request want 403, got %d", recUp.Code)
	}

	// 2. Duplicate Location redirect headers rejected fail-closed.
	mode = "dup-loc"
	recDup := httptest.NewRecorder()
	reqDup := httptest.NewRequest(http.MethodGet, "/redir", nil)
	reqDup.Host = "api.example.com"
	srv.serveHTTP(recDup, reqDup)
	if recDup.Code != http.StatusForbidden || !strings.Contains(recDup.Body.String(), "redirect_denied") {
		t.Fatalf("duplicate Location want 403 redirect_denied, got %d %q", recDup.Code, recDup.Body.String())
	}

	// 3. RFC 7230 Connection-nominated headers stripped on BOTH request and response.
	mode = "clean"
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "/ok", nil)
	reqOK.Host = "api.example.com"
	reqOK.Header.Set("Connection", "X-Hop-Secret")
	reqOK.Header.Set("X-Hop-Secret", "drop-before-upstream")
	srv.serveHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("clean request want 200, got %d %q", recOK.Code, recOK.Body.String())
	}
	if recOK.Header().Get("X-Internal-Hop") != "" {
		t.Fatalf("Connection-nominated response header leaked: %q", recOK.Header().Get("X-Internal-Hop"))
	}
	if recOK.Header().Get("X-Safe") != "keep-me" {
		t.Fatalf("normal response header missing: %q", recOK.Header().Get("X-Safe"))
	}
}

func TestGatewayCorporateUpstreamProxyAndCumulativeSlotBudget(t *testing.T) {
	// Mock corporate HTTP CONNECT proxy that serves an HTTP/1.1 response over the tunnel.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	seenAuth := make(chan string, 4)
	seenTarget := make(chan string, 4)
	go func() {
		for {
			conn, acceptErr := proxyLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				seenAuth <- req.Header.Get("Proxy-Authorization")
				seenTarget <- req.Host
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				// Read tunneled HTTP request and respond with 80 bytes body.
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				body := strings.Repeat("x", 80)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 80\r\nConnection: close\r\n\r\n"+body)
			}(conn)
		}
	}()

	dir := t.TempDir()
	credsPath := filepath.Join(dir, "proxy-creds.json")
	if err := os.WriteFile(credsPath, []byte(`{"username":"corp-bot","password":"corp-password"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(proxyLn.Addr().String())
	var proxyPort uint16
	for _, ch := range portStr {
		proxyPort = proxyPort*10 + uint16(ch-'0')
	}

	srv, err := New(Config{
		GatewayAddress:          "127.0.0.1",
		LeaseID:                 "lease-corp-proxy",
		UpstreamCredentialsFile: credsPath,
		Policy: egresscore.PolicySpec{
			Ref:          "corp-up",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"api.example.com"},
			AllowedPorts: []uint16{80, 443},
			Upstream: &egresscore.UpstreamSpec{
				Placement:  egresscore.UpstreamControlPlane,
				Scheme:     "http",
				Host:       "10.250.0.10", // rerouted to local mock proxy via custom dialer below
				Port:       proxyPort,
				ResolveDNS: false,
			},
			Limits: egresscore.Limits{
				MaxTunnelBytesTotal: 1024,
				MaxSlotBytesTotal:   320, // enough for 1 request, exceeded on 2nd
				DialTimeout:         2 * time.Second,
			},
		},
	}, Options{
		Resolver: staticResolver{"api.example.com": {net.ParseIP("93.184.216.34")}},
		Dialer: dialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, proxyLn.Addr().String())
		}),
	})
	if err != nil {
		t.Fatalf("New with corporate upstream proxy: %v", err)
	}

	// 1st request succeeds through corporate proxy with IP-pinned target + Basic auth.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/first", nil)
	req1.Host = "api.example.com"
	srv.serveHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || rec1.Body.Len() != 80 {
		t.Fatalf("1st proxied request want 200 (80B), got %d (%dB) %q", rec1.Code, rec1.Body.Len(), rec1.Body.String())
	}
	if got := <-seenTarget; got != "93.184.216.34:80" {
		t.Fatalf("expected IP-pinned CONNECT target 93.184.216.34:80, got %q", got)
	}
	if got := <-seenAuth; !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("expected Basic Proxy-Authorization, got %q", got)
	}

	// 2nd request exceeds cumulative MaxSlotBytesTotal (320 bytes) and fails closed.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/second", nil)
	req2.Host = "api.example.com"
	srv.serveHTTP(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatalf("2nd request exceeding cumulative slot byte budget must fail, got 200")
	}
}

type staticResolver map[string][]net.IP

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips := r[host]
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

type captureAuditSink struct {
	mu     sync.Mutex
	events []egresscore.AuditEvent
}

func (s *captureAuditSink) Emit(_ context.Context, ev egresscore.AuditEvent) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func TestGatewayHTTPTruncatedUpstreamAbortsAndNeverAuditsAllow(t *testing.T) {
	// Raw TCP upstream that starts a chunked HTTP/1.1 response and drops mid-stream.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\npartial")
		// Close abruptly without terminating chunk.
	}()

	sink := &captureAuditSink{}
	srv, err := New(Config{
		GatewayAddress: "127.0.0.1",
		LeaseID:        "lease-trunc",
		Policy: egresscore.PolicySpec{
			Ref:          "trunc-test",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"api.example.com"},
			AllowedPorts: []uint16{80},
		},
	}, Options{
		Resolver: staticResolver{"api.example.com": {net.ParseIP("93.184.216.34")}},
		Dialer: dialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		}),
		Audit: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	panickedAbort := false
	func() {
		defer func() {
			if r := recover(); r == http.ErrAbortHandler {
				panickedAbort = true
			} else if r != nil {
				panic(r)
			}
		}()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/stream", nil)
		req.Host = "api.example.com"
		srv.serveHTTP(rec, req)
	}()
	if !panickedAbort {
		t.Fatal("expected truncated upstream chunked response to abort with http.ErrAbortHandler")
	}

	if err := srv.auditQueue.FlushAndClose(context.Background()); err != nil {
		t.Fatalf("FlushAndClose: %v", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) == 0 {
		t.Fatal("expected error audit event for truncated upstream response")
	}
	for _, ev := range sink.events {
		if ev.Decision == egresscore.DecisionAllow {
			t.Fatalf("truncated upstream response MUST NOT be audited as allow: %+v", ev)
		}
	}
}

func TestGatewayHTTPExactLimitTruncatedChunkedAbortsAndNeverAuditsAllow(t *testing.T) {
	// Upstream sends EXACTLY MaxResponseBytes (1024) in a chunk, then drops BEFORE final 0\r\n\r\n.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = http.ReadRequest(br)
		payload := strings.Repeat("a", 1024)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n"+payload+"\r\n")
		// Drop without terminating chunk "0\r\n\r\n".
	}()

	sink := &captureAuditSink{}
	srv, err := New(Config{
		GatewayAddress: "127.0.0.1",
		LeaseID:        "lease-exact-trunc",
		Policy: egresscore.PolicySpec{
			Ref:          "exact-trunc",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"api.example.com"},
			AllowedPorts: []uint16{80},
			Limits:       egresscore.Limits{MaxResponseBytes: 1024},
		},
	}, Options{
		Resolver: staticResolver{"api.example.com": {net.ParseIP("93.184.216.34")}},
		Dialer: dialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		}),
		Audit: sink,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	panickedAbort := false
	func() {
		defer func() {
			if r := recover(); r == http.ErrAbortHandler {
				panickedAbort = true
			} else if r != nil {
				panic(r)
			}
		}()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/exact", nil)
		req.Host = "api.example.com"
		srv.serveHTTP(rec, req)
	}()
	if !panickedAbort {
		t.Fatal("M1 regression: exact-limit truncated chunked response must abort with http.ErrAbortHandler")
	}
	if err := srv.auditQueue.FlushAndClose(context.Background()); err != nil {
		t.Fatalf("FlushAndClose: %v", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, ev := range sink.events {
		if ev.Decision == egresscore.DecisionAllow {
			t.Fatalf("M1 regression: exact-limit truncated chunked response audited allow: %+v", ev)
		}
	}
}

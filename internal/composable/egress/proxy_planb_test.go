package egress

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/egresscore"
)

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

func TestEgressProxy_PlanBWildcardsDeniedQuotaAuditAndHardening(t *testing.T) {
	// Reject unsafe public-suffix wildcards in allowlist mode.
	if _, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"bad-wild": {
			Mode:         config.NetworkPolicyModeAllowlist,
			AllowedHosts: []string{"*.github.io"},
			AllowedPorts: []int{443},
		},
	}); err == nil {
		t.Fatal("expected *.github.io wildcard rejected")
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("a", 120)))
		case "/dup-loc":
			w.Header().Add("Location", "http://api.github.com/one")
			w.Header().Add("Location", "http://api.github.com/two")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"gh-scoped": {
			Mode:                config.NetworkPolicyModeAllowlist,
			AllowedHosts:        []string{"github.com", "*.github.com"},
			DeniedHosts:         []string{"gist.github.com"},
			AllowedPorts:        []int{80, 443},
			AllowRedirects:      true,
			MaxTunnelsPerSlot:   2,
			MaxTunnelBytesTotal: 1024,
			MaxSlotBytesTotal:   750,
			MaxConnectQPS:       100,
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}
	pol, ok := cat.Get("gh-scoped")
	if !ok {
		t.Fatal("missing gh-scoped")
	}
	summaries := cat.Summaries()
	if len(summaries) != 1 || summaries[0].Digest == "" || summaries[0].MaxSlotBytesTotal != 750 || summaries[0].MaxTunnelsPerSlot != 2 {
		t.Fatalf("unexpected enriched summary: %+v", summaries)
	}

	resolver := staticResolver{
		answers: map[string][]net.IPAddr{
			"github.com":          {{IP: net.ParseIP("140.82.121.4")}},
			"api.github.com":      {{IP: net.ParseIP("140.82.121.6")}},
			"gist.github.com":     {{IP: net.ParseIP("140.82.121.4")}},
			"raw.gist.github.com": {{IP: net.ParseIP("140.82.121.4")}},
		},
	}

	auditSink := &recordingAuditSink{}
	proxy := NewProxy(pol, resolver, redirectDialer{targetAddr: upURL.Host})
	proxy.SetAuditContext(auditSink, "tenant-a", "ws-1", "slot-1", "lease-1")
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Subdomain matching *.github.com succeeds (120 bytes consumed of 200-byte cumulative budget).
	resp, err := client.Get("http://api.github.com/ok")
	if err != nil {
		t.Fatalf("GET api.github.com: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) != 120 {
		t.Fatalf("GET api.github.com = %d len=%d", resp.StatusCode, len(body))
	}

	// 2. Denied apex and subdomain (gist.github.com & raw.gist.github.com) MUST be denied with sanitized reason.
	for _, blocked := range []string{"http://gist.github.com/ok", "http://raw.gist.github.com/ok"} {
		r, err := client.Get(blocked)
		if err != nil {
			t.Fatalf("GET %s: %v", blocked, err)
		}
		errBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403", blocked, r.StatusCode)
		}
		if !strings.Contains(string(errBody), "policy=gh-scoped") || !strings.Contains(string(errBody), "reason=policy_host_or_port_denied") {
			t.Fatalf("expected sanitized 403 details, got %q", string(errBody))
		}
	}

	// 3. Upgrade header MUST be rejected with 403 upgrade_not_allowed.
	upReq, _ := http.NewRequest(http.MethodGet, "http://api.github.com/ok", nil)
	upReq.Header.Set("Connection", "Upgrade")
	upReq.Header.Set("Upgrade", "websocket")
	rUp, err := client.Do(upReq)
	if err != nil {
		t.Fatalf("GET Upgrade: %v", err)
	}
	upBody, _ := io.ReadAll(rUp.Body)
	_ = rUp.Body.Close()
	if rUp.StatusCode != http.StatusForbidden || !strings.Contains(string(upBody), "upgrade_not_allowed") {
		t.Fatalf("Upgrade response = %d %q, want 403 upgrade_not_allowed", rUp.StatusCode, string(upBody))
	}

	// 4. Duplicate Location headers MUST be rejected with 403 duplicate_redirect_location.
	rDup, err := client.Get("http://api.github.com/dup-loc")
	if err != nil {
		t.Fatalf("GET dup-loc: %v", err)
	}
	dupBody, _ := io.ReadAll(rDup.Body)
	_ = rDup.Body.Close()
	if rDup.StatusCode != http.StatusForbidden || !strings.Contains(string(dupBody), "duplicate_redirect_location") {
		t.Fatalf("duplicate Location = %d %q, want 403 duplicate_redirect_location", rDup.StatusCode, string(dupBody))
	}

	// 5. Second HTTP fetch exceeds 550-byte cumulative bidirectional MaxSlotBytesTotal -> fails closed with quota audit!
	rQuota, err := client.Get("http://github.com/ok")
	if err == nil {
		qBody, _ := io.ReadAll(rQuota.Body)
		_ = rQuota.Body.Close()
		if rQuota.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("slot budget exceeded response = %d %q, want 429 or aborted connection", rQuota.StatusCode, string(qBody))
		}
	}

	// 6. Verify AuditSink recorded sanitized allow (with bidirectional tx & rx bytes), deny, and quota_exceeded events.
	events := auditSink.snapshot()
	var sawAllow, sawDeny, sawQuota bool
	for _, ev := range events {
		if ev.TenantID != "tenant-a" || ev.WorkspaceID != "ws-1" || ev.PolicyRef != "gh-scoped" {
			t.Fatalf("unexpected audit metadata: %+v", ev)
		}
		switch ev.Decision {
		case egresscore.DecisionAllow:
			if ev.BytesTx <= 0 || ev.BytesRx <= 0 {
				t.Fatalf("expected bidirectional metered tx/rx bytes on HTTP allow event, got %+v", ev)
			}
			sawAllow = true
		case egresscore.DecisionDeny:
			sawDeny = true
		case egresscore.DecisionQuotaExceeded:
			sawQuota = true
		}
	}
	if !sawAllow || !sawDeny || !sawQuota {
		t.Fatalf("missing audit decisions: allow=%v deny=%v quota=%v (events=%+v)", sawAllow, sawDeny, sawQuota, events)
	}
}

func TestEgressProxy_PlanBConnectQPSAndSOCKS5StrictAuthFile(t *testing.T) {
	// 1. QPS limit enforced from config.
	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"qps-tight": {
			Mode:          config.NetworkPolicyModeAllowlist,
			AllowedHosts:  []string{"api.github.com"},
			AllowedPorts:  []int{443},
			MaxConnectQPS: 1,
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}
	pol, _ := cat.Get("qps-tight")
	proxy := NewProxy(pol, staticResolver{}, &net.Dialer{Timeout: time.Second})
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	c1, _, st1 := dialConnectTunnel(t, addr, "api.github.com:443")
	_ = c1.Close()
	if !strings.Contains(st1, "200") {
		t.Fatalf("first CONNECT = %q, want 200", st1)
	}
	c2, _, st2 := dialConnectTunnel(t, addr, "api.github.com:443")
	_ = c2.Close()
	if !strings.Contains(st2, "429") {
		t.Fatalf("second CONNECT exceeding MaxConnectQPS=1 = %q, want 429", st2)
	}

	// 2. SOCKS5 with UpstreamProxyCredentialsFile MUST NOT offer 0x00 and MUST authenticate with 0x02.
	credsFile := filepath.Join(t.TempDir(), "socks.creds")
	if err := os.WriteFile(credsFile, []byte("corpuser:corppass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsAddr, closeTLS := makeSelfSignedTLSServer(t, "api.github.com", func(c net.Conn) {
		defer c.Close()
		_, _ = c.Write([]byte("AUTHOK"))
	})
	defer closeTLS()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socksLn.Close() }()
	methodsCh := make(chan []byte, 1)
	go func() {
		c, err := socksLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(c, methods); err != nil {
			return
		}
		methodsCh <- methods
		_, _ = c.Write([]byte{0x05, 0x02})
		// Read RFC 1929 username/password auth.
		var ver [2]byte
		if _, err := io.ReadFull(c, ver[:]); err != nil {
			return
		}
		u := make([]byte, ver[1])
		_, _ = io.ReadFull(c, u)
		var plen [1]byte
		_, _ = io.ReadFull(c, plen[:])
		p := make([]byte, plen[0])
		_, _ = io.ReadFull(c, p)
		if string(u) != "corpuser" || string(p) != "corppass" {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
		var reqHdr [4]byte
		_, _ = io.ReadFull(c, reqHdr[:])
		var ipPort [6]byte
		_, _ = io.ReadFull(c, ipPort[:])
		resp := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(resp[8:10], 443)
		_, _ = c.Write(resp)
		dest, err := net.Dial("tcp", tlsAddr)
		if err != nil {
			return
		}
		defer dest.Close()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(dest, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, dest); done <- struct{}{} }()
		<-done
	}()

	sCat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"socks-auth": {
			Mode:                         config.NetworkPolicyModeAllowlist,
			AllowedHosts:                 []string{"api.github.com"},
			AllowedPorts:                 []int{443},
			UpstreamProxy:                "socks5://" + socksLn.Addr().String(),
			UpstreamProxyCredentialsFile: credsFile,
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog(socks-auth): %v", err)
	}
	sPol, _ := sCat.Get("socks-auth")
	sProxy := NewProxy(sPol, staticResolver{
		answers: map[string][]net.IPAddr{"api.github.com": {{IP: net.ParseIP("140.82.121.6")}}},
	}, &net.Dialer{Timeout: 2 * time.Second})
	sSrv := httptest.NewServer(sProxy)
	defer sSrv.Close()

	cOK, _, stOK := dialConnectTunnel(t, strings.TrimPrefix(sSrv.URL, "http://"), "api.github.com:443")
	if !strings.Contains(stOK, "200") {
		t.Fatalf("CONNECT status = %q", stOK)
	}
	tlsOK := tls.Client(cOK, &tls.Config{ServerName: "api.github.com", InsecureSkipVerify: true})
	_ = cOK.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsOK.Handshake(); err != nil {
		t.Fatalf("TLS handshake via authenticated SOCKS5 failed: %v", err)
	}
	buf := make([]byte, 6)
	_, _ = io.ReadFull(tlsOK, buf)
	_ = tlsOK.Close()
	if string(buf) != "AUTHOK" {
		t.Fatalf("got %q, want AUTHOK", string(buf))
	}
	offered := <-methodsCh
	if len(offered) != 1 || offered[0] != 0x02 {
		t.Fatalf("SOCKS5 offered methods = %v, want strictly [0x02] (no 0x00 downgrade)", offered)
	}
}

func TestEgressProxy_HTTPConcurrencyLimitAndTruncatedUpstreamAbort(t *testing.T) {
	// 1. Truncated chunked upstream response must abort (not succeed cleanly) and never audit Allow.
	truncLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer truncLn.Close()
	go func() {
		conn, acceptErr := truncLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\npartial")
	}()

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"http-parity": {
			Mode:              config.NetworkPolicyModeAllowlist,
			AllowedHosts:      []string{"api.github.com"},
			AllowedPorts:      []int{80},
			MaxTunnelsPerSlot: 1,
			MaxConnectQPS:     100,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pol, _ := cat.Get("http-parity")
	sink := &recordingAuditSink{}
	proxy := NewProxy(pol, staticResolver{
		answers: map[string][]net.IPAddr{"api.github.com": {{IP: net.ParseIP("140.82.121.6")}}},
	}, redirectDialer{targetAddr: truncLn.Addr().String()})
	proxy.SetAuditContext(sink, "tenant-a", "ws-1", "slot-1", "lease-1")
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	proxyURL, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := client.Get("http://api.github.com/trunc")
	if err == nil {
		_, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr == nil {
			t.Fatal("expected error reading truncated upstream chunked response")
		}
	}
	for _, ev := range sink.snapshot() {
		if ev.Decision == egresscore.DecisionAllow {
			t.Fatalf("truncated upstream response MUST NOT audit allow: %+v", ev)
		}
	}

	// 2. HTTP concurrency enforces MaxTunnelsPerSlot=1 (matching egressgateway).
	blockRelease := make(chan struct{})
	inFlight := make(chan struct{}, 1)
	blockUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		inFlight <- struct{}{}
		<-blockRelease
		w.WriteHeader(http.StatusOK)
	}))
	defer blockUp.Close()
	blockURL, _ := url.Parse(blockUp.URL)

	p2 := NewProxy(pol, staticResolver{
		answers: map[string][]net.IPAddr{"api.github.com": {{IP: net.ParseIP("140.82.121.6")}}},
	}, redirectDialer{targetAddr: blockURL.Host})
	s2 := httptest.NewServer(p2)
	defer s2.Close()
	s2URL, _ := url.Parse(s2.URL)
	c1 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(s2URL)}}
	c2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(s2URL)}}

	done1 := make(chan error, 1)
	go func() {
		r, gErr := c1.Get("http://api.github.com/slow")
		if r != nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}
		done1 <- gErr
	}()
	<-inFlight

	r2, err := c2.Get("http://api.github.com/second")
	if err != nil {
		t.Fatalf("second concurrent HTTP request failed at transport: %v", err)
	}
	_, _ = io.Copy(io.Discard, r2.Body)
	_ = r2.Body.Close()
	close(blockRelease)
	<-done1
	if r2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second concurrent HTTP request exceeding MaxTunnelsPerSlot=1 got %d, want 429", r2.StatusCode)
	}
}

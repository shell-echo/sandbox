package egress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
)

type staticResolver struct {
	answers map[string][]net.IPAddr
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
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

func TestEgressProxy_AllowlistSSRFMetadataRedirectAndSNI(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello-allowed"))
		case "/redirect-evil":
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
			w.WriteHeader(http.StatusFound)
		case "/redirect-allowed":
			w.Header().Set("Location", "https://docs.example.com/v2")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"dev-approved-web": {
			AllowedHosts:   []string{"docs.example.com", "rebind.example.com"},
			AllowedPorts:   []int{80, 443},
			AllowRedirects: true,
		},
		"strict-no-redirect": {
			AllowedHosts:   []string{"docs.example.com"},
			AllowedPorts:   []int{80},
			AllowRedirects: false,
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}
	pol, ok := cat.Get("dev-approved-web")
	if !ok {
		t.Fatal("missing dev-approved-web")
	}

	resolver := staticResolver{
		answers: map[string][]net.IPAddr{
			"docs.example.com":   {{IP: net.ParseIP("93.184.216.34")}},
			"rebind.example.com": {{IP: net.ParseIP("169.254.169.254")}}, // cloud metadata SSRF!
		},
	}
	proxy := NewProxy(pol, resolver, redirectDialer{targetAddr: upURL.Host})
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Allowlisted host resolving to public IP -> 200 OK.
	resp, err := client.Get("http://docs.example.com/ok")
	if err != nil {
		t.Fatalf("GET allowlisted: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello-allowed" {
		t.Fatalf("allowlisted response = (%d, %q)", resp.StatusCode, string(body))
	}

	// 2. Non-allowlisted host -> 403.
	resp, err = client.Get("http://evil.example.com/ok")
	if err != nil {
		t.Fatalf("GET disallowed host: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed host status = %d, want 403", resp.StatusCode)
	}

	// 3. Direct IP literal / loopback / cloud metadata IP -> 403.
	for _, target := range []string{
		"http://127.0.0.1/ok",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/secret",
	} {
		resp, err = client.Get(target)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403", target, resp.StatusCode)
		}
	}

	// 4. DNS rebinding / metadata IP on allowlisted domain -> 403!
	resp, err = client.Get("http://rebind.example.com/ok")
	if err != nil {
		t.Fatalf("GET metadata-resolved domain: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata-resolved allowlisted domain status = %d, want 403", resp.StatusCode)
	}

	// 5. Redirect bypass to 169.254.169.254 -> 403!
	resp, err = client.Get("http://docs.example.com/redirect-evil")
	if err != nil {
		t.Fatalf("GET redirect-evil: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("redirect to cloud metadata status = %d, want 403", resp.StatusCode)
	}

	// 6. Redirect to allowlisted domain succeeds when AllowRedirects=true.
	resp, err = client.Get("http://docs.example.com/redirect-allowed")
	if err != nil {
		t.Fatalf("GET redirect-allowed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("allowlisted redirect status = %d, want 302", resp.StatusCode)
	}

	// 7. Redirect blocked completely when AllowRedirects=false.
	strictPol, _ := cat.Get("strict-no-redirect")
	strictSrv := httptest.NewServer(NewProxy(strictPol, resolver, redirectDialer{targetAddr: upURL.Host}))
	defer strictSrv.Close()
	strictURL, _ := url.Parse(strictSrv.URL)
	strictClient := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(strictURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err = strictClient.Get("http://docs.example.com/redirect-allowed")
	if err != nil {
		t.Fatalf("GET strict redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("strict no-redirect status = %d, want 403", resp.StatusCode)
	}

	// 8. HTTPS CONNECT SNI mismatch (domain fronting) MUST abort tunnel!
	rawConn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_, _ = rawConn.Write([]byte("CONNECT docs.example.com:443 HTTP/1.1\r\nHost: docs.example.com:443\r\n\r\n"))
	br := bufio.NewReader(rawConn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT response = %q err=%v", line, err)
	}
	for {
		hdrLine, _ := br.ReadString('\n')
		if hdrLine == "\r\n" || hdrLine == "" {
			break
		}
	}
	// Send TLS ClientHello with mismatched SNI ("evil.example.com" != "docs.example.com").
	tlsConn := tls.Client(rawConn, &tls.Config{ServerName: "evil.example.com", InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("expected TLS handshake with mismatched SNI to be aborted by egress proxy")
	}

	// 9. HTTPS CONNECT with omitted SNI (empty ServerName) MUST ALSO abort!
	rawConn2, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy #2: %v", err)
	}
	defer func() { _ = rawConn2.Close() }()
	_, _ = rawConn2.Write([]byte("CONNECT docs.example.com:443 HTTP/1.1\r\nHost: docs.example.com:443\r\n\r\n"))
	br2 := bufio.NewReader(rawConn2)
	line2, err := br2.ReadString('\n')
	if err != nil || !strings.Contains(line2, "200") {
		t.Fatalf("CONNECT #2 response = %q err=%v", line2, err)
	}
	for {
		hdrLine, _ := br2.ReadString('\n')
		if hdrLine == "\r\n" || hdrLine == "" {
			break
		}
	}
	tlsConnNoSNI := tls.Client(rawConn2, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConnNoSNI.Handshake(); err == nil {
		t.Fatal("expected TLS handshake with omitted SNI to be aborted by egress proxy")
	}
}

func makeSelfSignedTLSServer(t *testing.T, dnsName string, handler func(net.Conn)) (string, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handler(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func dialConnectTunnel(t *testing.T, proxyHost, target string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyHost)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = conn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNECT status: %v", err)
	}
	for {
		hdr, err := br.ReadString('\n')
		if err != nil || hdr == "\r\n" || hdr == "" {
			break
		}
	}
	return conn, br, statusLine
}

func TestEgressProxy_Non443SNIActiveCloseIdleLimitsAndHopByHop(t *testing.T) {
	tlsAddr, closeTLS := makeSelfSignedTLSServer(t, "api.example.com", func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 64)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				_, _ = c.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	})
	defer closeTLS()

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"custom-port": {
			AllowedHosts: []string{"api.example.com"},
			AllowedPorts: []int{80, 8443},
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}
	pol, _ := cat.Get("custom-port")
	resolver := staticResolver{
		answers: map[string][]net.IPAddr{
			"api.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		},
	}

	// 1. Non-443 CONNECT with mismatched SNI must be aborted (A-02).
	proxy := NewProxy(pol, resolver, redirectDialer{targetAddr: tlsAddr})
	proxy.maxTunnels = 1
	proxy.idleTimeout = 200 * time.Millisecond
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	cBad, _, st := dialConnectTunnel(t, proxyURL.Host, "api.example.com:8443")
	defer cBad.Close()
	if !strings.Contains(st, "200") {
		t.Fatalf("CONNECT status = %q, want 200", st)
	}
	if err := tls.Client(cBad, &tls.Config{ServerName: "evil.example.com", InsecureSkipVerify: true}).Handshake(); err == nil {
		t.Fatal("expected non-443 CONNECT with mismatched SNI to be aborted")
	}

	// 2. Matching SNI on 8443 succeeds; 2nd concurrent CONNECT gets 429 (A-03);
	// Proxy.Close() immediately tears down active hijacked tunnel (X-02).
	cGood, _, st := dialConnectTunnel(t, proxyURL.Host, "api.example.com:8443")
	defer cGood.Close()
	if !strings.Contains(st, "200") {
		t.Fatalf("CONNECT good status = %q", st)
	}
	tlsGood := tls.Client(cGood, &tls.Config{ServerName: "api.example.com", InsecureSkipVerify: true})
	if err := tlsGood.Handshake(); err != nil {
		t.Fatalf("valid SNI handshake on 8443 failed: %v", err)
	}
	if _, err := tlsGood.Write([]byte("ping")); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	echoBuf := make([]byte, 4)
	if _, err := io.ReadFull(tlsGood, echoBuf); err != nil || string(echoBuf) != "ping" {
		t.Fatalf("tunnel echo = %q err=%v", string(echoBuf), err)
	}

	// Concurrency cap=1 must reject second simultaneous CONNECT with 429.
	cOver, _, stOver := dialConnectTunnel(t, proxyURL.Host, "api.example.com:8443")
	_ = cOver.Close()
	if !strings.Contains(stOver, "429") {
		t.Fatalf("over-limit CONNECT status = %q, want 429", stOver)
	}

	// Proxy.Close() must immediately sever the live hijacked tunnel.
	_ = proxy.Close()
	_ = tlsGood.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := tlsGood.Read(echoBuf); err == nil {
		t.Fatal("expected active hijacked CONNECT tunnel to close on Proxy.Close()")
	}

	// 3. Idle timeout closes silent hijacked CONNECT tunnel (A-03).
	idleProxy := NewProxy(pol, resolver, redirectDialer{targetAddr: tlsAddr})
	idleProxy.idleTimeout = 120 * time.Millisecond
	idleSrv := httptest.NewServer(idleProxy)
	defer idleSrv.Close()
	idleURL, _ := url.Parse(idleSrv.URL)

	cIdle, _, stIdle := dialConnectTunnel(t, idleURL.Host, "api.example.com:8443")
	defer cIdle.Close()
	if !strings.Contains(stIdle, "200") {
		t.Fatalf("idle CONNECT status = %q", stIdle)
	}
	tlsIdle := tls.Client(cIdle, &tls.Config{ServerName: "api.example.com", InsecureSkipVerify: true})
	if err := tlsIdle.Handshake(); err != nil {
		t.Fatalf("idle handshake: %v", err)
	}
	_ = tlsIdle.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := tlsIdle.Read(echoBuf); err == nil {
		t.Fatal("expected idle CONNECT tunnel to be closed after idleTimeout")
	}

	// 4. Connection-nominated hop-by-hop headers are stripped in both directions (X-10).
	// Use a raw TCP HTTP responder so the upstream response truly emits
	// "Connection: X-Resp-Hop" on the wire even when the proxy sets Connection: close.
	rawUpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw upstream: %v", err)
	}
	defer rawUpLn.Close()
	sawUpstreamCh := make(chan string, 1)
	go func() {
		c, aErr := rawUpLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		req, rErr := http.ReadRequest(bufio.NewReader(c))
		if rErr == nil {
			sawUpstreamCh <- req.Header.Get("X-Secret-Hop")
		} else {
			sawUpstreamCh <- "ERR:" + rErr.Error()
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nConnection: X-Resp-Hop\r\nX-Resp-Hop: leak\r\nX-Keep: ok\r\nContent-Length: 2\r\n\r\nok"))
	}()

	hopProxy := NewProxy(pol, resolver, redirectDialer{targetAddr: rawUpLn.Addr().String()})
	hopSrv := httptest.NewServer(hopProxy)
	defer hopSrv.Close()
	hopURL, _ := url.Parse(hopSrv.URL)
	hopClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(hopURL)}}
	req, _ := http.NewRequest(http.MethodGet, "http://api.example.com/hop", nil)
	req.Header.Set("Connection", "X-Secret-Hop")
	req.Header.Set("X-Secret-Hop", "must-strip")
	resp, err := hopClient.Do(req)
	if err != nil {
		t.Fatalf("hop GET: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if sawUpstreamCustom := <-sawUpstreamCh; sawUpstreamCustom != "" {
		t.Fatalf("upstream received Connection-nominated header: %q", sawUpstreamCustom)
	}
	if resp.Header.Get("X-Resp-Hop") != "" || resp.Header.Get("X-Keep") != "ok" {
		t.Fatalf("response hop headers not stripped properly: X-Resp-Hop=%q X-Keep=%q", resp.Header.Get("X-Resp-Hop"), resp.Header.Get("X-Keep"))
	}
}

func TestSocketManager_ValidationAndCleanupOnlyMode(t *testing.T) {
	root := t.TempDir()
	// Cleanup-only manager (catalog == nil) rejects StartSlotEgress but removes historical dirs.
	cleaner, err := NewSocketManager(root, nil)
	if err != nil {
		t.Fatalf("NewSocketManager(nil catalog): %v", err)
	}
	defer func() { _ = cleaner.Close() }()
	if _, _, err := cleaner.StartSlotEgress("slot-1", 1, "dev"); !errors.Is(err, ErrUnknownPolicy) {
		t.Fatalf("StartSlotEgress on nil catalog = %v, want ErrUnknownPolicy", err)
	}
	histDir := filepath.Join(root, "eg-slot-1-1")
	if err := os.MkdirAll(histDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cleaner.StopSlotEgress("eg-slot-1-1"); err != nil {
		t.Fatalf("StopSlotEgress historical dir: %v", err)
	}
	if _, err := os.Stat(histDir); !os.IsNotExist(err) {
		t.Fatalf("expected historical dir removed, stat err=%v", err)
	}

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"p1": {AllowedHosts: []string{"docs.example.com"}, AllowedPorts: []int{443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewSocketManager(root, cat)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()
	if _, _, err := mgr.StartSlotEgress("../evil", 1, "p1"); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("invalid slotID err = %v, want ErrInvalidPolicy", err)
	}
	if _, _, err := mgr.StartSlotEgress("slot-1", 0, "p1"); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("zero slotGen err = %v, want ErrInvalidPolicy", err)
	}
}

type recordingDialer struct {
	targetAddr string
	lastAddr   string
}

func (d *recordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.lastAddr = addr
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.targetAddr)
}

func TestEgressProxy_PublicWebModeSSRFDeniedHostsAndSNI(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("public-ok"))
		case "/huge":
			w.Header().Set("Content-Length", "99999")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("should-not-matter"))
		case "/huge-chunked":
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
		case "/redir-meta":
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
			w.WriteHeader(http.StatusFound)
		case "/redir-denied":
			w.Header().Set("Location", "http://sub.blocked.example.com/secret")
			w.WriteHeader(http.StatusFound)
		case "/redir-public":
			w.Header().Set("Location", "https://allowed-next.example.com/v2")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"public-research": {
			Mode:             config.NetworkPolicyModePublicWeb,
			DeniedHosts:      []string{"blocked.example.com", "*.wild.example.org"},
			AllowRedirects:   true,
			MaxResponseBytes: 1024,
		},
		"strict-allow": {
			AllowedHosts: []string{"docs.example.com"},
			AllowedPorts: []int{443},
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}

	// Verify PolicySummary exposes mode and denied_hosts accurately.
	summaries := cat.Summaries()
	if len(summaries) != 2 {
		t.Fatalf("Summaries len = %d, want 2", len(summaries))
	}
	if summaries[0].Ref != "public-research" || summaries[0].Mode != "public_web" || len(summaries[0].DeniedHosts) != 2 {
		t.Fatalf("unexpected public-research summary: %+v", summaries[0])
	}
	if summaries[1].Ref != "strict-allow" || summaries[1].Mode != "allowlist" {
		t.Fatalf("unexpected strict-allow summary: %+v", summaries[1])
	}

	pol, _ := cat.Get("public-research")
	resolver := staticResolver{
		answers: map[string][]net.IPAddr{
			"research.example.com":    {{IP: net.ParseIP("93.184.216.34")}},
			"notblocked.example.com":  {{IP: net.ParseIP("93.184.216.34")}},
			"wild.example.org":        {{IP: net.ParseIP("93.184.216.34")}},
			"notwild.example.org":     {{IP: net.ParseIP("93.184.216.34")}},
			"priv-v4.example.com":     {{IP: net.ParseIP("10.0.0.5")}},
			"loopback.example.com":    {{IP: net.ParseIP("127.0.0.1")}},
			"meta-v4.example.com":     {{IP: net.ParseIP("169.254.169.254")}},
			"nat64-meta.example.com":  {{IP: net.ParseIP("64:ff9b::169.254.169.254")}},
			"mapped-loop.example.com": {{IP: net.ParseIP("::ffff:127.0.0.1")}},
			"mixed.example.com":       {{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("192.168.1.1")}},
			"blocked.example.com":     {{IP: net.ParseIP("93.184.216.34")}},
			"sub.blocked.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			"a.wild.example.org":      {{IP: net.ParseIP("93.184.216.34")}},
		},
	}
	dialer := &recordingDialer{targetAddr: upURL.Host}
	proxy := NewProxy(pol, resolver, dialer)
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Public FQDN allowed and dialed strictly by validated IP (anti-DNS-rebinding).
	for _, allowedHost := range []string{"research.example.com", "notblocked.example.com", "wild.example.org", "notwild.example.org"} {
		resp, err := client.Get("http://" + allowedHost + "/ok")
		if err != nil {
			t.Fatalf("GET %s: %v", allowedHost, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "public-ok" {
			t.Fatalf("GET %s = %d %q, want 200 public-ok", allowedHost, resp.StatusCode, string(body))
		}
		if dialer.lastAddr != "93.184.216.34:80" {
			t.Fatalf("dialer received %q, want literal validated IP 93.184.216.34:80", dialer.lastAddr)
		}
	}

	// 2. Hard-denied destinations: bare IPs, single-label hosts, reserved internal suffixes,
	//    denied_hosts (exact + subdomains), disallowed ports, and private/metadata/NAT64 DNS answers.
	deniedURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://93.184.216.34/ok",
		"http://[::1]/ok",
		"http://localhost/ok",
		"http://metadata/ok",
		"http://2130706433/ok",
		"http://sub.localhost/ok",
		"http://printer.local/ok",
		"http://metadata.google.internal/ok",
		"http://router.home.arpa/ok",
		"http://api.default.svc.cluster.local/ok",
		"http://nas.lan/ok",
		"http://hidden.onion/ok",
		"http://blocked.example.com/ok",
		"http://sub.blocked.example.com/ok",
		"http://a.wild.example.org/ok",
		"http://research.example.com:8080/ok",
		"http://priv-v4.example.com/ok",
		"http://loopback.example.com/ok",
		"http://meta-v4.example.com/ok",
		"http://nat64-meta.example.com/ok",
		"http://mapped-loop.example.com/ok",
		"http://mixed.example.com/ok",
	}
	for _, u := range deniedURLs {
		resp, err := client.Get(u)
		if err != nil {
			t.Fatalf("GET %s failed: %v", u, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403 Forbidden", u, resp.StatusCode)
		}
	}

	// 3. Redirect re-checking blocks metadata & denied_hosts targets, allows public FQDN.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/redir-meta", http.StatusForbidden},
		{"/redir-denied", http.StatusForbidden},
		{"/redir-public", http.StatusFound},
		{"/huge", http.StatusBadGateway},
	} {
		resp, err := client.Get("http://research.example.com" + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("GET %s status = %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}

	// 3b. Chunked/unknown-length response exceeding MaxResponseBytes aborts transfer
	//     instead of returning a silently truncated 200 OK.
	chunkResp, chunkErr := client.Get("http://research.example.com/huge-chunked")
	if chunkErr == nil {
		_, readErr := io.ReadAll(chunkResp.Body)
		_ = chunkResp.Body.Close()
		if readErr == nil {
			t.Fatal("expected read error on oversized chunked response, got clean EOF")
		}
	}

	// 4. HTTPS CONNECT enforces TLS ClientHello SNI in public_web mode.
	tlsAddr, closeTLS := makeSelfSignedTLSServer(t, "research.example.com", func(c net.Conn) {
		_, _ = c.Write([]byte("PONG"))
	})
	defer closeTLS()
	connectProxy := NewProxy(pol, resolver, redirectDialer{targetAddr: tlsAddr})
	connectSrv := httptest.NewServer(connectProxy)
	defer connectSrv.Close()
	connectAddr := strings.TrimPrefix(connectSrv.URL, "http://")

	// Matching SNI succeeds.
	cGood, _, statusGood := dialConnectTunnel(t, connectAddr, "research.example.com:443")
	if !strings.Contains(statusGood, "200") {
		t.Fatalf("CONNECT good status = %q", statusGood)
	}
	tlsGood := tls.Client(cGood, &tls.Config{ServerName: "research.example.com", InsecureSkipVerify: true})
	_ = cGood.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsGood.Handshake(); err != nil {
		t.Fatalf("expected matching SNI handshake to succeed in public_web mode, got %v", err)
	}
	_ = tlsGood.Close()

	// Mismatched SNI must be rejected.
	cBad, _, statusBad := dialConnectTunnel(t, connectAddr, "research.example.com:443")
	if !strings.Contains(statusBad, "200") {
		t.Fatalf("CONNECT bad status = %q", statusBad)
	}
	tlsBad := tls.Client(cBad, &tls.Config{ServerName: "evil.example.com", InsecureSkipVerify: true})
	_ = cBad.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsBad.Handshake(); err == nil {
		t.Fatal("expected TLS handshake failure on SNI mismatch in public_web mode")
	}
	_ = cBad.Close()
}

func TestEgressProxy_UpstreamProxyHTTPConnectAndSOCKS5Security(t *testing.T) {
	// 1. Mock HTTP/CONNECT upstream proxy verifying Proxy-Authorization and bridging
	//    CONNECT to a local self-signed TLS server.
	tlsAddr, closeTLS := makeSelfSignedTLSServer(t, "research.example.com", func(c net.Conn) {
		_, _ = c.Write([]byte("VIA-UPSTREAM"))
	})
	defer closeTLS()

	var (
		upstreamCalls     int
		lastProxyAuth     string
		lastConnectTarget string
		lastHTTPReqTarget string
		lastHTTPReqHost   string
	)
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastHTTPReqHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("http-via-upstream"))
	}))
	defer httpOrigin.Close()
	httpOriginAddr := strings.TrimPrefix(httpOrigin.URL, "http://")

	upProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		lastProxyAuth = r.Header.Get("Proxy-Authorization")
		if r.Method == http.MethodConnect {
			lastConnectTarget = r.Host
			destAddr := tlsAddr
			if strings.HasSuffix(r.Host, ":80") {
				destAddr = httpOriginAddr
			}
			dest, err := net.Dial("tcp", destAddr)
			if err != nil {
				http.Error(w, "dial failed", http.StatusBadGateway)
				return
			}
			hj, _ := w.(http.Hijacker)
			c, rw, err := hj.Hijack()
			if err != nil {
				_ = dest.Close()
				return
			}
			defer func() { _ = c.Close(); _ = dest.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(dest, rw); done <- struct{}{} }()
			go func() { _, _ = io.Copy(c, dest); done <- struct{}{} }()
			<-done
			return
		}
		lastHTTPReqTarget = r.URL.Host
		lastHTTPReqHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("http-via-upstream"))
	}))
	defer upProxySrv.Close()
	upAddr := strings.TrimPrefix(upProxySrv.URL, "http://")

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"up-strict": {
			Mode:          config.NetworkPolicyModePublicWeb,
			DeniedHosts:   []string{"blocked.example.com"},
			UpstreamProxy: "http://opuser:opsecret@" + upAddr,
		},
		"up-resolve": {
			Mode:               config.NetworkPolicyModePublicWeb,
			UpstreamProxy:      "http://opuser:opsecret@" + upAddr,
			UpstreamResolveDNS: true,
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}

	// PolicySummary MUST NOT leak upstream_proxy URL or credentials.
	rawSummaries, _ := json.Marshal(cat.Summaries())
	for _, secret := range []string{"opuser", "opsecret", upAddr, "upstream_proxy"} {
		if strings.Contains(string(rawSummaries), secret) {
			t.Fatalf("PolicySummary leaked %q: %s", secret, string(rawSummaries))
		}
	}

	resolver := staticResolver{
		answers: map[string][]net.IPAddr{
			"research.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			"fakeip.example.com":   {{IP: net.ParseIP("198.18.0.10")}},
			"priv.example.com":     {{IP: net.ParseIP("10.0.0.8")}},
			"meta.example.com":     {{IP: net.ParseIP("169.254.169.254")}},
		},
	}

	polStrict, _ := cat.Get("up-strict")
	strictProxy := NewProxy(polStrict, resolver, &net.Dialer{Timeout: 3 * time.Second})
	strictSrv := httptest.NewServer(strictProxy)
	defer strictSrv.Close()
	strictURL, _ := url.Parse(strictSrv.URL)
	strictClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(strictURL)}}

	// Denied targets MUST fail closed BEFORE contacting upstream proxy.
	for _, bad := range []string{
		"http://169.254.169.254/latest",
		"http://localhost/admin",
		"http://metadata.google.internal/x",
		"http://blocked.example.com/x",
		"http://priv.example.com/x",
		"http://meta.example.com/x",
		"http://fakeip.example.com/x",
		"http://unresolvable.example.com/x",
	} {
		resp, err := strictClient.Get(bad)
		if err != nil {
			t.Fatalf("GET %s: %v", bad, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s = %d, want 403", bad, resp.StatusCode)
		}
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream proxy was called %d times for denied targets, want 0", upstreamCalls)
	}

	// Allowed HTTP GET routes through upstream proxy with operator credentials
	// (and strips attacker-supplied Proxy-Authorization).
	req, _ := http.NewRequest(http.MethodGet, "http://research.example.com/ok", nil)
	req.Header.Set("Proxy-Authorization", "Bearer attacker-token")
	resp, err := strictClient.Do(req)
	if err != nil {
		t.Fatalf("GET allowed via upstream: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "http-via-upstream" {
		t.Fatalf("GET via upstream = %d %q", resp.StatusCode, string(body))
	}
	if !strings.HasPrefix(lastProxyAuth, "Basic ") || strings.Contains(lastProxyAuth, "attacker") {
		t.Fatalf("unexpected upstream Proxy-Authorization: %q", lastProxyAuth)
	}
	if lastConnectTarget != "93.184.216.34:80" || lastHTTPReqHost != "research.example.com" {
		t.Fatalf("strict HTTP upstream connect=%q originHost=%q, want 93.184.216.34:80 and research.example.com", lastConnectTarget, lastHTTPReqHost)
	}
	_ = lastHTTPReqTarget

	// Allowed HTTPS CONNECT via upstream proxy succeeds on matching SNI and fails on mismatch.
	strictHost := strings.TrimPrefix(strictSrv.URL, "http://")
	cOK, _, statusOK := dialConnectTunnel(t, strictHost, "research.example.com:443")
	if !strings.Contains(statusOK, "200") {
		t.Fatalf("CONNECT via upstream status = %q", statusOK)
	}
	tlsOK := tls.Client(cOK, &tls.Config{ServerName: "research.example.com", InsecureSkipVerify: true})
	_ = cOK.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsOK.Handshake(); err != nil {
		t.Fatalf("TLS handshake via upstream failed: %v", err)
	}
	msg := make([]byte, 12)
	_, _ = io.ReadFull(tlsOK, msg)
	_ = tlsOK.Close()
	if string(msg) != "VIA-UPSTREAM" || lastConnectTarget != "93.184.216.34:443" {
		t.Fatalf("unexpected CONNECT via upstream: msg=%q target=%q (want validated IP 93.184.216.34:443)", string(msg), lastConnectTarget)
	}

	cBadSNI, _, _ := dialConnectTunnel(t, strictHost, "research.example.com:443")
	tlsBadSNI := tls.Client(cBadSNI, &tls.Config{ServerName: "other.example.com", InsecureSkipVerify: true})
	_ = cBadSNI.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsBadSNI.Handshake(); err == nil {
		t.Fatal("expected SNI mismatch failure via upstream proxy")
	}
	_ = cBadSNI.Close()

	// 2. UpstreamResolveDNS=true tolerates fake-IP (198.18.0.0/15) & NXDOMAIN,
	//    but STILL blocks real private/metadata/loopback/internal hosts.
	polRes, _ := cat.Get("up-resolve")
	resProxy := NewProxy(polRes, resolver, &net.Dialer{Timeout: 3 * time.Second})
	resSrv := httptest.NewServer(resProxy)
	defer resSrv.Close()
	resURL, _ := url.Parse(resSrv.URL)
	resClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(resURL)}}

	for _, allowed := range []string{"http://fakeip.example.com/ok", "http://unresolvable.example.com/ok"} {
		r, err := resClient.Get(allowed)
		if err != nil {
			t.Fatalf("resolveDNS GET %s: %v", allowed, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("resolveDNS GET %s = %d, want 200", allowed, r.StatusCode)
		}
	}
	for _, stillDenied := range []string{"http://priv.example.com/x", "http://meta.example.com/x", "http://127.0.0.1/x", "http://metadata.google.internal/x"} {
		r, err := resClient.Get(stillDenied)
		if err != nil {
			t.Fatalf("resolveDNS GET %s: %v", stillDenied, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("resolveDNS GET %s = %d, want 403", stillDenied, r.StatusCode)
		}
	}

	// 3. SOCKS5 upstream proxy: verify ATYP=IPv4 (0x01) when UpstreamResolveDNS=false.
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socksLn.Close() }()
	atypCh := make(chan byte, 1)
	go func() {
		c, err := socksLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		var greet [3]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		atypCh <- hdr[3]
		if hdr[3] == 0x01 {
			var ipPort [6]byte
			_, _ = io.ReadFull(c, ipPort[:])
		}
		resp := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(resp[8:10], 443)
		_, _ = c.Write(resp)
		dest, err := net.Dial("tcp", tlsAddr)
		if err != nil {
			return
		}
		defer func() { _ = dest.Close() }()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(dest, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, dest); done <- struct{}{} }()
		<-done
	}()

	socksCat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"socks-strict": {
			Mode:          config.NetworkPolicyModePublicWeb,
			UpstreamProxy: "socks5://" + socksLn.Addr().String(),
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog(socks): %v", err)
	}
	socksPol, _ := socksCat.Get("socks-strict")
	socksProxy := NewProxy(socksPol, resolver, &net.Dialer{Timeout: 3 * time.Second})
	socksSrv := httptest.NewServer(socksProxy)
	defer socksSrv.Close()

	cSocks, _, stSocks := dialConnectTunnel(t, strings.TrimPrefix(socksSrv.URL, "http://"), "research.example.com:443")
	if !strings.Contains(stSocks, "200") {
		t.Fatalf("SOCKS CONNECT status = %q", stSocks)
	}
	tlsSocks := tls.Client(cSocks, &tls.Config{ServerName: "research.example.com", InsecureSkipVerify: true})
	_ = cSocks.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsSocks.Handshake(); err != nil {
		t.Fatalf("SOCKS TLS handshake failed: %v", err)
	}
	_ = tlsSocks.Close()
	if gotATYP := <-atypCh; gotATYP != 0x01 {
		t.Fatalf("SOCKS5 strict mode ATYP = 0x%02x, want 0x01 (validated IPv4)", gotATYP)
	}
}

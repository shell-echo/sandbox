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

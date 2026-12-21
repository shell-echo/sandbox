package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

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

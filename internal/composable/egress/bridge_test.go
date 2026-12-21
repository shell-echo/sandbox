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
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
)

func TestLoopbackBridge_TransparentHTTPAndHTTPSConnectAndClose(t *testing.T) {
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bridged-http-ok"))
	}))
	defer httpUpstream.Close()
	httpUpURL, _ := url.Parse(httpUpstream.URL)

	tlsAddr, closeTLS := makeSelfSignedTLSServer(t, "research.example.com", func(c net.Conn) {
		_, _ = c.Write([]byte("BRIDGED-TLS!"))
	})
	defer closeTLS()

	cat, err := CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"public-research": {
			Mode:        config.NetworkPolicyModePublicWeb,
			DeniedHosts: []string{"blocked.example.com"},
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}
	pol, _ := cat.Get("public-research")
	resolver := staticResolver{
		answers: map[string][]net.IPAddr{
			"research.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			"priv.example.com":     {{IP: net.ParseIP("10.0.0.2")}},
		},
	}

	// Serve egress.Proxy over a real Unix Domain Socket just like SocketManager.
	// Use a short /tmp directory so Unix socket path stays within macOS SUN_LEN (104B).
	sockDir, err := os.MkdirTemp("/tmp", "egb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	udsPath := filepath.Join(sockDir, "egress.sock")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = udsLn.Close() }()

	dialer := &portSplitDialer{httpAddr: httpUpURL.Host, tlsAddr: tlsAddr}
	proxy := NewProxy(pol, resolver, dialer)
	srv := &http.Server{Handler: proxy}
	go func() { _ = srv.Serve(udsLn) }()
	defer func() {
		_ = proxy.Close()
		_ = srv.Close()
	}()

	// Non-loopback listen address must fail closed.
	if _, err := StartLoopbackBridge(context.Background(), "0.0.0.0:0", udsPath); err == nil {
		t.Fatal("expected StartLoopbackBridge to reject non-loopback listen address")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge, err := StartLoopbackBridge(ctx, "127.0.0.1:0", udsPath)
	if err != nil {
		t.Fatalf("StartLoopbackBridge: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	bridgeURL, _ := url.Parse("http://" + bridge.Addr())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(bridgeURL),
		},
	}

	// 1. Standard HTTP_PROXY client GET succeeds for public FQDN.
	resp, err := client.Get("http://research.example.com/hello")
	if err != nil {
		t.Fatalf("HTTP GET via bridge: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "bridged-http-ok" {
		t.Fatalf("HTTP GET via bridge = %d %q, want 200 bridged-http-ok", resp.StatusCode, string(body))
	}

	// 2. Denied targets (metadata, private DNS, denied_hosts) are still blocked with 403.
	for _, bad := range []string{"http://169.254.169.254/latest", "http://priv.example.com/x", "http://blocked.example.com/x"} {
		r, err := client.Get(bad)
		if err != nil {
			t.Fatalf("GET %s via bridge: %v", bad, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s via bridge = %d, want 403", bad, r.StatusCode)
		}
	}

	// 3. HTTPS CONNECT via loopback bridge succeeds with matching SNI and fails on mismatch.
	cOK, _, statusOK := dialConnectTunnel(t, bridge.Addr(), "research.example.com:443")
	if !strings.Contains(statusOK, "200") {
		t.Fatalf("CONNECT via bridge status = %q", statusOK)
	}
	tlsOK := tls.Client(cOK, &tls.Config{ServerName: "research.example.com", InsecureSkipVerify: true})
	_ = cOK.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsOK.Handshake(); err != nil {
		t.Fatalf("TLS via bridge failed: %v", err)
	}
	buf := make([]byte, 12)
	_, _ = io.ReadFull(tlsOK, buf)
	_ = tlsOK.Close()
	if string(buf) != "BRIDGED-TLS!" {
		t.Fatalf("TLS payload via bridge = %q, want BRIDGED-TLS!", string(buf))
	}

	cBad, _, _ := dialConnectTunnel(t, bridge.Addr(), "research.example.com:443")
	tlsBad := tls.Client(cBad, &tls.Config{ServerName: "evil.example.com", InsecureSkipVerify: true})
	_ = cBad.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsBad.Handshake(); err == nil {
		t.Fatal("expected SNI mismatch failure via loopback bridge")
	}
	_ = cBad.Close()

	// 4. Close stops accepting new connections cleanly.
	if err := bridge.Close(); err != nil {
		t.Fatalf("bridge.Close: %v", err)
	}
	if _, err := net.DialTimeout("tcp", bridge.Addr(), 200*time.Millisecond); err == nil {
		t.Fatal("expected bridge port closed after Close()")
	}
}

type portSplitDialer struct {
	httpAddr string
	tlsAddr  string
}

func (d *portSplitDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	if strings.HasSuffix(addr, ":443") {
		return nd.DialContext(ctx, network, d.tlsAddr)
	}
	return nd.DialContext(ctx, network, d.httpAddr)
}

func makeMinimalELF64Header(osabi byte, machine uint16) []byte {
	hdr := make([]byte, 64)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1 // EV_CURRENT
	hdr[7] = osabi
	binary.LittleEndian.PutUint16(hdr[16:18], 2)       // ET_EXEC
	binary.LittleEndian.PutUint16(hdr[18:20], machine) // EM_X86_64=62, EM_AARCH64=183
	binary.LittleEndian.PutUint32(hdr[20:24], 1)       // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[52:54], 64)      // Ehsize
	return hdr
}

func TestValidateBridgeBinaryELF(t *testing.T) {
	dir := t.TempDir()

	// Valid executable 64-bit Linux amd64 & arm64 ELF headers.
	elfPath := filepath.Join(dir, "egress-bridge")
	if err := os.WriteFile(elfPath, makeMinimalELF64Header(0, 62), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(elfPath); err != nil {
		t.Fatalf("expected valid Linux amd64 ELF binary accepted, got %v", err)
	}
	armPath := filepath.Join(dir, "egress-bridge-arm64")
	if err := os.WriteFile(armPath, makeMinimalELF64Header(3, 183), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(armPath); err != nil {
		t.Fatalf("expected valid Linux arm64 ELF binary accepted, got %v", err)
	}

	// FreeBSD OSABI (9) rejected.
	freebsdPath := filepath.Join(dir, "freebsd")
	if err := os.WriteFile(freebsdPath, makeMinimalELF64Header(9, 62), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(freebsdPath); err == nil {
		t.Fatal("expected FreeBSD ELF rejected")
	}

	// Truncated/forged 4-byte ELF magic rejected.
	forged := filepath.Join(dir, "forged")
	if err := os.WriteFile(forged, append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 32)...), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(forged); err == nil {
		t.Fatal("expected forged/truncated ELF rejected")
	}

	// Non-executable ELF rejected.
	noExec := filepath.Join(dir, "noexec")
	if err := os.WriteFile(noExec, makeMinimalELF64Header(0, 62), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(noExec); err == nil {
		t.Fatal("expected non-executable ELF rejected")
	}

	// Non-ELF (e.g. shell script / Mach-O) rejected.
	script := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(script); err == nil {
		t.Fatal("expected non-ELF file rejected")
	}

	// Symlink rejected.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(elfPath, link); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBridgeBinaryELF(link); err == nil {
		t.Fatal("expected symlink rejected")
	}
}

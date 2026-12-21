package egressrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

type fakeResolver struct {
	mu    sync.RWMutex
	addrs map[string][]netip.Addr
	err   error
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.err != nil {
		return nil, f.err
	}
	addrs := f.addrs[strings.ToLower(host)]
	out := make([]net.IPAddr, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, net.IPAddr{IP: net.IP(a.AsSlice())})
	}
	return out, nil
}

type redirectDialer struct {
	expectedIP string
	targetAddr string
	dials      atomic.Int32
}

func (d *redirectDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.dials.Add(1)
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if d.expectedIP != "" && host != d.expectedIP {
		return nil, fmt.Errorf("unexpected dialed IP %q (want %q)", host, d.expectedIP)
	}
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

func (s *recordingAuditSink) Events() []egresscore.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]egresscore.AuditEvent, len(s.events))
	copy(out, s.events)
	return out
}

type recordingMetrics struct {
	mu     sync.Mutex
	events []egresscore.MetricEvent
}

func (m *recordingMetrics) Record(ev egresscore.MetricEvent) {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
}

func (m *recordingMetrics) Events() []egresscore.MetricEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]egresscore.MetricEvent, len(m.events))
	copy(out, m.events)
	return out
}

func newTestTLSUpstream(t *testing.T, host string, handler http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	// httptest generates a cert for example.com / 127.0.0.1. Use "example.com"
	// so real X.509 ServerName verification passes without InsecureSkipVerify!
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: host,
	}
	return srv, tlsCfg
}

func TestCompileRelaySpecValidationAndDigest(t *testing.T) {
	src1 := &StaticSecretSource{SourceID: "secret:api-1", Value: "super-secret-value-1"}
	src2 := &StaticSecretSource{SourceID: "secret:api-1", Value: "super-secret-value-2"}

	base := RelaySpec{
		Name:                "openai",
		UpstreamOrigin:      "https://api.example.com",
		AllowedMethods:      []string{"post", "get"},
		AllowedPathPrefixes: []string{"/v1/chat/completions", "/v1/responses/"},
		AuthType:            AuthTypeBearer,
	}

	c1, err := Compile(base, src1)
	if err != nil {
		t.Fatalf("Compile valid spec: %v", err)
	}
	c2, err := Compile(base, src2)
	if err != nil {
		t.Fatalf("Compile valid spec 2: %v", err)
	}
	if c1.Digest() != c2.Digest() {
		t.Fatalf("Digest must exclude secret value: got %s != %s", c1.Digest(), c2.Digest())
	}
	if strings.Contains(c1.Digest(), "super-secret") {
		t.Fatal("Digest leaked secret value")
	}

	// Changing limits must change Digest.
	mod := base
	mod.Limits.MaxQPS = 10
	c3, err := Compile(mod, src1)
	if err != nil {
		t.Fatalf("Compile modified spec: %v", err)
	}
	if c3.Digest() == c1.Digest() {
		t.Fatal("expected Digest to change when limits change")
	}

	invalidCases := []struct {
		name string
		spec RelaySpec
	}{
		{"http_origin", RelaySpec{Name: "r1", UpstreamOrigin: "http://api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"bare_ip", RelaySpec{Name: "r1", UpstreamOrigin: "https://93.184.216.34", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"internal_suffix", RelaySpec{Name: "r1", UpstreamOrigin: "https://svc.internal", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"origin_userinfo", RelaySpec{Name: "r1", UpstreamOrigin: "https://user:pass@api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"origin_path", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com/v1", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"origin_query", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com?a=1", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"origin_trailing_dot", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com.", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"connect_method", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedMethods: []string{"CONNECT"}, AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"trace_method", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedMethods: []string{"TRACE"}, AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
		{"empty_prefixes", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AuthType: AuthTypeBearer}},
		{"dotdot_prefix", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedPathPrefixes: []string{"/v1/../admin"}, AuthType: AuthTypeBearer}},
		{"bearer_with_header", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer, AuthHeader: "X-Api-Key"}},
		{"forbidden_auth_header_host", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeHeader, AuthHeader: "Host"}},
		{"forbidden_auth_header_cookie", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeHeader, AuthHeader: "Cookie"}},
		{"forbidden_auth_header_xff", RelaySpec{Name: "r1", UpstreamOrigin: "https://api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeHeader, AuthHeader: "X-Forwarded-For"}},
		{"invalid_relay_name", RelaySpec{Name: "../bad", UpstreamOrigin: "https://api.example.com", AllowedPathPrefixes: []string{"/v1"}, AuthType: AuthTypeBearer}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile(tc.spec, src1); err == nil {
				t.Fatalf("expected error for invalid spec %s", tc.name)
			}
		})
	}
}

func TestFileSecretSourceSecurityAndAtomicRotation(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "token.secret")

	// Reject world-readable 0644 file.
	if err := os.WriteFile(secretPath, []byte("tok-v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSecretSource(secretPath); err == nil {
		t.Fatal("expected 0644 secret file to be rejected")
	}

	// Accept 0600 file and strip single trailing newline.
	if err := os.Chmod(secretPath, 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := NewFileSecretSource(secretPath)
	if err != nil {
		t.Fatalf("NewFileSecretSource(0600): %v", err)
	}
	if strings.Contains(src.ID(), secretPath) {
		t.Fatalf("FileSecretSource.ID leaked raw host path: %s", src.ID())
	}
	val, err := src.Load(context.Background())
	if err != nil || val != "tok-v1" {
		t.Fatalf("Load v1 = (%q, %v), want (tok-v1, nil)", val, err)
	}

	// Reject symlink swap via O_NOFOLLOW.
	linkPath := filepath.Join(dir, "link.secret")
	if err := os.Symlink(secretPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSecretSource(linkPath); err == nil {
		t.Fatal("expected symlink secret file to be rejected")
	}

	// Atomic rotation via rename delivers new snapshot immediately.
	tmpPath := filepath.Join(dir, "token.secret.tmp")
	if err := os.WriteFile(tmpPath, []byte("tok-v2\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, secretPath); err != nil {
		t.Fatal(err)
	}
	val2, err := src.Load(context.Background())
	if err != nil || val2 != "tok-v2" {
		t.Fatalf("Load v2 after atomic rotation = (%q, %v), want (tok-v2, nil)", val2, err)
	}

	// Reject embedded control chars / newline.
	if err := os.WriteFile(secretPath, []byte("tok\ninjected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Load(context.Background()); !IsSecretError(err) {
		t.Fatalf("expected embedded newline to fail closed with ErrSecretUnavailable, got %v", err)
	}

	// Deleted file fails closed.
	if err := os.Remove(secretPath); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Load(context.Background()); !IsSecretError(err) {
		t.Fatalf("expected missing secret file to fail closed, got %v", err)
	}
}

func TestPathValidationAndSegmentBoundaries(t *testing.T) {
	valid := []struct {
		uri      string
		rawPath  string
		rawQuery string
	}{
		{"/v1/chat/completions", "/v1/chat/completions", ""},
		{"/v1/items/foo%20bar?b=2&a=1%2B3", "/v1/items/foo%20bar", "b=2&a=1%2B3"},
		{"/v1/users/", "/v1/users/", ""},
	}
	for _, tc := range valid {
		got, err := ValidateRawRequestURI(tc.uri, 4096)
		if err != nil {
			t.Fatalf("ValidateRawRequestURI(%q) unexpected err: %v", tc.uri, err)
		}
		if got.RawPath != tc.rawPath || got.RawQuery != tc.rawQuery {
			t.Fatalf("ValidateRawRequestURI(%q) = %+v, want (%q, %q)", tc.uri, got, tc.rawPath, tc.rawQuery)
		}
	}

	rejected := []string{
		"",
		"https://evil.test/v1/chat",
		"//evil.test/v1/chat",
		"/v1/../admin",
		"/v1/./chat",
		"/v1//chat",
		"/v1/%2e%2e/admin",
		"/v1/%2E%2E/admin",
		"/v1/%2fadmin",
		"/v1/%2Fadmin",
		"/v1/%5cadmin",
		"/v1/%252e%252e/admin",
		"/v1/chat\\admin",
		"/v1/chat#frag",
		"/v1/chat%00null",
		"/v1/chat%0d%0a",
		"/v1/chat\x00",
		"/v1/chat%2",
		"/v1/chat%zz",
		"/v1/chat?a=%00",
		"/v1/chat?a=1#frag",
	}
	for _, uri := range rejected {
		if _, err := ValidateRawRequestURI(uri, 4096); err == nil {
			t.Fatalf("expected ValidateRawRequestURI(%q) to fail", uri)
		}
	}

	// Segment-boundary prefix tests.
	if !MatchPathPrefix("/v1", "/v1") || !MatchPathPrefix("/v1/", "/v1") || !MatchPathPrefix("/v1/users", "/v1") {
		t.Fatal("expected /v1 prefix matches to succeed")
	}
	if MatchPathPrefix("/v10", "/v1") || MatchPathPrefix("/v1-beta/users", "/v1") {
		t.Fatal("prefix matched across segment boundary")
	}
}

func TestRelayEndToEndHeadersSecretsRedirectsAndDNSBlocking(t *testing.T) {
	var seenMu sync.Mutex
	var seenAuth []string
	var seenHeaders http.Header
	var seenHost string
	var seenRawQuery string
	var upstreamHits atomic.Int32

	upstream, tlsCfg := newTestTLSUpstream(t, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		seenMu.Lock()
		seenAuth = append([]string(nil), r.Header.Values("Authorization")...)
		seenHeaders = r.Header.Clone()
		seenHost = r.Host
		seenRawQuery = r.URL.RawQuery
		seenMu.Unlock()

		switch r.URL.Path {
		case "/v1/ok":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "session=leak")
			w.Header().Set("Alt-Svc", `h3=":443"`)
			w.Header().Set("Trailer", "X-Upstream-Trailer")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			w.Header().Set("X-Upstream-Trailer", "discard-me")
		case "/v1/redirect-same":
			w.Header().Set("Location", "https://example.com/v1/ok?keep=1&order=z")
			w.WriteHeader(http.StatusFound)
		case "/v1/redirect-outside":
			w.Header().Set("Location", "https://example.com/admin/secret")
			w.WriteHeader(http.StatusFound)
		case "/v1/redirect-cross":
			w.Header().Set("Location", "https://attacker.example.org/steal")
			w.WriteHeader(http.StatusFound)
		case "/v1/too-large-declared":
			w.Header().Set("Content-Length", "999999")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	dir := t.TempDir()
	secretPath := filepath.Join(dir, "api.key")
	if err := os.WriteFile(secretPath, []byte("secret-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretSrc, err := NewFileSecretSource(secretPath)
	if err != nil {
		t.Fatal(err)
	}

	compiled, err := Compile(RelaySpec{
		Name:                "demo",
		UpstreamOrigin:      "https://example.com",
		AllowedMethods:      []string{"GET", "POST"},
		AllowedPathPrefixes: []string{"/v1"},
		AuthType:            AuthTypeBearer,
		Limits: Limits{
			MaxConcurrent:    4,
			MaxQPS:           100,
			MaxRequestBytes:  1024,
			MaxResponseBytes: 4096,
			RequestTimeout:   5 * time.Second,
			IdleTimeout:      2 * time.Second,
		},
	}, secretSrc)
	if err != nil {
		t.Fatal(err)
	}

	resolver := &fakeResolver{addrs: map[string][]netip.Addr{
		"example.com": {netip.MustParseAddr("93.184.216.34")},
	}}
	dialer := &redirectDialer{
		expectedIP: "93.184.216.34",
		targetAddr: upstream.Listener.Addr().String(),
	}
	auditSink := &recordingAuditSink{}
	metrics := &recordingMetrics{}

	mux, err := NewRelayMux([]*CompiledRelay{compiled}, Options{
		Resolver:  resolver,
		Dialer:    dialer,
		TLSConfig: tlsCfg,
		Audit:     auditSink,
		Metrics:   metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(mux)
	defer relaySrv.Close()
	defer func() { _ = mux.Close(context.Background()) }()

	// 1. /healthz works.
	resp, err := http.Get(relaySrv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

	// 2. Allowed request scrubs malicious headers, preserves opaque query, injects secret, strips Set-Cookie/Alt-Svc/Trailer.
	req, _ := http.NewRequest(http.MethodGet, relaySrv.URL+"/relays/demo/v1/ok?secret_q=do_not_log&z=1&a=2", nil)
	req.Header.Add("Authorization", "Bearer forged-1")
	req.Header.Add("Authorization", "Basic forged-2")
	req.Header.Set("Cookie", "client=forged")
	req.Header.Set("Connection", "X-Custom-Hop")
	req.Header.Set("X-Custom-Hop", "strip-me")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	req.Header.Set("Accept-Encoding", "gzip, br")
	req.Header.Set("X-Client-Trace", "keep-me")

	httpClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("allowed call = (%d, %q), want (200, ok)", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Alt-Svc") != "" || resp.Header.Get("Trailer") != "" {
		t.Fatalf("expected Set-Cookie/Alt-Svc/Trailer stripped, got %+v", resp.Header)
	}
	if len(resp.Trailer) != 0 {
		t.Fatalf("expected upstream trailers discarded, got %+v", resp.Trailer)
	}

	seenMu.Lock()
	if len(seenAuth) != 1 || seenAuth[0] != "Bearer secret-v1" {
		t.Fatalf("upstream Authorization = %v, want [Bearer secret-v1]", seenAuth)
	}
	if seenHost != "example.com" {
		t.Fatalf("upstream Host = %q, want example.com", seenHost)
	}
	if seenRawQuery != "secret_q=do_not_log&z=1&a=2" {
		t.Fatalf("upstream RawQuery = %q, want verbatim query", seenRawQuery)
	}
	for _, forbidden := range []string{"Cookie", "X-Custom-Hop", "X-Forwarded-For", "Forwarded", "Accept-Encoding"} {
		if seenHeaders.Get(forbidden) != "" {
			t.Fatalf("header %s leaked to upstream: %q", forbidden, seenHeaders.Get(forbidden))
		}
	}
	if seenHeaders.Get("X-Client-Trace") != "keep-me" {
		t.Fatalf("expected safe client header preserved, got %q", seenHeaders.Get("X-Client-Trace"))
	}
	seenMu.Unlock()

	// 3. Same-origin redirect within allowed prefix is returned (NOT auto-followed) with rewritten local Location.
	hitsBefore := upstreamHits.Load()
	resp, err = httpClient.Get(relaySrv.URL + "/relays/demo/v1/redirect-same")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("same-origin redirect status = %d, want 302", resp.StatusCode)
	}
	if gotLoc := resp.Header.Get("Location"); gotLoc != "/relays/demo/v1/ok?keep=1&order=z" {
		t.Fatalf("rewritten Location = %q, want /relays/demo/v1/ok?keep=1&order=z", gotLoc)
	}
	if upstreamHits.Load() != hitsBefore+1 {
		t.Fatal("relay must not auto-follow upstream redirects")
	}

	// 4. Cross-origin and out-of-prefix redirects fail closed with 502 and zero Location.
	for _, path := range []string{"/relays/demo/v1/redirect-cross", "/relays/demo/v1/redirect-outside"} {
		resp, err = httpClient.Get(relaySrv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("%s status = %d, want 502", path, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Fatalf("%s leaked blocked Location %q", path, loc)
		}
	}

	// 5. Upstream declared Content-Length > MaxResponseBytes rejected upfront with 502.
	resp, err = httpClient.Get(relaySrv.URL + "/relays/demo/v1/too-large-declared")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("oversized declared response status = %d, want 502", resp.StatusCode)
	}

	// 6. Prefix escape (/v10) and unknown relay rejected before dialing upstream.
	hitsBefore = upstreamHits.Load()
	resp, err = httpClient.Get(relaySrv.URL + "/relays/demo/v10/escape")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/v10 escape status = %d, want 403", resp.StatusCode)
	}
	resp, err = httpClient.Get(relaySrv.URL + "/relays/other/v1/ok")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown relay status = %d, want 404", resp.StatusCode)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatal("denied requests must never reach upstream")
	}

	// 7. Oversized request body rejected (declared and chunked).
	reqBig, _ := http.NewRequest(http.MethodPost, relaySrv.URL+"/relays/demo/v1/ok", bytes.NewReader(make([]byte, 2048)))
	resp, err = httpClient.Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status = %d, want 413", resp.StatusCode)
	}

	// 8. DNS rebinding to metadata / private / NAT64 / IPv4-mapped IPv6 fails closed BEFORE dialing!
	for _, badIP := range []string{"169.254.169.254", "10.0.0.1", "127.0.0.1", "64:ff9b::93.184.216.34", "::ffff:169.254.169.254"} {
		dialsBefore := dialer.dials.Load()
		resolver.mu.Lock()
		resolver.addrs["example.com"] = []netip.Addr{netip.MustParseAddr(badIP)}
		resolver.mu.Unlock()

		// Fresh handler so pooled idle conn from earlier test is not reused.
		h2, err := NewHandler(compiled, Options{
			Resolver:  resolver,
			Dialer:    dialer,
			TLSConfig: tlsCfg,
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		r2 := httptest.NewRequest(http.MethodGet, "/v1/ok", nil)
		h2.ServeHTTP(rec, r2)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bad DNS %s status = %d, want 403", badIP, rec.Code)
		}
		if dialer.dials.Load() != dialsBefore {
			t.Fatalf("bad DNS %s dialed TCP before CIDR rejection", badIP)
		}
	}

	// 9. Flush audit queue and confirm zero secret/query leakage.
	if err := mux.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := auditSink.Events()
	if len(events) == 0 {
		t.Fatal("expected sanitized audit events")
	}
	for _, ev := range events {
		raw := fmt.Sprintf("%+v", ev)
		if strings.Contains(raw, "secret-v1") || strings.Contains(raw, "do_not_log") {
			t.Fatalf("audit event leaked secret or query: %s", raw)
		}
	}
	if len(metrics.Events()) == 0 {
		t.Fatal("expected metrics events")
	}
}

func TestRelaySSEStreamingFlushCancelIdleAndMidStreamCeiling(t *testing.T) {
	var upstreamCanceled atomic.Bool

	upstream, tlsCfg := newTestTLSUpstream(t, "example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		switch r.URL.Path {
		case "/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: chunk-1\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-r.Context().Done():
				upstreamCanceled.Store(true)
			case <-time.After(3 * time.Second):
			}
		case "/v1/stall":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: first\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			// Stall longer than IdleTimeout (250ms).
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		case "/v1/overflow":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			chunk := bytes.Repeat([]byte("A"), 256)
			for i := 0; i < 10; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}))

	compiled, err := Compile(RelaySpec{
		Name:                "stream",
		UpstreamOrigin:      "https://example.com",
		AllowedMethods:      []string{"GET"},
		AllowedPathPrefixes: []string{"/v1"},
		AuthType:            AuthTypeHeader,
		AuthHeader:          "X-Api-Key",
		Limits: Limits{
			MaxConcurrent:    4,
			MaxQPS:           100,
			MaxRequestBytes:  1024,
			MaxResponseBytes: 512, // triggers mid-stream abort on /v1/overflow
			RequestTimeout:   3 * time.Second,
			IdleTimeout:      250 * time.Millisecond,
		},
	}, &StaticSecretSource{SourceID: "static:stream", Value: "stream-secret"})
	if err != nil {
		t.Fatal(err)
	}

	resolver := &fakeResolver{addrs: map[string][]netip.Addr{
		"example.com": {netip.MustParseAddr("93.184.216.34")},
	}}
	dialer := &redirectDialer{
		expectedIP: "93.184.216.34",
		targetAddr: upstream.Listener.Addr().String(),
	}
	h, err := NewHandler(compiled, Options{
		Resolver:  resolver,
		Dialer:    dialer,
		TLSConfig: tlsCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(h)
	defer relaySrv.Close()
	defer func() { _ = h.Close(context.Background()) }()

	// 1. SSE first event arrives immediately and client cancel propagates to upstream.
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, relaySrv.URL+"/v1/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("expected X-Accel-Buffering: no for SSE, got %q", resp.Header.Get("X-Accel-Buffering"))
	}
	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
	}()
	select {
	case line := <-lineCh:
		if line != "data: chunk-1" {
			t.Fatalf("first SSE line = %q, want data: chunk-1", line)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for immediate flushed SSE chunk")
	}
	cancel()
	_ = resp.Body.Close()

	deadline := time.Now().Add(1 * time.Second)
	for !upstreamCanceled.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !upstreamCanceled.Load() {
		t.Fatal("client disconnect did not cancel upstream SSE request")
	}

	// 2. Idle timeout aborts stalled SSE stream cleanly instead of hanging.
	respStall, err := http.Get(relaySrv.URL + "/v1/stall")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, readErr := io.ReadAll(respStall.Body)
	_ = respStall.Body.Close()
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("stalled stream took %s (expected ~250ms idle timeout)", time.Since(start))
	}
	if readErr == nil {
		t.Fatal("expected aborted/error read on idle-timed-out SSE stream, not clean EOF")
	}

	// 3. Mid-stream response exceeding MaxResponseBytes aborts HTTP stream (no fake clean EOF).
	// Whether aborted before buffered headers flush (http.Get returns EOF) or
	// after headers flush (io.ReadAll returns unexpected EOF), the client must
	// never observe a clean complete response exceeding MaxResponseBytes.
	respOver, getErr := http.Get(relaySrv.URL + "/v1/overflow")
	if getErr == nil {
		data, overErr := io.ReadAll(respOver.Body)
		_ = respOver.Body.Close()
		if len(data) > 512 {
			t.Fatalf("received %d bytes > MaxResponseBytes 512", len(data))
		}
		if overErr == nil {
			t.Fatal("expected mid-stream ceiling breach to abort connection rather than returning clean EOF")
		}
	}
}

func TestProtocolHardeningRejectsUpgradeExpectConnectAndConflictingHeaders(t *testing.T) {
	compiled, err := Compile(RelaySpec{
		Name:                "hardened",
		UpstreamOrigin:      "https://example.com",
		AllowedMethods:      []string{"GET", "POST"},
		AllowedPathPrefixes: []string{"/v1"},
		AuthType:            AuthTypeBearer,
	}, &StaticSecretSource{SourceID: "static:h", Value: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(compiled, Options{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		buildReq   func() *http.Request
		wantStatus int
	}{
		{
			name: "upgrade_h2c",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/v1/chat", nil)
				r.Header.Set("Upgrade", "h2c")
				return r
			},
			wantStatus: http.StatusUpgradeRequired,
		},
		{
			name: "expect_100_continue",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/v1/chat", strings.NewReader("hi"))
				r.Header.Set("Expect", "100-continue")
				return r
			},
			wantStatus: http.StatusExpectationFailed,
		},
		{
			name: "connect_method",
			buildReq: func() *http.Request {
				return httptest.NewRequest(http.MethodConnect, "/v1/chat", nil)
			},
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name: "conflicting_content_length",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/v1/chat", strings.NewReader("hi"))
				r.Header.Add("Content-Length", "2")
				r.Header.Add("Content-Length", "4")
				return r
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "absolute_form_uri",
			buildReq: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "https://evil.example/v1/chat", nil)
				return r
			},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tc.buildReq())
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s status = %d, want %d (body=%s)", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestParseServerConfigStrictValidation(t *testing.T) {
	dir := t.TempDir()
	secPath := filepath.Join(dir, "k.secret")
	if err := os.WriteFile(secPath, []byte("my-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	validJSON := fmt.Sprintf(`{
		"listen_addr": "127.0.0.1:18090",
		"drain_timeout_seconds": 5,
		"relays": [{
			"name": "github",
			"upstream_origin": "https://api.github.com",
			"allowed_methods": ["GET"],
			"allowed_path_prefixes": ["/repos"],
			"auth_type": "bearer",
			"secret_file": %q
		}]
	}`, secPath)

	cfg, err := ParseServerConfig([]byte(validJSON))
	if err != nil {
		t.Fatalf("ParseServerConfig valid: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:18090" || len(cfg.Relays) != 1 {
		t.Fatalf("unexpected compiled server config: %+v", cfg)
	}

	// Reject unknown fields.
	badUnknown := strings.Replace(validJSON, `"drain_timeout_seconds": 5,`, `"unknown_knob": true,`, 1)
	if _, err := ParseServerConfig([]byte(badUnknown)); err == nil {
		t.Fatal("expected unknown JSON field to fail closed")
	}

	// Reject public/unspecified listen address 0.0.0.0.
	badAddr := strings.Replace(validJSON, `127.0.0.1:18090`, `0.0.0.0:18090`, 1)
	if _, err := ParseServerConfig([]byte(badAddr)); err == nil {
		t.Fatal("expected 0.0.0.0 listen_addr to fail closed")
	}
}

func FuzzValidateRawRequestURI(f *testing.F) {
	seeds := []string{
		"/v1/chat/completions",
		"/v1/../secret",
		"/v1/%2e%2e/secret",
		"/v1/%252e%252e/secret",
		"/v1/%2fadmin",
		"/v1/a\\b",
		"//evil.test/v1",
		"https://evil.test/v1",
		"/v1/ok?a=1&b=2%203",
		"/v1/ok?a=%00",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		target, err := ValidateRawRequestURI(uri, 4096)
		if err != nil {
			return
		}
		if !strings.HasPrefix(target.RawPath, "/") {
			t.Fatalf("accepted path not starting with '/': %q", target.RawPath)
		}
		if strings.Contains(target.RawPath, "//") || strings.ContainsAny(target.RawPath, "\\#?") {
			t.Fatalf("accepted dangerous path: %q", target.RawPath)
		}
		for _, seg := range strings.Split(target.RawPath, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("accepted dot path segment in %q", target.RawPath)
			}
		}
		lower := strings.ToLower(target.RawPath)
		for _, bad := range []string{"%2e", "%2f", "%5c", "%25", "%00", "%0d", "%0a"} {
			if strings.Contains(lower, bad) {
				t.Fatalf("accepted forbidden percent escape %s in %q", bad, target.RawPath)
			}
		}
	})
}

func TestRelaySecretFailureFailsClosed(t *testing.T) {
	dir := t.TempDir()
	secPath := filepath.Join(dir, "k.secret")
	if err := os.WriteFile(secPath, []byte("initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := NewFileSecretSource(secPath)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := Compile(RelaySpec{
		Name:                "rot",
		UpstreamOrigin:      "https://example.com",
		AllowedMethods:      []string{"GET"},
		AllowedPathPrefixes: []string{"/v1"},
		AuthType:            AuthTypeBearer,
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(compiled, Options{})
	if err != nil {
		t.Fatal(err)
	}

	// Remove the secret file after startup -> new requests MUST fail closed with 503.
	if err := os.Remove(secPath); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ping", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing rotated secret status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), secPath) {
		t.Fatalf("error response leaked host secret path: %s", rec.Body.String())
	}
	if !errors.Is(ErrSecretUnavailable, ErrSecretUnavailable) {
		t.Fatal("sentinel check")
	}
}

package s3client

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSigV4OfficialAWSVector verifies our SigV4 signer against the official AWS
// S3 Signature Version 4 GET Object test vector.
func TestSigV4OfficialAWSVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=0-9")
	ts := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	SignRequestV4(req, Credentials{
		AccessKeyID: "AKIAIOSFODNN7EXAMPLE",
		SecretKey:   "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}, "us-east-1", emptySHA256Hex, ts)

	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
	}
	if req.Host != "examplebucket.s3.amazonaws.com" {
		t.Fatalf("req.Host = %q", req.Host)
	}
}

func TestSigV4SessionTokenAndCanonicalEncoding(t *testing.T) {
	if got := CanonicalizeURI("/dir/a b+c%2F~1.txt"); got != "/dir/a%20b%2Bc%252F~1.txt" {
		t.Fatalf("CanonicalizeURI = %q", got)
	}
	if got := CanonicalizeURI(""); got != "/" {
		t.Fatalf("CanonicalizeURI empty = %q", got)
	}
	req, err := http.NewRequest(http.MethodGet, "https://my-bucket.cos.ap-guangzhou.myqcloud.com:9443/snapshots/a.tar?b=2&a=1+2", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	SignRequestV4(req, Credentials{
		AccessKeyID:  "AKID_TEST",
		SecretKey:    "SECRET_TEST",
		SessionToken: "TOKEN_123",
	}, "ap-guangzhou", emptySHA256Hex, ts)

	auth := req.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token") {
		t.Fatalf("expected x-amz-security-token in SignedHeaders, got %q", auth)
	}
	if req.Header.Get("X-Amz-Security-Token") != "TOKEN_123" {
		t.Fatalf("missing X-Amz-Security-Token header")
	}
	if req.Host != "my-bucket.cos.ap-guangzhou.myqcloud.com:9443" {
		t.Fatalf("req.Host = %q", req.Host)
	}
}

func TestConfigValidationMatrix(t *testing.T) {
	base := Config{
		Endpoint:        "https://cos.ap-guangzhou.myqcloud.com",
		Bucket:          "workspace-1250000000",
		Region:          "ap-guangzhou",
		AddressingStyle: AddressingVirtualHosted,
		Credentials: Credentials{
			AccessKeyID: "AKID",
			SecretKey:   "SECRET",
		},
	}
	if _, err := New(base); err != nil {
		t.Fatalf("valid virtual-hosted config rejected: %v", err)
	}

	// Empty addressing defaults to path.
	pathDefault := base
	pathDefault.AddressingStyle = ""
	c, err := New(pathDefault)
	if err != nil {
		t.Fatalf("default path config rejected: %v", err)
	}
	if c.AddressingStyle() != AddressingPath {
		t.Fatalf("AddressingStyle = %q, want path", c.AddressingStyle())
	}

	rejectCases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"unknown style", func(c *Config) { c.AddressingStyle = "auto" }},
		{"http endpoint", func(c *Config) { c.Endpoint = "http://cos.ap-guangzhou.myqcloud.com" }},
		{"userinfo in endpoint", func(c *Config) { c.Endpoint = "https://user@cos.ap-guangzhou.myqcloud.com" }},
		{"query in endpoint", func(c *Config) { c.Endpoint = "https://cos.ap-guangzhou.myqcloud.com?foo=1" }},
		{"fragment in endpoint", func(c *Config) { c.Endpoint = "https://cos.ap-guangzhou.myqcloud.com#frag" }},
		{"ip endpoint in virtual-hosted", func(c *Config) { c.Endpoint = "https://127.0.0.1:9000" }},
		{"endpoint path in virtual-hosted", func(c *Config) { c.Endpoint = "https://s3.example.com/prefix" }},
		{"multi-label bucket in virtual-hosted", func(c *Config) { c.Bucket = "a.b.c" }},
		{"empty dns label bucket in path", func(c *Config) { c.AddressingStyle = AddressingPath; c.Bucket = "a..b" }},
		{"invalid label bucket in path", func(c *Config) { c.AddressingStyle = AddressingPath; c.Bucket = "a.-bucket" }},
		{"ip bucket", func(c *Config) { c.AddressingStyle = AddressingPath; c.Bucket = "192.168.1.1" }},
		{"uppercase bucket", func(c *Config) { c.Bucket = "MyBucket" }},
		{"short bucket", func(c *Config) { c.Bucket = "ab" }},
		{"bad region", func(c *Config) { c.Region = "bad region" }},
		{"traversal prefix", func(c *Config) { c.KeyPrefix = "a/../b" }},
		{"dot segment prefix", func(c *Config) { c.KeyPrefix = "a/./b" }},
		{"mismatched tls server name", func(c *Config) { c.TLSConfig = &tls.Config{ServerName: "evil.example.com"} }},
		{"insecure skip verify", func(c *Config) { c.TLSConfig = &tls.Config{InsecureSkipVerify: true} }},
		{"missing secret", func(c *Config) { c.Credentials.SecretKey = "" }},
		{"newline in token", func(c *Config) { c.Credentials.SessionToken = "tok\r\n" }},
		{"host not in allowlist", func(c *Config) { c.AllowedHosts = []string{"other.example.com"} }},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New() err = %v, want %v", err, ErrInvalidConfig)
			}
		})
	}

	// Path-style with endpoint path prefix and dotted bucket should succeed.
	pathCompat := base
	pathCompat.AddressingStyle = AddressingPath
	pathCompat.Endpoint = "https://127.0.0.1:9000/s3gw"
	pathCompat.Bucket = "legacy.bucket"
	pc, err := New(pathCompat)
	if err != nil {
		t.Fatalf("valid path compat config rejected: %v", err)
	}
	u, err := pc.ObjectURL("snapshots/a.tar")
	if err != nil {
		t.Fatal(err)
	}
	if u.String() != "https://127.0.0.1:9000/s3gw/legacy.bucket/snapshots/a.tar" {
		t.Fatalf("path ObjectURL = %q", u.String())
	}

	// Virtual-hosted URL preserves explicit non-default port.
	vhPort := base
	vhPort.Endpoint = "https://storage.example.com:9443"
	vc, err := New(vhPort)
	if err != nil {
		t.Fatal(err)
	}
	vu, err := vc.ObjectURL("snapshots/abc/data.tar")
	if err != nil {
		t.Fatal(err)
	}
	if vu.Host != "workspace-1250000000.storage.example.com:9443" || vu.Path != "/snapshots/abc/data.tar" {
		t.Fatalf("virtual-hosted ObjectURL = %q", vu.String())
	}
}

type mockS3Object struct {
	data []byte
	etag string
}

type mockS3Server struct {
	mu           sync.Mutex
	objects      map[string]mockS3Object
	seenHosts    []string
	seenSNIs     []string
	seenPaths    []string
	forceRedir   bool
	redirReached bool
	etagSeq      int
}

func startMockTLSServer(t *testing.T, dnsNames []string) (*httptest.Server, *x509.CertPool, *mockS3Server) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "s3-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	x509Cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(x509Cert)

	mock := &mockS3Server{objects: make(map[string]mockS3Object)}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(mock.handle))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool, mock
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
		http.Error(w, "tls 1.3 required", http.StatusUpgradeRequired)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=") {
		http.Error(w, "missing auth", http.StatusForbidden)
		return
	}
	m.mu.Lock()
	m.seenHosts = append(m.seenHosts, r.Host)
	m.seenSNIs = append(m.seenSNIs, r.TLS.ServerName)
	m.seenPaths = append(m.seenPaths, r.URL.Path)
	forceRedir := m.forceRedir
	m.mu.Unlock()

	if forceRedir {
		http.Redirect(w, r, "https://attacker.invalid/stolen", http.StatusFound)
		return
	}

	key := r.Host + r.URL.Path
	m.mu.Lock()
	defer m.mu.Unlock()
	switch r.Method {
	case http.MethodHead:
		obj, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.Header().Set("ETag", obj.etag)
		w.WriteHeader(http.StatusOK)
	case http.MethodPut:
		if inm := r.Header.Get("If-None-Match"); inm == "*" {
			if _, exists := m.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		if im := r.Header.Get("If-Match"); im != "" {
			obj, exists := m.objects[key]
			if !exists || obj.etag != im {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if SHA256Hex(body) != r.Header.Get("X-Amz-Content-Sha256") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.etagSeq++
		etag := `"etag-` + strconv.Itoa(m.etagSeq) + `"`
		m.objects[key] = mockS3Object{data: body, etag: etag}
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		obj, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.Header().Set("ETag", obj.etag)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.data)
	case http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestVirtualHostedTLSSNIConditionalWriteAndRedirectRejection(t *testing.T) {
	srv, pool, mock := startMockTLSServer(t, []string{"*.s3.example.test", "s3.example.test"})
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{
		Endpoint:        "https://s3.example.test:" + port,
		Bucket:          "workspace-1250000000",
		Region:          "ap-guangzhou",
		AddressingStyle: AddressingVirtualHosted,
		KeyPrefix:       "local-workspaces/v1",
		Credentials: Credentials{
			AccessKeyID: "AKID_VH",
			SecretKey:   "SUPER_SECRET_KEY_VH",
		},
		TLSConfig:    &tls.Config{RootCAs: pool},
		AllowedHosts: []string{".s3.example.test"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("New virtual-hosted client: %v", err)
	}

	ctx := context.Background()
	key := client.WithPrefix("ws-1/HEAD")

	// Missing key returns ErrNotFound.
	if _, err := client.HeadObject(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("HeadObject missing = %v, want ErrNotFound", err)
	}

	// Conditional create with If-None-Match: * succeeds once, then conflicts.
	meta1, err := client.PutObject(ctx, key, []byte(`{"commit_id":"c1"}`), PutOptions{
		ContentType: "application/json",
		IfNoneMatch: "*",
	})
	if err != nil || meta1.ETag == "" {
		t.Fatalf("PutObject If-None-Match = (%+v, %v)", meta1, err)
	}
	if _, err := client.PutObject(ctx, key, []byte(`{"commit_id":"c2"}`), PutOptions{
		IfNoneMatch: "*",
	}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("duplicate If-None-Match err = %v, want ErrPreconditionFailed", err)
	}

	// Conditional update with wrong ETag fails, with matching ETag succeeds.
	if _, err := client.PutObject(ctx, key, []byte(`{"commit_id":"c2"}`), PutOptions{
		IfMatch: `"stale-etag"`,
	}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale If-Match err = %v, want ErrPreconditionFailed", err)
	}
	meta2, err := client.PutObject(ctx, key, []byte(`{"commit_id":"c2"}`), PutOptions{
		IfMatch: meta1.ETag,
	})
	if err != nil || meta2.ETag == meta1.ETag {
		t.Fatalf("valid If-Match = (%+v, %v)", meta2, err)
	}

	// Verify streaming GetObjectToWriter digest and Host/SNI consistency.
	var buf bytes.Buffer
	gotMeta, gotSHA, err := client.GetObjectToWriter(ctx, key, &buf, 1024)
	if err != nil {
		t.Fatalf("GetObjectToWriter: %v", err)
	}
	if buf.String() != `{"commit_id":"c2"}` || gotSHA != SHA256Hex([]byte(`{"commit_id":"c2"}`)) || gotMeta.ETag != meta2.ETag {
		t.Fatalf("GetObjectToWriter = (%q, %s, %+v)", buf.String(), gotSHA, gotMeta)
	}

	mock.mu.Lock()
	hosts := append([]string(nil), mock.seenHosts...)
	snis := append([]string(nil), mock.seenSNIs...)
	paths := append([]string(nil), mock.seenPaths...)
	mock.mu.Unlock()
	wantHost := "workspace-1250000000.s3.example.test:" + port
	wantSNI := "workspace-1250000000.s3.example.test"
	for i := range hosts {
		if hosts[i] != wantHost {
			t.Fatalf("req %d Host = %q, want %q", i, hosts[i], wantHost)
		}
		if snis[i] != wantSNI {
			t.Fatalf("req %d SNI = %q, want %q", i, snis[i], wantSNI)
		}
		if paths[i] != "/local-workspaces/v1/ws-1/HEAD" {
			t.Fatalf("req %d Path = %q", i, paths[i])
		}
	}

	// Redirect must fail closed without following or leaking secret/target.
	mock.mu.Lock()
	mock.forceRedir = true
	mock.mu.Unlock()
	if _, _, err := client.GetObjectBounded(ctx, key, 1024); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("redirect err = %v, want ErrUnavailable", err)
	} else if strings.Contains(err.Error(), "SUPER_SECRET_KEY_VH") || strings.Contains(err.Error(), "attacker.invalid") {
		t.Fatalf("redirect error leaked sensitive info: %v", err)
	}
}

func TestStrongETagAndConditionalHeaderValidation(t *testing.T) {
	for _, good := range []string{`"abc123"`, `"etag-42"`, `deadbeef`} {
		if err := ValidateStrongETag(good); err != nil {
			t.Fatalf("ValidateStrongETag(%q) unexpected err: %v", good, err)
		}
	}
	for _, bad := range []string{"", "*", `W/"weak"`, `w/"weak"`, `"a", "b"`, `"unterminated`, `""`} {
		if err := ValidateStrongETag(bad); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("ValidateStrongETag(%q) = %v, want ErrInvalidConfig", bad, err)
		}
	}
	c, err := New(Config{
		Endpoint: "https://s3.example.com",
		Bucket:   "my-bucket",
		Region:   "us-east-1",
		Credentials: Credentials{
			AccessKeyID: "AKID",
			SecretKey:   "SECRET",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Reject simultaneous If-Match and If-None-Match.
	if _, err := c.PutObject(context.Background(), "k", []byte("x"), PutOptions{IfMatch: `"e1"`, IfNoneMatch: "*"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("simultaneous conditional headers err = %v, want ErrInvalidConfig", err)
	}
	// Reject weak ETag in If-Match.
	if _, err := c.PutObject(context.Background(), "k", []byte("x"), PutOptions{IfMatch: `W/"weak"`}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("weak If-Match err = %v, want ErrInvalidConfig", err)
	}
}

package egressrelay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestPrivateCAAndCert(t *testing.T, dnsName string) (caPEM []byte, serverCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Corp Internal Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	cert, err := tls.X509KeyPair(leafCertPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, cert
}

func TestRelayNonStandardPortPinnedPrivateIPAndCustomCA(t *testing.T) {
	dir := t.TempDir()
	secFile := filepath.Join(dir, "gitlab-token")
	if err := os.WriteFile(secFile, []byte("glpat-internal-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM, leafCert := generateTestPrivateCAAndCert(t, "gitlab.corp.internal")
	caFile := filepath.Join(dir, "corp-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Public non-443 port (:8443) compiles cleanly via TransportRelayOrigin.
	pubSrc, err := NewFileSecretSource(secFile)
	if err != nil {
		t.Fatal(err)
	}
	pubRelay, err := Compile(RelaySpec{
		Name:                "registry-8443",
		UpstreamOrigin:      "https://registry.example.com:8443",
		AllowedMethods:      []string{http.MethodGet},
		AllowedPathPrefixes: []string{"/v2/"},
		AuthType:            AuthTypeBearer,
	}, pubSrc)
	if err != nil {
		t.Fatalf("Compile non-443 relay: %v", err)
	}
	if pubRelay.UpstreamPort != 8443 {
		t.Fatalf("want port 8443, got %d", pubRelay.UpstreamPort)
	}

	// 2. Pinned private IP rejections: IMDS, Alibaba IMDS, loopback, public IP, internal hostname without pin.
	for _, bad := range []RelaySpec{
		{Name: "imds", UpstreamOrigin: "https://gitlab.corp.internal", PinnedPrivateIP: "169.254.169.254", AllowInternalHostname: true, AllowedPathPrefixes: []string{"/api/"}, AuthType: AuthTypeBearer},
		{Name: "ali-imds", UpstreamOrigin: "https://gitlab.corp.internal", PinnedPrivateIP: "100.100.100.200", AllowInternalHostname: true, AllowedPathPrefixes: []string{"/api/"}, AuthType: AuthTypeBearer},
		{Name: "loopback", UpstreamOrigin: "https://gitlab.corp.internal", PinnedPrivateIP: "127.0.0.1", AllowInternalHostname: true, AllowedPathPrefixes: []string{"/api/"}, AuthType: AuthTypeBearer},
		{Name: "public-ip", UpstreamOrigin: "https://gitlab.corp.internal", PinnedPrivateIP: "93.184.216.34", AllowInternalHostname: true, AllowedPathPrefixes: []string{"/api/"}, AuthType: AuthTypeBearer},
		{Name: "no-pin", UpstreamOrigin: "https://gitlab.corp.internal", AllowInternalHostname: true, AllowedPathPrefixes: []string{"/api/"}, AuthType: AuthTypeBearer},
	} {
		if _, err := Compile(bad, pubSrc); err == nil {
			t.Fatalf("expected invalid pinned private relay %q to fail Compile", bad.Name)
		}
	}

	// 3. Valid pinned private corporate GitLab over custom CA + non-443 port end-to-end.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer glpat-internal-secret" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "gitlab-ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	srv.StartTLS()
	defer srv.Close()

	_, srvPort, _ := net.SplitHostPort(srv.Listener.Addr().String())
	privRelay, err := Compile(RelaySpec{
		Name:                  "corp-gitlab",
		UpstreamOrigin:        "https://gitlab.corp.internal:" + srvPort,
		PinnedPrivateIP:       "10.42.0.15",
		AllowInternalHostname: true,
		CAFile:                caFile,
		AllowedMethods:        []string{http.MethodGet},
		AllowedPathPrefixes:   []string{"/api/v4/"},
		AuthType:              AuthTypeBearer,
	}, pubSrc)
	if err != nil {
		t.Fatalf("Compile pinned private relay: %v", err)
	}
	if sum := privRelay.Summary(); strings.Contains(sum.UpstreamOrigin, "corp.internal") {
		t.Fatalf("private relay Summary leaked internal hostname: %+v", sum)
	}

	var dialedAddr string
	handler, err := NewHandler(privRelay, Options{
		Dialer: relayDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedAddr = addr
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v4/projects", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "gitlab-ok" {
		t.Fatalf("pinned private relay want 200 gitlab-ok, got %d %q", rec.Code, rec.Body.String())
	}
	if dialedAddr != "10.42.0.15:"+srvPort {
		t.Fatalf("expected relay to dial exact pinned IP 10.42.0.15:%s, got %q", srvPort, dialedAddr)
	}
}

func TestRelayConfigSigV4EndToEndAndMutualExclusion(t *testing.T) {
	dir := t.TempDir()
	credsFile := filepath.Join(dir, "aws-creds.json")
	if err := os.WriteFile(credsFile, []byte(`{"access_key_id":"AKIAEXAMPLE","secret_access_key":"secret-key","session_token":"tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	secFile := filepath.Join(dir, "bearer.txt")
	if err := os.WriteFile(secFile, []byte("tok-123"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Mutually exclusive auth sources must fail.
	if _, err := CompileServerConfig(ServerConfig{
		ListenAddr: "127.0.0.1:18090",
		Relays: []RelayEntryConfig{{
			Name:                "bad-both",
			UpstreamOrigin:      "https://s3.example.com",
			AllowedPathPrefixes: []string{"/bucket/"},
			AuthType:            AuthTypeSigV4,
			SecretFile:          secFile,
			SigV4:               &SigV4EntryConfig{Region: "us-east-1", Service: "s3", CredentialsFile: credsFile},
		}},
	}); err == nil {
		t.Fatal("expected mutually exclusive secret_file + sigv4 to fail")
	}

	caPEM, leafCert := generateTestPrivateCAAndCert(t, "s3.example.com")
	caFile := filepath.Join(dir, "s3-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	var gotAuth, gotAmzDate, gotToken, gotClientForged string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAmzDate = r.Header.Get("X-Amz-Date")
		gotToken = r.Header.Get("X-Amz-Security-Token")
		gotClientForged = r.Header.Get("X-Amz-Forged")
		_, _ = io.WriteString(w, "signed-ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	srv.StartTLS()
	defer srv.Close()

	_, srvPort, _ := net.SplitHostPort(srv.Listener.Addr().String())
	compiled, err := CompileServerConfig(ServerConfig{
		ListenAddr: "127.0.0.1:18090",
		Relays: []RelayEntryConfig{{
			Name:                "s3-artifacts",
			UpstreamOrigin:      "https://s3.example.com:" + srvPort,
			PinnedPrivateIP:     "10.50.0.8",
			CAFile:              caFile,
			AllowedMethods:      []string{http.MethodPut},
			AllowedPathPrefixes: []string{"/artifacts/"},
			AuthType:            AuthTypeSigV4,
			SigV4:               &SigV4EntryConfig{Region: "us-east-1", Service: "s3", CredentialsFile: credsFile},
		}},
	})
	if err != nil {
		t.Fatalf("CompileServerConfig(sigv4): %v", err)
	}
	handler, err := NewHandler(compiled.Relays[0], Options{
		Dialer: relayDialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/artifacts/run-1.tar", strings.NewReader("payload"))
	req.Header.Set("X-Amz-Forged", "evil")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "signed-ok" {
		t.Fatalf("SigV4 relay want 200 signed-ok, got %d %q", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 ") || gotAmzDate == "" || gotToken != "tok" || gotClientForged != "" {
		t.Fatalf("unexpected SigV4 headers: auth=%q date=%q token=%q forged=%q", gotAuth, gotAmzDate, gotToken, gotClientForged)
	}
}

type relayDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f relayDialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

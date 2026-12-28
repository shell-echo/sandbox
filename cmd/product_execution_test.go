package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/secretref"
	"github.com/shell-echo/sandbox/internal/secretref/workloadagent"
	"github.com/shell-echo/sandbox/internal/securityprofile"
	"github.com/shell-echo/sandbox/option"
	"github.com/shell-echo/sandbox/product"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
	productprocess "github.com/shell-echo/sandbox/productapi/process"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

func generateTestClientCertPEM(t *testing.T, uris []string, extUsage []x509.ExtKeyUsage, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsedURIs := make([]*url.URL, 0, len(uris))
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsedURIs = append(parsedURIs, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "product-client"},
		URIs:         parsedURIs,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  extUsage,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestProviderExecutionCertAndSigningKeyVerification(t *testing.T) {
	now := time.Now().UTC()
	const subject = "spiffe://product.example.test/provider-client"

	// Valid client cert passes.
	certPEM, keyPEM := generateTestClientCertPEM(t, []string{subject}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := loadVerifiedProviderClientCert(certPEM, keyPEM, subject, now); err != nil {
		t.Fatalf("valid client cert rejected: %v", err)
	}

	// Rejects missing clientAuth EKU.
	badEKU, badEKUKey := generateTestClientCertPEM(t, []string{subject}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := loadVerifiedProviderClientCert(badEKU, badEKUKey, subject, now); err == nil {
		t.Fatal("expected rejection for missing clientAuth EKU")
	}

	// Rejects multiple URI SANs.
	twoURI, twoURIKey := generateTestClientCertPEM(t, []string{subject, "spiffe://other/id"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := loadVerifiedProviderClientCert(twoURI, twoURIKey, subject, now); err == nil {
		t.Fatal("expected rejection for multiple URI SANs")
	}

	// Rejects mismatched URI SAN.
	if _, err := loadVerifiedProviderClientCert(certPEM, keyPEM, "spiffe://different/client", now); err == nil {
		t.Fatal("expected rejection for mismatched URI SAN")
	}

	// Rejects expired cert.
	expCert, expKey := generateTestClientCertPEM(t, []string{subject}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if _, err := loadVerifiedProviderClientCert(expCert, expKey, subject, now); err == nil {
		t.Fatal("expected rejection for expired client cert")
	}

	// Strict Ed25519 PKCS#8 PEM parsing.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})
	parsed, err := parseStrictEd25519PKCS8PEM(edPEM)
	if err != nil || len(parsed) != ed25519.PrivateKeySize {
		t.Fatalf("valid Ed25519 PEM rejected: %v", err)
	}
	clear(parsed)

	// M3: Reject leading garbage, PEM headers, trailing garbage, multi-block PEM, extra BEGIN lines, junk in body, and non-Ed25519 keys.
	if _, err := parseStrictEd25519PKCS8PEM(append([]byte("leading-garbage\n"), edPEM...)); err == nil {
		t.Fatal("M3: expected rejection for leading garbage before PEM")
	}
	headerPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: edDER})
	if _, err := parseStrictEd25519PKCS8PEM(headerPEM); err == nil {
		t.Fatal("M3: expected rejection for PEM block with headers")
	}
	if _, err := parseStrictEd25519PKCS8PEM(append(append([]byte(nil), edPEM...), []byte("trailing")...)); err == nil {
		t.Fatal("expected rejection for trailing garbage after PEM")
	}
	if _, err := parseStrictEd25519PKCS8PEM(append(append([]byte(nil), edPEM...), edPEM...)); err == nil {
		t.Fatal("M3: expected rejection for multi-block PEM")
	}
	if _, err := parseStrictEd25519PKCS8PEM(append([]byte("-----BEGIN PRIVATE KEY-----\n"), edPEM...)); err == nil {
		t.Fatal("M3: expected rejection for duplicate BEGIN line")
	}
	corruptBody := strings.Replace(string(edPEM), "\n-----END PRIVATE KEY-----", "\n!not-base64!\n-----END PRIVATE KEY-----", 1)
	if _, err := parseStrictEd25519PKCS8PEM([]byte(corruptBody)); err == nil {
		t.Fatal("M3: expected rejection for non-base64 junk line inside PEM body")
	}
	// M3: Empty PEM body (adjacent BEGIN/END) must reject cleanly without slice panic!
	if _, err := parseStrictEd25519PKCS8PEM([]byte("-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n")); err == nil {
		t.Fatal("M3: expected rejection for empty PEM body")
	}
	// M3: Trailing ASN.1/DER bytes inside PKCS#8 payload must be rejected!
	trailingDER := append(append([]byte(nil), edDER...), 0x05, 0x00)
	trailingDERPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: trailingDER})
	if _, err := parseStrictEd25519PKCS8PEM(trailingDERPEM); err == nil {
		t.Fatal("M3: expected rejection for trailing DER bytes inside PKCS#8 PEM")
	}
	// Reject non-Ed25519 PKCS#8 key (ECDSA).
	if _, err := parseStrictEd25519PKCS8PEM(keyPEM); err == nil {
		t.Fatal("expected rejection for non-Ed25519 private key")
	}
}

type dynamicTestMaterialSource struct {
	mu       sync.RWMutex
	entries  map[string][]byte
	revision map[string]string
	failRef  string
}

func (s *dynamicTestMaterialSource) ResolveSecret(_ context.Context, binding secretref.Binding) (secretref.SecretMaterial, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failRef == binding.Reference.String() {
		return secretref.SecretMaterial{}, secretref.ErrUnavailable
	}
	val, ok := s.entries[binding.Reference.String()]
	if !ok {
		return secretref.SecretMaterial{}, secretref.ErrUnavailable
	}
	sum := sha256.Sum256(val)
	rev := s.revision[binding.Reference.String()]
	if rev == "" {
		rev = "rev-1"
	}
	now := time.Now().UTC()
	return secretref.SecretMaterial{
		Binding:  binding,
		Bytes:    append([]byte(nil), val...),
		Digest:   "sha256:" + hex.EncodeToString(sum[:]),
		Revision: rev,
		Window: secretref.RotationWindow{
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
			State:     secretref.KeyActive,
		},
	}, nil
}

func TestProviderExecutionMaterialReadinessFaultDetectionB14(t *testing.T) {
	// Use /tmp short directory with 0700 perms because Unix socket path length is capped at 100 bytes.
	sockDir, err := os.MkdirTemp("", "sbx-b14-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "m.sock")

	bindingsSpec := []struct {
		id      string
		purpose secretref.Purpose
	}{
		{"product-runtime-dsn", secretref.PurposePostgresRuntimeDSN},
		{"product-identity-key-ring", secretref.PurposeIdentityKeyRing},
		{"product-tls-certificate", secretref.PurposeTLSCertificate},
		{"product-tls-private-key", secretref.PurposeTLSPrivateKey},
		{"product-provider-ca", secretref.PurposeCABundle},
		{"product-provider-client-cert", secretref.PurposeProviderClientCert},
		{"product-provider-client-key", secretref.PurposeProviderClientKey},
		{"product-provider-signing-key", secretref.PurposeAdmissionSigning},
	}

	src := &dynamicTestMaterialSource{
		entries:  make(map[string][]byte, len(bindingsSpec)),
		revision: make(map[string]string, len(bindingsSpec)),
	}
	var cfgBindings []config.ProductMaterialBindingConfig
	var decodedBindings []secretref.Binding
	var allowedPurposes []secretref.Purpose
	for _, b := range bindingsSpec {
		ref := "secret://vault/kv/" + b.id
		src.entries[ref] = []byte("material-" + b.id)
		binding := secretref.Binding{
			Schema:    secretref.BindingSchema,
			Kind:      secretref.KindSecret,
			Reference: secretref.Reference(ref),
			Version:   "v1",
			Purpose:   b.purpose,
			TenantID:  secretref.SystemTenant,
			Role:      secretref.RoleProduct,
		}
		decodedBindings = append(decodedBindings, binding)
		allowedPurposes = append(allowedPurposes, b.purpose)
		raw, err := json.Marshal(binding)
		if err != nil {
			t.Fatal(err)
		}
		cfgBindings = append(cfgBindings, config.ProductMaterialBindingConfig{
			ID:       b.id,
			Provider: "role-material-agent",
			Document: string(raw),
		})
	}

	uid := int64(os.Getuid())
	gid := int64(os.Getgid())
	agentSrv, err := workloadagent.Listen(workloadagent.ServerConfig{
		DeploymentName:      "product-b14",
		SocketPath:          sockPath,
		SocketUID:           uint32(uid),
		SocketGID:           uint32(gid),
		ExpectedClientUID:   uint32(uid),
		ExpectedClientGID:   uint32(gid),
		Role:                secretref.RoleProduct,
		AllowedPurposes:     allowedPurposes,
		Bindings:            decodedBindings,
		MaxConnections:      16,
		MaxResolutions:      64,
		MaxOperationSeconds: 2,
		Now:                 time.Now,
	}, src)
	if err != nil {
		t.Fatalf("workloadagent.Listen: %v", err)
	}
	agentCtx, agentCancel := context.WithCancel(context.Background())
	agentDone := make(chan error, 1)
	go func() { agentDone <- agentSrv.Serve(agentCtx) }()
	t.Cleanup(func() {
		agentCancel()
		_ = agentSrv.Close()
		<-agentDone
	})

	// Wait for socket file to appear.
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	matCfg := config.ProductMaterialsConfig{
		Provider: config.ProductMaterialProviderConfig{
			Type:                    config.ProductUnixMaterialProviderV1,
			Alias:                   "role-material-agent",
			SocketPath:              sockPath,
			ExpectedUID:             uid,
			ExpectedGID:             gid,
			OperationTimeoutSeconds: 2,
			CacheSeconds:            1,
		},
		Bindings: cfgBindings,
	}
	registry, err := newProductRuntimeMaterialRegistry(matCfg, config.ProductProductionSchemaV2, securityprofile.Profile{}, true)
	if err != nil {
		t.Fatalf("newProductRuntimeMaterialRegistry(8 bindings): %v", err)
	}
	defer registry.Close()

	productCfg := &config.ProductProcessConfig{
		SchemaVersion: config.ProductProductionSchemaV2,
		Postgres:      config.ProductPostgresConfig{RuntimeDSNBindingID: "product-runtime-dsn"},
		Identity:      config.ProductIdentityConfig{KeyRingBindingID: "product-identity-key-ring"},
		TLS:           config.ProductTLSConfig{CertificateBindingID: "product-tls-certificate", PrivateKeyBindingID: "product-tls-private-key"},
		ProviderExecution: config.ProductProviderExecutionConfig{
			Enabled:             true,
			CABundleBindingID:   "product-provider-ca",
			ClientCertBindingID: "product-provider-client-cert",
			ClientKeyBindingID:  "product-provider-client-key",
			SigningKeyBindingID: "product-provider-signing-key",
		},
	}

	// Capture startup pins on productExecutionAssembly (H7) so monitor checks BOTH availability AND exact startup digest/revision!
	var pinned []pinnedExecutionMaterial
	for _, spec := range []struct {
		id      string
		purpose secretref.Purpose
	}{
		{"product-provider-ca", secretref.PurposeCABundle},
		{"product-provider-client-cert", secretref.PurposeProviderClientCert},
		{"product-provider-client-key", secretref.PurposeProviderClientKey},
		{"product-provider-signing-key", secretref.PurposeAdmissionSigning},
	} {
		mat, mErr := registry.Resolve(context.Background(), spec.id, spec.purpose, secretref.SystemTenant)
		if mErr != nil {
			t.Fatalf("resolve startup pin %s: %v", spec.id, mErr)
		}
		pinned = append(pinned, pinnedExecutionMaterial{
			bindingID: spec.id, purpose: spec.purpose, version: mat.Binding.Version, revision: mat.Revision, digest: mat.Digest,
		})
		mat.Destroy()
	}
	assembly := &productExecutionAssembly{pinnedMaterials: pinned, now: time.Now}

	monitor, err := productprocess.NewDependencyMonitor(func(checkCtx context.Context) error {
		if err := verifyProductMaterialDependencies(checkCtx, registry, productCfg); err != nil {
			return err
		}
		return assembly.VerifyPinnedMaterials(checkCtx, registry)
	}, time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	monCtx, monCancel := context.WithCancel(context.Background())
	monDone := make(chan error, 1)
	go func() { monDone <- monitor.Startup(monCtx) }()
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = monitor.Shutdown(shutCtx)
		cancel()
		monCancel()
		<-monDone
	})

	// Mount monitor behind a REAL productprocess.NewTLSServer HTTP /readyz endpoint (M11/B14)
	// and bind monitor.Ready into a productprovider.Client (H7 signing gate).
	srvCertPEM, srvKeyPEM := generateTestClientCertPEM(t, []string{"https://readyz.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	srvKeyPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srvCAPool := x509.NewCertPool()
	srvCAPool.AppendCertsFromPEM(srvCertPEM)
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	readyPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	srvTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvKeyPair},
	}
	readySrv, err := productprocess.NewTLSServer(option.HTTP{Host: "127.0.0.1", Port: readyPort}, http.NotFoundHandler(), monitor, srvTLS)
	if err != nil {
		t.Fatalf("NewTLSServer: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- readySrv.Startup(srvCtx) }()
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = readySrv.Shutdown(shutCtx)
		cancel()
		srvCancel()
		<-srvDone
	})

	readyHTTPClient := &http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				RootCAs:            srvCAPool,
				InsecureSkipVerify: true, // loopback ephemeral self-signed test cert
			},
		},
	}
	readyzURL := "https://127.0.0.1:" + strconv.Itoa(readyPort) + "/readyz"

	// Wait for initial HTTP GET /readyz == 200.
	initDeadline := time.Now().Add(3 * time.Second)
	ready200 := false
	for time.Now().Before(initDeadline) {
		resp, err := readyHTTPClient.Get(readyzURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready200 = true
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready200 {
		t.Fatal("B14: expected initial HTTP GET /readyz == 200")
	}

	// H7: Bind monitor.Ready into a Provider Client and verify signing stops when material fails!
	var providerHits atomic.Int32
	mockProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		providerHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"SANDBOX_NOT_FOUND","message":"nf","retryable":false,"trace_id":"t1"}`))
	}))
	defer mockProvider.Close()
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	provClient, err := productprovider.New(productprovider.Config{
		Origin:               mockProvider.URL,
		HTTPClient:           mockProvider.Client(),
		ExpectedRevisionID:   productprovider.LockedProviderRevision,
		ExpectedTree:         productprovider.LockedProviderTree,
		ProviderResolutionID: "prod-b14",
		AllowHTTPForTests:    true,
		ReadyCheck:           monitor.Ready,
		Authority: productprovider.Authority{
			Issuer: "https://product.test", Subject: "spiffe://product/client",
			Audience: "urn:shell-echo:sandbox:provider-instance:b14", KeyID: "k1", PrivateKey: edPriv,
		},
		Profiles: []productprovider.Profile{{
			ProductProfileID: "coding-shell-v1", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
			ImageReference: "127.0.0.1:5000/img@" + digest, ImageDigest: digest,
			Architecture: providerv1.ArchitectureAMD64, CPUMillis: 1000, MemoryBytes: 512 << 20, EphemeralBytes: 1 << 30, PIDsLimit: 128,
			BaseRevisionID: "base-v1", BaseRevisionDigest: "sha256:" + strings.Repeat("b", 64), PolicyDigest: "sha256:" + strings.Repeat("c", 64),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = provClient.Close() }()

	// Revoke signing key material -> HTTP GET /readyz MUST flip 200 -> 503 within readiness budget!
	src.mu.Lock()
	src.failRef = "secret://vault/kv/product-provider-signing-key"
	src.mu.Unlock()

	deadline := time.Now().Add(4 * time.Second)
	detected503 := false
	for time.Now().Before(deadline) {
		resp, err := readyHTTPClient.Get(readyzURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				detected503 = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !detected503 {
		t.Fatal("B14: HTTP GET /readyz did not flip to 503 after Provider signing key revocation within budget")
	}

	// H7: Once material is revoked, Provider Client MUST refuse signing/dispatch with ZERO outbound HTTP requests!
	obsWork := product.ProviderObservationWork{
		TenantID: "tenant-1", WorkspaceID: "wrk-1", OperationID: "op-1", AttemptID: "out-1", WorkOrderID: "op-1",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 1, FencingToken: 1,
		RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: "psb-b14", ProviderRevisionID: productprovider.LockedProviderRevision,
	}
	if _, err := provClient.ObserveSandbox(context.Background(), obsWork); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("H7: expected ErrStoreUnavailable on ObserveSandbox after material revocation, got %v", err)
	}
	termWork := product.ReconcileWork{
		TenantID: "tenant-1", OutboxID: "out-b14-term", WorkspaceID: "wrk-1",
		OperationID: "op-b14-term", AttemptID: "out-b14-term", WorkOrderID: "op-1",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 2, FencingToken: 2,
		SandboxID: "psb-b14", RuntimeProfileID: product.PrimaryCodingRuntimeProfile, ProviderRevisionID: productprovider.LockedProviderRevision,
	}
	prepTerm, err := provClient.BuildPreparedTerminateRequest(context.Background(), termWork, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provClient.DispatchPreparedRequest(context.Background(), prepTerm); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("H7: expected ErrStoreUnavailable on DispatchPreparedRequest after material revocation, got %v", err)
	}
	if hits := providerHits.Load(); hits != 0 {
		t.Fatalf("H7: expected 0 outbound HTTP calls while material unhealthy, got %d", hits)
	}

	// H7 Recovery: restoring the IDENTICAL pinned startup material recovers HTTP GET /readyz -> 200!
	src.mu.Lock()
	src.failRef = ""
	src.mu.Unlock()
	recovered200 := false
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); {
		resp, err := readyHTTPClient.Get(readyzURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				recovered200 = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !recovered200 {
		t.Fatal("H7: expected /readyz to recover to 200 when identical startup material returns")
	}

	// H7 Rotation Pinning: rotating signing key to new bytes/revision MUST flip /readyz -> 503 AND block signing until restart!
	src.mu.Lock()
	src.entries["secret://vault/kv/product-provider-signing-key"] = []byte("rotated-signing-key-v2")
	src.revision["secret://vault/kv/product-provider-signing-key"] = "rev-2"
	src.mu.Unlock()
	rotated503 := false
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); {
		resp, err := readyHTTPClient.Get(readyzURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				rotated503 = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !rotated503 {
		t.Fatal("H7: expected /readyz to flip to 503 when static v2 signing key rotates")
	}
	if _, err := provClient.DispatchPreparedRequest(context.Background(), prepTerm); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("H7: expected ErrStoreUnavailable on rotated signing key, got %v", err)
	}
	if hits := providerHits.Load(); hits != 0 {
		t.Fatalf("H7: expected 0 outbound HTTP calls after key rotation, got %d", hits)
	}
}

type h4BudgetStore struct {
	mu              sync.Mutex
	createRemaining time.Duration
	lifecycleRemain time.Duration
	reconcileRemain time.Duration
	createSleep     time.Duration
	done            chan struct{}
	doneOnce        sync.Once
}

func (s *h4BudgetStore) LeasePrimaryCreateWork(ctx context.Context, _ string, _ time.Duration, _ int) ([]product.ReconcileWork, error) {
	if dl, ok := ctx.Deadline(); ok {
		s.mu.Lock()
		s.createRemaining = time.Until(dl)
		s.mu.Unlock()
	}
	time.Sleep(s.createSleep)
	return nil, nil
}
func (s *h4BudgetStore) LeasePrimaryLifecycleWork(ctx context.Context, _ string, _ time.Duration, _ int) ([]product.ReconcileWork, error) {
	if dl, ok := ctx.Deadline(); ok {
		s.mu.Lock()
		s.lifecycleRemain = time.Until(dl)
		s.mu.Unlock()
	}
	return nil, nil
}
func (s *h4BudgetStore) LeasePrimaryObservations(ctx context.Context, _ string, _ time.Duration, _ int) ([]product.ProviderObservationWork, error) {
	if dl, ok := ctx.Deadline(); ok {
		s.mu.Lock()
		s.reconcileRemain = time.Until(dl)
		s.mu.Unlock()
	}
	s.doneOnce.Do(func() { close(s.done) })
	return nil, nil
}
func (s *h4BudgetStore) PreparePrimaryCreateAttempt(context.Context, product.ReconcileWork, product.PreparedDispatch) error {
	return nil
}
func (s *h4BudgetStore) PreparePrimaryTerminateAttempt(context.Context, product.ReconcileWork, product.PreparedDispatch, int64) error {
	return nil
}
func (s *h4BudgetStore) RecordPreparedDispatchEvidence(context.Context, product.ReconcileWork, product.ProviderOperationEvidence, bool, string) error {
	return nil
}
func (s *h4BudgetStore) RecordPreparedTerminateGenerationConflict(context.Context, product.ReconcileWork, product.PrimaryTerminateConflictDecision, string) error {
	return nil
}
func (s *h4BudgetStore) FailUnpreparedPrimaryCreate(context.Context, product.ReconcileWork, string, string) error {
	return nil
}
func (s *h4BudgetStore) CompleteUnpreparedPrimaryTermination(context.Context, product.ReconcileWork, int64, time.Time, string) error {
	return nil
}
func (s *h4BudgetStore) EscalateUnpreparedPrimaryTerminate(context.Context, product.ReconcileWork, string, string) error {
	return nil
}
func (s *h4BudgetStore) RetryPrimaryWork(context.Context, product.ReconcileWork, string, time.Duration, int, string) error {
	return nil
}
func (s *h4BudgetStore) RecordPrimaryObservation(context.Context, product.ProviderObservationWork, product.PrimaryObservationDecision, string) error {
	return nil
}
func (s *h4BudgetStore) RetryPrimaryObservation(context.Context, product.ProviderObservationWork, time.Duration) error {
	return nil
}

type h4NoopProvider struct{}

func (h4NoopProvider) AuthorizePrimaryLifecycle(context.Context) error { return nil }
func (h4NoopProvider) BuildPreparedCreateRequest(context.Context, product.ReconcileWork) (product.PreparedDispatch, error) {
	return product.PreparedDispatch{}, nil
}
func (h4NoopProvider) BuildPreparedTerminateRequest(context.Context, product.ReconcileWork, int64) (product.PreparedDispatch, error) {
	return product.PreparedDispatch{}, nil
}
func (h4NoopProvider) DispatchPreparedRequest(context.Context, product.PreparedDispatch) (product.ProviderOperationEvidence, error) {
	return product.ProviderOperationEvidence{}, nil
}
func (h4NoopProvider) ObserveOperation(context.Context, product.ProviderObservationWork) (product.ProviderOperationEvidence, error) {
	return product.ProviderOperationEvidence{}, nil
}
func (h4NoopProvider) ObserveSandbox(context.Context, product.ProviderObservationWork) (product.PrimarySandboxStatus, error) {
	return product.PrimarySandboxStatus{}, nil
}

func TestProviderExecutionWorkerIndependentLeaseBudgetsH4(t *testing.T) {
	const tickBudget = 200 * time.Millisecond
	store := &h4BudgetStore{createSleep: 120 * time.Millisecond, done: make(chan struct{})}
	ids := product.CryptoIDGenerator{}
	cd, err := product.NewPrimaryCreateDispatcher(store, h4NoopProvider{}, ids, "w-create", time.Second, 10*time.Millisecond, 3, 1, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ld, err := product.NewPrimaryLifecycleDispatcher(store, h4NoopProvider{}, ids, "w-life", time.Second, 10*time.Millisecond, 3, 1, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := product.NewPrimaryReconciler(store, h4NoopProvider{}, ids, "w-rec", time.Second, 10*time.Millisecond, 1, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	workers := newProductExecutionWorkerServer(cd, ld, rc, 5*time.Second, tickBudget)
	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- workers.Startup(ctx) }()
	select {
	case <-store.done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker tick did not finish")
	}
	cancel()
	<-srvDone

	store.mu.Lock()
	defer store.mu.Unlock()
	// Because Create slept 120ms out of 200ms, a shared tick context would leave <=80ms for Lifecycle & Reconciler.
	// With H4 fixed, each step receives its own fresh 200ms budget (>=150ms remaining on entry)!
	if store.lifecycleRemain < 150*time.Millisecond || store.reconcileRemain < 150*time.Millisecond {
		t.Fatalf("H4: Lifecycle/Reconciler did not receive independent fresh lease budgets: create=%v lifecycle=%v reconcile=%v",
			store.createRemaining, store.lifecycleRemain, store.reconcileRemain)
	}
}

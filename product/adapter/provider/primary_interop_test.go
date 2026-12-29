package productprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/option"
	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/provider"
	"github.com/shell-echo/sandbox/provider/admission"
	"github.com/shell-echo/sandbox/provider/lifecycle"
	lifecycleapp "github.com/shell-echo/sandbox/provider/lifecycle/application"
	"github.com/shell-echo/sandbox/provider/lifecycle/coordinator"
	lifecyclefake "github.com/shell-echo/sandbox/provider/lifecycle/driver/fake"
	lifecyclerepo "github.com/shell-echo/sandbox/provider/lifecycle/repository"
	lifecyclemem "github.com/shell-echo/sandbox/provider/lifecycle/repository/memory"
	provideroperation "github.com/shell-echo/sandbox/provider/operation"
	"github.com/shell-echo/sandbox/providerapi"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

type mutableClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *mutableClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *mutableClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type testInteropGuard struct {
	mu     sync.Mutex
	jtis   map[[32]byte]struct{}
	fences map[string]int64
}

func newTestInteropGuard() *testInteropGuard {
	return &testInteropGuard{jtis: make(map[[32]byte]struct{}), fences: make(map[string]int64)}
}

func (g *testInteropGuard) Reserve(_ context.Context, req admission.MutationGuardRequest) (admission.MutationGuardDecision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, seen := g.jtis[req.JTIFingerprint]; seen {
		return admission.MutationGuardReplayed, nil
	}
	if prev := g.fences[req.SandboxID]; req.FencingToken < prev {
		return admission.MutationGuardStaleFencing, nil
	}
	g.jtis[req.JTIFingerprint] = struct{}{}
	if req.FencingToken > g.fences[req.SandboxID] {
		g.fences[req.SandboxID] = req.FencingToken
	}
	return admission.MutationGuardAccepted, nil
}

type barrierDriver struct {
	inner     *lifecyclefake.Driver
	onSuspend func(ctx context.Context, id string) error
	onCreate  func(ctx context.Context, sb lifecycle.Sandbox) error
}

func (d *barrierDriver) Create(ctx context.Context, sb lifecycle.Sandbox) error {
	if d.onCreate != nil {
		if err := d.onCreate(ctx, sb); err != nil {
			return err
		}
	}
	return d.inner.Create(ctx, sb)
}

func (d *barrierDriver) Inspect(ctx context.Context, id string) (coordinator.RuntimeObservation, error) {
	return d.inner.Inspect(ctx, id)
}

func (d *barrierDriver) Suspend(ctx context.Context, id string) error {
	if d.onSuspend != nil {
		if err := d.onSuspend(ctx, id); err != nil {
			return err
		}
	}
	return d.inner.Suspend(ctx, id)
}

func (d *barrierDriver) Resume(ctx context.Context, id string) error { return d.inner.Resume(ctx, id) }
func (d *barrierDriver) Remove(ctx context.Context, id string) error { return d.inner.Remove(ctx, id) }

type realProviderHarness struct {
	origin       string
	client       *Client
	lifecycleApp *lifecycleapp.Application
	driver       *barrierDriver
	clock        *mutableClock
	shutdown     func()
}

func startRealProviderHarness(t *testing.T, initialNow time.Time, drv *barrierDriver) *realProviderHarness {
	return startRealProviderHarnessWithOptions(t, initialNow, drv, nil, nil)
}

func startRealProviderHarnessWithPin(t *testing.T, initialNow time.Time, drv *barrierDriver, codingPin *providerapi.CodingCreateSpecPin) *realProviderHarness {
	return startRealProviderHarnessWithOptions(t, initialNow, drv, codingPin, nil)
}

func startRealProviderHarnessWithOptions(t *testing.T, initialNow time.Time, drv *barrierDriver, codingPin *providerapi.CodingCreateSpecPin, customRepo lifecyclerepo.Repository) *realProviderHarness {
	t.Helper()
	clock := &mutableClock{now: initialNow}
	if drv == nil {
		drv = &barrierDriver{inner: lifecyclefake.New()}
	}

	const (
		issuer     = "https://product.example.test"
		subjectURI = "spiffe://product.example.test/provider-client"
		audience   = "urn:shell-echo:sandbox:provider-instance:interop-test"
		keyID      = "product-interop-key-1"
		serverName = "provider.example.test"
	)

	// Generate ephemeral TLS 1.3 CA, server cert, and client cert with exact URI SAN.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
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
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uriParsed, err := url.Parse(subjectURI)
	if err != nil {
		t.Fatal(err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "product-client"},
		URIs:         []*url.URL{uriParsed},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCert := tls.Certificate{Certificate: [][]byte{cliDER, caDER}, PrivateKey: cliKey}

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	keys, err := admission.NewStaticTrustedKeySource([]admission.StaticTrustedKey{
		{ID: admission.KeyID(keyID), Algorithm: admission.AlgorithmEdDSA, PublicKey: pubKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := admission.NewAdmissionAuthority(issuer, LockedProviderRevision, audience)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := admission.NewProtectedOperationGate(keys, auth, clock, newTestInteropGuard())
	if err != nil {
		t.Fatal(err)
	}

	var repo lifecyclerepo.Repository = customRepo
	if repo == nil {
		repo = lifecyclemem.NewRepository()
	}
	app, err := lifecycleapp.New(repo, drv, clock)
	if err != nil {
		t.Fatal(err)
	}
	opReader, err := provideroperation.NewLifecycleReader(app)
	if err != nil {
		t.Fatal(err)
	}

	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements(
		LockedProviderRevision,
		provider.Limits{
			MaxCPUMillis:             4000,
			MaxMemoryBytes:           4 << 30,
			MaxEphemeralStorageBytes: 8 << 30,
			MaxLeaseSeconds:          86400,
			MaxExecSeconds:           300,
		},
		[]provider.Capability{
			{ID: "sandbox.exec", Versions: []string{"1.0.0"}, Profiles: []string{"exec-v1"}},
			{ID: "sandbox.terminal", Versions: []string{"1.0.0"}, Profiles: []string{"terminal-v1"}},
			{ID: "sandbox.lifecycle-control", Versions: []string{"1.0.0"}, Profiles: []string{"lifecycle-control-v1"}},
			{ID: "sandbox.terminal-control", Versions: []string{"1.0.0"}, Profiles: []string{"terminal-control-v1"}},
		},
		[]provider.RuntimeProfile{{
			ID:                   product.PrimaryCodingRuntimeProfile,
			IsolationClass:       "container",
			RuntimeClassName:     "runc",
			Architecture:         []string{"amd64", "arm64"},
			CapabilityProfileIDs: []string{"exec-v1", "terminal-v1", "lifecycle-control-v1", "terminal-control-v1"},
		}},
		[]provider.SnapshotRestoreProfile{{
			ProfileID:    "workspace-snapshot-v1",
			Level:        provider.SnapshotLevelWorkspace,
			SuiteID:      provider.CompatibilitySuiteSandboxProvider,
			SuiteVersion: "1.0.0",
			SuiteDigest:  provider.SHA256Digest("sha256:" + strings.Repeat("d", 64)),
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	capSource, err := provider.NewStaticCapabilitySource(snapshot)
	if err != nil {
		t.Fatal(err)
	}

	// Pick free loopback port.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	srvTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{srvCert},
		ClientCAs:        caPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		VerifyConnection: func(tls.ConnectionState) error { return nil },
	}
	srv, err := providerapi.NewServer(context.Background(), providerapi.TransportOptions{
		Address:                    option.HTTP{Host: "127.0.0.1", Port: port},
		TLSConfig:                  srvTLS,
		AllowedClientURIIdentities: []string{subjectURI},
		Protected: &providerapi.ProtectedTransportOptions{
			Gate:                gate,
			Application:         app,
			OperationReader:     opReader,
			Now:                 clock.Now,
			CodingCreateSpecPin: codingPin,
		},
	}, capSource)
	if err != nil {
		t.Fatal(err)
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Startup(srvCtx)
	}()

	origin := "https://127.0.0.1:" + strconv.Itoa(port)
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				ServerName:   serverName,
				Certificates: []tls.Certificate{cliCert},
			},
		},
	}

	// Wait for listener readiness via /v1/capabilities.
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := httpClient.Get(origin + "/v1/capabilities")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("provider server did not become ready at %s", origin)
		}
		time.Sleep(20 * time.Millisecond)
	}

	digest := "sha256:" + strings.Repeat("a", 64)
	client, err := New(Config{
		Origin:               origin,
		HTTPClient:           httpClient,
		ExpectedRevisionID:   LockedProviderRevision,
		ExpectedTree:         LockedProviderTree,
		ProviderResolutionID: "prod-coding-1",
		RequestTimeout:       5 * time.Second,
		Clock:                clock,
		Authority: Authority{
			Issuer:     issuer,
			Subject:    subjectURI,
			Audience:   audience,
			KeyID:      keyID,
			PrivateKey: privKey,
		},
		Profiles: []Profile{{
			ProductProfileID:   "coding-shell-v1",
			RuntimeProfileID:   product.PrimaryCodingRuntimeProfile,
			ImageReference:     "127.0.0.1:5000/sandbox-coding-shell@" + digest,
			ImageDigest:        digest,
			Architecture:       providerv1.ArchitectureAMD64,
			CPUMillis:          1000,
			MemoryBytes:        512 << 20,
			EphemeralBytes:     1 << 30,
			PIDsLimit:          128,
			BaseRevisionID:     "base-v1",
			BaseRevisionDigest: "sha256:" + strings.Repeat("b", 64),
			PolicyDigest:       "sha256:" + strings.Repeat("c", 64),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	shutdown := func() {
		_ = client.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		srvCancel()
		<-srvDone
		_ = app.Close()
	}
	t.Cleanup(shutdown)

	return &realProviderHarness{
		origin:       origin,
		client:       client,
		lifecycleApp: app,
		driver:       drv,
		clock:        clock,
		shutdown:     shutdown,
	}
}

func TestPrimaryClientRealProviderInterop(t *testing.T) {
	// Fractional-second clock proves C2 (second truncation satisfies notBefore >= policyDecisionAt).
	now := time.Date(2026, 12, 28, 12, 0, 0, 789_123_456, time.UTC)
	h := startRealProviderHarness(t, now, nil)
	ctx := context.Background()

	if !h.client.PrimaryCodingCapabilityReady(ctx) {
		t.Fatal("expected PrimaryCodingCapabilityReady == true")
	}
	if err := h.client.AuthorizePrimaryLifecycle(ctx); err != nil {
		t.Fatalf("AuthorizePrimaryLifecycle failed: %v", err)
	}

	slot := product.SlotSpec{
		SlotKey:      product.PrimarySlotKey,
		Kind:         "code",
		ProfileID:    "coding-shell-v1",
		DesiredState: "ready",
		RequiredCapabilities: []product.CapabilityRequirement{
			{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"},
		},
	}
	if err := h.client.AuthorizePrimarySlotWithLifetime(ctx, slot, 3600*time.Second); err != nil {
		t.Fatalf("AuthorizePrimarySlotWithLifetime failed: %v", err)
	}
	if err := h.client.AuthorizePrimarySlotWithLifetime(ctx, slot, 100000*time.Second); !errors.Is(err, product.ErrCapabilityUnsupported) {
		t.Fatalf("expected lifetime > MaxLeaseSeconds rejection, got %v", err)
	}

	createWork := product.ReconcileWork{
		TenantID:        "tenant-interop-1",
		OutboxID:        "out-create-1",
		WorkspaceID:     "wrk-interop-1",
		OperationID:     "op-create-1",
		AttemptID:       "out-create-1",
		SlotKey:         product.PrimarySlotKey,
		SlotGeneration:  1,
		WorkspaceExpiry: now.Add(time.Hour),
		Slot:            slot,
	}

	preparedCreate, err := h.client.BuildPreparedCreateRequest(ctx, createWork)
	if err != nil {
		t.Fatalf("BuildPreparedCreateRequest: %v", err)
	}
	if preparedCreate.RequestContractID != "urn:shell-echo:sandbox:request:create:v1" ||
		preparedCreate.RuntimeProfileID != product.PrimaryCodingRuntimeProfile {
		t.Fatalf("unexpected prepared create: %+v", preparedCreate)
	}

	ev, err := h.client.DispatchPreparedRequest(ctx, preparedCreate)
	if err != nil {
		t.Fatalf("DispatchPreparedRequest(create): %v (ev=%+v)", err, ev)
	}
	if ev.RuntimeProfileID != product.PrimaryCodingRuntimeProfile || ev.SandboxID != preparedCreate.SandboxID {
		t.Fatalf("unexpected create evidence: %+v", ev)
	}

	// Wait for real Provider lifecycle coordinator to finish Create.
	obsCreate := product.ProviderObservationWork{
		TenantID:           createWork.TenantID,
		WorkspaceID:        createWork.WorkspaceID,
		OperationID:        createWork.OperationID,
		AttemptID:          createWork.AttemptID,
		WorkOrderID:        createWork.OperationID,
		SlotKey:            product.PrimarySlotKey,
		SlotGeneration:     1,
		FencingToken:       1,
		ProviderAction:     "create",
		RuntimeProfileID:   product.PrimaryCodingRuntimeProfile,
		SandboxID:          preparedCreate.SandboxID,
		ProviderRevisionID: LockedProviderRevision,
	}
	var opState string
	for i := 0; i < 50; i++ {
		o, err := h.client.ObserveOperation(ctx, obsCreate)
		if err != nil {
			t.Fatalf("ObserveOperation(create): %v", err)
		}
		opState = o.State
		if opState == "succeeded" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if opState != "succeeded" {
		t.Fatalf("create operation never succeeded: state=%q", opState)
	}

	sb, err := h.client.ObserveSandbox(ctx, obsCreate)
	if err != nil {
		t.Fatalf("ObserveSandbox(after create): %v", err)
	}
	if sb.ObservedState != "ready" || sb.Generation != 1 || sb.WorkOrderID != createWork.OperationID {
		t.Fatalf("unexpected sandbox status: %+v", sb)
	}

	// Now terminate using original create WorkOrderID and bumped FencingToken=2.
	termWork := product.ReconcileWork{
		TenantID:           createWork.TenantID,
		OutboxID:           "out-term-1",
		WorkspaceID:        createWork.WorkspaceID,
		OperationID:        "op-term-1",
		AttemptID:          "out-term-1",
		WorkOrderID:        createWork.OperationID, // C5: original create_operation_id
		SlotKey:            product.PrimarySlotKey,
		SlotGeneration:     2,
		PreviousGeneration: 1,
		FencingToken:       2,
		Action:             "terminate",
		ProviderRevisionID: LockedProviderRevision,
		RuntimeProfileID:   product.PrimaryCodingRuntimeProfile,
		SandboxID:          preparedCreate.SandboxID,
		ProviderGeneration: sb.Generation,
		Slot:               slot,
	}
	preparedTerm, err := h.client.BuildPreparedTerminateRequest(ctx, termWork, sb.Generation)
	if err != nil {
		t.Fatalf("BuildPreparedTerminateRequest: %v", err)
	}
	termEv, err := h.client.DispatchPreparedRequest(ctx, preparedTerm)
	if err != nil {
		t.Fatalf("DispatchPreparedRequest(terminate): %v (ev=%+v)", err, termEv)
	}

	obsTerm := product.ProviderObservationWork{
		TenantID:           termWork.TenantID,
		WorkspaceID:        termWork.WorkspaceID,
		OperationID:        termWork.OperationID,
		AttemptID:          termWork.AttemptID,
		WorkOrderID:        termWork.WorkOrderID,
		SlotKey:            product.PrimarySlotKey,
		SlotGeneration:     2,
		FencingToken:       2,
		ProviderAction:     "terminate",
		RuntimeProfileID:   product.PrimaryCodingRuntimeProfile,
		SandboxID:          preparedCreate.SandboxID,
		ProviderRevisionID: LockedProviderRevision,
	}
	opState = ""
	for i := 0; i < 50; i++ {
		o, err := h.client.ObserveOperation(ctx, obsTerm)
		if err != nil {
			t.Fatalf("ObserveOperation(terminate): %v", err)
		}
		opState = o.State
		if opState == "succeeded" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if opState != "succeeded" {
		t.Fatalf("terminate operation never succeeded: state=%q", opState)
	}

	sbAfter, err := h.client.ObserveSandbox(ctx, obsTerm)
	if err != nil {
		t.Fatalf("ObserveSandbox(after terminate): %v", err)
	}
	if sbAfter.ObservedState != "terminated" {
		t.Fatalf("expected terminated, got %+v", sbAfter)
	}

	// Unknown operation/sandbox -> ErrProviderNotFound.
	missing := obsTerm
	missing.OperationID = "op-does-not-exist"
	if _, err := h.client.ObserveOperation(ctx, missing); !errors.Is(err, product.ErrProviderNotFound) {
		t.Fatalf("expected ErrProviderNotFound for missing op, got %v", err)
	}
	missing.SandboxID = "psb-does-not-exist"
	if _, err := h.client.ObserveSandbox(ctx, missing); !errors.Is(err, product.ErrProviderNotFound) {
		t.Fatalf("expected ErrProviderNotFound for missing sandbox, got %v", err)
	}
}

func TestPrimaryClientClosedMutationErrorClassificationMatrix(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 500_000_000, time.UTC)
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct {
		name    string
		action  string
		status  int
		body    string
		wantErr error
	}
	cases := []testCase{
		{"429 rate limited retryable", "create", 429, `{"code":"SANDBOX_RATE_LIMITED","message":"rate","retryable":true,"trace_id":"t1"}`, product.ErrStoreUnavailable},
		{"503 provider unavailable retryable", "create", 503, `{"code":"SANDBOX_PROVIDER_UNAVAILABLE","message":"down","retryable":true,"trace_id":"t1"}`, product.ErrStoreUnavailable},
		{"429 non-retryable mismatched tuple -> unknown", "create", 429, `{"code":"SANDBOX_RATE_LIMITED","message":"rate","retryable":false,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"503 invalid request mismatched tuple -> unknown", "create", 503, `{"code":"SANDBOX_INVALID_REQUEST","message":"bad","retryable":true,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"400 provider unavailable mismatched tuple -> unknown", "create", 400, `{"code":"SANDBOX_PROVIDER_UNAVAILABLE","message":"bad","retryable":true,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"409 generation conflict terminate", "terminate", 409, `{"code":"SANDBOX_GENERATION_CONFLICT","message":"gen","retryable":false,"trace_id":"t1"}`, product.ErrProviderGenerationConflict},
		{"409 generation conflict create -> unknown", "create", 409, `{"code":"SANDBOX_GENERATION_CONFLICT","message":"gen","retryable":false,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"409 stale fencing token", "terminate", 409, `{"code":"SANDBOX_STALE_FENCING_TOKEN","message":"fence","retryable":false,"trace_id":"t1"}`, product.ErrProviderFencingConflict},
		{"409 idempotency conflict -> unknown", "create", 409, `{"code":"SANDBOX_IDEMPOTENCY_CONFLICT","message":"idem","retryable":false,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"409 sandbox conflict -> unknown", "create", 409, `{"code":"SANDBOX_CONFLICT","message":"conflict","retryable":false,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"400 invalid request rejected", "create", 400, `{"code":"SANDBOX_INVALID_REQUEST","message":"bad","retryable":false,"trace_id":"t1"}`, product.ErrDispatchRejected},
		{"401 unauthenticated rejected", "create", 401, `{"code":"SANDBOX_UNAUTHENTICATED","message":"auth","retryable":false,"trace_id":"t1"}`, product.ErrDispatchRejected},
		{"403 forbidden rejected", "terminate", 403, `{"code":"SANDBOX_FORBIDDEN","message":"forbid","retryable":false,"trace_id":"t1"}`, product.ErrDispatchRejected},
		{"422 lifecycle unsupported rejected", "terminate", 422, `{"code":"SANDBOX_LIFECYCLE_UNSUPPORTED","message":"lc","retryable":false,"trace_id":"t1"}`, product.ErrDispatchRejected},
		{"422 capability unsupported rejected", "create", 422, `{"code":"SANDBOX_CAPABILITY_UNSUPPORTED","message":"cap","retryable":false,"trace_id":"t1"}`, product.ErrDispatchRejected},
		{"500 provider error -> unknown", "create", 500, `{"code":"SANDBOX_PROVIDER_ERROR","message":"err","retryable":false,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"502 non-JSON -> unknown", "create", 502, `<html>bad gateway</html>`, product.ErrDispatchOutcomeUnknown},
		{"404 not found on mutation -> unknown", "terminate", 404, `{"code":"SANDBOX_NOT_FOUND","message":"nf","retryable":false,"trace_id":"t1"}`, product.ErrDispatchOutcomeUnknown},
		{"302 redirect -> unknown", "create", 302, ``, product.ErrDispatchOutcomeUnknown},
	}

	var curStatus int
	var curBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/capabilities":
			writeJSON(t, w, providerv1.Capabilities{
				ProviderRevisionID: LockedProviderRevision,
				APIVersion:         providerv1.APIVersionV1,
				Limits: providerv1.ProviderLimits{
					MaxCPUMillis: 4000, MaxMemoryBytes: 4 << 30, MaxEphemeralStorageBytes: 8 << 30, MaxLeaseSeconds: 86400, MaxExecSeconds: 300,
				},
				Capabilities: []providerv1.Capability{
					{ID: providerv1.CapabilityExec, Versions: []string{"1.0.0"}, Profiles: []string{"exec-v1"}},
					{ID: providerv1.CapabilityLifecycleControl, Versions: []string{"1.0.0"}, Profiles: []string{"lifecycle-control-v1"}},
				},
				RuntimeProfiles: []providerv1.RuntimeProfile{{
					ID:                   product.PrimaryCodingRuntimeProfile,
					IsolationClass:       providerv1.IsolationContainer,
					Architecture:         []providerv1.Architecture{providerv1.ArchitectureAMD64},
					CapabilityProfileIDs: []string{"exec-v1", "lifecycle-control-v1"},
				}},
			})
		case "/v1/sandboxes/psb-bad-enum":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sandbox_id":"psb-bad-enum","tenant_id":"tenant-1","work_order_id":"op-1","workspace_id":"wrk-1","provider_revision_id":"` + LockedProviderRevision + `","desired_state":"ready","observed_state":"mystery_state","generation":1,"observed_generation":1,"runtime_profile":"sandbox-coding-shell-v1","lease_expires_at":"2026-12-28T13:00:00Z","created_at":"2026-12-28T12:00:00Z","updated_at":"2026-12-28T12:00:00Z","sandbox_slot_key":"primary-code"}`))
		default:
			if curStatus == 302 {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(curStatus)
			_, _ = w.Write([]byte(curBody))
		}
	}))
	defer srv.Close()

	digest := "sha256:" + strings.Repeat("a", 64)
	client, err := New(Config{
		Origin:               srv.URL,
		HTTPClient:           srv.Client(),
		ExpectedRevisionID:   LockedProviderRevision,
		ExpectedTree:         LockedProviderTree,
		ProviderResolutionID: "prod-1",
		AllowHTTPForTests:    true,
		Clock:                fixedClock{now},
		Authority: Authority{
			Issuer: "https://product.test", Subject: "spiffe://product/client",
			Audience: "urn:shell-echo:sandbox:provider-instance:test", KeyID: "k1", PrivateKey: privKey,
		},
		Profiles: []Profile{{
			ProductProfileID: "coding-shell-v1", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
			ImageReference: "127.0.0.1:5000/img@" + digest, ImageDigest: digest,
			Architecture: providerv1.ArchitectureAMD64, CPUMillis: 1000, MemoryBytes: 512 << 20, EphemeralBytes: 1 << 30, PIDsLimit: 128,
			BaseRevisionID: "base-v1", BaseRevisionDigest: "sha256:" + strings.Repeat("b", 64), PolicyDigest: "sha256:" + strings.Repeat("c", 64),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	work := testWork(now)
	prepCreate, err := client.BuildPreparedCreateRequest(context.Background(), work)
	if err != nil {
		t.Fatal(err)
	}
	termWork := work
	termWork.Action = "terminate"
	termWork.WorkOrderID = "op-1"
	termWork.OperationID = "op-term-1"
	termWork.AttemptID = "out-term-1"
	termWork.FencingToken = 2
	termWork.SlotGeneration = 2
	termWork.SandboxID = prepCreate.SandboxID
	termWork.RuntimeProfileID = product.PrimaryCodingRuntimeProfile
	prepTerm, err := client.BuildPreparedTerminateRequest(context.Background(), termWork, 1)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			curStatus, curBody = tc.status, tc.body
			prep := prepCreate
			if tc.action == "terminate" {
				prep = prepTerm
			}
			_, err := client.DispatchPreparedRequest(context.Background(), prep)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}

	// Unrecognized ObservedState enum triggers strict UnmarshalJSON failure -> ErrStoreUnavailable.
	_, err = client.ObserveSandbox(context.Background(), product.ProviderObservationWork{
		TenantID: "tenant-1", WorkspaceID: "wrk-1", OperationID: "op-1", AttemptID: "out-1", WorkOrderID: "op-1",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 1, FencingToken: 1,
		RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: "psb-bad-enum", ProviderRevisionID: LockedProviderRevision,
	})
	if !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable on unrecognized ObservedState enum, got %v", err)
	}

	// Revision mismatch on HTTP 200 discovery -> ErrCapabilityUnsupported (R2-L2).
	revSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, providerv1.Capabilities{ProviderRevisionID: "0000000000000000000000000000000000000000", APIVersion: providerv1.APIVersionV1})
	}))
	defer revSrv.Close()
	revClient := newTestClient(t, revSrv, privKey, now)
	if err := revClient.AuthorizePrimarySlot(context.Background(), work.Slot); !errors.Is(err, product.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported on revision mismatch, got %v", err)
	}
}

type barrierProviderClient struct {
	*Client
	beforeDispatch func(prepared product.PreparedDispatch)
}

func (b *barrierProviderClient) DispatchPreparedRequest(ctx context.Context, prepared product.PreparedDispatch) (product.ProviderOperationEvidence, error) {
	if b.beforeDispatch != nil {
		b.beforeDispatch(prepared)
	}
	return b.Client.DispatchPreparedRequest(ctx, prepared)
}

type memoryPrimaryDispatchStore struct {
	mu                     sync.Mutex
	lifecycleWork          []product.ReconcileWork
	syncedProviderGen      int64
	lastLeasedProviderGen  int64
	preparedTerminateCalls int
	completedUnprepared    bool
	conflictDecisions      []product.PrimaryTerminateConflictDecision
	dispatchedEvidence     []product.ProviderOperationEvidence
}

func (m *memoryPrimaryDispatchStore) LeasePrimaryCreateWork(context.Context, string, time.Duration, int) ([]product.ReconcileWork, error) {
	return nil, nil
}
func (m *memoryPrimaryDispatchStore) LeasePrimaryLifecycleWork(context.Context, string, time.Duration, int) ([]product.ReconcileWork, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]product.ReconcileWork(nil), m.lifecycleWork...)
	for i := range out {
		if m.syncedProviderGen > 0 {
			out[i].ProviderGeneration = m.syncedProviderGen
		}
		m.lastLeasedProviderGen = out[i].ProviderGeneration
	}
	m.lifecycleWork = nil
	return out, nil
}
func (m *memoryPrimaryDispatchStore) PreparePrimaryCreateAttempt(context.Context, product.ReconcileWork, product.PreparedDispatch) error {
	return nil
}
func (m *memoryPrimaryDispatchStore) PreparePrimaryTerminateAttempt(_ context.Context, _ product.ReconcileWork, _ product.PreparedDispatch, _ int64) error {
	m.mu.Lock()
	m.preparedTerminateCalls++
	m.mu.Unlock()
	return nil
}
func (m *memoryPrimaryDispatchStore) RecordPreparedDispatchEvidence(_ context.Context, _ product.ReconcileWork, ev product.ProviderOperationEvidence, _ bool, _ string) error {
	m.mu.Lock()
	m.dispatchedEvidence = append(m.dispatchedEvidence, ev)
	m.mu.Unlock()
	return nil
}
func (m *memoryPrimaryDispatchStore) RecordPreparedTerminateGenerationConflict(_ context.Context, _ product.ReconcileWork, d product.PrimaryTerminateConflictDecision, _ string) error {
	m.mu.Lock()
	m.conflictDecisions = append(m.conflictDecisions, d)
	if d.SyncProviderGeneration > 0 {
		m.syncedProviderGen = d.SyncProviderGeneration
	}
	m.mu.Unlock()
	return nil
}
func (m *memoryPrimaryDispatchStore) FailUnpreparedPrimaryCreate(context.Context, product.ReconcileWork, string, string) error {
	return nil
}
func (m *memoryPrimaryDispatchStore) CompleteUnpreparedPrimaryTermination(context.Context, product.ReconcileWork, int64, time.Time, string) error {
	m.mu.Lock()
	m.completedUnprepared = true
	m.mu.Unlock()
	return nil
}
func (m *memoryPrimaryDispatchStore) EscalateUnpreparedPrimaryTerminate(context.Context, product.ReconcileWork, string, string) error {
	return nil
}
func (m *memoryPrimaryDispatchStore) RetryPrimaryWork(context.Context, product.ReconcileWork, string, time.Duration, int, string) error {
	return nil
}

type seqIDs struct{ n atomic.Int64 }

func (s *seqIDs) NewID(prefix string) (string, error) {
	return prefix + "-" + strconv.FormatInt(s.n.Add(1), 10), nil
}

func TestPrimaryClientRealProviderGenerationConflictLiveAndLeaseExpiry(t *testing.T) {
	t.Run("B9_generation_conflict_still_live_ObservedReady_and_persisted_sync_readback", func(t *testing.T) {
		now := time.Date(2026, 12, 28, 12, 0, 0, 250_000_000, time.UTC)
		h := startRealProviderHarness(t, now, nil)
		ctx := context.Background()

		// Create sandbox (Generation=1, ObservedState=ready).
		createWork := product.ReconcileWork{
			TenantID: "tenant-b9", OutboxID: "out-b9-create", WorkspaceID: "wrk-b9",
			OperationID: "op-b9-create", AttemptID: "out-b9-create",
			SlotKey: product.PrimarySlotKey, SlotGeneration: 1, WorkspaceExpiry: now.Add(time.Hour),
			Slot: product.SlotSpec{
				SlotKey: product.PrimarySlotKey, Kind: "code", ProfileID: "coding-shell-v1", DesiredState: "ready",
				RequiredCapabilities: []product.CapabilityRequirement{{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"}},
			},
		}
		prepCreate, err := h.client.BuildPreparedCreateRequest(ctx, createWork)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.client.DispatchPreparedRequest(ctx, prepCreate); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			sb, err := h.lifecycleApp.GetSandbox(ctx, prepCreate.SandboxID)
			if err == nil && sb.ObservedState == lifecycle.ObservedReady {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		store := &memoryPrimaryDispatchStore{
			syncedProviderGen: 1,
			lifecycleWork: []product.ReconcileWork{{
				TenantID: createWork.TenantID, OutboxID: "out-b9-term-1", WorkspaceID: createWork.WorkspaceID,
				OperationID: "op-b9-term-1", AttemptID: "out-b9-term-1", WorkOrderID: createWork.OperationID,
				SlotKey: product.PrimarySlotKey, SlotGeneration: 2, PreviousGeneration: 1, FencingToken: 2,
				Action: "terminate", ProviderRevisionID: LockedProviderRevision,
				RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: prepCreate.SandboxID,
				Slot: createWork.Slot,
			}},
		}
		var once sync.Once
		wrapped := &barrierProviderClient{
			Client: h.client,
			beforeDispatch: func(_ product.PreparedDispatch) {
				once.Do(func() {
					// Real coordinator suspend (gen 1->2) + resume (gen 2->3) returns ObservedState literally to ObservedReady!
					if _, err := h.lifecycleApp.AcceptDesiredState(ctx, prepCreate.SandboxID, lifecycle.DesiredStateRequest{
						MutationRequest: lifecycle.MutationRequest{
							OperationID: "op-b9-suspend", AttemptID: "att-b9-suspend", FencingToken: 2,
							IdempotencyKey: "idem-b9-suspend", RequestDigest: "sha256:" + strings.Repeat("f", 64),
							Deadline: now.Add(5 * time.Minute), ExpectedGeneration: 1,
						},
						DesiredState: lifecycle.DesiredSuspended,
					}); err != nil {
						t.Errorf("AcceptDesiredState(suspended) failed: %v", err)
						return
					}
					for i := 0; i < 50; i++ {
						sb, err := h.lifecycleApp.GetSandbox(ctx, prepCreate.SandboxID)
						if err == nil && sb.ObservedState == lifecycle.ObservedSuspended {
							break
						}
						time.Sleep(10 * time.Millisecond)
					}
					if _, err := h.lifecycleApp.AcceptDesiredState(ctx, prepCreate.SandboxID, lifecycle.DesiredStateRequest{
						MutationRequest: lifecycle.MutationRequest{
							OperationID: "op-b9-resume", AttemptID: "att-b9-resume", FencingToken: 3,
							IdempotencyKey: "idem-b9-resume", RequestDigest: "sha256:" + strings.Repeat("e", 64),
							Deadline: now.Add(5 * time.Minute), ExpectedGeneration: 2,
						},
						DesiredState: lifecycle.DesiredReady,
					}); err != nil {
						t.Errorf("AcceptDesiredState(ready) failed: %v", err)
						return
					}
					for i := 0; i < 50; i++ {
						sb, err := h.lifecycleApp.GetSandbox(ctx, prepCreate.SandboxID)
						if err == nil && sb.ObservedState == lifecycle.ObservedReady && sb.Generation == 3 {
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
					sb, _ := h.lifecycleApp.GetSandbox(ctx, prepCreate.SandboxID)
					t.Errorf("expected Generation=3 ObservedState=ready, got %+v", sb)
				})
			},
		}
		disp, err := product.NewPrimaryLifecycleDispatcher(store, wrapped, &seqIDs{}, "lc-worker", 10*time.Second, 50*time.Millisecond, 3, 1, h.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := disp.DispatchOnce(ctx); err != nil {
			t.Fatalf("DispatchOnce(B9): %v", err)
		}
		if len(store.conflictDecisions) != 1 ||
			store.conflictDecisions[0].Outcome != product.TerminateConflictSyncAndRetry ||
			store.conflictDecisions[0].SyncProviderGeneration != 3 ||
			store.syncedProviderGen != 3 {
			t.Fatalf("expected SyncAndRetry(gen=3) persisted in store, got decisions=%+v synced=%d", store.conflictDecisions, store.syncedProviderGen)
		}

		// Fresh Terminate reads persisted syncedProviderGen (3) from store.LeasePrimaryLifecycleWork (ProviderGeneration intentionally 0 here).
		var preparedExpectedGen int64
		store.lifecycleWork = []product.ReconcileWork{{
			TenantID: createWork.TenantID, OutboxID: "out-b9-term-2", WorkspaceID: createWork.WorkspaceID,
			OperationID: "op-b9-term-2", AttemptID: "out-b9-term-2", WorkOrderID: createWork.OperationID,
			SlotKey: product.PrimarySlotKey, SlotGeneration: 3, PreviousGeneration: 1, FencingToken: 4,
			Action: "terminate", ProviderRevisionID: LockedProviderRevision,
			RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: prepCreate.SandboxID,
			Slot: createWork.Slot,
		}}
		wrapped.beforeDispatch = func(p product.PreparedDispatch) { preparedExpectedGen = p.ExpectedGeneration }
		if _, err := disp.DispatchOnce(ctx); err != nil {
			t.Fatalf("fresh Terminate after B9 sync failed: %v", err)
		}
		if len(store.dispatchedEvidence) != 1 || preparedExpectedGen != 3 || store.lastLeasedProviderGen != 3 {
			t.Fatalf("expected fresh terminate reading persisted synced gen=3, got evidence=%+v expectedGen=%d lastLeasedGen=%d",
				store.dispatchedEvidence, preparedExpectedGen, store.lastLeasedProviderGen)
		}
		obsWork := product.ProviderObservationWork{
			TenantID: createWork.TenantID, WorkspaceID: createWork.WorkspaceID,
			OperationID: "op-b9-term-2", AttemptID: "out-b9-term-2", WorkOrderID: createWork.OperationID,
			SlotKey: product.PrimarySlotKey, SlotGeneration: 3, FencingToken: 4,
			ProviderAction: "terminate", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
			SandboxID: prepCreate.SandboxID, ProviderRevisionID: LockedProviderRevision,
		}
		converged := false
		for i := 0; i < 50; i++ {
			st, err := h.client.ObserveSandbox(ctx, obsWork)
			if err == nil && st.ObservedState == "terminated" {
				converged = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !converged {
			t.Fatal("B9: fresh Terminate after generation sync did not converge ObserveSandbox to terminated")
		}
	})

	t.Run("B10_autonomous_lease_expiry_race_and_unprepared_already_terminated", func(t *testing.T) {
		now := time.Date(2026, 12, 28, 12, 0, 0, 250_000_000, time.UTC)
		h := startRealProviderHarness(t, now, nil)
		ctx := context.Background()

		// Create sandbox with 70s lease so advancing 80s triggers autonomous lease expiry while
		// the prepared Terminate request (deadline now+120s) remains valid for the race.
		createWork2 := product.ReconcileWork{
			TenantID: "tenant-b10", OutboxID: "out-b10-create-2", WorkspaceID: "wrk-b10-2",
			OperationID: "op-b10-create-2", AttemptID: "out-b10-create-2",
			SlotKey: product.PrimarySlotKey, SlotGeneration: 1, WorkspaceExpiry: now.Add(70 * time.Second),
			Slot: product.SlotSpec{
				SlotKey: product.PrimarySlotKey, Kind: "code", ProfileID: "coding-shell-v1", DesiredState: "ready",
				RequiredCapabilities: []product.CapabilityRequirement{{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"}},
			},
		}
		prepCreate2, err := h.client.BuildPreparedCreateRequest(ctx, createWork2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.client.DispatchPreparedRequest(ctx, prepCreate2); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			sb, err := h.lifecycleApp.GetSandbox(ctx, prepCreate2.SandboxID)
			if err == nil && sb.ObservedState == lifecycle.ObservedReady {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		store := &memoryPrimaryDispatchStore{
			lifecycleWork: []product.ReconcileWork{{
				TenantID: createWork2.TenantID, OutboxID: "out-b10-term-2", WorkspaceID: createWork2.WorkspaceID,
				OperationID: "op-b10-term-2", AttemptID: "out-b10-term-2", WorkOrderID: createWork2.OperationID,
				SlotKey: product.PrimarySlotKey, SlotGeneration: 2, PreviousGeneration: 1, FencingToken: 2,
				Action: "terminate", ProviderRevisionID: LockedProviderRevision,
				RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: prepCreate2.SandboxID,
				ProviderGeneration: 1, Slot: createWork2.Slot,
			}},
		}
		wrapped := &barrierProviderClient{
			Client: h.client,
			beforeDispatch: func(_ product.PreparedDispatch) {
				h.clock.Advance(80 * time.Second)
				if _, err := h.lifecycleApp.ProcessExpiredLeases(ctx); err != nil {
					t.Errorf("ProcessExpiredLeases failed: %v", err)
				}
			},
		}
		disp, err := product.NewPrimaryLifecycleDispatcher(store, wrapped, &seqIDs{}, "lc-worker", 10*time.Second, 50*time.Millisecond, 3, 1, h.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := disp.DispatchOnce(ctx); err != nil {
			t.Fatalf("DispatchOnce(B10): %v", err)
		}
		if len(store.conflictDecisions) != 1 ||
			store.conflictDecisions[0].Outcome != product.TerminateConflictObservedTerminated {
			t.Fatalf("expected TerminateConflictObservedTerminated, got %+v", store.conflictDecisions)
		}

		// Sub-case 2 (R4-H2): Unprepared Terminate hitting ObserveSandbox == terminated directly -> ZERO fake attempt prepared!
		unprepStore := &memoryPrimaryDispatchStore{
			lifecycleWork: []product.ReconcileWork{{
				TenantID: createWork2.TenantID, OutboxID: "out-b10-unprep", WorkspaceID: createWork2.WorkspaceID,
				OperationID: "op-b10-unprep", AttemptID: "out-b10-unprep", WorkOrderID: createWork2.OperationID,
				SlotKey: product.PrimarySlotKey, SlotGeneration: 3, PreviousGeneration: 1, FencingToken: 3,
				Action: "terminate", ProviderRevisionID: LockedProviderRevision,
				RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: prepCreate2.SandboxID,
				ProviderGeneration: 1, Slot: createWork2.Slot,
			}},
		}
		disp2, err := product.NewPrimaryLifecycleDispatcher(unprepStore, h.client, &seqIDs{}, "lc-worker", 10*time.Second, 50*time.Millisecond, 3, 1, h.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := disp2.DispatchOnce(ctx); err != nil {
			t.Fatalf("DispatchOnce(unprepared terminated): %v", err)
		}
		if !unprepStore.completedUnprepared || unprepStore.preparedTerminateCalls != 0 {
			t.Fatalf("expected CompleteUnpreparedPrimaryTermination with 0 prepared attempts, got completed=%v prepared=%d",
				unprepStore.completedUnprepared, unprepStore.preparedTerminateCalls)
		}
	})
}

func TestPrimaryClientRealProviderCodingCreateSpecPinDrift(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 250_000_000, time.UTC)
	digest := "sha256:" + strings.Repeat("a", 64)
	pin := &providerapi.CodingCreateSpecPin{
		ImageReference: "127.0.0.1:5000/sandbox-coding-shell@" + digest,
		Architecture:   "amd64",
		NanoCPUs:       1000 * 1_000_000,
		MemoryBytes:    512 << 20,
		PIDsLimit:      128,
	}
	h := startRealProviderHarnessWithPin(t, now, nil, pin)
	ctx := context.Background()

	makeWork := func(suffix string) product.ReconcileWork {
		return product.ReconcileWork{
			TenantID: "tenant-h3", OutboxID: "out-h3-" + suffix, WorkspaceID: "wrk-h3-" + suffix,
			OperationID: "op-h3-" + suffix, AttemptID: "out-h3-" + suffix,
			SlotKey: product.PrimarySlotKey, SlotGeneration: 1, WorkspaceExpiry: now.Add(time.Hour),
			Slot: product.SlotSpec{
				SlotKey: product.PrimarySlotKey, Kind: "code", ProfileID: "coding-shell-v1", DesiredState: "ready",
				RequiredCapabilities: []product.CapabilityRequirement{{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"}},
			},
		}
	}

	// Matching spec passes 202.
	prepOK, err := h.client.BuildPreparedCreateRequest(ctx, makeWork("ok"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.DispatchPreparedRequest(ctx, prepOK); err != nil {
		t.Fatalf("matching coding create spec rejected: %v", err)
	}

	// Drift on any of image digest, CPU, memory, or PIDs must fail closed with 422 SANDBOX_CAPABILITY_UNSUPPORTED (ErrDispatchRejected).
	driftCases := []struct {
		name   string
		mutate func(*Profile)
	}{
		{"image_digest_drift", func(p *Profile) {
			alt := "sha256:" + strings.Repeat("9", 64)
			p.ImageDigest = alt
			p.ImageReference = "127.0.0.1:5000/sandbox-coding-shell@" + alt
		}},
		{"architecture_drift", func(p *Profile) { p.Architecture = providerv1.ArchitectureARM64 }},
		{"cpu_millis_drift", func(p *Profile) { p.CPUMillis = 2000 }},
		{"memory_bytes_drift", func(p *Profile) { p.MemoryBytes = 1024 << 20 }},
		{"pids_limit_drift", func(p *Profile) { p.PIDsLimit = 256 }},
	}
	for _, tc := range driftCases {
		t.Run(tc.name, func(t *testing.T) {
			orig := h.client.profiles["coding-shell-v1"]
			drifted := orig
			tc.mutate(&drifted)
			h.client.profiles["coding-shell-v1"] = drifted
			defer func() { h.client.profiles["coding-shell-v1"] = orig }()

			prep, err := h.client.BuildPreparedCreateRequest(ctx, makeWork(tc.name))
			if err != nil {
				t.Fatalf("BuildPreparedCreateRequest(%s): %v", tc.name, err)
			}
			ev, err := h.client.DispatchPreparedRequest(ctx, prep)
			if !errors.Is(err, product.ErrDispatchRejected) || ev.ErrorCode != "sandbox-capability-unsupported" {
				t.Fatalf("H3(%s): expected ErrDispatchRejected(sandbox-capability-unsupported), got ev=%+v err=%v", tc.name, ev, err)
			}
		})
	}
}

func TestPrimaryClientRealProviderCodingRestrictedNetworkInterop(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 250_000_000, time.UTC)
	digest := "sha256:" + strings.Repeat("a", 64)
	pin := &providerapi.CodingCreateSpecPin{
		ImageReference:         "127.0.0.1:5000/sandbox-coding-shell@" + digest,
		Architecture:           "amd64",
		NanoCPUs:               1000 * 1_000_000,
		MemoryBytes:            512 << 20,
		PIDsLimit:              128,
		AllowedNetworkPolicies: []string{"coding-approved-web"},
	}
	h := startRealProviderHarnessWithPin(t, now, nil, pin)
	ctx := context.Background()

	makeWork := func(suffix string) product.ReconcileWork {
		return product.ReconcileWork{
			TenantID: "tenant-net", OutboxID: "out-net-" + suffix, WorkspaceID: "wrk-net-" + suffix,
			OperationID: "op-net-" + suffix, AttemptID: "out-net-" + suffix,
			SlotKey: product.PrimarySlotKey, SlotGeneration: 1, WorkspaceExpiry: now.Add(time.Hour),
			Slot: product.SlotSpec{
				SlotKey: product.PrimarySlotKey, Kind: "code", ProfileID: "coding-shell-v1", DesiredState: "ready",
				RequiredCapabilities: []product.CapabilityRequirement{{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"}},
			},
		}
	}

	// Configured opted-in network_policy_reference dispatches restricted coding create and succeeds.
	orig := h.client.profiles["coding-shell-v1"]
	withNet := orig
	withNet.NetworkPolicyReference = "coding-approved-web"
	h.client.profiles["coding-shell-v1"] = withNet

	prepAllowed, err := h.client.BuildPreparedCreateRequest(ctx, makeWork("allowed"))
	if err != nil {
		t.Fatalf("BuildPreparedCreateRequest(allowed): %v", err)
	}
	if _, err := h.client.DispatchPreparedRequest(ctx, prepAllowed); err != nil {
		t.Fatalf("DispatchPreparedRequest(allowed): %v", err)
	}

	// Unlisted network policy fails closed at Provider admission.
	unlisted := orig
	unlisted.NetworkPolicyReference = "coding-unlisted-web"
	h.client.profiles["coding-shell-v1"] = unlisted
	prepUnlisted, err := h.client.BuildPreparedCreateRequest(ctx, makeWork("unlisted"))
	if err != nil {
		t.Fatalf("BuildPreparedCreateRequest(unlisted): %v", err)
	}
	if _, err := h.client.DispatchPreparedRequest(ctx, prepUnlisted); !errors.Is(err, product.ErrDispatchRejected) {
		t.Fatalf("expected ErrDispatchRejected for unlisted policy, got %v", err)
	}

	// Default harness without AllowedNetworkPolicies rejects restricted coding fail-closed.
	defaultPin := &providerapi.CodingCreateSpecPin{
		ImageReference: "127.0.0.1:5000/sandbox-coding-shell@" + digest,
		Architecture:   "amd64",
		NanoCPUs:       1000 * 1_000_000,
		MemoryBytes:    512 << 20,
		PIDsLimit:      128,
	}
	hDefault := startRealProviderHarnessWithPin(t, now, nil, defaultPin)
	hDefault.client.profiles["coding-shell-v1"] = withNet
	prepDefault, err := hDefault.client.BuildPreparedCreateRequest(ctx, makeWork("default-deny"))
	if err != nil {
		t.Fatalf("BuildPreparedCreateRequest(default-deny): %v", err)
	}
	if _, err := hDefault.client.DispatchPreparedRequest(ctx, prepDefault); !errors.Is(err, product.ErrDispatchRejected) {
		t.Fatalf("expected ErrDispatchRejected when provider has no opted-in policies, got %v", err)
	}
}

func TestPrimaryClientStrictSchemaDTODecodingAndDiscoveryVersion(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	makeClient := func(origin string, httpClient *http.Client) (*Client, error) {
		return New(Config{
			Origin:               origin,
			HTTPClient:           httpClient,
			ExpectedRevisionID:   LockedProviderRevision,
			ExpectedTree:         LockedProviderTree,
			ProviderResolutionID: "prod-strict",
			AllowHTTPForTests:    true,
			Clock:                fixedClock{now},
			Authority: Authority{
				Issuer: "https://product.test", Subject: "spiffe://product/client",
				Audience: "urn:shell-echo:sandbox:provider-instance:strict", KeyID: "k1", PrivateKey: privKey,
			},
			Profiles: []Profile{{
				ProductProfileID: "coding-shell-v1", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
				ImageReference: "127.0.0.1:5000/img@" + digest, ImageDigest: digest,
				Architecture: providerv1.ArchitectureAMD64, CPUMillis: 1000, MemoryBytes: 512 << 20, EphemeralBytes: 1 << 30, PIDsLimit: 128,
				BaseRevisionID: "base-v1", BaseRevisionDigest: "sha256:" + strings.Repeat("b", 64), PolicyDigest: "sha256:" + strings.Repeat("c", 64),
			}},
		})
	}

	// M8: Origin without explicit host:port must be rejected.
	if _, err := makeClient("https://provider.example.test", http.DefaultClient); !errors.Is(err, product.ErrInvalid) {
		t.Fatalf("M8: expected ErrInvalid for origin without port, got %v", err)
	}

	var statusCode int
	var respBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	client, err := makeClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	// M5: Discovery with api_version="v2" must return ErrCapabilityUnsupported (not ErrStoreUnavailable).
	statusCode = http.StatusOK
	respBody = `{"api_version":"v2","provider_revision_id":"` + LockedProviderRevision + `"}`
	if err := client.AuthorizePrimaryLifecycle(context.Background()); !errors.Is(err, product.ErrCapabilityUnsupported) {
		t.Fatalf("M5: expected ErrCapabilityUnsupported for api_version=v2, got %v", err)
	}

	// Build a valid prepared Terminate request to test strict error & operation decoding.
	termWork := product.ReconcileWork{
		TenantID: "tenant-1", OutboxID: "out-strict-1", WorkspaceID: "wrk-1",
		OperationID: "op-strict-1", AttemptID: "out-strict-1", WorkOrderID: "op-create-1",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 2, FencingToken: 2,
		SandboxID: "psb-strict-1", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
		ProviderRevisionID: LockedProviderRevision,
	}
	prepTerm, err := client.BuildPreparedTerminateRequest(context.Background(), termWork, 1)
	if err != nil {
		t.Fatal(err)
	}

	// H2 + M4: Every incomplete, duplicate-key, or wrong-case StandardError / Operation falls back to ErrDispatchOutcomeUnknown!
	strictCases := []struct {
		name   string
		status int
		body   string
	}{
		{"409_conflict_missing_retryable", 409, `{"code":"SANDBOX_GENERATION_CONFLICT","message":"stale","trace_id":"t1"}`},
		{"400_invalid_missing_retryable", 400, `{"code":"SANDBOX_INVALID_REQUEST","message":"bad","trace_id":"t1"}`},
		{"503_unavailable_missing_trace_id", 503, `{"code":"SANDBOX_PROVIDER_UNAVAILABLE","message":"down","retryable":true}`},
		{"400_duplicate_retryable_key", 400, `{"code":"SANDBOX_INVALID_REQUEST","message":"bad","retryable":true,"retryable":false,"trace_id":"t1"}`},
		{"400_wrong_case_Retryable", 400, `{"code":"SANDBOX_INVALID_REQUEST","message":"bad","Retryable":false,"trace_id":"t1"}`},
		{"202_operation_missing_status", 202, `{"operation_id":"op-strict-1","attempt_id":"out-strict-1","fencing_token":2,"sandbox_id":"psb-strict-1","type":"terminate","observed_at":"2026-12-28T12:00:00Z"}`},
	}
	for _, tc := range strictCases {
		t.Run(tc.name, func(t *testing.T) {
			statusCode = tc.status
			respBody = tc.body
			_, err := client.DispatchPreparedRequest(context.Background(), prepTerm)
			if !errors.Is(err, product.ErrDispatchOutcomeUnknown) {
				t.Fatalf("%s: expected ErrDispatchOutcomeUnknown, got %v", tc.name, err)
			}
		})
	}

	// H2 + M4 on ObserveSandbox: incomplete 404 or incomplete 200 Status must return ErrStoreUnavailable.
	obsWork := product.ProviderObservationWork{
		TenantID: "tenant-1", WorkspaceID: "wrk-1", OperationID: "op-strict-1", AttemptID: "out-strict-1",
		WorkOrderID: "op-create-1", SlotKey: product.PrimarySlotKey, SlotGeneration: 2, FencingToken: 2,
		RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: "psb-strict-1", ProviderRevisionID: LockedProviderRevision,
	}
	statusCode = http.StatusNotFound
	respBody = `{"code":"SANDBOX_NOT_FOUND"}`
	if _, err := client.ObserveSandbox(context.Background(), obsWork); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("incomplete 404 must return ErrStoreUnavailable, got %v", err)
	}
	statusCode = http.StatusOK
	respBody = `{"sandbox_id":"psb-strict-1","tenant_id":"tenant-1","work_order_id":"op-create-1","workspace_id":"wrk-1","provider_revision_id":"` + LockedProviderRevision + `","observed_state":"terminated","generation":2,"runtime_profile":"sandbox-coding-shell-v1","updated_at":"2026-12-28T12:00:00Z"}`
	if _, err := client.ObserveSandbox(context.Background(), obsWork); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("incomplete 200 Status missing required fields must return ErrStoreUnavailable, got %v", err)
	}

	// N2: JSON Schema mathematical integers (1.0, 2e0) must be accepted; fractional (1.5) & quoted ("2") rejected!
	statusCode = http.StatusAccepted
	respBody = `{"operation_id":"op-strict-1","attempt_id":"out-strict-1","fencing_token":2.0,"sandbox_id":"psb-strict-1","type":"terminate","status":"accepted","observed_at":"2026-12-28T12:00:00Z"}`
	if _, err := client.DispatchPreparedRequest(context.Background(), prepTerm); err != nil {
		t.Fatalf("N2: mathematical integer fencing_token=2.0 must be accepted, got %v", err)
	}
	respBody = `{"operation_id":"op-strict-1","attempt_id":"out-strict-1","fencing_token":2.5,"sandbox_id":"psb-strict-1","type":"terminate","status":"accepted","observed_at":"2026-12-28T12:00:00Z"}`
	if _, err := client.DispatchPreparedRequest(context.Background(), prepTerm); !errors.Is(err, product.ErrDispatchOutcomeUnknown) {
		t.Fatalf("N2: fractional fencing_token=2.5 must be rejected, got %v", err)
	}
	statusCode = http.StatusOK
	respBody = `{"sandbox_id":"psb-strict-1","tenant_id":"tenant-1","work_order_id":"op-create-1","workspace_id":"wrk-1","provider_revision_id":"` + LockedProviderRevision + `","desired_state":"terminated","observed_state":"terminated","generation":2e0,"observed_generation":1.0,"runtime_profile":"sandbox-coding-shell-v1","lease_expires_at":"2026-12-28T13:00:00Z","created_at":"2026-12-28T12:00:00Z","updated_at":"2026-12-28T12:00:00Z","sandbox_slot_key":"primary-code"}`
	st, err := client.ObserveSandbox(context.Background(), obsWork)
	if err != nil || st.Generation != 2 || st.ObservedGeneration != 1 {
		t.Fatalf("N2: mathematical integer Status fields (2e0, 1.0) must be accepted, got st=%+v err=%v", st, err)
	}
	respBody = `{"sandbox_id":"psb-strict-1","tenant_id":"tenant-1","work_order_id":"op-create-1","workspace_id":"wrk-1","provider_revision_id":"` + LockedProviderRevision + `","desired_state":"terminated","observed_state":"terminated","generation":"2","observed_generation":1,"runtime_profile":"sandbox-coding-shell-v1","lease_expires_at":"2026-12-28T13:00:00Z","created_at":"2026-12-28T12:00:00Z","updated_at":"2026-12-28T12:00:00Z","sandbox_slot_key":"primary-code"}`
	if _, err := client.ObserveSandbox(context.Background(), obsWork); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("N2: quoted generation must be rejected, got %v", err)
	}
}

type b6BarrierCreateRepo struct {
	*lifecyclemem.Repository
	onReserveCreate func()
}

func (r *b6BarrierCreateRepo) ReserveCreate(_ context.Context, key, digest string, sb lifecycle.Sandbox, op lifecycle.Operation) (lifecyclerepo.CreateResult, error) {
	if r.onReserveCreate != nil {
		r.onReserveCreate()
	}
	// Commit with background context so the in-flight Provider handler completes even after client timeout!
	return r.Repository.ReserveCreate(context.Background(), key, digest, sb, op)
}

type b6StatusSpyTransport struct {
	base                   http.RoundTripper
	providerHandlerEntered <-chan struct{}
	cancelCreateOnce       sync.Once
	op404Count             atomic.Int32
	sb404Count             atomic.Int32
}

func (t *b6StatusSpyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// For the initial Create POST /v1/sandboxes, let the real HTTP request reach the real Provider
	// Create handler (passing TLS 1.3 mTLS, admission.Gate, and StartCreate BEFORE deadline_at);
	// once the Provider handler is blocked inside ReserveCreate, cancel the client-side read to
	// simulate a real client timeout while the Provider handler remains live in-flight!
	if req.Method == http.MethodPost && req.URL.Path == "/v1/sandboxes" {
		reqCtx, cancelReq := context.WithCancel(req.Context())
		defer cancelReq()
		t.cancelCreateOnce.Do(func() {
			go func() {
				<-t.providerHandlerEntered
				cancelReq()
			}()
		})
		return t.base.RoundTrip(req.Clone(reqCtx))
	}
	resp, err := t.base.RoundTrip(req)
	if err == nil && resp != nil && resp.StatusCode == http.StatusNotFound {
		switch {
		case strings.HasPrefix(req.URL.Path, "/v1/operations/"):
			t.op404Count.Add(1)
		case strings.HasPrefix(req.URL.Path, "/v1/sandboxes/"):
			t.sb404Count.Add(1)
		}
	}
	return resp, err
}

type b6StatefulStore struct {
	mu              sync.Mutex
	createWork      []product.ReconcileWork
	lifecycleWork   []product.ReconcileWork
	obsWork         []product.ProviderObservationWork
	bindingCurrent  bool
	bindingSandbox  string
	quotaUsed       int
	wsState         string
	opState         string
	reconcileStatus string
	retries         int
}

func (s *b6StatefulStore) LeasePrimaryCreateWork(context.Context, string, time.Duration, int) ([]product.ReconcileWork, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]product.ReconcileWork(nil), s.createWork...)
	s.createWork = nil
	return out, nil
}
func (s *b6StatefulStore) LeasePrimaryLifecycleWork(context.Context, string, time.Duration, int) ([]product.ReconcileWork, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bindingCurrent {
		return nil, nil
	}
	out := append([]product.ReconcileWork(nil), s.lifecycleWork...)
	s.lifecycleWork = nil
	return out, nil
}
func (s *b6StatefulStore) PreparePrimaryCreateAttempt(_ context.Context, _ product.ReconcileWork, prep product.PreparedDispatch) error {
	s.mu.Lock()
	s.bindingCurrent = true
	s.bindingSandbox = prep.SandboxID
	s.quotaUsed = 1
	s.mu.Unlock()
	return nil
}
func (s *b6StatefulStore) PreparePrimaryTerminateAttempt(context.Context, product.ReconcileWork, product.PreparedDispatch, int64) error {
	return nil
}
func (s *b6StatefulStore) RecordPreparedDispatchEvidence(_ context.Context, w product.ReconcileWork, ev product.ProviderOperationEvidence, _ bool, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w.Action == "create" && ev.State == "outcome_unknown" {
		s.opState = "outcome_unknown"
		s.reconcileStatus = "reconciling"
		s.obsWork = []product.ProviderObservationWork{{
			TenantID: w.TenantID, WorkspaceID: w.WorkspaceID, OperationID: w.OperationID, AttemptID: w.AttemptID,
			WorkOrderID: w.OperationID, SlotKey: product.PrimarySlotKey, SlotGeneration: w.SlotGeneration,
			FencingToken: w.SlotGeneration, ProviderAction: "create", RuntimeProfileID: w.RuntimeProfileID,
			SandboxID: w.SandboxID, ProviderRevisionID: w.ProviderRevisionID, DeadlineAt: w.AttemptDeadlineAt,
		}}
	} else if w.Action == "terminate" && ev.State == "succeeded" {
		s.bindingCurrent = false
		s.quotaUsed = 0
		s.wsState = "terminated"
	} else if w.Action == "terminate" && (ev.State == "accepted" || ev.State == "running" || ev.State == "outcome_unknown") {
		// Mirror PostgreSQL RecordPreparedDispatchEvidence: accepted/running/unknown Terminate
		// automatically becomes claimable by LeasePrimaryObservations with ZERO manual injection!
		s.opState = ev.State
		s.reconcileStatus = "reconciling"
		s.obsWork = []product.ProviderObservationWork{{
			TenantID: w.TenantID, WorkspaceID: w.WorkspaceID, OperationID: w.OperationID, AttemptID: w.AttemptID,
			WorkOrderID: w.WorkOrderID, SlotKey: product.PrimarySlotKey, SlotGeneration: w.SlotGeneration,
			BindingSlotGeneration: w.PreviousGeneration, FencingToken: w.FencingToken,
			ProviderAction: "terminate", RuntimeProfileID: w.RuntimeProfileID,
			SandboxID: w.SandboxID, ProviderRevisionID: w.ProviderRevisionID, DeadlineAt: w.AttemptDeadlineAt,
		}}
	}
	return nil
}
func (s *b6StatefulStore) RecordPreparedTerminateGenerationConflict(context.Context, product.ReconcileWork, product.PrimaryTerminateConflictDecision, string) error {
	return nil
}
func (s *b6StatefulStore) FailUnpreparedPrimaryCreate(context.Context, product.ReconcileWork, string, string) error {
	return nil
}
func (s *b6StatefulStore) CompleteUnpreparedPrimaryTermination(context.Context, product.ReconcileWork, int64, time.Time, string) error {
	s.mu.Lock()
	s.bindingCurrent = false
	s.quotaUsed = 0
	s.wsState = "terminated"
	s.mu.Unlock()
	return nil
}
func (s *b6StatefulStore) EscalateUnpreparedPrimaryTerminate(context.Context, product.ReconcileWork, string, string) error {
	return nil
}
func (s *b6StatefulStore) RetryPrimaryWork(context.Context, product.ReconcileWork, string, time.Duration, int, string) error {
	return nil
}
func (s *b6StatefulStore) LeasePrimaryObservations(context.Context, string, time.Duration, int) ([]product.ProviderObservationWork, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]product.ProviderObservationWork(nil), s.obsWork...)
	s.obsWork = nil
	return out, nil
}
func (s *b6StatefulStore) RecordPrimaryObservation(_ context.Context, _ product.ProviderObservationWork, d product.PrimaryObservationDecision, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch d.Outcome {
	case product.PrimaryObservationEscalateManualReview:
		// Single Binding Retirement Rule: bindingCurrent & quotaUsed remain intact!
		s.wsState = "degraded"
		s.opState = d.OperationState
		s.reconcileStatus = "manual_review"
	case product.PrimaryObservationTerminateSucceeded:
		s.bindingCurrent = false
		s.quotaUsed = 0
		s.wsState = "terminated"
		s.opState = "succeeded"
		s.reconcileStatus = "complete"
	}
	return nil
}
func (s *b6StatefulStore) RetryPrimaryObservation(_ context.Context, w product.ProviderObservationWork, _ time.Duration) error {
	s.mu.Lock()
	s.retries++
	s.obsWork = []product.ProviderObservationWork{w}
	s.mu.Unlock()
	return nil
}

func TestPrimaryClientRealProviderLateCreateB6FaultClosure(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	providerHandlerEntered := make(chan struct{})
	releaseProviderHandler := make(chan struct{})
	createDriverEntered := make(chan struct{})
	releaseCreateDriver := make(chan struct{})

	b6Repo := &b6BarrierCreateRepo{
		Repository: lifecyclemem.NewRepository(),
		onReserveCreate: func() {
			close(providerHandlerEntered)
			<-releaseProviderHandler
		},
	}
	drv := &barrierDriver{
		inner: lifecyclefake.New(),
		onCreate: func(_ context.Context, _ lifecycle.Sandbox) error {
			close(createDriverEntered)
			<-releaseCreateDriver
			return nil
		},
	}
	h := startRealProviderHarnessWithOptions(t, now, drv, nil, b6Repo)
	ctx := context.Background()

	// Spy on real HTTP responses and cancel client read ONLY AFTER the real Provider Create handler
	// is blocked inside ReserveCreate (having already passed TLS 1.3, admission.Gate, and StartCreate).
	spy := &b6StatusSpyTransport{
		base:                   h.client.httpClient.Transport,
		providerHandlerEntered: providerHandlerEntered,
	}
	h.client.httpClient.Transport = spy

	createWork := product.ReconcileWork{
		TenantID: "tenant-b6", OutboxID: "out-b6-create", WorkspaceID: "wrk-b6",
		OperationID: "op-b6-create", AttemptID: "out-b6-create", Action: "create",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 1, WorkspaceExpiry: now.Add(time.Hour),
		Slot: product.SlotSpec{
			SlotKey: product.PrimarySlotKey, Kind: "code", ProfileID: "coding-shell-v1", DesiredState: "ready",
			RequiredCapabilities: []product.CapabilityRequirement{{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"}},
		},
	}
	store := &b6StatefulStore{createWork: []product.ReconcileWork{createWork}, wsState: "provisioning"}

	// Phase 1: PrimaryCreateDispatcher sends REAL POST /v1/sandboxes -> real Provider Create handler blocks
	// inside b6Repo.ReserveCreate -> client read times out -> outcome_unknown retaining binding & quota!
	createDisp, err := product.NewPrimaryCreateDispatcher(store, h.client, &seqIDs{}, "b6-create", 10*time.Second, 50*time.Millisecond, 3, 1, h.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createDisp.DispatchOnce(ctx); err != nil {
		t.Fatalf("B6 PrimaryCreateDispatcher: %v", err)
	}
	<-providerHandlerEntered
	if !store.bindingCurrent || store.quotaUsed != 1 || store.opState != "outcome_unknown" || len(store.obsWork) != 1 {
		t.Fatalf("B6 expected in-flight outcome_unknown retaining binding & quota, got %+v", store)
	}
	deadlineAt := store.obsWork[0].DeadlineAt

	// Phase 2: While the REAL Provider Create handler stays blocked inside ReserveCreate:
	// (a) Before deadline+30s on productClock -> REAL dual HTTP 404 -> retries!
	// (b) Advance productClock PAST deadline+30s while the SAME Provider Create handler is STILL blocked ->
	//     REAL dual HTTP 404 -> escalates degraded/manual_review retaining bindingCurrent=true & quotaUsed=1!
	productClock := &mutableClock{now: now}
	rec, err := product.NewPrimaryReconciler(store, h.client, &seqIDs{}, "b6-rec", 10*time.Second, 50*time.Millisecond, 1, productClock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if settled, err := rec.ReconcileOnce(ctx); err != nil || settled != 0 || store.retries != 1 {
		t.Fatalf("B6 before deadline+30s expected retry, got settled=%d retries=%d err=%v", settled, store.retries, err)
	}
	if spy.op404Count.Load() != 1 || spy.sb404Count.Load() != 1 {
		t.Fatalf("B6 before deadline expected real dual HTTP 404 (op=1 sb=1), got op=%d sb=%d", spy.op404Count.Load(), spy.sb404Count.Load())
	}

	productClock.Advance(deadlineAt.Sub(now) + 31*time.Second)
	if settled, err := rec.ReconcileOnce(ctx); err != nil || settled != 1 ||
		store.wsState != "degraded" || store.reconcileStatus != "manual_review" ||
		!store.bindingCurrent || store.quotaUsed != 1 {
		t.Fatalf("B6 after deadline+30s expected degraded/manual_review with retained binding & quota, got settled=%d store=%+v err=%v", settled, store, err)
	}
	if spy.op404Count.Load() != 2 || spy.sb404Count.Load() != 2 {
		t.Fatalf("B6 after deadline+30s expected real dual HTTP 404 (op=2 sb=2), got op=%d sb=%d", spy.op404Count.Load(), spy.sb404Count.Load())
	}

	// Phase 3: Release the blocked real Provider Create handler -> commits sandbox & runs driver.Create -> ObservedReady!
	close(releaseProviderHandler)
	<-createDriverEntered
	close(releaseCreateDriver)
	obsCheck := product.ProviderObservationWork{
		TenantID: createWork.TenantID, WorkspaceID: createWork.WorkspaceID,
		OperationID: createWork.OperationID, AttemptID: createWork.AttemptID, WorkOrderID: createWork.OperationID,
		SlotKey: product.PrimarySlotKey, SlotGeneration: 1, FencingToken: 1,
		ProviderAction: "create", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
		SandboxID: store.bindingSandbox, ProviderRevisionID: LockedProviderRevision,
	}
	reachedReady := false
	for i := 0; i < 50; i++ {
		st, err := h.client.ObserveSandbox(ctx, obsCheck)
		if err == nil && st.ObservedState == "ready" {
			reachedReady = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !reachedReady {
		t.Fatal("B6: released real Provider Create handler did not converge sandbox to ready")
	}

	// Phase 4: Subsequent Terminate reads retained bindingCurrent=true, cleans up live Sandbox,
	// and PrimaryReconciler automatically claims the auto-enqueued Terminate obsWork (zero manual injection) to retire binding & free quota!
	store.lifecycleWork = []product.ReconcileWork{{
		TenantID: createWork.TenantID, OutboxID: "out-b6-term", WorkspaceID: createWork.WorkspaceID,
		OperationID: "op-b6-term", AttemptID: "out-b6-term", WorkOrderID: createWork.OperationID,
		SlotKey: product.PrimarySlotKey, SlotGeneration: 2, PreviousGeneration: 1, FencingToken: 2,
		Action: "terminate", ProviderRevisionID: LockedProviderRevision,
		RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: store.bindingSandbox,
		ProviderGeneration: 1, Slot: createWork.Slot,
	}}
	termDisp, err := product.NewPrimaryLifecycleDispatcher(store, h.client, &seqIDs{}, "b6-term", 10*time.Second, 50*time.Millisecond, 3, 1, h.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := termDisp.DispatchOnce(ctx); err != nil {
		t.Fatalf("B6 cleanup Terminate failed: %v", err)
	}
	cleaned := false
	for i := 0; i < 50; i++ {
		st, err := h.client.ObserveSandbox(ctx, obsCheck)
		if err == nil && st.ObservedState == "terminated" {
			cleaned = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !cleaned {
		t.Fatal("B6: subsequent Terminate did not clean up late-arrived Sandbox to terminated")
	}
	if settled, err := rec.ReconcileOnce(ctx); err != nil || settled != 1 || store.bindingCurrent || store.quotaUsed != 0 || store.wsState != "terminated" {
		t.Fatalf("B6 final reconcile expected binding retired & quota=0, got settled=%d store=%+v err=%v", settled, store, err)
	}
}

func TestPrimaryClientConcurrentSignAndCloseRace(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 123_000_000, time.UTC)
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var signedBeforeClose atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			signedBeforeClose.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"SANDBOX_NOT_FOUND","message":"nf","retryable":false,"trace_id":"t1"}`))
	}))
	defer srv.Close()

	digest := "sha256:" + strings.Repeat("a", 64)
	client, err := New(Config{
		Origin:               srv.URL,
		HTTPClient:           srv.Client(),
		ExpectedRevisionID:   LockedProviderRevision,
		ExpectedTree:         LockedProviderTree,
		ProviderResolutionID: "prod-race",
		AllowHTTPForTests:    true,
		Clock:                fixedClock{now},
		Authority: Authority{
			Issuer: "https://product.test", Subject: "spiffe://product/client",
			Audience: "urn:shell-echo:sandbox:provider-instance:race", KeyID: "k1", PrivateKey: privKey,
		},
		Profiles: []Profile{{
			ProductProfileID: "coding-shell-v1", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
			ImageReference: "127.0.0.1:5000/img@" + digest, ImageDigest: digest,
			Architecture: providerv1.ArchitectureAMD64, CPUMillis: 1000, MemoryBytes: 512 << 20, EphemeralBytes: 1 << 30, PIDsLimit: 128,
			BaseRevisionID: "base-v1", BaseRevisionDigest: "sha256:" + strings.Repeat("b", 64), PolicyDigest: "sha256:" + strings.Repeat("c", 64),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	work := product.ProviderObservationWork{
		TenantID: "tenant-1", WorkspaceID: "wrk-1", OperationID: "op-1", AttemptID: "out-1", WorkOrderID: "op-1",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 1, FencingToken: 1, ProviderAction: "create",
		RuntimeProfileID: product.PrimaryCodingRuntimeProfile, SandboxID: "psb-race",
		ProviderRevisionID: LockedProviderRevision, DeadlineAt: now.Add(2 * time.Minute),
	}
	termWork := product.ReconcileWork{
		TenantID: "tenant-1", OutboxID: "out-race-term", WorkspaceID: "wrk-1",
		OperationID: "op-race-term", AttemptID: "out-race-term", WorkOrderID: "op-1",
		SlotKey: product.PrimarySlotKey, SlotGeneration: 2, FencingToken: 2,
		SandboxID: "psb-race", RuntimeProfileID: product.PrimaryCodingRuntimeProfile, ProviderRevisionID: LockedProviderRevision,
	}
	prepTerm, err := client.BuildPreparedTerminateRequest(context.Background(), termWork, 1)
	if err != nil {
		t.Fatal(err)
	}

	// N3 + B15: Deterministic critical-section overlap barrier inside signAdmission's signMu.RLock().
	// Proves Client.Close() blocks on signMu.Lock() while signing holds signMu.RLock() and cannot zeroize
	// the key until every active sign finishes.
	var hookOnce sync.Once
	inSignCritical := make(chan struct{})
	releaseSignCritical := make(chan struct{})
	closeEnteringLock := make(chan struct{})
	client.onSignHold = func() {
		hookOnce.Do(func() {
			close(inSignCritical)
			<-releaseSignCritical
		})
	}
	client.onCloseBeforeLock = func() {
		close(closeEnteringLock)
	}

	var rejectedAfterClose atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 20; j++ {
				recStore := &b6StatefulStore{obsWork: []product.ProviderObservationWork{work}}
				rec, recErr := product.NewPrimaryReconciler(recStore, client, &seqIDs{}, "race-rec", 10*time.Second, 50*time.Millisecond, 1, func() time.Time { return now })
				if recErr == nil {
					_, _ = rec.ReconcileOnce(context.Background())
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 30; j++ {
				if _, err := client.DispatchPreparedRequest(context.Background(), prepTerm); errors.Is(err, product.ErrStoreUnavailable) {
					rejectedAfterClose.Add(1)
				}
				if _, err := client.ObserveSandbox(context.Background(), work); errors.Is(err, product.ErrStoreUnavailable) {
					rejectedAfterClose.Add(1)
				}
			}
		}()
	}
	closeDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		<-inSignCritical
		go func() {
			_ = client.Close()
			close(closeDone)
		}()
		// Deterministic, scheduler-independent proof: once Close() enters signMu.Lock() while
		// signAdmission holds signMu.RLock(), sync.RWMutex marks a pending writer and TryRLock()
		// deterministically returns false!
		<-closeEnteringLock
		writerBlocked := false
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
			if client.signMu.TryRLock() {
				client.signMu.RUnlock()
				time.Sleep(time.Millisecond)
				continue
			}
			writerBlocked = true
			break
		}
		if !writerBlocked {
			t.Errorf("N3/B15: Client.Close() did not enter signMu.Lock() contention while signAdmission held signMu.RLock()")
		}
		select {
		case <-closeDone:
			t.Errorf("N3/B15: Client.Close() completed while signAdmission still held signMu.RLock()")
		default:
		}
		close(releaseSignCritical)
		<-closeDone
	}()
	close(start)
	wg.Wait()

	if signedBeforeClose.Load() == 0 || rejectedAfterClose.Load() == 0 {
		t.Fatalf("N3/B15: expected deterministic overlap (signedBeforeClose=%d rejectedAfterClose=%d)",
			signedBeforeClose.Load(), rejectedAfterClose.Load())
	}

	// Post-close signing must fail closed and private key must be zeroized.
	if _, err := client.ObserveSandbox(context.Background(), work); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable after Close, got %v", err)
	}
	if _, err := client.DispatchPreparedRequest(context.Background(), prepTerm); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable on DispatchPreparedRequest after Close, got %v", err)
	}
	for _, b := range client.authority.PrivateKey {
		if b != 0 {
			t.Fatal("expected Client private key bytes to be zeroized after Close")
		}
	}
}

package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/secretref"
	"github.com/shell-echo/sandbox/logger"
	"github.com/shell-echo/sandbox/product"
	productpostgres "github.com/shell-echo/sandbox/product/adapter/postgres"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
	"github.com/shell-echo/sandbox/productapi"
	productapiv1 "github.com/shell-echo/sandbox/productapi/v1"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
	"github.com/shell-echo/sandbox/server"
)

type pinnedExecutionMaterial struct {
	bindingID string
	purpose   secretref.Purpose
	version   string
	revision  string
	digest    string
}

type productExecutionAssembly struct {
	client          *productprovider.Client
	capabilities    productapiv1.CapabilitySource
	workers         *productExecutionWorkerServer
	pinnedMaterials []pinnedExecutionMaterial
	now             func() time.Time
	closeOnce       sync.Once
	closeErr        error
}

// VerifyPinnedMaterials verifies that all 4 Provider execution material bindings
// remain actively resolvable AND match the exact startup digest, revision, and
// binding version loaded into memory (H7). Transient agent failures recover when
// identical material returns; rotated or mutated static v2 bindings remain
// unhealthy (fail-closed) until process restart reloads the new material.
func (a *productExecutionAssembly) VerifyPinnedMaterials(ctx context.Context, registry *secretref.Registry) error {
	if a == nil || registry == nil || len(a.pinnedMaterials) == 0 {
		return errors.New("Product Provider execution material pins are unavailable")
	}
	now := time.Now().UTC()
	if a.now != nil {
		now = a.now().UTC()
	}
	for _, pin := range a.pinnedMaterials {
		mat, err := registry.Resolve(ctx, pin.bindingID, pin.purpose, secretref.SystemTenant)
		if err != nil {
			mat.Destroy()
			return productMaterialError(err, "Product Provider execution material is unavailable")
		}
		matches := mat.Digest == pin.digest &&
			mat.Revision == pin.revision &&
			mat.Binding.Version == pin.version &&
			mat.Window.State == secretref.KeyActive &&
			!now.Before(mat.Window.NotBefore) &&
			!now.After(mat.Window.NotAfter)
		mat.Destroy()
		if !matches {
			return errors.New("Product Provider execution material rotated or expired; process restart required")
		}
	}
	return nil
}

func (a *productExecutionAssembly) Client() *productprovider.Client {
	if a == nil {
		return nil
	}
	return a.client
}

func (a *productExecutionAssembly) Capabilities() productapiv1.CapabilitySource {
	if a == nil {
		return productionKernelCapabilities{}
	}
	return a.capabilities
}

func (a *productExecutionAssembly) Workers() server.Server {
	if a == nil {
		return nil
	}
	return a.workers
}

// SetReadyGate binds runtime material/dependency health into both the Provider
// client (refusing admission signing and authorization when unhealthy) and the
// background worker loop (pausing leasing/dispatch until readiness recovers).
// For static v2 material bindings, revoking or rotating a binding keeps
// readiness unhealthy until process restart reloads the updated material.
func (a *productExecutionAssembly) SetReadyGate(gate func(context.Context) error) {
	if a == nil {
		return
	}
	if a.client != nil {
		a.client.SetReadyCheck(gate)
	}
	if a.workers != nil {
		a.workers.SetReadyGate(gate)
	}
}

func (a *productExecutionAssembly) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() {
		if a.client != nil {
			a.closeErr = a.client.Close()
		}
	})
	return a.closeErr
}

type productExecutionWorkerServer struct {
	createDispatcher    *product.PrimaryCreateDispatcher
	lifecycleDispatcher *product.PrimaryLifecycleDispatcher
	reconciler          *product.PrimaryReconciler
	pollInterval        time.Duration
	tickTimeout         time.Duration

	mu        sync.Mutex
	readyGate func(context.Context) error
	stopCh    chan struct{}
	doneCh    chan struct{}
	closed    bool
}

func (w *productExecutionWorkerServer) SetReadyGate(gate func(context.Context) error) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.readyGate = gate
	w.mu.Unlock()
}

func (w *productExecutionWorkerServer) isReady(ctx context.Context) bool {
	w.mu.Lock()
	gate := w.readyGate
	w.mu.Unlock()
	if gate == nil {
		return true
	}
	return gate(ctx) == nil
}

func newProductExecutionWorkerServer(
	createDispatcher *product.PrimaryCreateDispatcher,
	lifecycleDispatcher *product.PrimaryLifecycleDispatcher,
	reconciler *product.PrimaryReconciler,
	pollInterval time.Duration,
	tickTimeout time.Duration,
) *productExecutionWorkerServer {
	return &productExecutionWorkerServer{
		createDispatcher:    createDispatcher,
		lifecycleDispatcher: lifecycleDispatcher,
		reconciler:          reconciler,
		pollInterval:        pollInterval,
		tickTimeout:         tickTimeout,
		stopCh:              make(chan struct{}),
		doneCh:              make(chan struct{}),
	}
}

func (w *productExecutionWorkerServer) Startup(ctx context.Context) error {
	defer close(w.doneCh)
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	runStep := func(name string, fn func(context.Context) (int, error)) {
		if ctx.Err() != nil {
			return
		}
		stepCtx, cancel := context.WithTimeout(ctx, w.tickTimeout)
		defer cancel()
		if !w.isReady(stepCtx) {
			return
		}
		if _, err := fn(stepCtx); err != nil && !errors.Is(err, context.Canceled) {
			logger.Errorf("product primary %s worker tick: %v", name, err)
		}
	}

	runTick := func() {
		// H4: Give each independent lease cycle (Create, Lifecycle, Reconciler)
		// its own full lease-budget context inheriting parent shutdown cancellation.
		runStep("create", w.createDispatcher.DispatchOnce)
		runStep("lifecycle", w.lifecycleDispatcher.DispatchOnce)
		runStep("reconciler", w.reconciler.ReconcileOnce)
	}

	runTick()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.stopCh:
			return nil
		case <-ticker.C:
			runTick()
		}
	}
}

func (w *productExecutionWorkerServer) Shutdown(ctx context.Context) error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.stopCh)
	}
	w.mu.Unlock()
	select {
	case <-w.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func buildProductProviderExecution(
	ctx context.Context,
	cfg config.ProductProviderExecutionConfig,
	registry *secretref.Registry,
	store *productpostgres.Store,
	ids product.IDGenerator,
	now func() time.Time,
) (*productExecutionAssembly, error) {
	if !cfg.Enabled || registry == nil || store == nil || ids == nil {
		return nil, errors.New("Product provider_execution composition dependencies are invalid")
	}
	if now == nil {
		now = time.Now
	}
	if cfg.ExpectedRevisionID != productprovider.LockedProviderRevision ||
		cfg.ExpectedTree != productprovider.LockedProviderTree {
		return nil, errors.New("Product provider_execution revision or tree does not match locked Provider contract")
	}

	caMat, err := registry.Resolve(ctx, cfg.CABundleBindingID, secretref.PurposeCABundle, secretref.SystemTenant)
	if err != nil {
		caMat.Destroy()
		return nil, productMaterialError(err, "load Product Provider CA bundle material")
	}
	defer caMat.Destroy()

	certMat, err := registry.Resolve(ctx, cfg.ClientCertBindingID, secretref.PurposeProviderClientCert, secretref.SystemTenant)
	if err != nil {
		certMat.Destroy()
		return nil, productMaterialError(err, "load Product Provider client certificate material")
	}
	defer certMat.Destroy()

	keyMat, err := registry.Resolve(ctx, cfg.ClientKeyBindingID, secretref.PurposeProviderClientKey, secretref.SystemTenant)
	if err != nil {
		keyMat.Destroy()
		return nil, productMaterialError(err, "load Product Provider client private key material")
	}
	defer keyMat.Destroy()

	signingMat, err := registry.Resolve(ctx, cfg.SigningKeyBindingID, secretref.PurposeAdmissionSigning, secretref.SystemTenant)
	if err != nil {
		signingMat.Destroy()
		return nil, productMaterialError(err, "load Product Provider admission signing key material")
	}
	defer signingMat.Destroy()

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caMat.Bytes) {
		return nil, errors.New("Product Provider CA bundle material contains no valid certificates")
	}

	if certMat.Binding.Version != keyMat.Binding.Version || certMat.Revision != keyMat.Revision ||
		certMat.Window.State != keyMat.Window.State ||
		!certMat.Window.NotBefore.Equal(keyMat.Window.NotBefore) ||
		!certMat.Window.NotAfter.Equal(keyMat.Window.NotAfter) {
		return nil, errors.New("Product Provider client certificate and key material revision mismatch")
	}

	clientCert, err := loadVerifiedProviderClientCert(certMat.Bytes, keyMat.Bytes, cfg.Subject, now().UTC())
	if err != nil {
		return nil, err
	}

	signingKey, err := parseStrictEd25519PKCS8PEM(signingMat.Bytes)
	if err != nil {
		return nil, err
	}
	defer clear(signingKey)

	reqTimeout := time.Duration(cfg.EffectiveRequestTimeoutSeconds()) * time.Second
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   reqTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			RootCAs:      caPool,
			ServerName:   cfg.ExpectedServerName,
			Certificates: []tls.Certificate{clientCert},
		},
		TLSHandshakeTimeout:   reqTimeout,
		ResponseHeaderTimeout: reqTimeout,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
	}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   reqTimeout,
	}

	profile := cfg.CodingProfile
	providerClient, err := productprovider.New(productprovider.Config{
		Origin:               cfg.Origin,
		HTTPClient:           httpClient,
		ExpectedRevisionID:   cfg.ExpectedRevisionID,
		ExpectedTree:         cfg.ExpectedTree,
		ProviderResolutionID: cfg.ProviderResolutionID,
		RequestTimeout:       reqTimeout,
		Authority: productprovider.Authority{
			Issuer:     cfg.Issuer,
			Subject:    cfg.Subject,
			Audience:   cfg.Audience,
			KeyID:      cfg.KeyID,
			PrivateKey: signingKey,
		},
		Profiles: []productprovider.Profile{{
			ProductProfileID:       profile.ProductProfileID,
			RuntimeProfileID:       profile.RuntimeProfileID,
			ImageReference:         profile.ImageReference,
			ImageDigest:            profile.ImageDigest,
			Architecture:           providerv1.Architecture(profile.Architecture),
			CPUMillis:              profile.CPUMillis,
			MemoryBytes:            profile.MemoryBytes,
			EphemeralBytes:         profile.EphemeralBytes,
			PIDsLimit:              profile.PIDsLimit,
			BaseRevisionID:         profile.BaseRevisionID,
			BaseRevisionDigest:     profile.BaseRevisionDigest,
			PolicyDigest:           profile.PolicyDigest,
			NetworkPolicyReference: profile.NetworkPolicyReference,
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("construct Product Provider execution client: %w", err)
	}

	lease := time.Duration(cfg.EffectiveWorkerLeaseSeconds()) * time.Second
	retryBase := time.Duration(cfg.EffectiveWorkerRetryBaseMillis()) * time.Millisecond
	maxAttempts := cfg.EffectiveWorkerMaxAttempts()
	batchSize := cfg.EffectiveWorkerBatchSize()
	pollInterval := time.Duration(cfg.EffectivePollIntervalMillis()) * time.Millisecond

	createDispatcher, err := product.NewPrimaryCreateDispatcher(store, providerClient, ids, "product-create", lease, retryBase, maxAttempts, batchSize, now)
	if err != nil {
		_ = providerClient.Close()
		return nil, fmt.Errorf("construct Product primary create dispatcher: %w", err)
	}
	lifecycleDispatcher, err := product.NewPrimaryLifecycleDispatcher(store, providerClient, ids, "product-lifecycle", lease, retryBase, maxAttempts, batchSize, now)
	if err != nil {
		_ = providerClient.Close()
		return nil, fmt.Errorf("construct Product primary lifecycle dispatcher: %w", err)
	}
	reconciler, err := product.NewPrimaryReconciler(store, providerClient, ids, "product-reconciler", lease, retryBase, batchSize, now)
	if err != nil {
		_ = providerClient.Close()
		return nil, fmt.Errorf("construct Product primary reconciler: %w", err)
	}

	capabilities := productapiv1.CapabilitySourceFunc(func(capCtx context.Context, _ productapi.Principal) ([]productapiv1.ProductCapability, error) {
		if capCtx == nil {
			return nil, product.ErrInvalid
		}
		if err := capCtx.Err(); err != nil {
			return nil, err
		}
		probeCtx, cancel := context.WithTimeout(capCtx, reqTimeout)
		defer cancel()
		readiness := "unavailable"
		if providerClient.PrimaryCodingCapabilityReady(probeCtx) {
			readiness = "ready"
		}
		return []productapiv1.ProductCapability{{
			CapabilityID:     "product.workspace",
			Version:          "1.0.0",
			Readiness:        readiness,
			ProtocolProfiles: []string{},
		}}, nil
	})

	workers := newProductExecutionWorkerServer(createDispatcher, lifecycleDispatcher, reconciler, pollInterval, lease)
	pinned := []pinnedExecutionMaterial{
		{bindingID: cfg.CABundleBindingID, purpose: secretref.PurposeCABundle, version: caMat.Binding.Version, revision: caMat.Revision, digest: caMat.Digest},
		{bindingID: cfg.ClientCertBindingID, purpose: secretref.PurposeProviderClientCert, version: certMat.Binding.Version, revision: certMat.Revision, digest: certMat.Digest},
		{bindingID: cfg.ClientKeyBindingID, purpose: secretref.PurposeProviderClientKey, version: keyMat.Binding.Version, revision: keyMat.Revision, digest: keyMat.Digest},
		{bindingID: cfg.SigningKeyBindingID, purpose: secretref.PurposeAdmissionSigning, version: signingMat.Binding.Version, revision: signingMat.Revision, digest: signingMat.Digest},
	}
	return &productExecutionAssembly{
		client:          providerClient,
		capabilities:    capabilities,
		workers:         workers,
		pinnedMaterials: pinned,
		now:             now,
	}, nil
}

func loadVerifiedProviderClientCert(certPEM, keyPEM []byte, expectedSubjectURI string, now time.Time) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return tls.Certificate{}, errors.New("Product Provider client TLS key pair is invalid")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, errors.New("Product Provider client leaf certificate is invalid")
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return tls.Certificate{}, errors.New("Product Provider client certificate is outside its validity window")
	}
	hasClientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		return tls.Certificate{}, errors.New("Product Provider client certificate lacks clientAuth extended key usage")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != expectedSubjectURI {
		return tls.Certificate{}, errors.New("Product Provider client certificate URI SAN must uniquely match provider_execution.subject")
	}
	pair.Leaf = leaf
	return pair, nil
}

func parseStrictEd25519PKCS8PEM(raw []byte) (ed25519.PrivateKey, error) {
	const (
		beginLine = "-----BEGIN PRIVATE KEY-----"
		endLine   = "-----END PRIVATE KEY-----"
	)
	normalized := bytes.ReplaceAll(bytes.TrimSpace(raw), []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(normalized, []byte(beginLine+"\n")) ||
		!bytes.HasSuffix(normalized, []byte("\n"+endLine)) ||
		bytes.Count(normalized, []byte("-----BEGIN ")) != 1 ||
		bytes.Count(normalized, []byte("-----END ")) != 1 ||
		len(normalized) <= len(beginLine)+1+len(endLine)+1 {
		return nil, errors.New("Product Provider admission signing key must be a single canonical PKCS#8 PRIVATE KEY PEM block")
	}
	bodySection := normalized[len(beginLine)+1 : len(normalized)-len(endLine)-1]
	if len(bodySection) == 0 || bodySection[0] == '\n' || bodySection[len(bodySection)-1] == '\n' || bytes.Contains(bodySection, []byte("\n\n")) {
		return nil, errors.New("Product Provider admission signing key PEM body is empty or malformed")
	}
	b64Compact := make([]byte, 0, len(bodySection))
	defer clear(b64Compact)
	for _, b := range bodySection {
		if b == '\n' {
			continue
		}
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=' {
			b64Compact = append(b64Compact, b)
			continue
		}
		return nil, errors.New("Product Provider admission signing key PEM contains non-base64 characters")
	}
	strictDER, err := base64.StdEncoding.Strict().DecodeString(string(b64Compact))
	if len(strictDER) > 0 {
		defer clear(strictDER)
	}
	if err != nil {
		return nil, errors.New("Product Provider admission signing key PEM base64 is invalid")
	}
	block, rest := pem.Decode(normalized)
	if block != nil {
		defer clear(block.Bytes)
	}
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, strictDER) {
		return nil, errors.New("Product Provider admission signing key must be a single PKCS#8 PRIVATE KEY PEM block")
	}
	var outerASN1 asn1.RawValue
	trailingDER, err := asn1.Unmarshal(block.Bytes, &outerASN1)
	if err != nil || len(trailingDER) != 0 {
		return nil, errors.New("Product Provider admission signing key DER contains trailing data")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("Product Provider admission signing key is not valid PKCS#8")
	}
	edKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(edKey) != ed25519.PrivateKeySize {
		return nil, errors.New("Product Provider admission signing key must be an Ed25519 private key")
	}
	canonicalDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if len(canonicalDER) > 0 {
		defer clear(canonicalDER)
	}
	if err != nil || !bytes.Equal(block.Bytes, canonicalDER) {
		clear(edKey)
		return nil, errors.New("Product Provider admission signing key DER is not canonical Ed25519 PKCS#8")
	}
	return edKey, nil
}

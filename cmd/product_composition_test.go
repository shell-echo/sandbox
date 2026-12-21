package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/product"
	blobs3 "github.com/shell-echo/sandbox/product/adapter/blob/s3"
	"github.com/shell-echo/sandbox/productapi"
	productapiv1 "github.com/shell-echo/sandbox/productapi/v1"
)

type productCompositionTestAuth struct {
	tokens map[string]string
}

func (a productCompositionTestAuth) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	tenant, ok := a.tokens[token]
	if !ok {
		return productapi.Principal{}, product.ErrForbidden
	}
	return productapi.Principal{
		TenantID: tenant,
		Actor:    product.ActorRef{Type: product.ActorHuman, ID: "user_1"},
	}, nil
}

type memTransferStore struct {
	mu      sync.Mutex
	records map[string]product.TransferRecord
}

func newMemTransferStore() *memTransferStore {
	return &memTransferStore{records: make(map[string]product.TransferRecord)}
}

func (m *memTransferStore) BeginUpload(_ context.Context, cmd product.BeginTransferCommand) (product.TransferRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	rec := product.TransferRecord{
		BlobTransfer: product.BlobTransfer{
			ID:          cmd.TransferID,
			WorkspaceID: cmd.WorkspaceID,
			Direction:   "upload",
			Digest:      cmd.Request.Digest,
			SizeBytes:   cmd.Request.SizeBytes,
			State:       "pending",
			ExpiresAt:   now.Add(10 * time.Minute),
		},
		TenantID:        cmd.TenantID,
		ObjectReference: cmd.ObjectReference,
	}
	m.records[rec.ID] = rec
	return rec, false, nil
}

func (m *memTransferStore) GetTransfer(_ context.Context, tenantID string, _ product.ActorRef, transferID string) (product.TransferRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[transferID]
	if !ok || rec.TenantID != tenantID {
		return product.TransferRecord{}, product.ErrNotFound
	}
	return rec, nil
}

func (m *memTransferStore) RecordTransferProgress(_ context.Context, tenantID, transferID string, committed int64) (product.TransferRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[transferID]
	if !ok || rec.TenantID != tenantID {
		return product.TransferRecord{}, product.ErrNotFound
	}
	rec.CommittedBytes = committed
	m.records[transferID] = rec
	return rec, nil
}

func (m *memTransferStore) CompleteTransfer(_ context.Context, tenantID, transferID, finalRef string, committed int64) (product.TransferRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[transferID]
	if !ok || rec.TenantID != tenantID {
		return product.TransferRecord{}, product.ErrNotFound
	}
	rec.ObjectReference = finalRef
	rec.CommittedBytes = committed
	rec.State = "complete"
	m.records[transferID] = rec
	return rec, nil
}

func (m *memTransferStore) FailTransfer(context.Context, string, string, string) error { return nil }
func (m *memTransferStore) CancelTransfer(_ context.Context, tenantID string, _ product.ActorRef, transferID string) (product.TransferRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[transferID]
	if !ok || rec.TenantID != tenantID {
		return product.TransferRecord{}, product.ErrNotFound
	}
	rec.State = "canceled"
	m.records[transferID] = rec
	return rec, nil
}
func (m *memTransferStore) MarkTransferClean(context.Context, string, string) error { return nil }
func (m *memTransferStore) LeaseTransferCleanup(context.Context, int) ([]product.TransferCleanup, error) {
	return nil, nil
}
func (m *memTransferStore) CommitRevision(context.Context, product.CommitRevisionCommand) (product.WorkspaceRevision, bool, error) {
	return product.WorkspaceRevision{}, false, product.ErrCapabilityUnsupported
}
func (m *memTransferStore) BeginRevisionDownload(context.Context, string, product.ActorRef, string, string, string) (product.TransferRecord, error) {
	return product.TransferRecord{}, product.ErrCapabilityUnsupported
}

func TestComposeProductWebBFFFailsClosedOnMissingPorts(t *testing.T) {
	base := func() productCompositionInputs {
		return productCompositionInputs{
			ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			Authenticator:        productCompositionTestAuth{tokens: map[string]string{"tok": "tenant-a"}},
			SessionEncryptionKey: bytes.Repeat([]byte{0x11}, 32),
			PublicOrigin:         "https://product.example.test",
		}
	}
	// No requested capabilities succeeds cleanly with nil services.
	if _, err := composeProductWebBFF(base()); err != nil {
		t.Fatalf("empty capabilities rejected: %v", err)
	}
	for name, setCap := range map[string]func(*config.ProductCapabilitiesConfig){
		"files":       func(c *config.ProductCapabilitiesConfig) { c.Files = true },
		"transfers":   func(c *config.ProductCapabilitiesConfig) { c.Transfers = true },
		"development": func(c *config.ProductCapabilitiesConfig) { c.Development = true },
		"recording":   func(c *config.ProductCapabilitiesConfig) { c.Recording = true },
	} {
		t.Run(name, func(t *testing.T) {
			in := base()
			setCap(&in.Capabilities)
			if _, err := composeProductWebBFF(in); err == nil {
				t.Fatalf("composeProductWebBFF admitted %s without required ports", name)
			}
		})
	}
}

func TestDynamicCapabilityClosureAndRecovery(t *testing.T) {
	var depHealthy atomic.Bool
	depHealthy.Store(true)
	caps := dynamicProductCapabilities{
		composed: &productComposed{Transfers: &product.TransferService{}},
		checkDeps: func(context.Context) error {
			if !depHealthy.Load() {
				return errors.New("dependency lost")
			}
			return nil
		},
	}
	find := func(list []productapiv1.ProductCapability, id string) string {
		for _, c := range list {
			if c.CapabilityID == id {
				return c.Readiness
			}
		}
		return ""
	}
	// Healthy: composed transfers ready, uncomposed files unavailable.
	snap, err := caps.Snapshot(context.Background(), productapi.Principal{})
	if err != nil {
		t.Fatal(err)
	}
	if find(snap, "product.transfers") != "ready" || find(snap, "product.files") != "unavailable" {
		t.Fatalf("healthy snapshot = %#v", snap)
	}
	// Dependency lost: transfers immediately closes to unavailable.
	depHealthy.Store(false)
	snap, err = caps.Snapshot(context.Background(), productapi.Principal{})
	if err != nil {
		t.Fatal(err)
	}
	if find(snap, "product.transfers") != "unavailable" || find(snap, "product.workspace") != "unavailable" {
		t.Fatalf("degraded snapshot = %#v", snap)
	}
	// Dependency recovered: transfers recovers to ready.
	depHealthy.Store(true)
	snap, err = caps.Snapshot(context.Background(), productapi.Principal{})
	if err != nil {
		t.Fatal(err)
	}
	if find(snap, "product.transfers") != "ready" {
		t.Fatalf("recovered snapshot = %#v", snap)
	}
}

func TestProductWebTransferEndToEndWithRealS3BlobStore(t *testing.T) {
	// Spin up an in-process TLS 1.3 S3-compatible test server.
	var s3Mu sync.Mutex
	s3Objects := make(map[string][]byte)
	s3Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "tls 1.3 required", http.StatusUpgradeRequired)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "sigv4 required", http.StatusForbidden)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/")
		s3Mu.Lock()
		defer s3Mu.Unlock()
		switch r.Method {
		case http.MethodHead:
			d, ok := s3Objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(d)))
			w.WriteHeader(http.StatusOK)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			s3Objects[key] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			d, ok := s3Objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(d)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(d)
		case http.MethodDelete:
			delete(s3Objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	s3Srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	s3Srv.StartTLS()
	defer s3Srv.Close()

	tlsCfg := s3Srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	blobStore, err := blobs3.New(blobs3.Config{
		Endpoint:    s3Srv.URL,
		Bucket:      "sandbox-e2e-blobs",
		Region:      "ap-southeast-1",
		KeyPrefix:   "blobs",
		AccessKeyID: "AKIA_E2E",
		SecretKey:   "SECRET_E2E",
		TLSConfig:   tlsCfg,
	})
	if err != nil {
		t.Fatalf("blobs3.New: %v", err)
	}

	composed, err := composeProductWebBFF(productCompositionInputs{
		Capabilities:         config.ProductCapabilitiesConfig{Transfers: true},
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        productCompositionTestAuth{tokens: map[string]string{"good-token": "tenant-a"}},
		SessionEncryptionKey: bytes.Repeat([]byte{0x22}, 32),
		PublicOrigin:         "https://product.example.test",
		BlobStore:            blobStore,
		TransferStore:        newMemTransferStore(),
	})
	if err != nil {
		t.Fatalf("composeProductWebBFF: %v", err)
	}

	// 1. Authenticate Web BFF session.
	loginReq := httptest.NewRequest(http.MethodPost, "https://product.example.test/web/session", nil)
	loginReq.Header.Set("Origin", "https://product.example.test")
	loginReq.Header.Set("Authorization", "Bearer good-token")
	loginRec := httptest.NewRecorder()
	composed.Web.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusCreated && loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if strings.Contains(c.Name, "session") {
			sessionCookie = c
			break
		}
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil || sessionCookie == nil || loginBody.CSRFToken == "" {
		t.Fatalf("login parse failed: cookie=%v body=%s", sessionCookie, loginRec.Body.String())
	}

	// 2. Upload payload through /web/transfers/uploads -> TransferService -> real TLS 1.3 S3 BlobStore.
	payload := []byte("end-to-end-verified-object-payload")
	sum := sha256.Sum256(payload)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	upURL := "https://product.example.test/web/transfers/uploads?workspace_id=ws_1&expected_workspace_version=1&digest=" + digest + "&size_bytes=" + strconv.Itoa(len(payload))
	upReq := httptest.NewRequest(http.MethodPost, upURL, bytes.NewReader(payload))
	upReq.AddCookie(sessionCookie)
	upReq.Header.Set("Origin", "https://product.example.test")
	upReq.Header.Set("Sec-Fetch-Site", "same-origin")
	upReq.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	upReq.Header.Set("Idempotency-Key", "idem-s3-e2e-1")
	upReq.Header.Set("Content-Length", strconv.Itoa(len(payload)))
	upReq.ContentLength = int64(len(payload))
	upRec := httptest.NewRecorder()
	composed.Web.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated && upRec.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", upRec.Code, upRec.Body.String())
	}

	// Verify object landed in S3 under content-addressed objects/<hex>.blob and staging was cleaned up.
	s3Mu.Lock()
	defer s3Mu.Unlock()
	wantObjKey := "sandbox-e2e-blobs/blobs/objects/" + hex.EncodeToString(sum[:]) + ".blob"
	if got, ok := s3Objects[wantObjKey]; !ok || !bytes.Equal(got, payload) {
		t.Fatalf("S3 object %q missing or mismatched (keys=%d)", wantObjKey, len(s3Objects))
	}
	if len(s3Objects) != 1 {
		t.Fatalf("expected staging object cleaned up leaving 1 final blob, got %d keys", len(s3Objects))
	}
}

func TestBuildProductProductionWebBFFLoadsPrivateKeyAndRejectsUnsafeFiles(t *testing.T) {
	// Disabled returns (nil, nil).
	composed, err := buildProductProductionWebBFF(config.ProductWebConfig{}, productCompositionInputs{})
	if err != nil || composed != nil {
		t.Fatalf("disabled web BFF = (%v, %v), want (nil, nil)", composed, err)
	}

	dir := t.TempDir()
	hexKeyPath := filepath.Join(dir, "web-session.key")
	if err := os.WriteFile(hexKeyPath, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	auth := productCompositionTestAuth{tokens: map[string]string{"tok": "tenant-a"}}
	inputs := productCompositionInputs{ProductAPI: api, Authenticator: auth}

	composed, err = buildProductProductionWebBFF(config.ProductWebConfig{
		Enabled:        true,
		PublicOrigin:   "https://product.example.test",
		SessionKeyFile: hexKeyPath,
	}, inputs)
	if err != nil || composed == nil || composed.Web == nil {
		t.Fatalf("valid 64-hex key web BFF = (%v, %v)", composed, err)
	}

	// World-readable 0644 key file must fail closed.
	worldPath := filepath.Join(dir, "world.key")
	if err := os.WriteFile(worldPath, bytes.Repeat([]byte{0x42}, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := buildProductProductionWebBFF(config.ProductWebConfig{
		Enabled:        true,
		PublicOrigin:   "https://product.example.test",
		SessionKeyFile: worldPath,
	}, inputs); err == nil {
		t.Fatal("expected error for 0644 session key file")
	}

	// Short key file must fail closed.
	shortPath := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortPath, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildProductProductionWebBFF(config.ProductWebConfig{
		Enabled:        true,
		PublicOrigin:   "https://product.example.test",
		SessionKeyFile: shortPath,
	}, inputs); err == nil {
		t.Fatal("expected error for short session key file")
	}
}

type compDummyCatalogStore struct{}

func (compDummyCatalogStore) PublishArtifact(context.Context, product.PublishArtifactCommand) (product.Artifact, error) {
	return product.Artifact{}, product.ErrCapabilityUnsupported
}
func (compDummyCatalogStore) ListArtifacts(context.Context, string, product.ActorRef, string, string, int) (product.ArtifactPage, error) {
	return product.ArtifactPage{}, nil
}
func (compDummyCatalogStore) GetArtifact(context.Context, string, product.ActorRef, string) (product.Artifact, error) {
	return product.Artifact{}, product.ErrNotFound
}
func (compDummyCatalogStore) StartRecording(context.Context, product.StartRecordingCommand) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrCapabilityUnsupported
}
func (compDummyCatalogStore) GetRecording(context.Context, string, product.ActorRef, string) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrNotFound
}
func (compDummyCatalogStore) ListRecordings(context.Context, string, product.ActorRef, string, string, int) (product.RecordingPage, error) {
	return product.RecordingPage{}, nil
}
func (compDummyCatalogStore) AppendRecordingSegment(context.Context, string, string, int64, string, string, string, int64, time.Time, time.Time) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrCapabilityUnsupported
}
func (compDummyCatalogStore) FinalizeRecording(context.Context, string, string, string, int64, time.Time) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrCapabilityUnsupported
}
func (compDummyCatalogStore) FailRecording(context.Context, string, product.ActorRef, string, time.Time) error {
	return product.ErrCapabilityUnsupported
}
func (compDummyCatalogStore) LeaseExpiredRecordings(context.Context, int) ([]product.RecordingCleanup, error) {
	return nil, nil
}
func (compDummyCatalogStore) MarkRecordingDeleted(context.Context, string, string, time.Time) error {
	return nil
}

type compUnfencedContentStore struct{}

func (compUnfencedContentStore) CreateKeyReference(context.Context, string, string) (string, error) {
	return "kref", nil
}
func (compUnfencedContentStore) PutSegment(context.Context, string, string, string, int64, []byte) (string, error) {
	return "ref", nil
}
func (compUnfencedContentStore) ReadSegment(context.Context, string, string, string, int64, string) ([]byte, error) {
	return nil, product.ErrNotFound
}
func (compUnfencedContentStore) DeleteSegments(context.Context, string, string, string, []string) error {
	return nil
}
func (compUnfencedContentStore) DeleteRecording(context.Context, string, string, string) error {
	return nil
}

type compFencedContentStore struct{ compUnfencedContentStore }

func (compFencedContentStore) FenceRecording(context.Context, string, string) error { return nil }

type compNoopRedactor struct{}

func (compNoopRedactor) Redact(_ context.Context, b []byte) ([]byte, error) { return b, nil }

func TestComposeProductWebBFF_RecordingRequiresErasureFencer(t *testing.T) {
	base := func(content product.RecordingContentStore) productCompositionInputs {
		return productCompositionInputs{
			Capabilities:         config.ProductCapabilitiesConfig{Recording: true},
			ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			Authenticator:        productCompositionTestAuth{tokens: map[string]string{"tok": "tenant-a"}},
			SessionEncryptionKey: bytes.Repeat([]byte{0x11}, 32),
			PublicOrigin:         "https://product.example.test",
			CatalogStore:         compDummyCatalogStore{},
			RecordingContent:     content,
			Redactor:             compNoopRedactor{},
		}
	}

	if _, err := composeProductWebBFF(base(compUnfencedContentStore{})); err == nil {
		t.Fatal("expected composeProductWebBFF to fail closed when RecordingContent lacks RecordingErasureFencer")
	}
	composed, err := composeProductWebBFF(base(compFencedContentStore{}))
	if err != nil || composed == nil || composed.Recordings == nil {
		t.Fatalf("expected fenced RecordingContent to compose cleanly, got (%v, %v)", composed, err)
	}
}

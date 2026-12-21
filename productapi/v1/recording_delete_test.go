package productapiv1

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

type deleteTestIdemEntry struct {
	digest      [32]byte
	recordingID string
}

type recordingDeleteTestStore struct {
	mu          sync.Mutex
	records     map[string]*product.RecordingRecord
	idempotency map[string]deleteTestIdemEntry
}

func (s *recordingDeleteTestStore) PublishArtifact(context.Context, product.PublishArtifactCommand) (product.Artifact, error) {
	return product.Artifact{}, product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) ListArtifacts(context.Context, string, product.ActorRef, string, string, int) (product.ArtifactPage, error) {
	return product.ArtifactPage{}, product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) GetArtifact(context.Context, string, product.ActorRef, string) (product.Artifact, error) {
	return product.Artifact{}, product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) StartRecording(context.Context, product.StartRecordingCommand) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) GetRecording(_ context.Context, tenantID string, _ product.ActorRef, recordingID string) (product.RecordingRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[tenantID+"\x00"+recordingID]
	if !ok {
		return product.RecordingRecord{}, product.ErrNotFound
	}
	return *r, nil
}
func (s *recordingDeleteTestStore) ListRecordings(context.Context, string, product.ActorRef, string, string, int) (product.RecordingPage, error) {
	return product.RecordingPage{}, nil
}
func (s *recordingDeleteTestStore) AppendRecordingSegment(context.Context, string, string, int64, string, string, string, int64, time.Time, time.Time) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) FinalizeRecording(context.Context, string, string, string, int64, time.Time) (product.RecordingRecord, error) {
	return product.RecordingRecord{}, product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) FailRecording(context.Context, string, product.ActorRef, string, time.Time) error {
	return product.ErrCapabilityUnsupported
}
func (s *recordingDeleteTestStore) LeaseExpiredRecordings(context.Context, int) ([]product.RecordingCleanup, error) {
	return nil, nil
}
func (s *recordingDeleteTestStore) MarkRecordingDeleted(context.Context, string, string, time.Time) error {
	return nil
}

func (s *recordingDeleteTestStore) BeginRecordingErasure(_ context.Context, cmd product.RecordingErasureCommand) (product.RecordingErasurePlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idemKey := ""
	if cmd.IdempotencyKey != "" {
		if s.idempotency == nil {
			s.idempotency = make(map[string]deleteTestIdemEntry)
		}
		idemKey = cmd.TenantID + "\x00" + string(cmd.Actor.Type) + "\x00" + cmd.Actor.ID + "\x00DELETE\x00" + cmd.Path + "\x00" + cmd.IdempotencyKey
		if existing, ok := s.idempotency[idemKey]; ok {
			if subtle.ConstantTimeCompare(existing.digest[:], cmd.RequestDigest[:]) != 1 || existing.recordingID != cmd.RecordingID {
				return product.RecordingErasurePlan{}, product.ErrIdempotencyConflict
			}
		}
	}
	r, ok := s.records[cmd.TenantID+"\x00"+cmd.RecordingID]
	if !ok {
		return product.RecordingErasurePlan{}, product.ErrNotFound
	}
	if r.Type == "audit" {
		return product.RecordingErasurePlan{}, product.ErrForbidden
	}
	if idemKey != "" {
		if _, exists := s.idempotency[idemKey]; !exists {
			s.idempotency[idemKey] = deleteTestIdemEntry{digest: cmd.RequestDigest, recordingID: cmd.RecordingID}
		}
	}
	if r.State == "deleted" {
		return product.RecordingErasurePlan{Recording: r.Recording, KeyReference: r.KeyReference, AlreadyDeleted: true}, nil
	}
	r.State = "expired"
	return product.RecordingErasurePlan{Recording: r.Recording, KeyReference: r.KeyReference, AlreadyDeleted: false}, nil
}

func (s *recordingDeleteTestStore) CompleteRecordingErasure(_ context.Context, tenantID, recordingID string, _ time.Time) (product.Recording, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[tenantID+"\x00"+recordingID]
	if !ok {
		return product.Recording{}, product.ErrNotFound
	}
	r.State = "deleted"
	r.SizeBytes = 0
	r.Digest = ""
	return r.Recording, nil
}

func (s *recordingDeleteTestStore) ListWorkspaceActiveRecordings(context.Context, string, product.ActorRef, string, int) ([]product.Recording, error) {
	return nil, nil
}
func (s *recordingDeleteTestStore) CountWorkspaceActiveRecordings(context.Context, string, product.ActorRef, string) (int, error) {
	return 0, nil
}

type recordingDeleteTestContent struct {
	mu        sync.Mutex
	deleteErr error
	deleted   map[string]int
}

func (c *recordingDeleteTestContent) CreateKeyReference(context.Context, string, string) (string, error) {
	return "kref", nil
}
func (c *recordingDeleteTestContent) PutSegment(context.Context, string, string, string, int64, []byte) (string, error) {
	return "", product.ErrCapabilityUnsupported
}
func (c *recordingDeleteTestContent) ReadSegment(context.Context, string, string, string, int64, string) ([]byte, error) {
	return nil, product.ErrCapabilityUnsupported
}
func (c *recordingDeleteTestContent) DeleteSegments(context.Context, string, string, string, []string) error {
	return nil
}
func (c *recordingDeleteTestContent) FenceRecording(context.Context, string, string) error {
	return nil
}
func (c *recordingDeleteTestContent) DeleteRecording(_ context.Context, tenantID, recordingID, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleteErr != nil {
		return c.deleteErr
	}
	if c.deleted == nil {
		c.deleted = make(map[string]int)
	}
	c.deleted[tenantID+"\x00"+recordingID]++
	return nil
}

type deleteTestRedactor struct{}

func (deleteTestRedactor) Redact(_ context.Context, b []byte) ([]byte, error) { return b, nil }

type multiTokenAuth struct {
	principals map[string]productapi.Principal
}

func (a multiTokenAuth) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	p, ok := a.principals[token]
	if !ok {
		return productapi.Principal{}, errors.New("unauthenticated")
	}
	return p, nil
}

func TestDeleteRecordingEndpoint_AuthzIdempotencyAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	appStore := &handlerStore{
		workspace: product.Workspace{ID: "ws_1", TenantID: "tenant_a", Version: 1, CreatedAt: now, UpdatedAt: now},
	}
	ids := &handlerIDs{}
	app, err := product.NewApplication(appStore, allowSlot{}, ids)
	if err != nil {
		t.Fatalf("NewApplication: %v", err)
	}

	catStore := &recordingDeleteTestStore{
		records: map[string]*product.RecordingRecord{
			"tenant_a\x00rec_media_1": {
				Recording: product.Recording{
					ID: "rec_media_1", WorkspaceID: "ws_1", SessionID: "sess_1",
					Type: "media", State: "available", SizeBytes: 2048,
					Digest:             "sha256:0000000000000000000000000000000000000000000000000000000000000001",
					StartedAt:          now,
					CompletedAt:        now.Add(time.Minute),
					RetentionExpiresAt: now.Add(time.Hour),
				},
				TenantID:     "tenant_a",
				KeyReference: "kref_1",
			},
			"tenant_a\x00rec_media_2": {
				Recording: product.Recording{
					ID: "rec_media_2", WorkspaceID: "ws_1", SessionID: "sess_2",
					Type: "media", State: "available", SizeBytes: 1024,
					Digest:             "sha256:0000000000000000000000000000000000000000000000000000000000000002",
					StartedAt:          now,
					CompletedAt:        now.Add(time.Minute),
					RetentionExpiresAt: now.Add(time.Hour),
				},
				TenantID:     "tenant_a",
				KeyReference: "kref_2",
			},
			"tenant_a\x00rec_audit_1": {
				Recording: product.Recording{
					ID: "rec_audit_1", WorkspaceID: "ws_1", SessionID: "sess_1",
					Type: "audit", State: "available", SizeBytes: 512,
					StartedAt: now, RetentionExpiresAt: now.Add(time.Hour),
				},
				TenantID:     "tenant_a",
				KeyReference: "kref_audit",
			},
		},
	}
	content := &recordingDeleteTestContent{}
	catSvc, err := product.NewCatalogService(catStore, ids)
	if err != nil {
		t.Fatalf("NewCatalogService: %v", err)
	}
	recSvc, err := product.NewRecordingService(catStore, content, deleteTestRedactor{}, ids, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewRecordingService: %v", err)
	}

	auth := multiTokenAuth{
		principals: map[string]productapi.Principal{
			"tok-owner-a":  {TenantID: "tenant_a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_a"}, Role: productapi.RoleOwner},
			"tok-viewer-a": {TenantID: "tenant_a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_v"}, Role: productapi.RoleViewer},
			"tok-owner-b":  {TenantID: "tenant_b", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_b"}, Role: productapi.RoleOwner},
		},
	}
	handler, err := NewHandlerWithRecordings(app, nil, nil, nil, catSvc, recSvc, nil, nil, auth, ids)
	if err != nil {
		t.Fatalf("NewHandlerWithRecordings: %v", err)
	}

	doWithKey := func(token, path, idemKey string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, path, bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	do := func(token, path string, body []byte) *httptest.ResponseRecorder {
		return doWithKey(token, path, "idem-del-rec-1", body)
	}

	// 1. Unauthenticated -> 401.
	if rec := do("", "/api/v1/recordings/rec_media_1", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}
	// 2. Viewer role -> 403.
	if rec := do("tok-viewer-a", "/api/v1/recordings/rec_media_1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer role, got %d", rec.Code)
	}
	// 3. Missing or invalid Idempotency-Key -> 400.
	if rec := doWithKey("tok-owner-a", "/api/v1/recordings/rec_media_1", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without Idempotency-Key, got %d", rec.Code)
	}
	if rec := doWithKey("tok-owner-a", "/api/v1/recordings/rec_media_1", "bad key with spaces", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for whitespace Idempotency-Key, got %d", rec.Code)
	}
	// 4. Cross-tenant IDOR -> 404.
	if rec := do("tok-owner-b", "/api/v1/recordings/rec_media_1", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant delete, got %d", rec.Code)
	}
	// 4. Unexpected query or body -> 400.
	if rec := do("tok-owner-a", "/api/v1/recordings/rec_media_1?force=1", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for query params, got %d", rec.Code)
	}
	if rec := do("tok-owner-a", "/api/v1/recordings/rec_media_1", []byte(`{}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for request body, got %d", rec.Code)
	}
	// 5. Audit recording protected -> 403.
	if rec := do("tok-owner-a", "/api/v1/recordings/rec_audit_1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for audit recording delete, got %d", rec.Code)
	}
	// 6. Transient content delete failure -> 503 (never falsely reports deleted).
	content.deleteErr = errors.New("backend unavailable")
	if rec := do("tok-owner-a", "/api/v1/recordings/rec_media_1", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on content erasure error, got %d body=%s", rec.Code, rec.Body.String())
	}
	content.deleteErr = nil

	// 7. Successful owner delete -> 200 OK with state="deleted".
	rec := do("tok-owner-a", "/api/v1/recordings/rec_media_1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d body=%s", rec.Code, rec.Body.String())
	}
	var dto Recording
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode Recording DTO: %v", err)
	}
	if dto.RecordingID != "rec_media_1" || dto.State != "deleted" || (dto.SizeBytes != nil && *dto.SizeBytes != 0) || dto.Digest != "" {
		t.Fatalf("unexpected erased DTO: %+v", dto)
	}

	// 8. Idempotent repeat DELETE -> 200 OK with state="deleted".
	rec2 := do("tok-owner-a", "/api/v1/recordings/rec_media_1", nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on idempotent repeat delete, got %d", rec2.Code)
	}

	// 8b. Reusing the same Idempotency-Key for a different recording -> 409 PRODUCT_IDEMPOTENCY_CONFLICT
	// without erasing rec_media_2.
	conflictRec := doWithKey("tok-owner-a", "/api/v1/recordings/rec_media_2", "idem-del-rec-1", nil)
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on cross-recording key reuse, got %d body=%s", conflictRec.Code, conflictRec.Body.String())
	}
	if !bytes.Contains(conflictRec.Body.Bytes(), []byte("PRODUCT_IDEMPOTENCY_CONFLICT")) {
		t.Fatalf("expected PRODUCT_IDEMPOTENCY_CONFLICT body, got %s", conflictRec.Body.String())
	}
	if catStore.records["tenant_a\x00rec_media_2"].State != "available" {
		t.Fatalf("rec_media_2 state = %q after conflict, want available", catStore.records["tenant_a\x00rec_media_2"].State)
	}

	// 8c. Fresh Idempotency-Key erases rec_media_2 cleanly -> 200 OK.
	freshRec := doWithKey("tok-owner-a", "/api/v1/recordings/rec_media_2", "idem-del-rec-2", nil)
	if freshRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with fresh key, got %d body=%s", freshRec.Code, freshRec.Body.String())
	}

	// 9. Unwired RecordingService returns 422 (matching OpenAPI Unsupported response).
	handler.BindRecordings(nil)
	if recUnwired := do("tok-owner-a", "/api/v1/recordings/rec_media_1", nil); recUnwired.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when recordings service is not wired, got %d", recUnwired.Code)
	}
}

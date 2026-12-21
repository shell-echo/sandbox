package productweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

type stubErasureRecordingService struct {
	stubRecordingService
	eraseCalls int
	eraseFn    func(context.Context, string, product.ActorRef, string) (product.Recording, error)
}

func (s *stubErasureRecordingService) Erase(ctx context.Context, tenantID string, actor product.ActorRef, recordingID string) (product.Recording, error) {
	s.eraseCalls++
	return s.eraseFn(ctx, tenantID, actor, recordingID)
}

type roleTestAuthenticator struct {
	principals map[string]productapi.Principal
}

func (a roleTestAuthenticator) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	p, ok := a.principals[token]
	if !ok {
		return productapi.Principal{}, errors.New("unauthenticated")
	}
	return p, nil
}

func TestWebRecordingDelete_EnforcesOwnerRoleAndCSRF(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	recSvc := &stubErasureRecordingService{
		eraseFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string) (product.Recording, error) {
			return product.Recording{
				ID:          recordingID,
				WorkspaceID: "ws_1",
				SessionID:   "sess_1",
				Type:        "media",
				State:       "deleted",
				StartedAt:   now,
			}, nil
		},
	}

	auth := roleTestAuthenticator{
		principals: map[string]productapi.Principal{
			"tok-owner":      {TenantID: "tenant-a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_owner"}, Role: productapi.RoleOwner},
			"tok-viewer":     {TenantID: "tenant-a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_owner"}, Role: productapi.RoleViewer},
			"tok-controller": {TenantID: "tenant-a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_owner"}, Role: productapi.RoleController},
		},
	}

	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        auth,
		Recordings:           recSvc,
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// 1. Viewer with same Actor ID as workspace owner must still be rejected with 403.
	viewerCookie, viewerCSRF := loginDevelopmentWebSession(t, server, "tok-viewer")
	viewerReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", viewerCookie, viewerCSRF)
	viewerRec := httptest.NewRecorder()
	server.ServeHTTP(viewerRec, viewerReq)
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE status = %d, want 403", viewerRec.Code)
	}

	// 2. Controller with same Actor ID as workspace owner must still be rejected with 403.
	ctrlCookie, ctrlCSRF := loginDevelopmentWebSession(t, server, "tok-controller")
	ctrlReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", ctrlCookie, ctrlCSRF)
	ctrlRec := httptest.NewRecorder()
	server.ServeHTTP(ctrlRec, ctrlReq)
	if ctrlRec.Code != http.StatusForbidden {
		t.Fatalf("controller DELETE status = %d, want 403", ctrlRec.Code)
	}
	if recSvc.eraseCalls != 0 {
		t.Fatalf("non-owner calls must not invoke Erase; got %d calls", recSvc.eraseCalls)
	}

	// 3. Owner without CSRF must be rejected with 403.
	ownerCookie, ownerCSRF := loginDevelopmentWebSession(t, server, "tok-owner")
	noCSRFReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", ownerCookie, "bad-csrf")
	noCSRFRec := httptest.NewRecorder()
	server.ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("owner DELETE with bad CSRF status = %d, want 403", noCSRFRec.Code)
	}

	// 4. Owner with valid CSRF succeeds with 200 OK and state="deleted".
	okReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", ownerCookie, ownerCSRF)
	okRec := httptest.NewRecorder()
	server.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("owner DELETE status = %d, body = %s", okRec.Code, okRec.Body.String())
	}
	var dto recordingDTO
	if err := json.Unmarshal(okRec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode dto: %v", err)
	}
	if dto.RecordingID != "rec_01" || dto.State != "deleted" {
		t.Fatalf("unexpected delete response dto: %+v", dto)
	}
}

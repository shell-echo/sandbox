package supervisor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
)

func TestSupervisorBlocksExecAndFileWritesWhenNotReady(t *testing.T) {
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("caller key: %v", err)
	}
	_, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}

	dir := t.TempDir()
	wsDir := filepath.Join(dir, "workspace")
	sup, err := NewServer(Config{
		InstanceID:     "inst-ready-gate",
		PodUID:         "uid-ready-gate",
		BootGeneration: "boot-1",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   wsDir,
		StagingDir:     filepath.Join(dir, "staging"),
		StateDir:       filepath.Join(dir, "state"),
		InitialReady:   false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer sup.Close()
	sup.Probes().SetState(podboot.StateRestoreReady)

	signAndSend := func(method, target string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set(podboot.HeaderPodUID, "uid-ready-gate")
		if _, err := podboot.SignRequest(req, body, "inst-ready-gate", "boot-1", callerPriv, time.Now().UTC()); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		rec := httptest.NewRecorder()
		sup.Handler().ServeHTTP(rec, req)
		return rec
	}

	// H-09: Regular file write MUST be rejected with 409 while in StateRestoreReady!
	wRec := signAndSend(http.MethodPut, "/v1/files/write?path=escape.txt", []byte("blocked"))
	if wRec.Code != http.StatusConflict {
		t.Fatalf("H-09: expected 409 on file write in restore_ready state, got %d %s", wRec.Code, wRec.Body.String())
	}

	// H-09: Exec MUST be rejected with 409 while in StateRestoreReady!
	eRec := signAndSend(http.MethodPost, "/v1/exec", []byte(`{"operation_id":"op-1","command":"id"}`))
	if eRec.Code != http.StatusConflict {
		t.Fatalf("H-09: expected 409 on exec in restore_ready state, got %d %s", eRec.Code, eRec.Body.String())
	}

	// Promoting to StateReady opens writes cleanly.
	sRec := signAndSend(http.MethodPost, "/v1/state", []byte(`{"state":"ready"}`))
	if sRec.Code != http.StatusOK {
		t.Fatalf("promote state ready failed: %d %s", sRec.Code, sRec.Body.String())
	}
	wRec2 := signAndSend(http.MethodPut, "/v1/files/write?path=allowed.txt", []byte("ok"))
	if wRec2.Code != http.StatusOK {
		t.Fatalf("expected file write to succeed in ready state, got %d %s", wRec2.Code, wRec2.Body.String())
	}
}

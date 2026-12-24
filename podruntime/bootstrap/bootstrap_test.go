package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bs-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "b.sock")
}

func TestListenOnceAndDialOnceUnlinksSocketImmediately(t *testing.T) {
	sock := shortSocketPath(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverErrCh := make(chan error, 1)
	var serverConn io.ReadWriteCloser
	go func() {
		conn, err := ListenOnce(ctx, sock, "boot-42", "secret-token")
		serverConn = conn
		serverErrCh <- err
	}()

	// Wait briefly for socket creation.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	clientConn, err := DialOnce(ctx, sock, "boot-42", "secret-token")
	if err != nil {
		t.Fatalf("DialOnce: %v", err)
	}
	defer clientConn.Close()

	if err := <-serverErrCh; err != nil {
		t.Fatalf("ListenOnce: %v", err)
	}
	defer serverConn.Close()

	// Socket file must already be unlinked; a second dial must fail.
	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected bootstrap socket to be unlinked, stat err=%v", err)
	}
	if _, err := DialOnce(ctx, sock, "boot-42", "secret-token"); err == nil {
		t.Fatalf("expected second DialOnce to fail after listener unlink")
	}
}

func TestListenOnceRejectsWrongTokenOrBootGen(t *testing.T) {
	sock := shortSocketPath(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, err := ListenOnce(ctx, sock, "boot-expected", "token-expected")
		errCh <- err
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := DialOnce(ctx, sock, "boot-expected", "wrong-token")
	if err == nil {
		_ = conn.Close()
	}
	if err := <-errCh; !errors.Is(err, ErrHandshakeMismatch) {
		t.Fatalf("expected ErrHandshakeMismatch, got %v", err)
	}
}

func TestAuthenticatorMutualSigningReplayAndTamperProtection(t *testing.T) {
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate caller key: %v", err)
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}

	fixedNow := time.Unix(1_700_000_000, 0).UTC()
	auth, err := NewAuthenticator(AuthConfig{
		InstanceID:     "inst-1",
		BootGeneration: "boot-1",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		MaxClockSkew:   30 * time.Second,
		Now:            func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	handler := auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(append([]byte("echo:"), body...))
	}))

	// 1. Valid request & mutual response verification.
	payload := []byte(`{"cmd":"echo ok"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/exec?mode=sync", bytes.NewReader(payload))
	nonce, err := SignRequest(req, payload, "inst-1", "boot-1", callerPriv, fixedNow)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	resp := rec.Result()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated || string(respBody) != `echo:{"cmd":"echo ok"}` {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(respBody))
	}
	if err := VerifyResponse(resp, respBody, nonce, "inst-1", "boot-1", serverPub); err != nil {
		t.Fatalf("VerifyResponse valid failed: %v", err)
	}
	if err := VerifyResponse(resp, []byte("tampered"), nonce, "inst-1", "boot-1", serverPub); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected tampered response body to fail verification, got %v", err)
	}

	// 2. Exact replay with same nonce must return 409 Conflict.
	replayReq := httptest.NewRequest(http.MethodPost, "/v1/exec?mode=sync", bytes.NewReader(payload))
	replayReq.Header = req.Header.Clone()
	replayRec := httptest.NewRecorder()
	handler.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replay, got %d", replayRec.Code)
	}

	// 3. Tampered body must return 401.
	tamperedReq := httptest.NewRequest(http.MethodPost, "/v1/exec?mode=sync", bytes.NewReader([]byte(`{"cmd":"rm -rf /"}`)))
	if _, err := SignRequest(tamperedReq, payload, "inst-1", "boot-1", callerPriv, fixedNow); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	tamperedRec := httptest.NewRecorder()
	handler.ServeHTTP(tamperedRec, tamperedReq)
	if tamperedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered body, got %d", tamperedRec.Code)
	}

	// 4. Tampered query string must return 401.
	queryReq := httptest.NewRequest(http.MethodPost, "/v1/exec?mode=sync", bytes.NewReader(payload))
	if _, err := SignRequest(queryReq, payload, "inst-1", "boot-1", callerPriv, fixedNow); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	queryReq.URL.RawQuery = "mode=tampered"
	queryRec := httptest.NewRecorder()
	handler.ServeHTTP(queryRec, queryReq)
	if queryRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered query, got %d", queryRec.Code)
	}

	// 5. Expired timestamp must return 401.
	expiredReq := httptest.NewRequest(http.MethodPost, "/v1/exec", bytes.NewReader(payload))
	if _, err := SignRequest(expiredReq, payload, "inst-1", "boot-1", callerPriv, fixedNow.Add(-2*time.Minute)); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	expiredRec := httptest.NewRecorder()
	handler.ServeHTTP(expiredRec, expiredReq)
	if expiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired timestamp, got %d", expiredRec.Code)
	}

	// 6. Wrong boot_generation must return 401.
	wrongBootReq := httptest.NewRequest(http.MethodPost, "/v1/exec", bytes.NewReader(payload))
	if _, err := SignRequest(wrongBootReq, payload, "inst-1", "boot-stale", callerPriv, fixedNow); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	wrongBootRec := httptest.NewRecorder()
	handler.ServeHTTP(wrongBootRec, wrongBootReq)
	if wrongBootRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong boot_generation, got %d", wrongBootRec.Code)
	}
}

func TestProbeControllerSeparatedStates(t *testing.T) {
	probes := NewProbeController("boot-9")
	h := probes.Handler()

	check := func(path string, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Fatalf("state=%s GET %s: got %d want %d", probes.State(), path, rec.Code, want)
		}
	}

	// Initializing: only /livez is 200.
	check("/livez", http.StatusOK)
	check("/restore-ready", http.StatusServiceUnavailable)
	check("/readyz", http.StatusServiceUnavailable)

	// RestoreReady: /livez and /restore-ready are 200; /readyz stays 503.
	probes.SetState(StateRestoreReady)
	check("/livez", http.StatusOK)
	check("/restore-ready", http.StatusOK)
	check("/readyz", http.StatusServiceUnavailable)

	// Hydrating: /livez stays 200 (never killed during long restore).
	probes.SetState(StateHydrating)
	check("/livez", http.StatusOK)
	check("/restore-ready", http.StatusServiceUnavailable)
	check("/readyz", http.StatusServiceUnavailable)

	// Ready: all three return 200.
	probes.SetState(StateReady)
	check("/livez", http.StatusOK)
	check("/restore-ready", http.StatusOK)
	check("/readyz", http.StatusOK)

	// Quarantined: /livez stays 200 for diagnosis, /readyz and /restore-ready drop to 503.
	probes.SetState(StateQuarantined)
	check("/livez", http.StatusOK)
	check("/restore-ready", http.StatusServiceUnavailable)
	check("/readyz", http.StatusServiceUnavailable)
}

func TestAuthenticatorRangeHeaderSigningAndReplayCapacity429(t *testing.T) {
	callerPub, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	fixedNow := time.Unix(1_700_000_000, 0).UTC()

	auth, err := NewAuthenticator(AuthConfig{
		InstanceID:       "inst-r",
		BootGeneration:   "boot-r",
		CallerPubKey:     callerPub,
		ServerPrivKey:    serverPriv,
		MaxReplayEntries: 2,
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	h := auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Total-Size", "1024")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("chunk"))
	}))

	// Tampered Range header must fail 401.
	req := httptest.NewRequest(http.MethodGet, "/v1/files/stream?path=a", nil)
	req.Header.Set("Range", "bytes=0-10")
	if _, err := SignRequest(req, nil, "inst-r", "boot-r", callerPriv, fixedNow); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	req.Header.Set("Range", "bytes=0-999")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered Range header, got %d", rec.Code)
	}

	// Fill replay capacity (2) -> 3rd unique request gets 429 (not 409).
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/v1/files/stream?path=a", nil)
		nonce, _ := SignRequest(r, nil, "inst-r", "boot-r", callerPriv, fixedNow)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i < 2 {
			if w.Code != http.StatusPartialContent {
				t.Fatalf("req %d expected 206, got %d", i, w.Code)
			}
			resp := w.Result()
			body, _ := io.ReadAll(resp.Body)
			if err := VerifyResponse(resp, body, nonce, "inst-r", "boot-r", serverPub); err != nil {
				t.Fatalf("valid response verify failed: %v", err)
			}
			resp.Header.Set("X-Total-Size", "999999")
			if err := VerifyResponse(resp, body, nonce, "inst-r", "boot-r", serverPub); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("expected tampered X-Total-Size to fail VerifyResponse, got %v", err)
			}
		} else if w.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 when replay cache full, got %d", w.Code)
		}
	}
}

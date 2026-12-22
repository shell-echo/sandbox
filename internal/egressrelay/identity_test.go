package egressrelay

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOAuth2M2MSecretSourceCachesAndRefreshes(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_id") != "cid-1" || r.Form.Get("client_secret") != "csec-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"access_token":"tok-v1","expires_in":120}`))
		} else {
			_, _ = w.Write([]byte(`{"access_token":"tok-v2","expires_in":120}`))
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	src, err := NewOAuth2M2MSecretSource(OAuth2M2MConfig{
		TokenURL:      srv.URL + "/oauth/token",
		ClientID:      "cid-1",
		ClientSecret:  &StaticSecretSource{SourceID: "sec-1", Value: "csec-1"},
		Scopes:        []string{"read:docs"},
		AllowInsecure: true,
		HTTPClient:    srv.Client(),
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOAuth2M2MSecretSource: %v", err)
	}

	tok1, err := src.Load(context.Background())
	if err != nil || tok1 != "tok-v1" {
		t.Fatalf("Load 1 = (%q, %v)", tok1, err)
	}
	tok2, err := src.Load(context.Background())
	if err != nil || tok2 != "tok-v1" || calls.Load() != 1 {
		t.Fatalf("expected cached token on Load 2, got (%q, %v) calls=%d", tok2, err, calls.Load())
	}

	now = now.Add(100 * time.Second)
	tok3, err := src.Load(context.Background())
	if err != nil || tok3 != "tok-v2" || calls.Load() != 2 {
		t.Fatalf("expected refreshed tok-v2, got (%q, %v) calls=%d", tok3, err, calls.Load())
	}
}

func TestSigV4RequestSignerEnforcesSessionPolicyAndReSigns(t *testing.T) {
	signer, err := NewSigV4RequestSigner(
		SigV4SessionPolicy{
			AllowedHost:         "s3.us-east-1.amazonaws.com",
			Region:              "us-east-1",
			Service:             "s3",
			AllowedMethods:      []string{"GET"},
			AllowedPathPrefixes: []string{"/my-bucket/task-42/"},
		},
		&StaticCloudCredentials{
			SourceID: "sts-1",
			Creds: CloudSTSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				SessionToken:    "sts-session-token-1",
			},
		},
		func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) },
	)
	if err != nil {
		t.Fatalf("NewSigV4RequestSigner: %v", err)
	}

	// Allowed GET within narrowed prefix succeeds and strips dummy auth.
	okReq, _ := http.NewRequest(http.MethodGet, "https://s3.us-east-1.amazonaws.com/my-bucket/task-42/data.csv?list-type=2", nil)
	okReq.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=DUMMY/...")
	if err := signer.ReSignRequest(context.Background(), okReq, nil); err != nil {
		t.Fatalf("ReSignRequest allowed: %v", err)
	}
	auth := okReq.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261222/us-east-1/s3/aws4_request") {
		t.Fatalf("unexpected Authorization header: %q", auth)
	}
	if okReq.Header.Get("X-Amz-Security-Token") != "sts-session-token-1" {
		t.Fatalf("missing STS security token header")
	}

	// Disallowed prefix fails closed with ErrSessionPolicyDenied.
	badPrefixReq, _ := http.NewRequest(http.MethodGet, "https://s3.us-east-1.amazonaws.com/my-bucket/task-99/secret.csv", nil)
	if err := signer.ReSignRequest(context.Background(), badPrefixReq, nil); !errors.Is(err, ErrSessionPolicyDenied) {
		t.Fatalf("expected ErrSessionPolicyDenied for cross-task prefix, got %v", err)
	}

	// Disallowed method (PUT) fails closed.
	badMethodReq, _ := http.NewRequest(http.MethodPut, "https://s3.us-east-1.amazonaws.com/my-bucket/task-42/data.csv", nil)
	if err := signer.ReSignRequest(context.Background(), badMethodReq, []byte("x")); !errors.Is(err, ErrSessionPolicyDenied) {
		t.Fatalf("expected ErrSessionPolicyDenied for PUT, got %v", err)
	}
}

func TestOAuth3LOBrokerPKCESessionBindingAndDeviceCode(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	broker := NewOAuth3LOBroker(func() time.Time { return now })
	if err := broker.RegisterProvider(OAuth3LOProviderConfig{
		ProviderID:       "github",
		ClientID:         "gh-client-1",
		AuthorizationURL: "https://github.com/login/oauth/authorize",
		VerificationURI:  "https://github.com/login/device",
		CallbackURL:      "https://sandbox.example.com/oauth/callback",
		AllowedScopes:    []string{"repo:read", "user:email"},
	}); err != nil {
		t.Fatalf("RegisterProvider: %v", err)
	}

	// 1. Unconsented user gets structured ResourceAuthorizationRequiredError with PKCE S256.
	_, err := broker.ResolveOrInitiatePKCE("tenant-a", "user-alice", "github", []string{"repo:read"})
	var authReq *ResourceAuthorizationRequiredError
	if !errors.As(err, &authReq) {
		t.Fatalf("expected ResourceAuthorizationRequiredError, got %v", err)
	}
	if !strings.Contains(authReq.AuthorizationURL, "code_challenge_method=S256") || authReq.SessionURI == "" {
		t.Fatalf("invalid PKCE auth challenge: %+v", authReq)
	}

	// 2. CSRF attempt by a different user fails closed with ErrSessionBindingMismatch.
	if err := broker.CompleteResourceTokenAuth(authReq.SessionURI, "tenant-a", "user-mallory", authReq.State, "gho_stolen", 10*time.Minute); !errors.Is(err, ErrSessionBindingMismatch) {
		t.Fatalf("expected ErrSessionBindingMismatch for wrong user, got %v", err)
	}

	// 3. Valid completion binds short-lived access token; subsequent resolve succeeds.
	if err := broker.CompleteResourceTokenAuth(authReq.SessionURI, "tenant-a", "user-alice", authReq.State, "gho_valid_1", 10*time.Minute); err != nil {
		t.Fatalf("CompleteResourceTokenAuth: %v", err)
	}
	tok, err := broker.ResolveOrInitiatePKCE("tenant-a", "user-alice", "github", []string{"repo:read"})
	if err != nil || tok != "gho_valid_1" {
		t.Fatalf("expected resolved token gho_valid_1, got (%q, %v)", tok, err)
	}

	// 4. Headless RFC 8628 DeviceCode flow.
	devReq, err := broker.StartDeviceAuthorization("tenant-a", "user-bob", "github", []string{"user:email"})
	if err != nil || devReq.UserCode == "" || devReq.VerificationURI != "https://github.com/login/device" {
		t.Fatalf("StartDeviceAuthorization: %+v err=%v", devReq, err)
	}
	if err := broker.CompleteResourceTokenAuth(devReq.SessionURI, "tenant-a", "user-bob", devReq.UserCode, "gho_dev_1", 10*time.Minute); err != nil {
		t.Fatalf("complete device code: %v", err)
	}
	devTok, err := broker.ResolveOrInitiatePKCE("tenant-a", "user-bob", "github", []string{"user:email"})
	if err != nil || devTok != "gho_dev_1" {
		t.Fatalf("expected device token gho_dev_1, got (%q, %v)", devTok, err)
	}
}

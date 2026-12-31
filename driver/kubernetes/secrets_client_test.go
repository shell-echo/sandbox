package kubernetes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRESTClientSecretsCRUDAndSanitizedErrors(t *testing.T) {
	var (
		mu      sync.Mutex
		secrets = make(map[string]map[string]any)
	)
	const canarySecretValue = "SUPER_SECRET_PRIVATE_KEY_MATERIAL_98765"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/sandbox-prod/secrets":
			var obj map[string]any
			if err := json.Unmarshal(body, &obj); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			meta := obj["metadata"].(map[string]any)
			name := meta["name"].(string)
			mu.Lock()
			if _, exists := secrets[name]; exists {
				mu.Unlock()
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"secret already exists: ` + canarySecretValue + `"}`))
				return
			}
			secrets[name] = obj
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(obj)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/sandbox-prod/secrets/"):
			name := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/sandbox-prod/secrets/")
			if name == "forbidden-sec" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"denied with raw body ` + canarySecretValue + `"}`))
				return
			}
			if name == "bad-b64-sec" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"metadata":{"name":"bad-b64-sec","namespace":"sandbox-prod"},"data":{"server.priv":"!!!NOT_BASE64_` + canarySecretValue + `"}}`))
				return
			}
			mu.Lock()
			obj, ok := secrets[name]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(obj)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/sandbox-prod/secrets/"):
			name := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/sandbox-prod/secrets/")
			if name == "server-err-sec" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"internal ` + canarySecretValue + `"}`))
				return
			}
			mu.Lock()
			_, ok := secrets[name]
			delete(secrets, name)
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"Success"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := NewRESTClient(RESTClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "test-sa-token",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewRESTClient: %v", err)
	}

	ctx := context.Background()
	wantSpec := SecretSpec{
		Name:      "sbx-auth-0123456789abcdef",
		Namespace: "sandbox-prod",
		Labels: map[string]string{
			LabelManaged:      "true",
			LabelControllerID: "ctrl-1",
		},
		Immutable: true,
		Data: map[string][]byte{
			"caller.pub":  []byte("pub-bytes"),
			"server.priv": []byte(canarySecretValue),
		},
	}

	// 1. CreateSecret encodes Data as base64 and sets immutable=true.
	if err := cli.CreateSecret(ctx, wantSpec); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	mu.Lock()
	stored := secrets[wantSpec.Name]
	mu.Unlock()
	if stored["immutable"] != true {
		t.Fatalf("expected immutable=true, got %#v", stored["immutable"])
	}
	wireData := stored["data"].(map[string]any)
	if wireData["server.priv"] != base64.StdEncoding.EncodeToString([]byte(canarySecretValue)) {
		t.Fatalf("wire secret value was not base64 encoded")
	}

	// 2. Duplicate CreateSecret returns ErrSecretAlreadyExists without leaking body.
	if err := cli.CreateSecret(ctx, wantSpec); !errors.Is(err, ErrSecretAlreadyExists) {
		t.Fatalf("expected ErrSecretAlreadyExists, got %v", err)
	} else if strings.Contains(err.Error(), canarySecretValue) {
		t.Fatalf("CreateSecret error leaked secret material: %v", err)
	}

	// 3. GetSecret decodes raw bytes and preserves metadata/labels/immutable.
	got, err := cli.GetSecret(ctx, "sandbox-prod", wantSpec.Name)
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if !got.Immutable || got.Labels[LabelManaged] != "true" || !bytes.Equal(got.Data["server.priv"], []byte(canarySecretValue)) {
		t.Fatalf("GetSecret mismatch: %+v", got)
	}

	// 4. Sanitized errors on 403, corrupt base64, 404, 500 NEVER echo secret data.
	if _, err := cli.GetSecret(ctx, "sandbox-prod", "forbidden-sec"); !errors.Is(err, ErrAPIAuthDenied) || strings.Contains(err.Error(), canarySecretValue) {
		t.Fatalf("expected sanitized ErrAPIAuthDenied, got %v", err)
	}
	if _, err := cli.GetSecret(ctx, "sandbox-prod", "bad-b64-sec"); err == nil || strings.Contains(err.Error(), canarySecretValue) {
		t.Fatalf("expected sanitized base64 decode error without leaking value, got %v", err)
	}
	if err := cli.DeleteSecret(ctx, "sandbox-prod", "server-err-sec"); err == nil || strings.Contains(err.Error(), canarySecretValue) {
		t.Fatalf("expected sanitized 500 error without leaking body, got %v", err)
	}

	// 5. DeleteSecret succeeds and second delete returns ErrSecretNotFound.
	if err := cli.DeleteSecret(ctx, "sandbox-prod", wantSpec.Name); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if err := cli.DeleteSecret(ctx, "sandbox-prod", wantSpec.Name); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound on second delete, got %v", err)
	}
	if _, err := cli.GetSecret(ctx, "sandbox-prod", wantSpec.Name); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound after delete, got %v", err)
	}

	// 6. Invalid inputs fail closed before HTTP round-trip.
	if err := cli.CreateSecret(ctx, SecretSpec{Name: "INVALID_NAME", Namespace: "sandbox-prod", Data: map[string][]byte{"k": []byte("v")}}); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("expected ErrInvalidSecret for invalid name, got %v", err)
	}
	if err := cli.CreateSecret(ctx, SecretSpec{Name: "valid-name", Namespace: "sandbox-prod", Data: nil}); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("expected ErrInvalidSecret for empty data, got %v", err)
	}
	if err := cli.CreateSecret(ctx, SecretSpec{Name: "valid-name", Namespace: "sandbox-prod", Data: map[string][]byte{"../escape": []byte("v")}}); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("expected ErrInvalidSecret for unsafe key, got %v", err)
	}
}

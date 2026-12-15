//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2VaultBootstrapConfiguresAllPKIAndMaterialRolesFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test Vault PKI/KV/Role bootstrap against real ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}

	var mu sync.Mutex
	seenPaths := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "s6-test-root" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		mu.Lock()
		seenPaths[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/health":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"initialized":true,"sealed":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/pki/root/generate/internal":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"certificate": "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n",
					"issuer_id":   "3d24b01e-81e2-42ac-a6d6-6203166d15ad",
				},
			})
		case strings.HasPrefix(r.URL.Path, "/v1/sys/mounts/"),
			r.URL.Path == "/v1/pki/config/crl",
			r.URL.Path == "/v1/pki/config/issuers",
			strings.HasPrefix(r.URL.Path, "/v1/pki/roles/"),
			strings.HasPrefix(r.URL.Path, "/v1/sys/policies/acl/"),
			strings.HasPrefix(r.URL.Path, "/v1/auth/token/roles/"),
			strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := bootstrapSlice6V2Vault(
		context.Background(),
		srv.Client(),
		srv.URL,
		"s6-test-root",
		profile,
		"0123456789abcdef0123456789abcdef",
	)
	if err != nil {
		t.Fatalf("bootstrapSlice6V2Vault: %v", err)
	}
	if res.PKIIssuerID != "3d24b01e-81e2-42ac-a6d6-6203166d15ad" || !strings.Contains(res.PKIRootCertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected PKI root result: issuer=%q certLen=%d", res.PKIIssuerID, len(res.PKIRootCertPEM))
	}
	if len(res.PKIRoles) < 10 {
		t.Fatalf("expected >= 10 PKI roles, got %d", len(res.PKIRoles))
	}
	if len(res.ACLPolicies) != 12 || len(res.ScopedTokenRoles) != 12 {
		t.Fatalf("expected 12 ACL policies & scoped token roles (cert-controller + 11 material agents), got %d / %d",
			len(res.ACLPolicies), len(res.ScopedTokenRoles))
	}
	if len(res.SeededKVSecretPaths) < 11 {
		t.Fatalf("expected >= 11 seeded KV v2 secret paths, got %d", len(res.SeededKVSecretPaths))
	}

	// Verify fail-closed on Vault auth failure.
	if _, err := bootstrapSlice6V2Vault(context.Background(), srv.Client(), srv.URL, "wrong-token", profile, "0123456789abcdef0123456789abcdef"); err == nil {
		t.Fatalf("expected bootstrapSlice6V2Vault to fail closed on wrong token")
	}

	t.Logf("Vault bootstrap verified against real ProfileV2: pki_roles=%d acl_policies=%d token_roles=%d kv_secrets=%d total_api_calls=%d",
		len(res.PKIRoles), len(res.ACLPolicies), len(res.ScopedTokenRoles), len(res.SeededKVSecretPaths), len(seenPaths))
}

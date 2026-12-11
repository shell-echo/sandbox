//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// slice6V2VaultBootstrapResult summarizes the live Vault PKI, KV v2, ACL
// policies, and scoped token roles initialized for one Slice 6 V2 formal run.
type slice6V2VaultBootstrapResult struct {
	PKIRootCertPEM      string
	PKIIssuerID         string
	PKIRoles            []string
	ACLPolicies         []string
	ScopedTokenRoles    []string
	SeededKVSecretPaths []string
}

func vaultAPICall(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	token string,
	method string,
	apiPath string,
	body any,
) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+apiPath, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Token", token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, out, nil
}

// bootstrapSlice6V2Vault initializes a live Vault instance with every PKI role,
// KV v2 mount, ACL policy, scoped token role, and run-scoped material secret
// required by the frozen ProfileV2.
func bootstrapSlice6V2Vault(
	ctx context.Context,
	client *http.Client,
	vaultAddr string,
	rootToken string,
	profile phase6security.ProfileV2,
	runID string,
) (*slice6V2VaultBootstrapResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if vaultAddr == "" || rootToken == "" || len(runID) < 8 {
		return nil, fmt.Errorf("vaultAddr, rootToken, and runID are required")
	}
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("profile validate: %w", err)
	}

	// 1. Wait for Vault /v1/sys/health.
	healthOK := false
	for attempt := 0; attempt < 20; attempt++ {
		code, _, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodGet, "/v1/sys/health", nil)
		if err == nil && (code == http.StatusOK || code == 429) {
			healthOK = true
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	if !healthOK {
		return nil, fmt.Errorf("vault health check did not succeed at %s", vaultAddr)
	}

	// 2. Enable PKI mount (idempotent if already mounted).
	code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/sys/mounts/pki", map[string]any{
		"type": "pki",
		"config": map[string]any{
			"max_lease_ttl": "8760h",
		},
	})
	if err != nil || (code != http.StatusOK && code != http.StatusNoContent && !(code == http.StatusBadRequest && strings.Contains(string(out), "already in use"))) {
		return nil, fmt.Errorf("enable pki mount: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
	}

	// 3. Generate internal root CA.
	code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/root/generate/internal", map[string]any{
		"common_name": "sandbox-runtime-slice6-v2-pki-" + runID[:8],
		"ttl":         "24h",
		"key_type":    "ec",
		"key_bits":    256,
	})
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("generate pki root: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
	}
	var rootResp struct {
		Data struct {
			Certificate string `json:"certificate"`
			IssuerID    string `json:"issuer_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out, &rootResp); err != nil {
		return nil, fmt.Errorf("decode pki root response: %w", err)
	}

	res := &slice6V2VaultBootstrapResult{
		PKIRootCertPEM: rootResp.Data.Certificate,
		PKIIssuerID:    rootResp.Data.IssuerID,
	}

	// 4. Create all unique PKI roles referenced by ProfileV2.
	pkiRoleSet := make(map[string]struct{}, 48)
	for _, b := range profile.TLSAgentBindings {
		if b.IssuerVaultRole != "" {
			pkiRoleSet[b.IssuerVaultRole] = struct{}{}
		}
	}
	for _, pg := range profile.PostgresClientAgents {
		if pg.IssuerVaultRole != "" {
			pkiRoleSet[pg.IssuerVaultRole] = struct{}{}
		}
	}
	if r := profile.CertificateController.CredentialController.VaultRole; r != "" {
		pkiRoleSet[r] = struct{}{}
	}
	pkiRoles := make([]string, 0, len(pkiRoleSet))
	for r := range pkiRoleSet {
		pkiRoles = append(pkiRoles, r)
	}
	sort.Strings(pkiRoles)

	for _, role := range pkiRoles {
		code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/roles/"+role, map[string]any{
			"allow_any_name":    true,
			"enforce_hostnames": false,
			"allowed_uri_sans":  []string{"spiffe://sandbox-runtime.internal/*"},
			"max_ttl":           "3600s",
			"ttl":               "600s",
			"key_type":          "ec",
			"key_bits":          256,
		})
		if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
			return nil, fmt.Errorf("write pki role %s: status=%d err=%v body=%s", role, code, err, strings.TrimSpace(string(out)))
		}
	}
	res.PKIRoles = pkiRoles

	// 5. Enable KV v2 mount at "kv" (required by workload-material-agent v2/v3).
	code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/sys/mounts/kv", map[string]any{
		"type":    "kv",
		"options": map[string]string{"version": "2"},
	})
	if err != nil || (code != http.StatusOK && code != http.StatusNoContent && !(code == http.StatusBadRequest && strings.Contains(string(out), "already in use"))) {
		return nil, fmt.Errorf("enable kv v2 mount: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
	}

	// 6. Write ACL policies and scoped token roles for certificate-controller-pki + 11 material agents.
	materialPlan, err := phase6security.BuildSlice6DesiredMaterialAccessV2(profile)
	if err != nil {
		return nil, fmt.Errorf("BuildSlice6DesiredMaterialAccessV2: %w", err)
	}
	policies := map[string]string{
		"certificate-controller-pki": `path "pki/*" { capabilities = ["create", "read", "update", "list"] }`,
	}
	for _, entry := range materialPlan {
		policies[entry.BackendPolicy] = fmt.Sprintf(
			`path "kv/data/phase6/%s/*" { capabilities = ["read"] }`, entry.Agent,
		)
	}
	policyNames := make([]string, 0, len(policies))
	for name := range policies {
		policyNames = append(policyNames, name)
	}
	sort.Strings(policyNames)

	for _, name := range policyNames {
		code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPut, "/v1/sys/policies/acl/"+name, map[string]any{
			"policy": policies[name],
		})
		if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
			return nil, fmt.Errorf("write acl policy %s: status=%d err=%v body=%s", name, code, err, strings.TrimSpace(string(out)))
		}
		code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/auth/token/roles/"+name, map[string]any{
			"allowed_policies": []string{name},
			"orphan":           true,
			"renewable":        true,
			"token_max_ttl":    900,
		})
		if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
			return nil, fmt.Errorf("write token role %s: status=%d err=%v body=%s", name, code, err, strings.TrimSpace(string(out)))
		}
	}
	res.ACLPolicies = policyNames
	res.ScopedTokenRoles = policyNames

	// 7. Seed run-scoped KV v2 secrets for all 11 material agents.
	seeded := make([]string, 0, len(materialPlan))
	for _, entry := range materialPlan {
		secretPath := fmt.Sprintf("/v1/kv/data/phase6/%s/runtime", entry.Agent)
		code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, secretPath, map[string]any{
			"data": map[string]string{
				"run_id":          runID,
				"agent":           entry.Agent,
				"credential_seed": sha256HexPrefixed([]byte("kv:" + runID + ":" + entry.Agent)),
			},
		})
		if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
			return nil, fmt.Errorf("seed kv secret %s: status=%d err=%v body=%s", secretPath, code, err, strings.TrimSpace(string(out)))
		}
		seeded = append(seeded, secretPath)
	}
	sort.Strings(seeded)
	res.SeededKVSecretPaths = seeded

	return res, nil
}

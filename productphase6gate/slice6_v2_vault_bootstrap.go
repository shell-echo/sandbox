//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/workloadcredential"
)

// slice6V2VaultBootstrapResult summarizes the live Vault PKI, KV v2, ACL
// policies, and scoped token roles initialized for one Slice 6 V2 formal run.
type slice6V2VaultBootstrapResult struct {
	PKIRootCertPEM      string
	PKIIssuerID         string
	PKIIssuerDigest     string
	BrokerRootCertPEM   string
	BrokerIssuerID      string
	BrokerIssuerDigest  string
	PKIRoles            []string
	ACLPolicies         []string
	ScopedTokenRoles    []string
	SeededKVSecretPaths []string
	GuestPublicKey      []byte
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
	return bootstrapSlice6V2VaultWithBundles(ctx, client, vaultAddr, rootToken, profile, runID, "", "")
}

func bootstrapSlice6V2VaultWithBundles(
	ctx context.Context,
	client *http.Client,
	vaultAddr string,
	rootToken string,
	profile phase6security.ProfileV2,
	runID string,
	generalBundlePEM string,
	brokerBundlePEM string,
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

	// 2. Enable PKI mount (idempotent if already mounted) and configure immediate complete CRL.
	code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/sys/mounts/pki", map[string]any{
		"type": "pki",
		"config": map[string]any{
			"max_lease_ttl": "8760h",
		},
	})
	if err != nil || (code != http.StatusOK && code != http.StatusNoContent && !(code == http.StatusBadRequest && strings.Contains(string(out), "already in use"))) {
		return nil, fmt.Errorf("enable pki mount: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
	}
	code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/config/crl", map[string]any{
		"disable":      false,
		"auto_rebuild": false,
		"enable_delta": false,
	})
	if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
		return nil, fmt.Errorf("configure pki crl: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
	}

	// 3. Provision general-peer and broker-peer root CAs (import pre-bound CAs when provided, else generate).
	var rootResp struct {
		Data struct {
			Certificate string `json:"certificate"`
			IssuerID    string `json:"issuer_id"`
		} `json:"data"`
	}
	var brokerRootResp struct {
		Data struct {
			Certificate string `json:"certificate"`
			IssuerID    string `json:"issuer_id"`
		} `json:"data"`
	}
	importIssuer := func(bundlePEM, issuerName string) (issuerID, certPEM string, err error) {
		code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/issuers/import/bundle", map[string]any{
			"pem_bundle": bundlePEM,
		})
		if err != nil || code != http.StatusOK {
			return "", "", fmt.Errorf("import %s issuer bundle: status=%d err=%v body=%s", issuerName, code, err, strings.TrimSpace(string(out)))
		}
		var imp struct {
			Data struct {
				ImportedIssuers []string `json:"imported_issuers"`
			} `json:"data"`
		}
		if err := json.Unmarshal(out, &imp); err != nil || len(imp.Data.ImportedIssuers) == 0 {
			return "", "", fmt.Errorf("decode %s import response: err=%v body=%s", issuerName, err, strings.TrimSpace(string(out)))
		}
		id := imp.Data.ImportedIssuers[0]
		_, _, _ = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/issuer/"+id, map[string]any{
			"issuer_name": issuerName,
		})
		code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodGet, "/v1/pki/issuer/"+id, nil)
		if err != nil || code != http.StatusOK {
			return "", "", fmt.Errorf("read %s issuer %s: status=%d err=%v body=%s", issuerName, id, code, err, strings.TrimSpace(string(out)))
		}
		var readResp struct {
			Data struct {
				Certificate string `json:"certificate"`
			} `json:"data"`
		}
		if err := json.Unmarshal(out, &readResp); err != nil || readResp.Data.Certificate == "" {
			return "", "", fmt.Errorf("decode %s issuer cert: err=%v", issuerName, err)
		}
		return id, readResp.Data.Certificate, nil
	}
	if generalBundlePEM != "" && brokerBundlePEM != "" {
		id, certPEM, err := importIssuer(generalBundlePEM, "general-peer")
		if err != nil {
			return nil, err
		}
		rootResp.Data.IssuerID, rootResp.Data.Certificate = id, certPEM
		bid, bcertPEM, err := importIssuer(brokerBundlePEM, "broker-peer")
		if err != nil {
			return nil, err
		}
		brokerRootResp.Data.IssuerID, brokerRootResp.Data.Certificate = bid, bcertPEM
	} else {
		code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/root/generate/internal", map[string]any{
			"common_name": "sandbox-runtime-slice6-v2-pki-" + runID[:8],
			"issuer_name": "general-peer",
			"ttl":         "24h",
			"key_type":    "ec",
			"key_bits":    256,
		})
		if err != nil || code != http.StatusOK {
			return nil, fmt.Errorf("generate pki root: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
		}
		if err := json.Unmarshal(out, &rootResp); err != nil {
			return nil, fmt.Errorf("decode pki root response: %w", err)
		}

		code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/root/generate/internal", map[string]any{
			"common_name": "sandbox-runtime-slice6-v2-broker-pki-" + runID[:8],
			"issuer_name": "broker-peer",
			"ttl":         "24h",
			"key_type":    "ec",
			"key_bits":    256,
		})
		if err != nil || code != http.StatusOK {
			return nil, fmt.Errorf("generate broker pki root: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
		}
		if err := json.Unmarshal(out, &brokerRootResp); err != nil {
			return nil, fmt.Errorf("decode broker pki root response: %w", err)
		}
	}

	generalBlock, _ := pem.Decode([]byte(rootResp.Data.Certificate))
	if generalBlock == nil || len(generalBlock.Bytes) == 0 {
		return nil, fmt.Errorf("decode general-peer root CA PEM")
	}
	brokerBlock, _ := pem.Decode([]byte(brokerRootResp.Data.Certificate))
	if brokerBlock == nil || len(brokerBlock.Bytes) == 0 {
		return nil, fmt.Errorf("decode broker-peer root CA PEM")
	}
	res := &slice6V2VaultBootstrapResult{
		PKIRootCertPEM:     rootResp.Data.Certificate,
		PKIIssuerID:        rootResp.Data.IssuerID,
		PKIIssuerDigest:    sha256HexPrefixed(generalBlock.Bytes),
		BrokerRootCertPEM:  brokerRootResp.Data.Certificate,
		BrokerIssuerID:     brokerRootResp.Data.IssuerID,
		BrokerIssuerDigest: sha256HexPrefixed(brokerBlock.Bytes),
	}

	code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/config/issuers", map[string]any{
		"default":                       rootResp.Data.IssuerID,
		"default_follows_latest_issuer": false,
	})
	if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
		return nil, fmt.Errorf("configure pki default issuer: status=%d err=%v body=%s", code, err, strings.TrimSpace(string(out)))
	}

	// 4. Create all unique PKI roles referenced by ProfileV2 with exact EKU/KeyUsage/issuer bindings.
	principalsByName := make(map[string]phase6security.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalsByName[p.Name] = p
	}
	brokerSubjects := make(map[string]struct{}, 8)
	for _, ext := range profile.External {
		if ext.Name == "dns" && ext.DNSClientCA != nil {
			for _, subj := range ext.DNSClientCA.AllowedSubjects {
				brokerSubjects[subj] = struct{}{}
			}
		}
	}
	type pkiRoleSpec struct {
		issuerRef  string
		clientAuth bool
		serverAuth bool
		postgres   bool
	}
	pkiRoleSpecs := make(map[string]pkiRoleSpec, 48)
	for _, b := range profile.TLSAgentBindings {
		if b.IssuerVaultRole == "" {
			continue
		}
		issuer := rootResp.Data.IssuerID
		if _, isBroker := brokerSubjects[b.SubjectDeployment]; isBroker {
			issuer = brokerRootResp.Data.IssuerID
		}
		clientAuth, serverAuth := false, false
		if subj, ok := principalsByName[b.SubjectDeployment]; ok && subj.TLS != nil {
			for _, u := range subj.TLS.Usages {
				switch u {
				case "client_auth":
					clientAuth = true
				case "server_auth":
					serverAuth = true
				}
			}
		}
		pkiRoleSpecs[b.IssuerVaultRole] = pkiRoleSpec{issuerRef: issuer, clientAuth: clientAuth, serverAuth: serverAuth}
	}
	for _, pg := range profile.PostgresClientAgents {
		if pg.IssuerVaultRole != "" {
			pkiRoleSpecs[pg.IssuerVaultRole] = pkiRoleSpec{issuerRef: rootResp.Data.IssuerID, clientAuth: true, postgres: true}
		}
	}
	if r := profile.CertificateController.ManagedVaultRole; r != "" {
		pkiRoleSpecs[r] = pkiRoleSpec{issuerRef: rootResp.Data.IssuerID, clientAuth: true, serverAuth: false}
	}
	if r := profile.CertificateController.CredentialController.VaultRole; r != "" {
		pkiRoleSpecs[r] = pkiRoleSpec{issuerRef: rootResp.Data.IssuerID, clientAuth: true, serverAuth: false}
	}
	pkiRoles := make([]string, 0, len(pkiRoleSpecs))
	for r := range pkiRoleSpecs {
		pkiRoles = append(pkiRoles, r)
	}
	sort.Strings(pkiRoles)

	for _, role := range pkiRoles {
		spec := pkiRoleSpecs[role]
		ekus := make([]string, 0, 2)
		if spec.clientAuth {
			ekus = append(ekus, "ClientAuth")
		}
		if spec.serverAuth {
			ekus = append(ekus, "ServerAuth")
		}
		payload := map[string]any{
			"issuer_ref":                         spec.issuerRef,
			"allow_any_name":                     true,
			"enforce_hostnames":                  false,
			"require_cn":                         spec.postgres,
			"use_csr_common_name":                true,
			"use_csr_sans":                       true,
			"allow_bare_domains":                 true,
			"allow_subdomains":                   true,
			"client_flag":                        spec.clientAuth,
			"server_flag":                        spec.serverAuth,
			"code_signing_flag":                  false,
			"email_protection_flag":              false,
			"key_usage":                          []string{"DigitalSignature"},
			"ext_key_usage":                      ekus,
			"allowed_uri_sans":                   []string{"spiffe://sandbox-runtime.test/*", "spiffe://sandbox-runtime.internal/*"},
			"basic_constraints_valid_for_non_ca": true,
			"not_before_duration":                "15s",
			"max_ttl":                            "3600s",
			"ttl":                                "600s",
			"key_type":                           "ec",
			"key_bits":                           256,
		}
		code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/pki/roles/"+role, payload)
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
		if entry.ACL != "" {
			policies[entry.BackendPolicy] = entry.ACL
		} else {
			policies[entry.BackendPolicy] = fmt.Sprintf(
				`path "kv/data/%s/*" { capabilities = ["read"] }`, entry.Agent,
			)
		}
	}
	policyNames := make([]string, 0, len(policies))
	for name := range policies {
		policyNames = append(policyNames, name)
	}
	sort.Strings(policyNames)

	roleNames := make([]string, 0, len(policyNames))
	for _, name := range policyNames {
		code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPut, "/v1/sys/policies/acl/"+name, map[string]any{
			"policy": policies[name],
		})
		if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
			return nil, fmt.Errorf("write acl policy %s: status=%d err=%v body=%s", name, code, err, strings.TrimSpace(string(out)))
		}
		roleName := workloadcredential.Phase6TokenRole(name)
		if roleName == "" {
			roleName = name
		}
		code, out, err = vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, "/v1/auth/token/roles/"+roleName, map[string]any{
			"allowed_policies":        []string{name},
			"disallowed_policies":     []string{"default", "root"},
			"token_no_default_policy": true,
			"token_type":              "service",
			"orphan":                  false,
			"renewable":               false,
			"token_explicit_max_ttl":  900,
		})
		if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
			return nil, fmt.Errorf("write token role %s: status=%d err=%v body=%s", roleName, code, err, strings.TrimSpace(string(out)))
		}
		roleNames = append(roleNames, roleName)
	}
	res.ACLPolicies = policyNames
	res.ScopedTokenRoles = roleNames

	// 7. Seed run-scoped KV v2 secrets in canonical sandbox-runtime.vault-kv-material.v1 format
	// at every exact entry.KVDataPaths[i] for all 11 material agents.
	pgTargetByOwner := make(map[string]phase6security.Slice6PostgresSignerTarget, 10)
	for _, tgt := range phase6security.Slice6DesiredFinalPostgresSignerTargets() {
		pgTargetByOwner[tgt.SubjectDeployment] = tgt
	}
	pgPass := "pg-" + runID[:12]
	ahPass := "ah-" + runID[:12]
	now := time.Now().UTC()
	seeded := make([]string, 0, len(materialPlan)*2)
	for _, entry := range materialPlan {
		for idx, binding := range entry.Bindings {
			if idx >= len(entry.KVDataPaths) {
				break
			}
			var valBytes []byte
			switch binding.Purpose {
			case secretref.PurposePostgresMigrationDSN, secretref.PurposePostgresRuntimeDSN:
				tgt := pgTargetByOwner[entry.Owner]
				sqlRole := tgt.SQLRole
				if sqlRole == "" {
					sqlRole = "postgres"
				}
				dbName := tgt.DatabaseName
				if dbName == "" {
					dbName = "product"
				}
				valBytes = []byte(fmt.Sprintf("postgres://%s:%s@postgres.sandbox-runtime.test:5432/%s?sslmode=verify-full", sqlRole, pgPass, dbName))
			case secretref.PurposeActionHistoryWitnessDSN:
				valBytes = []byte(fmt.Sprintf("postgres://browser_witness:%s@action-history-postgres.sandbox-runtime.test:5432/action_history?sslmode=verify-full", ahPass))
			case secretref.PurposeCapacityValkeyCredentials:
				valBytes, _ = json.Marshal(struct {
					Protocol string `json:"protocol"`
					Username string `json:"username"`
					Password string `json:"password"`
				}{
					Protocol: "sandbox-runtime.capacity-valkey-credentials.v1",
					Username: "browser_capacity",
					Password: "valkey-" + runID[:12],
				})
			case secretref.PurposeIdentityKeyRing:
				pub, _, keyErr := ed25519.GenerateKey(rand.Reader)
				if keyErr != nil {
					return nil, fmt.Errorf("generate identity key ring for %s: %w", entry.Agent, keyErr)
				}
				type ringKey struct {
					KeyID     string `json:"kid"`
					Algorithm string `json:"alg"`
					PublicKey string `json:"public_key"`
					NotBefore string `json:"not_before"`
					NotAfter  string `json:"not_after"`
				}
				valBytes, _ = json.Marshal(struct {
					Version       string    `json:"version"`
					Keys          []ringKey `json:"keys"`
					RevokedKeyIDs []string  `json:"revoked_key_ids"`
				}{
					Version: "sandbox-runtime-product-access-key-ring-v1",
					Keys: []ringKey{{
						KeyID:     "product-identity-1",
						Algorithm: "EdDSA",
						PublicKey: base64.RawURLEncoding.EncodeToString(pub),
						NotBefore: now.Add(-time.Minute).Format(time.RFC3339),
						NotAfter:  now.Add(24 * time.Hour).Format(time.RFC3339),
					}},
					RevokedKeyIDs: []string{},
				})
			case secretref.PurposeGatewayGrantKey:
				valBytes = make([]byte, 32)
				if _, keyErr := rand.Read(valBytes); keyErr != nil {
					return nil, fmt.Errorf("generate gateway grant key for %s: %w", entry.Agent, keyErr)
				}
			case secretref.PurposeAdmissionVerification:
				pub, _, keyErr := ed25519.GenerateKey(rand.Reader)
				if keyErr != nil {
					return nil, fmt.Errorf("generate admission verification key for %s: %w", entry.Agent, keyErr)
				}
				pkixDER, derErr := x509.MarshalPKIXPublicKey(pub)
				if derErr != nil {
					return nil, fmt.Errorf("marshal admission verification key for %s: %w", entry.Agent, derErr)
				}
				valBytes = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})
			case secretref.PurposeGuestSigningKey, secretref.PurposeExecutorBridgeKey:
				pub, priv, keyErr := ed25519.GenerateKey(rand.Reader)
				if keyErr != nil {
					return nil, fmt.Errorf("generate signing key for %s: %w", entry.Agent, keyErr)
				}
				if binding.Purpose == secretref.PurposeGuestSigningKey {
					res.GuestPublicKey = append([]byte(nil), pub...)
				}
				valBytes = []byte(priv)
			default:
				_, priv, keyErr := ed25519.GenerateKey(rand.Reader)
				if keyErr != nil {
					return nil, fmt.Errorf("generate material key for %s: %w", entry.Agent, keyErr)
				}
				valBytes = []byte(base64.RawURLEncoding.EncodeToString(priv))
			}
			secretPath := "/v1/" + entry.KVDataPaths[idx]
			doc := map[string]any{
				"schema":         "sandbox-runtime.vault-kv-material.v1",
				"binding_digest": binding.Digest(),
				"version":        binding.Version,
				"revision":       "rev-1",
				"digest":         sha256HexPrefixed(valBytes),
				"state":          string(secretref.KeyActive),
				"not_before":     now.Add(-time.Minute).Format(time.RFC3339Nano),
				"not_after":      now.Add(24 * time.Hour).Format(time.RFC3339Nano),
				"material":       valBytes,
			}
			code, out, err := vaultAPICall(ctx, client, vaultAddr, rootToken, http.MethodPost, secretPath, map[string]any{
				"data": doc,
			})
			if err != nil || (code != http.StatusOK && code != http.StatusNoContent) {
				return nil, fmt.Errorf("seed kv secret %s: status=%d err=%v body=%s", secretPath, code, err, strings.TrimSpace(string(out)))
			}
			seeded = append(seeded, secretPath)
		}
	}
	sort.Strings(seeded)
	res.SeededKVSecretPaths = seeded

	return res, nil
}

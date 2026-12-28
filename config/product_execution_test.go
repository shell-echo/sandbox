package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/internal/secretref"
)

func validProviderExecutionConfig() ProductProviderExecutionConfig {
	digest := "sha256:" + strings.Repeat("a", 64)
	baseDigest := "sha256:" + strings.Repeat("b", 64)
	policyDigest := "sha256:" + strings.Repeat("c", 64)
	return ProductProviderExecutionConfig{
		Enabled:              true,
		Origin:               "https://127.0.0.1:9443",
		ExpectedServerName:   "provider.example.test",
		CABundleBindingID:    "product-provider-ca",
		ClientCertBindingID:  "product-provider-client-cert",
		ClientKeyBindingID:   "product-provider-client-key",
		SigningKeyBindingID:  "product-provider-signing-key",
		ProviderResolutionID: "prod-coding-provider-1",
		ExpectedRevisionID:   strings.Repeat("1", 40),
		ExpectedTree:         strings.Repeat("2", 40),
		Issuer:               "https://product.example.test",
		Subject:              "spiffe://product.example.test/provider-client",
		Audience:             "urn:shell-echo:sandbox:provider-instance:production-1",
		KeyID:                "product-ed25519-1",
		CodingProfile: ProductProviderCodingProfileConfig{
			ProductProfileID:   "coding-shell-v1",
			RuntimeProfileID:   ProviderCodingShellRuntimeProfileID,
			ImageReference:     "127.0.0.1:5000/sandbox-coding-shell@" + digest,
			ImageDigest:        digest,
			Architecture:       "amd64",
			CPUMillis:          1000,
			MemoryBytes:        512 << 20,
			EphemeralBytes:     1 << 30,
			PIDsLimit:          128,
			BaseRevisionID:     "base-coding-v1",
			BaseRevisionDigest: baseDigest,
			PolicyDigest:       policyDigest,
		},
	}
}

func appendProviderExecutionBindings(t *testing.T, cfg *ProductProcessConfig) {
	t.Helper()
	extra := []struct {
		id      string
		purpose secretref.Purpose
		version string
	}{
		{"product-provider-ca", secretref.PurposeCABundle, "v1"},
		{"product-provider-client-cert", secretref.PurposeProviderClientCert, "v1"},
		{"product-provider-client-key", secretref.PurposeProviderClientKey, "v1"},
		{"product-provider-signing-key", secretref.PurposeAdmissionSigning, "v1"},
	}
	for _, item := range extra {
		raw, err := json.Marshal(secretref.Binding{
			Schema:    secretref.BindingSchema,
			Kind:      secretref.KindSecret,
			Reference: secretref.Reference("secret://vault/kv/" + item.id),
			Version:   item.version,
			Purpose:   item.purpose,
			TenantID:  secretref.SystemTenant,
			Role:      secretref.RoleProduct,
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Materials.Bindings = append(cfg.Materials.Bindings, ProductMaterialBindingConfig{
			ID:       item.id,
			Provider: "role-material-agent",
			Document: string(raw),
		})
	}
}

func TestProductProviderExecutionValidationMatrix(t *testing.T) {
	dir := t.TempDir()
	base := validProductionProductConfig(t, dir)
	base.ProviderExecution = validProviderExecutionConfig()
	appendProviderExecutionBindings(t, base)
	if err := base.Validate(); err != nil {
		t.Fatalf("valid provider_execution config rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*ProductProcessConfig)
	}{
		{
			name: "disabled product_process rejects leftover provider_execution",
			mutate: func(c *ProductProcessConfig) {
				c.Enabled = false
			},
		},
		{
			name: "disabled provider_execution rejects leftover field",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.Enabled = false
				c.Materials.Bindings = c.Materials.Bindings[:4]
			},
		},
		{
			name: "development mode rejects provider_execution",
			mutate: func(c *ProductProcessConfig) {
				c.SchemaVersion = ProductLegacyDevelopmentSchema
				c.DeploymentLevel = ProductDevelopmentLevel
				c.API.Host = "127.0.0.1"
				c.Postgres.DSNFile = filepath.Join(dir, "dsn")
				c.Identity.BindingsFile = filepath.Join(dir, "id.json")
				c.TLS = ProductTLSConfig{}
				c.Postgres.RuntimeRole = ""
				c.Postgres.RuntimeDSNBindingID = ""
				c.Identity.Issuer = ""
				c.Identity.Audience = ""
				c.Identity.KeyRingBindingID = ""
				c.Materials = ProductMaterialsConfig{}
			},
		},
		{
			name: "v3 rejects provider_execution",
			mutate: func(c *ProductProcessConfig) {
				c.SchemaVersion = ProductProductionSchemaV3
			},
		},
		{
			name: "non-https origin rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.Origin = "http://127.0.0.1:9443"
			},
		},
		{
			name: "origin with query or path rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.Origin = "https://127.0.0.1:9443?"
			},
		},
		{
			name: "origin without explicit port rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.Origin = "https://provider.example.test"
			},
		},
		{
			name: "origin with out-of-range port rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.Origin = "https://127.0.0.1:70000"
			},
		},
		{
			name: "non-provider audience URN rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.Audience = "https://provider.example.test"
			},
		},
		{
			name: "lease budget violation rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.RequestTimeoutSeconds = 9
				c.Postgres.OperationTimeoutSeconds = 5
				c.ProviderExecution.WorkerLeaseSeconds = 40 // needs >= 4*9 + 2*5 + 5 = 51
			},
		},
		{
			name: "postgres timeout > 5s rejected when provider_execution enabled",
			mutate: func(c *ProductProcessConfig) {
				c.Postgres.OperationTimeoutSeconds = 6
				c.ProviderExecution.WorkerLeaseSeconds = 60
			},
		},
		{
			name: "batch size > 1 rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.WorkerBatchSize = 2
			},
		},
		{
			name: "client cert and key version mismatch rejected",
			mutate: func(c *ProductProcessConfig) {
				for i := range c.Materials.Bindings {
					if c.Materials.Bindings[i].ID == "product-provider-client-key" {
						c.Materials.Bindings[i].Document = strings.Replace(c.Materials.Bindings[i].Document, `"version":"v1"`, `"version":"v2"`, 1)
					}
				}
			},
		},
		{
			name: "wrong runtime profile rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.CodingProfile.RuntimeProfileID = "coding-shell-v1"
			},
		},
		{
			name: "unpinned image reference rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.CodingProfile.ImageReference = "127.0.0.1:5000/sandbox-coding-shell:latest"
			},
		},
		{
			name: "unsupported architecture rejected",
			mutate: func(c *ProductProcessConfig) {
				c.ProviderExecution.CodingProfile.Architecture = "riscv64"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validProductionProductConfig(t, dir)
			cfg.ProviderExecution = validProviderExecutionConfig()
			appendProviderExecutionBindings(t, cfg)
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for case %q, got nil", tc.name)
			}
		})
	}
}

func TestLoadProductProviderExecutionExactTOML(t *testing.T) {
	snapshotGlobals(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	baseDigest := "sha256:" + strings.Repeat("b", 64)
	policyDigest := "sha256:" + strings.Repeat("c", 64)
	extraBindings := func() string {
		var sb strings.Builder
		for _, item := range []struct {
			id      string
			purpose secretref.Purpose
		}{
			{"product-provider-ca", secretref.PurposeCABundle},
			{"product-provider-client-cert", secretref.PurposeProviderClientCert},
			{"product-provider-client-key", secretref.PurposeProviderClientKey},
			{"product-provider-signing-key", secretref.PurposeAdmissionSigning},
		} {
			raw, err := json.Marshal(secretref.Binding{
				Schema:    secretref.BindingSchema,
				Kind:      secretref.KindSecret,
				Reference: secretref.Reference("secret://vault/kv/" + item.id),
				Version:   "v1",
				Purpose:   item.purpose,
				TenantID:  secretref.SystemTenant,
				Role:      secretref.RoleProduct,
			})
			if err != nil {
				t.Fatal(err)
			}
			sb.WriteString("[[product_process.materials.bindings]]\nid = '" + item.id + "'\nprovider = 'role-material-agent'\ndocument = '" + string(raw) + "'\n")
		}
		return sb.String()
	}()
	body := "[application]\nmode = 'production'\n" +
		"[product_process]\nschema_version = '" + ProductProductionSchemaV2 + "'\nenabled = true\ndeployment_level = 'production'\n" +
		"[product_process.api]\nhost = '127.0.0.1'\nport = 8443\n" +
		"[product_process.tls]\ncertificate_binding_id = 'product-tls-certificate'\nprivate_key_binding_id = 'product-tls-private-key'\nexpected_server_name = 'product.example.test'\n" +
		"[product_process.postgres]\nruntime_dsn_binding_id = 'product-runtime-dsn'\nruntime_role = 'product_runtime'\nstartup_timeout_seconds = 10\noperation_timeout_seconds = 3\nmax_connections = 8\nmin_connections = 1\n" +
		"[product_process.identity]\nissuer = 'https://identity.product.example.test'\naudience = 'urn:shell-echo:sandbox:product-api:production'\nkey_ring_binding_id = 'product-identity-key-ring'\nclock_skew_seconds = 20\nmax_token_lifetime_seconds = 600\n" +
		"[product_process.materials.provider]\ntype = '" + ProductUnixMaterialProviderV1 + "'\nalias = 'role-material-agent'\nsocket_path = '/tmp/sandbox-test-agent.sock'\nexpected_uid = 501\nexpected_gid = 20\noperation_timeout_seconds = 3\ncache_seconds = 1\n" +
		productMaterialBindingsTOML(t) + extraBindings +
		"[product_process.provider_execution]\nenabled = true\norigin = 'https://127.0.0.1:9443'\nexpected_server_name = 'provider.example.test'\n" +
		"ca_bundle_binding_id = 'product-provider-ca'\nclient_certificate_binding_id = 'product-provider-client-cert'\nclient_private_key_binding_id = 'product-provider-client-key'\nsigning_key_binding_id = 'product-provider-signing-key'\n" +
		"provider_resolution_id = 'prod-coding-provider-1'\nexpected_revision_id = '" + strings.Repeat("1", 40) + "'\nexpected_tree = '" + strings.Repeat("2", 40) + "'\n" +
		"issuer = 'https://product.example.test'\nsubject = 'spiffe://product.example.test/provider-client'\naudience = 'urn:shell-echo:sandbox:provider-instance:production-1'\nkey_id = 'product-ed25519-1'\n" +
		"[product_process.provider_execution.coding_profile]\nproduct_profile_id = 'coding-shell-v1'\nruntime_profile_id = 'sandbox-coding-shell-v1'\n" +
		"image_reference = '127.0.0.1:5000/sandbox-coding-shell@" + digest + "'\nimage_digest = '" + digest + "'\narchitecture = 'arm64'\n" +
		"cpu_millis = 1000\nmemory_bytes = 536870912\nephemeral_bytes = 1073741824\npids_limit = 128\nbase_revision_id = 'base-v1'\nbase_revision_digest = '" + baseDigest + "'\npolicy_digest = '" + policyDigest + "'\n"

	if err := Load(writeConfig(t, body)); err != nil {
		t.Fatalf("Load valid provider_execution TOML: %v", err)
	}
	if !ProductProcess.ProviderExecution.Enabled || ProductProcess.ProviderExecution.EffectiveWorkerLeaseSeconds() != 45 ||
		ProductProcess.ProviderExecution.EffectiveRequestTimeoutSeconds() != 6 || ProductProcess.ProviderExecution.CodingProfile.Architecture != "arm64" {
		t.Fatalf("unexpected parsed ProviderExecution: %+v", ProductProcess.ProviderExecution)
	}
	// Unknown nested key must be rejected by UnmarshalExact.
	if err := Load(writeConfig(t, body+"unknown_nested = true\n")); err == nil || !strings.Contains(err.Error(), "invalid keys") {
		t.Fatalf("expected unknown nested key rejection, got %v", err)
	}
}

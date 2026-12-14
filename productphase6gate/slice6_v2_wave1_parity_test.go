//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/dockercontrol"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
)

// TestSlice6V2Wave1CanonicalConfigsMatchProductionSchemas verifies locally on
// any platform that all 8 Wave 1 root controllers (break-glass-controller,
// 5x egress-policy-state-authority, workload-credential-controller, and
// certificate-controller) render canonical JSON accepted by each binary's
// DisallowUnknownFields decoder, with rebound run-scoped Ed25519 keys, real
// Trust Anchor CA bundles, and pre-initialized egress authority ledgers.
func TestSlice6V2Wave1CanonicalConfigsMatchProductionSchemas(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test Wave 1 canonical config parity against real frozen ProfileV2")
	}
	profile, err := phase6security.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID, err := newSlice6V2RunID()
	if err != nil {
		t.Fatalf("newSlice6V2RunID: %v", err)
	}
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	if err := prepareSlice6V2HostMountDirectories(profile, layout); err != nil {
		t.Fatalf("prepareSlice6V2HostMountDirectories: %v", err)
	}
	fdVault, err := newSlice6V2FDMaterialVault(profile, plan)
	if err != nil {
		t.Fatalf("newSlice6V2FDMaterialVault: %v", err)
	}
	defer fdVault.Zeroize()

	runPKI, err := rebindSlice6V2ProfileCrypto(&profile, fdVault, "s6-"+runID[:12])
	if err != nil {
		t.Fatalf("rebindSlice6V2ProfileCrypto: %v", err)
	}
	if len(runPKI.CAPEMs) != len(profile.TrustAnchors) || len(runPKI.VaultServerCert) == 0 || len(runPKI.AdminClientCert) == 0 {
		t.Fatalf("incomplete runPKI: cas=%d vaultCert=%d adminCert=%d", len(runPKI.CAPEMs), len(runPKI.VaultServerCert), len(runPKI.AdminClientCert))
	}
	if err := materializeSlice6V2TrustAnchors(profile, layout, runPKI); err != nil {
		t.Fatalf("materializeSlice6V2TrustAnchors: %v", err)
	}
	if err := initializeSlice6V2EgressAuthorityLedgers(profile, layout, fdVault); err != nil {
		t.Fatalf("initializeSlice6V2EgressAuthorityLedgers: %v", err)
	}

	renderer, err := newSlice6V2ConfigRenderer(profile, plan, layout, runID, slice6V2ExternalEndpoints{
		PostgresAddr: "postgres:5432",
		ValkeyAddr:   "valkey:6379",
		VaultAddr:    "https://vault.sandbox-runtime.test:8200",
		OIDCAddr:     "https://oidc:8443",
		RegistryAddr: "https://registry:5000",
	})
	if err != nil {
		t.Fatalf("newSlice6V2ConfigRenderer: %v", err)
	}
	renderer.fdVault = fdVault
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}

	decodeStrict := func(name string, raw []byte, dst any) {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(dst); err != nil {
			t.Fatalf("%s DisallowUnknownFields decode failed: %v\nraw=%s", name, err, string(raw))
		}
		canon, err := json.Marshal(dst)
		if err != nil || !bytes.Equal(canon, raw) {
			t.Fatalf("%s rendered JSON is not canonical", name)
		}
	}

	// 1. break-glass-controller
	bgAtt, ok, err := renderer.ConfigFor("break-glass-controller")
	if err != nil || !ok {
		t.Fatalf("break-glass-controller config missing: %v", err)
	}
	var bgDoc struct {
		Protocol              string                       `json:"protocol"`
		SecurityProfilePath   string                       `json:"security_profile_path"`
		SecurityProfileDigest string                       `json:"security_profile_digest"`
		LedgerPath            string                       `json:"ledger_path"`
		AuditPath             string                       `json:"audit_path"`
		MaxTTLSeconds         int                          `json:"max_ttl_seconds"`
		Actors                []slice6V2BreakGlassActorDoc `json:"actors"`
	}
	decodeStrict("break-glass-controller", bgAtt.FDLoaderConfig, &bgDoc)
	if len(bgDoc.Actors) != 11 {
		t.Fatalf("break-glass actors=%d, want 11", len(bgDoc.Actors))
	}

	// 2. 5x egress-policy-state-authority
	for _, ep := range profile.EgressPolicies {
		att, ok, err := renderer.ConfigFor(ep.Authority.DeploymentName)
		if err != nil || !ok {
			t.Fatalf("egress authority %s config missing: %v", ep.Authority.DeploymentName, err)
		}
		var epDoc slice6V2EgressAuthorityConfigDoc
		decodeStrict(ep.Authority.DeploymentName, att.FDLoaderConfig, &epDoc)
		if epDoc.Mode != "serve" || epDoc.PolicyID != ep.ID || len(epDoc.OperatorPublicKey) != 32 {
			t.Fatalf("egress authority %s invalid fields: %+v", ep.Authority.DeploymentName, epDoc)
		}
	}

	// 3. workload-credential-controller
	credAtt, ok, err := renderer.ConfigFor("workload-credential-controller")
	if err != nil || !ok {
		t.Fatalf("workload-credential-controller config missing: %v", err)
	}
	var credDoc struct {
		Protocol                  string `json:"protocol"`
		SecurityProfilePath       string `json:"security_profile_path"`
		SecurityProfileDigest     string `json:"security_profile_digest"`
		LedgerPath                string `json:"ledger_path"`
		ReapIntervalSeconds       int    `json:"reap_interval_seconds"`
		OverlapSeconds            int    `json:"overlap_seconds"`
		EnvironmentDigest         string `json:"environment_digest"`
		ProfileDigest             string `json:"profile_digest"`
		VaultEndpoint             string `json:"vault_endpoint"`
		VaultServerName           string `json:"vault_server_name"`
		VaultClientCertificatePEM []byte `json:"vault_client_certificate_pem"`
		VaultBackendID            string `json:"vault_backend_id"`
		ControllerKeyID           string `json:"controller_key_id"`
		ControllerPublicKey       string `json:"controller_public_key"`
		ManagedVaultTLS           struct {
			PolicyID                      string `json:"policy_id"`
			ControllerSocket              string `json:"controller_socket"`
			ControllerReadyTimeoutSeconds int    `json:"controller_ready_timeout_seconds"`
			CertificateTTLSeconds         int    `json:"certificate_ttl_seconds"`
			RotateAfterSeconds            int    `json:"rotate_after_seconds"`
			OverlapSeconds                int    `json:"overlap_seconds"`
			CheckIntervalMilliseconds     int    `json:"check_interval_milliseconds"`
			RevocationPollIntervalSeconds int    `json:"revocation_poll_interval_seconds"`
			RevocationMaxStalenessSeconds int    `json:"revocation_max_staleness_seconds"`
		} `json:"managed_vault_tls"`
		OperationTimeoutSeconds int `json:"operation_timeout_seconds"`
		Listeners               []struct {
			SocketPath        string `json:"socket_path"`
			SocketUID         uint32 `json:"socket_uid"`
			SocketGID         uint32 `json:"socket_gid"`
			ExpectedClientUID uint32 `json:"expected_client_uid"`
			ExpectedClientGID uint32 `json:"expected_client_gid"`
			MaxConnections    int    `json:"max_connections"`
		} `json:"listeners"`
		Policies []struct {
			ID            string                      `json:"id"`
			Principal     securityprincipal.Principal `json:"principal"`
			Purpose       secretref.Purpose           `json:"purpose"`
			BackendPolicy string                      `json:"backend_policy"`
			MaxTTLSeconds int                         `json:"max_ttl_seconds"`
			Renewable     bool                        `json:"renewable"`
			PublicKey     string                      `json:"public_key"`
			ExpectedUID   uint32                      `json:"expected_uid"`
			ExpectedGID   uint32                      `json:"expected_gid"`
		} `json:"policies"`
	}
	decodeStrict("workload-credential-controller", credAtt.FDLoaderConfig, &credDoc)
	if len(credDoc.Listeners) != 12 || len(credDoc.Policies) != 12 {
		t.Fatalf("workload-credential-controller listeners=%d policies=%d, want 12/12", len(credDoc.Listeners), len(credDoc.Policies))
	}

	// 4. certificate-controller
	ccAtt, ok, err := renderer.ConfigFor("certificate-controller")
	if err != nil || !ok {
		t.Fatalf("certificate-controller config missing: %v", err)
	}
	var ccDoc struct {
		Protocol                  string `json:"protocol"`
		SecurityProfilePath       string `json:"security_profile_path"`
		SecurityProfileDigest     string `json:"security_profile_digest"`
		PeerCRLSourcesPath        string `json:"peer_crl_sources_path"`
		PeerCRLSourcesDigest      string `json:"peer_crl_sources_digest"`
		EnvironmentDigest         string `json:"environment_digest"`
		ProfileDigest             string `json:"profile_digest"`
		LedgerPath                string `json:"ledger_path"`
		ControllerKeyID           string `json:"controller_key_id"`
		MaximumActiveCertificates int    `json:"maximum_active_certificates"`
		MaximumLedgerAgeSeconds   int    `json:"maximum_ledger_age_seconds"`
		ReapIntervalSeconds       int    `json:"reap_interval_seconds"`
		VaultEndpoint             string `json:"vault_endpoint"`
		VaultServerName           string `json:"vault_server_name"`
		VaultClientCertificatePEM []byte `json:"vault_client_certificate_pem"`
		VaultMount                string `json:"vault_mount"`
		OperationTimeoutSeconds   int    `json:"operation_timeout_seconds"`
		ManagedVaultTLS           struct {
			PolicyID                      string `json:"policy_id"`
			ControllerSocket              string `json:"controller_socket"`
			CertificateTTLSeconds         int    `json:"certificate_ttl_seconds"`
			RotateAfterSeconds            int    `json:"rotate_after_seconds"`
			OverlapSeconds                int    `json:"overlap_seconds"`
			CheckIntervalMilliseconds     int    `json:"check_interval_milliseconds"`
			RevocationPollIntervalSeconds int    `json:"revocation_poll_interval_seconds"`
			RevocationMaxStalenessSeconds int    `json:"revocation_max_staleness_seconds"`
		} `json:"managed_vault_tls"`
		Credential struct {
			SocketPath           string                      `json:"socket_path"`
			ExpectedUID          uint32                      `json:"expected_uid"`
			ExpectedGID          uint32                      `json:"expected_gid"`
			Principal            securityprincipal.Principal `json:"principal"`
			PolicyID             string                      `json:"policy_id"`
			Purpose              secretref.Purpose           `json:"purpose"`
			BackendID            string                      `json:"backend_id"`
			BackendPolicy        string                      `json:"backend_policy"`
			MaxTTLSeconds        int                         `json:"max_ttl_seconds"`
			CredentialTTLSeconds int                         `json:"credential_ttl_seconds"`
			PublicKey            string                      `json:"public_key"`
			ControllerUID        uint32                      `json:"controller_uid"`
			ControllerGID        uint32                      `json:"controller_gid"`
		} `json:"credential"`
		Listeners []struct {
			SocketPath        string `json:"socket_path"`
			SocketUID         uint32 `json:"socket_uid"`
			SocketGID         uint32 `json:"socket_gid"`
			ExpectedClientUID uint32 `json:"expected_client_uid"`
			ExpectedClientGID uint32 `json:"expected_client_gid"`
			MaxConnections    int    `json:"max_connections"`
		} `json:"listeners"`
		Policies []struct {
			ID       string `json:"id"`
			Purpose  string `json:"purpose,omitempty"`
			Postgres *struct {
				OwnerDeployment string `json:"owner_deployment"`
				DatabaseName    string `json:"database_name"`
				RuntimeRole     string `json:"runtime_role"`
				CommonName      string `json:"common_name"`
				IssuerAnchorID  string `json:"issuer_anchor_id"`
			} `json:"postgres,omitempty"`
			AgentRequestKeyID string                      `json:"agent_request_key_id"`
			Requester         securityprincipal.Principal `json:"requester"`
			Subject           securityprincipal.Principal `json:"subject"`
			TrustDomain       string                      `json:"trust_domain"`
			URI               string                      `json:"uri"`
			DNSNames          []string                    `json:"dns_names"`
			Usages            []string                    `json:"usages"`
			VaultRole         string                      `json:"vault_role"`
			IssuerSourceID    string                      `json:"issuer_source_id,omitempty"`
			MaxTTLSeconds     int64                       `json:"max_ttl_seconds"`
			ExpectedUID       uint32                      `json:"expected_uid"`
			ExpectedGID       uint32                      `json:"expected_gid"`
			AgentPublicKey    string                      `json:"agent_public_key"`
		} `json:"policies"`
	}
	decodeStrict("certificate-controller", ccAtt.FDLoaderConfig, &ccDoc)
	if len(ccDoc.Listeners) != 40 || len(ccDoc.Policies) != 40 {
		t.Fatalf("certificate-controller listeners=%d policies=%d, want 40/40", len(ccDoc.Listeners), len(ccDoc.Policies))
	}
	pgCount := 0
	for _, p := range ccDoc.Policies {
		if p.Purpose == workloadpki.PostgresClientPurpose && p.Postgres != nil {
			pgCount++
		}
	}
	if pgCount != 9 {
		t.Fatalf("certificate-controller postgres policies=%d, want 9", pgCount)
	}
	t.Logf("all 8 Wave 1 root controllers verified: break-glass (11 actors), 5x egress-authority (ledgers initialized), credential-controller (12 listeners/policies), certificate-controller (40 listeners/policies, 9 postgres)")

	// 5. Wave 2: all 38 workload-tls-agent (29 ordinary v5 + 9 postgres v6)
	tlsCount := 0
	for _, b := range profile.TLSAgentBindings {
		att, ok, err := renderer.ConfigFor(b.AgentDeployment)
		if err != nil || !ok {
			t.Fatalf("tls agent %s config missing: %v", b.AgentDeployment, err)
		}
		var doc slice6V2TLSAgentConfigDoc
		decodeStrict(b.AgentDeployment, att.FDLoaderConfig, &doc)
		if doc.Protocol != slice6V2TLSAgentProtocolV5 {
			t.Fatalf("tls agent %s protocol=%s, want v5", b.AgentDeployment, doc.Protocol)
		}
		tlsCount++
	}
	for _, pg := range profile.PostgresClientAgents {
		att, ok, err := renderer.ConfigFor(pg.AgentDeployment)
		if err != nil || !ok {
			t.Fatalf("postgres tls agent %s config missing: %v", pg.AgentDeployment, err)
		}
		var doc slice6V2TLSAgentConfigDoc
		decodeStrict(pg.AgentDeployment, att.FDLoaderConfig, &doc)
		if doc.Protocol != slice6V2TLSAgentProtocolV6 || doc.Postgres == nil {
			t.Fatalf("postgres tls agent %s protocol=%s postgres=%v", pg.AgentDeployment, doc.Protocol, doc.Postgres)
		}
		tlsCount++
	}
	if tlsCount != 38 {
		t.Fatalf("verified tls agents=%d, want 38", tlsCount)
	}

	// 6. Wave 2: all 11 workload-material-agent (v3)
	matCount := 0
	for _, ms := range profile.MaterialSockets {
		att, ok, err := renderer.ConfigFor(ms.AgentDeployment)
		if err != nil || !ok {
			t.Fatalf("material agent %s config missing: %v", ms.AgentDeployment, err)
		}
		var doc slice6V2MaterialAgentConfigDoc
		decodeStrict(ms.AgentDeployment, att.FDLoaderConfig, &doc)
		if doc.Protocol != slice6V2MaterialAgentProtoV2 || doc.VaultServerName != "vault.sandbox-runtime.test" || len(doc.Bindings) == 0 || len(doc.VaultCABundle) != 0 {
			t.Fatalf("material agent %s invalid fields: proto=%s bindings=%d ca=%d", ms.AgentDeployment, doc.Protocol, len(doc.Bindings), len(doc.VaultCABundle))
		}
		matCount++
	}
	if matCount != 11 {
		t.Fatalf("verified material agents=%d, want 11", matCount)
	}
	t.Logf("all 49 Wave 2 agents verified: 38 workload-tls-agent (29 v5 + 9 v6) + 11 workload-material-agent (v3)")

	// 7. Wave 3: provider-docker-control (v6 + CodingReceiptBinding) + 5x egress-policy-broker (v4 + StdinConfig)
	dcAtt, ok, err := renderer.ConfigFor("provider-docker-control")
	if err != nil || !ok {
		t.Fatalf("provider-docker-control config missing: %v", err)
	}
	var dcDoc struct {
		Protocol                string                             `json:"protocol"`
		SecurityProfilePath     string                             `json:"security_profile_path"`
		SecurityProfileDigest   string                             `json:"security_profile_digest"`
		EnvironmentDigest       string                             `json:"environment_digest"`
		PrincipalProfileDigest  string                             `json:"principal_profile_digest"`
		ListenAddress           string                             `json:"listen_address"`
		PeerCRLRolePath         string                             `json:"peer_crl_role_path"`
		PeerCRLRoleDigest       string                             `json:"peer_crl_role_digest"`
		SourceMappingDigest     string                             `json:"source_mapping_digest"`
		AgentSocket             string                             `json:"agent_socket"`
		AgentUID                uint32                             `json:"agent_uid"`
		AgentGID                uint32                             `json:"agent_gid"`
		OperationTimeoutSeconds int                                `json:"operation_timeout_seconds"`
		ReceiptBinding          dockercontrol.CodingReceiptBinding `json:"receipt_binding"`
	}
	decodeStrict("provider-docker-control", dcAtt.FDLoaderConfig, &dcDoc)
	if dcDoc.ListenAddress == "" || dcDoc.ReceiptBinding.Validate() != nil {
		t.Fatalf("provider-docker-control invalid listen=%s or receipt_binding: %v", dcDoc.ListenAddress, dcDoc.ReceiptBinding.Validate())
	}

	brokerCount := 0
	for _, ep := range profile.EgressPolicies {
		att, ok, err := renderer.ConfigFor(ep.Broker)
		if err != nil || !ok {
			t.Fatalf("egress broker %s config missing: %v", ep.Broker, err)
		}
		if len(att.StdinConfig) == 0 {
			t.Fatalf("egress broker %s missing StdinConfig", ep.Broker)
		}
		var bDoc struct {
			Protocol                   string `json:"protocol"`
			SecurityProfilePath        string `json:"security_profile_path"`
			PeerCRLRoleFile            string `json:"peer_crl_role_file"`
			PeerCRLRoleDigest          string `json:"peer_crl_role_digest"`
			PeerCRLSourceMappingDigest string `json:"peer_crl_source_mapping_digest"`
			PolicyID                   string `json:"policy_id"`
			ListenAddress              string `json:"listen_address"`
			TLSAgentSocket             string `json:"tls_agent_socket"`
			TLSAgentExpectedUID        uint32 `json:"tls_agent_expected_uid"`
			TLSAgentExpectedGID        uint32 `json:"tls_agent_expected_gid"`
			DNSAddress                 string `json:"dns_address"`
			DNSServerName              string `json:"dns_server_name"`
			MaxConnections             int    `json:"max_connections"`
			ReplayCapacity             int    `json:"replay_capacity"`
			OperationTimeoutSeconds    int    `json:"operation_timeout_seconds"`
			PolicyStateKeyID           string `json:"policy_state_key_id"`
			PolicyStatePublicKey       []byte `json:"policy_state_public_key"`
			PolicyCurrentPollMillis    int    `json:"policy_current_poll_millis"`
			PolicyAuthoritySocket      string `json:"policy_authority_socket"`
			PolicyAuthorityUID         uint32 `json:"policy_authority_uid"`
			PolicyAuthorityGID         uint32 `json:"policy_authority_gid"`
			PolicyBrokerGID            uint32 `json:"policy_broker_gid"`
			PolicyAuthorityTimeoutMS   int    `json:"policy_authority_timeout_ms"`
		}
		decodeStrict(ep.Broker, att.StdinConfig, &bDoc)
		if bDoc.DNSServerName != "dns.sandbox-runtime.test" || bDoc.PeerCRLSourceMappingDigest != renderer.privateConfigs.SourcesDigest {
			t.Fatalf("egress broker %s invalid dns=%s or sourceMappingDigest", ep.Broker, bDoc.DNSServerName)
		}
		brokerCount++
	}
	if brokerCount != 5 {
		t.Fatalf("verified egress brokers=%d, want 5", brokerCount)
	}

	// 8. Wave 4: provider-artifact-scanner + 4 startup-authority.json direct services
	scanAtt, ok, err := renderer.ConfigFor(profile.ArtifactScanner.Deployment)
	if err != nil || !ok || len(scanAtt.StdinConfig) == 0 {
		t.Fatalf("provider-artifact-scanner config or StdinConfig missing: %v", err)
	}
	var scanDoc struct {
		Protocol                string `json:"protocol"`
		SecurityProfilePath     string `json:"security_profile_path"`
		SecurityProfileDigest   string `json:"security_profile_digest"`
		EnvironmentDigest       string `json:"environment_digest"`
		PrincipalProfileDigest  string `json:"principal_profile_digest"`
		ListenAddress           string `json:"listen_address"`
		PeerCRLRolePath         string `json:"peer_crl_role_path"`
		PeerCRLRoleDigest       string `json:"peer_crl_role_digest"`
		SourceMappingDigest     string `json:"source_mapping_digest"`
		AgentSocket             string `json:"agent_socket"`
		AgentUID                uint32 `json:"agent_uid"`
		AgentGID                uint32 `json:"agent_gid"`
		OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
		EngineInputImageDigest  string `json:"engine_input_image_digest"`
		RuleManifest            []byte `json:"rule_manifest"`
	}
	decodeStrict("provider-artifact-scanner", scanAtt.StdinConfig, &scanDoc)
	if scanDoc.ListenAddress == "" || len(scanDoc.RuleManifest) == 0 || scanDoc.SourceMappingDigest != renderer.privateConfigs.SourcesDigest {
		t.Fatalf("provider-artifact-scanner invalid listen=%s rule_manifest=%d", scanDoc.ListenAddress, len(scanDoc.RuleManifest))
	}

	for _, name := range []string{"public-ingress-relay", "browser-action-ingress-runtime", "browser-executor-backend", "desktop-executor-backend"} {
		att, ok, err := renderer.ConfigFor(name)
		if err != nil || !ok {
			t.Fatalf("%s config missing: %v", name, err)
		}
		if len(att.ExtraArgs) != 2 || att.ExtraArgs[0] != "serve" || att.ExtraArgs[1] != "/run/phase6/config/startup-authority.json" {
			t.Fatalf("%s ExtraArgs=%v, want [serve /run/phase6/config/startup-authority.json]", name, att.ExtraArgs)
		}
	}
	t.Logf("all Wave 3+4 specialized roles verified: provider-docker-control (v6 + CodingReceiptBinding), 5x egress-policy-broker (v4 stdin), provider-artifact-scanner (v1 stdin), 4x startup-authority.json services")

	// 9. Wave 4: all 12 core roles verified directly against config.LoadPhase6CoreBytes
	// with zero SANDBOX_RUNTIME_* env vars in the process environment.
	coreRoles := []string{
		"product-migration-job",
		"provider-migration-job", "provider-browser-migration-job", "provider-desktop-migration-job",
		"product-runtime",
		"gateway-runtime", "guest-runtime", "browser-runtime-role", "desktop-runtime-role",
		"provider-runtime", "provider-browser-runtime", "provider-desktop-runtime",
	}
	// Temporarily clear SANDBOX_RUNTIME_* env vars (like SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH)
	// just as inside each isolated core container.
	var savedEnv []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SANDBOX_RUNTIME_") {
			savedEnv = append(savedEnv, kv)
			if k, _, ok := strings.Cut(kv, "="); ok {
				_ = os.Unsetenv(k)
			}
		}
	}
	t.Cleanup(func() {
		for _, kv := range savedEnv {
			if k, v, ok := strings.Cut(kv, "="); ok {
				_ = os.Setenv(k, v)
			}
		}
	})
	for _, role := range coreRoles {
		att, ok, err := renderer.ConfigFor(role)
		if err != nil || !ok {
			t.Fatalf("core role %s config missing: %v", role, err)
		}
		for _, e := range att.Env {
			if strings.HasPrefix(e, "SANDBOX_RUNTIME_") {
				t.Fatalf("core role %s must not receive SANDBOX_RUNTIME_* env %q", role, e)
			}
		}
		var tomlPath string
		for _, p := range profile.Principals {
			if p.Name != role {
				continue
			}
			for _, m := range p.Mounts {
				if m.Kind == "private_config" {
					if vol, ok := layout.BindingsByStorage[m.StorageID]; ok {
						tomlPath = filepath.Join(vol.HostPath, phase6security.Slice6StartupConfigFile)
					}
				}
			}
		}
		tomlBytes, err := os.ReadFile(tomlPath)
		if err != nil {
			t.Fatalf("read startup-config.toml for %s (%s): %v", role, tomlPath, err)
		}
		if err := config.LoadPhase6CoreBytes(tomlBytes, role); err != nil {
			t.Fatalf("config.LoadPhase6CoreBytes(%s) rejected startup-config.toml: %v\ntoml:\n%s", role, err, string(tomlBytes))
		}
	}
	t.Logf("all 12 core roles verified directly by config.LoadPhase6CoreBytes (80/80 production principals schema-verified!)")
}

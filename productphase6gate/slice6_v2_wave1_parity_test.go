//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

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
		if doc.Protocol != slice6V2MaterialAgentProtoV2 || doc.VaultServerName != "vault.sandbox-runtime.test" || len(doc.Bindings) == 0 || len(doc.VaultCABundle) == 0 {
			t.Fatalf("material agent %s invalid fields: proto=%s bindings=%d ca=%d", ms.AgentDeployment, doc.Protocol, len(doc.Bindings), len(doc.VaultCABundle))
		}
		matCount++
	}
	if matCount != 11 {
		t.Fatalf("verified material agents=%d, want 11", matCount)
	}
	t.Logf("all 49 Wave 2 agents verified: 38 workload-tls-agent (29 v5 + 9 v6) + 11 workload-material-agent (v3)")
}

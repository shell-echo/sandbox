//go:build phase6slice6gate

package productphase6gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/dockercontrol"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
)

func TestSlice6V2LocalPreflightParity(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to run local preflight parity")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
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
	vault, err := newSlice6V2FDMaterialVault(profile, plan)
	if err != nil {
		t.Fatalf("newSlice6V2FDMaterialVault: %v", err)
	}
	defer vault.Zeroize()
	if _, err := rebindSlice6V2ProfileCrypto(&profile, vault, "s6-"+runID[:12]); err != nil {
		t.Fatalf("rebindSlice6V2ProfileCrypto: %v", err)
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
	renderer.fdVault = vault
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}
	defer renderer.Zeroize()

	// 1. provider-docker-control preflight parity
	ctrlAtt, ok, err := renderer.ConfigFor("provider-docker-control")
	if err != nil || !ok {
		t.Fatalf("provider-docker-control config missing: %v", err)
	}
	var ctrlDoc struct {
		Protocol                string                             `json:"protocol"`
		SecurityProfileDigest   string                             `json:"security_profile_digest"`
		EnvironmentDigest       string                             `json:"environment_digest"`
		PrincipalProfileDigest  string                             `json:"principal_profile_digest"`
		ListenAddress           string                             `json:"listen_address"`
		PeerCRLRoleDigest       string                             `json:"peer_crl_role_digest"`
		SourceMappingDigest     string                             `json:"source_mapping_digest"`
		AgentSocket             string                             `json:"agent_socket"`
		AgentUID                uint32                             `json:"agent_uid"`
		AgentGID                uint32                             `json:"agent_gid"`
		OperationTimeoutSeconds int                                `json:"operation_timeout_seconds"`
		ReceiptBinding          dockercontrol.CodingReceiptBinding `json:"receipt_binding"`
	}
	if err := json.Unmarshal(ctrlAtt.FDLoaderConfig, &ctrlDoc); err != nil {
		t.Fatalf("unmarshal provider-docker-control: %v", err)
	}
	if b, bErr := profile.PrivateServiceBoundary("coding", ctrlDoc.ListenAddress); bErr != nil {
		t.Errorf("provider-docker-control PrivateServiceBoundary(%q): %v", ctrlDoc.ListenAddress, bErr)
	} else {
		if err := ctrlDoc.ReceiptBinding.Validate(); err != nil {
			t.Errorf("provider-docker-control ReceiptBinding.Validate: %v", err)
		}
		if ctrlDoc.ReceiptBinding.ProfileDigest != profile.ProfileDigest {
			t.Errorf("provider-docker-control ReceiptBinding.ProfileDigest mismatch")
		}
		if ctrlDoc.ReceiptBinding.PeerPrincipalDigest != b.Provider.PrincipalDigest {
			t.Errorf("provider-docker-control ReceiptBinding.PeerPrincipalDigest mismatch")
		}
		if err := profile.BindCodingPlan(ctrlDoc.ReceiptBinding.Plan); err != nil {
			t.Errorf("provider-docker-control BindCodingPlan: %v", err)
		}
		rolePath := filepath.Join(layout.BindingsByStorage["provider-docker-control-private-config"].HostPath, securityprofile.Slice6PeerCRLRoleFile)
		if _, err := securityprofile.VerifyPeerCRLRoleFileV2(rolePath, profile, ctrlDoc.SourceMappingDigest, ctrlDoc.PeerCRLRoleDigest, b.Service.PrincipalDigest); err != nil {
			t.Errorf("provider-docker-control VerifyPeerCRLRoleFileV2: %v", err)
		}
		if binding, agent, subject, err := profile.TLSAgentForSubject(b.Service.Name); err != nil {
			t.Errorf("provider-docker-control TLSAgentForSubject: %v", err)
		} else if subject.PrincipalDigest != b.Service.PrincipalDigest || ctrlDoc.AgentSocket != binding.SocketPath || ctrlDoc.AgentUID != binding.AgentUID || ctrlDoc.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
			t.Errorf("provider-docker-control agent mismatch: got sock=%s uid=%d gid=%d want sock=%s uid=%d gid=%d", ctrlDoc.AgentSocket, ctrlDoc.AgentUID, ctrlDoc.AgentGID, binding.SocketPath, binding.AgentUID, binding.AgentGID)
		}
	}

	// 2. provider-artifact-scanner preflight parity
	scanAtt, ok, err := renderer.ConfigFor("provider-artifact-scanner")
	if err != nil || !ok {
		t.Fatalf("provider-artifact-scanner config missing: %v", err)
	}
	var scanDoc struct {
		ListenAddress       string `json:"listen_address"`
		PeerCRLRoleDigest   string `json:"peer_crl_role_digest"`
		SourceMappingDigest string `json:"source_mapping_digest"`
		AgentSocket         string `json:"agent_socket"`
		AgentUID            uint32 `json:"agent_uid"`
		AgentGID            uint32 `json:"agent_gid"`
	}
	if err := json.Unmarshal(scanAtt.StdinConfig, &scanDoc); err != nil {
		t.Fatalf("unmarshal provider-artifact-scanner: %v", err)
	}
	if b, bErr := profile.PrivateServiceBoundary("scanner", scanDoc.ListenAddress); bErr != nil {
		t.Errorf("provider-artifact-scanner PrivateServiceBoundary(%q): %v", scanDoc.ListenAddress, bErr)
	} else {
		rolePath := filepath.Join(layout.BindingsByStorage["provider-artifact-scanner-private-config"].HostPath, securityprofile.Slice6PeerCRLRoleFile)
		if _, err := securityprofile.VerifyPeerCRLRoleFileV2(rolePath, profile, scanDoc.SourceMappingDigest, scanDoc.PeerCRLRoleDigest, b.Service.PrincipalDigest); err != nil {
			t.Errorf("provider-artifact-scanner VerifyPeerCRLRoleFileV2: %v", err)
		}
	}

	// 3. provider-runtime TOML + Coding v3 preflight parity
	provTOMLPath := filepath.Join(layout.BindingsByStorage["provider-runtime-private-config"].HostPath, securityprofile.Slice6StartupConfigFile)
	if err := config.Load(provTOMLPath); err != nil {
		t.Fatalf("config.Load(provider-runtime): %v", err)
	}
	pCfg := config.ProviderProcess
	if err := pCfg.Validate(); err != nil {
		t.Errorf("provider-runtime ProviderProcess.Validate: %v", err)
	}
	if edge, _, owner, _, _, err := profile.ProductProviderInstanceBoundary("provider-runtime"); err != nil {
		t.Errorf("provider-runtime ProductProviderInstanceBoundary: %v", err)
	} else {
		if edge.TargetAddress != pCfg.Transport.Address.Addr() {
			t.Errorf("provider-runtime transport addr=%q want %q", pCfg.Transport.Address.Addr(), edge.TargetAddress)
		}
		if pg, err := profile.ResolveSlice6FinalPostgresAuthority(owner.Name); err != nil {
			t.Errorf("provider-runtime ResolveSlice6FinalPostgresAuthority: %v", err)
		} else if pg.BrokerOnly || pg.Dialer != owner.Name || pg.Migration || pg.Database != "provider" || pg.SQLRole != pCfg.Postgres.RuntimeRole ||
			pg.Signer.SocketPath != pCfg.Postgres.ClientAgentSocket || pg.Signer.AgentUID != pCfg.Postgres.ClientAgentUID || pg.Signer.AgentGID != pCfg.Postgres.ClientAgentGID {
			t.Errorf("provider-runtime PG authority mismatch: pg=%+v cfg=%+v", pg, pCfg.Postgres)
		}
		if pCfg.Coding.PrivateServices == nil {
			t.Errorf("provider-runtime Coding.PrivateServices is nil")
		} else {
			if _, err := profile.PrivateServiceBoundary("coding", pCfg.Coding.PrivateServices.ControlAddress); err != nil {
				t.Errorf("provider-runtime coding control boundary(%q): %v", pCfg.Coding.PrivateServices.ControlAddress, err)
			}
			if _, err := profile.PrivateServiceBoundary("scanner", pCfg.Coding.PrivateServices.ScannerAddress); err != nil {
				t.Errorf("provider-runtime scanner boundary(%q): %v", pCfg.Coding.PrivateServices.ScannerAddress, err)
			}
		}
	}

	// 4. browser-action-ingress-runtime authority parity
	baiPath := filepath.Join(layout.BindingsByStorage["browser-action-ingress-runtime-private-config"].HostPath, securityprofile.Slice6StartupAuthorityFile)
	baiRaw, err := os.ReadFile(baiPath)
	if err != nil {
		t.Fatalf("read browser-action-ingress startup-authority.json: %v", err)
	}
	var baiDoc struct {
		ListenAddress        string `json:"listen_address"`
		ProviderOrigin       string `json:"provider_origin"`
		ExpectedCapacityUser string `json:"expected_capacity_user"`
		WitnessDatabase      string `json:"witness_database"`
		WitnessUser          string `json:"witness_user"`
		MaterialProvider     struct {
			Type                    string `json:"type"`
			Alias                   string `json:"alias"`
			SocketPath              string `json:"socket_path"`
			ExpectedUID             int64  `json:"expected_uid"`
			ExpectedGID             int64  `json:"expected_gid"`
			OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
		} `json:"material_provider"`
		MaterialBindings []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Document string `json:"document"`
		} `json:"material_bindings"`
	}
	if err := json.Unmarshal(baiRaw, &baiDoc); err != nil {
		t.Fatalf("unmarshal browser-action-ingress: %v", err)
	}
	if _, _, _, _, _, err := profile.BrowserActionIngressProviderBoundary(baiDoc.ProviderOrigin); err != nil {
		t.Errorf("browser-action-ingress ProviderBoundary(%q): %v", baiDoc.ProviderOrigin, err)
	}
	for _, b := range baiDoc.MaterialBindings {
		var sb secretref.Binding
		if err := json.Unmarshal([]byte(b.Document), &sb); err != nil {
			t.Errorf("browser-action-ingress binding %s unmarshal: %v", b.ID, err)
		} else if sb.Role != secretref.RoleGateway {
			t.Errorf("browser-action-ingress binding %s role=%q want gateway", b.ID, sb.Role)
		}
	}
	// 5. provider-desktop-runtime desktopcandidate LoadCurrent + VerifySource parity
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("abs repoRoot: %v", err)
	}
	candDir, candImg, err := prepareSlice6V2DesktopCandidate(profile, repoRoot, workRoot)
	if err != nil {
		t.Fatalf("prepareSlice6V2DesktopCandidate: %v", err)
	}
	loadedCand, err := desktopcandidate.LoadCurrent(filepath.Join(candDir, "candidate.json"))
	if err != nil {
		t.Fatalf("desktopcandidate.LoadCurrent: %v", err)
	}
	if loadedCand.ImageDigest != candImg {
		t.Errorf("desktop candidate image digest mismatch: %q vs %q", loadedCand.ImageDigest, candImg)
	}
	if err := loadedCand.VerifySource(repoRoot); err != nil {
		t.Errorf("desktop candidate VerifySource: %v", err)
	}

	t.Log("preflight parity check complete")
}

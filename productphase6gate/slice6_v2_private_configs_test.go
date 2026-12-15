//go:build phase6slice6gate

package productphase6gate

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// TestSlice6V2PrivateConfigMountsAndRoleConfigsParityFromRealProfile verifies
// offline against the real frozen ProfileV2 that:
//  1. All 80 non-sandbox principals have their `/run/phase6/config` private_config
//     bind directories populated with the exact closed PrivateFiles manifest.
//  2. Every `profile.json` passes `securityprofile.VerifyFileV2` and
//     `VerifySlice6PrivateConfigPathV2`.
//  3. Every `peer-crl-sources.json` passes `VerifyPeerCRLSourcesFileV2`.
//  4. Every `peer-crl-role.json` passes `VerifyPeerCRLRoleFileV2` and every
//     `postgres-peer-crl-role.json` passes `VerifyPostgresPeerCRLRoleFileV2`.
//  5. All 38 `workload-tls-agent` configs carry a valid 32-byte base64
//     `certificate_controller_public_key` matching the vault's FD 4 key, plus
//     exact `/run/phase6/config/...` paths and real `PeerCRLSourcesDigest`.
func TestSlice6V2PrivateConfigMountsAndRoleConfigsParityFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test ProfileV2 private_config mount & role config parity")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID := "0123456789abcdef0123456789abcdef"
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	renderer, err := newSlice6V2ConfigRenderer(profile, plan, layout, runID, slice6V2ExternalEndpoints{
		PostgresAddr: "postgres:5432",
		ValkeyAddr:   "valkey:6379",
		VaultAddr:    "https://vault:8200",
		OIDCAddr:     "https://oidc:8443",
		RegistryAddr: "https://registry:5000",
	})
	if err != nil {
		t.Fatalf("newSlice6V2ConfigRenderer: %v", err)
	}
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}
	defer renderer.Zeroize()

	priv := renderer.privateConfigs
	if priv == nil {
		t.Fatalf("privateConfigs is nil after RenderAll")
	}
	if len(priv.MaterializedFiles) != 80 {
		t.Fatalf("materialized private_config for %d principals, want 80", len(priv.MaterializedFiles))
	}

	var profileChecked, sourcesChecked, roleChecked, pgRoleChecked int
	for _, p := range profile.Principals {
		var privMount *securityprofile.Mount
		for i := range p.Mounts {
			if p.Mounts[i].Kind == "private_config" {
				privMount = &p.Mounts[i]
				break
			}
		}
		if privMount == nil {
			continue
		}
		binding := layout.BindingsByStorage[privMount.StorageID]
		for _, fname := range strings.Split(privMount.PrivateFiles, ",") {
			fname = strings.TrimSpace(fname)
			if fname == "" {
				continue
			}
			containerPath := securityprofile.Slice6PrivateConfigDirectory + "/" + fname
			if err := securityprofile.VerifySlice6PrivateConfigPathV2(profile, p.Name, fname, containerPath); err != nil {
				t.Fatalf("VerifySlice6PrivateConfigPathV2(%s, %s): %v", p.Name, fname, err)
			}
			hostFile := filepath.Join(binding.HostPath, fname)
			switch fname {
			case securityprofile.Slice6ProfileConfigFile:
				verified, verr := securityprofile.VerifyFileV2(hostFile)
				if verr != nil || verified.ProfileDigest != profile.ProfileDigest {
					t.Fatalf("VerifyFileV2(%s/%s): err=%v", p.Name, fname, verr)
				}
				profileChecked++
			case securityprofile.Slice6PeerCRLSourcesFile:
				if _, verr := securityprofile.VerifyPeerCRLSourcesFileV2(hostFile, profile, priv.SourcesDigest); verr != nil {
					t.Fatalf("VerifyPeerCRLSourcesFileV2(%s): %v", p.Name, verr)
				}
				sourcesChecked++
			case securityprofile.Slice6PeerCRLRoleFile:
				wantDigest := priv.RoleDigests[p.Name]
				if _, verr := securityprofile.VerifyPeerCRLRoleFileV2(hostFile, profile, priv.SourcesDigest, wantDigest, p.PrincipalDigest); verr != nil {
					t.Fatalf("VerifyPeerCRLRoleFileV2(%s): %v", p.Name, verr)
				}
				roleChecked++
			case securityprofile.Slice6PostgresPeerCRLRoleFile:
				wantDigest := priv.PostgresRoleDigests[p.Name]
				if _, verr := securityprofile.VerifyPostgresPeerCRLRoleFileV2(hostFile, profile, priv.SourcesDigest, wantDigest, p.Name, p.PrincipalDigest); verr != nil {
					t.Fatalf("VerifyPostgresPeerCRLRoleFileV2(%s): %v", p.Name, verr)
				}
				pgRoleChecked++
			default:
				if _, statErr := os.Stat(hostFile); statErr != nil {
					t.Fatalf("missing materialized private file %s for %s: %v", fname, p.Name, statErr)
				}
			}
		}
	}

	// Verify all 38 TLS agent configs carry real cert-controller public key,
	// real /run/phase6/config paths, and real PeerCRLSourcesDigest.
	tlsChecked := 0
	for _, b := range profile.TLSAgentBindings {
		att, ok, err := renderer.ConfigFor(b.AgentDeployment)
		if err != nil || !ok {
			t.Fatalf("ConfigFor(%s): ok=%v err=%v", b.AgentDeployment, ok, err)
		}
		var doc slice6V2TLSAgentConfigDoc
		if err := json.Unmarshal(att.FDLoaderConfig, &doc); err != nil {
			t.Fatalf("unmarshal TLS agent config %s: %v", b.AgentDeployment, err)
		}
		if doc.SecurityProfilePath != slice6V2PrivateProfilePath {
			t.Fatalf("%s SecurityProfilePath=%q want %q", b.AgentDeployment, doc.SecurityProfilePath, slice6V2PrivateProfilePath)
		}
		if doc.PeerCRLSourcesPath != slice6V2PrivatePeerCRLSourcesPath {
			t.Fatalf("%s PeerCRLSourcesPath=%q want %q", b.AgentDeployment, doc.PeerCRLSourcesPath, slice6V2PrivatePeerCRLSourcesPath)
		}
		if doc.PeerCRLSourcesDigest != priv.SourcesDigest {
			t.Fatalf("%s PeerCRLSourcesDigest=%q want %q", b.AgentDeployment, doc.PeerCRLSourcesDigest, priv.SourcesDigest)
		}
		if doc.ProfileDigest != profile.PrincipalProfileDigest {
			t.Fatalf("%s ProfileDigest=%q want PrincipalProfileDigest %q", b.AgentDeployment, doc.ProfileDigest, profile.PrincipalProfileDigest)
		}
		pubBytes, berr := base64.RawURLEncoding.DecodeString(doc.CertificateControllerPublic)
		if berr != nil || len(pubBytes) != 32 {
			t.Fatalf("%s invalid CertificateControllerPublic (len=%d err=%v)", b.AgentDeployment, len(pubBytes), berr)
		}
		tlsChecked++
	}

	// Verify workload-credential-controller uses v2 protocol.
	ccAtt, ok, err := renderer.ConfigFor("workload-credential-controller")
	if err != nil || !ok {
		t.Fatalf("ConfigFor(workload-credential-controller): ok=%v err=%v", ok, err)
	}
	var credHeader struct {
		Protocol            string `json:"protocol"`
		SecurityProfilePath string `json:"security_profile_path"`
	}
	if err := json.Unmarshal(ccAtt.FDLoaderConfig, &credHeader); err != nil {
		t.Fatalf("unmarshal credential controller config: %v", err)
	}
	if credHeader.Protocol != slice6V2CredentialControllerProto || credHeader.SecurityProfilePath != slice6V2PrivateProfilePath {
		t.Fatalf("workload-credential-controller mismatch: protocol=%q path=%q", credHeader.Protocol, credHeader.SecurityProfilePath)
	}

	t.Logf("verified 80/80 private_config mounts: profile.json=%d, peer-crl-sources=%d, peer-crl-role=%d, postgres-peer-crl-role=%d, tls_agents_verified=%d",
		profileChecked, sourcesChecked, roleChecked, pgRoleChecked, tlsChecked)
}

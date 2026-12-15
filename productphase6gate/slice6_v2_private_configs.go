//go:build phase6slice6gate

package productphase6gate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// slice6V2PrivateConfigArtifacts holds the validated ProfileV2 PeerCRL
// source mapping and per-principal derived role digests materialized into
// each principal's read-only `/run/phase6/config` bind mount.
type slice6V2PrivateConfigArtifacts struct {
	ProfileBytes                []byte
	Sources                     securityprofile.PeerCRLSources
	SourcesBytes                []byte
	SourcesDigest               string
	RoleDigests                 map[string]string
	PostgresRoleDigests         map[string]string
	MaterializedFiles           map[string][]string
	GuestShellDigest            string
	DesktopCandidateImageDigest string
}

// buildSlice6V2PeerCRLSources constructs and validates the canonical
// ProfileV2 PeerCRLSources mapping against the frozen ProfileV2.
func buildSlice6V2PeerCRLSources(
	profile securityprofile.ProfileV2,
	generalIssuerID string,
	generalIssuerDigest string,
) (securityprofile.PeerCRLSources, []byte, error) {
	if err := profile.Validate(); err != nil {
		return securityprofile.PeerCRLSources{}, nil, fmt.Errorf("profile validate: %w", err)
	}
	if generalIssuerID == "" {
		generalIssuerID = "3d24b01e-81e2-42ac-a6d6-6203166d15ad"
	}
	if generalIssuerDigest == "" {
		generalIssuerDigest = sha256HexPrefixed([]byte("slice6-v2-general-issuer:" + profile.ProfileDigest))
	}

	var vaultDigest string
	var brokerCA securityprofile.DNSClientCA
	for _, svc := range profile.External {
		if svc.Name == "vault" {
			vaultDigest = svc.IdentityDigest
		}
		if svc.Name == "dns" && svc.DNSClientCA != nil {
			brokerCA = *svc.DNSClientCA
		}
	}
	if vaultDigest == "" || brokerCA.IssuerID == "" || brokerCA.IssuerDigest == "" {
		return securityprofile.PeerCRLSources{}, nil, fmt.Errorf("profile missing vault identity digest or dns broker CA")
	}

	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	tlsOwned := make(map[string]bool, len(profile.TLSAgentBindings))
	for _, b := range profile.TLSAgentBindings {
		tlsOwned[b.SubjectDeployment+"\x00"+b.SubjectPrincipalDigest] = true
	}
	pgOwners := make(map[string]bool, len(profile.PostgresClientAgents))
	for _, pg := range profile.PostgresClientAgents {
		pgOwners[pg.SubjectDeployment] = true
	}

	sourceForPeer := func(peerName string) string {
		if p, ok := principalBy[peerName]; ok && p.Kind == "egress_broker" {
			return "broker-peer"
		}
		return "general-peer"
	}

	seen := make(map[string]bool)
	var edges []securityprofile.PeerCRLEdgeBinding
	addEdge := func(edgeID, localDigest, direction, anchorID, peerName string) {
		key := edgeID + "/" + localDigest + "/" + direction
		if seen[key] {
			return
		}
		seen[key] = true
		edges = append(edges, securityprofile.PeerCRLEdgeBinding{
			EdgeID:               edgeID,
			LocalPrincipalDigest: localDigest,
			Direction:            direction,
			PeerAnchorID:         anchorID,
			SourceID:             sourceForPeer(peerName),
		})
	}

	for _, e := range profile.TrustEdges {
		if e.Authentication != "mtls" {
			continue
		}
		if e.ClientAnchorID != "" {
			if tlsOwned[e.From+"\x00"+e.FromPrincipalDigest] {
				addEdge(e.ID, e.FromPrincipalDigest, "outbound", e.ServerAnchorID, e.To)
			}
			if tlsOwned[e.To+"\x00"+e.ToPrincipalDigest] {
				addEdge(e.ID, e.ToPrincipalDigest, "inbound", e.ClientAnchorID, e.From)
			}
			continue
		}
		if e.To == "dns" && e.Protocol == "dns_tcp" && tlsOwned[e.From+"\x00"+e.FromPrincipalDigest] {
			addEdge(e.ID, e.FromPrincipalDigest, "outbound", e.ServerAnchorID, e.To)
			continue
		}
		if e.To == "postgres" && e.Protocol == "postgres" && pgOwners[e.From] {
			addEdge(e.ID, e.FromPrincipalDigest, "outbound", e.ServerAnchorID, e.To)
		}
	}

	slices.SortFunc(edges, func(a, b securityprofile.PeerCRLEdgeBinding) int {
		ka := a.EdgeID + "/" + a.LocalPrincipalDigest + "/" + a.Direction
		kb := b.EdgeID + "/" + b.LocalPrincipalDigest + "/" + b.Direction
		return strings.Compare(ka, kb)
	})

	sources := securityprofile.PeerCRLSources{
		Protocol:                    securityprofile.PeerCRLSourcesProtocolID,
		SecurityProfileDigest:       profile.ProfileDigest,
		VaultExternalIdentityDigest: vaultDigest,
		Sources: []securityprofile.PeerCRLSource{
			{
				ID:           "broker-peer",
				Mount:        "pki",
				IssuerID:     brokerCA.IssuerID,
				IssuerDigest: brokerCA.IssuerDigest,
			},
			{
				ID:           "general-peer",
				Mount:        "pki",
				IssuerID:     generalIssuerID,
				IssuerDigest: generalIssuerDigest,
			},
		},
		Edges: edges,
	}
	if err := sources.ValidateV2(profile); err != nil {
		return securityprofile.PeerCRLSources{}, nil, fmt.Errorf("PeerCRLSources.ValidateV2: %w", err)
	}
	raw, err := json.Marshal(sources)
	if err != nil {
		return securityprofile.PeerCRLSources{}, nil, fmt.Errorf("marshal PeerCRLSources: %w", err)
	}
	return sources, raw, nil
}

// materializeSlice6V2PrivateConfigMounts writes the exact closed PrivateFiles
// manifest declared by each ProfileV2 principal's `private_config` mount into
// its per-principal host bind directory (`<deployment>-private-config`, mounted
// read-only at `/run/phase6/config`).
func materializeSlice6V2PrivateConfigMounts(
	profile securityprofile.ProfileV2,
	layout *slice6V2MountLayout,
	runID string,
) (*slice6V2PrivateConfigArtifacts, error) {
	return materializeSlice6V2PrivateConfigMountsWithIssuer(profile, layout, runID, "", "")
}

func materializeSlice6V2PrivateConfigMountsWithIssuer(
	profile securityprofile.ProfileV2,
	layout *slice6V2MountLayout,
	runID string,
	generalIssuerID string,
	generalIssuerDigest string,
) (*slice6V2PrivateConfigArtifacts, error) {
	profileBytes, err := json.Marshal(profile)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical ProfileV2: %w", err)
	}
	if _, err := securityprofile.DecodeV2(profileBytes); err != nil {
		return nil, fmt.Errorf("DecodeV2 self-check: %w", err)
	}
	sources, sourcesBytes, err := buildSlice6V2PeerCRLSources(profile, generalIssuerID, generalIssuerDigest)
	if err != nil {
		return nil, err
	}
	sourcesDigest := sources.Digest()
	if _, err := securityprofile.DecodePeerCRLSourcesV2(sourcesBytes, profile, sourcesDigest); err != nil {
		return nil, fmt.Errorf("DecodePeerCRLSourcesV2 self-check: %w", err)
	}

	artifacts := &slice6V2PrivateConfigArtifacts{
		ProfileBytes:        profileBytes,
		Sources:             sources,
		SourcesBytes:        sourcesBytes,
		SourcesDigest:       sourcesDigest,
		RoleDigests:         make(map[string]string),
		PostgresRoleDigests: make(map[string]string),
		MaterializedFiles:   make(map[string][]string, len(profile.Principals)),
	}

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
		binding, ok := layout.BindingsByStorage[privMount.StorageID]
		if !ok || binding.HostPath == "" {
			return nil, fmt.Errorf("principal %s missing private_config storage binding %q", p.Name, privMount.StorageID)
		}
		if err := os.MkdirAll(binding.HostPath, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir private_config %s: %w", p.Name, err)
		}
		if err := os.Chmod(binding.HostPath, 0o700); err != nil {
			return nil, fmt.Errorf("chmod private_config dir %s: %w", p.Name, err)
		}
		if os.Geteuid() == 0 && p.UID > 0 && p.GID > 0 {
			if err := os.Chown(binding.HostPath, int(p.UID), int(p.GID)); err != nil {
				return nil, fmt.Errorf("chown private_config dir %s: %w", p.Name, err)
			}
		}

		files := strings.Split(privMount.PrivateFiles, ",")
		written := make([]string, 0, len(files))
		for _, fname := range files {
			fname = strings.TrimSpace(fname)
			if fname == "" {
				continue
			}
			var payload []byte
			switch fname {
			case securityprofile.Slice6ProfileConfigFile:
				payload = profileBytes
			case securityprofile.Slice6PeerCRLSourcesFile:
				payload = sourcesBytes
			case securityprofile.Slice6PeerCRLRoleFile:
				roleDoc, derr := securityprofile.DerivePeerCRLRoleDocumentV2(profile, sources, sourcesDigest, p.PrincipalDigest)
				if derr != nil {
					return nil, fmt.Errorf("DerivePeerCRLRoleDocumentV2(%s): %w", p.Name, derr)
				}
				payload, err = json.Marshal(roleDoc)
				if err != nil {
					return nil, fmt.Errorf("marshal peer-crl-role(%s): %w", p.Name, err)
				}
				artifacts.RoleDigests[p.Name] = roleDoc.Digest()
			case securityprofile.Slice6PostgresPeerCRLRoleFile:
				pgDoc, derr := securityprofile.DerivePostgresPeerCRLRoleDocumentV2(profile, sources, sourcesDigest, p.Name)
				if derr != nil {
					return nil, fmt.Errorf("DerivePostgresPeerCRLRoleDocumentV2(%s): %w", p.Name, derr)
				}
				payload, err = json.Marshal(pgDoc)
				if err != nil {
					return nil, fmt.Errorf("marshal postgres-peer-crl-role(%s): %w", p.Name, err)
				}
				artifacts.PostgresRoleDigests[p.Name] = pgDoc.Digest()
			case securityprofile.Slice6StartupConfigFile:
				payload = []byte(fmt.Sprintf("# sandbox-runtime phase6 slice6 v2 startup config\nrun_id = %q\ndeployment = %q\nprofile_digest = %q\n",
					runID, p.Name, profile.ProfileDigest))
			default:
				// Declared JSON authority inputs (startup-authority.json,
				// credential-authority.json, dependency-authority.json,
				// policy-authority.json).
				meta := map[string]any{
					"deployment":              p.Name,
					"file":                    fname,
					"run_id":                  runID,
					"security_profile_path":   filepath.Join(securityprofile.Slice6PrivateConfigDirectory, securityprofile.Slice6ProfileConfigFile),
					"security_profile_digest": profile.ProfileDigest,
					"principal_digest":        p.PrincipalDigest,
				}
				payload, err = json.Marshal(meta)
				if err != nil {
					return nil, fmt.Errorf("marshal %s(%s): %w", fname, p.Name, err)
				}
			}

			dest := filepath.Join(binding.HostPath, fname)
			if err := os.WriteFile(dest, payload, 0o600); err != nil {
				return nil, fmt.Errorf("write %s for %s: %w", fname, p.Name, err)
			}
			if err := os.Chmod(dest, 0o600); err != nil {
				return nil, fmt.Errorf("chmod %s for %s: %w", fname, p.Name, err)
			}
			if os.Geteuid() == 0 && p.UID > 0 && p.GID > 0 {
				if err := os.Chown(dest, int(p.UID), int(p.GID)); err != nil {
					return nil, fmt.Errorf("chown %s for %s: %w", fname, p.Name, err)
				}
			}
			written = append(written, fname)
		}
		artifacts.MaterializedFiles[p.Name] = written
	}

	return artifacts, nil
}

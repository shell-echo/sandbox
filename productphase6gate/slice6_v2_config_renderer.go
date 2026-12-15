//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const slice6V2ContainerConfigPath = "/run/sandbox-runtime/slice6-v2-config.json"

// slice6V2ExternalEndpoints holds non-secret internal addresses of the 5
// external infrastructure services for one Slice 6 formal run.
type slice6V2ExternalEndpoints struct {
	PostgresAddr string `json:"postgres_addr,omitempty"`
	ValkeyAddr   string `json:"valkey_addr,omitempty"`
	VaultAddr    string `json:"vault_addr,omitempty"`
	OIDCAddr     string `json:"oidc_addr,omitempty"`
	RegistryAddr string `json:"registry_addr,omitempty"`
}

// slice6V2RenderedPrincipalConfig is the canonical non-secret runtime wiring
// document mounted read-only (0600) into each of the 82 ProfileV2 containers.
type slice6V2RenderedPrincipalConfig struct {
	SchemaVersion      string                    `json:"schema_version"`
	RunID              string                    `json:"run_id"`
	ProfileDigest      string                    `json:"profile_digest"`
	DeploymentName     string                    `json:"deployment_name"`
	Wave               int                       `json:"wave"`
	BuildTarget        string                    `json:"build_target"`
	ExecutionClass     string                    `json:"execution_class"`
	Networks           []string                  `json:"networks,omitempty"`
	ServedSockets      []string                  `json:"served_sockets,omitempty"`
	ConsumedSockets    []string                  `json:"consumed_sockets,omitempty"`
	TLSAgentSubject    string                    `json:"tls_agent_subject,omitempty"`
	MaterialOwner      string                    `json:"material_owner,omitempty"`
	DockerControl      *slice6V2ControlCfg       `json:"docker_control,omitempty"`
	ArtifactScanner    *slice6V2ScannerCfg       `json:"artifact_scanner,omitempty"`
	ExternalEndpoints  slice6V2ExternalEndpoints `json:"external_endpoints,omitempty"`
	EgressPolicyIDs    []string                  `json:"egress_policy_ids,omitempty"`
	ProviderDatabaseID string                    `json:"provider_database_id,omitempty"`
}

type slice6V2ControlCfg struct {
	DaemonSocketPath string `json:"daemon_socket_path"`
	ReceiptTarget    string `json:"receipt_target"`
	EndpointCount    int    `json:"endpoint_count"`
}

type slice6V2ScannerCfg struct {
	RuleTarget         string `json:"rule_target"`
	RuleManifestDigest string `json:"rule_manifest_digest"`
	MaxRuleAgeSeconds  int64  `json:"max_rule_age_seconds"`
	MaxArtifactBytes   int64  `json:"max_artifact_bytes"`
	MaxConcurrentScans int    `json:"max_concurrent_scans"`
}

// slice6V2ConfigRenderer renders and caches per-principal 0600 runtime config
// files derived strictly from the frozen ProfileV2 and mount layout.
type slice6V2ConfigRenderer struct {
	profile                     securityprofile.ProfileV2
	plan                        *slice6V2StartupPlan
	layout                      *slice6V2MountLayout
	runID                       string
	configDir                   string
	external                    slice6V2ExternalEndpoints
	fdVault                     *slice6V2FDMaterialVault
	privateConfigs              *slice6V2PrivateConfigArtifacts
	attachments                 map[string]slice6V2PrincipalConfigAttachment
	generalIssuerID             string
	generalIssuerDg             string
	guestShellDigest            string
	desktopCandidateImageDigest string
}

func newSlice6V2ConfigRenderer(
	profile securityprofile.ProfileV2,
	plan *slice6V2StartupPlan,
	layout *slice6V2MountLayout,
	runID string,
	external slice6V2ExternalEndpoints,
) (*slice6V2ConfigRenderer, error) {
	if plan == nil || layout == nil || len(runID) != 32 {
		return nil, fmt.Errorf("valid plan, layout, and 32-char runID required")
	}
	return &slice6V2ConfigRenderer{
		profile:     profile,
		plan:        plan,
		layout:      layout,
		runID:       runID,
		configDir:   filepath.Join(layout.WorkRoot, "configs"),
		external:    external,
		attachments: make(map[string]slice6V2PrincipalConfigAttachment, len(profile.Principals)),
	}, nil
}

// RenderAll writes private 0600 canonical JSON configs for all 82 ProfileV2
// principals and precomputes their ConfigDigest and ReadySocketHostPath.
func (r *slice6V2ConfigRenderer) RenderAll() error {
	if err := os.MkdirAll(r.configDir, 0o700); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	if r.fdVault == nil {
		vault, err := newSlice6V2FDMaterialVault(r.profile, r.plan)
		if err != nil {
			return fmt.Errorf("init fd material vault: %w", err)
		}
		r.fdVault = vault
	}

	privArtifacts, err := materializeSlice6V2PrivateConfigMountsWithIssuer(r.profile, r.layout, r.runID, r.generalIssuerID, r.generalIssuerDg)
	if err != nil {
		return fmt.Errorf("materialize private_config mounts: %w", err)
	}
	if r.guestShellDigest != "" {
		privArtifacts.GuestShellDigest = r.guestShellDigest
	}
	if r.desktopCandidateImageDigest != "" {
		privArtifacts.DesktopCandidateImageDigest = r.desktopCandidateImageDigest
	}
	r.privateConfigs = privArtifacts
	r.fdVault.peerCRLSourcesDigest = privArtifacts.SourcesDigest

	// Derive real certificate-controller Ed25519 response public key from fdVault (FD 4).
	var certControllerPubKeyB64 string
	if _, ccFiles, ok := r.fdVault.MaterialFor("certificate-controller"); ok {
		for _, f := range ccFiles {
			if f.FD == 4 && len(f.Data) == ed25519.PrivateKeySize {
				pub := ed25519.PrivateKey(f.Data).Public().(ed25519.PublicKey)
				certControllerPubKeyB64 = base64.RawURLEncoding.EncodeToString(pub)
				break
			}
		}
	}

	// Pre-index bindings by agent/consumer for O(1) lookup.
	tlsByAgent := make(map[string]securityprofile.TLSAgentBinding, len(r.profile.TLSAgentBindings))
	tlsBySubject := make(map[string][]securityprofile.TLSAgentBinding)
	for _, b := range r.profile.TLSAgentBindings {
		tlsByAgent[b.AgentDeployment] = b
		tlsBySubject[b.SubjectDeployment] = append(tlsBySubject[b.SubjectDeployment], b)
	}

	matByAgent := make(map[string]securityprofile.Slice6MaterialSocketBinding, len(r.profile.MaterialSockets))
	matByOwner := make(map[string][]securityprofile.Slice6MaterialSocketBinding)
	for _, ms := range r.profile.MaterialSockets {
		matByAgent[ms.AgentDeployment] = ms
		matByOwner[ms.OwnerDeployment] = append(matByOwner[ms.OwnerDeployment], ms)
	}

	credClients := make(map[string][]string)
	var credServed []string
	for _, cs := range r.profile.CredentialIssuerSockets {
		credServed = append(credServed, cs.SocketPath)
		credClients[cs.ClientDeployment] = append(credClients[cs.ClientDeployment], cs.SocketPath)
	}
	sort.Strings(credServed)

	bgByConsumer := make(map[string][]string)
	var bgServed []string
	for _, bs := range r.profile.BreakGlassSockets {
		bgServed = append(bgServed, bs.SocketPath)
		if bs.ClientDeployment != "" {
			bgByConsumer[bs.ClientDeployment] = append(bgByConsumer[bs.ClientDeployment], bs.SocketPath)
		}
	}
	sort.Strings(bgServed)

	dbByDeployment := make(map[string]string)
	for _, db := range r.profile.ProviderDatabases {
		if db.OwnerDeployment != "" {
			dbByDeployment[db.OwnerDeployment] = db.DatabaseName
		}
	}

	egressByDeployment := make(map[string][]string)
	for _, ep := range r.profile.EgressPolicies {
		if ep.Broker != "" {
			egressByDeployment[ep.Broker] = append(egressByDeployment[ep.Broker], ep.ID)
		}
		if ep.Principal != "" {
			egressByDeployment[ep.Principal] = append(egressByDeployment[ep.Principal], ep.ID)
		}
	}

	resolveHostSocket := func(storageID, socketPath string) string {
		if storageID == "" || socketPath == "" {
			return ""
		}
		vol, ok := r.layout.BindingsByStorage[storageID]
		if !ok || vol.HostPath == "" {
			return ""
		}
		base := filepath.Base(socketPath)
		if base == "." || base == "/" || base == "" {
			return ""
		}
		return filepath.Join(vol.HostPath, base)
	}

	for _, p := range r.profile.Principals {
		spec, ok := r.plan.CatalogByName[p.Name]
		if !ok {
			return fmt.Errorf("principal %s missing from catalog", p.Name)
		}
		doc := slice6V2RenderedPrincipalConfig{
			SchemaVersion:     "sandbox-runtime/phase6-slice6-v2-principal-config/v1",
			RunID:             r.runID,
			ProfileDigest:     r.profile.ProfileDigest,
			DeploymentName:    p.Name,
			Wave:              r.plan.WaveByName[p.Name],
			BuildTarget:       spec.BuildTarget,
			ExecutionClass:    spec.ExecutionClass,
			Networks:          append([]string(nil), p.Networks...),
			ExternalEndpoints: r.external,
		}

		var readySockHost string
		if p.Name == "workload-credential-controller" {
			doc.ServedSockets = append(doc.ServedSockets, credServed...)
			// workload-credential-controller opens its bootstrap listener for
			// certificate-controller first, then opens the other 11 listeners
			// once certificate-controller issues its managed Vault TLS cert.
			for _, cs := range r.profile.CredentialIssuerSockets {
				if cs.ClientDeployment == "certificate-controller" {
					readySockHost = resolveHostSocket(cs.SocketStorageID, cs.SocketPath)
					break
				}
			}
			if readySockHost == "" && len(r.profile.CredentialIssuerSockets) > 0 {
				first := r.profile.CredentialIssuerSockets[0]
				readySockHost = resolveHostSocket(first.SocketStorageID, first.SocketPath)
			}
		}
		if p.Name == "break-glass-controller" {
			doc.ServedSockets = append(doc.ServedSockets, bgServed...)
			if len(r.profile.BreakGlassSockets) > 0 {
				first := r.profile.BreakGlassSockets[0]
				readySockHost = resolveHostSocket(first.SocketStorageID, first.SocketPath)
			}
		}
		if b, ok := tlsByAgent[p.Name]; ok {
			doc.TLSAgentSubject = b.SubjectDeployment
			if b.SocketPath != "" {
				doc.ServedSockets = append(doc.ServedSockets, b.SocketPath)
				readySockHost = resolveHostSocket(b.SocketStorageID, b.SocketPath)
			}
		}
		if ms, ok := matByAgent[p.Name]; ok {
			doc.MaterialOwner = ms.OwnerDeployment
			if ms.SocketPath != "" {
				doc.ServedSockets = append(doc.ServedSockets, ms.SocketPath)
				readySockHost = resolveHostSocket(ms.SocketStorageID, ms.SocketPath)
			}
		}
		for _, ep := range r.profile.EgressPolicies {
			if ep.Authority.DeploymentName == p.Name && ep.Authority.SocketStorageID != "" {
				sockPath := filepath.Join(ep.Authority.SocketDirectory, "current.sock")
				doc.ServedSockets = append(doc.ServedSockets, sockPath)
				readySockHost = resolveHostSocket(ep.Authority.SocketStorageID, sockPath)
				break
			}
		}
		for _, b := range tlsBySubject[p.Name] {
			if b.SocketPath != "" {
				doc.ConsumedSockets = append(doc.ConsumedSockets, b.SocketPath)
			}
		}
		for _, ms := range matByOwner[p.Name] {
			if ms.SocketPath != "" {
				doc.ConsumedSockets = append(doc.ConsumedSockets, ms.SocketPath)
			}
		}
		doc.ConsumedSockets = append(doc.ConsumedSockets, credClients[p.Name]...)
		doc.ConsumedSockets = append(doc.ConsumedSockets, bgByConsumer[p.Name]...)
		sort.Strings(doc.ServedSockets)
		sort.Strings(doc.ConsumedSockets)

		if p.Name == r.profile.DockerControl.Deployment {
			doc.DockerControl = &slice6V2ControlCfg{
				DaemonSocketPath: r.profile.DockerControl.DaemonSocketPath,
				ReceiptTarget:    r.profile.DockerControl.ReceiptTarget,
				EndpointCount:    len(r.profile.DockerControl.Endpoints),
			}
		}
		if p.Name == r.profile.ArtifactScanner.Deployment {
			doc.ArtifactScanner = &slice6V2ScannerCfg{
				RuleTarget:         r.profile.ArtifactScanner.RuleTarget,
				RuleManifestDigest: r.profile.ArtifactScanner.RuleManifestDigest,
				MaxRuleAgeSeconds:  r.profile.ArtifactScanner.MaxRuleAgeSeconds,
				MaxArtifactBytes:   r.profile.ArtifactScanner.MaxArtifactBytes,
				MaxConcurrentScans: r.profile.ArtifactScanner.MaxConcurrentScans,
			}
		}
		if dbScope, ok := dbByDeployment[p.Name]; ok {
			doc.ProviderDatabaseID = dbScope
		}
		if eScopes := egressByDeployment[p.Name]; len(eScopes) > 0 {
			sort.Strings(eScopes)
			doc.EgressPolicyIDs = eScopes
		}

		raw, err := json.Marshal(doc)
		if err != nil {
			return fmt.Errorf("marshal config %s: %w", p.Name, err)
		}
		fdTarget, fdFiles, isFD := r.fdVault.MaterialFor(p.Name)
		var extraArgs []string
		peerCRLDigest := r.privateConfigs.SourcesDigest
		if roleDigest, ok := r.privateConfigs.RoleDigests[p.Name]; ok && roleDigest != "" {
			peerCRLDigest = roleDigest
		}
		if isFD {
			if prodRaw, matched, err := buildSlice6V2ProductionRoleConfig(
				r.profile, r.fdVault, p.Name, r.runID, r.external.VaultAddr, certControllerPubKeyB64, peerCRLDigest,
			); err != nil {
				return fmt.Errorf("production role config %s: %w", p.Name, err)
			} else if matched {
				raw = prodRaw
			}
		} else {
			if dirRaw, _, dirArgs, matched, err := buildSlice6V2DirectRoleConfig(
				r.profile, r.plan, r.fdVault, p.Name, r.runID, r.external, peerCRLDigest,
			); err != nil {
				return fmt.Errorf("direct role config %s: %w", p.Name, err)
			} else if matched {
				raw = dirRaw
				extraArgs = dirArgs
			}
		}
		hostPath := filepath.Join(r.configDir, p.Name+".json")
		if err := os.WriteFile(hostPath, raw, 0o600); err != nil {
			return fmt.Errorf("write config %s: %w", p.Name, err)
		}
		if err := os.Chmod(hostPath, 0o600); err != nil {
			return fmt.Errorf("chmod config %s: %w", p.Name, err)
		}
		if os.Geteuid() == 0 {
			_ = os.Chown(hostPath, int(p.UID), int(p.GID))
		}
		var env []string
		if !isSlice6V2CoreRole(p.Name) {
			env = []string{
				"SANDBOX_RUNTIME_PHASE6_CONFIG=" + slice6V2ContainerConfigPath,
				"SANDBOX_RUNTIME_PHASE6_PROFILE_DIGEST=" + r.profile.ProfileDigest,
				"SANDBOX_RUNTIME_PHASE6_RUN_ID=" + r.runID,
			}
			if strings.HasPrefix(p.Name, "provider-docker-control") {
				env = append(env, "DOCKER_HOST=unix://"+r.profile.DockerControl.DaemonSocketPath)
			}
		}

		// If this principal's private_config mount declares startup-authority.json or
		// startup-config.toml, materialize the canonical config directly inside
		// /run/phase6/config with strict 0600 owned by p.UID:p.GID.
		for _, m := range p.Mounts {
			if m.Kind != "private_config" {
				continue
			}
			vol, ok := r.layout.BindingsByStorage[m.StorageID]
			if !ok || vol.HostPath == "" {
				continue
			}
			if strings.Contains(m.PrivateFiles, securityprofile.Slice6StartupAuthorityFile) {
				targetFile := filepath.Join(vol.HostPath, securityprofile.Slice6StartupAuthorityFile)
				if err := os.WriteFile(targetFile, raw, 0o600); err != nil {
					return fmt.Errorf("write %s for %s: %w", securityprofile.Slice6StartupAuthorityFile, p.Name, err)
				}
				_ = os.Chmod(targetFile, 0o600)
				if os.Geteuid() == 0 {
					_ = os.Chown(targetFile, int(p.UID), int(p.GID))
				}
				if extraFiles, extraErr := buildSlice6V2DataPlaneAuthorityFiles(r.profile, r.privateConfigs, p.Name, r.runID); extraErr != nil {
					return fmt.Errorf("build data-plane authority files %s: %w", p.Name, extraErr)
				} else {
					for fname, fbytes := range extraFiles {
						fp := filepath.Join(vol.HostPath, fname)
						if err := os.WriteFile(fp, fbytes, 0o600); err != nil {
							return fmt.Errorf("write %s for %s: %w", fname, p.Name, err)
						}
						_ = os.Chmod(fp, 0o600)
						if os.Geteuid() == 0 {
							_ = os.Chown(fp, int(p.UID), int(p.GID))
						}
					}
				}
			}
			if strings.Contains(m.PrivateFiles, securityprofile.Slice6StartupConfigFile) && isSlice6V2CoreRole(p.Name) {
				tomlBytes, tomlErr := buildSlice6V2CoreStartupTOML(r.profile, r.privateConfigs, p.Name, r.runID)
				if tomlErr != nil {
					return fmt.Errorf("build core TOML %s: %w", p.Name, tomlErr)
				}
				targetFile := filepath.Join(vol.HostPath, securityprofile.Slice6StartupConfigFile)
				if err := os.WriteFile(targetFile, tomlBytes, 0o600); err != nil {
					return fmt.Errorf("write %s for %s: %w", securityprofile.Slice6StartupConfigFile, p.Name, err)
				}
				_ = os.Chmod(targetFile, 0o600)
				if os.Geteuid() == 0 {
					_ = os.Chown(targetFile, int(p.UID), int(p.GID))
				}
				if extraFiles, extraErr := buildSlice6V2DataPlaneAuthorityFiles(r.profile, r.privateConfigs, p.Name, r.runID); extraErr != nil {
					return fmt.Errorf("build data-plane authority files %s: %w", p.Name, extraErr)
				} else {
					for fname, fbytes := range extraFiles {
						fp := filepath.Join(vol.HostPath, fname)
						if err := os.WriteFile(fp, fbytes, 0o600); err != nil {
							return fmt.Errorf("write %s for %s: %w", fname, p.Name, err)
						}
						_ = os.Chmod(fp, 0o600)
						if os.Geteuid() == 0 {
							_ = os.Chown(fp, int(p.UID), int(p.GID))
						}
					}
				}
			}
			break
		}

		var stdinCfg []byte
		if !isFD && (strings.HasPrefix(p.Name, "egress-broker-") || p.Name == r.profile.ArtifactScanner.Deployment) {
			stdinCfg = append([]byte(nil), raw...)
		}
		r.attachments[p.Name] = slice6V2PrincipalConfigAttachment{
			HostConfigPath:      hostPath,
			ContainerConfigPath: slice6V2ContainerConfigPath,
			ConfigDigest:        sha256HexPrefixed(raw),
			ExtraArgs:           extraArgs,
			Env:                 env,
			ReadySocketHostPath: readySockHost,
			FDLoaderTarget:      fdTarget,
			FDLoaderConfig:      raw,
			FDLoaderFiles:       fdFiles,
			StdinConfig:         stdinCfg,
		}
	}
	return nil
}

// Zeroize scrubs all in-memory private FD material held by the renderer.
func (r *slice6V2ConfigRenderer) Zeroize() {
	if r.fdVault != nil {
		r.fdVault.Zeroize()
	}
	for k, att := range r.attachments {
		for i := range att.FDLoaderFiles {
			clear(att.FDLoaderFiles[i].Data)
		}
		att.FDLoaderFiles = nil
		r.attachments[k] = att
	}
}

func (r *slice6V2ConfigRenderer) ConfigFor(deploymentName string) (slice6V2PrincipalConfigAttachment, bool, error) {
	att, ok := r.attachments[deploymentName]
	if !ok {
		return slice6V2PrincipalConfigAttachment{}, false, fmt.Errorf("no rendered config for %s", deploymentName)
	}
	return att, true, nil
}

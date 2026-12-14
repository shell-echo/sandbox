//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
)

const (
	slice6V2TLSAgentProtocolV5         = "sandbox-runtime.workload-tls-agent-config.v5"
	slice6V2TLSAgentProtocolV6         = "sandbox-runtime.workload-tls-agent-config.v6"
	slice6V2MaterialAgentProtoV2       = "sandbox-runtime.workload-material-agent-config.v3"
	slice6V2EgressAuthorityProtoV1     = "sandbox-runtime.egress-policy-state-authority-config.v2"
	slice6V2CredentialControllerProto  = "sandbox-runtime.workload-credential-controller-config.v3"
	slice6V2CertificateControllerProto = "sandbox-runtime.certificate-controller-config.v5"
	slice6V2BreakGlassControllerProto  = "sandbox-runtime.break-glass-controller-config.v3"
	slice6V2DockerControlTrustProto    = "sandbox-runtime.provider-docker-control-trust-config.v6"

	slice6V2PrivateProfilePath        = phase6security.Slice6PrivateConfigDirectory + "/" + phase6security.Slice6ProfileConfigFile
	slice6V2PrivatePeerCRLSourcesPath = phase6security.Slice6PrivateConfigDirectory + "/" + phase6security.Slice6PeerCRLSourcesFile
	slice6V2PrivatePeerCRLRolePath    = phase6security.Slice6PrivateConfigDirectory + "/" + phase6security.Slice6PeerCRLRoleFile
)

type slice6V2TLSAgentConfigDoc struct {
	Protocol                      string                      `json:"protocol"`
	Purpose                       string                      `json:"purpose,omitempty"`
	Postgres                      *slice6V2PostgresClientCfg  `json:"postgres,omitempty"`
	SecurityProfilePath           string                      `json:"security_profile_path"`
	SecurityProfileDigest         string                      `json:"security_profile_digest"`
	PeerCRLSourcesPath            string                      `json:"peer_crl_sources_path"`
	PeerCRLSourcesDigest          string                      `json:"peer_crl_sources_digest"`
	AgentDeployment               string                      `json:"agent_deployment"`
	SubjectDeployment             string                      `json:"subject_deployment"`
	EnvironmentDigest             string                      `json:"environment_digest"`
	ProfileDigest                 string                      `json:"profile_digest"`
	Requester                     securityprincipal.Principal `json:"requester"`
	Subject                       securityprincipal.Principal `json:"subject"`
	PolicyID                      string                      `json:"policy_id"`
	TrustDomain                   string                      `json:"trust_domain"`
	URI                           string                      `json:"uri"`
	DNSNames                      []string                    `json:"dns_names"`
	Usages                        []string                    `json:"usages"`
	VaultRole                     string                      `json:"vault_role"`
	MaxTTLSeconds                 int64                       `json:"max_ttl_seconds"`
	CertificateControllerSocket   string                      `json:"certificate_controller_socket"`
	CertificateControllerUID      uint32                      `json:"certificate_controller_uid"`
	CertificateControllerGID      uint32                      `json:"certificate_controller_gid"`
	CertificateControllerKeyID    string                      `json:"certificate_controller_key_id"`
	CertificateControllerPublic   string                      `json:"certificate_controller_public_key"`
	AgentPublicKey                string                      `json:"agent_public_key"`
	AgentRequestKeyID             string                      `json:"agent_request_key_id"`
	AgentUID                      uint32                      `json:"agent_uid"`
	AgentGID                      uint32                      `json:"agent_gid"`
	SignerSocket                  string                      `json:"signer_socket"`
	SignerSocketUID               uint32                      `json:"signer_socket_uid"`
	SignerSocketGID               uint32                      `json:"signer_socket_gid"`
	ExpectedRoleUID               uint32                      `json:"expected_role_uid"`
	ExpectedRoleGID               uint32                      `json:"expected_role_gid"`
	MaxConnections                int                         `json:"max_connections"`
	ReplayCapacity                int                         `json:"replay_capacity"`
	CertificateTTLSeconds         int                         `json:"certificate_ttl_seconds"`
	RotateAfterSeconds            int                         `json:"rotate_after_seconds"`
	OverlapSeconds                int                         `json:"overlap_seconds"`
	CheckIntervalMilliseconds     int                         `json:"check_interval_milliseconds"`
	RevocationPollIntervalSeconds int                         `json:"revocation_poll_interval_seconds"`
	RevocationMaxStalenessSeconds int                         `json:"revocation_max_staleness_seconds"`
	OperationTimeoutSeconds       int                         `json:"operation_timeout_seconds"`
}

type slice6V2PostgresClientCfg struct {
	OwnerDeployment string `json:"owner_deployment"`
	DatabaseName    string `json:"database_name"`
	RuntimeRole     string `json:"runtime_role"`
	CommonName      string `json:"common_name"`
	IssuerAnchorID  string `json:"issuer_anchor_id"`
}

type slice6V2MaterialAgentConfigDoc struct {
	Protocol                         string `json:"protocol"`
	SocketPath                       string `json:"socket_path"`
	SocketUID                        uint32 `json:"socket_uid"`
	SocketGID                        uint32 `json:"socket_gid"`
	ExpectedClientUID                uint32 `json:"expected_client_uid"`
	ExpectedClientGID                uint32 `json:"expected_client_gid"`
	MaxConnections                   int    `json:"max_connections"`
	MaxResolutions                   int    `json:"max_resolutions"`
	CredentialControllerSocket       string `json:"credential_controller_socket"`
	CredentialControllerUID          uint32 `json:"credential_controller_uid"`
	CredentialControllerGID          uint32 `json:"credential_controller_gid"`
	CredentialAgentID                string `json:"credential_agent_id"`
	CredentialPolicyID               string `json:"credential_policy_id"`
	CredentialBackendID              string `json:"credential_backend_id"`
	CredentialTTLSeconds             int    `json:"credential_ttl_seconds"`
	VaultEndpoint                    string `json:"vault_endpoint"`
	VaultServerName                  string `json:"vault_server_name"`
	VaultMount                       string `json:"vault_mount"`
	OperationTimeoutSeconds          int    `json:"operation_timeout_seconds"`
	SecurityProfilePath              string `json:"security_profile_path"`
	SecurityProfileDigest            string `json:"security_profile_digest"`
	CredentialBackendPolicy          string `json:"credential_backend_policy"`
	CredentialMaxTTLSeconds          int    `json:"credential_max_ttl_seconds"`
	VaultTLSAgentSocket              string `json:"vault_tls_agent_socket,omitempty"`
	VaultTLSAgentUID                 uint32 `json:"vault_tls_agent_uid,omitempty"`
	VaultTLSAgentGID                 uint32 `json:"vault_tls_agent_gid,omitempty"`
	BreakGlassSocket                 string `json:"break_glass_socket,omitempty"`
	BreakGlassControllerSocket       string `json:"break_glass_controller_socket,omitempty"`
	BreakGlassControllerUID          uint32 `json:"break_glass_controller_uid,omitempty"`
	BreakGlassControllerGID          uint32 `json:"break_glass_controller_gid,omitempty"`
	BreakGlassSocketGID              uint32 `json:"break_glass_socket_gid,omitempty"`
	BreakGlassControllerDirectoryGID uint32 `json:"break_glass_controller_directory_gid,omitempty"`
}

type slice6V2EgressAuthorityConfigDoc struct {
	Protocol                 string `json:"protocol"`
	Mode                     string `json:"mode"`
	SecurityProfilePath      string `json:"security_profile_path"`
	PolicyID                 string `json:"policy_id"`
	LedgerPath               string `json:"ledger_path"`
	SocketPath               string `json:"socket_path"`
	OperatorKeyID            string `json:"operator_key_id"`
	OperatorPublicKey        []byte `json:"operator_public_key"`
	ExpectedBrokerUID        uint32 `json:"expected_broker_uid"`
	ExpectedBrokerGID        uint32 `json:"expected_broker_gid"`
	MaxConnections           int    `json:"max_connections"`
	StateRefreshMillis       int    `json:"state_refresh_millis"`
	PolicyStateMaxAgeSeconds int    `json:"policy_state_max_age_seconds"`
}

// buildSlice6V2ProductionRoleConfig constructs the exact production binary
// JSON config document for the 54 FD-loader agent/authority principals
// (38 workload-tls-agent + 11 workload-material-agent + 5 egress-policy-state-authority)
// directly from the frozen ProfileV2 and in-memory FD material vault.
func buildSlice6V2ProductionRoleConfig(
	profile phase6security.ProfileV2,
	vault *slice6V2FDMaterialVault,
	deploymentName string,
	runID string,
	vaultEndpoint string,
	certControllerPubKeyB64 string,
	peerCRLSourcesDigest string,
) (raw []byte, matched bool, err error) {
	principalBy := make(map[string]phase6security.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	agent, ok := principalBy[deploymentName]
	if !ok {
		return nil, false, fmt.Errorf("unknown principal %q", deploymentName)
	}

	// 1. Check PostgresClientAgents (v6 protocol) and TLSAgentBindings (v5 protocol).
	for _, pg := range profile.PostgresClientAgents {
		if pg.AgentDeployment != deploymentName {
			continue
		}
		return marshalTLSAgentCfg(profile, principalBy, vault, agent, pg.TLSAgentBinding, &pg, certControllerPubKeyB64, peerCRLSourcesDigest)
	}
	for _, b := range profile.TLSAgentBindings {
		if b.AgentDeployment != deploymentName {
			continue
		}
		return marshalTLSAgentCfg(profile, principalBy, vault, agent, b, nil, certControllerPubKeyB64, peerCRLSourcesDigest)
	}

	// 2. Check MaterialSockets (workload-material-agent v2 protocol).
	for _, ms := range profile.MaterialSockets {
		if ms.AgentDeployment != deploymentName {
			continue
		}
		owner := principalBy[ms.OwnerDeployment]
		credCtrl := principalBy["workload-credential-controller"]
		var credSock string
		for _, cs := range profile.CredentialIssuerSockets {
			if cs.ClientDeployment == deploymentName {
				credSock = cs.SocketPath
				break
			}
		}
		var vaultTLSSock string
		var vaultTLSUID, vaultTLSGID uint32
		for _, tb := range profile.TLSAgentBindings {
			if tb.SubjectDeployment == deploymentName {
				vaultTLSSock = tb.SocketPath
				if ta, ok := principalBy[tb.AgentDeployment]; ok {
					vaultTLSUID, vaultTLSGID = ta.UID, ta.GID
				}
				break
			}
		}
		var bgSock, bgCtrlSock string
		bgCtrl := principalBy["break-glass-controller"]
		for _, bs := range profile.BreakGlassSockets {
			if bs.ServerDeployment == deploymentName {
				bgSock = bs.SocketPath
			}
			if bs.ClientDeployment == deploymentName {
				bgCtrlSock = bs.SocketPath
			}
		}
		doc := slice6V2MaterialAgentConfigDoc{
			Protocol:                         slice6V2MaterialAgentProtoV2,
			SocketPath:                       ms.SocketPath,
			SocketUID:                        agent.UID,
			SocketGID:                        owner.GID,
			ExpectedClientUID:                owner.UID,
			ExpectedClientGID:                owner.GID,
			MaxConnections:                   16,
			MaxResolutions:                   64,
			CredentialControllerSocket:       credSock,
			CredentialControllerUID:          credCtrl.UID,
			CredentialControllerGID:          credCtrl.GID,
			CredentialAgentID:                deploymentName,
			CredentialPolicyID:               "phase6-" + deploymentName,
			CredentialBackendID:              "vault-kv-v2",
			CredentialTTLSeconds:             300,
			VaultEndpoint:                    vaultEndpoint,
			VaultServerName:                  "vault",
			VaultMount:                       "secret",
			OperationTimeoutSeconds:          10,
			SecurityProfilePath:              slice6V2PrivateProfilePath,
			SecurityProfileDigest:            profile.ProfileDigest,
			CredentialBackendPolicy:          "phase6-read-only",
			CredentialMaxTTLSeconds:          600,
			VaultTLSAgentSocket:              vaultTLSSock,
			VaultTLSAgentUID:                 vaultTLSUID,
			VaultTLSAgentGID:                 vaultTLSGID,
			BreakGlassSocket:                 bgSock,
			BreakGlassControllerSocket:       bgCtrlSock,
			BreakGlassControllerUID:          bgCtrl.UID,
			BreakGlassControllerGID:          bgCtrl.GID,
			BreakGlassSocketGID:              owner.GID,
			BreakGlassControllerDirectoryGID: bgCtrl.GID,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, false, err
		}
		if spec, ok := phase6fdloader.SpecificationFor("workload-material-agent"); ok && len(raw) > spec.MaxConfigBytes {
			return nil, false, fmt.Errorf("material agent %s config %d bytes exceeds max %d", deploymentName, len(raw), spec.MaxConfigBytes)
		}
		return raw, true, nil
	}

	// 3. Check EgressPolicies (egress-policy-state-authority v1 protocol).
	for _, ep := range profile.EgressPolicies {
		if ep.Authority.DeploymentName != deploymentName {
			continue
		}
		broker := principalBy[ep.Broker]
		sockPath := filepath.Join(ep.Authority.SocketDirectory, "current.sock")
		ledgerPath := filepath.Join(ep.Authority.LedgerMountTarget, "ledger.json")
		refreshMs := ep.Authority.PollMillis
		if refreshMs < 50 || refreshMs > 1000 {
			refreshMs = 500
		}
		maxAge := ep.Authority.StateMaxAgeSeconds
		if maxAge < 1 || maxAge > 30 {
			maxAge = 30
		}
		opKeyID := ep.Authority.KeyID
		if opKeyID == "" {
			opKeyID = "phase6-op-" + runID[:8]
		}
		var opPub []byte
		if _, files, ok := vault.MaterialFor(deploymentName); ok && len(files) > 0 && len(files[0].Data) == ed25519.PrivateKeySize {
			opPub = append([]byte(nil), ed25519.PrivateKey(files[0].Data).Public().(ed25519.PublicKey)...)
		}
		doc := slice6V2EgressAuthorityConfigDoc{
			Protocol:                 slice6V2EgressAuthorityProtoV1,
			Mode:                     "serve",
			SecurityProfilePath:      slice6V2PrivateProfilePath,
			PolicyID:                 ep.ID,
			LedgerPath:               ledgerPath,
			SocketPath:               sockPath,
			OperatorKeyID:            opKeyID,
			OperatorPublicKey:        opPub,
			ExpectedBrokerUID:        broker.UID,
			ExpectedBrokerGID:        broker.GID,
			MaxConnections:           16,
			StateRefreshMillis:       refreshMs,
			PolicyStateMaxAgeSeconds: maxAge,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, false, err
		}
		if spec, ok := phase6fdloader.SpecificationFor("egress-policy-state-authority"); ok && len(raw) > spec.MaxConfigBytes {
			return nil, false, fmt.Errorf("egress authority %s config %d bytes exceeds max %d", deploymentName, len(raw), spec.MaxConfigBytes)
		}
		return raw, true, nil
	}

	// 4. Core FD-loader controllers (4 principals -> completes all 58/58 FD-loader principals).
	switch deploymentName {
	case "workload-credential-controller":
		var sockPath string
		if len(profile.CredentialIssuerSockets) > 0 {
			sockPath = profile.CredentialIssuerSockets[0].SocketPath
		}
		_, ledgerPath, err := phase6security.Slice6ControllerLedgerMount("workload-credential-controller")
		if err != nil {
			return nil, false, err
		}
		doc := struct {
			Protocol                string `json:"protocol"`
			SecurityProfilePath     string `json:"security_profile_path"`
			SecurityProfileDigest   string `json:"security_profile_digest"`
			SocketPath              string `json:"socket_path"`
			LedgerPath              string `json:"ledger_path"`
			SocketUID               uint32 `json:"socket_uid"`
			SocketGID               uint32 `json:"socket_gid"`
			MaxConnections          int    `json:"max_connections"`
			ReapIntervalSeconds     int    `json:"reap_interval_seconds"`
			OverlapSeconds          int    `json:"overlap_seconds"`
			VaultEndpoint           string `json:"vault_endpoint"`
			VaultServerName         string `json:"vault_server_name"`
			OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
		}{
			Protocol:                slice6V2CredentialControllerProto,
			SecurityProfilePath:     slice6V2PrivateProfilePath,
			SecurityProfileDigest:   profile.ProfileDigest,
			SocketPath:              sockPath,
			LedgerPath:              ledgerPath,
			SocketUID:               agent.UID,
			SocketGID:               agent.GID,
			MaxConnections:          32,
			ReapIntervalSeconds:     15,
			OverlapSeconds:          60,
			VaultEndpoint:           vaultEndpoint,
			VaultServerName:         "vault",
			OperationTimeoutSeconds: 10,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, false, err
		}
		if spec, ok := phase6fdloader.SpecificationFor("workload-credential-controller-v2"); ok && len(raw) > spec.MaxConfigBytes {
			return nil, false, fmt.Errorf("credential controller config %d exceeds max %d", len(raw), spec.MaxConfigBytes)
		}
		return raw, true, nil

	case "certificate-controller":
		cc := profile.CertificateController
		_, ledgerPath, err := phase6security.Slice6ControllerLedgerMount("certificate-controller")
		if err != nil {
			return nil, false, err
		}
		doc := struct {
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
			VaultMount                string `json:"vault_mount"`
			OperationTimeoutSeconds   int    `json:"operation_timeout_seconds"`
		}{
			Protocol:                  slice6V2CertificateControllerProto,
			SecurityProfilePath:       slice6V2PrivateProfilePath,
			SecurityProfileDigest:     profile.ProfileDigest,
			PeerCRLSourcesPath:        slice6V2PrivatePeerCRLSourcesPath,
			PeerCRLSourcesDigest:      peerCRLSourcesDigest,
			EnvironmentDigest:         profile.EnvironmentDigest,
			ProfileDigest:             profile.PrincipalProfileDigest,
			LedgerPath:                ledgerPath,
			ControllerKeyID:           cc.ResponseKeyID,
			MaximumActiveCertificates: 256,
			MaximumLedgerAgeSeconds:   3600,
			ReapIntervalSeconds:       15,
			VaultEndpoint:             vaultEndpoint,
			VaultServerName:           "vault",
			VaultMount:                "pki",
			OperationTimeoutSeconds:   10,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, false, err
		}
		if spec, ok := phase6fdloader.SpecificationFor("certificate-controller"); ok && len(raw) > spec.MaxConfigBytes {
			return nil, false, fmt.Errorf("certificate controller config %d exceeds max %d", len(raw), spec.MaxConfigBytes)
		}
		return raw, true, nil

	case "break-glass-controller":
		_, ledgerPath, err := phase6security.Slice6ControllerLedgerMount("break-glass-controller")
		if err != nil {
			return nil, false, err
		}
		auditPath, err := phase6security.Slice6BreakGlassAuditPath()
		if err != nil {
			return nil, false, err
		}
		doc := struct {
			Protocol              string                       `json:"protocol"`
			SecurityProfilePath   string                       `json:"security_profile_path"`
			SecurityProfileDigest string                       `json:"security_profile_digest"`
			LedgerPath            string                       `json:"ledger_path"`
			AuditPath             string                       `json:"audit_path"`
			MaxTTLSeconds         int                          `json:"max_ttl_seconds"`
			Actors                []slice6V2BreakGlassActorDoc `json:"actors"`
		}{
			Protocol:              slice6V2BreakGlassControllerProto,
			SecurityProfilePath:   slice6V2PrivateProfilePath,
			SecurityProfileDigest: profile.ProfileDigest,
			LedgerPath:            ledgerPath,
			AuditPath:             auditPath,
			MaxTTLSeconds:         900,
			Actors:                vault.breakGlassActors,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, false, err
		}
		if spec, ok := phase6fdloader.SpecificationFor("break-glass-controller"); ok && len(raw) > spec.MaxConfigBytes {
			return nil, false, fmt.Errorf("break-glass controller config %d exceeds max %d", len(raw), spec.MaxConfigBytes)
		}
		return raw, true, nil

	case "provider-docker-control":
		var agentSock string
		var agentUID, agentGID uint32
		for _, tb := range profile.TLSAgentBindings {
			if tb.SubjectDeployment == deploymentName {
				agentSock = tb.SocketPath
				if ta, ok := principalBy[tb.AgentDeployment]; ok {
					agentUID, agentGID = ta.UID, ta.GID
				}
				break
			}
		}
		doc := struct {
			Protocol                string `json:"protocol"`
			SecurityProfilePath     string `json:"security_profile_path"`
			SecurityProfileDigest   string `json:"security_profile_digest"`
			EnvironmentDigest       string `json:"environment_digest"`
			PrincipalProfileDigest  string `json:"principal_profile_digest"`
			ListenAddress           string `json:"listen_address"`
			PeerCRLRolePath         string `json:"peer_crl_role_path"`
			PeerCRLRoleDigest       string `json:"peer_crl_role_digest"`
			AgentSocket             string `json:"agent_socket"`
			AgentUID                uint32 `json:"agent_uid"`
			AgentGID                uint32 `json:"agent_gid"`
			OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
		}{
			Protocol:                slice6V2DockerControlTrustProto,
			SecurityProfilePath:     slice6V2PrivateProfilePath,
			SecurityProfileDigest:   profile.ProfileDigest,
			EnvironmentDigest:       profile.EnvironmentDigest,
			PrincipalProfileDigest:  profile.PrincipalProfileDigest,
			ListenAddress:           "0.0.0.0:9443",
			PeerCRLRolePath:         slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:       peerCRLSourcesDigest,
			AgentSocket:             agentSock,
			AgentUID:                agentUID,
			AgentGID:                agentGID,
			OperationTimeoutSeconds: 10,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, false, err
		}
		if spec, ok := phase6fdloader.SpecificationFor(phase6fdloader.ControlTrustTarget); ok && len(raw) > spec.MaxConfigBytes {
			return nil, false, fmt.Errorf("docker control config %d exceeds max %d", len(raw), spec.MaxConfigBytes)
		}
		return raw, true, nil
	}

	return nil, false, nil
}

func marshalTLSAgentCfg(
	profile phase6security.ProfileV2,
	principalBy map[string]phase6security.Principal,
	vault *slice6V2FDMaterialVault,
	agent phase6security.Principal,
	binding phase6security.TLSAgentBinding,
	pg *phase6security.PostgresClientAgentBinding,
	certControllerPubKeyB64 string,
	peerCRLSourcesDigest string,
) ([]byte, bool, error) {
	subject := principalBy[binding.SubjectDeployment]
	cc := profile.CertificateController
	var agentPubB64 string
	if _, files, ok := vault.MaterialFor(agent.Name); ok && len(files) > 0 && len(files[0].Data) == ed25519.PrivateKeySize {
		pub := ed25519.PrivateKey(files[0].Data).Public().(ed25519.PublicKey)
		agentPubB64 = base64.StdEncoding.EncodeToString(pub)
	}
	proto := slice6V2TLSAgentProtocolV5
	var pgCfg *slice6V2PostgresClientCfg
	if pg != nil {
		proto = slice6V2TLSAgentProtocolV6
		var dbName, runtimeRole string
		for _, db := range profile.ProviderDatabases {
			if db.OwnerDeployment == binding.SubjectDeployment {
				dbName = db.DatabaseName
				runtimeRole = db.RuntimeRole
				break
			}
		}
		pgCfg = &slice6V2PostgresClientCfg{
			OwnerDeployment: binding.SubjectDeployment,
			DatabaseName:    dbName,
			RuntimeRole:     runtimeRole,
			CommonName:      pg.CommonName,
			IssuerAnchorID:  pg.IssuerAnchorID,
		}
	}
	doc := slice6V2TLSAgentConfigDoc{
		Protocol:                      proto,
		Postgres:                      pgCfg,
		SecurityProfilePath:           slice6V2PrivateProfilePath,
		SecurityProfileDigest:         profile.ProfileDigest,
		PeerCRLSourcesPath:            slice6V2PrivatePeerCRLSourcesPath,
		PeerCRLSourcesDigest:          peerCRLSourcesDigest,
		AgentDeployment:               agent.Name,
		SubjectDeployment:             binding.SubjectDeployment,
		EnvironmentDigest:             profile.EnvironmentDigest,
		ProfileDigest:                 profile.PrincipalProfileDigest,
		PolicyID:                      binding.IssuerPolicyID,
		TrustDomain:                   "sandbox-runtime.internal",
		URI:                           "spiffe://sandbox-runtime.internal/ns/phase6/sa/" + binding.SubjectDeployment,
		Usages:                        []string{"server_auth", "client_auth"},
		VaultRole:                     binding.IssuerVaultRole,
		MaxTTLSeconds:                 3600,
		CertificateControllerSocket:   binding.ControllerSocketPath,
		CertificateControllerUID:      cc.UID,
		CertificateControllerGID:      cc.GID,
		CertificateControllerKeyID:    cc.ResponseKeyID,
		CertificateControllerPublic:   certControllerPubKeyB64,
		AgentPublicKey:                agentPubB64,
		AgentRequestKeyID:             binding.AgentRequestKeyID,
		AgentUID:                      agent.UID,
		AgentGID:                      agent.GID,
		SignerSocket:                  binding.SocketPath,
		SignerSocketUID:               agent.UID,
		SignerSocketGID:               subject.GID,
		ExpectedRoleUID:               subject.UID,
		ExpectedRoleGID:               subject.GID,
		MaxConnections:                32,
		ReplayCapacity:                1024,
		CertificateTTLSeconds:         600,
		RotateAfterSeconds:            300,
		OverlapSeconds:                60,
		CheckIntervalMilliseconds:     1000,
		RevocationPollIntervalSeconds: 5,
		RevocationMaxStalenessSeconds: 30,
		OperationTimeoutSeconds:       10,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, false, err
	}
	if spec, ok := phase6fdloader.SpecificationFor("workload-tls-agent"); ok && len(raw) > spec.MaxConfigBytes {
		return nil, false, fmt.Errorf("tls agent %s config %d bytes exceeds max %d", agent.Name, len(raw), spec.MaxConfigBytes)
	}
	return raw, true, nil
}

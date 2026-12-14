//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/codingidentity"
	"github.com/shell-echo/sandbox-runtime/internal/dockercontrol"
	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
)

const (
	slice6V2TLSAgentProtocolV5         = "sandbox-runtime.workload-tls-agent-config.v5"
	slice6V2TLSAgentProtocolV6         = "sandbox-runtime.workload-tls-agent-config.v6"
	slice6V2MaterialAgentProtoV2       = "sandbox-runtime.workload-material-agent-config.v3"
	slice6V2EgressAuthorityProtoV1     = "sandbox-runtime.egress-policy-state-authority-config.v2"
	slice6V2CredentialControllerProto  = "sandbox-runtime.workload-credential-controller-config.v3"
	slice6V2CertificateControllerProto = "sandbox-runtime.certificate-controller-config.v5"
	slice6V2BreakGlassControllerProto  = "sandbox-runtime.break-glass-controller-config.v3"
	slice6V2DockerControlTrustProto    = "sandbox-runtime.provider-docker-control-status-config.v1"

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
	Protocol                         string              `json:"protocol"`
	SocketPath                       string              `json:"socket_path"`
	SocketUID                        uint32              `json:"socket_uid"`
	SocketGID                        uint32              `json:"socket_gid"`
	ExpectedClientUID                uint32              `json:"expected_client_uid"`
	ExpectedClientGID                uint32              `json:"expected_client_gid"`
	Role                             secretref.Role      `json:"role"`
	MaxConnections                   int                 `json:"max_connections"`
	MaxResolutions                   int                 `json:"max_resolutions"`
	Migration                        bool                `json:"migration"`
	CredentialControllerSocket       string              `json:"credential_controller_socket"`
	CredentialControllerUID          uint32              `json:"credential_controller_uid"`
	CredentialControllerGID          uint32              `json:"credential_controller_gid"`
	CredentialAgentID                string              `json:"credential_agent_id"`
	CredentialPolicyID               string              `json:"credential_policy_id"`
	CredentialBackendID              string              `json:"credential_backend_id"`
	CredentialTTLSeconds             int                 `json:"credential_ttl_seconds"`
	CredentialBinding                secretref.Binding   `json:"credential_binding"`
	VaultEndpoint                    string              `json:"vault_endpoint"`
	VaultCABundle                    []byte              `json:"vault_ca_bundle"`
	VaultServerName                  string              `json:"vault_server_name"`
	VaultMount                       string              `json:"vault_mount"`
	VaultReferenceAuthority          string              `json:"vault_reference_authority"`
	OperationTimeoutSeconds          int                 `json:"operation_timeout_seconds"`
	Bindings                         []secretref.Binding `json:"bindings"`
	BreakGlassSocket                 string              `json:"break_glass_socket"`
	BreakGlassControllerSocket       string              `json:"break_glass_controller_socket"`
	BreakGlassControllerUID          uint32              `json:"break_glass_controller_uid"`
	BreakGlassControllerGID          uint32              `json:"break_glass_controller_gid"`
	ExpectedOperatorUID              uint32              `json:"expected_operator_uid"`
	ExpectedOperatorGID              uint32              `json:"expected_operator_gid"`
	SecurityProfilePath              string              `json:"security_profile_path"`
	SecurityProfileDigest            string              `json:"security_profile_digest"`
	CredentialBackendPolicy          string              `json:"credential_backend_policy"`
	CredentialMaxTTLSeconds          int                 `json:"credential_max_ttl_seconds"`
	VaultTLSAgentSocket              string              `json:"vault_tls_agent_socket"`
	VaultTLSAgentUID                 uint32              `json:"vault_tls_agent_uid"`
	VaultTLSAgentGID                 uint32              `json:"vault_tls_agent_gid"`
	BreakGlassSocketGID              uint32              `json:"break_glass_socket_gid"`
	BreakGlassControllerDirectoryGID uint32              `json:"break_glass_controller_directory_gid"`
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

	// 2. Check MaterialSockets (workload-material-agent v3 protocol).
	for _, ms := range profile.MaterialSockets {
		if ms.AgentDeployment != deploymentName {
			continue
		}
		owner := principalBy[ms.OwnerDeployment]
		credCtrl := principalBy["workload-credential-controller"]
		materialPlan, err := phase6security.BuildSlice6DesiredMaterialAccessV2(profile)
		if err != nil {
			return nil, false, fmt.Errorf("build material plan for %s: %w", deploymentName, err)
		}
		var access phase6security.Slice6MaterialAccess
		for _, entry := range materialPlan {
			if entry.Agent == deploymentName {
				access = entry
				break
			}
		}
		if access.Agent == "" {
			return nil, false, fmt.Errorf("material agent %s not found in desired material access plan", deploymentName)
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
		var bgCtrlUID, bgCtrlGID, expOpUID, expOpGID, bgSockGID, bgCtrlDirGID uint32
		if !access.Migration {
			for _, bs := range profile.BreakGlassSockets {
				if bs.TargetAgent != deploymentName {
					continue
				}
				switch bs.Kind {
				case "delivery":
					bgSock = bs.SocketPath
					expOpUID = bs.ClientUID
					expOpGID = bs.ClientGID
					bgSockGID = bs.ClientGID
				case "consume":
					bgCtrlSock = bs.SocketPath
					bgCtrlUID = bs.ServerUID
					bgCtrlGID = bs.ServerGID
					bgCtrlDirGID = bs.ClientGID
				}
			}
		}
		vaultURL := vaultEndpoint
		allDirectDeps := append(phase6security.Slice6RequiredDirectExternalDependencies(),
			phase6security.Slice6ProviderMigrationExternalDependencies()...)
		for _, dep := range allDirectDeps {
			if dep.Dialer == deploymentName && dep.Service == "vault" {
				if addr, err := phase6security.Slice6DesiredFinalServiceEndpointAddress(dep.Network, "vault"); err == nil && addr != "" {
					vaultURL = "https://" + addr + ":8200"
				}
				break
			}
		}
		if vaultURL == "" || vaultURL == "https://vault:8200" {
			vaultURL = "https://vault.sandbox-runtime.test:8200"
		}
		credBinding := secretref.Binding{
			Kind:     secretref.KindSecret,
			Role:     access.Role,
			Purpose:  secretref.PurposeWorkloadCredential,
			TenantID: secretref.SystemTenant,
		}
		if len(access.Bindings) > 0 {
			credBinding = access.Bindings[0]
			credBinding.Kind = secretref.KindSecret
			credBinding.Role = access.Role
			credBinding.Purpose = secretref.PurposeWorkloadCredential
			credBinding.TenantID = secretref.SystemTenant
		}
		maxRes := 0
		if access.Migration {
			maxRes = 1
		}
		maxConns := ms.MaxConnections
		if maxConns < 1 {
			maxConns = 16
		}
		opTimeout := 15
		if ms.MaxOperationSeconds > 0 && ms.MaxOperationSeconds <= 30 {
			opTimeout = ms.MaxOperationSeconds
		}
		doc := slice6V2MaterialAgentConfigDoc{
			Protocol:                         slice6V2MaterialAgentProtoV2,
			SocketPath:                       ms.SocketPath,
			SocketUID:                        agent.UID,
			SocketGID:                        owner.GID,
			ExpectedClientUID:                owner.UID,
			ExpectedClientGID:                owner.GID,
			Role:                             access.Role,
			MaxConnections:                   maxConns,
			MaxResolutions:                   maxRes,
			Migration:                        access.Migration,
			CredentialControllerSocket:       access.CredentialSocket,
			CredentialControllerUID:          credCtrl.UID,
			CredentialControllerGID:          credCtrl.GID,
			CredentialAgentID:                deploymentName,
			CredentialPolicyID:               access.CredentialPolicyID,
			CredentialBackendID:              "vault",
			CredentialTTLSeconds:             300,
			CredentialBinding:                credBinding,
			VaultEndpoint:                    vaultURL,
			VaultCABundle:                    nil,
			VaultServerName:                  "vault.sandbox-runtime.test",
			VaultMount:                       "kv",
			VaultReferenceAuthority:          "phase6",
			OperationTimeoutSeconds:          opTimeout,
			Bindings:                         access.Bindings,
			BreakGlassSocket:                 bgSock,
			BreakGlassControllerSocket:       bgCtrlSock,
			BreakGlassControllerUID:          bgCtrlUID,
			BreakGlassControllerGID:          bgCtrlGID,
			ExpectedOperatorUID:              expOpUID,
			ExpectedOperatorGID:              expOpGID,
			SecurityProfilePath:              slice6V2PrivateProfilePath,
			SecurityProfileDigest:            profile.ProfileDigest,
			CredentialBackendPolicy:          access.BackendPolicy,
			CredentialMaxTTLSeconds:          600,
			VaultTLSAgentSocket:              vaultTLSSock,
			VaultTLSAgentUID:                 vaultTLSUID,
			VaultTLSAgentGID:                 vaultTLSGID,
			BreakGlassSocketGID:              bgSockGID,
			BreakGlassControllerDirectoryGID: bgCtrlDirGID,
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
		_, ledgerPath, err := phase6security.Slice6ControllerLedgerMount("workload-credential-controller")
		if err != nil {
			return nil, false, err
		}
		if agent.TLS == nil {
			return nil, false, fmt.Errorf("workload-credential-controller missing TLS spec")
		}
		managedTTL, err := phase6security.Slice6ManagedCertificateRequestTTL(agent.TLS.TTLSeconds, agent.TLS.RotateAfterSeconds)
		if err != nil {
			return nil, false, fmt.Errorf("credential-controller managed TTL: %w", err)
		}
		materialPlan, err := phase6security.BuildSlice6DesiredMaterialAccessV2(profile)
		if err != nil {
			return nil, false, fmt.Errorf("build material plan: %w", err)
		}
		type credManagedTLS struct {
			PolicyID                      string `json:"policy_id"`
			ControllerSocket              string `json:"controller_socket"`
			ControllerReadyTimeoutSeconds int    `json:"controller_ready_timeout_seconds"`
			CertificateTTLSeconds         int    `json:"certificate_ttl_seconds"`
			RotateAfterSeconds            int    `json:"rotate_after_seconds"`
			OverlapSeconds                int    `json:"overlap_seconds"`
			CheckIntervalMilliseconds     int    `json:"check_interval_milliseconds"`
			RevocationPollIntervalSeconds int    `json:"revocation_poll_interval_seconds"`
			RevocationMaxStalenessSeconds int    `json:"revocation_max_staleness_seconds"`
		}
		type credListener struct {
			SocketPath        string `json:"socket_path"`
			SocketUID         uint32 `json:"socket_uid"`
			SocketGID         uint32 `json:"socket_gid"`
			ExpectedClientUID uint32 `json:"expected_client_uid"`
			ExpectedClientGID uint32 `json:"expected_client_gid"`
			MaxConnections    int    `json:"max_connections"`
		}
		type credPolicy struct {
			ID            string                      `json:"id"`
			Principal     securityprincipal.Principal `json:"principal"`
			Purpose       secretref.Purpose           `json:"purpose"`
			BackendPolicy string                      `json:"backend_policy"`
			MaxTTLSeconds int                         `json:"max_ttl_seconds"`
			Renewable     bool                        `json:"renewable"`
			PublicKey     string                      `json:"public_key"`
			ExpectedUID   uint32                      `json:"expected_uid"`
			ExpectedGID   uint32                      `json:"expected_gid"`
		}
		listeners := make([]credListener, 0, len(profile.CredentialIssuerSockets))
		for _, cs := range profile.CredentialIssuerSockets {
			client := principalBy[cs.ClientDeployment]
			listeners = append(listeners, credListener{
				SocketPath:        cs.SocketPath,
				SocketUID:         agent.UID,
				SocketGID:         client.GID,
				ExpectedClientUID: client.UID,
				ExpectedClientGID: client.GID,
				MaxConnections:    8,
			})
		}
		policies := make([]credPolicy, 0, len(materialPlan)+1)
		ccPrincipal := principalBy["certificate-controller"]
		if ccPrincipal.AuthorizationPrincipal == nil {
			return nil, false, fmt.Errorf("certificate-controller missing authorization_principal")
		}
		ccCredPub, err := extractFDEd25519Pub(vault, "certificate-controller", 3)
		if err != nil {
			return nil, false, fmt.Errorf("certificate-controller FD3 key: %w", err)
		}
		policies = append(policies, credPolicy{
			ID:            "cred-certificate-controller",
			Principal:     *ccPrincipal.AuthorizationPrincipal,
			Purpose:       secretref.PurposeWorkloadCredential,
			BackendPolicy: "certificate-controller-pki",
			MaxTTLSeconds: 600,
			Renewable:     true,
			PublicKey:     base64.RawURLEncoding.EncodeToString(ccCredPub),
			ExpectedUID:   ccPrincipal.UID,
			ExpectedGID:   ccPrincipal.GID,
		})
		for _, entry := range materialPlan {
			matAgent := principalBy[entry.Agent]
			if matAgent.AuthorizationPrincipal == nil {
				return nil, false, fmt.Errorf("material agent %s missing authorization_principal", entry.Agent)
			}
			pub, err := extractFDEd25519Pub(vault, entry.Agent, 3)
			if err != nil {
				return nil, false, fmt.Errorf("material agent %s FD3 key: %w", entry.Agent, err)
			}
			policies = append(policies, credPolicy{
				ID:            entry.CredentialPolicyID,
				Principal:     *matAgent.AuthorizationPrincipal,
				Purpose:       secretref.PurposeWorkloadCredential,
				BackendPolicy: entry.BackendPolicy,
				MaxTTLSeconds: 600,
				Renewable:     !entry.Migration,
				PublicKey:     base64.RawURLEncoding.EncodeToString(pub),
				ExpectedUID:   entry.AgentUID,
				ExpectedGID:   entry.AgentGID,
			})
		}
		clientCertPEM := vault.vaultClientCerts["workload-credential-controller"]
		if len(clientCertPEM) == 0 {
			clientCertPEM = []byte("-----BEGIN CERTIFICATE-----\nT0ZGTElORQ==\n-----END CERTIFICATE-----\n")
		}
		vaultURL := vaultEndpoint
		if vaultURL == "" || vaultURL == "https://vault:8200" {
			vaultURL = "https://vault.sandbox-runtime.test:8200"
		}
		doc := struct {
			Protocol                  string         `json:"protocol"`
			SecurityProfilePath       string         `json:"security_profile_path"`
			SecurityProfileDigest     string         `json:"security_profile_digest"`
			LedgerPath                string         `json:"ledger_path"`
			ReapIntervalSeconds       int            `json:"reap_interval_seconds"`
			OverlapSeconds            int            `json:"overlap_seconds"`
			EnvironmentDigest         string         `json:"environment_digest"`
			ProfileDigest             string         `json:"profile_digest"`
			VaultEndpoint             string         `json:"vault_endpoint"`
			VaultServerName           string         `json:"vault_server_name"`
			VaultClientCertificatePEM []byte         `json:"vault_client_certificate_pem"`
			VaultBackendID            string         `json:"vault_backend_id"`
			ControllerKeyID           string         `json:"controller_key_id"`
			ControllerPublicKey       string         `json:"controller_public_key"`
			ManagedVaultTLS           credManagedTLS `json:"managed_vault_tls"`
			OperationTimeoutSeconds   int            `json:"operation_timeout_seconds"`
			Listeners                 []credListener `json:"listeners"`
			Policies                  []credPolicy   `json:"policies"`
		}{
			Protocol:                  slice6V2CredentialControllerProto,
			SecurityProfilePath:       slice6V2PrivateProfilePath,
			SecurityProfileDigest:     profile.ProfileDigest,
			LedgerPath:                ledgerPath,
			ReapIntervalSeconds:       15,
			OverlapSeconds:            30,
			EnvironmentDigest:         profile.EnvironmentDigest,
			ProfileDigest:             profile.PrincipalProfileDigest,
			VaultEndpoint:             vaultURL,
			VaultServerName:           "vault.sandbox-runtime.test",
			VaultClientCertificatePEM: clientCertPEM,
			VaultBackendID:            "vault",
			ControllerKeyID:           profile.CertificateController.ResponseKeyID,
			ControllerPublicKey:       certControllerPubKeyB64,
			ManagedVaultTLS: credManagedTLS{
				PolicyID:                      profile.CertificateController.CredentialController.PolicyID,
				ControllerSocket:              profile.CertificateController.CredentialController.SocketPath,
				ControllerReadyTimeoutSeconds: 60,
				CertificateTTLSeconds:         int(managedTTL),
				RotateAfterSeconds:            int(agent.TLS.RotateAfterSeconds),
				OverlapSeconds:                int(agent.TLS.OverlapSeconds),
				CheckIntervalMilliseconds:     500,
				RevocationPollIntervalSeconds: 5,
				RevocationMaxStalenessSeconds: int(agent.TLS.RevocationMaxStalenessSeconds),
			},
			OperationTimeoutSeconds: 10,
			Listeners:               listeners,
			Policies:                policies,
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
		if agent.TLS == nil || agent.AuthorizationPrincipal == nil {
			return nil, false, fmt.Errorf("certificate-controller missing TLS or authorization_principal")
		}
		managedTTL, err := phase6security.Slice6ManagedCertificateRequestTTL(agent.TLS.TTLSeconds, agent.TLS.RotateAfterSeconds)
		if err != nil {
			return nil, false, fmt.Errorf("certificate-controller managed TTL: %w", err)
		}
		issuerSock, credServer, credClient, err := profile.CredentialIssuerSocketForClient("certificate-controller")
		if err != nil {
			return nil, false, fmt.Errorf("certificate-controller credential socket: %w", err)
		}
		ccCredPub, err := extractFDEd25519Pub(vault, "certificate-controller", 3)
		if err != nil {
			return nil, false, fmt.Errorf("certificate-controller FD3: %w", err)
		}
		ccReqPub, err := extractFDEd25519Pub(vault, "certificate-controller", 6)
		if err != nil {
			return nil, false, fmt.Errorf("certificate-controller FD6: %w", err)
		}
		credCtrl := principalBy["workload-credential-controller"]
		if credCtrl.TLS == nil || credCtrl.AuthorizationPrincipal == nil {
			return nil, false, fmt.Errorf("workload-credential-controller missing TLS or authorization_principal")
		}
		credReqPub, err := extractFDEd25519Pub(vault, "workload-credential-controller", 5)
		if err != nil {
			return nil, false, fmt.Errorf("workload-credential-controller FD5: %w", err)
		}
		type ccManagedTLS struct {
			PolicyID                      string `json:"policy_id"`
			ControllerSocket              string `json:"controller_socket"`
			CertificateTTLSeconds         int    `json:"certificate_ttl_seconds"`
			RotateAfterSeconds            int    `json:"rotate_after_seconds"`
			OverlapSeconds                int    `json:"overlap_seconds"`
			CheckIntervalMilliseconds     int    `json:"check_interval_milliseconds"`
			RevocationPollIntervalSeconds int    `json:"revocation_poll_interval_seconds"`
			RevocationMaxStalenessSeconds int    `json:"revocation_max_staleness_seconds"`
		}
		type ccCredential struct {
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
		}
		type ccListener struct {
			SocketPath        string `json:"socket_path"`
			SocketUID         uint32 `json:"socket_uid"`
			SocketGID         uint32 `json:"socket_gid"`
			ExpectedClientUID uint32 `json:"expected_client_uid"`
			ExpectedClientGID uint32 `json:"expected_client_gid"`
			MaxConnections    int    `json:"max_connections"`
		}
		type ccPostgres struct {
			OwnerDeployment string `json:"owner_deployment"`
			DatabaseName    string `json:"database_name"`
			RuntimeRole     string `json:"runtime_role"`
			CommonName      string `json:"common_name"`
			IssuerAnchorID  string `json:"issuer_anchor_id"`
		}
		type ccPolicy struct {
			ID                string                      `json:"id"`
			Purpose           string                      `json:"purpose,omitempty"`
			Postgres          *ccPostgres                 `json:"postgres,omitempty"`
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
		}

		listeners := make([]ccListener, 0, len(profile.TLSAgentBindings)+len(profile.PostgresClientAgents)+2)
		listeners = append(listeners,
			ccListener{
				SocketPath:        cc.SelfSocketPath,
				SocketUID:         cc.UID,
				SocketGID:         cc.GID,
				ExpectedClientUID: cc.UID,
				ExpectedClientGID: cc.GID,
				MaxConnections:    8,
			},
			ccListener{
				SocketPath:        cc.CredentialController.SocketPath,
				SocketUID:         cc.UID,
				SocketGID:         credCtrl.GID,
				ExpectedClientUID: credCtrl.UID,
				ExpectedClientGID: credCtrl.GID,
				MaxConnections:    8,
			},
		)

		policies := make([]ccPolicy, 0, len(profile.TLSAgentBindings)+len(profile.PostgresClientAgents)+2)
		policies = append(policies,
			ccPolicy{
				ID:                cc.ManagedPolicyID,
				AgentRequestKeyID: cc.ManagedRequestKeyID,
				Requester:         *agent.AuthorizationPrincipal,
				Subject:           *agent.AuthorizationPrincipal,
				TrustDomain:       agent.TLS.TrustDomain,
				URI:               agent.TLS.URI,
				DNSNames:          agent.TLS.DNSNames,
				Usages:            agent.TLS.Usages,
				VaultRole:         cc.ManagedVaultRole,
				IssuerSourceID:    "general-peer",
				MaxTTLSeconds:     agent.TLS.TTLSeconds,
				ExpectedUID:       cc.UID,
				ExpectedGID:       cc.GID,
				AgentPublicKey:    base64.RawURLEncoding.EncodeToString(ccReqPub),
			},
			ccPolicy{
				ID:                cc.CredentialController.PolicyID,
				AgentRequestKeyID: cc.CredentialController.RequestKeyID,
				Requester:         *credCtrl.AuthorizationPrincipal,
				Subject:           *credCtrl.AuthorizationPrincipal,
				TrustDomain:       credCtrl.TLS.TrustDomain,
				URI:               credCtrl.TLS.URI,
				DNSNames:          credCtrl.TLS.DNSNames,
				Usages:            credCtrl.TLS.Usages,
				VaultRole:         cc.CredentialController.VaultRole,
				IssuerSourceID:    "general-peer",
				MaxTTLSeconds:     credCtrl.TLS.TTLSeconds,
				ExpectedUID:       credCtrl.UID,
				ExpectedGID:       credCtrl.GID,
				AgentPublicKey:    base64.RawURLEncoding.EncodeToString(credReqPub),
			},
		)

		for _, b := range profile.TLSAgentBindings {
			ta := principalBy[b.AgentDeployment]
			sub := principalBy[b.SubjectDeployment]
			if ta.AuthorizationPrincipal == nil || sub.AuthorizationPrincipal == nil || sub.TLS == nil {
				return nil, false, fmt.Errorf("tls binding %s missing principal/TLS", b.IssuerPolicyID)
			}
			pub, err := extractFDEd25519Pub(vault, b.AgentDeployment, 3)
			if err != nil {
				return nil, false, fmt.Errorf("tls agent %s FD3: %w", b.AgentDeployment, err)
			}
			srcID := "general-peer"
			if strings.HasPrefix(b.SubjectDeployment, "egress-broker-") {
				srcID = "broker-peer"
			}
			listeners = append(listeners, ccListener{
				SocketPath:        b.ControllerSocketPath,
				SocketUID:         cc.UID,
				SocketGID:         b.AgentGID,
				ExpectedClientUID: b.AgentUID,
				ExpectedClientGID: b.AgentGID,
				MaxConnections:    8,
			})
			policies = append(policies, ccPolicy{
				ID:                b.IssuerPolicyID,
				AgentRequestKeyID: b.AgentRequestKeyID,
				Requester:         *ta.AuthorizationPrincipal,
				Subject:           *sub.AuthorizationPrincipal,
				TrustDomain:       sub.TLS.TrustDomain,
				URI:               sub.TLS.URI,
				DNSNames:          sub.TLS.DNSNames,
				Usages:            sub.TLS.Usages,
				VaultRole:         b.IssuerVaultRole,
				IssuerSourceID:    srcID,
				MaxTTLSeconds:     sub.TLS.TTLSeconds,
				ExpectedUID:       b.AgentUID,
				ExpectedGID:       b.AgentGID,
				AgentPublicKey:    base64.RawURLEncoding.EncodeToString(pub),
			})
		}

		pgTargets := make(map[string]phase6security.Slice6PostgresSignerTarget, 9)
		for _, tgt := range phase6security.Slice6DesiredFinalPostgresSignerTargets() {
			pgTargets[tgt.SubjectDeployment] = tgt
		}
		for _, pg := range profile.PostgresClientAgents {
			ta := principalBy[pg.AgentDeployment]
			sub := principalBy[pg.SubjectDeployment]
			tgt := pgTargets[pg.SubjectDeployment]
			if ta.AuthorizationPrincipal == nil || sub.AuthorizationPrincipal == nil || sub.TLS == nil || tgt.SubjectDeployment == "" {
				return nil, false, fmt.Errorf("postgres binding %s missing target/TLS", pg.IssuerPolicyID)
			}
			pub, err := extractFDEd25519Pub(vault, pg.AgentDeployment, 3)
			if err != nil {
				return nil, false, fmt.Errorf("postgres tls agent %s FD3: %w", pg.AgentDeployment, err)
			}
			listeners = append(listeners, ccListener{
				SocketPath:        pg.ControllerSocketPath,
				SocketUID:         cc.UID,
				SocketGID:         pg.AgentGID,
				ExpectedClientUID: pg.AgentUID,
				ExpectedClientGID: pg.AgentGID,
				MaxConnections:    8,
			})
			policies = append(policies, ccPolicy{
				ID:      pg.IssuerPolicyID,
				Purpose: workloadpki.PostgresClientPurpose,
				Postgres: &ccPostgres{
					OwnerDeployment: tgt.SubjectDeployment,
					DatabaseName:    tgt.DatabaseName,
					RuntimeRole:     tgt.SQLRole,
					CommonName:      pg.CommonName,
					IssuerAnchorID:  pg.IssuerAnchorID,
				},
				AgentRequestKeyID: pg.AgentRequestKeyID,
				Requester:         *ta.AuthorizationPrincipal,
				Subject:           *sub.AuthorizationPrincipal,
				TrustDomain:       sub.TLS.TrustDomain,
				URI:               sub.TLS.URI,
				DNSNames:          nil,
				Usages:            []string{"client_auth"},
				VaultRole:         pg.IssuerVaultRole,
				IssuerSourceID:    "general-peer",
				MaxTTLSeconds:     sub.TLS.TTLSeconds,
				ExpectedUID:       pg.AgentUID,
				ExpectedGID:       pg.AgentGID,
				AgentPublicKey:    base64.RawURLEncoding.EncodeToString(pub),
			})
		}

		clientCertPEM := vault.vaultClientCerts["certificate-controller"]
		if len(clientCertPEM) == 0 {
			clientCertPEM = []byte("-----BEGIN CERTIFICATE-----\nT0ZGTElORQ==\n-----END CERTIFICATE-----\n")
		}
		vaultURL := vaultEndpoint
		if vaultURL == "" || vaultURL == "https://vault:8200" {
			vaultURL = "https://vault.sandbox-runtime.test:8200"
		}
		doc := struct {
			Protocol                  string       `json:"protocol"`
			SecurityProfilePath       string       `json:"security_profile_path"`
			SecurityProfileDigest     string       `json:"security_profile_digest"`
			PeerCRLSourcesPath        string       `json:"peer_crl_sources_path"`
			PeerCRLSourcesDigest      string       `json:"peer_crl_sources_digest"`
			EnvironmentDigest         string       `json:"environment_digest"`
			ProfileDigest             string       `json:"profile_digest"`
			LedgerPath                string       `json:"ledger_path"`
			ControllerKeyID           string       `json:"controller_key_id"`
			MaximumActiveCertificates int          `json:"maximum_active_certificates"`
			MaximumLedgerAgeSeconds   int          `json:"maximum_ledger_age_seconds"`
			ReapIntervalSeconds       int          `json:"reap_interval_seconds"`
			VaultEndpoint             string       `json:"vault_endpoint"`
			VaultServerName           string       `json:"vault_server_name"`
			VaultClientCertificatePEM []byte       `json:"vault_client_certificate_pem"`
			VaultMount                string       `json:"vault_mount"`
			OperationTimeoutSeconds   int          `json:"operation_timeout_seconds"`
			ManagedVaultTLS           ccManagedTLS `json:"managed_vault_tls"`
			Credential                ccCredential `json:"credential"`
			Listeners                 []ccListener `json:"listeners"`
			Policies                  []ccPolicy   `json:"policies"`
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
			MaximumActiveCertificates: 2,
			MaximumLedgerAgeSeconds:   3600,
			ReapIntervalSeconds:       15,
			VaultEndpoint:             vaultURL,
			VaultServerName:           "vault.sandbox-runtime.test",
			VaultClientCertificatePEM: clientCertPEM,
			VaultMount:                "pki",
			OperationTimeoutSeconds:   10,
			ManagedVaultTLS: ccManagedTLS{
				PolicyID:                      cc.ManagedPolicyID,
				ControllerSocket:              cc.SelfSocketPath,
				CertificateTTLSeconds:         int(managedTTL),
				RotateAfterSeconds:            int(agent.TLS.RotateAfterSeconds),
				OverlapSeconds:                int(agent.TLS.OverlapSeconds),
				CheckIntervalMilliseconds:     500,
				RevocationPollIntervalSeconds: 5,
				RevocationMaxStalenessSeconds: int(agent.TLS.RevocationMaxStalenessSeconds),
			},
			Credential: ccCredential{
				SocketPath:           issuerSock.SocketPath,
				ExpectedUID:          credServer.UID,
				ExpectedGID:          credServer.GID,
				Principal:            *agent.AuthorizationPrincipal,
				PolicyID:             "cred-certificate-controller",
				Purpose:              secretref.PurposeWorkloadCredential,
				BackendID:            "vault",
				BackendPolicy:        "certificate-controller-pki",
				MaxTTLSeconds:        600,
				CredentialTTLSeconds: 300,
				PublicKey:            base64.RawURLEncoding.EncodeToString(ccCredPub),
				ControllerUID:        credClient.UID,
				ControllerGID:        credClient.GID,
			},
			Listeners: listeners,
			Policies:  policies,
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
		srcMappingDigest := peerCRLSourcesDigest
		if vault != nil && vault.peerCRLSourcesDigest != "" {
			srcMappingDigest = vault.peerCRLSourcesDigest
		}
		receiptBinding, err := buildSlice6V2CodingReceiptBinding(profile)
		if err != nil {
			return nil, false, err
		}
		listenAddr := "0.0.0.0:8444"
		for _, ep := range profile.DockerControl.Endpoints {
			if ep.Scope == "coding" {
				for _, edge := range profile.TrustEdges {
					if edge.ID == ep.EdgeID && edge.TargetAddress != "" {
						listenAddr = edge.TargetAddress
						break
					}
				}
				break
			}
		}
		doc := struct {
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
		}{
			Protocol:                slice6V2DockerControlTrustProto,
			SecurityProfilePath:     slice6V2PrivateProfilePath,
			SecurityProfileDigest:   profile.ProfileDigest,
			EnvironmentDigest:       profile.EnvironmentDigest,
			PrincipalProfileDigest:  profile.PrincipalProfileDigest,
			ListenAddress:           listenAddr,
			PeerCRLRolePath:         slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:       peerCRLSourcesDigest,
			SourceMappingDigest:     srcMappingDigest,
			AgentSocket:             agentSock,
			AgentUID:                agentUID,
			AgentGID:                agentGID,
			OperationTimeoutSeconds: 10,
			ReceiptBinding:          receiptBinding,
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

func buildSlice6V2CodingReceiptBinding(profile phase6security.ProfileV2) (dockercontrol.CodingReceiptBinding, error) {
	var providerRuntime phase6security.Principal
	for _, p := range profile.Principals {
		if p.Name == "provider-runtime" {
			providerRuntime = p
			break
		}
	}
	ct := profile.CodingTemplate
	var codingPlan codingidentity.Plan
	var specBySlot map[string]string
	runtimePlatform := "linux/arm64/v8"
	if profile.CodingExecution != nil {
		xt := profile.CodingExecution.Template
		xtDigest, err := xt.Digest()
		if err != nil {
			return dockercontrol.CodingReceiptBinding{}, fmt.Errorf("coding execution template digest: %w", err)
		}
		slots := make([]codingidentity.Slot, len(xt.Slots))
		specBySlot = make(map[string]string, len(xt.Slots))
		for i, slot := range xt.Slots {
			slots[i] = slot.Data
			specBySlot[slot.Data.ID] = xtDigest
		}
		codingPlan = codingidentity.Plan{
			Protocol:             codingidentity.Protocol,
			Version:              codingidentity.Version,
			ProfileDigest:        profile.ProfileDigest,
			OwnerDeployment:      xt.OwnerDeployment,
			OwnerPrincipalDigest: xt.OwnerPrincipalDigest,
			Namespace:            "provider-coding",
			ControllerID:         "provider-coding-controller",
			Template:             "coding-sandbox-runtime",
			TemplateDigest:       xtDigest,
			ImageDigest:          xt.Image.Descriptor.Digest,
			ImageConfigDigest:    xt.Image.ConfigDigest,
			NetworkMode:          xt.NetworkMode,
			Limits:               xt.Resources.Total,
			Capacity:             len(slots),
			Slots:                slots,
		}
		runtimePlatform = xt.Image.Platform
	} else if ct.Protocol != "" {
		ctDigest, err := ct.Digest()
		if err != nil {
			return dockercontrol.CodingReceiptBinding{}, fmt.Errorf("coding template digest: %w", err)
		}
		specBySlot = make(map[string]string, len(ct.Slots))
		for _, slot := range ct.Slots {
			specBySlot[slot.ID] = ctDigest
		}
		codingPlan = codingidentity.Plan{
			Protocol:             codingidentity.Protocol,
			Version:              codingidentity.Version,
			ProfileDigest:        profile.ProfileDigest,
			OwnerDeployment:      ct.OwnerDeployment,
			OwnerPrincipalDigest: ct.OwnerPrincipalDigest,
			Namespace:            "provider-coding",
			ControllerID:         "provider-coding-controller",
			Template:             "coding-sandbox-runtime",
			TemplateDigest:       ctDigest,
			ImageDigest:          ct.Image.Descriptor.Digest,
			ImageConfigDigest:    ct.Image.ConfigDigest,
			NetworkMode:          ct.NetworkMode,
			Limits:               ct.Limits,
			Capacity:             len(ct.Slots),
			Slots:                ct.Slots,
		}
		runtimePlatform = ct.Image.Platform
	} else {
		tmplDigest := sha256HexPrefixed([]byte("slice6-v2-coding-template:" + profile.ProfileDigest))
		imgDigest := sha256HexPrefixed([]byte("slice6-v2-coding-image:" + profile.ProfileDigest))
		cfgDigest := sha256HexPrefixed([]byte("slice6-v2-coding-config:" + profile.ProfileDigest))
		slots := []codingidentity.Slot{
			{ID: "coding-0000", WorkloadUID: 57000, WorkloadGID: 58000, InputsVolume: "coding-0000-inputs", WorkspaceVolume: "coding-0000-workspace", OutputsVolume: "coding-0000-outputs"},
			{ID: "coding-0001", WorkloadUID: 57001, WorkloadGID: 58001, InputsVolume: "coding-0001-inputs", WorkspaceVolume: "coding-0001-workspace", OutputsVolume: "coding-0001-outputs"},
		}
		specBySlot = map[string]string{"coding-0000": tmplDigest, "coding-0001": tmplDigest}
		codingPlan = codingidentity.Plan{
			Protocol:             codingidentity.Protocol,
			Version:              codingidentity.Version,
			ProfileDigest:        profile.ProfileDigest,
			OwnerDeployment:      "provider-runtime",
			OwnerPrincipalDigest: providerRuntime.PrincipalDigest,
			Namespace:            "provider-coding",
			ControllerID:         "provider-coding-controller",
			Template:             "coding-sandbox-runtime",
			TemplateDigest:       tmplDigest,
			ImageDigest:          imgDigest,
			ImageConfigDigest:    cfgDigest,
			NetworkMode:          "none",
			Limits:               codingidentity.Limits{MemoryBytes: 1 << 30, CPUMillis: 1000, PIDs: 64},
			Capacity:             2,
			Slots:                slots,
		}
	}
	planDigest, err := codingPlan.Digest()
	if err != nil {
		return dockercontrol.CodingReceiptBinding{}, fmt.Errorf("coding plan digest: %w", err)
	}
	controlPolicyDigest := sha256HexPrefixed([]byte("slice6-v2-docker-control-policy:" + profile.ProfileDigest))
	daemonDigest := sha256HexPrefixed([]byte("slice6-v2-docker-daemon:" + profile.DockerControl.DaemonSocketPath))
	endpointScopeDigest := sha256HexPrefixed([]byte("slice6-v2-endpoint-scope:" + profile.DockerControl.Deployment))
	return dockercontrol.CodingReceiptBinding{
		Plan:                    codingPlan,
		SpecBySlot:              specBySlot,
		ProfileDigest:           profile.ProfileDigest,
		DaemonDigest:            daemonDigest,
		DaemonEnvironmentDigest: profile.EnvironmentDigest,
		EndpointScopeDigest:     endpointScopeDigest,
		RuntimePlatform:         runtimePlatform,
		ControlPolicyDigest:     controlPolicyDigest,
		PeerPrincipalDigest:     providerRuntime.PrincipalDigest,
		PlanDigest:              planDigest,
		Capacity:                len(codingPlan.Slots),
	}, nil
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
		agentPubB64 = base64.RawURLEncoding.EncodeToString(pub)
	}
	proto := slice6V2TLSAgentProtocolV5
	purpose := ""
	var pgCfg *slice6V2PostgresClientCfg
	if pg != nil {
		proto = slice6V2TLSAgentProtocolV6
		purpose = workloadpki.PostgresClientPurpose
		var dbName, runtimeRole string
		if _, target, _, _, _, err := profile.PostgresClientSignerForOwner(binding.SubjectDeployment); err == nil {
			dbName = target.DatabaseName
			runtimeRole = target.SQLRole
		} else {
			for _, db := range profile.ProviderDatabases {
				if db.OwnerDeployment == binding.SubjectDeployment {
					dbName = db.DatabaseName
					runtimeRole = db.RuntimeRole
					break
				}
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
	var requester, subjectPrincipal securityprincipal.Principal
	if agent.AuthorizationPrincipal != nil {
		requester = *agent.AuthorizationPrincipal
	}
	if subject.AuthorizationPrincipal != nil {
		subjectPrincipal = *subject.AuthorizationPrincipal
	}
	trustDomain := "sandbox-runtime.test"
	uri := "spiffe://sandbox-runtime.test/ns/phase6/sa/" + binding.SubjectDeployment
	var dnsNames []string
	usages := []string{"server_auth", "client_auth"}
	var maxTTL int64 = 900
	certTTL := 600
	rotateAfter := 300
	overlap := 30
	revStaleness := 60
	if subject.TLS != nil {
		trustDomain = subject.TLS.TrustDomain
		uri = subject.TLS.URI
		dnsNames = append([]string(nil), subject.TLS.DNSNames...)
		usages = append([]string(nil), subject.TLS.Usages...)
		maxTTL = subject.TLS.TTLSeconds
		if expectedTTL, err := phase6security.Slice6ManagedCertificateRequestTTL(subject.TLS.TTLSeconds, subject.TLS.RotateAfterSeconds); err == nil {
			certTTL = int(expectedTTL)
		} else {
			certTTL = int(subject.TLS.TTLSeconds)
		}
		rotateAfter = int(subject.TLS.RotateAfterSeconds)
		overlap = int(subject.TLS.OverlapSeconds)
		revStaleness = int(subject.TLS.RevocationMaxStalenessSeconds)
	}
	if pg != nil {
		dnsNames = nil
		usages = []string{"client_auth"}
	}
	doc := slice6V2TLSAgentConfigDoc{
		Protocol:                      proto,
		Purpose:                       purpose,
		Postgres:                      pgCfg,
		SecurityProfilePath:           slice6V2PrivateProfilePath,
		SecurityProfileDigest:         profile.ProfileDigest,
		PeerCRLSourcesPath:            slice6V2PrivatePeerCRLSourcesPath,
		PeerCRLSourcesDigest:          peerCRLSourcesDigest,
		AgentDeployment:               agent.Name,
		SubjectDeployment:             binding.SubjectDeployment,
		EnvironmentDigest:             profile.EnvironmentDigest,
		ProfileDigest:                 profile.PrincipalProfileDigest,
		Requester:                     requester,
		Subject:                       subjectPrincipal,
		PolicyID:                      binding.IssuerPolicyID,
		TrustDomain:                   trustDomain,
		URI:                           uri,
		DNSNames:                      dnsNames,
		Usages:                        usages,
		VaultRole:                     binding.IssuerVaultRole,
		MaxTTLSeconds:                 maxTTL,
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
		CertificateTTLSeconds:         certTTL,
		RotateAfterSeconds:            rotateAfter,
		OverlapSeconds:                overlap,
		CheckIntervalMilliseconds:     1000,
		RevocationPollIntervalSeconds: 5,
		RevocationMaxStalenessSeconds: revStaleness,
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

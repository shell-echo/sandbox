//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

const (
	slice6V2EgressBrokerProtoV3        = "sandbox-runtime.egress-policy-broker-config.v3"
	slice6V2ScannerConfigProtoV1       = "sandbox-runtime.provider-artifact-scanner-config.v1"
	slice6V2BrowserActionIngressProto  = "sandbox-runtime.browser-action-ingress-authority.v1"
	slice6V2IngressRelaySchemaTag      = "sandbox-runtime.phase6-ingress-relay-authority.v1"
	slice6V2ExecutorBackendSchemaTag   = "sandbox-runtime.phase6-executor-backend-authority.v1"
	slice6V2CoreRuntimeConfigProtoV1   = "sandbox-runtime.phase6-core-runtime-config.v1"
	slice6V2SandboxLaunchConfigProtoV1 = "sandbox-runtime.phase6-sandbox-launch-config.v1"
)

// buildSlice6V2DirectRoleConfig builds the production config JSON document for
// all 24 non-FD-loader ProfileV2 principals (22 direct roles + 2 sandboxes),
// completing 82/82 production protocol coverage alongside the 58 FD-loader roles.
func buildSlice6V2DirectRoleConfig(
	profile phase6security.ProfileV2,
	plan *slice6V2StartupPlan,
	vault *slice6V2FDMaterialVault,
	deploymentName string,
	runID string,
	external slice6V2ExternalEndpoints,
	peerCRLDigest string,
) (raw []byte, schemaTag string, extraArgs []string, matched bool, err error) {
	spec, ok := plan.CatalogByName[deploymentName]
	if !ok {
		return nil, "", nil, false, fmt.Errorf("unknown principal %q", deploymentName)
	}
	if spec.UsesFDLoader {
		return nil, "", nil, false, nil
	}
	principalBy := make(map[string]phase6security.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	principal := principalBy[deploymentName]

	findTLSSocket := func(dep string) (sock string, uid, gid uint32) {
		for _, tb := range profile.TLSAgentBindings {
			if tb.SubjectDeployment == dep {
				if ta, ok := principalBy[tb.AgentDeployment]; ok {
					return tb.SocketPath, ta.UID, ta.GID
				}
				return tb.SocketPath, tb.AgentUID, tb.AgentGID
			}
		}
		return "", 0, 0
	}
	findMaterialSocket := func(dep string) string {
		for _, ms := range profile.MaterialSockets {
			if ms.OwnerDeployment == dep {
				return ms.SocketPath
			}
		}
		return ""
	}

	// 1. Egress policy brokers (5 principals).
	for _, ep := range profile.EgressPolicies {
		if ep.Broker != deploymentName {
			continue
		}
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		auth := principalBy[ep.Authority.DeploymentName]
		var authPub []byte
		if _, files, ok := vault.MaterialFor(ep.Authority.DeploymentName); ok && len(files) > 0 && len(files[0].Data) == ed25519.PrivateKeySize {
			authPub = append([]byte(nil), ed25519.PrivateKey(files[0].Data).Public().(ed25519.PublicKey)...)
		}
		doc := struct {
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
		}{
			Protocol:                   slice6V2EgressBrokerProtoV3,
			SecurityProfilePath:        "/run/sandbox-runtime/profile-v2.json",
			PeerCRLRoleFile:            "/run/sandbox-runtime/peer-crl-role.json",
			PeerCRLRoleDigest:          peerCRLDigest,
			PeerCRLSourceMappingDigest: peerCRLDigest,
			PolicyID:                   ep.ID,
			ListenAddress:              "0.0.0.0:8443",
			TLSAgentSocket:             tlsSock,
			TLSAgentExpectedUID:        tlsUID,
			TLSAgentExpectedGID:        tlsGID,
			DNSAddress:                 "dns:853",
			DNSServerName:              "dns",
			MaxConnections:             32,
			ReplayCapacity:             1024,
			OperationTimeoutSeconds:    10,
			PolicyStateKeyID:           ep.Authority.KeyID,
			PolicyStatePublicKey:       authPub,
			PolicyCurrentPollMillis:    2000,
			PolicyAuthoritySocket:      filepath.Join(ep.Authority.SocketDirectory, "policy-state.sock"),
			PolicyAuthorityUID:         auth.UID,
			PolicyAuthorityGID:         auth.GID,
			PolicyBrokerGID:            principal.GID,
			PolicyAuthorityTimeoutMS:   5000,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2EgressBrokerProtoV3, nil, true, err
	}

	// 2. Provider artifact scanner (1 principal).
	if deploymentName == profile.ArtifactScanner.Deployment {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		doc := struct {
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
		}{
			Protocol:                slice6V2ScannerConfigProtoV1,
			SecurityProfilePath:     "/run/sandbox-runtime/profile-v2.json",
			SecurityProfileDigest:   profile.ProfileDigest,
			EnvironmentDigest:       profile.EnvironmentDigest,
			PrincipalProfileDigest:  profile.PrincipalProfileDigest,
			ListenAddress:           "0.0.0.0:9444",
			PeerCRLRolePath:         "/run/sandbox-runtime/peer-crl-role.json",
			PeerCRLRoleDigest:       peerCRLDigest,
			SourceMappingDigest:     peerCRLDigest,
			AgentSocket:             tlsSock,
			AgentUID:                tlsUID,
			AgentGID:                tlsGID,
			OperationTimeoutSeconds: 10,
			EngineInputImageDigest:  principal.ImageDigest,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2ScannerConfigProtoV1, nil, true, err
	}

	// 3. Public ingress relay (1 principal).
	if deploymentName == "public-ingress-relay" {
		doc := struct {
			Version               int    `json:"version"`
			SecurityProfilePath   string `json:"security_profile_path"`
			SecurityProfileDigest string `json:"security_profile_digest"`
			RelayPrincipalDigest  string `json:"relay_principal_digest"`
		}{
			Version:               1,
			SecurityProfilePath:   "/run/sandbox-runtime/profile-v2.json",
			SecurityProfileDigest: profile.ProfileDigest,
			RelayPrincipalDigest:  principal.PrincipalDigest,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2IngressRelaySchemaTag, []string{slice6V2ContainerConfigPath}, true, err
	}

	// 4. Browser action ingress runtime (1 principal).
	if deploymentName == "browser-action-ingress-runtime" {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		doc := struct {
			Protocol              string `json:"protocol"`
			SecurityProfilePath   string `json:"security_profile_path"`
			SecurityProfileDigest string `json:"security_profile_digest"`
			PrincipalDigest       string `json:"principal_digest"`
			TLSAgentSocket        string `json:"tls_agent_socket"`
			TLSAgentUID           uint32 `json:"tls_agent_uid"`
			TLSAgentGID           uint32 `json:"tls_agent_gid"`
			MaterialSocket        string `json:"material_socket,omitempty"`
			PostgresAddr          string `json:"postgres_addr,omitempty"`
			ValkeyAddr            string `json:"valkey_addr,omitempty"`
		}{
			Protocol:              slice6V2BrowserActionIngressProto,
			SecurityProfilePath:   "/run/sandbox-runtime/profile-v2.json",
			SecurityProfileDigest: profile.ProfileDigest,
			PrincipalDigest:       principal.PrincipalDigest,
			TLSAgentSocket:        tlsSock,
			TLSAgentUID:           tlsUID,
			TLSAgentGID:           tlsGID,
			MaterialSocket:        findMaterialSocket(deploymentName),
			PostgresAddr:          external.PostgresAddr,
			ValkeyAddr:            external.ValkeyAddr,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2BrowserActionIngressProto, []string{slice6V2ContainerConfigPath}, true, err
	}

	// 5. Browser & Desktop executor backends (2 principals).
	if deploymentName == "browser-executor-backend" || deploymentName == "desktop-executor-backend" {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		doc := struct {
			Version                    int    `json:"version"`
			Role                       string `json:"role"`
			ListenAddress              string `json:"listen_address"`
			SecurityProfilePath        string `json:"security_profile_path"`
			SecurityProfileDigest      string `json:"security_profile_digest"`
			PeerCRLRoleFile            string `json:"peer_crl_role_file"`
			PeerCRLRoleDigest          string `json:"peer_crl_role_digest"`
			PeerCRLSourceMappingDigest string `json:"peer_crl_source_mapping_digest"`
			TLSAgentSocket             string `json:"tls_agent_socket"`
			TLSAgentUID                uint32 `json:"tls_agent_uid"`
			TLSAgentGID                uint32 `json:"tls_agent_gid"`
			MaxSessions                int    `json:"max_sessions"`
			OperationTimeoutMillis     int    `json:"operation_timeout_millis"`
		}{
			Version:                    1,
			Role:                       deploymentName,
			ListenAddress:              "0.0.0.0:9445",
			SecurityProfilePath:        "/run/sandbox-runtime/profile-v2.json",
			SecurityProfileDigest:      profile.ProfileDigest,
			PeerCRLRoleFile:            "/run/sandbox-runtime/peer-crl-role.json",
			PeerCRLRoleDigest:          peerCRLDigest,
			PeerCRLSourceMappingDigest: peerCRLDigest,
			TLSAgentSocket:             tlsSock,
			TLSAgentUID:                tlsUID,
			TLSAgentGID:                tlsGID,
			MaxSessions:                16,
			OperationTimeoutMillis:     10000,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2ExecutorBackendSchemaTag, []string{slice6V2ContainerConfigPath}, true, err
	}

	// 6. Browser & Desktop sandboxes (2 principals).
	if spec.ExecutionClass == "browser_published" || spec.ExecutionClass == "desktop_candidate" {
		doc := struct {
			Protocol       string `json:"protocol"`
			RunID          string `json:"run_id"`
			DeploymentName string `json:"deployment_name"`
			ExecutionClass string `json:"execution_class"`
			ProfileDigest  string `json:"profile_digest"`
		}{
			Protocol:       slice6V2SandboxLaunchConfigProtoV1,
			RunID:          runID,
			DeploymentName: deploymentName,
			ExecutionClass: spec.ExecutionClass,
			ProfileDigest:  profile.ProfileDigest,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2SandboxLaunchConfigProtoV1, nil, true, err
	}

	// 7. Core runtimes & migration jobs (12 principals).
	tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
	var dbName string
	for _, db := range profile.ProviderDatabases {
		if db.OwnerDeployment == deploymentName {
			dbName = db.DatabaseName
			break
		}
	}
	doc := struct {
		Protocol              string                    `json:"protocol"`
		RunID                 string                    `json:"run_id"`
		DeploymentName        string                    `json:"deployment_name"`
		SecurityProfilePath   string                    `json:"security_profile_path"`
		SecurityProfileDigest string                    `json:"security_profile_digest"`
		PrincipalDigest       string                    `json:"principal_digest"`
		TLSAgentSocket        string                    `json:"tls_agent_socket,omitempty"`
		TLSAgentUID           uint32                    `json:"tls_agent_uid,omitempty"`
		TLSAgentGID           uint32                    `json:"tls_agent_gid,omitempty"`
		MaterialSocket        string                    `json:"material_socket,omitempty"`
		DatabaseName          string                    `json:"database_name,omitempty"`
		ExternalEndpoints     slice6V2ExternalEndpoints `json:"external_endpoints"`
	}{
		Protocol:              slice6V2CoreRuntimeConfigProtoV1,
		RunID:                 runID,
		DeploymentName:        deploymentName,
		SecurityProfilePath:   "/run/sandbox-runtime/profile-v2.json",
		SecurityProfileDigest: profile.ProfileDigest,
		PrincipalDigest:       principal.PrincipalDigest,
		TLSAgentSocket:        tlsSock,
		TLSAgentUID:           tlsUID,
		TLSAgentGID:           tlsGID,
		MaterialSocket:        findMaterialSocket(deploymentName),
		DatabaseName:          dbName,
		ExternalEndpoints:     external,
	}
	raw, err = json.Marshal(doc)
	return raw, slice6V2CoreRuntimeConfigProtoV1, nil, true, err
}

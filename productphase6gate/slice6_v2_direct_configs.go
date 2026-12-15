//go:build phase6slice6gate

package productphase6gate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/artifactscanner"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
)

const (
	slice6V2EgressBrokerProtoV3        = "sandbox-runtime.egress-policy-broker-config.v4"
	slice6V2ScannerConfigProtoV1       = "sandbox-runtime.provider-artifact-scanner-config.v1"
	slice6V2BrowserActionIngressProto  = "sandbox-runtime.browser-action-ingress-authority.v2"
	slice6V2IngressRelaySchemaTag      = "sandbox-runtime.phase6-ingress-relay-authority.v1"
	slice6V2ExecutorBackendSchemaTag   = "sandbox-runtime.phase6-executor-backend-authority.v1"
	slice6V2CoreRuntimeConfigProtoV1   = "sandbox-runtime.phase6-core-runtime-config.v1"
	slice6V2SandboxLaunchConfigProtoV1 = "sandbox-runtime.phase6-sandbox-launch-config.v1"
)

// buildSlice6V2DirectRoleConfig builds the production config JSON document for
// all 24 non-FD-loader ProfileV2 principals (22 direct roles + 2 sandboxes),
// completing 82/82 production protocol coverage alongside the 58 FD-loader roles.
func buildSlice6V2DirectRoleConfig(
	profile securityprofile.ProfileV2,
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
	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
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
		srcMappingDigest := peerCRLDigest
		if vault != nil && vault.peerCRLSourcesDigest != "" {
			srcMappingDigest = vault.peerCRLSourcesDigest
		}
		pollMs := ep.Authority.PollMillis
		if pollMs < 50 {
			pollMs = 500
		}
		timeoutMs := ep.Authority.CurrentTimeoutMS
		if timeoutMs < 100 {
			timeoutMs = 1000
		}
		listenAddr := "0.0.0.0:8443"
		for _, edge := range profile.TrustEdges {
			if edge.To == deploymentName && edge.TargetAddress != "" {
				listenAddr = edge.TargetAddress
				break
			}
		}
		dnsAddr := "dns.sandbox-runtime.test:853"
		for _, path := range securityprofile.Slice6DesiredExternalTransports() {
			if path.Dialer == deploymentName && path.Service == "dns" {
				if ip, ipErr := securityprofile.Slice6DesiredServiceEndpointAddress(path.Network, "dns"); ipErr == nil && ip != "" {
					dnsAddr = ip + ":853"
				}
				break
			}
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
			SecurityProfilePath:        slice6V2PrivateProfilePath,
			PeerCRLRoleFile:            slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:          peerCRLDigest,
			PeerCRLSourceMappingDigest: srcMappingDigest,
			PolicyID:                   ep.ID,
			ListenAddress:              listenAddr,
			TLSAgentSocket:             tlsSock,
			TLSAgentExpectedUID:        tlsUID,
			TLSAgentExpectedGID:        tlsGID,
			DNSAddress:                 dnsAddr,
			DNSServerName:              "dns.sandbox-runtime.test",
			MaxConnections:             32,
			ReplayCapacity:             1024,
			OperationTimeoutSeconds:    10,
			PolicyStateKeyID:           ep.Authority.KeyID,
			PolicyStatePublicKey:       authPub,
			PolicyCurrentPollMillis:    pollMs,
			PolicyAuthoritySocket:      filepath.Join(ep.Authority.SocketDirectory, "current.sock"),
			PolicyAuthorityUID:         auth.UID,
			PolicyAuthorityGID:         auth.GID,
			PolicyBrokerGID:            principal.GID,
			PolicyAuthorityTimeoutMS:   timeoutMs,
		}
		raw, err = json.Marshal(doc)
		return raw, slice6V2EgressBrokerProtoV3, nil, true, err
	}

	// 2. Provider artifact scanner (1 principal).
	if deploymentName == profile.ArtifactScanner.Deployment {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		srcMappingDigest := peerCRLDigest
		if vault != nil && vault.peerCRLSourcesDigest != "" {
			srcMappingDigest = vault.peerCRLSourcesDigest
		}
		listenAddr := "0.0.0.0:8446"
		for _, edge := range profile.TrustEdges {
			if edge.ID == profile.ArtifactScanner.EdgeID && edge.TargetAddress != "" {
				listenAddr = edge.TargetAddress
				break
			}
		}
		engineImgDigest := principal.ImageDigest
		var ruleManifest []byte
		if vault != nil && len(vault.scannerRuleManifest) > 0 {
			ruleManifest = vault.scannerRuleManifest
			if vault.scannerEngineImageDigest != "" {
				engineImgDigest = vault.scannerEngineImageDigest
			}
		} else {
			ruleManifest = []byte("{}")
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
			SourceMappingDigest     string `json:"source_mapping_digest"`
			AgentSocket             string `json:"agent_socket"`
			AgentUID                uint32 `json:"agent_uid"`
			AgentGID                uint32 `json:"agent_gid"`
			OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
			EngineInputImageDigest  string `json:"engine_input_image_digest"`
			RuleManifest            []byte `json:"rule_manifest"`
		}{
			Protocol:                slice6V2ScannerConfigProtoV1,
			SecurityProfilePath:     slice6V2PrivateProfilePath,
			SecurityProfileDigest:   profile.ProfileDigest,
			EnvironmentDigest:       profile.EnvironmentDigest,
			PrincipalProfileDigest:  profile.PrincipalProfileDigest,
			ListenAddress:           listenAddr,
			PeerCRLRolePath:         slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:       peerCRLDigest,
			SourceMappingDigest:     srcMappingDigest,
			AgentSocket:             tlsSock,
			AgentUID:                tlsUID,
			AgentGID:                tlsGID,
			OperationTimeoutSeconds: 10,
			EngineInputImageDigest:  engineImgDigest,
			RuleManifest:            ruleManifest,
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
			Version:               2,
			SecurityProfilePath:   slice6V2PrivateProfilePath,
			SecurityProfileDigest: profile.ProfileDigest,
			RelayPrincipalDigest:  principal.PrincipalDigest,
		}
		raw, err = json.Marshal(doc)
		authPath := securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6StartupAuthorityFile
		return raw, slice6V2IngressRelaySchemaTag, []string{authPath}, true, err
	}

	// 4. Browser action ingress runtime (1 principal).
	if deploymentName == "browser-action-ingress-runtime" {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		srcMappingDigest := peerCRLDigest
		if vault != nil && vault.peerCRLSourcesDigest != "" {
			srcMappingDigest = vault.peerCRLSourcesDigest
		}
		var matSock string
		var matUID, matGID uint32
		for _, ms := range profile.MaterialSockets {
			if ms.OwnerDeployment == deploymentName {
				matSock = ms.SocketPath
				if ma, ok := principalBy[ms.AgentDeployment]; ok {
					matUID, matGID = ma.UID, ma.GID
				}
				break
			}
		}
		type matProvDoc struct {
			Type                    string `json:"type"`
			Alias                   string `json:"alias"`
			SocketPath              string `json:"socket_path"`
			ExpectedUID             int64  `json:"expected_uid"`
			ExpectedGID             int64  `json:"expected_gid"`
			OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
			CacheSeconds            int    `json:"cache_seconds"`
		}
		type matBindDoc struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Document string `json:"document"`
		}
		listenAddr := "0.0.0.0:8452"
		providerOrigin := "wss://172.31.0.2:8443/private/browser"
		for _, edge := range profile.TrustEdges {
			if edge.To == deploymentName && edge.TargetAddress != "" {
				listenAddr = edge.TargetAddress
			}
			if edge.From == deploymentName && edge.To == "provider-browser-runtime" && edge.TargetAddress != "" {
				providerOrigin = "wss://" + edge.TargetAddress + "/private/browser"
			}
		}
		var capDoc, witDoc string
		if matPlan, mpErr := securityprofile.BuildSlice6DesiredMaterialAccessV2(profile); mpErr == nil {
			for _, entry := range matPlan {
				if entry.Owner != deploymentName {
					continue
				}
				for _, b := range entry.Bindings {
					if rawB, mErr := json.Marshal(b); mErr == nil {
						switch b.Purpose {
						case secretref.PurposeCapacityValkeyCredentials:
							capDoc = string(rawB)
						case secretref.PurposeActionHistoryWitnessDSN:
							witDoc = string(rawB)
						}
					}
				}
			}
		}
		doc := struct {
			Protocol                   string       `json:"protocol"`
			SecurityProfilePath        string       `json:"security_profile_path"`
			SecurityProfileDigest      string       `json:"security_profile_digest"`
			PeerCRLRoleFile            string       `json:"peer_crl_role_file"`
			PeerCRLRoleDigest          string       `json:"peer_crl_role_digest"`
			PeerCRLSourceMappingDigest string       `json:"peer_crl_source_mapping_digest"`
			ListenAddress              string       `json:"listen_address"`
			ProviderOrigin             string       `json:"provider_origin"`
			ProviderAudience           string       `json:"provider_audience"`
			TLSAgentSocket             string       `json:"tls_agent_socket"`
			TLSAgentUID                uint32       `json:"tls_agent_uid"`
			TLSAgentGID                uint32       `json:"tls_agent_gid"`
			MaterialProvider           matProvDoc   `json:"material_provider"`
			MaterialBindings           []matBindDoc `json:"material_bindings"`
			CapacityBindingID          string       `json:"capacity_binding_id"`
			WitnessBindingID           string       `json:"witness_binding_id"`
			ExpectedCapacityUser       string       `json:"expected_capacity_user"`
			WitnessDatabase            string       `json:"witness_database"`
			WitnessUser                string       `json:"witness_user"`
			CapacityNamespace          string       `json:"capacity_namespace"`
			CapacityMaxTotal           int          `json:"capacity_max_total"`
			CapacityMaxPerTenant       int          `json:"capacity_max_per_tenant"`
			LeaseTTLMillis             int          `json:"lease_ttl_millis"`
			RenewIntervalMillis        int          `json:"renew_interval_millis"`
			RenewalSafetyMillis        int          `json:"renewal_safety_millis"`
			OperationTimeoutMillis     int          `json:"operation_timeout_millis"`
			ActionTimeoutMillis        int          `json:"action_timeout_millis"`
			CredentialPollMillis       int          `json:"credential_poll_millis"`
			MaxSessions                int          `json:"max_sessions"`
			MaxActionBytes             int64        `json:"max_action_bytes"`
		}{
			Protocol:                   slice6V2BrowserActionIngressProto,
			SecurityProfilePath:        slice6V2PrivateProfilePath,
			SecurityProfileDigest:      profile.ProfileDigest,
			PeerCRLRoleFile:            slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:          peerCRLDigest,
			PeerCRLSourceMappingDigest: srcMappingDigest,
			ListenAddress:              listenAddr,
			ProviderOrigin:             providerOrigin,
			ProviderAudience:           "urn:shell-echo:sandbox-runtime:provider-instance:provider-browser-runtime",
			TLSAgentSocket:             tlsSock,
			TLSAgentUID:                tlsUID,
			TLSAgentGID:                tlsGID,
			MaterialProvider: matProvDoc{
				Type:                    config.UnixWorkloadMaterialProviderV2,
				Alias:                   "browser-action-ingress-agent",
				SocketPath:              matSock,
				ExpectedUID:             int64(matUID),
				ExpectedGID:             int64(matGID),
				OperationTimeoutSeconds: 4,
				CacheSeconds:            0,
			},
			MaterialBindings: []matBindDoc{
				{ID: "capacity-valkey", Provider: "browser-action-ingress-agent", Document: capDoc},
				{ID: "witness-postgres", Provider: "browser-action-ingress-agent", Document: witDoc},
			},
			CapacityBindingID:      "capacity-valkey",
			WitnessBindingID:       "witness-postgres",
			ExpectedCapacityUser:   "browser_capacity",
			WitnessDatabase:        "action_history",
			WitnessUser:            "browser_witness",
			CapacityNamespace:      "browser-action-ingress",
			CapacityMaxTotal:       64,
			CapacityMaxPerTenant:   16,
			LeaseTTLMillis:         30000,
			RenewIntervalMillis:    10000,
			RenewalSafetyMillis:    5000,
			OperationTimeoutMillis: 3000,
			ActionTimeoutMillis:    20000,
			CredentialPollMillis:   1000,
			MaxSessions:            64,
			MaxActionBytes:         65536,
		}
		raw, err = json.Marshal(doc)
		authPath := securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6StartupAuthorityFile
		return raw, slice6V2BrowserActionIngressProto, []string{authPath}, true, err
	}

	// 5. Browser & Desktop executor backends (2 principals).
	if deploymentName == "browser-executor-backend" {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		srcMappingDigest := peerCRLDigest
		if vault != nil && vault.peerCRLSourcesDigest != "" {
			srcMappingDigest = vault.peerCRLSourcesDigest
		}
		provBrowser := principalBy["provider-browser-runtime"]
		listenAddr := "0.0.0.0:8443"
		for _, edge := range profile.TrustEdges {
			if edge.To == deploymentName && edge.TargetAddress != "" {
				listenAddr = edge.TargetAddress
				break
			}
		}
		doc := struct {
			Version                    int    `json:"version"`
			Role                       string `json:"role"`
			ListenAddress              string `json:"listen_address"`
			UpstreamURL                string `json:"upstream_url"`
			MuxSocketPath              string `json:"mux_socket_path"`
			MuxDirectoryMode           uint32 `json:"mux_directory_mode"`
			MuxSocketMode              uint32 `json:"mux_socket_mode"`
			MuxOwnerUID                uint32 `json:"mux_owner_uid"`
			MuxDirectoryGID            uint32 `json:"mux_directory_gid"`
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
			Version:                    4,
			Role:                       "browser",
			ListenAddress:              listenAddr,
			UpstreamURL:                "",
			MuxSocketPath:              filepath.Join(securityprofile.BrowserMuxSocketDirectory, "browser-mux-"+runID+".sock"),
			MuxDirectoryMode:           0o710,
			MuxSocketMode:              0o666,
			MuxOwnerUID:                provBrowser.UID,
			MuxDirectoryGID:            principal.GID,
			SecurityProfilePath:        slice6V2PrivateProfilePath,
			SecurityProfileDigest:      profile.ProfileDigest,
			PeerCRLRoleFile:            slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:          peerCRLDigest,
			PeerCRLSourceMappingDigest: srcMappingDigest,
			TLSAgentSocket:             tlsSock,
			TLSAgentUID:                tlsUID,
			TLSAgentGID:                tlsGID,
			MaxSessions:                16,
			OperationTimeoutMillis:     10000,
		}
		raw, err = json.Marshal(doc)
		authPath := securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6StartupAuthorityFile
		return raw, slice6V2ExecutorBackendSchemaTag, []string{authPath}, true, err
	}
	if deploymentName == "desktop-executor-backend" {
		tlsSock, tlsUID, tlsGID := findTLSSocket(deploymentName)
		srcMappingDigest := peerCRLDigest
		if vault != nil && vault.peerCRLSourcesDigest != "" {
			srcMappingDigest = vault.peerCRLSourcesDigest
		}
		listenAddr := "0.0.0.0:8443"
		for _, edge := range profile.TrustEdges {
			if edge.To == deploymentName && edge.TargetAddress != "" {
				listenAddr = edge.TargetAddress
				break
			}
		}
		doc := struct {
			Version                    int    `json:"version"`
			Role                       string `json:"role"`
			ListenAddress              string `json:"listen_address"`
			BrokerSocketPath           string `json:"broker_socket_path"`
			ExecutorIdentity           string `json:"executor_identity"`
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
			Version:                    3,
			Role:                       "desktop",
			ListenAddress:              listenAddr,
			BrokerSocketPath:           "/run/desktop-broker/desktop-broker-" + runID + ".sock",
			ExecutorIdentity:           principal.PrincipalDigest,
			SecurityProfilePath:        slice6V2PrivateProfilePath,
			SecurityProfileDigest:      profile.ProfileDigest,
			PeerCRLRoleFile:            slice6V2PrivatePeerCRLRolePath,
			PeerCRLRoleDigest:          peerCRLDigest,
			PeerCRLSourceMappingDigest: srcMappingDigest,
			TLSAgentSocket:             tlsSock,
			TLSAgentUID:                tlsUID,
			TLSAgentGID:                tlsGID,
			MaxSessions:                16,
			OperationTimeoutMillis:     10000,
		}
		raw, err = json.Marshal(doc)
		authPath := securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6StartupAuthorityFile
		return raw, slice6V2ExecutorBackendSchemaTag, []string{authPath}, true, err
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
		SecurityProfilePath:   slice6V2PrivateProfilePath,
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
	cfgPath := securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6StartupConfigFile
	var coreArgs []string
	switch deploymentName {
	case "product-runtime":
		coreArgs = []string{"product", "serve", "--config", cfgPath}
	case "product-migration-job":
		coreArgs = []string{"product", "migrate", "--config", cfgPath}
	case "provider-runtime", "provider-browser-runtime", "provider-desktop-runtime":
		coreArgs = []string{"provider", "serve", "--config", cfgPath}
	case "provider-migration-job", "provider-browser-migration-job", "provider-desktop-migration-job":
		coreArgs = []string{"provider", "migrate", "--config", cfgPath}
	case "gateway-runtime":
		coreArgs = []string{"gateway", "serve", "--config", cfgPath}
	case "guest-runtime":
		coreArgs = []string{"guest", "serve", "--config", cfgPath}
	case "browser-runtime-role":
		coreArgs = []string{"browser", "serve", "--config", cfgPath}
	case "desktop-runtime-role":
		coreArgs = []string{"desktop", "serve", "--config", cfgPath}
	}
	return raw, slice6V2CoreRuntimeConfigProtoV1, coreArgs, true, err
}

const slice6V2PinnedClamAVEngineDigest = "sha256:6d0680780fd29855cb7018f68272cb520821f614259e2066f8ec669069ac91b3"

// prepareSlice6V2ScannerRules populates the scanner's mounted ClamAV rule
// directory from sourceRulesDir, builds the canonical RuleManifest JSON bound
// to the real CVD versions/digests, updates profile.ArtifactScanner.RuleManifestDigest
// and ProfileDigest, and stores the manifest in vault for buildSlice6V2DirectRoleConfig.
func prepareSlice6V2ScannerRules(
	profile *securityprofile.ProfileV2,
	layout *slice6V2MountLayout,
	vault *slice6V2FDMaterialVault,
	sourceRulesDir string,
) error {
	if profile == nil || layout == nil || vault == nil || sourceRulesDir == "" {
		return nil
	}
	if _, err := os.Stat(sourceRulesDir); err != nil {
		return fmt.Errorf("stat clamav rules dir %s: %w", sourceRulesDir, err)
	}
	var hostRuleDir string
	for _, m := range layout.MountsByPrincipal[profile.ArtifactScanner.Deployment] {
		if m.MountPath == profile.ArtifactScanner.RuleTarget && m.HostPath != "" {
			hostRuleDir = m.HostPath
			break
		}
	}
	if hostRuleDir == "" {
		return fmt.Errorf("scanner rule mount %s not found in layout", profile.ArtifactScanner.RuleTarget)
	}
	if err := os.MkdirAll(hostRuleDir, 0o755); err != nil {
		return fmt.Errorf("mkdir scanner rules host dir: %w", err)
	}
	_ = os.Chmod(hostRuleDir, 0o755)

	names := []string{"bytecode.cvd", "daily.cvd", "main.cvd"}
	ruleFiles := make([]artifactscanner.RuleFile, 0, len(names))
	for _, name := range names {
		srcPath := filepath.Join(sourceRulesDir, name)
		dstPath := filepath.Join(hostRuleDir, name)
		src, err := os.Open(srcPath)
		if err != nil {
			return fmt.Errorf("open %s: %w", srcPath, err)
		}
		header := make([]byte, 512)
		if _, err := io.ReadFull(src, header); err != nil {
			_ = src.Close()
			return fmt.Errorf("read CVD header %s: %w", name, err)
		}
		fields := strings.Split(strings.TrimRight(string(header), " \x00"), ":")
		if len(fields) < 3 || fields[0] != "ClamAV-VDB" {
			_ = src.Close()
			return fmt.Errorf("invalid CVD header in %s", name)
		}
		ver, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil || ver == 0 {
			_ = src.Close()
			return fmt.Errorf("parse CVD version in %s: %w", name, err)
		}
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			_ = src.Close()
			return err
		}
		dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = src.Close()
			return fmt.Errorf("create %s: %w", dstPath, err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(dst, h), src)
		closeSrcErr := src.Close()
		closeDstErr := dst.Close()
		if copyErr != nil || closeSrcErr != nil || closeDstErr != nil {
			return fmt.Errorf("copy %s: copy=%v src=%v dst=%v", name, copyErr, closeSrcErr, closeDstErr)
		}
		_ = os.Chmod(dstPath, 0o644)
		ruleFiles = append(ruleFiles, artifactscanner.RuleFile{
			Name:      name,
			Version:   ver,
			SizeBytes: n,
			Digest:    "sha256:" + hex.EncodeToString(h.Sum(nil)),
		})
	}
	manifest := artifactscanner.RuleManifest{
		Protocol:             artifactscanner.RuleSnapshotProtocol,
		EngineImageDigest:    slice6V2PinnedClamAVEngineDigest,
		EngineConfigDigest:   artifactscanner.Phase6ClamdConfigDigest,
		TrustedCheckAt:       time.Now().UTC().Truncate(time.Second),
		CurrentReceiptDigest: sha256HexPrefixed([]byte("slice6-v2-clamav-current:" + profile.Revision)),
		Files:                ruleFiles,
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("marshal scanner rule manifest: %w", err)
	}
	sum := sha256.Sum256(raw)
	profile.ArtifactScanner.RuleManifestDigest = "sha256:" + hex.EncodeToString(sum[:])
	profile.ProfileDigest = ""
	profile.ProfileDigest = profile.Digest()
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("validate ProfileV2 after scanner rule bind: %w", err)
	}
	vault.scannerRuleManifest = raw
	vault.scannerEngineImageDigest = slice6V2PinnedClamAVEngineDigest
	return nil
}

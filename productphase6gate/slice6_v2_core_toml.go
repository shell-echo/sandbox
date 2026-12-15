//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox-runtime/config"
	guestdevelopment "github.com/shell-echo/sandbox-runtime/guestagent/development"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	browserimage "github.com/shell-echo/sandbox-runtime/profiles/browser/image"
	"github.com/shell-echo/sandbox-runtime/roleprocess"
)

func isSlice6V2CoreRole(name string) bool {
	switch name {
	case "product-runtime", "product-migration-job",
		"provider-runtime", "provider-browser-runtime", "provider-desktop-runtime",
		"provider-migration-job", "provider-browser-migration-job", "provider-desktop-migration-job",
		"gateway-runtime", "guest-runtime", "browser-runtime-role", "desktop-runtime-role":
		return true
	default:
		return false
	}
}

// buildSlice6V2CoreStartupTOML constructs the exact production TOML document
// for each of the 12 Phase 6 core roles (8 runtimes + 4 migration jobs) so
// config.LoadPhase6CoreBytes(doc, deploymentName) admits it fail-closed.
func buildSlice6V2CoreStartupTOML(
	profile securityprofile.ProfileV2,
	priv *slice6V2PrivateConfigArtifacts,
	deploymentName string,
	runID string,
) ([]byte, error) {
	if !isSlice6V2CoreRole(deploymentName) {
		return nil, fmt.Errorf("%s is not a Phase 6 core role", deploymentName)
	}
	if priv == nil {
		return nil, fmt.Errorf("nil private config artifacts")
	}
	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	principal, ok := principalBy[deploymentName]
	if !ok {
		return nil, fmt.Errorf("unknown core principal %s", deploymentName)
	}
	materialPlan, err := securityprofile.BuildSlice6DesiredMaterialAccessV2(profile)
	if err != nil {
		return nil, fmt.Errorf("build material plan: %w", err)
	}
	var matAccess *securityprofile.Slice6MaterialAccess
	for i := range materialPlan {
		if materialPlan[i].Owner == deploymentName {
			matAccess = &materialPlan[i]
			break
		}
	}
	findTLS := func(dep string) (sock string, uid, gid uint32) {
		for _, tb := range profile.TLSAgentBindings {
			if tb.SubjectDeployment == dep {
				return tb.SocketPath, tb.AgentUID, tb.AgentGID
			}
		}
		return "", 0, 0
	}
	findPG := func(dep string) (sock string, uid, gid uint32) {
		for _, pg := range profile.PostgresClientAgents {
			if pg.SubjectDeployment == dep {
				return pg.SocketPath, pg.AgentUID, pg.AgentGID
			}
		}
		return "", 0, 0
	}
	findMatSock := func(dep string) (alias, sock string, uid, gid uint32) {
		for _, ms := range profile.MaterialSockets {
			if ms.OwnerDeployment == dep {
				ma := principalBy[ms.AgentDeployment]
				return ms.AgentDeployment, ms.SocketPath, ma.UID, ma.GID
			}
		}
		return "", "", 0, 0
	}

	sourcesDigest := priv.SourcesDigest
	roleDigest := priv.RoleDigests[deploymentName]
	pgRoleDigest := priv.PostgresRoleDigests[deploymentName]
	profilePath := slice6V2PrivateProfilePath
	peerRolePath := slice6V2PrivatePeerCRLRolePath
	pgPeerRolePath := securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6PostgresPeerCRLRoleFile

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "[application]\nmode = %q\n\n", string(config.ApplicationProductionMode))

	writeMaterials := func(sectionPrefix string, cacheSeconds int, bindings []struct {
		id  string
		doc string
	}) {
		alias, sock, uid, gid := findMatSock(deploymentName)
		if alias == "" {
			return
		}
		fmt.Fprintf(&buf, "[%s.materials.provider]\n", sectionPrefix)
		fmt.Fprintf(&buf, "type = %q\n", config.UnixWorkloadMaterialProviderV2)
		fmt.Fprintf(&buf, "alias = %q\n", alias)
		fmt.Fprintf(&buf, "socket_path = %q\n", sock)
		fmt.Fprintf(&buf, "expected_uid = %d\n", uid)
		fmt.Fprintf(&buf, "expected_gid = %d\n", gid)
		fmt.Fprintf(&buf, "directory_gid = %d\n", principal.GID)
		fmt.Fprintf(&buf, "operation_timeout_seconds = 15\n")
		fmt.Fprintf(&buf, "cache_seconds = %d\n\n", cacheSeconds)
		for _, b := range bindings {
			fmt.Fprintf(&buf, "[[%s.materials.bindings]]\n", sectionPrefix)
			fmt.Fprintf(&buf, "id = %q\n", b.id)
			fmt.Fprintf(&buf, "provider = %q\n", alias)
			fmt.Fprintf(&buf, "document = %q\n\n", b.doc)
		}
	}

	marshalBinding := func(role secretref.Role, purpose secretref.Purpose, suffix string) (string, error) {
		var b secretref.Binding
		if matAccess != nil {
			for _, cand := range matAccess.Bindings {
				if cand.Purpose == purpose {
					b = cand
					break
				}
			}
		}
		if b.Schema == "" {
			b = secretref.Binding{
				Schema:    secretref.BindingSchema,
				Kind:      secretref.KindSecret,
				Reference: secretref.Reference("secret://phase6/kv/" + deploymentName + "/" + suffix),
				Version:   "v1",
				Purpose:   purpose,
				TenantID:  secretref.SystemTenant,
				Role:      role,
			}
		}
		raw, err := json.Marshal(b)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}

	switch deploymentName {
	case "product-migration-job":
		pgSock, pgUID, pgGID := findPG(deploymentName)
		doc, err := marshalBinding(secretref.RoleProduct, secretref.PurposePostgresMigrationDSN, "postgres_migration_dsn")
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "[product_migration]\nschema_version = %q\nenabled = true\n\n", config.ProductMigrationSchemaV2)
		fmt.Fprintf(&buf, "[product_migration.postgres]\n")
		fmt.Fprintf(&buf, "dsn_binding_id = \"product-migration-dsn\"\n")
		fmt.Fprintf(&buf, "role = \"product_migrator\"\n")
		fmt.Fprintf(&buf, "security_profile_path = %q\n", profilePath)
		fmt.Fprintf(&buf, "security_profile_digest = %q\n", profile.ProfileDigest)
		fmt.Fprintf(&buf, "client_agent_socket = %q\n", pgSock)
		fmt.Fprintf(&buf, "client_agent_uid = %d\n", pgUID)
		fmt.Fprintf(&buf, "client_agent_gid = %d\n", pgGID)
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\n", pgPeerRolePath)
		fmt.Fprintf(&buf, "peer_crl_role_digest = %q\n", pgRoleDigest)
		fmt.Fprintf(&buf, "peer_crl_source_mapping_digest = %q\n", sourcesDigest)
		fmt.Fprintf(&buf, "startup_timeout_seconds = 30\nmax_connections = 1\n\n")
		writeMaterials("product_migration", 0, []struct{ id, doc string }{{"product-migration-dsn", doc}})

	case "provider-migration-job", "provider-browser-migration-job", "provider-desktop-migration-job":
		pgSock, pgUID, pgGID := findPG(deploymentName)
		sqlRole := map[string]string{
			"provider-migration-job":         "provider_migrator",
			"provider-browser-migration-job": "browser_provider_migrator",
			"provider-desktop-migration-job": "desktop_provider_migrator",
		}[deploymentName]
		doc, err := marshalBinding(secretref.RoleProvider, secretref.PurposePostgresMigrationDSN, "postgres_migration_dsn")
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "[provider_migration]\nschema_version = %q\nenabled = true\n\n", config.ProviderMigrationSchemaV2)
		fmt.Fprintf(&buf, "[provider_migration.postgres]\n")
		fmt.Fprintf(&buf, "job = %q\n", deploymentName)
		fmt.Fprintf(&buf, "dsn_binding_id = \"provider-migration-dsn\"\n")
		fmt.Fprintf(&buf, "role = %q\n", sqlRole)
		fmt.Fprintf(&buf, "security_profile_path = %q\n", profilePath)
		fmt.Fprintf(&buf, "security_profile_digest = %q\n", profile.ProfileDigest)
		fmt.Fprintf(&buf, "client_agent_socket = %q\n", pgSock)
		fmt.Fprintf(&buf, "client_agent_uid = %d\n", pgUID)
		fmt.Fprintf(&buf, "client_agent_gid = %d\n", pgGID)
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\n", pgPeerRolePath)
		fmt.Fprintf(&buf, "peer_crl_role_digest = %q\n", pgRoleDigest)
		fmt.Fprintf(&buf, "peer_crl_source_mapping_digest = %q\n", sourcesDigest)
		fmt.Fprintf(&buf, "startup_timeout_seconds = 30\nmax_connections = 1\n\n")
		writeMaterials("provider_migration", 0, []struct{ id, doc string }{{"provider-migration-dsn", doc}})

	case "product-runtime":
		tlsSock, tlsUID, tlsGID := findTLS(deploymentName)
		pgSock, pgUID, pgGID := findPG(deploymentName)
		dsnDoc, err := marshalBinding(secretref.RoleProduct, secretref.PurposePostgresRuntimeDSN, "postgres_runtime_dsn")
		if err != nil {
			return nil, err
		}
		idDoc, err := marshalBinding(secretref.RoleProduct, secretref.PurposeIdentityKeyRing, "identity_key_ring")
		if err != nil {
			return nil, err
		}
		apiHost, apiPort := "172.31.16.2", 8444
		for _, ib := range profile.IngressBindings {
			if ib.Target == "product-runtime" && ib.UpstreamAddress != "" {
				if h, pStr, err := net.SplitHostPort(ib.UpstreamAddress); err == nil {
					if pNum, cErr := strconv.Atoi(pStr); cErr == nil && h != "" && pNum > 0 {
						apiHost, apiPort = h, pNum
					}
				}
				break
			}
		}
		guestCtrlHost, guestCtrlPort := "127.0.0.1", 8449
		for _, edge := range profile.TrustEdges {
			if edge.ID == "guest-product" && edge.TargetAddress != "" {
				if h, pStr, err := net.SplitHostPort(edge.TargetAddress); err == nil {
					if pNum, cErr := strconv.Atoi(pStr); cErr == nil && h != "" && pNum > 0 {
						guestCtrlHost, guestCtrlPort = h, pNum
					}
				}
				break
			}
		}
		fmt.Fprintf(&buf, "[product_process]\nschema_version = %q\nenabled = true\ndeployment_level = %q\nguest_control_max_connections = 64\n\n",
			config.ProductProductionSchemaV3, string(config.ProductProductionLevel))
		fmt.Fprintf(&buf, "[product_process.api]\nhost = %q\nport = %d\n\n", apiHost, apiPort)
		fmt.Fprintf(&buf, "[product_process.guest_control]\nhost = %q\nport = %d\n\n", guestCtrlHost, guestCtrlPort)
		fmt.Fprintf(&buf, "[product_process.tls]\n")
		fmt.Fprintf(&buf, "security_profile_path = %q\n", profilePath)
		fmt.Fprintf(&buf, "security_profile_digest = %q\n", profile.ProfileDigest)
		fmt.Fprintf(&buf, "agent_socket = %q\n", tlsSock)
		fmt.Fprintf(&buf, "agent_uid = %d\nagent_gid = %d\n", tlsUID, tlsGID)
		fmt.Fprintf(&buf, "operation_timeout_millis = 3000\n")
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\n", peerRolePath)
		fmt.Fprintf(&buf, "peer_crl_role_digest = %q\n", roleDigest)
		fmt.Fprintf(&buf, "peer_crl_source_mapping_digest = %q\n\n", sourcesDigest)
		fmt.Fprintf(&buf, "[product_process.postgres]\n")
		fmt.Fprintf(&buf, "runtime_dsn_binding_id = \"product-runtime-dsn\"\nruntime_role = \"product_runtime\"\n")
		fmt.Fprintf(&buf, "client_agent_socket = %q\nclient_agent_uid = %d\nclient_agent_gid = %d\n", pgSock, pgUID, pgGID)
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\npeer_crl_role_digest = %q\npeer_crl_source_mapping_digest = %q\n", pgPeerRolePath, pgRoleDigest, sourcesDigest)
		fmt.Fprintf(&buf, "startup_timeout_seconds = 12\noperation_timeout_seconds = 5\nmax_connections = 8\nmin_connections = 1\n\n")
		fmt.Fprintf(&buf, "[product_process.identity]\n")
		fmt.Fprintf(&buf, "issuer = \"https://identity.product.sandbox-runtime.test\"\n")
		fmt.Fprintf(&buf, "audience = \"urn:shell-echo:sandbox-runtime:product-api:production\"\n")
		fmt.Fprintf(&buf, "key_ring_binding_id = \"product-identity-key-ring\"\n")
		fmt.Fprintf(&buf, "clock_skew_seconds = 20\nmax_token_lifetime_seconds = 600\n\n")
		writeMaterials("product_process", 30, []struct{ id, doc string }{
			{"product-runtime-dsn", dsnDoc},
			{"product-identity-key-ring", idDoc},
		})

	case "gateway-runtime", "guest-runtime", "browser-runtime-role", "desktop-runtime-role":
		sectionMap := map[string]struct {
			section string
			role    config.DataPlaneRole
			matRole secretref.Role
			port    int
		}{
			"gateway-runtime":      {"gateway_process", config.DataPlaneGateway, secretref.RoleGateway, 8445},
			"guest-runtime":        {"guest_process", config.DataPlaneGuest, secretref.RoleGuest, 0},
			"browser-runtime-role": {"browser_process", config.DataPlaneBrowser, secretref.RoleBrowser, 8446},
			"desktop-runtime-role": {"desktop_process", config.DataPlaneDesktop, secretref.RoleDesktop, 8447},
		}
		meta := sectionMap[deploymentName]
		tlsSock, tlsUID, tlsGID := findTLS(deploymentName)
		fmt.Fprintf(&buf, "[%s]\nschema_version = %q\nenabled = true\ndeployment_level = %q\n",
			meta.section, config.DataPlaneProductionSchemaV3, string(config.ProviderProductionLevel))
		if deploymentName == "guest-runtime" {
			origin := "wss://product-runtime.sandbox-runtime.test:8449/guest"
			for _, edge := range profile.TrustEdges {
				if edge.ID == "guest-product" && edge.TargetAddress != "" {
					origin = "wss://" + edge.TargetAddress + edge.RoutePath
					break
				}
			}
			fmt.Fprintf(&buf, "outbound_url = %q\n", origin)
		}
		fmt.Fprintf(&buf, "\n")
		if meta.port > 0 {
			if deploymentName == "gateway-runtime" {
				gwHost, gwPort := "0.0.0.0", meta.port
				for _, ib := range profile.IngressBindings {
					if ib.Target == "gateway-runtime" && ib.UpstreamAddress != "" {
						if h, pStr, err := net.SplitHostPort(ib.UpstreamAddress); err == nil {
							if pNum, cErr := strconv.Atoi(pStr); cErr == nil && h != "" && pNum > 0 {
								gwHost, gwPort = h, pNum
							}
						}
						break
					}
				}
				fmt.Fprintf(&buf, "[%s.public]\nhost = %q\nport = %d\n\n", meta.section, gwHost, gwPort)
			} else {
				privHost, privPort := "0.0.0.0", meta.port
				for _, edge := range profile.TrustEdges {
					if edge.To == deploymentName && edge.TargetAddress != "" {
						if h, pStr, err := net.SplitHostPort(edge.TargetAddress); err == nil {
							if pNum, cErr := strconv.Atoi(pStr); cErr == nil && h != "" && pNum > 0 {
								privHost, privPort = h, pNum
							}
						}
						break
					}
				}
				fmt.Fprintf(&buf, "[%s.public]\nhost = %q\nport = %d\n\n", meta.section, privHost, privPort)
				fmt.Fprintf(&buf, "[%s.private]\nhost = %q\nport = %d\n\n", meta.section, privHost, privPort)
			}
		}
		recRef := "kms://recording/phase6/" + string(meta.role)
		if deploymentName == "guest-runtime" {
			recRef = config.GuestV3NoRecordingReference
		}
		fmt.Fprintf(&buf, "[%s.authority]\n", meta.section)
		fmt.Fprintf(&buf, "credential_file = %q\n", securityprofile.Slice6PrivateConfigDirectory+"/"+securityprofile.Slice6CredentialAuthorityFile)
		fmt.Fprintf(&buf, "dependency_file = %q\n", securityprofile.Slice6PrivateConfigDirectory+"/"+securityprofile.Slice6DependencyAuthorityFile)
		fmt.Fprintf(&buf, "policy_file = %q\n", securityprofile.Slice6PrivateConfigDirectory+"/"+securityprofile.Slice6PolicyAuthorityFile)
		fmt.Fprintf(&buf, "recording_key_reference = %q\n\n", recRef)
		fmt.Fprintf(&buf, "[%s.tls]\n", meta.section)
		fmt.Fprintf(&buf, "security_profile_path = %q\n", profilePath)
		fmt.Fprintf(&buf, "security_profile_digest = %q\n", profile.ProfileDigest)
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\n", peerRolePath)
		fmt.Fprintf(&buf, "peer_crl_role_digest = %q\n", roleDigest)
		fmt.Fprintf(&buf, "peer_crl_source_mapping_digest = %q\n", sourcesDigest)
		fmt.Fprintf(&buf, "agent_socket = %q\nagent_uid = %d\nagent_gid = %d\noperation_timeout_millis = 3000\n\n",
			tlsSock, tlsUID, tlsGID)
		if deploymentName == "gateway-runtime" {
			dsnDoc, err := marshalBinding(secretref.RoleGateway, secretref.PurposePostgresRuntimeDSN, "postgres_runtime_dsn")
			if err != nil {
				return nil, err
			}
			grantDoc, err := marshalBinding(secretref.RoleGateway, secretref.PurposeGatewayGrantKey, "gateway_grant_key")
			if err != nil {
				return nil, err
			}
			writeMaterials(meta.section, 30, []struct{ id, doc string }{
				{"gateway-dsn", dsnDoc},
				{"gateway-grant", grantDoc},
			})
		} else if deploymentName == "guest-runtime" {
			credDoc, err := marshalBinding(secretref.RoleGuest, secretref.PurposeGuestSigningKey, "guest_signing_key")
			if err != nil {
				return nil, err
			}
			writeMaterials(meta.section, 30, []struct{ id, doc string }{
				{"guest-signing-key", credDoc},
			})
		}

	case "provider-runtime", "provider-browser-runtime", "provider-desktop-runtime":
		tlsSock, tlsUID, tlsGID := findTLS(deploymentName)
		pgSock, pgUID, pgGID := findPG(deploymentName)
		dsnDoc, err := marshalBinding(secretref.RoleProvider, secretref.PurposePostgresRuntimeDSN, "postgres_runtime_dsn")
		if err != nil {
			return nil, err
		}
		admDoc, err := marshalBinding(secretref.RoleProvider, secretref.PurposeAdmissionVerification, "admission_verification_key")
		if err != nil {
			return nil, err
		}
		profileName := map[string]config.ProviderProcessProfile{
			"provider-runtime":         config.ProviderProcessCodingShellProfile,
			"provider-browser-runtime": config.ProviderProcessBrowserProfile,
			"provider-desktop-runtime": config.ProviderProcessDesktopProfile,
		}[deploymentName]
		runtimeRole := map[string]string{
			"provider-runtime":         "provider_runtime",
			"provider-browser-runtime": "browser_provider_runtime",
			"provider-desktop-runtime": "desktop_provider_runtime",
		}[deploymentName]
		privClientDep := map[string]string{
			"provider-runtime":         "gateway-runtime",
			"provider-browser-runtime": "browser-action-ingress-runtime",
			"provider-desktop-runtime": "gateway-runtime",
		}[deploymentName]
		privClientURI := "spiffe://sandbox-runtime.test/" + privClientDep
		if c, ok := principalBy[privClientDep]; ok && c.TLS != nil && c.TLS.URI != "" {
			privClientURI = c.TLS.URI
		}
		prodClientURI := "spiffe://sandbox-runtime.test/product-runtime"
		if prod, ok := principalBy["product-runtime"]; ok && prod.TLS != nil && prod.TLS.URI != "" {
			prodClientURI = prod.TLS.URI
		}
		transportHost := "0.0.0.0"
		transportPort := 8443
		if edge, _, _, _, _, bErr := profile.ProductProviderInstanceBoundary(deploymentName); bErr == nil && edge.TargetAddress != "" {
			if h, pStr, splitErr := net.SplitHostPort(edge.TargetAddress); splitErr == nil {
				if pNum, convErr := strconv.Atoi(pStr); convErr == nil && h != "" && pNum > 0 {
					transportHost = h
					transportPort = pNum
				}
			}
		}
		privRoute := map[string]string{
			"provider-runtime":         config.ProviderPrivateRouteTerminal,
			"provider-browser-runtime": config.ProviderPrivateRouteBrowser,
			"provider-desktop-runtime": config.ProviderPrivateRouteDesktop,
		}[deploymentName]
		depLevel := config.ProviderProductionLevel
		if deploymentName == "provider-desktop-runtime" {
			depLevel = config.ProviderLocalCandidateLevel
		}
		fmt.Fprintf(&buf, "[provider_process]\nschema_version = %q\nenabled = true\ndeployment_level = %q\nprofile = %q\n\n",
			config.ProviderProductionSchemaV3, string(depLevel), string(profileName))
		fmt.Fprintf(&buf, "[provider_process.probe]\nhost = \"127.0.0.1\"\nport = 8084\n\n")
		fmt.Fprintf(&buf, "[provider_process.reconciliation]\ninterval_seconds = 30\ntimeout_seconds = 10\n\n")
		fmt.Fprintf(&buf, "[provider_process.capability]\nprovider_revision_id = %q\n\n", profile.Revision)
		fmt.Fprintf(&buf, "[provider_process.capability.limits]\nmax_cpu_millis = 1000\nmax_memory_bytes = 1073741824\nmax_ephemeral_storage_bytes = 1073741824\nmax_lease_seconds = 3600\nmax_exec_seconds = 300\n\n")
		fmt.Fprintf(&buf, "[[provider_process.capability.snapshot_restore_profiles]]\nprofile_id = \"snapshot-v1\"\nlevel = \"workspace\"\nsuite_id = \"sandbox-provider\"\nsuite_version = \"1.0.0\"\nsuite_digest = %q\n\n", sha256HexPrefixed([]byte("snapshot-suite")))
		fmt.Fprintf(&buf, "[provider_process.transport]\nenabled = true\n")
		fmt.Fprintf(&buf, "allowed_client_uri_identities = [%q]\n", prodClientURI)
		fmt.Fprintf(&buf, "security_profile_path = %q\nsecurity_profile_digest = %q\n", profilePath, profile.ProfileDigest)
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\npeer_crl_role_digest = %q\npeer_crl_source_mapping_digest = %q\n", peerRolePath, roleDigest, sourcesDigest)
		fmt.Fprintf(&buf, "agent_socket = %q\nagent_uid = %d\nagent_gid = %d\noperation_timeout_millis = 3000\n\n", tlsSock, tlsUID, tlsGID)
		fmt.Fprintf(&buf, "[provider_process.transport.address]\nhost = %q\nport = %d\n\n", transportHost, transportPort)
		fmt.Fprintf(&buf, "[provider_process.transport.private]\n")
		fmt.Fprintf(&buf, "enabled = true\n")
		fmt.Fprintf(&buf, "allowed_client_uri_identities = [%q]\n", privClientURI)
		fmt.Fprintf(&buf, "route_policy = [%q]\n", privRoute)
		fmt.Fprintf(&buf, "read_header_timeout_millis = 5000\nread_timeout_millis = 30000\nwrite_timeout_millis = 30000\nidle_timeout_millis = 60000\nmax_header_bytes = 32768\nmax_body_bytes = 262144\n\n")
		privHost, privPort := "127.0.0.1", 8448
		for _, edge := range profile.TrustEdges {
			if edge.From == privClientDep && edge.To == deploymentName && edge.TargetAddress != "" {
				if h, pStr, splitErr := net.SplitHostPort(edge.TargetAddress); splitErr == nil {
					if pNum, convErr := strconv.Atoi(pStr); convErr == nil && h != "" && pNum > 0 {
						privHost, privPort = h, pNum
					}
				}
				break
			}
		}
		fmt.Fprintf(&buf, "[provider_process.transport.private.address]\nhost = %q\nport = %d\n\n", privHost, privPort)
		dsnBindingID := "provider-runtime-dsn"
		dbNamespace := ""
		dbController := ""
		for _, db := range profile.ProviderDatabases {
			if db.OwnerDeployment == deploymentName {
				if db.RuntimeRole != "" {
					runtimeRole = db.RuntimeRole
				}
				if db.RuntimeDSNBindingID != "" {
					dsnBindingID = db.RuntimeDSNBindingID
				}
				dbNamespace = db.Namespace
				dbController = db.ControllerID
				break
			}
		}
		fmt.Fprintf(&buf, "[provider_process.postgres]\n")
		fmt.Fprintf(&buf, "runtime_dsn_binding_id = %q\nruntime_role = %q\n", dsnBindingID, runtimeRole)
		fmt.Fprintf(&buf, "client_agent_socket = %q\nclient_agent_uid = %d\nclient_agent_gid = %d\n", pgSock, pgUID, pgGID)
		fmt.Fprintf(&buf, "peer_crl_role_file = %q\npeer_crl_role_digest = %q\npeer_crl_source_mapping_digest = %q\n", pgPeerRolePath, pgRoleDigest, sourcesDigest)
		fmt.Fprintf(&buf, "startup_timeout_seconds = 12\noperation_timeout_seconds = 5\nmax_connections = 8\nmin_connections = 1\n\n")
		fmt.Fprintf(&buf, "[provider_process.protected_admission]\nissuer = \"https://product-runtime.sandbox-runtime.test\"\nprovider_instance_audience = \"urn:shell-echo:sandbox-runtime:provider-instance:%s\"\n\n", deploymentName)
		fmt.Fprintf(&buf, "[[provider_process.protected_admission.trusted_verification_keys]]\n")
		fmt.Fprintf(&buf, "id = \"provider-admission-1\"\nalgorithm = \"EdDSA\"\npublic_key_binding_id = \"provider-admission-key\"\n\n")
		switch deploymentName {
		case "provider-runtime":
			controlAddr := "10.16.0.10:8444"
			for _, ep := range profile.DockerControl.Endpoints {
				if ep.Scope == "coding" {
					for _, edge := range profile.TrustEdges {
						if edge.ID == ep.EdgeID && edge.TargetAddress != "" {
							controlAddr = edge.TargetAddress
							break
						}
					}
					break
				}
			}
			scannerAddr := "10.16.0.11:8446"
			for _, edge := range profile.TrustEdges {
				if edge.ID == profile.ArtifactScanner.EdgeID && edge.TargetAddress != "" {
					scannerAddr = edge.TargetAddress
					break
				}
			}
			binding, bErr := buildSlice6V2CodingReceiptBinding(profile)
			if bErr != nil {
				return nil, bErr
			}
			bindingRaw, mErr := json.Marshal(binding)
			if mErr != nil {
				return nil, mErr
			}
			fmt.Fprintf(&buf, "[provider_process.coding.private_services]\n")
			fmt.Fprintf(&buf, "control_address = %q\n", controlAddr)
			fmt.Fprintf(&buf, "scanner_address = %q\n", scannerAddr)
			fmt.Fprintf(&buf, "receipt_binding_json = %q\n\n", string(bindingRaw))
		case "provider-browser-runtime":
			execTarget := "127.0.0.1:8443"
			for _, edge := range profile.TrustEdges {
				if edge.From == "provider-browser-runtime" && edge.To == "browser-runtime-role" && edge.TargetAddress != "" {
					execTarget = edge.TargetAddress
					break
				}
			}
			fmt.Fprintf(&buf, "[provider_process.browser]\n")
			fmt.Fprintf(&buf, "executor_url = %q\n", "wss://"+execTarget+"/executor")
			fmt.Fprintf(&buf, "mux_socket_path = %q\n", filepath.Join(securityprofile.BrowserMuxSocketDirectory, "browser-mux-"+runID+".sock"))
			fmt.Fprintf(&buf, "usage_retention_seconds = 3600\nshutdown_cleanup_seconds = 10\n\n")
			fmt.Fprintf(&buf, "[provider_process.browser.docker]\n")
			fmt.Fprintf(&buf, "image = %q\npull_policy = \"never\"\nmemory_bytes = 1073741824\nnano_cpus = 1000000000\npids_limit = 256\n", browserimage.LockedPublication().Image())
			fmt.Fprintf(&buf, "inputs_bytes = 16777216\ntmpfs_bytes = 268435456\nworkspace_bytes = 268435456\noutputs_bytes = 134217728\n")
			fmt.Fprintf(&buf, "operation_timeout_seconds = 90\nprovenance_timeout_seconds = 120\npull_timeout_seconds = 120\nstop_timeout_seconds = 10\n")
			fmt.Fprintf(&buf, "data_root = \"/var/lib/browser-runtime\"\nmanifest_path = \"/run/phase6/image-manifests/manifest.json\"\nseccomp_path = \"/run/phase6/image-manifests/chromium-seccomp.json\"\n")
			if dbNamespace == "" {
				dbNamespace = "browser-production"
			}
			if dbController == "" {
				dbController = "browser-provider-1"
			}
			fmt.Fprintf(&buf, "namespace = %q\ncontroller_id = %q\nnetwork_policy_reference = \"browser-egress-policy-1\"\n", dbNamespace, dbController)
			fmt.Fprintf(&buf, "max_sessions_per_sandbox = 1\nmax_sessions_per_controller = 1\n\n")
			fmt.Fprintf(&buf, "[provider_process.browser.provenance]\nexecutable_path = \"/usr/local/bin/gh\"\nexecutable_digest = %q\n\n", sha256HexPrefixed([]byte("gh-provenance")))
			fmt.Fprintf(&buf, "[provider_process.browser.restricted_network]\ngateway_image = %q\nuplink_network = \"browser-production-uplink\"\nnamespace = %q\ncontroller_id = %q\n", sha256HexPrefixed([]byte("browser-gw")), dbNamespace, dbController)
			fmt.Fprintf(&buf, "memory_bytes = 134217728\nnano_cpus = 500000000\npids_limit = 64\noperation_timeout_seconds = 90\nstop_timeout_seconds = 10\n\n")
			fmt.Fprintf(&buf, "[[provider_process.browser.restricted_network.policies]]\nreference = \"browser-egress-policy-1\"\nallowed_hosts = [\"packages.example.test\"]\n\n")
		case "provider-desktop-runtime":
			deskSandbox := principalBy["desktop-sandbox-runtime"]
			deskImg := deskSandbox.ImageDigest
			if priv != nil && priv.DesktopCandidateImageDigest != "" {
				deskImg = priv.DesktopCandidateImageDigest
			}
			if deskImg == "" {
				deskImg = sha256HexPrefixed([]byte("desktop-sandbox-runtime"))
			}
			execTarget := "127.0.0.1:8443"
			for _, edge := range profile.TrustEdges {
				if edge.From == "provider-desktop-runtime" && edge.To == "desktop-runtime-role" && edge.TargetAddress != "" {
					execTarget = edge.TargetAddress
					break
				}
			}
			fmt.Fprintf(&buf, "[provider_process.desktop]\n")
			fmt.Fprintf(&buf, "architecture = \"arm64\"\n")
			fmt.Fprintf(&buf, "executor_url = %q\n", "wss://"+execTarget+"/executor")
			fmt.Fprintf(&buf, "executor_identity = \"desktop-executor-backend\"\n")
			fmt.Fprintf(&buf, "executor_bridge_key_id = \"desktop-bridge-1\"\n")
			fmt.Fprintf(&buf, "broker_mux_socket_path = \"/run/desktop-broker/desktop-broker-%s.sock\"\n", runID)
			fmt.Fprintf(&buf, "local_candidate_manifest_file = \"/var/lib/desktop-candidate/candidate.json\"\n")
			fmt.Fprintf(&buf, "local_candidate_source_root = \"/var/lib/desktop-source\"\n")
			fmt.Fprintf(&buf, "executor_bridge_private_key_binding_id = \"desktop-executor-bridge-key\"\n")
			fmt.Fprintf(&buf, "usage_retention_seconds = 3600\nshutdown_cleanup_seconds = 10\n\n")
			fmt.Fprintf(&buf, "[provider_process.desktop.docker]\n")
			fmt.Fprintf(&buf, "image = %q\npull_policy = \"never\"\nmemory_bytes = 1073741824\nnano_cpus = 1000000000\npids_limit = 256\n", deskImg)
			fmt.Fprintf(&buf, "inputs_bytes = 16777216\ntmpfs_bytes = 268435456\nworkspace_bytes = 268435456\noutputs_bytes = 134217728\n")
			fmt.Fprintf(&buf, "operation_timeout_seconds = 90\nprovenance_timeout_seconds = 120\npull_timeout_seconds = 120\nstop_timeout_seconds = 10\n")
			fmt.Fprintf(&buf, "data_root = \"/var/lib/desktop-runtime\"\nlocal_candidate_image_manifest_path = \"/run/phase6/image-manifests/phase6-local-candidate-manifest.json\"\n")
			if dbNamespace == "" {
				dbNamespace = "desktop-production"
			}
			if dbController == "" {
				dbController = "desktop-provider-1"
			}
			fmt.Fprintf(&buf, "namespace = %q\ncontroller_id = %q\nnetwork_policy_reference = \"desktop-egress-policy-1\"\n", dbNamespace, dbController)
			fmt.Fprintf(&buf, "max_sessions_per_sandbox = 1\nmax_sessions_per_controller = 1\n\n")
			fmt.Fprintf(&buf, "[provider_process.desktop.restricted_network]\ngateway_image = %q\nuplink_network = \"desktop-production-uplink\"\nnamespace = %q\ncontroller_id = %q\n", sha256HexPrefixed([]byte("desktop-gw")), dbNamespace, dbController)
			fmt.Fprintf(&buf, "memory_bytes = 134217728\nnano_cpus = 500000000\npids_limit = 64\noperation_timeout_seconds = 90\nstop_timeout_seconds = 10\n\n")
			fmt.Fprintf(&buf, "[[provider_process.desktop.restricted_network.policies]]\nreference = \"desktop-egress-policy-1\"\nallowed_hosts = [\"packages.example.test\"]\n\n")
		}
		provBindings := []struct{ id, doc string }{
			{dsnBindingID, dsnDoc},
			{"provider-admission-key", admDoc},
		}
		if deploymentName == "provider-desktop-runtime" {
			bridgeDoc, err := marshalBinding(secretref.RoleProvider, secretref.PurposeExecutorBridgeKey, "executor_bridge_signing_key")
			if err != nil {
				return nil, err
			}
			provBindings = append(provBindings, struct{ id, doc string }{"desktop-executor-bridge-key", bridgeDoc})
		}
		writeMaterials("provider_process", 30, provBindings)
	}

	out := buf.Bytes()
	if strings.TrimSpace(string(out)) == "" {
		return nil, fmt.Errorf("empty TOML generated for %s", deploymentName)
	}
	return out, nil
}

func buildSlice6V2DataPlaneAuthorityFiles(
	profile securityprofile.ProfileV2,
	priv *slice6V2PrivateConfigArtifacts,
	deploymentName string,
	runID string,
) (map[string][]byte, error) {
	findPG := func(dep string) (sock string, uid, gid uint32) {
		for _, pg := range profile.PostgresClientAgents {
			if pg.SubjectDeployment == dep {
				return pg.SocketPath, pg.AgentUID, pg.AgentGID
			}
		}
		return "", 0, 0
	}
	findEdgeTarget := func(from, to string) string {
		for _, e := range profile.TrustEdges {
			if e.From == from && e.To == to && e.TargetAddress != "" {
				return e.TargetAddress
			}
		}
		return ""
	}
	var credObj, depObj, polObj any
	switch deploymentName {
	case "guest-runtime":
		credObj = roleprocess.GuestCredentialAuthority{
			Version:             3,
			Role:                string(config.DataPlaneGuest),
			GuestID:             "guest-" + runID[:12],
			BindingGeneration:   1,
			PrivateKeyBindingID: "guest-signing-key",
		}
		depObj = roleprocess.GuestDependencyAuthority{
			Version:         3,
			Role:            string(config.DataPlaneGuest),
			WorkspaceRoot:   securityprofile.Slice6GuestWorkspaceRoot,
			StateRoot:       securityprofile.Slice6GuestStateRoot,
			StorageIdentity: runID,
			Mounts: []guestdevelopment.Mount{
				{Path: securityprofile.Slice6GuestInputsRoot, Mode: "ro"},
				{Path: securityprofile.Slice6GuestWorkspaceRoot, Mode: "rw"},
				{Path: securityprofile.Slice6GuestOutputsRoot, Mode: "rw"},
				{Path: securityprofile.Slice6GuestTempRoot, Mode: "rw"},
			},
			Toolchains: []guestdevelopment.Toolchain{{
				ID:         "posix-shell",
				Version:    "1.37.0",
				Executable: "/bin/sh",
				Digest: func() string {
					if priv != nil && priv.GuestShellDigest != "" {
						return priv.GuestShellDigest
					}
					return sha256HexPrefixed([]byte("posix-shell"))
				}(),
			}},
		}
		polObj = roleprocess.GuestPolicyAuthority{
			Version:                3,
			Role:                   string(config.DataPlaneGuest),
			ReconnectBackoffMillis: 250,
		}
	case "gateway-runtime":
		pgSock, pgUID, pgGID := findPG(deploymentName)
		provTarget := findEdgeTarget(deploymentName, "provider-runtime")
		if provTarget == "" {
			provTarget = "172.31.10.2:8443"
		}
		credObj = roleprocess.GatewayCredentialAuthority{
			Version:                            4,
			Role:                               string(config.DataPlaneGateway),
			GrantKeyID:                         "gateway-grant-v1",
			ProviderOrigin:                     "wss://" + provTarget + "/private/terminal",
			ProductRuntimeDSNBindingID:         "gateway-dsn",
			PostgresRuntimeRole:                "product_gateway",
			PostgresMaxConnections:             4,
			PostgresClientAgentSocket:          pgSock,
			PostgresClientAgentUID:             pgUID,
			PostgresClientAgentGID:             pgGID,
			PostgresPeerCRLRoleFile:            securityprofile.Slice6PrivateConfigDirectory + "/" + securityprofile.Slice6PostgresPeerCRLRoleFile,
			PostgresPeerCRLRoleDigest:          priv.PostgresRoleDigests[deploymentName],
			PostgresPeerCRLSourceMappingDigest: priv.SourcesDigest,
			GrantKeyBindingID:                  "gateway-grant",
		}
		depObj = roleprocess.GatewayDependencyAuthority{
			Version:                  2,
			Role:                     string(config.DataPlaneGateway),
			OperationTimeoutMillis:   5000,
			MaxConnections:           64,
			MaxConnectionsPerSession: 8,
			OriginPatterns:           []string{"https://*.sandbox-runtime.test"},
		}
		polObj = roleprocess.GatewayPolicyAuthority{
			Version:                 2,
			Role:                    string(config.DataPlaneGateway),
			Terminal:                "enabled",
			BrowserAutomation:       "authority_unavailable",
			BrowserLive:             "authority_unavailable",
			DesktopLive:             "authority_unavailable",
			DeferredAuthorityReason: "phase6-slice5-6-authority-required",
		}
	case "browser-runtime-role":
		provURI := "spiffe://sandbox-runtime.test/role/provider_browser_runtime"
		for _, p := range profile.Principals {
			if p.Name == "provider-browser-runtime" && p.TLS != nil && p.TLS.URI != "" {
				provURI = p.TLS.URI
				break
			}
		}
		backendTarget := findEdgeTarget(deploymentName, "browser-executor-backend")
		if backendTarget == "" {
			backendTarget = "172.31.30.2:8443"
		}
		credObj = roleprocess.ExecutorCredentialAuthority{
			Version:        2,
			Role:           string(config.DataPlaneBrowser),
			ExecutorID:     "browser-exec-" + runID[:12],
			ProviderOrigin: provURI,
		}
		depObj = roleprocess.ExecutorDependencyAuthority{
			Version:    2,
			Role:       string(config.DataPlaneBrowser),
			BackendURL: "wss://" + backendTarget + "/executor",
		}
		polObj = roleprocess.ExecutorPolicyAuthority{
			Version:                2,
			Role:                   string(config.DataPlaneBrowser),
			OperationTimeoutMillis: 5000,
			MaxSessions:            16,
		}
	case "desktop-runtime-role":
		provURI := "spiffe://sandbox-runtime.test/role/provider_desktop_runtime"
		for _, p := range profile.Principals {
			if p.Name == "provider-desktop-runtime" && p.TLS != nil && p.TLS.URI != "" {
				provURI = p.TLS.URI
				break
			}
		}
		backendTarget := findEdgeTarget(deploymentName, "desktop-executor-backend")
		if backendTarget == "" {
			backendTarget = "172.31.31.2:8443"
		}
		credObj = roleprocess.ExecutorCredentialAuthority{
			Version:        2,
			Role:           string(config.DataPlaneDesktop),
			ExecutorID:     "desktop-exec-" + runID[:12],
			ProviderOrigin: provURI,
		}
		depObj = roleprocess.ExecutorDependencyAuthority{
			Version:    2,
			Role:       string(config.DataPlaneDesktop),
			BackendURL: "wss://" + backendTarget + "/executor",
		}
		polObj = roleprocess.ExecutorPolicyAuthority{
			Version:                2,
			Role:                   string(config.DataPlaneDesktop),
			OperationTimeoutMillis: 5000,
			MaxSessions:            16,
		}
	default:
		return nil, nil
	}
	credBytes, err := json.Marshal(credObj)
	if err != nil {
		return nil, err
	}
	depBytes, err := json.Marshal(depObj)
	if err != nil {
		return nil, err
	}
	polBytes, err := json.Marshal(polObj)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		securityprofile.Slice6CredentialAuthorityFile: credBytes,
		securityprofile.Slice6DependencyAuthorityFile: depBytes,
		securityprofile.Slice6PolicyAuthorityFile:     polBytes,
	}, nil
}

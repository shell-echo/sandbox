package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6egress"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/phase6tls"
	"github.com/shell-echo/sandbox-runtime/internal/rolematerials"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
	browserimage "github.com/shell-echo/sandbox-runtime/profiles/browser/image"
	desktopimage "github.com/shell-echo/sandbox-runtime/profiles/desktop/image"
	providerpostgres "github.com/shell-echo/sandbox-runtime/provider/adapter/postgres"
	browsergateway "github.com/shell-echo/sandbox-runtime/provider/browser/gateway"
)

func loadProviderSecurityProfileV2(cfg *config.ProviderProcessConfig) (phase6security.ProfileV2, error) {
	deployment, _ := providerContractSelection(cfg.Profile)
	profile, err := phase6security.VerifySlice6ProfileV2ForDeployment(cfg.Transport.SecurityProfilePath, deployment)
	if err != nil || profile.ProfileDigest != cfg.Transport.SecurityProfileDigest {
		return phase6security.ProfileV2{}, errors.New("Provider security profile mismatch")
	}
	if phase6security.VerifySlice6PrivateConfigPathV2(profile, deployment,
		phase6security.Slice6PeerCRLRoleFile, cfg.Transport.PeerCRLRoleFile) != nil ||
		phase6security.VerifySlice6PrivateConfigPathV2(profile, deployment,
			phase6security.Slice6PostgresPeerCRLRoleFile, cfg.Postgres.PeerCRLRoleFile) != nil {
		return phase6security.ProfileV2{}, errors.New("Provider private peer role paths mismatch")
	}
	return profile, nil
}

func preflightProviderV3ServeV2(cfg *config.ProviderProcessConfig) (phase6security.ProfileV2, error) {
	if cfg == nil || cfg.Validate() != nil || cfg.SchemaVersion != config.ProviderProductionSchemaV3 {
		return phase6security.ProfileV2{}, errors.New("Provider v3 configuration is unavailable")
	}
	profile, err := loadProviderSecurityProfileV2(cfg)
	if err != nil {
		return phase6security.ProfileV2{}, err
	}
	deployment, _ := providerContractSelection(cfg.Profile)
	if _, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.Transport.PeerCRLRoleFile, deployment,
		phase6security.Slice6PeerCRLRoleFile, profile,
		cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest); err != nil {
		return phase6security.ProfileV2{}, errors.New("Provider v3 peer revocation authority is unavailable")
	}
	authority, err := providerV3DatabaseBindingV2(cfg, profile)
	if err != nil {
		return phase6security.ProfileV2{}, err
	}
	contract, _, _, _, _, err := profile.ProductProviderInstanceBoundary(authority.owner)
	if err != nil || contract.TargetAddress != cfg.Transport.Address.Addr() {
		return phase6security.ProfileV2{}, errors.New("Provider v3 Contract boundary does not match profile")
	}
	switch cfg.Profile {
	case config.ProviderProcessBrowserProfile:
		manifest, manifestErr := browserimage.Load(cfg.Browser.Docker.ManifestPath)
		if manifestErr != nil || manifest.ProfileID != browserimage.ProfileID ||
			browserimage.VerifySeccompProfile(cfg.Browser.Docker.SeccompPath, manifest.Security.SeccompProfile.Digest) != nil ||
			browserimage.LockedPublication().Validate() != nil ||
			cfg.Browser.Docker.Image != browserimage.LockedPublication().Image() {
			return phase6security.ProfileV2{}, errors.New("Provider Browser pinned image source is unavailable")
		}
		private := "wss://" + cfg.Transport.Private.Address.Addr() + browsergateway.PrivateV2Path
		if _, _, _, _, _, err := profile.BrowserActionIngressProviderBoundary(private); err != nil {
			return phase6security.ProfileV2{}, errors.New("Provider Browser private boundary does not match profile")
		}
		parsed, _ := url.Parse(cfg.Browser.ExecutorURL)
		if _, _, _, _, _, err := profile.PrivateRoleAttachBoundary("browser", parsed.Host); err != nil {
			return phase6security.ProfileV2{}, errors.New("Provider Browser attach boundary does not match profile")
		}
	case config.ProviderProcessDesktopProfile:
		manifest, manifestErr := desktopimage.Load(cfg.Desktop.Docker.CandidateManifestPath)
		if manifestErr != nil || manifest.ProfileID != desktopimage.ProfileID {
			return phase6security.ProfileV2{}, errors.New("Provider Desktop pinned image source is unavailable")
		}
		private := "wss://" + cfg.Transport.Private.Address.Addr() + "/desktop"
		if _, _, _, _, _, err := profile.GatewayProviderInstanceBoundary(authority.owner, private); err != nil {
			return phase6security.ProfileV2{}, errors.New("Provider Desktop private boundary does not match profile")
		}
		parsed, _ := url.Parse(cfg.Desktop.ExecutorURL)
		if _, _, _, _, _, err := profile.PrivateRoleAttachBoundary("desktop", parsed.Host); err != nil {
			return phase6security.ProfileV2{}, errors.New("Provider Desktop attach boundary does not match profile")
		}
		candidate, err := desktopcandidate.LoadCurrent(cfg.Desktop.LocalCandidateManifestFile)
		if err != nil || candidate.ImageDigest != cfg.Desktop.Docker.Image ||
			candidate.VerifySource(cfg.Desktop.LocalCandidateSourceRoot) != nil ||
			manifest.Source.Manifests[candidate.Platform].Digest != candidate.BaseImageDigest ||
			(candidate.Platform != "linux/"+cfg.Desktop.Architecture &&
				!(cfg.Desktop.Architecture == "arm64" && candidate.Platform == "linux/arm64/v8")) {
			return phase6security.ProfileV2{}, errors.New("Provider Desktop current local candidate is unavailable")
		}
		plan, err := profile.ProjectSandboxIdentityPlan(authority.template, authority.owner, authority.capacity)
		if err != nil {
			return phase6security.ProfileV2{}, errors.New("Provider Desktop candidate slot plan is unavailable")
		}
		var accounts desktopcandidate.AccountAllowlist
		if json.Unmarshal([]byte(candidate.WorkloadAccounts), &accounts) != nil || accounts.Validate() != nil {
			return phase6security.ProfileV2{}, errors.New("Provider Desktop candidate accounts are unavailable")
		}
		for _, slot := range plan.Slots {
			if !accounts.Supports(slot.WorkloadUID, slot.WorkloadGID) {
				return phase6security.ProfileV2{}, errors.New("Provider Desktop candidate does not cover the slot plan")
			}
		}
	default:
		return phase6security.ProfileV2{}, errors.New("Provider v3 sandbox profile is unavailable")
	}
	return profile, nil
}

func providerV3DatabaseBindingV2(cfg *config.ProviderProcessConfig, profile phase6security.ProfileV2) (providerV3DatabaseAuthority, error) {
	if cfg == nil || cfg.SchemaVersion != config.ProviderProductionSchemaV3 || profile.Validate() != nil {
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 database authority is unavailable")
	}
	var owner, template, namespace, controller string
	var capacity int
	switch cfg.Profile {
	case config.ProviderProcessBrowserProfile:
		owner, template = "provider-browser-runtime", "browser-sandbox-runtime"
		namespace, controller = cfg.Browser.Docker.Namespace, cfg.Browser.Docker.ControllerID
		capacity = cfg.Browser.Docker.MaxSessionsPerController
	case config.ProviderProcessDesktopProfile:
		owner, template = "provider-desktop-runtime", "desktop-sandbox-runtime"
		namespace, controller = cfg.Desktop.Docker.Namespace, cfg.Desktop.Docker.ControllerID
		capacity = cfg.Desktop.Docker.MaxSessionsPerController
	default:
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 database owner is unavailable")
	}
	if profile.AssertProviderDatabaseRuntime(owner, namespace, controller,
		cfg.Postgres.RuntimeRole, cfg.Postgres.RuntimeDSNBindingID) != nil {
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 database binding does not match profile")
	}
	clientBinding, _, clientAgent, _, _, err := profile.PostgresClientSignerForOwner(owner)
	if err != nil || clientBinding.SocketPath != cfg.Postgres.ClientAgentSocket ||
		clientAgent.UID != cfg.Postgres.ClientAgentUID || clientAgent.GID != cfg.Postgres.ClientAgentGID ||
		clientBinding.SocketPath == cfg.Transport.AgentSocket {
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL client signer does not match profile")
	}
	postgresAuthority, err := profile.ResolveSlice6FinalPostgresAuthority(owner)
	if err != nil || !postgresAuthority.BrokerOnly || postgresAuthority.SQLRole != cfg.Postgres.RuntimeRole ||
		postgresAuthority.Signer.SocketPath != cfg.Postgres.ClientAgentSocket {
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 final PostgreSQL boundary does not match profile")
	}
	postgresRole, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.Postgres.PeerCRLRoleFile,
		owner, phase6security.Slice6PostgresPeerCRLRoleFile, profile,
		cfg.Postgres.PeerCRLSourceMappingDigest, cfg.Postgres.PeerCRLRoleDigest)
	if err != nil || len(postgresRole.Edges) != 1 || postgresRole.Edges[0].EdgeID != postgresAuthority.PeerEdgeID ||
		postgresRole.Edges[0].Direction != "outbound" || postgresRole.Edges[0].PeerAnchorID != postgresAuthority.ServerAnchor.ID {
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL peer CRL role does not match profile")
	}
	if _, err := profile.ProjectSandboxIdentityPlan(template, owner, capacity); err != nil {
		return providerV3DatabaseAuthority{}, errors.New("Provider v3 identity capacity does not match profile")
	}
	p2 := profile
	return providerV3DatabaseAuthority{profileV2: &p2, owner: owner, template: template, capacity: capacity}, nil
}

func newProviderRuntimeMaterialRegistryV2(cfg *config.ProviderProcessConfig,
	profile phase6security.ProfileV2) (*secretref.Registry, error) {
	allowed := []secretref.Purpose{secretref.PurposePostgresRuntimeDSN, secretref.PurposeAdmissionVerification}
	owner := ""
	switch cfg.Profile {
	case config.ProviderProcessBrowserProfile:
		owner = "provider-browser-runtime"
	case config.ProviderProcessDesktopProfile:
		owner = "provider-desktop-runtime"
		allowed = append(allowed, secretref.PurposeExecutorBridgeKey)
	default:
		return nil, errors.New("unsupported Provider v3 material owner")
	}
	return rolematerials.NewSlice6ForDeploymentV2(cfg.Materials, owner, profile,
		secretref.RoleProvider, allowed, true, time.Now)
}

func openProviderV3PostgresV2(ctx context.Context, lifetime context.Context, cfg *config.ProviderProcessConfig,
	profile phase6security.ProfileV2, registry *secretref.Registry) (*pgxpool.Pool, func(), providerV3DatabaseAuthority, error) {
	if ctx == nil || lifetime == nil || registry == nil || ctx.Err() != nil || lifetime.Err() != nil {
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database startup is unavailable")
	}
	authority, err := providerV3DatabaseBindingV2(cfg, profile)
	if err != nil {
		return nil, nil, providerV3DatabaseAuthority{}, err
	}
	binding, service, edge, _, err := profile.ProviderDatabaseAuthority(authority.owner)
	if err != nil || len(service.DNSNames) != 1 {
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database target is unavailable")
	}
	postgresAuthority, err := profile.ResolveSlice6FinalPostgresAuthority(authority.owner)
	if err != nil || !postgresAuthority.BrokerOnly || postgresAuthority.Database != binding.DatabaseName ||
		postgresAuthority.SQLRole != binding.RuntimeRole || postgresAuthority.ServerHost != service.DNSNames[0] ||
		postgresAuthority.ServerPort != edge.Port {
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 final database target is unavailable")
	}
	role, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.Transport.PeerCRLRoleFile, authority.owner,
		phase6security.Slice6PeerCRLRoleFile, profile,
		cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
	if err != nil {
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 peer revocation authority is unavailable")
	}
	operationTimeout := time.Duration(cfg.Transport.OperationTimeoutMillis) * time.Millisecond
	broker, guard, err := phase6egress.NewBrokerClientV2(profile, phase6egress.BrokerClientAuthority{
		PolicyID: binding.EgressPolicyID, PeerCRLRole: role,
		AgentSocket: cfg.Transport.AgentSocket, AgentUID: cfg.Transport.AgentUID,
		AgentGID: cfg.Transport.AgentGID, OperationTimeout: operationTimeout},
		cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
	if err != nil {
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database broker is unavailable")
	}
	var postgresGuard *phase6tls.PeerCRLGuard
	var ownGuard *phase6egress.PostgresOwnGuard
	cleanupGuard := func() {
		if ownGuard != nil {
			ownGuard.Close()
		}
		if postgresGuard != nil {
			postgresGuard.Close()
		}
		guard.Close()
	}
	if err := guard.Bootstrap(ctx); err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database broker revocation evidence is unavailable")
	}
	agentBinding, agent, principal, err := profile.TLSAgentForSubject(authority.owner)
	if err != nil || agentBinding.SocketPath != cfg.Transport.AgentSocket || agent.UID != cfg.Transport.AgentUID ||
		agent.GID != cfg.Transport.AgentGID {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database signer binding is unavailable")
	}
	clientBinding, _, clientAgent, clientPrincipal, _, err := profile.PostgresClientSignerForOwner(authority.owner)
	if err != nil || clientBinding.SocketPath != cfg.Postgres.ClientAgentSocket ||
		clientAgent.UID != cfg.Postgres.ClientAgentUID || clientAgent.GID != cfg.Postgres.ClientAgentGID ||
		clientPrincipal.PrincipalDigest != principal.PrincipalDigest {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL client signer binding is unavailable")
	}
	signer, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: cfg.Postgres.ClientAgentSocket, ExpectedUID: cfg.Postgres.ClientAgentUID,
		ExpectedGID: cfg.Postgres.ClientAgentGID, RoleGID: clientPrincipal.GID,
		OperationTimeout: operationTimeout, Now: time.Now})
	if err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database signer is unavailable")
	}
	postgresRole, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.Postgres.PeerCRLRoleFile, authority.owner,
		phase6security.Slice6PostgresPeerCRLRoleFile, profile,
		cfg.Postgres.PeerCRLSourceMappingDigest, cfg.Postgres.PeerCRLRoleDigest)
	if err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL peer CRL role is unavailable")
	}
	postgresGuard, err = phase6tls.PostgresPeerGuardV2(profile, phase6tls.PostgresPeerAuthorityV2{
		PostgresPeerAuthority: phase6tls.PostgresPeerAuthority{
			Owner: authority.owner, PeerCRLRole: postgresRole,
			AgentSocket: cfg.Postgres.ClientAgentSocket, AgentUID: cfg.Postgres.ClientAgentUID,
			AgentGID: cfg.Postgres.ClientAgentGID, OperationTimeout: operationTimeout,
		},
		SourceMappingDigest: cfg.Postgres.PeerCRLSourceMappingDigest,
		RoleDigest:          cfg.Postgres.PeerCRLRoleDigest,
	})
	if err != nil || postgresGuard.Bootstrap(ctx) != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL peer revocation evidence is unavailable")
	}
	alias, err := phase6egress.NewProviderPostgresAliasV2(ctx, profile, authority.owner, broker, guard,
		signer.CertificateForHandshake)
	if err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database TLS identity is unavailable")
	}
	material, err := registry.Resolve(ctx, binding.RuntimeDSNBindingID,
		secretref.PurposePostgresRuntimeDSN, secretref.SystemTenant)
	if err != nil {
		material.Destroy()
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database material is unavailable")
	}
	poolConfig, parseErr := phase6egress.ParseBoundPostgresDSN(material.Bytes, phase6egress.BoundPostgresTarget{
		Host: service.DNSNames[0], Port: edge.Port, Database: binding.DatabaseName, User: binding.RuntimeRole})
	material.Destroy()
	if parseErr != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database material does not match profile")
	}
	poolConfig.MaxConns, poolConfig.MinConns = cfg.Postgres.MaxConnections, cfg.Postgres.MinConnections
	poolConfig.MaxConnLifetime, poolConfig.MaxConnIdleTime, poolConfig.HealthCheckPeriod =
		30*time.Minute, 5*time.Minute, 30*time.Second
	if err := alias.BindProviderPostgres(poolConfig); err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database tunnel is unavailable")
	}
	if err := phase6egress.BindPostgresPeerGuard(poolConfig, postgresAuthority, postgresGuard); err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL peer revocation tunnel is unavailable")
	}
	ownGuard, err = phase6egress.NewPostgresOwnGuardV2(profile, authority.owner, signer, operationTimeout, time.Now)
	if err != nil || ownGuard.Refresh(ctx) != nil ||
		phase6egress.BindPostgresOwnGuard(poolConfig, ownGuard) != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL client revocation guard is unavailable")
	}
	poolConfig.AfterConnect = func(connectContext context.Context, connection *pgx.Conn) error {
		return providerpostgres.VerifyBoundRuntimeConnection(connectContext, connection,
			binding.DatabaseName, binding.RuntimeRole)
	}
	innerBeforeAcquire := poolConfig.BeforeAcquire
	poolConfig.BeforeAcquire = func(acquireContext context.Context, connection *pgx.Conn) bool {
		return innerBeforeAcquire(acquireContext, connection) && guard.Ready()
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		cleanupGuard()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database pool is unavailable")
	}
	stopPolling, err := guard.StartPolling(lifetime)
	if err != nil {
		cleanupGuard()
		pool.Close()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 database revocation monitor is unavailable")
	}
	stopPostgresPolling, err := postgresGuard.StartPolling(lifetime)
	if err != nil {
		stopPolling()
		cleanupGuard()
		pool.Close()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL peer revocation monitor is unavailable")
	}
	stopOwnPolling, err := ownGuard.StartPolling(lifetime)
	if err != nil {
		stopPostgresPolling()
		stopPolling()
		cleanupGuard()
		pool.Close()
		return nil, nil, providerV3DatabaseAuthority{}, errors.New("Provider v3 PostgreSQL client revocation monitor is unavailable")
	}
	close := func() { stopOwnPolling(); stopPostgresPolling(); stopPolling(); cleanupGuard(); pool.Close() }
	return pool, close, authority, nil
}

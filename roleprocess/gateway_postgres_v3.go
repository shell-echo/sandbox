package roleprocess

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/phase6egress"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/phase6tls"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
	productpostgres "github.com/shell-echo/sandbox-runtime/product/adapter/postgres"
)

func isRoleProfileV2File(profilePath string) bool {
	raw, err := secretfile.Read(profilePath, 2<<20)
	if err != nil {
		return false
	}
	var header struct {
		Protocol string `json:"protocol"`
	}
	protoErr := json.Unmarshal(raw, &header)
	clear(raw)
	return protoErr == nil && header.Protocol == phase6security.ProtocolIDV2
}

func preflightGatewayV3Postgres(cfg *config.DataPlaneProcessConfig,
	credential GatewayCredentialAuthority) (phase6security.Profile, error) {
	if cfg == nil || cfg.SchemaVersion != config.DataPlaneProductionSchemaV3 ||
		cfg.Role != config.DataPlaneGateway || cfg.Validate() != nil {
		return phase6security.Profile{}, errors.New("Gateway v3 PostgreSQL configuration is unavailable")
	}
	profile, err := phase6security.VerifySlice6ProfileForDeployment(cfg.TLS.SecurityProfilePath, "gateway-runtime")
	if err != nil || profile.ProfileDigest != cfg.TLS.SecurityProfileDigest {
		return phase6security.Profile{}, errors.New("Gateway v3 security profile mismatch")
	}
	for _, input := range []struct{ filename, path string }{
		{phase6security.Slice6CredentialAuthorityFile, cfg.Authority.CredentialFile},
		{phase6security.Slice6DependencyAuthorityFile, cfg.Authority.DependencyFile},
		{phase6security.Slice6PolicyAuthorityFile, cfg.Authority.PolicyFile},
		{phase6security.Slice6PeerCRLRoleFile, cfg.TLS.PeerCRLRoleFile},
		{phase6security.Slice6PostgresPeerCRLRoleFile, credential.PostgresPeerCRLRoleFile},
	} {
		if phase6security.VerifySlice6PrivateConfigPath(profile, "gateway-runtime", input.filename, input.path) != nil {
			return phase6security.Profile{}, errors.New("Gateway v3 private config path mismatch")
		}
	}
	authority, err := profile.ResolveSlice6FinalPostgresAuthority("gateway-runtime")
	if err != nil || authority.BrokerOnly || authority.Dialer != "gateway-runtime" ||
		authority.SQLRole != credential.PostgresRuntimeRole ||
		authority.Signer.SocketPath != credential.PostgresClientAgentSocket ||
		authority.Signer.AgentUID != credential.PostgresClientAgentUID ||
		authority.Signer.AgentGID != credential.PostgresClientAgentGID {
		return phase6security.Profile{}, errors.New("Gateway v3 PostgreSQL target does not match profile")
	}
	if _, err := phase6security.VerifyPeerCRLRoleFile(cfg.TLS.PeerCRLRoleFile, profile,
		cfg.TLS.PeerCRLSourceMappingDigest, cfg.TLS.PeerCRLRoleDigest); err != nil {
		return phase6security.Profile{}, errors.New("Gateway v3 peer CRL role does not match profile")
	}
	role, err := phase6security.VerifyPeerCRLRoleFile(credential.PostgresPeerCRLRoleFile, profile,
		credential.PostgresPeerCRLSourceMappingDigest, credential.PostgresPeerCRLRoleDigest)
	if err != nil || len(role.Edges) != 1 || role.Edges[0].EdgeID != authority.PeerEdgeID ||
		role.Edges[0].Direction != "outbound" || role.Edges[0].PeerAnchorID != authority.ServerAnchor.ID {
		return phase6security.Profile{}, errors.New("Gateway v3 PostgreSQL peer CRL role does not match profile")
	}
	if _, _, _, _, _, err := profile.GatewayProviderInstanceBoundary("provider-runtime", credential.ProviderOrigin); err != nil {
		return phase6security.Profile{}, errors.New("Gateway v3 Provider dependency does not match profile")
	}
	return profile, nil
}

func openGatewayV3Postgres(ctx context.Context, cfg *config.DataPlaneProcessConfig,
	credential GatewayCredentialAuthority, profile phase6security.Profile,
	registry *secretref.Registry) (*pgxpool.Pool, func(), error) {
	if ctx == nil || ctx.Err() != nil || registry == nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL startup is unavailable")
	}
	authority, err := profile.ResolveSlice6FinalPostgresAuthority("gateway-runtime")
	if err != nil || authority.BrokerOnly || authority.SQLRole != credential.PostgresRuntimeRole {
		return nil, nil, errors.New("Gateway v3 PostgreSQL authority is unavailable")
	}
	_, _, _, subject, _, err := profile.PostgresClientSignerForOwner(authority.Owner)
	if err != nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL signer is unavailable")
	}
	operationTimeout := time.Duration(cfg.TLS.OperationTimeoutMillis) * time.Millisecond
	signer, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: credential.PostgresClientAgentSocket, ExpectedUID: credential.PostgresClientAgentUID,
		ExpectedGID: credential.PostgresClientAgentGID, RoleGID: subject.GID,
		OperationTimeout: operationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL signer is unavailable")
	}
	role, err := phase6security.VerifyPeerCRLRoleFile(credential.PostgresPeerCRLRoleFile, profile,
		credential.PostgresPeerCRLSourceMappingDigest, credential.PostgresPeerCRLRoleDigest)
	if err != nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL peer role is unavailable")
	}
	guard, err := phase6tls.PostgresPeerGuard(profile, phase6tls.PostgresPeerAuthority{
		Owner: authority.Owner, PeerCRLRole: role, AgentSocket: credential.PostgresClientAgentSocket,
		AgentUID: credential.PostgresClientAgentUID, AgentGID: credential.PostgresClientAgentGID,
		OperationTimeout: operationTimeout})
	if err != nil || guard.Bootstrap(ctx) != nil {
		if guard != nil {
			guard.Close()
		}
		return nil, nil, errors.New("Gateway v3 PostgreSQL peer revocation evidence is unavailable")
	}
	direct, err := phase6egress.NewDirectPostgres(ctx, profile, authority.Owner, signer.CertificateForHandshake)
	if err != nil {
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL TLS identity is unavailable")
	}
	material, err := registry.Resolve(ctx, credential.ProductRuntimeDSNBindingID,
		secretref.PurposePostgresRuntimeDSN, secretref.SystemTenant)
	if err != nil {
		material.Destroy()
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL material is unavailable")
	}
	poolConfig, parseErr := phase6egress.ParseBoundPostgresDSN(material.Bytes, phase6egress.BoundPostgresTarget{
		Host: authority.ServerHost, Port: authority.ServerPort, Database: authority.Database, User: authority.SQLRole})
	material.Destroy()
	if parseErr != nil {
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL material does not match profile")
	}
	poolConfig.MaxConns, poolConfig.MinConns = credential.PostgresMaxConnections, 0
	poolConfig.MaxConnLifetime, poolConfig.MaxConnIdleTime, poolConfig.HealthCheckPeriod =
		30*time.Minute, 5*time.Minute, 30*time.Second
	if err := direct.Bind(poolConfig, guard); err != nil {
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL direct connection is unavailable")
	}
	ownGuard, err := phase6egress.NewPostgresOwnGuard(profile, authority.Owner, signer, operationTimeout, time.Now)
	if err != nil || ownGuard.Refresh(ctx) != nil ||
		phase6egress.BindPostgresOwnGuard(poolConfig, ownGuard) != nil {
		if ownGuard != nil {
			ownGuard.Close()
		}
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL client revocation guard is unavailable")
	}
	poolConfig.AfterConnect = func(ctx context.Context, connection *pgx.Conn) error {
		return productpostgres.VerifyBoundGatewayConnection(ctx, connection, authority.Database, authority.SQLRole)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		ownGuard.Close()
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL pool is unavailable")
	}
	stopPolling, err := guard.StartPolling(ctx)
	if err != nil {
		ownGuard.Close()
		guard.Close()
		pool.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL revocation monitor is unavailable")
	}
	stopOwnPolling, err := ownGuard.StartPolling(ctx)
	if err != nil {
		stopPolling()
		ownGuard.Close()
		guard.Close()
		pool.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL client revocation monitor is unavailable")
	}
	return pool, func() { stopOwnPolling(); stopPolling(); ownGuard.Close(); guard.Close(); pool.Close() }, nil
}

func preflightGatewayV3PostgresV2(cfg *config.DataPlaneProcessConfig,
	credential GatewayCredentialAuthority) (phase6security.ProfileV2, error) {
	if cfg == nil || cfg.SchemaVersion != config.DataPlaneProductionSchemaV3 ||
		cfg.Role != config.DataPlaneGateway || cfg.Validate() != nil {
		return phase6security.ProfileV2{}, errors.New("Gateway v3 PostgreSQL configuration is unavailable")
	}
	profile, err := phase6security.VerifySlice6ProfileV2ForDeployment(cfg.TLS.SecurityProfilePath, "gateway-runtime")
	if err != nil || profile.ProfileDigest != cfg.TLS.SecurityProfileDigest {
		return phase6security.ProfileV2{}, errors.New("Gateway v3 security profile mismatch")
	}
	for _, input := range []struct{ filename, path string }{
		{phase6security.Slice6CredentialAuthorityFile, cfg.Authority.CredentialFile},
		{phase6security.Slice6DependencyAuthorityFile, cfg.Authority.DependencyFile},
		{phase6security.Slice6PolicyAuthorityFile, cfg.Authority.PolicyFile},
		{phase6security.Slice6PeerCRLRoleFile, cfg.TLS.PeerCRLRoleFile},
		{phase6security.Slice6PostgresPeerCRLRoleFile, credential.PostgresPeerCRLRoleFile},
	} {
		if phase6security.VerifySlice6PrivateConfigPathV2(profile, "gateway-runtime", input.filename, input.path) != nil {
			return phase6security.ProfileV2{}, errors.New("Gateway v3 private config path mismatch")
		}
	}
	authority, err := profile.ResolveSlice6FinalPostgresAuthority("gateway-runtime")
	if err != nil || authority.BrokerOnly || authority.Dialer != "gateway-runtime" ||
		authority.SQLRole != credential.PostgresRuntimeRole ||
		authority.Signer.SocketPath != credential.PostgresClientAgentSocket ||
		authority.Signer.AgentUID != credential.PostgresClientAgentUID ||
		authority.Signer.AgentGID != credential.PostgresClientAgentGID {
		return phase6security.ProfileV2{}, errors.New("Gateway v3 PostgreSQL target does not match profile")
	}
	if _, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.TLS.PeerCRLRoleFile, "gateway-runtime",
		phase6security.Slice6PeerCRLRoleFile, profile,
		cfg.TLS.PeerCRLSourceMappingDigest, cfg.TLS.PeerCRLRoleDigest); err != nil {
		return phase6security.ProfileV2{}, errors.New("Gateway v3 peer CRL role does not match profile")
	}
	role, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(credential.PostgresPeerCRLRoleFile, "gateway-runtime",
		phase6security.Slice6PostgresPeerCRLRoleFile, profile,
		credential.PostgresPeerCRLSourceMappingDigest, credential.PostgresPeerCRLRoleDigest)
	if err != nil || len(role.Edges) != 1 || role.Edges[0].EdgeID != authority.PeerEdgeID ||
		role.Edges[0].Direction != "outbound" || role.Edges[0].PeerAnchorID != authority.ServerAnchor.ID {
		return phase6security.ProfileV2{}, errors.New("Gateway v3 PostgreSQL peer CRL role does not match profile")
	}
	if _, _, _, _, _, err := profile.GatewayProviderInstanceBoundary("provider-runtime", credential.ProviderOrigin); err != nil {
		return phase6security.ProfileV2{}, errors.New("Gateway v3 Provider dependency does not match profile")
	}
	return profile, nil
}

func openGatewayV3PostgresV2(ctx context.Context, cfg *config.DataPlaneProcessConfig,
	credential GatewayCredentialAuthority, profile phase6security.ProfileV2,
	registry *secretref.Registry) (*pgxpool.Pool, func(), error) {
	if ctx == nil || ctx.Err() != nil || registry == nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL startup is unavailable")
	}
	authority, err := profile.ResolveSlice6FinalPostgresAuthority("gateway-runtime")
	if err != nil || authority.BrokerOnly || authority.SQLRole != credential.PostgresRuntimeRole {
		return nil, nil, errors.New("Gateway v3 PostgreSQL authority is unavailable")
	}
	_, _, _, subject, _, err := profile.PostgresClientSignerForOwner(authority.Owner)
	if err != nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL signer is unavailable")
	}
	operationTimeout := time.Duration(cfg.TLS.OperationTimeoutMillis) * time.Millisecond
	signer, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: credential.PostgresClientAgentSocket, ExpectedUID: credential.PostgresClientAgentUID,
		ExpectedGID: credential.PostgresClientAgentGID, RoleGID: subject.GID,
		OperationTimeout: operationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL signer is unavailable")
	}
	role, err := phase6security.VerifySlice6PeerCRLRoleForDeploymentV2(credential.PostgresPeerCRLRoleFile, "gateway-runtime",
		phase6security.Slice6PostgresPeerCRLRoleFile, profile,
		credential.PostgresPeerCRLSourceMappingDigest, credential.PostgresPeerCRLRoleDigest)
	if err != nil {
		return nil, nil, errors.New("Gateway v3 PostgreSQL peer role is unavailable")
	}
	guard, err := phase6tls.PostgresPeerGuardV2(profile, phase6tls.PostgresPeerAuthorityV2{
		PostgresPeerAuthority: phase6tls.PostgresPeerAuthority{
			Owner: authority.Owner, PeerCRLRole: role, AgentSocket: credential.PostgresClientAgentSocket,
			AgentUID: credential.PostgresClientAgentUID, AgentGID: credential.PostgresClientAgentGID,
			OperationTimeout: operationTimeout,
		},
		SourceMappingDigest: credential.PostgresPeerCRLSourceMappingDigest,
		RoleDigest:          credential.PostgresPeerCRLRoleDigest,
	})
	if err != nil || guard.Bootstrap(ctx) != nil {
		if guard != nil {
			guard.Close()
		}
		return nil, nil, errors.New("Gateway v3 PostgreSQL peer revocation evidence is unavailable")
	}
	direct, err := phase6egress.NewDirectPostgresV2(ctx, profile, authority.Owner, signer.CertificateForHandshake)
	if err != nil {
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL TLS identity is unavailable")
	}
	material, err := registry.Resolve(ctx, credential.ProductRuntimeDSNBindingID,
		secretref.PurposePostgresRuntimeDSN, secretref.SystemTenant)
	if err != nil {
		material.Destroy()
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL material is unavailable")
	}
	poolConfig, parseErr := phase6egress.ParseBoundPostgresDSN(material.Bytes, phase6egress.BoundPostgresTarget{
		Host: authority.ServerHost, Port: authority.ServerPort, Database: authority.Database, User: authority.SQLRole})
	material.Destroy()
	if parseErr != nil {
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL material does not match profile")
	}
	poolConfig.MaxConns, poolConfig.MinConns = credential.PostgresMaxConnections, 0
	poolConfig.MaxConnLifetime, poolConfig.MaxConnIdleTime, poolConfig.HealthCheckPeriod =
		30*time.Minute, 5*time.Minute, 30*time.Second
	if err := direct.Bind(poolConfig, guard); err != nil {
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL direct connection is unavailable")
	}
	ownGuard, err := phase6egress.NewPostgresOwnGuardV2(profile, authority.Owner, signer, operationTimeout, time.Now)
	if err != nil || ownGuard.Refresh(ctx) != nil ||
		phase6egress.BindPostgresOwnGuard(poolConfig, ownGuard) != nil {
		if ownGuard != nil {
			ownGuard.Close()
		}
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL client revocation guard is unavailable")
	}
	poolConfig.AfterConnect = func(ctx context.Context, connection *pgx.Conn) error {
		return productpostgres.VerifyBoundGatewayConnection(ctx, connection, authority.Database, authority.SQLRole)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		ownGuard.Close()
		guard.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL pool is unavailable")
	}
	stopPolling, err := guard.StartPolling(ctx)
	if err != nil {
		ownGuard.Close()
		guard.Close()
		pool.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL revocation monitor is unavailable")
	}
	stopOwnPolling, err := ownGuard.StartPolling(ctx)
	if err != nil {
		stopPolling()
		ownGuard.Close()
		guard.Close()
		pool.Close()
		return nil, nil, errors.New("Gateway v3 PostgreSQL client revocation monitor is unavailable")
	}
	return pool, func() { stopOwnPolling(); stopPolling(); ownGuard.Close(); guard.Close(); pool.Close() }, nil
}

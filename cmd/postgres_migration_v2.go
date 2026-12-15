package cmd

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/egress"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/rolematerials"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	productpostgres "github.com/shell-echo/sandbox-runtime/product/adapter/postgres"
	providerpostgres "github.com/shell-echo/sandbox-runtime/provider/adapter/postgres"
)

type migrationV2Authority struct {
	Owner, Role, ProfilePath, ProfileDigest, DSNBindingID          string
	ClientAgentSocket                                              string
	ClientAgentUID, ClientAgentGID                                 uint32
	PeerCRLRoleFile, PeerCRLRoleDigest, PeerCRLSourceMappingDigest string
	MaxConnections                                                 int32
}

func preflightMigrationV2(value migrationV2Authority) (securityprofile.Profile, securityprofile.Slice6PostgresAuthority, error) {
	profile, err := securityprofile.VerifySlice6ProfileForDeployment(value.ProfilePath, value.Owner)
	if err != nil || profile.ProfileDigest != value.ProfileDigest {
		return securityprofile.Profile{}, securityprofile.Slice6PostgresAuthority{}, errors.New("migration v2 security profile mismatch")
	}
	authority, err := profile.ResolveSlice6FinalPostgresAuthority(value.Owner)
	if err != nil || !authority.Migration || authority.BrokerOnly || authority.Dialer != value.Owner ||
		authority.SQLRole != value.Role || authority.Signer.SocketPath != value.ClientAgentSocket ||
		authority.Signer.AgentUID != value.ClientAgentUID || authority.Signer.AgentGID != value.ClientAgentGID {
		return securityprofile.Profile{}, securityprofile.Slice6PostgresAuthority{}, errors.New("migration v2 PostgreSQL target does not match profile")
	}
	role, err := securityprofile.VerifySlice6PeerCRLRoleForDeployment(value.PeerCRLRoleFile,
		value.Owner, securityprofile.Slice6PostgresPeerCRLRoleFile, profile,
		value.PeerCRLSourceMappingDigest, value.PeerCRLRoleDigest)
	if err != nil || len(role.Edges) != 1 || role.Edges[0].EdgeID != authority.PeerEdgeID ||
		role.Edges[0].Direction != "outbound" || role.Edges[0].PeerAnchorID != authority.ServerAnchor.ID {
		return securityprofile.Profile{}, securityprofile.Slice6PostgresAuthority{}, errors.New("migration v2 PostgreSQL peer CRL role does not match profile")
	}
	return profile, authority, nil
}

func preflightMigrationV2ProfileV2(value migrationV2Authority) (securityprofile.ProfileV2, securityprofile.Slice6PostgresAuthority, error) {
	profile, err := securityprofile.VerifySlice6ProfileV2ForDeployment(value.ProfilePath, value.Owner)
	if err != nil || profile.ProfileDigest != value.ProfileDigest {
		return securityprofile.ProfileV2{}, securityprofile.Slice6PostgresAuthority{}, errors.New("migration v2 security profile mismatch")
	}
	authority, err := profile.ResolveSlice6FinalPostgresAuthority(value.Owner)
	if err != nil || !authority.Migration || authority.BrokerOnly || authority.Dialer != value.Owner ||
		authority.SQLRole != value.Role || authority.Signer.SocketPath != value.ClientAgentSocket ||
		authority.Signer.AgentUID != value.ClientAgentUID || authority.Signer.AgentGID != value.ClientAgentGID {
		return securityprofile.ProfileV2{}, securityprofile.Slice6PostgresAuthority{}, errors.New("migration v2 PostgreSQL target does not match profile")
	}
	role, err := securityprofile.VerifySlice6PeerCRLRoleForDeploymentV2(value.PeerCRLRoleFile,
		value.Owner, securityprofile.Slice6PostgresPeerCRLRoleFile, profile,
		value.PeerCRLSourceMappingDigest, value.PeerCRLRoleDigest)
	if err != nil || len(role.Edges) != 1 || role.Edges[0].EdgeID != authority.PeerEdgeID ||
		role.Edges[0].Direction != "outbound" || role.Edges[0].PeerAnchorID != authority.ServerAnchor.ID {
		return securityprofile.ProfileV2{}, securityprofile.Slice6PostgresAuthority{}, errors.New("migration v2 PostgreSQL peer CRL role does not match profile")
	}
	return profile, authority, nil
}

func runProductMigrationV2(cmdContext context.Context, cfg *config.ProductMigrationConfig) error {
	value := migrationV2Authority{Owner: "product-migration-job", Role: cfg.Postgres.Role,
		ProfilePath: cfg.Postgres.SecurityProfilePath, ProfileDigest: cfg.Postgres.SecurityProfileDigest,
		DSNBindingID: cfg.Postgres.DSNBindingID, ClientAgentSocket: cfg.Postgres.ClientAgentSocket,
		ClientAgentUID: cfg.Postgres.ClientAgentUID, ClientAgentGID: cfg.Postgres.ClientAgentGID,
		PeerCRLRoleFile: cfg.Postgres.PeerCRLRoleFile, PeerCRLRoleDigest: cfg.Postgres.PeerCRLRoleDigest,
		PeerCRLSourceMappingDigest: cfg.Postgres.PeerCRLSourceMappingDigest,
		MaxConnections:             cfg.Postgres.MaxConnections}
	if isPhase6ProfileV2File(value.ProfilePath) {
		return runMigrationV2ProfileV2(cmdContext, time.Duration(cfg.Postgres.StartupTimeoutSeconds)*time.Second,
			value, func(profile securityprofile.ProfileV2) (*secretref.Registry, error) {
				return rolematerials.NewSlice6ForDeploymentV2(cfg.Materials, value.Owner, profile,
					secretref.RoleProduct, []secretref.Purpose{secretref.PurposePostgresMigrationDSN}, false, time.Now)
			},
			productpostgres.ApplyMigrationsPrecreatedSchema, productpostgres.VerifyMigrationRole)
	}
	return runMigrationV2(cmdContext, time.Duration(cfg.Postgres.StartupTimeoutSeconds)*time.Second,
		value, func(profile securityprofile.Profile) (*secretref.Registry, error) {
			return rolematerials.NewSlice6ForDeployment(cfg.Materials, value.Owner, profile,
				secretref.RoleProduct, []secretref.Purpose{secretref.PurposePostgresMigrationDSN}, false, time.Now)
		},
		productpostgres.ApplyMigrationsPrecreatedSchema, productpostgres.VerifyMigrationRole)
}

func runProviderMigrationV2(cmdContext context.Context, cfg *config.ProviderMigrationConfig) error {
	value := migrationV2Authority{Owner: cfg.Postgres.Job, Role: cfg.Postgres.Role,
		ProfilePath: cfg.Postgres.SecurityProfilePath, ProfileDigest: cfg.Postgres.SecurityProfileDigest,
		DSNBindingID: cfg.Postgres.DSNBindingID, ClientAgentSocket: cfg.Postgres.ClientAgentSocket,
		ClientAgentUID: cfg.Postgres.ClientAgentUID, ClientAgentGID: cfg.Postgres.ClientAgentGID,
		PeerCRLRoleFile: cfg.Postgres.PeerCRLRoleFile, PeerCRLRoleDigest: cfg.Postgres.PeerCRLRoleDigest,
		PeerCRLSourceMappingDigest: cfg.Postgres.PeerCRLSourceMappingDigest,
		MaxConnections:             cfg.Postgres.MaxConnections}
	if isPhase6ProfileV2File(value.ProfilePath) {
		return runMigrationV2ProfileV2(cmdContext, time.Duration(cfg.Postgres.StartupTimeoutSeconds)*time.Second,
			value, func(profile securityprofile.ProfileV2) (*secretref.Registry, error) {
				return rolematerials.NewSlice6ForDeploymentV2(cfg.Materials, value.Owner, profile,
					secretref.RoleProvider, []secretref.Purpose{secretref.PurposePostgresMigrationDSN}, false, time.Now)
			},
			providerpostgres.ApplyMigrationsPrecreatedSchema, providerpostgres.VerifyMigrationRole)
	}
	return runMigrationV2(cmdContext, time.Duration(cfg.Postgres.StartupTimeoutSeconds)*time.Second,
		value, func(profile securityprofile.Profile) (*secretref.Registry, error) {
			return rolematerials.NewSlice6ForDeployment(cfg.Materials, value.Owner, profile,
				secretref.RoleProvider, []secretref.Purpose{secretref.PurposePostgresMigrationDSN}, false, time.Now)
		},
		providerpostgres.ApplyMigrationsPrecreatedSchema, providerpostgres.VerifyMigrationRole)
}

func runMigrationV2ProfileV2(parent context.Context, timeout time.Duration, value migrationV2Authority,
	newRegistry func(securityprofile.ProfileV2) (*secretref.Registry, error), apply func(context.Context, *pgxpool.Pool) error,
	verify func(context.Context, *pgxpool.Pool, string) error) error {
	if parent == nil || parent.Err() != nil || timeout < time.Second || timeout > time.Minute ||
		newRegistry == nil || apply == nil || verify == nil {
		return errors.New("migration v2 authority is unavailable")
	}
	profile, authority, err := preflightMigrationV2ProfileV2(value)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	registry, err := newRegistry(profile)
	if err != nil {
		return errors.New("migration v2 material registry is unavailable")
	}
	defer registry.Close()
	pool, closePool, err := openDirectV3Postgres(ctx, parent, profile, registry, directV3PostgresSettings{
		Owner: value.Owner, RuntimeRole: value.Role, DSNBindingID: value.DSNBindingID,
		Purpose:           secretref.PurposePostgresMigrationDSN,
		ClientAgentSocket: value.ClientAgentSocket, ClientAgentUID: value.ClientAgentUID,
		ClientAgentGID: value.ClientAgentGID, PeerCRLRoleFile: value.PeerCRLRoleFile,
		PeerCRLRoleDigest: value.PeerCRLRoleDigest, PeerCRLSourceMappingDigest: value.PeerCRLSourceMappingDigest,
		OperationTimeout: min(timeout, 30*time.Second), MaxConnections: value.MaxConnections,
		MigrationDiagnostic: true,
		AfterConnect: func(connectionCtx context.Context, connection *pgx.Conn) error {
			return egress.VerifyBoundMigrationDDLConnection(connectionCtx, connection,
				authority.Database, authority.SQLRole)
		},
	})
	if err != nil {
		return migrationPostgresConnectError(err)
	}
	defer closePool()
	if err := probeMigrationPool(ctx, pool); err != nil {
		return err
	}
	if err := apply(ctx, pool); err != nil {
		return err
	}
	return verify(ctx, pool, value.Role)
}

func runMigrationV2(parent context.Context, timeout time.Duration, value migrationV2Authority,
	newRegistry func(securityprofile.Profile) (*secretref.Registry, error), apply func(context.Context, *pgxpool.Pool) error,
	verify func(context.Context, *pgxpool.Pool, string) error) error {
	if parent == nil || parent.Err() != nil || timeout < time.Second || timeout > time.Minute ||
		newRegistry == nil || apply == nil || verify == nil {
		return errors.New("migration v2 authority is unavailable")
	}
	profile, authority, err := preflightMigrationV2(value)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	registry, err := newRegistry(profile)
	if err != nil {
		return errors.New("migration v2 material registry is unavailable")
	}
	defer registry.Close()
	pool, closePool, err := openDirectV3Postgres(ctx, parent, profile, registry, directV3PostgresSettings{
		Owner: value.Owner, RuntimeRole: value.Role, DSNBindingID: value.DSNBindingID,
		Purpose:           secretref.PurposePostgresMigrationDSN,
		ClientAgentSocket: value.ClientAgentSocket, ClientAgentUID: value.ClientAgentUID,
		ClientAgentGID: value.ClientAgentGID, PeerCRLRoleFile: value.PeerCRLRoleFile,
		PeerCRLRoleDigest: value.PeerCRLRoleDigest, PeerCRLSourceMappingDigest: value.PeerCRLSourceMappingDigest,
		OperationTimeout: min(timeout, 30*time.Second), MaxConnections: value.MaxConnections,
		MigrationDiagnostic: true,
		AfterConnect: func(connectionCtx context.Context, connection *pgx.Conn) error {
			return egress.VerifyBoundMigrationDDLConnection(connectionCtx, connection,
				authority.Database, authority.SQLRole)
		},
	})
	if err != nil {
		return migrationPostgresConnectError(err)
	}
	defer closePool()
	if err := probeMigrationPool(ctx, pool); err != nil {
		return err
	}
	// AfterConnect has already verified target, login and bounded DDL privilege
	// on the connection before ApplyMigrations can issue its first statement.
	if err := apply(ctx, pool); err != nil {
		return err // unknown transaction outcome is never automatically replayed
	}
	return verify(ctx, pool, value.Role)
}

package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/guestagent"
	"github.com/shell-echo/sandbox/internal/guestreceipt"
	"github.com/shell-echo/sandbox/internal/internaltls"
	"github.com/shell-echo/sandbox/internal/rolematerials"
	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/internal/secretref"
	"github.com/shell-echo/sandbox/internal/securityprofile"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/product"
	productguest "github.com/shell-echo/sandbox/product/adapter/guest"
	productpostgres "github.com/shell-echo/sandbox/product/adapter/postgres"
	"github.com/shell-echo/sandbox/productapi"
	"github.com/shell-echo/sandbox/productapi/identityfile"
	productprocess "github.com/shell-echo/sandbox/productapi/process"
	"github.com/shell-echo/sandbox/productapi/tokenidentity"
	productapiv1 "github.com/shell-echo/sandbox/productapi/v1"
	"github.com/shell-echo/sandbox/server"
	"github.com/spf13/cobra"
)

const maxProductPostgresDSNBytes int64 = 8 << 10

var productCmd = &cobra.Command{
	Use:   "product",
	Short: "Operate the independent Product process",
}

var productServeCmd = &cobra.Command{
	Use:          "serve",
	Short:        "Start the independent Product API process",
	SilenceUsage: true,
	RunE:         runProductServe,
}

var productMigrateCmd = &cobra.Command{
	Use:          "migrate",
	Short:        "Run the one-shot Product database migration process",
	SilenceUsage: true,
	RunE:         runProductMigrate,
}

func runProductServe(cmd *cobra.Command, _ []string) error {
	productConfig := config.ProductProcess
	if productConfig == nil || !productConfig.Enabled {
		return errors.New("product_process.enabled must be true for product serve")
	}
	if config.ProviderProcess != nil && config.ProviderProcess.Enabled {
		return errors.New("Product and Provider process authorities cannot share one command")
	}
	if config.ProductMigration != nil && config.ProductMigration.Enabled {
		return errors.New("Product runtime and migration authorities cannot share one command")
	}
	if config.Fleet != nil && config.Fleet.Enabled {
		return errors.New("fleet.enabled is not supported on product serve")
	}
	if config.Application == nil {
		return errors.New("application configuration is required")
	}
	if err := productConfig.Validate(); err != nil {
		return err
	}
	switch productConfig.DeploymentLevel {
	case config.ProductDevelopmentLevel:
		if config.Application.Mode != config.ApplicationDevelopmentMode {
			return errors.New("development Product composition requires application.mode=development")
		}
		return runDevelopmentProduct(cmd.Context(), productConfig)
	case config.ProductProductionLevel:
		if config.Application.Mode != config.ApplicationProductionMode {
			return errors.New("production Product composition requires application.mode=production")
		}
		return runProductionProduct(cmd.Context(), productConfig)
	default:
		return errors.New("unsupported Product deployment level")
	}
}

func runDevelopmentProduct(ctx context.Context, productConfig *config.ProductProcessConfig) error {
	startupContext, cancelStartup := context.WithTimeout(ctx, time.Duration(productConfig.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancelStartup()
	pool, err := openProductPostgres(startupContext, productConfig.Postgres)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := productpostgres.ApplyMigrations(startupContext, pool); err != nil {
		return fmt.Errorf("apply Product database migrations: %w", err)
	}
	if err := pool.Ping(startupContext); err != nil {
		return errors.New("Product database is unavailable at startup")
	}

	authenticator, err := identityfile.Load(productConfig.Identity.BindingsFile)
	if err != nil {
		return err
	}
	store, err := productpostgres.New(pool, time.Duration(productConfig.Postgres.OperationTimeoutSeconds)*time.Second)
	if err != nil {
		return fmt.Errorf("construct Product store: %w", err)
	}
	ids := product.CryptoIDGenerator{}
	application, err := product.NewApplication(store, unavailablePrimarySlotPolicy{}, ids)
	if err != nil {
		return fmt.Errorf("construct Product application: %w", err)
	}
	apiHandler, err := productapiv1.NewHandler(application, authenticator, ids)
	if err != nil {
		return fmt.Errorf("construct Product API: %w", err)
	}
	readinessTimeout := time.Duration(productConfig.Postgres.OperationTimeoutSeconds) * time.Second
	productServer, err := productprocess.NewServer(productConfig.API, apiHandler, productprocess.ReadinessFunc(func(ctx context.Context) error {
		readinessContext, cancel := context.WithTimeout(ctx, readinessTimeout)
		defer cancel()
		return pool.Ping(readinessContext)
	}))
	if err != nil {
		return err
	}
	return server.RunE(map[string]server.Server{"product": productServer})
}

func runProductionProduct(ctx context.Context, productConfig *config.ProductProcessConfig) error {
	objectStore, err := buildProductProductionObjectStorage(productConfig.ObjectStorage)
	if err != nil {
		return err
	}
	if err := validateProductProductionCapabilities(productConfig, objectStore); err != nil {
		return err
	}
	var securityProfile securityprofile.Profile
	var securityProfileV2 *securityprofile.ProfileV2
	var guestReceipt *guestreceipt.Recorder
	if productConfig.SchemaVersion == config.ProductProductionSchemaV3 {
		if isPhase6ProfileV2File(productConfig.TLS.SecurityProfilePath) {
			p2, p2Err := preflightProductV3PostgresV2(productConfig)
			if p2Err != nil {
				return p2Err
			}
			securityProfileV2 = &p2
		} else {
			securityProfile, err = preflightProductV3Postgres(productConfig)
			if err != nil {
				return err
			}
			if productConfig.PrivateGuestReceipt {
				guestReceipt, err = newLocalGuestReceipt("product-runtime", securityProfile, productGuestReceiptOrigin(securityProfile))
				if err != nil {
					return err
				}
				defer guestReceipt.Abort()
			}
		}
	}
	startupContext, cancelStartup := context.WithTimeout(ctx, time.Duration(productConfig.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancelStartup()
	var materialRegistry *secretref.Registry
	if securityProfileV2 != nil {
		materialRegistry, err = rolematerials.NewSlice6ForDeploymentV2(productConfig.Materials, "product-runtime", *securityProfileV2,
			secretref.RoleProduct, []secretref.Purpose{secretref.PurposePostgresRuntimeDSN, secretref.PurposeIdentityKeyRing}, true, time.Now)
	} else {
		materialRegistry, err = newProductRuntimeMaterialRegistry(productConfig.Materials,
			productConfig.SchemaVersion, securityProfile, productConfig.ProviderExecution.Enabled)
	}
	if err != nil {
		return err
	}
	defer materialRegistry.Close()
	var runtimePool *pgxpool.Pool
	var closePool func()
	if productConfig.SchemaVersion == config.ProductProductionSchemaV3 {
		if securityProfileV2 != nil {
			runtimePool, closePool, err = openProductV3PostgresV2(startupContext, ctx, productConfig, *securityProfileV2, materialRegistry)
		} else {
			runtimePool, closePool, err = openProductV3Postgres(startupContext, ctx, productConfig, securityProfile, materialRegistry)
		}
	} else {
		runtimePool, err = openProductPostgresRegistry(startupContext, materialRegistry, productConfig.Postgres.RuntimeDSNBindingID,
			secretref.PurposePostgresRuntimeDSN, productConfig.Postgres.MaxConnections, productConfig.Postgres.MinConnections)
		if err == nil {
			closePool = runtimePool.Close
		}
	}
	if err != nil {
		return fmt.Errorf("open Product runtime database: %w", err)
	}
	defer closePool()
	if err := runtimePool.Ping(startupContext); err != nil {
		return errors.New("Product runtime database is unavailable at startup")
	}
	if err := productpostgres.VerifyRuntimeRole(startupContext, runtimePool, productConfig.Postgres.RuntimeRole); err != nil {
		return fmt.Errorf("verify Product runtime database authority: %w", err)
	}
	if err := productpostgres.VerifySchemaCompatibility(startupContext, runtimePool); err != nil {
		return fmt.Errorf("verify Product database schema: %w", err)
	}
	keyRing, err := materialRegistry.Resolve(startupContext, productConfig.Identity.KeyRingBindingID, secretref.PurposeIdentityKeyRing, secretref.SystemTenant)
	if err != nil {
		keyRing.Destroy()
		return productMaterialError(err, "load Product identity key-ring material")
	}
	authenticator, err := tokenidentity.LoadMaterial(keyRing.Bytes, productConfig.Identity.Issuer, productConfig.Identity.Audience,
		time.Duration(productConfig.Identity.ClockSkewSeconds)*time.Second, time.Duration(productConfig.Identity.MaxTokenLifetimeSeconds)*time.Second)
	keyRing.Destroy()
	if err != nil {
		return err
	}
	var tlsConfig *tls.Config
	var tlsProbe func(context.Context) error
	if productConfig.SchemaVersion == config.ProductProductionSchemaV3 {
		pubAuth := internaltls.PublicServerAuthority{
			ListenerID: "product-public", ListenAddress: productConfig.API.Addr(), Port: productConfig.API.Port,
			AgentSocket: productConfig.TLS.AgentSocket, AgentUID: productConfig.TLS.AgentUID, AgentGID: productConfig.TLS.AgentGID,
			OperationTimeout: time.Duration(productConfig.TLS.OperationTimeoutMillis) * time.Millisecond}
		if securityProfileV2 != nil {
			tlsConfig, tlsProbe, err = internaltls.PublicServerV2(*securityProfileV2, pubAuth)
		} else {
			tlsConfig, tlsProbe, err = internaltls.PublicServer(securityProfile, pubAuth)
		}
	} else {
		tlsConfig, err = productprocess.LoadTLSConfigFromRegistry(startupContext, materialRegistry, productConfig.TLS.CertificateBindingID,
			productConfig.TLS.PrivateKeyBindingID, productConfig.TLS.ExpectedServerName, time.Now)
	}
	if err != nil {
		return err
	}
	store, err := productpostgres.New(runtimePool, time.Duration(productConfig.Postgres.OperationTimeoutSeconds)*time.Second)
	if err != nil {
		return fmt.Errorf("construct Product store: %w", err)
	}
	ids := product.CryptoIDGenerator{}
	var primaryPolicy product.PrimarySlotPolicy = unavailablePrimarySlotPolicy{}
	var capabilitySource productapiv1.CapabilitySource = productionKernelCapabilities{}
	var executionAssembly *productExecutionAssembly
	if productConfig.SchemaVersion == config.ProductProductionSchemaV2 && productConfig.ProviderExecution.Enabled {
		assembly, execErr := buildProductProviderExecution(startupContext, productConfig.ProviderExecution, materialRegistry, store, ids, time.Now)
		if execErr != nil {
			return execErr
		}
		executionAssembly = assembly
		defer func() { _ = executionAssembly.Close() }()
		primaryPolicy = executionAssembly.Client()
		capabilitySource = executionAssembly.Capabilities()
	}
	application, err := product.NewApplication(store, primaryPolicy, ids)
	if err != nil {
		return fmt.Errorf("construct Product application: %w", err)
	}
	if executionAssembly != nil {
		application.EnablePrePolicyIdempotencyLookup()
	}
	apiHandler, err := productapiv1.NewHandlerWithCapabilities(application, nil, nil, nil, nil, capabilitySource, authenticator, ids)
	if err != nil {
		return fmt.Errorf("construct Product API: %w", err)
	}
	if executionAssembly != nil {
		apiHandler.EnableWorkspaceDesiredState()
	}
	var privateGuest *productprocess.PrivateGuestServer
	var privateGuestProbe func(context.Context) error
	var guestHub *guestagent.Hub
	var monitor *productprocess.DependencyMonitor
	if productConfig.SchemaVersion == config.ProductProductionSchemaV3 {
		var guestTLS *tls.Config
		var probe func(context.Context) error
		var guard *internaltls.PeerCRLGuard
		var maxAge time.Duration
		var guestTLSErr error
		if securityProfileV2 != nil {
			roleDocument, roleErr := securityprofile.VerifySlice6PeerCRLRoleForDeploymentV2(productConfig.TLS.PeerCRLRoleFile,
				"product-runtime", securityprofile.Slice6PeerCRLRoleFile, *securityProfileV2,
				productConfig.TLS.PeerCRLSourceMappingDigest, productConfig.TLS.PeerCRLRoleDigest)
			if roleErr != nil {
				return errors.New("Product Guest peer CRL role binding mismatch")
			}
			guestTLS, probe, guard, maxAge, guestTLSErr = internaltls.ProductGuestServerV2(*securityProfileV2,
				internaltls.ProductGuestServerAuthority{ListenAddress: productConfig.GuestControl.Addr(), PeerCRLRole: roleDocument,
					AgentSocket: productConfig.TLS.AgentSocket, AgentUID: productConfig.TLS.AgentUID,
					AgentGID:         productConfig.TLS.AgentGID,
					OperationTimeout: time.Duration(productConfig.TLS.OperationTimeoutMillis) * time.Millisecond},
				productConfig.TLS.PeerCRLSourceMappingDigest, productConfig.TLS.PeerCRLRoleDigest)
		} else {
			roleDocument, roleErr := securityprofile.VerifyPeerCRLRoleFile(productConfig.TLS.PeerCRLRoleFile,
				securityProfile, productConfig.TLS.PeerCRLSourceMappingDigest, productConfig.TLS.PeerCRLRoleDigest)
			if roleErr != nil {
				return errors.New("Product Guest peer CRL role binding mismatch")
			}
			guestTLS, probe, guard, maxAge, guestTLSErr = internaltls.ProductGuestServer(securityProfile,
				internaltls.ProductGuestServerAuthority{ListenAddress: productConfig.GuestControl.Addr(), PeerCRLRole: roleDocument,
					AgentSocket: productConfig.TLS.AgentSocket, AgentUID: productConfig.TLS.AgentUID,
					AgentGID:         productConfig.TLS.AgentGID,
					OperationTimeout: time.Duration(productConfig.TLS.OperationTimeoutMillis) * time.Millisecond})
		}
		if guestTLSErr != nil {
			return guestTLSErr
		}
		defer guard.Close()
		guestAuthenticator, authErr := productguest.NewAuthenticator(store)
		var observation guestagent.ObservationSink
		if guestReceipt != nil {
			guestAuthenticator, authErr = productguest.NewAuthenticatorWithRevocationObservation(store,
				func(digest string, generation int64) {
					guestReceipt.Emit("product_validated_revoked", digest, generation, "")
				})
			observation = guestReceipt.Sink
		}
		if authErr != nil {
			return fmt.Errorf("construct Product Guest authenticator: %w", authErr)
		}
		retirement, policyErr := productguest.NewRetirementPolicy(store, productConfig.GuestControlMaxConnections)
		if policyErr != nil {
			return fmt.Errorf("construct Product Guest retirement policy: %w", policyErr)
		}
		hub, hubErr := guestagent.NewHub(guestagent.HubOptions{Authenticator: guestAuthenticator,
			Observation: observation, RetryTemporaryAuth: true, Retirement: &retirement})
		if hubErr != nil {
			return fmt.Errorf("construct Product Guest Hub: %w", hubErr)
		}
		guestHub = hub
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = hub.ShutdownRetirement(ctx)
		}()
		admission := productGuestAdmission(hub, func() productprocess.Readiness { return monitor }, hub.RetirementReady)
		privateGuest, err = productprocess.NewPrivateGuestServer(productConfig.GuestControl, admission, guestTLS, guard,
			maxAge, productConfig.GuestControlMaxConnections)
		if err != nil {
			return err
		}
		privateGuestProbe = probe
	}
	operationTimeout := time.Duration(productConfig.Postgres.OperationTimeoutSeconds) * time.Second
	monitorTimeout := operationTimeout
	if monitorTimeout > time.Second {
		monitorTimeout = time.Second
	}
	monitor, err = productprocess.NewDependencyMonitor(func(checkContext context.Context) error {
		if tlsProbe != nil {
			if err := tlsProbe(checkContext); err != nil {
				return errors.New("Product live TLS signer is unavailable")
			}
		}
		if privateGuestProbe != nil {
			if err := privateGuestProbe(checkContext); err != nil {
				return errors.New("Product private Guest TLS or peer source is unavailable")
			}
		}
		if err := runtimePool.Ping(checkContext); err != nil {
			return err
		}
		if err := productpostgres.VerifySchemaCompatibility(checkContext, runtimePool); err != nil {
			return err
		}
		if err := verifyProductMaterialDependencies(checkContext, materialRegistry, productConfig); err != nil {
			return err
		}
		if executionAssembly != nil {
			if err := executionAssembly.VerifyPinnedMaterials(checkContext, materialRegistry); err != nil {
				return err
			}
		}
		if guestHub != nil && !guestHub.RetirementReady() {
			return errors.New("Product Guest cleanup or capacity is unavailable")
		}
		return nil
	}, time.Second, monitorTimeout)
	if err != nil {
		return err
	}
	if executionAssembly != nil {
		executionAssembly.SetReadyGate(monitor.Ready)
	}
	readiness := productprocess.ReadinessFunc(func(checkContext context.Context) error {
		return productGuestReadiness(checkContext, monitor, guestHub)
	})
	var fileGuest product.FileGuest
	if guestHub != nil && productConfig.Capabilities.Files {
		client, fgErr := productguest.NewFileClient(guestHub, operationTimeout)
		if fgErr != nil {
			return fmt.Errorf("construct Product Guest file client: %w", fgErr)
		}
		fileGuest = client
	}
	var servedAPI http.Handler = apiHandler
	var servedWeb http.Handler
	if productConfig.Web.Enabled {
		composed, webErr := buildProductProductionWebBFF(productConfig.Web, productCompositionInputs{
			Capabilities:  productConfig.Capabilities,
			ProductAPI:    apiHandler,
			Authenticator: authenticator,
			BlobStore:     objectStore,
			TransferStore: store,
			FileStore:     store,
			FileGuest:     fileGuest,
			IDs:           ids,
			Clock:         time.Now,
		})
		if webErr != nil {
			return webErr
		}
		servedWeb = composed.Web
	}
	if productMetrics, mErr := telemetry.New([]telemetry.Metric{
		{Name: "sandbox_product_requests_total"},
		{Name: "sandbox_product_errors_total"},
	}); mErr == nil {
		mw := telemetry.HTTPMiddleware(
			productMetrics,
			"sandbox_product_requests_total",
			"sandbox_product_errors_total",
		)
		servedAPI = mw(servedAPI)
		if servedWeb != nil {
			servedWeb = mw(servedWeb)
		}
	}
	productServer, err := productprocess.NewTLSServerWithWeb(productConfig.API, servedAPI, servedWeb, readiness, tlsConfig)
	if err != nil {
		return err
	}
	components := map[string]server.Server{"product": productServer, "product-dependencies": monitor}
	if executionAssembly != nil {
		components["product-execution-workers"] = executionAssembly.Workers()
	}
	if privateGuest != nil {
		var receiptFinalizer guestReceiptFinalizer
		if guestReceipt != nil {
			receiptFinalizer = guestReceipt
		}
		components["product-guest"] = productGuestReceiptServer{Server: privateGuest,
			hub: guestHub, recorder: receiptFinalizer, retirement: true}
	}
	return server.RunE(components)
}

func productGuestReadiness(ctx context.Context, dependencies productprocess.Readiness, hub *guestagent.Hub) error {
	if dependencies == nil || ctx == nil {
		return errors.New("Product dependencies are unavailable")
	}
	if err := dependencies.Ready(ctx); err != nil {
		return err
	}
	if hub != nil && !hub.RetirementReady() {
		return errors.New("Product Guest cleanup or capacity is unavailable")
	}
	return nil
}

func productGuestAdmission(hub http.Handler, dependencies func() productprocess.Readiness,
	cleanupReady func() bool) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if hub == nil || dependencies == nil || cleanupReady == nil ||
			request == nil || request.Context() == nil ||
			productGuestReadiness(request.Context(), dependencies(), nil) != nil || !cleanupReady() {
			http.Error(writer, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		hub.ServeHTTP(writer, request)
	})
}

type productionKernelCapabilities struct{}

func (productionKernelCapabilities) Snapshot(ctx context.Context, _ productapi.Principal) ([]productapiv1.ProductCapability, error) {
	if ctx == nil {
		return nil, product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Provider and Gateway are deliberately not composed before Slices 3-4.
	// Advertising the unavailable Product surface is the complete current
	// dependency result and prevents route presence from becoming readiness.
	return []productapiv1.ProductCapability{{
		CapabilityID: "product.workspace", Version: "1.0.0", Readiness: "unavailable", ProtocolProfiles: []string{},
	}}, nil
}

type unavailablePrimarySlotPolicy struct{}

func (unavailablePrimarySlotPolicy) AuthorizePrimarySlot(ctx context.Context, _ product.SlotSpec) error {
	if ctx == nil {
		return product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return product.ErrCapabilityUnsupported
}

func openProductPostgres(ctx context.Context, postgres config.ProductPostgresConfig) (*pgxpool.Pool, error) {
	return openProductPostgresFile(ctx, postgres.DSNFile, postgres.MaxConnections, postgres.MinConnections)
}

func openProductPostgresFile(ctx context.Context, path string, maxConnections, minConnections int32) (*pgxpool.Pool, error) {
	raw, err := secretfile.Read(path, maxProductPostgresDSNBytes)
	if err != nil {
		return nil, fmt.Errorf("load Product PostgreSQL connection secret: %w", err)
	}
	defer clear(raw)
	return openProductPostgresMaterial(ctx, raw, maxConnections, minConnections)
}

func openProductPostgresRegistry(ctx context.Context, registry *secretref.Registry, bindingID string, purpose secretref.Purpose, maxConnections, minConnections int32) (*pgxpool.Pool, error) {
	material, err := registry.Resolve(ctx, bindingID, purpose, secretref.SystemTenant)
	if err != nil {
		material.Destroy()
		return nil, productMaterialError(err, "load Product PostgreSQL connection material")
	}
	defer material.Destroy()
	return openProductPostgresMaterial(ctx, material.Bytes, maxConnections, minConnections)
}

func openProductPostgresMaterial(ctx context.Context, raw []byte, maxConnections, minConnections int32) (*pgxpool.Pool, error) {
	if len(raw) < 1 || int64(len(raw)) > maxProductPostgresDSNBytes {
		return nil, errors.New("invalid Product PostgreSQL connection secret")
	}
	dsn := strings.TrimSuffix(string(raw), "\n")
	if dsn == "" || strings.TrimSpace(dsn) != dsn || strings.ContainsAny(dsn, "\x00\r\n") {
		return nil, errors.New("invalid Product PostgreSQL connection secret")
	}
	parsedURL, err := url.Parse(dsn)
	if err != nil || (parsedURL.Scheme != "postgres" && parsedURL.Scheme != "postgresql") || parsedURL.Host == "" || parsedURL.User == nil {
		return nil, errors.New("invalid Product PostgreSQL connection secret")
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid Product PostgreSQL connection secret")
	}
	poolConfig.MaxConns = maxConnections
	poolConfig.MinConns = minConnections
	poolConfig.MaxConnLifetime = 30 * time.Minute
	poolConfig.MaxConnIdleTime = 5 * time.Minute
	poolConfig.HealthCheckPeriod = 30 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, errors.New("open Product PostgreSQL pool")
	}
	return pool, nil
}

func newProductRuntimeMaterialRegistry(materials config.ProductMaterialsConfig, schema string,
	profile securityprofile.Profile, providerExecutionEnabled ...bool) (*secretref.Registry, error) {
	purposes := []secretref.Purpose{secretref.PurposePostgresRuntimeDSN, secretref.PurposeIdentityKeyRing}
	if schema == config.ProductProductionSchemaV2 {
		purposes = append(purposes, secretref.PurposeTLSCertificate, secretref.PurposeTLSPrivateKey)
		if len(providerExecutionEnabled) > 0 && providerExecutionEnabled[0] {
			purposes = append(purposes,
				secretref.PurposeCABundle,
				secretref.PurposeProviderClientCert,
				secretref.PurposeProviderClientKey,
				secretref.PurposeAdmissionSigning,
			)
		}
	} else if schema == config.ProductProductionSchemaV3 {
		return rolematerials.NewSlice6ForDeployment(materials, "product-runtime", profile,
			secretref.RoleProduct, purposes, true, time.Now)
	} else {
		return nil, errors.New("unsupported Product runtime material schema")
	}
	return newProductAgentRegistry(materials, purposes, true)
}

func newProductMigrationMaterialRegistry(materials config.ProductMaterialsConfig) (*secretref.Registry, error) {
	return newProductAgentRegistry(materials, []secretref.Purpose{secretref.PurposePostgresMigrationDSN}, false)
}

func newProductAgentRegistry(materials config.ProductMaterialsConfig, allowedPurposes []secretref.Purpose, cache bool) (*secretref.Registry, error) {
	registry, err := rolematerials.New(materials, secretref.RoleProduct, allowedPurposes, cache, time.Now)
	if err != nil {
		return nil, errors.New("construct Product material registry")
	}
	return registry, nil
}

func verifyProductMaterialDependencies(ctx context.Context, registry *secretref.Registry, productConfig *config.ProductProcessConfig) error {
	type materialCheck struct {
		bindingID string
		purpose   secretref.Purpose
	}
	checks := []materialCheck{
		{productConfig.Postgres.RuntimeDSNBindingID, secretref.PurposePostgresRuntimeDSN},
		{productConfig.Identity.KeyRingBindingID, secretref.PurposeIdentityKeyRing},
	}
	if productConfig.SchemaVersion == config.ProductProductionSchemaV2 {
		checks = append(checks,
			materialCheck{productConfig.TLS.CertificateBindingID, secretref.PurposeTLSCertificate},
			materialCheck{productConfig.TLS.PrivateKeyBindingID, secretref.PurposeTLSPrivateKey})
		if productConfig.ProviderExecution.Enabled {
			checks = append(checks,
				materialCheck{productConfig.ProviderExecution.CABundleBindingID, secretref.PurposeCABundle},
				materialCheck{productConfig.ProviderExecution.ClientCertBindingID, secretref.PurposeProviderClientCert},
				materialCheck{productConfig.ProviderExecution.ClientKeyBindingID, secretref.PurposeProviderClientKey},
				materialCheck{productConfig.ProviderExecution.SigningKeyBindingID, secretref.PurposeAdmissionSigning},
			)
		}
	}
	for _, check := range checks {
		material, err := registry.Resolve(ctx, check.bindingID, check.purpose, secretref.SystemTenant)
		material.Destroy()
		if err != nil {
			return productMaterialError(err, "Product material dependency is unavailable")
		}
	}
	return nil
}

func runProductMigrate(cmd *cobra.Command, _ []string) error {
	migrationConfig := config.ProductMigration
	if migrationConfig == nil || !migrationConfig.Enabled {
		return errors.New("product_migration.enabled must be true for product migrate")
	}
	if config.ProductProcess != nil && config.ProductProcess.Enabled {
		return errors.New("Product migration and runtime authorities cannot share one command")
	}
	if config.ProviderProcess != nil && config.ProviderProcess.Enabled {
		return errors.New("Product migration and Provider authorities cannot share one command")
	}
	if config.Application == nil || config.Application.Mode != config.ApplicationProductionMode {
		return errors.New("Product migration requires application.mode=production")
	}
	if err := migrationConfig.Validate(); err != nil {
		return err
	}
	if migrationConfig.SchemaVersion == config.ProductMigrationSchemaV2 {
		return runProductMigrationV2(cmd.Context(), migrationConfig)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), time.Duration(migrationConfig.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancel()
	registry, err := newProductMigrationMaterialRegistry(migrationConfig.Materials)
	if err != nil {
		return err
	}
	defer registry.Close()
	pool, err := openProductPostgresRegistry(ctx, registry, migrationConfig.Postgres.DSNBindingID,
		secretref.PurposePostgresMigrationDSN, migrationConfig.Postgres.MaxConnections, 0)
	if err != nil {
		return fmt.Errorf("open Product migration database: %w", err)
	}
	defer pool.Close()
	if err := productpostgres.ApplyMigrations(ctx, pool); err != nil {
		return fmt.Errorf("apply Product database migrations: %w", err)
	}
	if err := productpostgres.VerifyMigrationRole(ctx, pool, migrationConfig.Postgres.Role); err != nil {
		return fmt.Errorf("verify Product migration database authority: %w", err)
	}
	pool.Close()
	registry.Close()
	return nil
}

func productMaterialError(err error, message string) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New(message)
}

func init() {
	productCmd.AddCommand(productServeCmd, productMigrateCmd)
	rootCmd.AddCommand(productCmd)
}

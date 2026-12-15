package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/desktopbridge"
	"github.com/shell-echo/sandbox-runtime/internal/desktopbroker"
	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/desktophandoff"
	"github.com/shell-echo/sandbox-runtime/internal/internaltls"
	"github.com/shell-echo/sandbox-runtime/internal/sandboxidentity"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/tlsmaterial"
	desktopimage "github.com/shell-echo/sandbox-runtime/profiles/desktop/image"
	"github.com/shell-echo/sandbox-runtime/provider"
	providerpostgres "github.com/shell-echo/sandbox-runtime/provider/adapter/postgres"
	providerdesktop "github.com/shell-echo/sandbox-runtime/provider/desktop"
	desktopapplication "github.com/shell-echo/sandbox-runtime/provider/desktop/application"
	desktopdocker "github.com/shell-echo/sandbox-runtime/provider/desktop/driver/docker"
	desktopremote "github.com/shell-echo/sandbox-runtime/provider/desktop/driver/remote"
	"github.com/shell-echo/sandbox-runtime/provider/desktop/gateway"
	desktoplifecycle "github.com/shell-echo/sandbox-runtime/provider/desktop/lifecycle"
	desktopnetworkdocker "github.com/shell-echo/sandbox-runtime/provider/desktop/network/docker"
	desktopprovenance "github.com/shell-echo/sandbox-runtime/provider/desktop/provenance/ghcli"
	desktopreference "github.com/shell-echo/sandbox-runtime/provider/desktop/reference"
	desktopusage "github.com/shell-echo/sandbox-runtime/provider/desktop/usage"
	"github.com/shell-echo/sandbox-runtime/provider/lifecycle"
	lifecycleapplication "github.com/shell-echo/sandbox-runtime/provider/lifecycle/application"
	"github.com/shell-echo/sandbox-runtime/provider/network/restricted"
	provideroperation "github.com/shell-echo/sandbox-runtime/provider/operation"
	"github.com/shell-echo/sandbox-runtime/provider/usage"
	"github.com/shell-echo/sandbox-runtime/providerapi"
	providerprocess "github.com/shell-echo/sandbox-runtime/providerapi/process"
	"github.com/shell-echo/sandbox-runtime/server"
)

func newProductionDesktopProvider(ctx context.Context, cfg *config.ProviderProcessConfig, state *providerpostgres.Store, pool *pgxpool.Pool, registry *secretref.Registry) (*productionProviderComposition, error) { //nolint:cyclop
	if cfg == nil || cfg.Profile != config.ProviderProcessDesktopProfile {
		return nil, errors.New("Desktop Provider production dependencies are unavailable")
	}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 && cfg.DeploymentLevel != config.ProviderLocalCandidateLevel {
		return nil, errors.New("Desktop Provider v3 production artifact admission is unavailable")
	}
	if state == nil || pool == nil || registry == nil {
		return nil, errors.New("Desktop Provider production dependencies are unavailable")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate Desktop Provider production authority: %w", err)
	}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 && isPhase6ProfileV2File(cfg.Transport.SecurityProfilePath) {
		return newProductionDaemonFreeProfileV2Provider(ctx, cfg, state, pool, registry)
	}
	stack := &providerCloseStack{}
	fail := func(err error) (*productionProviderComposition, error) { return nil, errors.Join(err, stack.close()) }
	desktopConfig := cfg.Desktop
	policies := make([]restricted.Policy, len(desktopConfig.RestrictedNetwork.Policies))
	for index, policy := range desktopConfig.RestrictedNetwork.Policies {
		policies[index] = restricted.Policy{Reference: policy.Reference, AllowedHosts: append([]string(nil), policy.AllowedHosts...)}
	}
	network, err := desktopnetworkdocker.New(ctx, desktopnetworkdocker.Options{
		Host: desktopConfig.RestrictedNetwork.Host, GatewayImage: desktopConfig.RestrictedNetwork.GatewayImage,
		UplinkNetwork: desktopConfig.RestrictedNetwork.UplinkNetwork, Namespace: desktopConfig.RestrictedNetwork.Namespace,
		ControllerID: desktopConfig.RestrictedNetwork.ControllerID, Policies: policies,
		MemoryBytes: desktopConfig.RestrictedNetwork.MemoryBytes, NanoCPUs: desktopConfig.RestrictedNetwork.NanoCPUs,
		PidsLimit: desktopConfig.RestrictedNetwork.PidsLimit, OperationTimeoutSeconds: desktopConfig.RestrictedNetwork.OperationTimeoutSeconds,
		StopTimeoutSeconds: desktopConfig.RestrictedNetwork.StopTimeoutSeconds,
	})
	if err != nil {
		return fail(fmt.Errorf("construct production Desktop restricted network: %w", err))
	}
	stack.add(network.Close)
	dockerConfig := desktopConfig.Docker
	var bridgePrivateKey ed25519.PrivateKey
	var bridgePublicKey ed25519.PublicKey
	if desktopConfig.ExecutorURL != "" {
		if cfg.SchemaVersion == config.ProviderProductionSchemaV2 || cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
			material, resolveErr := registry.Resolve(ctx, desktopConfig.ExecutorBridgePrivateKeyBindingID, secretref.PurposeExecutorBridgeKey, secretref.SystemTenant)
			if resolveErr == nil {
				bridgePrivateKey, err = parseDesktopBridgePrivateKey(material.Bytes)
			} else {
				err = resolveErr
			}
			material.Destroy()
		} else if cfg.SchemaVersion == config.ProviderLegacyLocalCandidateSchema {
			bridgePrivateKey, err = loadDesktopBridgePrivateKey(desktopConfig.ExecutorBridgePrivateKeyFile)
		} else {
			return fail(errors.New("unsupported Desktop Provider secret schema"))
		}
		if err != nil {
			return fail(fmt.Errorf("load production Desktop bridge signing key: %w", err))
		}
		bridgePublicKey = append(ed25519.PublicKey(nil), bridgePrivateKey.Public().(ed25519.PublicKey)...)
	}
	runtimeOptions := desktopdocker.Options{
		Host: dockerConfig.Host, Image: dockerConfig.Image, PullPolicy: desktopdocker.PullPolicy(dockerConfig.PullPolicy),
		MemoryBytes: dockerConfig.MemoryBytes, NanoCPUs: dockerConfig.NanoCPUs, PidsLimit: dockerConfig.PidsLimit,
		InputsBytes: dockerConfig.InputsBytes, TmpfsBytes: dockerConfig.TmpfsBytes, WorkspaceBytes: dockerConfig.WorkspaceBytes, OutputsBytes: dockerConfig.OutputsBytes,
		OperationTimeoutSeconds: dockerConfig.OperationTimeoutSeconds, ProvenanceTimeoutSeconds: dockerConfig.ProvenanceTimeoutSeconds,
		PullTimeoutSeconds: dockerConfig.PullTimeoutSeconds, StopTimeoutSeconds: dockerConfig.StopTimeoutSeconds,
		DataRoot: dockerConfig.DataRoot, ProductionManifestPath: dockerConfig.ProductionManifestPath, CandidateManifestPath: dockerConfig.CandidateManifestPath, Namespace: dockerConfig.Namespace, ControllerID: dockerConfig.ControllerID,
		NetworkPolicyReference: dockerConfig.NetworkPolicyReference, MaxSessionsPerSandbox: dockerConfig.MaxSessionsPerSandbox,
		MaxSessionsPerController: dockerConfig.MaxSessionsPerController, Clock: systemAdmissionClock{}, BridgeKeyID: desktopConfig.ExecutorBridgeKeyID, BridgePublicKey: bridgePublicKey,
	}
	var desktopRuntime *desktopdocker.Driver
	var identityLedger *providerpostgres.DesktopBoundIdentityRepository
	var runtimeAuthority sandboxidentity.RuntimeAuthority
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		var identityPlan sandboxidentity.Plan
		var planErr error
		if isPhase6ProfileV2File(cfg.Transport.SecurityProfilePath) {
			profile, profileErr := loadProviderSecurityProfileV2(cfg)
			if profileErr != nil {
				return fail(profileErr)
			}
			identityPlan, planErr = profile.ProjectSandboxIdentityPlan("desktop-sandbox-runtime", "provider-desktop-runtime",
				dockerConfig.MaxSessionsPerController)
		} else {
			profile, profileErr := loadProviderSecurityProfile(cfg)
			if profileErr != nil {
				return fail(profileErr)
			}
			identityPlan, planErr = profile.ProjectSandboxIdentityPlan("desktop-sandbox-runtime", "provider-desktop-runtime",
				dockerConfig.MaxSessionsPerController)
		}
		if planErr != nil {
			return fail(errors.New("Desktop identity plan does not match the production profile"))
		}
		identityLedger, err = providerpostgres.NewDesktopBoundIdentityRepository(ctx, state, identityPlan)
		if err != nil {
			return fail(errors.New("Desktop identity ledger authority is unavailable"))
		}
		if _, err := identityLedger.Reservations(ctx); err != nil {
			return fail(errors.New("Desktop identity ledger is uninitialized or unavailable"))
		}
		runtimeAuthority, err = identityPlan.ProjectRuntimeAuthority()
		if err != nil {
			return fail(errors.New("Desktop runtime identity projection is unavailable"))
		}
	}
	if cfg.DeploymentLevel == config.ProviderLocalCandidateLevel {
		candidate, candidateErr := desktopcandidate.LoadCurrent(desktopConfig.LocalCandidateManifestFile)
		if candidateErr != nil || candidate.ImageDigest != dockerConfig.Image || candidate.Platform != "linux/"+desktopConfig.Architecture && !(desktopConfig.Architecture == "arm64" && candidate.Platform == "linux/arm64/v8") {
			return fail(errors.New("load Phase 6 local Desktop candidate authority"))
		}
		if cfg.SchemaVersion == config.ProviderProductionSchemaV3 && candidate.VerifySource(desktopConfig.LocalCandidateSourceRoot) != nil {
			return fail(errors.New("Phase 6 local Desktop candidate source does not match the loaded identity"))
		}
		if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
			desktopRuntime, err = desktopdocker.NewLocalCandidateBound(ctx, runtimeOptions, candidate, network,
				desktopConfig.LocalCandidateManifestFile, runtimeAuthority)
		} else {
			desktopRuntime, err = desktopdocker.NewLocalCandidate(ctx, runtimeOptions, candidate, network, desktopConfig.LocalCandidateManifestFile)
		}
	} else {
		verifier, verifierErr := desktopprovenance.New(desktopprovenance.Options{ExecutablePath: desktopConfig.Provenance.ExecutablePath, ExecutableDigest: desktopConfig.Provenance.ExecutableDigest})
		if verifierErr != nil {
			return fail(fmt.Errorf("construct production Desktop provenance verifier: %w", verifierErr))
		}
		desktopRuntime, err = desktopdocker.New(ctx, runtimeOptions, verifier, network)
	}
	if err != nil {
		return fail(fmt.Errorf("construct Desktop runtime: %w", err))
	}
	stack.add(desktopRuntime.Close)
	var sessionRuntime providerdesktop.Runtime = desktopRuntime
	var attacher providerdesktop.Attacher = desktopRuntime
	var readiness desktoplifecycle.RuntimeReadiness = desktopRuntime
	var boundRuntime *desktopapplication.DesktopIdentityRuntime
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		var runtimeErr error
		boundRuntime, runtimeErr = desktopapplication.NewDesktopIdentityRuntime(identityLedger, desktopRuntime, systemAdmissionClock{})
		if runtimeErr != nil {
			return fail(errors.New("Desktop identity runtime composition is unavailable"))
		}
		sessionRuntime, attacher, readiness = boundRuntime, boundRuntime, boundRuntime
	}
	lifecycleDriver, err := desktoplifecycle.New(readiness, dockerConfig.NetworkPolicyReference)
	if err != nil {
		return fail(err)
	}
	lifecycleRepo, err := providerpostgres.NewLifecycleRepository(state)
	if err != nil {
		return fail(err)
	}
	lifecycleApp, err := lifecycleapplication.New(lifecycleRepo, lifecycleDriver, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	stack.add(lifecycleApp.Close)
	if err := lifecycleApp.Recover(ctx); err != nil {
		return fail(fmt.Errorf("recover production Desktop lifecycle: %w", err))
	}
	desktopRepo, err := providerpostgres.NewDesktopRepository(state)
	if err != nil {
		return fail(err)
	}
	references, err := providerpostgres.NewDesktopReferenceStore(state)
	if err != nil {
		return fail(err)
	}
	registrar, err := desktopreference.NewRegistrar(references, systemAdmissionClock{}, nil)
	if err != nil {
		return fail(err)
	}
	resolver, err := desktopreference.NewResolver(references, desktopRepo, attacher, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	vertical, err := desktopapplication.NewVerticalWithHandoffLifecycle(desktopRepo, sessionRuntime, lifecycleApp,
		desktopapplication.DesktopProfile{RuntimeProfileID: lifecycle.DesktopRuntimeProfile, CapabilityProfileID: providerdesktop.CapabilityProfileID}, registrar, registrar, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	desktopApp := &productionDesktopApplication{Vertical: vertical, authority: desktopRepo, runtime: sessionRuntime,
		references: references, cleanupTimeout: time.Duration(desktopConfig.ShutdownCleanupSeconds) * time.Second,
		preserveBoundOnShutdown: cfg.SchemaVersion == config.ProviderProductionSchemaV3}
	stack.add(desktopApp.Close)
	usageRepo, err := providerpostgres.NewUsageRepository(state, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	usageReader, err := desktopusage.NewReader(desktopRepo, usageRepo, time.Duration(desktopConfig.UsageRetentionSeconds)*time.Second)
	if err != nil {
		return fail(err)
	}
	protected, err := newProductionProviderAdmission(ctx, cfg, state, registry)
	if err != nil {
		return fail(err)
	}
	var admissionReady *providerAdmissionReadiness
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		admissionReady = &providerAdmissionReadiness{}
		protected.Ready = admissionReady.Ready
	}
	protected.Application = lifecycleApp
	protected.DesktopApplication = desktopApp
	protected.UsageEvidenceReader = usageReader
	lifecycleReader, err := provideroperation.NewLifecycleReader(lifecycleApp)
	if err != nil {
		return fail(err)
	}
	desktopReader, err := provideroperation.NewDesktopSessionReader(desktopApp)
	if err != nil {
		return fail(err)
	}
	operationReader, err := provideroperation.NewAggregator(lifecycleReader, desktopReader)
	if err != nil {
		return fail(err)
	}
	protected.OperationReader = operationReader
	source, err := newDesktopCapabilitySource(cfg)
	if err != nil {
		return fail(err)
	}
	providerServer, contractTLSProbe, err := newProductionProviderTransport(ctx, cfg, protected, source, registry)
	if err != nil {
		return fail(err)
	}
	stack.add(closeComposedProviderServer(providerServer))
	mediaRuntime := providerdesktop.MediaRuntime(desktopRuntime)
	var executorTLSProbe func(context.Context) error
	var executorBackendProbe func(context.Context) error
	if desktopConfig.ExecutorURL != "" {
		executorTimeout := time.Duration(min(dockerConfig.OperationTimeoutSeconds, 30)) * time.Second
		var executorClient *http.Client
		var clientErr error
		if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
			var clientTransport *http.Transport
			var guard *internaltls.PeerCRLGuard
			var tlsErr error
			if isPhase6ProfileV2File(cfg.Transport.SecurityProfilePath) {
				profile, profileErr := loadProviderSecurityProfileV2(cfg)
				if profileErr != nil {
					return fail(profileErr)
				}
				roleDocument, roleErr := securityprofile.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.Transport.PeerCRLRoleFile,
					"provider-desktop-runtime", securityprofile.Slice6PeerCRLRoleFile, profile,
					cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
				if roleErr != nil {
					return fail(errors.New("Provider Desktop executor peer CRL role binding mismatch"))
				}
				clientTransport, guard, tlsErr = internaltls.ProviderPrivateRoleClientV2(profile, internaltls.ProviderPrivateRoleClientAuthority{
					Role: "desktop", Origin: desktopConfig.ExecutorURL, PeerCRLRole: roleDocument,
					AgentSocket: cfg.Transport.AgentSocket, AgentUID: cfg.Transport.AgentUID, AgentGID: cfg.Transport.AgentGID,
					OperationTimeout: time.Duration(cfg.Transport.OperationTimeoutMillis) * time.Millisecond},
					cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
			} else {
				profile, profileErr := loadProviderSecurityProfile(cfg)
				if profileErr != nil {
					return fail(profileErr)
				}
				roleDocument, roleErr := securityprofile.VerifyPeerCRLRoleFile(cfg.Transport.PeerCRLRoleFile, profile,
					cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
				if roleErr != nil {
					return fail(errors.New("Provider Desktop executor peer CRL role binding mismatch"))
				}
				clientTransport, guard, tlsErr = internaltls.ProviderPrivateRoleClient(profile, internaltls.ProviderPrivateRoleClientAuthority{
					Role: "desktop", Origin: desktopConfig.ExecutorURL, PeerCRLRole: roleDocument,
					AgentSocket: cfg.Transport.AgentSocket, AgentUID: cfg.Transport.AgentUID, AgentGID: cfg.Transport.AgentGID,
					OperationTimeout: time.Duration(cfg.Transport.OperationTimeoutMillis) * time.Millisecond})
			}
			if tlsErr != nil {
				return fail(errors.New("construct Provider Desktop executor live TLS client"))
			}
			stack.add(func() error { guard.Close(); return nil })
			if tlsErr = guard.Bootstrap(ctx); tlsErr != nil {
				return fail(errors.New("bootstrap Provider Desktop executor peer revocation"))
			}
			stopPoll, pollErr := guard.StartPolling(ctx)
			if pollErr != nil {
				return fail(errors.New("start Provider Desktop executor peer revocation"))
			}
			stack.add(func() error { stopPoll(); return nil })
			executorTLSProbe = func(probeCtx context.Context) error {
				if err := guard.Bootstrap(probeCtx); err != nil || !guard.Ready() {
					return internaltls.ErrPeerCRLUnavailable
				}
				return nil
			}
			executorClient = &http.Client{Transport: clientTransport, Timeout: executorTimeout,
				CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("Desktop executor redirect denied") }}
		} else if cfg.SchemaVersion == config.ProviderProductionSchemaV2 {
			parsed, _ := url.Parse(desktopConfig.ExecutorURL)
			clientTLS, tlsErr := tlsmaterial.ResolveClientWithKeyPurpose(ctx, registry,
				desktopConfig.ExecutorCABundleBindingID, desktopConfig.ExecutorCertificateBindingID, desktopConfig.ExecutorPrivateKeyBindingID,
				secretref.PurposeExecutorClientKey, parsed.Hostname(), time.Now)
			if tlsErr != nil {
				clientErr = tlsErr
			} else {
				executorClient = &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}, Timeout: executorTimeout}
			}
		} else if cfg.SchemaVersion == config.ProviderLegacyLocalCandidateSchema {
			executorClient, clientErr = desktopremote.NewHTTPClient(desktopConfig.ExecutorURL, desktopConfig.ExecutorCABundleFile, desktopConfig.ExecutorCertificateFile, desktopConfig.ExecutorPrivateKeyFile)
		} else {
			return fail(errors.New("unsupported Desktop Provider executor TLS schema"))
		}
		if clientErr != nil {
			return fail(fmt.Errorf("construct production Desktop executor client: %w", clientErr))
		}
		executorRuntime, runtimeErr := desktopremote.New(desktopremote.Options{URL: desktopConfig.ExecutorURL, HTTPClient: executorClient, OperationTimeout: executorTimeout, BridgeKeyID: desktopConfig.ExecutorBridgeKeyID, ExecutorIdentity: desktopConfig.ExecutorIdentity, BridgePrivateKey: bridgePrivateKey})
		if runtimeErr != nil {
			return fail(fmt.Errorf("construct production Desktop executor runtime: %w", runtimeErr))
		}
		mediaRuntime = executorRuntime
		if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
			executorBackendProbe = func(probeCtx context.Context) error {
				return probeProviderExecutorBackend(probeCtx, executorClient, desktopConfig.ExecutorURL, executorTimeout)
			}
		}
	}
	privateServer, privateTLSProbe, err := newProductionProviderPrivateDesktopServer(ctx, cfg, resolver, registrar, mediaRuntime, registry)
	if err != nil {
		return fail(err)
	}
	stack.add(closeComposedProviderServer(privateServer))
	var brokerMux server.Server
	var brokerMuxProbe func(context.Context) error
	if desktopConfig.ExecutorURL != "" {
		muxAuthority := &productionDesktopBrokerAuthority{resolver: resolver, executorIdentity: desktopConfig.ExecutorIdentity, bridgeKeyID: desktopConfig.ExecutorBridgeKeyID, bridgePrivateKey: bridgePrivateKey}
		mux, muxErr := desktopdocker.NewBrokerMux(desktopRuntime, desktopdocker.BrokerMuxOptions{SocketPath: desktopConfig.BrokerMuxSocketPath, MaxSessions: dockerConfig.MaxSessionsPerController, OperationTimeout: 10 * time.Second, Authority: muxAuthority})
		brokerMux, err = mux, muxErr
		if err != nil {
			return fail(fmt.Errorf("construct Provider Desktop broker mux: %w", err))
		}
		stack.add(closeComposedProviderServer(mux))
		brokerMuxProbe = mux.Ready
	}
	if _, err := vertical.Recover(ctx); err != nil {
		return fail(fmt.Errorf("recover production Desktop sessions: %w", err))
	}
	reconciler, err := providerprocess.NewReconciler(time.Duration(cfg.Reconciliation.IntervalSeconds)*time.Second, time.Duration(cfg.Reconciliation.TimeoutSeconds)*time.Second,
		func(runCtx context.Context) error { return lifecycleApp.Recover(runCtx) },
		func(runCtx context.Context) error { _, err := vertical.Recover(runCtx); return err },
	)
	if err != nil {
		return fail(err)
	}
	checker := providerReadinessChecker{state: state, pool: pool, reconciler: reconciler, registry: registry, config: cfg,
		tlsProbes: []func(context.Context) error{contractTLSProbe, privateTLSProbe, executorTLSProbe}}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		checker.dependencyProbes = []func(context.Context) error{boundRuntime.Ready, brokerMuxProbe, executorBackendProbe}
		if err := admissionReady.Bind(checker.Ready); err != nil {
			return fail(err)
		}
	}
	probe, err := providerprocess.NewServer(cfg.Probe, checker)
	if err != nil {
		return fail(err)
	}
	return &productionProviderComposition{provider: providerServer, private: privateServer, brokerMux: brokerMux, probe: probe, reconciler: reconciler, close: stack.close}, nil
}

type productionDesktopBrokerAuthority struct {
	resolver interface {
		Resolve(context.Context, string) (desktopreference.Endpoint, error)
	}
	executorIdentity string
	bridgeKeyID      string
	bridgePrivateKey ed25519.PrivateKey
	mu               sync.Mutex
	lastVerifiedOpen *desktopbroker.SessionOpen
}

func (a *productionDesktopBrokerAuthority) Authorize(ctx context.Context, open desktopbroker.SessionOpen) error {
	if a == nil || a.resolver == nil || ctx == nil || open.Bridge == nil || open.Bridge.Statement.ExecutorIdentity != a.executorIdentity || open.Bridge.Statement.KeyID != a.bridgeKeyID {
		return errors.New("Desktop broker authority is unavailable")
	}
	endpoint, err := a.resolver.Resolve(ctx, open.HandoffReference)
	if err != nil || endpoint.Binding == nil {
		return errors.New("Desktop broker authority is unavailable")
	}
	binding := endpoint.Binding
	authorityExpiry, authorityErr := time.Parse(time.RFC3339Nano, open.AuthorityExpiresAt)
	handoffExpiry, handoffErr := time.Parse(time.RFC3339Nano, open.HandoffExpiresAt)
	if authorityErr != nil || handoffErr != nil ||
		endpoint.Reference != open.HandoffReference || endpoint.ProviderRevisionID != open.ProviderRevisionID || endpoint.SandboxID != open.SandboxID ||
		endpoint.DesktopSessionID != open.DesktopSessionID || endpoint.AllocationReference != open.AllocationReference || endpoint.CapabilityProfileID != open.CapabilityProfileID ||
		endpoint.ConnectionGeneration != open.ConnectionGeneration || endpoint.TenantBindingDigest != open.TenantBindingDigest || !endpoint.ExpiresAt.Equal(handoffExpiry) ||
		binding.TenantBindingDigest != open.TenantBindingDigest || binding.ProviderRevisionID != open.ProviderRevisionID || binding.SandboxID != open.SandboxID ||
		binding.DesktopSessionID != open.DesktopSessionID || binding.HandoffReference != open.HandoffReference || binding.ConnectionGeneration != open.ConnectionGeneration ||
		binding.ConnectionEpoch != open.ConnectionEpoch || binding.ControllerFence != open.Fence || !binding.AuthorityExpiresAt.Equal(authorityExpiry) ||
		!binding.HandoffExpiresAt.Equal(handoffExpiry) || binding.MediaPolicy != open.MediaPolicy {
		return errors.New("Desktop broker authority drift")
	}
	copy := open
	bridge := *open.Bridge
	copy.Bridge = &bridge
	a.mu.Lock()
	a.lastVerifiedOpen = &copy
	a.mu.Unlock()
	return nil
}

func (a *productionDesktopBrokerAuthority) Probe(ctx context.Context) (desktopbroker.SessionOpen, error) {
	if a == nil || ctx == nil || len(a.bridgePrivateKey) != ed25519.PrivateKeySize {
		return desktopbroker.SessionOpen{}, errors.New("Desktop broker probe authority is unavailable")
	}
	a.mu.Lock()
	if a.lastVerifiedOpen == nil {
		a.mu.Unlock()
		return desktopbroker.SessionOpen{}, errors.New("Desktop broker has no verified candidate allocation")
	}
	open := *a.lastVerifiedOpen
	a.mu.Unlock()
	if err := a.Authorize(ctx, open); err != nil {
		return desktopbroker.SessionOpen{}, err
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return desktopbroker.SessionOpen{}, errors.New("generate Desktop broker probe authority")
	}
	nonce := "probe-" + hex.EncodeToString(nonceBytes)
	open.RequestID = "broker-" + hex.EncodeToString(nonceBytes)
	statement := open.Bridge.Statement
	statement.NotBefore = time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	statement.Nonce = nonce
	statement.BrokerRequestDigest = statement.CalculateBrokerRequestDigest()
	bridge, err := desktopbridge.Sign(statement, a.bridgePrivateKey)
	if err != nil {
		return desktopbroker.SessionOpen{}, errors.New("sign Desktop broker probe authority")
	}
	open.Bridge = &bridge
	return open, nil
}

func loadDesktopBridgePrivateKey(path string) (ed25519.PrivateKey, error) {
	document, err := secretfile.Read(path, ed25519.PrivateKeySize)
	if err != nil || len(document) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Desktop bridge signing key")
	}
	key, err := parseDesktopBridgePrivateKey(document)
	clear(document)
	return key, err
}

func parseDesktopBridgePrivateKey(document []byte) (ed25519.PrivateKey, error) {
	if len(document) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Desktop bridge signing key")
	}
	return ed25519.PrivateKey(append([]byte(nil), document...)), nil
}

type productionDesktopMediaSource struct{ runtime providerdesktop.MediaRuntime }

func (s productionDesktopMediaSource) OpenBound(ctx context.Context, open desktophandoff.OpenRequest, endpoint desktopreference.Endpoint, attachment providerdesktop.Attachment) (desktopgateway.Session, error) {
	if s.runtime == nil || open.Validate(time.Now().UTC()) != nil {
		return nil, providerdesktop.ErrDesktopUnsupported
	}
	authorityExpiry, authorityErr := time.Parse(time.RFC3339Nano, open.AuthorityExpiresAt)
	handoffExpiry, handoffErr := time.Parse(time.RFC3339Nano, open.HandoffExpiresAt)
	if authorityErr != nil || handoffErr != nil ||
		endpoint.Reference != open.HandoffReference || endpoint.ProviderRevisionID != open.ProviderRevisionID || endpoint.SandboxID != open.SandboxID ||
		endpoint.DesktopSessionID != open.DesktopSessionID || endpoint.CapabilityProfileID != open.CapabilityProfileID ||
		endpoint.ConnectionGeneration != open.ConnectionGeneration || !endpoint.ExpiresAt.Equal(handoffExpiry) ||
		endpoint.TenantBindingDigest != open.TenantBindingDigest || endpoint.AllocationReference == "" ||
		attachment.DesktopSessionID != open.DesktopSessionID || attachment.ConnectionGeneration != open.ConnectionGeneration ||
		attachment.MediaProfileID != providerdesktop.MediaProfileID || attachment.ControlProfileID != providerdesktop.ControlProfileID {
		return nil, providerdesktop.ErrDesktopUnsupported
	}
	return s.runtime.OpenMedia(ctx, providerdesktop.MediaAuthority{
		TenantBindingDigest: open.TenantBindingDigest, ProviderRevisionID: open.ProviderRevisionID, SandboxID: open.SandboxID,
		DesktopSessionID: open.DesktopSessionID, HandoffReference: open.HandoffReference, HandoffReferenceDigest: open.HandoffDigest,
		AllocationReference: endpoint.AllocationReference, ConnectionGeneration: open.ConnectionGeneration, ConnectionEpoch: open.ConnectionEpoch,
		ControllerFence: open.ControllerFence, MediaProfileID: open.MediaProfileID, ControlProfileID: open.ControlProfileID,
		AuthorityDigest: open.AuthorityDigest, RequestDigest: open.RequestDigest, AuthorityExpiresAt: authorityExpiry, HandoffExpiresAt: handoffExpiry}, attachment, open.MediaPolicy)
}

func newProductionProviderPrivateDesktopServer(ctx context.Context, cfg *config.ProviderProcessConfig, resolver desktopgateway.Resolver, registrar desktopgateway.BindingRegistrar, runtime providerdesktop.MediaRuntime, registry *secretref.Registry) (server.Server, func(context.Context) error, error) {
	if cfg == nil || !cfg.Transport.Private.Enabled {
		return nil, nil, nil
	}
	allowed := false
	for _, route := range cfg.Transport.Private.RoutePolicy {
		if route == config.ProviderPrivateRouteDesktop {
			allowed = true
		}
	}
	if !allowed {
		return nil, nil, errors.New("Provider private transport route policy does not authorize Desktop")
	}
	handler, err := desktopgateway.New(desktopgateway.Options{Resolver: resolver, BoundMedia: productionDesktopMediaSource{runtime: runtime}, BindingRegistrar: registrar, PeerAuthorizer: providerPrivatePeerAuthorizer{}, MaxMessageBytes: cfg.Transport.Private.MaxBodyBytes, OperationTimeout: time.Duration(cfg.Transport.Private.ReadTimeoutMillis) * time.Millisecond, RequireActivationV2: true})
	if err != nil {
		return nil, nil, fmt.Errorf("construct Provider private Desktop handler: %w", err)
	}
	private := cfg.Transport.Private
	var tlsConfig *tls.Config
	var tlsProbe func(context.Context) error
	var peerMonitor *internaltls.PeerCRLGuard
	var connectionMaxAge time.Duration
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		if isPhase6ProfileV2File(cfg.Transport.SecurityProfilePath) {
			profile, profileErr := loadProviderSecurityProfileV2(cfg)
			if profileErr != nil {
				return nil, nil, profileErr
			}
			roleDocument, roleErr := securityprofile.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.Transport.PeerCRLRoleFile,
				"provider-desktop-runtime", securityprofile.Slice6PeerCRLRoleFile, profile,
				cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
			if roleErr != nil {
				return nil, nil, errors.New("Provider Desktop peer CRL role binding mismatch")
			}
			edge, _, _, _, _, boundaryErr := profile.GatewayProviderInstanceBoundary("provider-desktop-runtime", "wss://"+private.Address.Addr()+"/desktop")
			if boundaryErr != nil {
				return nil, nil, errors.New("Provider private Desktop connection boundary does not match profile")
			}
			connectionMaxAge = time.Duration(edge.MaxConnectionSeconds) * time.Second
			var peerURI string
			tlsConfig, tlsProbe, peerURI, peerMonitor, err = internaltls.ProviderServerV2(profile, internaltls.ProviderServerAuthority{
				EdgeID: securityprofile.GatewayProviderDesktopPrivateEdgeID, ListenAddress: private.Address.Addr(), PeerCRLRole: roleDocument,
				AgentSocket: cfg.Transport.AgentSocket, AgentUID: cfg.Transport.AgentUID, AgentGID: cfg.Transport.AgentGID,
				OperationTimeout: time.Duration(cfg.Transport.OperationTimeoutMillis) * time.Millisecond},
				cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
			if err == nil && !slices.Equal(private.AllowedClientURIIdentities, []string{peerURI}) {
				err = errors.New("Provider private Desktop peer allowlist does not match profile")
			}
		} else {
			profile, profileErr := loadProviderSecurityProfile(cfg)
			if profileErr != nil {
				return nil, nil, profileErr
			}
			roleDocument, roleErr := securityprofile.VerifyPeerCRLRoleFile(cfg.Transport.PeerCRLRoleFile, profile,
				cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
			if roleErr != nil {
				return nil, nil, errors.New("Provider Desktop peer CRL role binding mismatch")
			}
			edge, _, _, _, _, boundaryErr := profile.GatewayProviderInstanceBoundary("provider-desktop-runtime", "wss://"+private.Address.Addr()+"/desktop")
			if boundaryErr != nil {
				return nil, nil, errors.New("Provider private Desktop connection boundary does not match profile")
			}
			connectionMaxAge = time.Duration(edge.MaxConnectionSeconds) * time.Second
			var peerURI string
			tlsConfig, tlsProbe, peerURI, peerMonitor, err = internaltls.ProviderServer(profile, internaltls.ProviderServerAuthority{
				EdgeID: securityprofile.GatewayProviderDesktopPrivateEdgeID, ListenAddress: private.Address.Addr(), PeerCRLRole: roleDocument,
				AgentSocket: cfg.Transport.AgentSocket, AgentUID: cfg.Transport.AgentUID, AgentGID: cfg.Transport.AgentGID,
				OperationTimeout: time.Duration(cfg.Transport.OperationTimeoutMillis) * time.Millisecond})
			if err == nil && !slices.Equal(private.AllowedClientURIIdentities, []string{peerURI}) {
				err = errors.New("Provider private Desktop peer allowlist does not match profile")
			}
		}
	} else if cfg.SchemaVersion == config.ProviderProductionSchemaV2 {
		tlsConfig, err = tlsmaterial.ResolveMutualServer(ctx, registry,
			private.ServerCertificateBindingID, private.ServerPrivateKeyBindingID, private.ClientCABundleBindingID,
			private.ExpectedServerName, private.AllowedClientURIIdentities, time.Now)
	} else {
		return nil, nil, errors.New("unsupported Provider private Desktop TLS schema")
	}
	if err != nil {
		if peerMonitor != nil {
			peerMonitor.Close()
		}
		return nil, nil, errors.New("load Provider private Desktop TLS material")
	}
	var privateHandler http.Handler = handler
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		privateHandler = exactProviderPrivateTerminalRoute(handler, "/desktop")
	}
	result, err := providerapi.NewPrivateServer(ctx, providerapi.PrivateTransportOptions{Address: private.Address, TLSConfig: tlsConfig,
		PeerRevocationMonitor: peerMonitor, ConnectionMaxAge: connectionMaxAge,
		AllowedClientURIIdentities: append([]string(nil), private.AllowedClientURIIdentities...), Handler: privateHandler,
		ReadHeaderTimeout: time.Duration(private.ReadHeaderTimeoutMillis) * time.Millisecond, ReadTimeout: time.Duration(private.ReadTimeoutMillis) * time.Millisecond,
		WriteTimeout: time.Duration(private.WriteTimeoutMillis) * time.Millisecond, IdleTimeout: time.Duration(private.IdleTimeoutMillis) * time.Millisecond,
		MaxHeaderBytes: private.MaxHeaderBytes, MaxBodyBytes: private.MaxBodyBytes})
	if err != nil && peerMonitor != nil {
		peerMonitor.Close()
	}
	return result, tlsProbe, err
}

type productionDesktopApplication struct {
	*desktopapplication.Vertical
	authority interface {
		ListOpen(context.Context) ([]providerdesktop.Record, error)
	}
	runtime                 providerdesktop.Runtime
	references              desktopreference.Store
	cleanupTimeout          time.Duration
	preserveBoundOnShutdown bool
	closeOnce               sync.Once
	closeErr                error
}

func (a *productionDesktopApplication) Close() error {
	a.closeOnce.Do(func() {
		if a.preserveBoundOnShutdown {
			// Restart reconstruction owns these PG-bound claims. A process
			// shutdown is not an authorized Close operation or UID release.
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), a.cleanupTimeout)
		defer cancel()
		records, err := a.authority.ListOpen(ctx)
		if err != nil {
			a.closeErr = err
			return
		}
		now := time.Now().UTC()
		for _, record := range records {
			if record.Allocation == nil {
				continue
			}
			if record.Handoff != nil {
				if revokeErr := a.references.Revoke(ctx, record.Handoff.InternalEndpointReference, now); revokeErr != nil && !errors.Is(revokeErr, desktopreference.ErrNotFound) {
					a.closeErr = errors.Join(a.closeErr, revokeErr)
				}
			}
			if cleanupErr := a.runtime.Cleanup(ctx, record.Allocation.Receipt); cleanupErr != nil && !errors.Is(cleanupErr, providerdesktop.ErrDesktopNotFound) {
				a.closeErr = errors.Join(a.closeErr, cleanupErr)
			}
		}
	})
	return a.closeErr
}

func newDesktopCapabilitySource(cfg *config.ProviderProcessConfig) (*provider.StaticCapabilitySource, error) {
	profiles := make([]provider.SnapshotRestoreProfile, len(cfg.Capability.SnapshotRestoreProfiles))
	for index, profile := range cfg.Capability.SnapshotRestoreProfiles {
		profiles[index] = provider.SnapshotRestoreProfile{ProfileID: profile.ProfileID, Level: provider.SnapshotLevel(profile.Level), SuiteID: provider.CompatibilitySuiteID(profile.SuiteID), SuiteVersion: profile.SuiteVersion, SuiteDigest: provider.SHA256Digest(profile.SuiteDigest)}
	}
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements(cfg.Capability.ProviderRevisionID, provider.Limits{
		MaxCPUMillis: cfg.Capability.Limits.MaxCPUMillis, MaxMemoryBytes: cfg.Capability.Limits.MaxMemoryBytes,
		MaxEphemeralStorageBytes: cfg.Capability.Limits.MaxEphemeralStorageBytes, MaxWorkspaceBytes: cloneOptionalInt64(cfg.Capability.Limits.MaxWorkspaceBytes),
		MaxGPUCount: cloneOptionalInt64(cfg.Capability.Limits.MaxGPUCount), MaxLeaseSeconds: cfg.Capability.Limits.MaxLeaseSeconds, MaxExecSeconds: cfg.Capability.Limits.MaxExecSeconds,
	}, []provider.Capability{{ID: "sandbox.desktop", Versions: []string{"1.0.0"}, Profiles: []string{providerdesktop.CapabilityProfileID}}},
		[]provider.RuntimeProfile{{ID: lifecycle.DesktopRuntimeProfile, IsolationClass: "container", RuntimeClassName: desktopimage.RuntimeClassName, Architecture: []string{cfg.Desktop.Architecture}, CapabilityProfileIDs: []string{providerdesktop.CapabilityProfileID}}}, profiles)
	if err != nil {
		return nil, fmt.Errorf("construct production Desktop capability snapshot: %w", err)
	}
	return provider.NewStaticCapabilitySource(snapshot)
}

var _ providerapi.DesktopApplication = (*productionDesktopApplication)(nil)
var _ usage.EvidenceReader = (*desktopusage.Reader)(nil)

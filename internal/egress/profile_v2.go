package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	rediscapacity "github.com/shell-echo/sandbox-runtime/gateway/capacity/redis"
	"github.com/shell-echo/sandbox-runtime/internal/egressbroker"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/internaltls"
	"github.com/shell-echo/sandbox-runtime/internal/remotetls"
	"github.com/shell-echo/sandbox-runtime/internal/trustanchor"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

// NewBrokerClientV2 derives the only broker dial address from one verified
// ProfileV2 without v1 fallback, enforcing independent PeerCRL digest pins.
func NewBrokerClientV2(profile securityprofile.ProfileV2, authority BrokerClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*egressbroker.Client, *internaltls.PeerCRLGuard, error) {
	edge, caller, broker, _, err := profile.BrokerBoundaryForPolicy(authority.PolicyID)
	if err != nil || caller.TLS == nil || broker.TLS == nil ||
		uint32(os.Getuid()) != caller.UID || uint32(os.Getgid()) != caller.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second {
		return nil, nil, ErrUnavailable
	}
	groups, err := os.Getgroups()
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	for _, group := range groups {
		if uint32(group) != caller.GID {
			return nil, nil, ErrUnavailable
		}
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(caller.Name)
	if err != nil || subject.PrincipalDigest != caller.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != agent.UID ||
		authority.AgentGID != agent.GID {
		return nil, nil, ErrUnavailable
	}
	serverAnchor, clientAnchor, err := profile.EdgeTrustAnchors(edge.ID)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	serverPEM, err := trustanchor.Load(serverAnchor, time.Now().UTC())
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer clear(serverPEM)
	clientPEM, err := trustanchor.Load(clientAnchor, time.Now().UTC())
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer clear(clientPEM)
	serverRoots, clientRoots := x509.NewCertPool(), x509.NewCertPool()
	if !serverRoots.AppendCertsFromPEM(serverPEM) || !clientRoots.AppendCertsFromPEM(clientPEM) {
		return nil, nil, ErrUnavailable
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: caller.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	tlsConfig, err := remotetls.NewClient(remotetls.ClientOptions{
		IssuerRoots: clientRoots, ServerRoots: serverRoots, ServerName: broker.TLS.DNSNames[0],
		Identity: remotetls.Identity{URI: caller.TLS.URI, DNSNames: caller.TLS.DNSNames,
			Usages: caller.TLS.Usages, MaxTTL: time.Duration(caller.TLS.TTLSeconds) * time.Second},
		Server: remotetls.Identity{URI: broker.TLS.URI, DNSNames: broker.TLS.DNSNames,
			Usages: broker.TLS.Usages, MaxTTL: time.Duration(broker.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now})
	if err != nil || tlsConfig.VerifyConnection == nil {
		return nil, nil, ErrUnavailable
	}
	guard, err := internaltls.NewPeerCRLGuardV2(profile, authority.PeerCRLRole,
		expectedMappingDigest, expectedRoleDigest, edge.ID, caller.PrincipalDigest,
		"outbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	verifyIdentity := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if err := verifyIdentity(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	tlsConfig.NextProtos = []string{egressbroker.ProtocolID}
	var selected securityprofile.EgressPolicy
	for _, policy := range profile.EgressPolicies {
		if policy.ID == authority.PolicyID {
			selected = policy
		}
	}
	registry, err := profile.PrincipalRegistry()
	if err != nil || caller.AuthorizationPrincipal == nil || broker.AuthorizationPrincipal == nil {
		return nil, nil, ErrUnavailable
	}
	targets := make([]egressbroker.Target, len(selected.Targets))
	for index, target := range selected.Targets {
		targets[index] = egressbroker.Target{Alias: target.Alias, Host: target.Host, Port: target.Port, Protocol: target.Protocol}
	}
	policy, err := egressbroker.NewPolicy(selected.ID, selected.Revision, registry, *caller.AuthorizationPrincipal,
		*broker.AuthorizationPrincipal, time.Duration(selected.LeaseSeconds)*time.Second, selected.DNSMaxAnswers, targets)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	client, err := egressbroker.NewProductionClient(egressbroker.ClientConfig{
		Address: edge.TargetAddress, TLSConfig: tlsConfig, Policy: policy,
		BrokerURI: broker.TLS.URI, BrokerDNSNames: broker.TLS.DNSNames, BrokerUsages: broker.TLS.Usages,
		OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	return client, guard, nil
}

func selectTargetV2(profile securityprofile.ProfileV2, principal, alias string) (securityprofile.EgressTarget, securityprofile.ExternalService, time.Duration, error) {
	if principal != "gateway-runtime" && principal != "browser-action-ingress-runtime" &&
		principal != "provider-browser-runtime" && principal != "provider-desktop-runtime" {
		return securityprofile.EgressTarget{}, securityprofile.ExternalService{}, 0, ErrUnavailable
	}
	var policy securityprofile.EgressPolicy
	for _, candidate := range profile.EgressPolicies {
		if candidate.Principal == principal {
			policy = candidate
		}
	}
	if policy.ID == "" {
		return securityprofile.EgressTarget{}, securityprofile.ExternalService{}, 0, ErrUnavailable
	}
	var target securityprofile.EgressTarget
	for _, candidate := range policy.Targets {
		if candidate.Alias == alias {
			target = candidate
		}
	}
	var serviceName string
	switch {
	case principal == "gateway-runtime" && alias == "capacity",
		principal == "browser-action-ingress-runtime" && alias == "capacity":
		serviceName = "capacity-valkey"
	case principal == "browser-action-ingress-runtime" && alias == "action-history":
		serviceName = "action-history-postgres"
	case principal == "provider-browser-runtime" && alias == "postgres",
		principal == "provider-desktop-runtime" && alias == "postgres":
		binding, _, _, _, authorityErr := profile.ProviderDatabaseAuthority(principal)
		if authorityErr != nil || binding.EgressPolicyID != policy.ID || binding.BrokerDeployment != policy.Broker {
			return securityprofile.EgressTarget{}, securityprofile.ExternalService{}, 0, ErrUnavailable
		}
		serviceName = binding.ServiceName
	default:
		return securityprofile.EgressTarget{}, securityprofile.ExternalService{}, 0, ErrUnavailable
	}
	var service securityprofile.ExternalService
	for _, candidate := range profile.External {
		if candidate.Name == serviceName {
			service = candidate
		}
	}
	protocol := "tls"
	if serviceName == "action-history-postgres" || serviceName == "postgres" {
		protocol = "postgres"
	}
	if len(service.DNSNames) != 1 || target.Host != service.DNSNames[0] || target.Protocol != protocol ||
		target.Port < 1 || target.Port > 65535 || policy.LeaseSeconds < 1 {
		return securityprofile.EgressTarget{}, securityprofile.ExternalService{}, 0, ErrUnavailable
	}
	return target, service, time.Duration(policy.LeaseSeconds) * time.Second, nil
}

// NewFixedAliasV2 builds one fixed-alias external dialer from a verified ProfileV2.
func NewFixedAliasV2(profile securityprofile.ProfileV2, principal, alias string, client *egressbroker.Client,
	guard *internaltls.PeerCRLGuard, certificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error),
	lease time.Duration) (*FixedAlias, error) {
	if client == nil || guard == nil || certificate == nil || profile.Validate() != nil {
		return nil, ErrUnavailable
	}
	target, service, maximumLease, err := selectTargetV2(profile, principal, alias)
	if err != nil || lease < time.Second || lease > maximumLease {
		return nil, ErrUnavailable
	}
	var edgeID string
	switch {
	case principal == "gateway-runtime" && alias == "capacity":
		edgeID = "gateway-capacity-valkey"
	case principal == "browser-action-ingress-runtime" && alias == "capacity":
		edgeID = "browser-capacity-valkey"
	case principal == "browser-action-ingress-runtime" && alias == "action-history":
		edgeID = "browser-action-history-postgres"
	case principal == "provider-browser-runtime" && alias == "postgres",
		principal == "provider-desktop-runtime" && alias == "postgres":
		binding, _, _, _, authorityErr := profile.ProviderDatabaseAuthority(principal)
		if authorityErr != nil {
			return nil, ErrUnavailable
		}
		edgeID = binding.TrustEdgeID
	default:
		return nil, ErrUnavailable
	}
	anchor, clientAnchor, err := profile.EdgeTrustAnchors(edgeID)
	if err != nil || anchor.ID != "external-server-ca" || clientAnchor.ID != "" {
		return nil, ErrUnavailable
	}
	bundle, err := trustanchor.Load(anchor, time.Now().UTC())
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(bundle)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundle) {
		return nil, ErrUnavailable
	}
	remote := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: target.Host, GetClientCertificate: certificate}
	return &FixedAlias{
		broker:    client,
		tracker:   guard,
		principal: principal,
		alias:     alias,
		address:   net.JoinHostPort(target.Host, fmt.Sprint(target.Port)),
		protocol:  target.Protocol,
		uri:       service.URI,
		lease:     lease,
		remote:    remote.Clone(),
	}, nil
}

// BrowserExternalOptionsV2 is the typed ProfileV2 equivalent of BrowserExternalOptions.
type BrowserExternalOptionsV2 struct {
	Profile                securityprofile.ProfileV2
	Broker                 *egressbroker.Client
	BrokerGuard            *internaltls.PeerCRLGuard
	Certificate            func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	Resolver               CredentialResolver
	CapacityBindingID      string
	ExpectedCapacityUser   string
	WitnessBindingID       string
	WitnessDatabase        string
	WitnessUser            string
	CapacityNamespace      string
	MaxTotal               int
	MaxPerTenant           int
	LeaseTTL               time.Duration
	RenewInterval          time.Duration
	RenewalSafetyMargin    time.Duration
	OperationTimeout       time.Duration
	CredentialPollInterval time.Duration
}

// NewBrowserExternalClientsV2 wires capacity-valkey and action-history-postgres
// pools from one verified ProfileV2 without falling back to v1 Profile.
func NewBrowserExternalClientsV2(ctx context.Context, options BrowserExternalOptionsV2) (*BrowserExternalClients, error) {
	if ctx == nil || ctx.Err() != nil || options.Profile.Validate() != nil ||
		options.Broker == nil || options.BrokerGuard == nil || !options.BrokerGuard.Ready() ||
		options.Certificate == nil || options.Resolver == nil ||
		options.OperationTimeout < time.Second || options.OperationTimeout > 5*time.Second {
		return nil, ErrUnavailable
	}
	principal := "browser-action-ingress-runtime"
	capacityTarget, _, capacityLease, capacityErr := selectTargetV2(options.Profile, principal, "capacity")
	witnessTarget, _, witnessLease, witnessErr := selectTargetV2(options.Profile, principal, "action-history")
	if capacityErr != nil || witnessErr != nil || options.OperationTimeout >= capacityLease ||
		options.OperationTimeout >= witnessLease {
		return nil, ErrUnavailable
	}
	guard, credentials, witnessConfig, err := NewCredentialGuard(ctx, options.Resolver,
		options.CapacityBindingID, options.WitnessBindingID,
		WitnessTarget{Host: witnessTarget.Host, Port: witnessTarget.Port,
			Database: options.WitnessDatabase, User: options.WitnessUser},
		options.CredentialPollInterval, time.Now)
	if err != nil || credentials.Username != options.ExpectedCapacityUser ||
		!externalUserPattern.MatchString(options.ExpectedCapacityUser) {
		return nil, ErrUnavailable
	}
	capacityAlias, err := NewFixedAliasV2(options.Profile, principal, "capacity", options.Broker,
		options.BrokerGuard, options.Certificate, capacityLease)
	if err != nil {
		return nil, ErrUnavailable
	}
	witnessAlias, err := NewFixedAliasV2(options.Profile, principal, "action-history", options.Broker,
		options.BrokerGuard, options.Certificate, witnessLease)
	if err != nil {
		return nil, ErrUnavailable
	}
	redisOptions := &goredis.Options{Network: "tcp", Addr: capacityAlias.address, DB: 0,
		TLSConfig: capacityAlias.ExternalTLSConfig()}
	if err := capacityAlias.BindRedis(redisOptions, credentials, options.OperationTimeout); err != nil {
		return nil, ErrUnavailable
	}
	credentials = CapacityValkeyCredentials{}
	redisClient := goredis.NewClient(redisOptions)
	closeRedis := func() { _ = redisClient.Close() }
	witnessConfig.MaxConns = 4
	witnessConfig.MinConns = 0
	witnessConfig.MaxConnLifetime = witnessLease
	witnessConfig.MaxConnIdleTime = witnessLease
	if err := witnessAlias.BindPostgres(witnessConfig); err != nil {
		closeRedis()
		return nil, ErrUnavailable
	}
	witnessConfig.AfterConnect = func(connectCtx context.Context, connection *pgx.Conn) error {
		checkCtx, cancel := context.WithTimeout(connectCtx, options.OperationTimeout)
		defer cancel()
		return rediscapacity.VerifyPostgresActionHistoryRuntimeConnection(checkCtx, connection,
			options.WitnessDatabase, options.WitnessUser)
	}
	witnessPool, err := pgxpool.NewWithConfig(ctx, witnessConfig)
	if err != nil {
		closeRedis()
		return nil, ErrUnavailable
	}
	clients := &BrowserExternalClients{Guard: guard, Redis: redisClient, Witness: witnessPool}
	fail := func() (*BrowserExternalClients, error) { clients.Close(); return nil, ErrUnavailable }
	var drainBudget time.Duration
	for _, candidate := range options.Profile.Principals {
		if candidate.Name == principal && candidate.TLS != nil {
			drainBudget = time.Duration(candidate.TLS.ConnectionDrainSeconds) * time.Second
		}
	}
	roleGuard, err := NewWitnessRoleGuard(witnessPool, options.WitnessDatabase, options.WitnessUser,
		options.CredentialPollInterval, options.OperationTimeout, options.OperationTimeout, drainBudget)
	if err != nil {
		return fail()
	}
	clients.Role = roleGuard
	if roleGuard.Refresh(ctx) != nil {
		return fail()
	}
	capacity, err := rediscapacity.New(rediscapacity.Options{Client: redisClient,
		Namespace: options.CapacityNamespace, MaxTotal: options.MaxTotal,
		MaxPerTenant: options.MaxPerTenant, MaxPerSession: 1,
		LeaseTTL: options.LeaseTTL, RenewInterval: options.RenewInterval,
		RenewalSafetyMargin: options.RenewalSafetyMargin, OperationTimeout: options.OperationTimeout})
	if err != nil {
		return fail()
	}
	witness, err := rediscapacity.NewPostgresActionHistoryWitness(rediscapacity.PostgresActionHistoryWitnessOptions{
		Capacity: capacity, Pool: witnessPool, OperationTimeout: options.OperationTimeout})
	if err != nil {
		return fail()
	}
	fencer, err := rediscapacity.NewWitnessedActionFencer(capacity, witness)
	if err != nil {
		return fail()
	}
	clients.Capacity, clients.Fencer = capacity, fencer
	verifyCtx, cancel := context.WithTimeout(ctx, 5*options.OperationTimeout)
	defer cancel()
	if guard.Check(verifyCtx) != nil || capacity.Verify(verifyCtx) != nil || fencer.Verify(verifyCtx) != nil ||
		guard.Check(verifyCtx) != nil {
		return fail()
	}
	if redisClient.Options().Addr != capacityAlias.address ||
		capacityTarget.Host != capacityAlias.remote.ServerName {
		return fail()
	}
	return clients, nil
}

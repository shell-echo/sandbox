package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/gateway/cdpfence"
	"github.com/shell-echo/sandbox-runtime/internal/egress"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/internaltls"
	"github.com/shell-echo/sandbox-runtime/internal/rolematerials"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
	"github.com/shell-echo/sandbox-runtime/option"
	"github.com/shell-echo/sandbox-runtime/providerapi"
)

func serveV2(ctx context.Context, a authority, authorityPath string) error { //nolint:cyclop
	profile, err := securityprofile.VerifySlice6ProfileV2ForDeployment(a.SecurityProfilePath, "browser-action-ingress-runtime")
	if err != nil || profile.ProfileDigest != a.SecurityProfileDigest ||
		securityprofile.VerifySlice6PrivateConfigPathV2(profile, "browser-action-ingress-runtime",
			securityprofile.Slice6StartupAuthorityFile, authorityPath) != nil ||
		securityprofile.VerifySlice6PrivateConfigPathV2(profile, "browser-action-ingress-runtime",
			securityprofile.Slice6PeerCRLRoleFile, a.PeerCRLRoleFile) != nil {
		return errors.New("Browser action ingress security profile mismatch")
	}
	principal, agent, err := ingressTLSPrincipalsSlice(profile.Principals)
	if err != nil {
		return err
	}
	role, err := securityprofile.VerifyPeerCRLRoleFileV2(a.PeerCRLRoleFile, profile,
		a.PeerCRLSourceMappingDigest, a.PeerCRLRoleDigest, principal.PrincipalDigest)
	if err != nil {
		return errors.New("Browser action ingress peer revocation role mismatch")
	}
	if err := validateMaterialBoundaryV2(profile, a); err != nil {
		return err
	}
	materials, err := a.materialsFromSockets(profile.MaterialSockets)
	if err != nil {
		return err
	}
	registry, err := rolematerials.NewSlice6ForDeploymentV2(materials, "browser-action-ingress-runtime", profile, secretref.RoleGateway,
		[]secretref.Purpose{secretref.PurposeCapacityValkeyCredentials, secretref.PurposeActionHistoryWitnessDSN}, false, time.Now)
	if err != nil {
		return errors.New("Browser action ingress material registry unavailable")
	}
	defer registry.Close()
	timeout := time.Duration(a.OperationTimeoutMillis) * time.Millisecond
	serverTLS, serverProbe, gatewayURI, inboundGuard, err := internaltls.BrowserActionIngressServerV2(profile,
		internaltls.ProviderServerAuthority{EdgeID: securityprofile.GatewayBrowserActionIngressEdgeID,
			ListenAddress: a.ListenAddress, PeerCRLRole: role, AgentSocket: a.TLSAgentSocket,
			AgentUID: a.TLSAgentUID, AgentGID: a.TLSAgentGID, OperationTimeout: timeout},
		a.PeerCRLSourceMappingDigest, a.PeerCRLRoleDigest)
	if err != nil {
		return errors.New("Browser action ingress server TLS unavailable")
	}
	defer inboundGuard.Close()
	providerTransport, providerGuard, err := internaltls.BrowserActionIngressProviderClientV2(profile,
		internaltls.GatewayProviderClientAuthority{Origin: a.ProviderOrigin, PeerCRLRole: role,
			AgentSocket: a.TLSAgentSocket, AgentUID: a.TLSAgentUID, AgentGID: a.TLSAgentGID, OperationTimeout: timeout},
		a.PeerCRLSourceMappingDigest, a.PeerCRLRoleDigest)
	if err != nil {
		return errors.New("Browser action ingress Provider TLS unavailable")
	}
	defer providerGuard.Close()
	defer providerTransport.CloseIdleConnections()
	broker, brokerGuard, err := egress.NewBrokerClientV2(profile, egress.BrokerClientAuthority{
		PolicyID: "browser-action-ingress-egress", PeerCRLRole: role,
		AgentSocket: a.TLSAgentSocket, AgentUID: a.TLSAgentUID,
		AgentGID: a.TLSAgentGID, OperationTimeout: timeout},
		a.PeerCRLSourceMappingDigest, a.PeerCRLRoleDigest)
	if err != nil {
		return errors.New("Browser action ingress broker TLS unavailable")
	}
	defer brokerGuard.Close()
	if serverProbe(ctx) != nil || providerGuard.Bootstrap(ctx) != nil || brokerGuard.Bootstrap(ctx) != nil {
		return errors.New("Browser action ingress trust evidence unavailable")
	}
	certificateSource, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: a.TLSAgentSocket, ExpectedUID: a.TLSAgentUID, ExpectedGID: a.TLSAgentGID,
		RoleGID: principal.GID, OperationTimeout: timeout, Now: time.Now})
	if err != nil || agent.UID != a.TLSAgentUID || agent.GID != a.TLSAgentGID {
		return errors.New("Browser action ingress TLS signer unavailable")
	}
	certificate := func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if request == nil {
			return nil, egress.ErrUnavailable
		}
		value, certErr := certificateSource.CertificateForHandshake(request.Context())
		return &value, certErr
	}
	clients, err := egress.NewBrowserExternalClientsV2(ctx, egress.BrowserExternalOptionsV2{
		Profile: profile, Broker: broker, BrokerGuard: brokerGuard, Certificate: certificate,
		Resolver: registry, CapacityBindingID: a.CapacityBindingID, WitnessBindingID: a.WitnessBindingID,
		ExpectedCapacityUser: a.ExpectedCapacityUser, WitnessDatabase: a.WitnessDatabase,
		WitnessUser: a.WitnessUser, CapacityNamespace: a.CapacityNamespace,
		MaxTotal: a.CapacityMaxTotal, MaxPerTenant: a.CapacityMaxPerTenant,
		LeaseTTL:            time.Duration(a.LeaseTTLMillis) * time.Millisecond,
		RenewInterval:       time.Duration(a.RenewIntervalMillis) * time.Millisecond,
		RenewalSafetyMargin: time.Duration(a.RenewalSafetyMillis) * time.Millisecond,
		OperationTimeout:    timeout, CredentialPollInterval: time.Duration(a.CredentialPollMillis) * time.Millisecond})
	if err != nil {
		return errors.New("Browser action ingress external authority unavailable")
	}
	defer clients.Close()
	ingress, err := cdpfence.New(cdpfence.Options{Authority: egress.WitnessRoleGatedAuthority{
		Role: clients.Role, Next: egress.CredentialGatedAuthority{Guard: clients.Guard, Next: clients.Fencer}},
		ActionTimeout: time.Duration(a.ActionTimeoutMillis) * time.Millisecond,
		CloseTimeout:  timeout, MaxSessions: a.MaxSessions, MaxActionBytes: a.MaxActionBytes})
	if err != nil {
		return errors.New("Browser action ingress fence unavailable")
	}
	providerClient, err := cdpfence.NewV2ProviderClient(cdpfence.V2ProviderClientOptions{
		Origin: a.ProviderOrigin, HTTPClient: &http.Client{Transport: providerTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("private redirect denied") }},
		MaxMessageBytes: a.MaxActionBytes})
	if err != nil {
		return errors.New("Browser action ingress Provider client unavailable")
	}
	handler, err := cdpfence.NewV2NetworkHandler(cdpfence.V2NetworkOptions{Ingress: ingress,
		Provider: providerClient, ExpectedHost: a.ListenAddress, ExpectedProviderAudience: a.ProviderAudience,
		OperationTimeout: timeout, MaxMessageBytes: a.MaxActionBytes,
		PeerAuthorizer: cdpfence.PeerAuthorizerFunc(func(peerCtx context.Context, state tls.ConnectionState) error {
			if !inboundGuard.Ready() || !state.HandshakeComplete || len(state.PeerCertificates) == 0 ||
				len(state.VerifiedChains) != 1 || state.PeerCertificates[0] == nil ||
				len(state.PeerCertificates[0].URIs) != 1 || state.PeerCertificates[0].URIs[0].String() != gatewayURI {
				return internaltls.ErrPeerCRLUnavailable
			}
			return inboundGuard.CheckHandshake(peerCtx, state)
		})})
	if err != nil {
		return errors.New("Browser action ingress route unavailable")
	}
	server, err := newPrivateServerV2(ctx, profile, a, serverTLS, inboundGuard, gatewayURI, handler)
	if err != nil {
		return err
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopProvider, err := providerGuard.StartPolling(runtimeCtx)
	if err != nil {
		return errors.New("Browser Provider peer revocation monitor unavailable")
	}
	defer stopProvider()
	stopBroker, err := brokerGuard.StartPolling(runtimeCtx)
	if err != nil {
		return errors.New("Browser broker peer revocation monitor unavailable")
	}
	defer stopBroker()
	dependencyFailed := make(chan struct{})
	var failOnce sync.Once
	fail := func() { failOnce.Do(func() { close(dependencyFailed); cancel() }) }
	roleDone, err := clients.Role.StartPolling(runtimeCtx, fail)
	if err != nil {
		return errors.New("Browser witness role monitor unavailable")
	}
	defer func() { cancel(); <-roleDone }()
	credentialDone, err := clients.Guard.StartPolling(runtimeCtx, fail)
	if err != nil {
		return errors.New("Browser external credential monitor unavailable")
	}
	defer func() { cancel(); <-credentialDone }()
	go monitorTrust(runtimeCtx, fail, inboundGuard, providerGuard, brokerGuard)
	serveErr := server.Startup(runtimeCtx)
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), timeout)
	defer shutdownCancel()
	shutdownErr := server.Shutdown(shutdownCtx)
	select {
	case <-dependencyFailed:
		return errors.New("Browser action ingress dependency lost")
	default:
	}
	if serveErr != nil {
		return serveErr
	}
	return shutdownErr
}

func (a authority) materialsFromSockets(sockets []securityprofile.Slice6MaterialSocketBinding) (config.RoleMaterialsConfig, error) {
	bound, err := ingressMaterialBindingSlice(sockets)
	if err != nil {
		return config.RoleMaterialsConfig{}, err
	}
	bindings := make([]config.RoleMaterialBindingConfig, len(a.MaterialBindings))
	for index, value := range a.MaterialBindings {
		bindings[index] = config.RoleMaterialBindingConfig{ID: value.ID, Provider: value.Provider, Document: value.Document}
	}
	provider := a.MaterialProvider
	return config.RoleMaterialsConfig{Provider: config.RoleMaterialProviderConfig{
		Type: provider.Type, Alias: provider.Alias, SocketPath: provider.SocketPath,
		ExpectedUID: provider.ExpectedUID, ExpectedGID: provider.ExpectedGID,
		DirectoryGID:            int64(bound.OwnerGID),
		OperationTimeoutSeconds: provider.OperationTimeoutSeconds, CacheSeconds: provider.CacheSeconds,
	}, Bindings: bindings}, nil
}

func validateMaterialBoundaryV2(profile securityprofile.ProfileV2, a authority) error {
	bound, boundErr := ingressMaterialBindingSlice(profile.MaterialSockets)
	var agent securityprofile.Principal
	for _, candidate := range profile.Principals {
		if candidate.Name == "browser-action-ingress-agent" {
			agent = candidate
		}
	}
	if boundErr != nil || bound.AgentDeployment != agent.Name || agent.Name != "browser-action-ingress-agent" ||
		a.MaterialProvider.Type != config.UnixWorkloadMaterialProviderV2 ||
		a.MaterialProvider.SocketPath != bound.SocketPath ||
		a.MaterialProvider.ExpectedUID != int64(bound.AgentUID) ||
		a.MaterialProvider.ExpectedGID != int64(bound.AgentGID) ||
		a.MaterialProvider.OperationTimeoutSeconds > bound.MaxOperationSeconds ||
		a.MaterialProvider.ExpectedUID != int64(agent.UID) ||
		a.MaterialProvider.ExpectedGID != int64(agent.GID) {
		return errors.New("Browser action ingress material agent principal mismatch")
	}
	materials, err := a.materialsFromSockets(profile.MaterialSockets)
	if err != nil {
		return err
	}
	bindings, err := materials.DecodeBindings(secretref.RoleGateway)
	if err != nil || len(bindings) != 2 ||
		bindings[a.CapacityBindingID].Purpose != secretref.PurposeCapacityValkeyCredentials ||
		bindings[a.WitnessBindingID].Purpose != secretref.PurposeActionHistoryWitnessDSN ||
		bindings[a.CapacityBindingID].TenantID != secretref.SystemTenant ||
		bindings[a.WitnessBindingID].TenantID != secretref.SystemTenant {
		return errors.New("Browser action ingress material bindings are invalid")
	}
	return nil
}

func ingressMaterialBindingSlice(sockets []securityprofile.Slice6MaterialSocketBinding) (securityprofile.Slice6MaterialSocketBinding, error) {
	var found securityprofile.Slice6MaterialSocketBinding
	for _, binding := range sockets {
		if binding.OwnerDeployment != "browser-action-ingress-runtime" {
			continue
		}
		if found.OwnerDeployment != "" || binding.AgentDeployment != "browser-action-ingress-agent" ||
			binding.SocketPath == "" || binding.OwnerGID == binding.AgentGID {
			return securityprofile.Slice6MaterialSocketBinding{}, errors.New("Browser action ingress material socket is invalid")
		}
		found = binding
	}
	if found.OwnerDeployment == "" {
		return securityprofile.Slice6MaterialSocketBinding{}, errors.New("Browser action ingress material socket is missing")
	}
	return found, nil
}

func ingressTLSPrincipalsSlice(principals []securityprofile.Principal) (securityprofile.Principal, securityprofile.Principal, error) {
	var runtime, agent securityprofile.Principal
	for _, candidate := range principals {
		switch candidate.Name {
		case "browser-action-ingress-runtime":
			runtime = candidate
		case "browser-action-ingress-tls-agent":
			agent = candidate
		}
	}
	if runtime.Name == "" || agent.Name == "" {
		return securityprofile.Principal{}, securityprofile.Principal{}, errors.New("Browser ingress TLS principals are missing")
	}
	return runtime, agent, nil
}

func newPrivateServerV2(ctx context.Context, profile securityprofile.ProfileV2, a authority, serverTLS *tls.Config,
	guard *internaltls.PeerCRLGuard, gatewayURI string, handler http.Handler) (*providerapi.PrivateServer, error) {
	edge, _, _, _, _, err := profile.GatewayBrowserActionIngressBoundary("wss://" + a.ListenAddress + cdpfence.BrowserActionV2Path)
	host, portText, splitErr := net.SplitHostPort(a.ListenAddress)
	port, portErr := strconv.Atoi(portText)
	if err != nil || splitErr != nil || portErr != nil || edge.MaxConnectionSeconds < 1 ||
		gatewayURI != edge.FromURI {
		return nil, errors.New("Browser action ingress server edge mismatch")
	}
	server, err := providerapi.NewPrivateServer(ctx, providerapi.PrivateTransportOptions{
		Address: option.HTTP{Host: host, Port: port}, TLSConfig: serverTLS,
		AllowedClientURIIdentities: []string{gatewayURI}, Handler: handler,
		PeerRevocationMonitor: guard, ConnectionMaxAge: time.Duration(edge.MaxConnectionSeconds) * time.Second,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 64 << 10,
	})
	if err != nil {
		return nil, err
	}
	return server, nil
}

package internaltls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/remotetls"
	"github.com/shell-echo/sandbox-runtime/internal/trustanchor"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

func verifyRoleSupplementaryGroups(gid uint32) error {
	groups, err := os.Getgroups()
	if err != nil {
		return errors.New("TLS supplementary groups unavailable")
	}
	for _, group := range groups {
		if uint32(group) != gid {
			return errors.New("TLS role has supplementary group authority")
		}
	}
	return nil
}

func loadAnchorPools(first, second securityprofile.TrustAnchor) (*x509.CertPool, *x509.CertPool, error) {
	firstPEM, err := trustanchor.Load(first, time.Now())
	if err != nil {
		return nil, nil, errors.New("primary trust anchor unavailable")
	}
	defer clear(firstPEM)
	secondPEM, err := trustanchor.Load(second, time.Now())
	if err != nil {
		return nil, nil, errors.New("secondary trust anchor unavailable")
	}
	defer clear(secondPEM)
	firstPool, secondPool := x509.NewCertPool(), x509.NewCertPool()
	if !firstPool.AppendCertsFromPEM(firstPEM) || !secondPool.AppendCertsFromPEM(secondPEM) {
		return nil, nil, errors.New("TLS trust anchors are invalid")
	}
	return firstPool, secondPool, nil
}

// PublicServerV2 constructs the Product/Gateway server-auth-only public
// listener directly from one verified ProfileV2 without v1 fallback.
func PublicServerV2(profile securityprofile.ProfileV2, authority PublicServerAuthority) (*tls.Config, func(context.Context) error, error) {
	binding, agent, subject, anchor, err := profile.PublicTLSBoundary(authority.ListenerID, authority.Port)
	addressBound := false
	for _, ingress := range profile.IngressBindings {
		if ingress.PublicListenerID == authority.ListenerID && ingress.UpstreamAddress == authority.ListenAddress {
			addressBound = true
		}
	}
	if err != nil || subject.TLS == nil || uint32(os.Getuid()) != subject.UID || uint32(os.Getgid()) != subject.GID ||
		!addressBound ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second {
		return nil, nil, errors.New("public TLS listener does not match security profile")
	}
	if err := verifyRoleSupplementaryGroups(subject.GID); err != nil {
		return nil, nil, err
	}
	issuerPEM, err := trustanchor.Load(anchor, time.Now())
	if err != nil {
		return nil, nil, errors.New("public TLS issuer anchor unavailable")
	}
	defer clear(issuerPEM)
	issuerRoots := x509.NewCertPool()
	if !issuerRoots.AppendCertsFromPEM(issuerPEM) {
		return nil, nil, errors.New("public TLS issuer anchor invalid")
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: subject.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("public TLS agent unavailable")
	}
	return remotetls.NewServerWithProbe(remotetls.ServerOptions{IssuerRoots: issuerRoots,
		Identity: remotetls.Identity{URI: subject.TLS.URI, DNSNames: subject.TLS.DNSNames,
			Usages: subject.TLS.Usages, MaxTTL: time.Duration(subject.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now})
}

// ProviderServerV2 constructs one ProfileV2-bound private Provider listener.
func ProviderServerV2(profile securityprofile.ProfileV2, authority ProviderServerAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*tls.Config, func(context.Context) error, string, *PeerCRLGuard, error) {
	var edge securityprofile.TrustEdge
	var caller, provider securityprofile.Principal
	var serverAnchor, clientAnchor securityprofile.TrustAnchor
	var err error
	switch authority.EdgeID {
	case securityprofile.ProductProviderContractEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.ProductProviderInstanceBoundary("provider-runtime")
	case securityprofile.ProductProviderBrowserContractEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.ProductProviderInstanceBoundary("provider-browser-runtime")
	case securityprofile.ProductProviderDesktopContractEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.ProductProviderInstanceBoundary("provider-desktop-runtime")
	case securityprofile.GatewayProviderPrivateEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.GatewayProviderBoundary("wss://" + authority.ListenAddress + "/private/terminal")
	case securityprofile.GatewayBrowserActionIngressEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.GatewayBrowserActionIngressBoundary("wss://" + authority.ListenAddress + "/browser/action")
	case securityprofile.BrowserActionIngressProviderPrivateEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.BrowserActionIngressProviderBoundary("wss://" + authority.ListenAddress + "/private/browser")
	case securityprofile.GatewayProviderDesktopPrivateEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.GatewayProviderInstanceBoundary("provider-desktop-runtime", "wss://"+authority.ListenAddress+"/desktop")
	default:
		return nil, nil, "", nil, errors.New("Provider TLS edge is not authorized")
	}
	if err != nil || edge.TargetAddress != authority.ListenAddress || provider.TLS == nil || caller.TLS == nil ||
		uint32(os.Getuid()) != provider.UID || uint32(os.Getgid()) != provider.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second {
		return nil, nil, "", nil, errors.New("Provider TLS listener does not match profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(provider.Name)
	if err != nil || subject.PrincipalDigest != provider.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, "", nil, errors.New("Provider TLS signer does not match profile")
	}
	if err := verifyRoleSupplementaryGroups(provider.GID); err != nil {
		return nil, nil, "", nil, err
	}
	serverIssuerRoots, clientRoots, err := loadAnchorPools(serverAnchor, clientAnchor)
	if err != nil {
		return nil, nil, "", nil, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: provider.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, "", nil, errors.New("Provider TLS agent unavailable")
	}
	config, probe, err := remotetls.NewServerWithProbe(remotetls.ServerOptions{
		IssuerRoots: serverIssuerRoots, ClientRoots: clientRoots,
		Identity: remotetls.Identity{URI: provider.TLS.URI, DNSNames: provider.TLS.DNSNames,
			Usages: provider.TLS.Usages, MaxTTL: time.Duration(provider.TLS.TTLSeconds) * time.Second},
		Client: &remotetls.Identity{URI: caller.TLS.URI, DNSNames: caller.TLS.DNSNames,
			Usages: caller.TLS.Usages, MaxTTL: time.Duration(caller.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now,
	})
	if err != nil {
		return nil, nil, "", nil, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, provider.PrincipalDigest, "inbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || config.VerifyConnection == nil {
		return nil, nil, "", nil, errors.New("Provider peer revocation boundary is unavailable")
	}
	identityCheck := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	readyProbe := func(ctx context.Context) error {
		if err := probe(ctx); err != nil {
			return err
		}
		if err := guard.Bootstrap(ctx); err != nil || !guard.Ready() {
			return ErrPeerCRLUnavailable
		}
		return nil
	}
	return config, readyProbe, caller.TLS.URI, guard, nil
}

// ProductGuestServerV2 constructs the Product-owned private Guest /agent
// listener directly from one verified ProfileV2 without v1 fallback.
func ProductGuestServerV2(profile securityprofile.ProfileV2, authority ProductGuestServerAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*tls.Config, func(context.Context) error, *PeerCRLGuard, time.Duration, error) {
	edge, guest, product, serverAnchor, clientAnchor, err := profile.GuestProductBoundary("wss://" + authority.ListenAddress + "/agent")
	if err != nil || edge.TargetAddress != authority.ListenAddress ||
		uint32(os.Getuid()) != product.UID || uint32(os.Getgid()) != product.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second ||
		edge.MaxConnectionSeconds < 1 || edge.MaxConnectionSeconds > 3600 {
		return nil, nil, nil, 0, errors.New("Product Guest listener does not match security profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(product.Name)
	if err != nil || subject.PrincipalDigest != product.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, nil, 0, errors.New("Product Guest signer does not match security profile")
	}
	if err := verifyRoleSupplementaryGroups(product.GID); err != nil {
		return nil, nil, nil, 0, err
	}
	issuerRoots, clientRoots, err := loadAnchorPools(serverAnchor, clientAnchor)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: product.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, nil, 0, errors.New("Product Guest TLS agent unavailable")
	}
	transport, signerProbe, err := remotetls.NewServerWithProbe(remotetls.ServerOptions{
		IssuerRoots: issuerRoots, ClientRoots: clientRoots,
		Identity: remotetls.Identity{URI: product.TLS.URI, DNSNames: product.TLS.DNSNames,
			Usages: product.TLS.Usages, MaxTTL: time.Duration(product.TLS.TTLSeconds) * time.Second},
		Client: &remotetls.Identity{URI: guest.TLS.URI, DNSNames: guest.TLS.DNSNames,
			Usages: guest.TLS.Usages, MaxTTL: time.Duration(guest.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now,
	})
	if err != nil {
		return nil, nil, nil, 0, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, product.PrincipalDigest, "inbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || transport.VerifyConnection == nil {
		return nil, nil, nil, 0, errors.New("Product Guest peer revocation unavailable")
	}
	identityCheck := transport.VerifyConnection
	transport.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	probe := func(ctx context.Context) error {
		if err := signerProbe(ctx); err != nil {
			return err
		}
		if err := guard.Bootstrap(ctx); err != nil || !guard.Ready() {
			return ErrPeerCRLUnavailable
		}
		return nil
	}
	return transport, probe, guard, time.Duration(edge.MaxConnectionSeconds) * time.Second, nil
}

// PrivateRoleServerV2 binds one Browser/Desktop private attach listener to ProfileV2.
func PrivateRoleServerV2(profile securityprofile.ProfileV2, authority PrivateRoleServerAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*tls.Config, func(context.Context) error, *PeerCRLGuard, time.Duration, error) {
	edge, provider, role, serverAnchor, clientAnchor, err := profile.PrivateRoleAttachBoundary(authority.Role, authority.ListenAddress)
	if err != nil || uint32(os.Getuid()) != role.UID || uint32(os.Getgid()) != role.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second ||
		edge.MaxConnectionSeconds < 1 || edge.MaxConnectionSeconds > 3600 {
		return nil, nil, nil, 0, errors.New("private role listener does not match security profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(role.Name)
	if err != nil || subject.PrincipalDigest != role.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, nil, 0, errors.New("private role signer does not match security profile")
	}
	if err := verifyRoleSupplementaryGroups(role.GID); err != nil {
		return nil, nil, nil, 0, err
	}
	issuerRoots, clientRoots, err := loadAnchorPools(serverAnchor, clientAnchor)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: role.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, nil, 0, errors.New("private role TLS agent unavailable")
	}
	transport, probe, err := remotetls.NewServerWithProbe(remotetls.ServerOptions{
		IssuerRoots: issuerRoots, ClientRoots: clientRoots,
		Identity: remotetls.Identity{URI: role.TLS.URI, DNSNames: role.TLS.DNSNames,
			Usages: role.TLS.Usages, MaxTTL: time.Duration(role.TLS.TTLSeconds) * time.Second},
		Client: &remotetls.Identity{URI: provider.TLS.URI, DNSNames: provider.TLS.DNSNames,
			Usages: provider.TLS.Usages, MaxTTL: time.Duration(provider.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now,
	})
	if err != nil {
		return nil, nil, nil, 0, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, role.PrincipalDigest, "inbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || transport.VerifyConnection == nil {
		return nil, nil, nil, 0, errors.New("private role peer revocation boundary is unavailable")
	}
	identityCheck := transport.VerifyConnection
	transport.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	readyProbe := func(ctx context.Context) error {
		if err := probe(ctx); err != nil {
			return err
		}
		if err := guard.Bootstrap(ctx); err != nil || !guard.Ready() {
			return ErrPeerCRLUnavailable
		}
		return nil
	}
	return transport, readyProbe, guard, time.Duration(edge.MaxConnectionSeconds) * time.Second, nil
}

func GatewayProviderClientV2(profile securityprofile.ProfileV2, authority GatewayProviderClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	return GatewayProviderInstanceClientV2(profile, "provider-runtime", authority, expectedMappingDigest, expectedRoleDigest)
}

func GatewayProviderInstanceClientV2(profile securityprofile.ProfileV2, providerName string,
	authority GatewayProviderClientAuthority, expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	edge, caller, provider, serverAnchor, clientAnchor, err := profile.GatewayProviderInstanceBoundary(providerName, authority.Origin)
	if err != nil {
		return nil, nil, errors.New("Gateway Provider TLS authority does not match profile")
	}
	return privateRuntimeClientV2(profile, authority, edge, caller, provider, serverAnchor, clientAnchor, expectedMappingDigest, expectedRoleDigest)
}

func GatewayBrowserActionIngressClientV2(profile securityprofile.ProfileV2, authority GatewayProviderClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	edge, caller, ingress, serverAnchor, clientAnchor, err := profile.GatewayBrowserActionIngressBoundary(authority.Origin)
	if err != nil {
		return nil, nil, errors.New("Gateway Browser action ingress TLS authority does not match profile")
	}
	return privateRuntimeClientV2(profile, authority, edge, caller, ingress, serverAnchor, clientAnchor, expectedMappingDigest, expectedRoleDigest)
}

func privateRuntimeClientV2(profile securityprofile.ProfileV2, authority GatewayProviderClientAuthority, edge securityprofile.TrustEdge,
	caller, provider securityprofile.Principal, serverAnchor, clientAnchor securityprofile.TrustAnchor,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	if caller.TLS == nil || provider.TLS == nil || len(provider.TLS.DNSNames) != 1 ||
		uint32(os.Getuid()) != caller.UID || uint32(os.Getgid()) != caller.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second ||
		edge.MaxConnectionSeconds < 1 || edge.MaxConnectionSeconds > 3600 {
		return nil, nil, errors.New("private runtime TLS authority does not match profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(caller.Name)
	if err != nil || subject.PrincipalDigest != caller.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, errors.New("private runtime TLS signer does not match profile")
	}
	if err := verifyRoleSupplementaryGroups(caller.GID); err != nil {
		return nil, nil, err
	}
	clientIssuerRoots, serverRoots, err := loadAnchorPools(clientAnchor, serverAnchor)
	if err != nil {
		return nil, nil, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: caller.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("private runtime TLS agent unavailable")
	}
	config, err := remotetls.NewClient(remotetls.ClientOptions{
		IssuerRoots: clientIssuerRoots, ServerRoots: serverRoots, ServerName: provider.TLS.DNSNames[0],
		Identity: remotetls.Identity{URI: caller.TLS.URI, DNSNames: caller.TLS.DNSNames,
			Usages: caller.TLS.Usages, MaxTTL: time.Duration(caller.TLS.TTLSeconds) * time.Second},
		Server: remotetls.Identity{URI: provider.TLS.URI, DNSNames: provider.TLS.DNSNames,
			Usages: provider.TLS.Usages, MaxTTL: time.Duration(provider.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, caller.PrincipalDigest, "outbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || config.VerifyConnection == nil {
		return nil, nil, errors.New("private runtime peer revocation boundary is unavailable")
	}
	identityCheck := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	origin, err := url.Parse(authority.Origin)
	if err != nil || origin.Host == "" {
		return nil, nil, errors.New("private runtime origin is invalid")
	}
	transport := guardedClientTransport(config, identityCheck, guard, origin.Host)
	dial := transport.DialTLSContext
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return newBoundedClientConn(connection, time.Duration(edge.MaxConnectionSeconds)*time.Second), nil
	}
	return transport, guard, nil
}

func ProviderPrivateRoleClientV2(profile securityprofile.ProfileV2, authority ProviderPrivateRoleClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	origin, err := url.Parse(authority.Origin)
	if err != nil || origin.Scheme != "wss" || origin.Host == "" || origin.Path != "/executor" ||
		origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.String() != authority.Origin {
		return nil, nil, errors.New("Provider attach origin is invalid")
	}
	edge, provider, role, serverAnchor, clientAnchor, err := profile.PrivateRoleAttachBoundary(authority.Role, origin.Host)
	if err != nil || edge.TargetAddress != origin.Host || uint32(os.Getuid()) != provider.UID || uint32(os.Getgid()) != provider.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second ||
		edge.MaxConnectionSeconds < 1 || edge.MaxConnectionSeconds > 3600 {
		return nil, nil, errors.New("Provider attach authority does not match profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(provider.Name)
	if err != nil || subject.PrincipalDigest != provider.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, errors.New("Provider attach signer does not match profile")
	}
	if err := verifyRoleSupplementaryGroups(provider.GID); err != nil {
		return nil, nil, err
	}
	issuerRoots, serverRoots, err := loadAnchorPools(clientAnchor, serverAnchor)
	if err != nil {
		return nil, nil, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: provider.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("Provider attach TLS agent unavailable")
	}
	transportTLS, err := remotetls.NewClient(remotetls.ClientOptions{
		IssuerRoots: issuerRoots, ServerRoots: serverRoots, ServerName: role.TLS.DNSNames[0],
		Identity: remotetls.Identity{URI: provider.TLS.URI, DNSNames: provider.TLS.DNSNames,
			Usages: provider.TLS.Usages, MaxTTL: time.Duration(provider.TLS.TTLSeconds) * time.Second},
		Server: remotetls.Identity{URI: role.TLS.URI, DNSNames: role.TLS.DNSNames,
			Usages: role.TLS.Usages, MaxTTL: time.Duration(role.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now})
	if err != nil {
		return nil, nil, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, provider.PrincipalDigest, "outbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || transportTLS.VerifyConnection == nil {
		return nil, nil, errors.New("Provider attach peer revocation boundary unavailable")
	}
	identityCheck := transportTLS.VerifyConnection
	transportTLS.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	transport := guardedClientTransport(transportTLS, identityCheck, guard, origin.Host)
	dial := transport.DialTLSContext
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return newBoundedClientConn(connection, time.Duration(edge.MaxConnectionSeconds)*time.Second), nil
	}
	return transport, guard, nil
}

func PrivateRoleBackendClientV2(profile securityprofile.ProfileV2, authority PrivateRoleBackendClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	edge, role, backend, serverAnchor, clientAnchor, err := profile.PrivateRoleBackendBoundary(authority.Role, authority.Origin)
	if err != nil || uint32(os.Getuid()) != role.UID || uint32(os.Getgid()) != role.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second ||
		edge.MaxConnectionSeconds < 1 || edge.MaxConnectionSeconds > 3600 {
		return nil, nil, errors.New("private role backend TLS authority does not match profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(role.Name)
	if err != nil || subject.PrincipalDigest != role.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, errors.New("private role backend signer does not match profile")
	}
	if err := verifyRoleSupplementaryGroups(role.GID); err != nil {
		return nil, nil, err
	}
	clientIssuerRoots, serverRoots, err := loadAnchorPools(clientAnchor, serverAnchor)
	if err != nil {
		return nil, nil, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: role.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("private role backend TLS agent unavailable")
	}
	transportTLS, err := remotetls.NewClient(remotetls.ClientOptions{
		IssuerRoots: clientIssuerRoots, ServerRoots: serverRoots, ServerName: backend.TLS.DNSNames[0],
		Identity: remotetls.Identity{URI: role.TLS.URI, DNSNames: role.TLS.DNSNames,
			Usages: role.TLS.Usages, MaxTTL: time.Duration(role.TLS.TTLSeconds) * time.Second},
		Server: remotetls.Identity{URI: backend.TLS.URI, DNSNames: backend.TLS.DNSNames,
			Usages: backend.TLS.Usages, MaxTTL: time.Duration(backend.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, role.PrincipalDigest, "outbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || transportTLS.VerifyConnection == nil {
		return nil, nil, errors.New("private role backend peer revocation boundary is unavailable")
	}
	identityCheck := transportTLS.VerifyConnection
	transportTLS.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	origin, err := url.Parse(authority.Origin)
	if err != nil || origin.Scheme != "wss" || origin.Host == "" {
		return nil, nil, errors.New("private role backend origin is invalid")
	}
	transport := guardedClientTransport(transportTLS, identityCheck, guard, origin.Host)
	dial := transport.DialTLSContext
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return newBoundedClientConn(connection, time.Duration(edge.MaxConnectionSeconds)*time.Second), nil
	}
	return transport, guard, nil
}

func GuestProductClientV2(profile securityprofile.ProfileV2, authority GuestProductClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	edge, guest, product, serverAnchor, clientAnchor, err := profile.GuestProductBoundary(authority.Origin)
	if err != nil || uint32(os.Getuid()) != guest.UID || uint32(os.Getgid()) != guest.GID ||
		authority.OperationTimeout < time.Second || authority.OperationTimeout > 30*time.Second ||
		edge.MaxConnectionSeconds < 1 || edge.MaxConnectionSeconds > 3600 {
		return nil, nil, errors.New("Guest Product TLS authority does not match profile")
	}
	binding, agent, subject, err := profile.TLSAgentForSubject(guest.Name)
	if err != nil || subject.PrincipalDigest != guest.PrincipalDigest ||
		authority.AgentSocket != binding.SocketPath || authority.AgentUID != binding.AgentUID ||
		authority.AgentGID != binding.AgentGID || agent.UID != binding.AgentUID || agent.GID != binding.AgentGID {
		return nil, nil, errors.New("Guest signer does not match profile")
	}
	if err := verifyRoleSupplementaryGroups(guest.GID); err != nil {
		return nil, nil, err
	}
	clientIssuerRoots, serverRoots, err := loadAnchorPools(clientAnchor, serverAnchor)
	if err != nil {
		return nil, nil, err
	}
	agentClient, err := workloadtlsagent.NewProductionClient(workloadtlsagent.ClientConfig{
		SocketPath: authority.AgentSocket, ExpectedUID: authority.AgentUID, ExpectedGID: authority.AgentGID,
		RoleGID: guest.GID, OperationTimeout: authority.OperationTimeout, Now: time.Now})
	if err != nil {
		return nil, nil, errors.New("Guest TLS agent unavailable")
	}
	transportTLS, err := remotetls.NewClient(remotetls.ClientOptions{
		IssuerRoots: clientIssuerRoots, ServerRoots: serverRoots, ServerName: product.TLS.DNSNames[0],
		Identity: remotetls.Identity{URI: guest.TLS.URI, DNSNames: guest.TLS.DNSNames,
			Usages: guest.TLS.Usages, MaxTTL: time.Duration(guest.TLS.TTLSeconds) * time.Second},
		Server: remotetls.Identity{URI: product.TLS.URI, DNSNames: product.TLS.DNSNames,
			Usages: product.TLS.Usages, MaxTTL: time.Duration(product.TLS.TTLSeconds) * time.Second},
		Source: agentClient.CertificateForHandshake, Now: time.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole, expectedMappingDigest, expectedRoleDigest,
		edge.ID, guest.PrincipalDigest, "outbound", agentClient, authority.OperationTimeout, time.Now)
	if err != nil || transportTLS.VerifyConnection == nil {
		return nil, nil, errors.New("Guest Product peer revocation boundary unavailable")
	}
	identityCheck := transportTLS.VerifyConnection
	transportTLS.VerifyConnection = func(state tls.ConnectionState) error {
		if err := identityCheck(state); err != nil {
			return err
		}
		return guard.CheckHandshake(context.Background(), state)
	}
	origin, err := url.Parse(authority.Origin)
	if err != nil || origin.Scheme != "wss" || origin.Host == "" {
		return nil, nil, errors.New("Guest Product origin invalid")
	}
	transport := guardedClientTransport(transportTLS, identityCheck, guard, origin.Host)
	dial := transport.DialTLSContext
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return newBoundedClientConn(connection, time.Duration(edge.MaxConnectionSeconds)*time.Second), nil
	}
	return transport, guard, nil
}

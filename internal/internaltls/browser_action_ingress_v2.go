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

// BrowserActionIngressServerV2 constructs the Gateway -> browser-action-ingress
// mTLS server listener from one verified ProfileV2 without v1 fallback.
func BrowserActionIngressServerV2(profile securityprofile.ProfileV2, authority ProviderServerAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*tls.Config, func(context.Context) error, string, *PeerCRLGuard, error) {
	if authority.EdgeID != securityprofile.GatewayBrowserActionIngressEdgeID {
		return nil, nil, "", nil, errors.New("Browser action ingress TLS edge is invalid")
	}
	edge, caller, provider, serverAnchor, clientAnchor, err := profile.GatewayBrowserActionIngressBoundary("wss://" + authority.ListenAddress + "/browser/action")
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
	groups, err := os.Getgroups()
	if err != nil {
		return nil, nil, "", nil, errors.New("Provider TLS supplementary groups unavailable")
	}
	for _, group := range groups {
		if uint32(group) != provider.GID {
			return nil, nil, "", nil, errors.New("Provider TLS role has supplementary group authority")
		}
	}
	serverIssuerPEM, err := trustanchor.Load(serverAnchor, time.Now())
	if err != nil {
		return nil, nil, "", nil, errors.New("Provider own-server issuer anchor unavailable")
	}
	defer clear(serverIssuerPEM)
	clientRootPEM, err := trustanchor.Load(clientAnchor, time.Now())
	if err != nil {
		return nil, nil, "", nil, errors.New("Provider client-verification anchor unavailable")
	}
	defer clear(clientRootPEM)
	serverIssuerRoots := x509.NewCertPool()
	clientRoots := x509.NewCertPool()
	if !serverIssuerRoots.AppendCertsFromPEM(serverIssuerPEM) || !clientRoots.AppendCertsFromPEM(clientRootPEM) {
		return nil, nil, "", nil, errors.New("Provider TLS anchors are invalid")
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
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole,
		expectedMappingDigest, expectedRoleDigest, edge.ID, provider.PrincipalDigest, "inbound", agentClient,
		authority.OperationTimeout, time.Now)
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

// BrowserActionIngressProviderClientV2 constructs the browser-action-ingress ->
// provider-browser-runtime mTLS client from one verified ProfileV2 without v1 fallback.
func BrowserActionIngressProviderClientV2(profile securityprofile.ProfileV2, authority GatewayProviderClientAuthority,
	expectedMappingDigest, expectedRoleDigest string) (*http.Transport, *PeerCRLGuard, error) {
	edge, caller, provider, serverAnchor, clientAnchor, err := profile.BrowserActionIngressProviderBoundary(authority.Origin)
	if err != nil {
		return nil, nil, errors.New("Browser action ingress Provider TLS authority does not match profile")
	}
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
	groups, err := os.Getgroups()
	if err != nil {
		return nil, nil, errors.New("private runtime TLS supplementary groups unavailable")
	}
	for _, group := range groups {
		if uint32(group) != caller.GID {
			return nil, nil, errors.New("private runtime TLS role has supplementary group authority")
		}
	}
	clientIssuerPEM, err := trustanchor.Load(clientAnchor, time.Now())
	if err != nil {
		return nil, nil, errors.New("private runtime own-client issuer anchor unavailable")
	}
	defer clear(clientIssuerPEM)
	serverRootPEM, err := trustanchor.Load(serverAnchor, time.Now())
	if err != nil {
		return nil, nil, errors.New("private runtime server anchor unavailable")
	}
	defer clear(serverRootPEM)
	clientIssuerRoots := x509.NewCertPool()
	serverRoots := x509.NewCertPool()
	if !clientIssuerRoots.AppendCertsFromPEM(clientIssuerPEM) || !serverRoots.AppendCertsFromPEM(serverRootPEM) {
		return nil, nil, errors.New("private runtime TLS anchors are invalid")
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
	guard, err := NewPeerCRLGuardV2(profile, authority.PeerCRLRole,
		expectedMappingDigest, expectedRoleDigest, edge.ID, caller.PrincipalDigest, "outbound", agentClient,
		authority.OperationTimeout, time.Now)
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
	if err != nil || origin.Scheme != "wss" || origin.Host == "" {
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

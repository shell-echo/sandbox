package internaltls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/remotetls"
	"github.com/shell-echo/sandbox-runtime/internal/trustanchor"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

type ProviderServerAuthority struct {
	EdgeID           string
	ListenAddress    string
	PeerCRLRole      securityprofile.PeerCRLRoleDocument
	AgentSocket      string
	AgentUID         uint32
	AgentGID         uint32
	OperationTimeout time.Duration
}

// BrowserActionIngressServer selects only the Gateway→action-ingress edge.
// The independent ingress process cannot accidentally serve a Provider edge.
func BrowserActionIngressServer(profile securityprofile.Profile, authority ProviderServerAuthority) (*tls.Config, func(context.Context) error, string, *PeerCRLGuard, error) {
	if authority.EdgeID != securityprofile.GatewayBrowserActionIngressEdgeID {
		return nil, nil, "", nil, errors.New("Browser action ingress TLS edge is invalid")
	}
	return ProviderServer(profile, authority)
}

// ProviderServer constructs one inventory-bound private role listener.
// Contract edges admit only Product; Provider private handoff edges admit
// only Gateway for Terminal/Desktop or action ingress for Browser. The
// Browser action-ingress listener independently admits only Gateway. All
// verify the locally signed server leaf against the exact
// server-verification root and the peer against a separate client root.
func ProviderServer(profile securityprofile.Profile, authority ProviderServerAuthority) (*tls.Config, func(context.Context) error, string, *PeerCRLGuard, error) {
	var edge securityprofile.TrustEdge
	var caller, provider securityprofile.Principal
	var serverAnchor, clientAnchor securityprofile.TrustAnchor
	var err error
	switch authority.EdgeID {
	case securityprofile.ProductProviderContractEdgeID:
		edge, caller, provider, serverAnchor, clientAnchor, err = profile.ProductProviderBoundary()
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
	guard, err := NewPeerCRLGuard(profile, authority.PeerCRLRole, edge.ID, provider.PrincipalDigest, "inbound", agentClient,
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

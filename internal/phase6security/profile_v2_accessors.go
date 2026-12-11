package phase6security

import (
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/ingressrelay"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
)

// These accessors admit the complete typed v2 authority before resolving a
// command's immutable startup inputs. They never project through Profile v1.
func (p ProfileV2) PrincipalRegistry() (*securityprincipal.Registry, error) {
	if p.Validate() != nil {
		return nil, ErrInvalidProfile
	}
	return p.principalRegistryV2()
}

func (p ProfileV2) TLSAgentForSubject(subject string) (TLSAgentBinding, Principal, Principal, error) {
	if p.Validate() != nil {
		return TLSAgentBinding{}, Principal{}, Principal{}, ErrInvalidProfile
	}
	return tlsAgentForSubjectFields(p.TLSAgentBindings, p.Principals, subject)
}

func (p ProfileV2) PostgresClientSignerForOwner(owner string) (PostgresClientAgentBinding, Slice6PostgresSignerTarget, Principal, Principal, TrustAnchor, error) {
	if p.Validate() != nil {
		return PostgresClientAgentBinding{}, Slice6PostgresSignerTarget{}, Principal{}, Principal{}, TrustAnchor{}, ErrInvalidProfile
	}
	return postgresClientSignerForOwnerFields(p.PostgresClientAgents, p.Principals, p.TrustAnchors, owner)
}

func (p ProfileV2) CredentialIssuerSocketForClient(name string) (CredentialIssuerSocketBinding, Principal, Principal, error) {
	if p.Validate() != nil {
		return CredentialIssuerSocketBinding{}, Principal{}, Principal{}, ErrInvalidProfile
	}
	return credentialIssuerSocketForClientFields(p.CredentialIssuerSockets, p.Principals, name)
}

func (p ProfileV2) EdgeTrustAnchors(edgeID string) (TrustAnchor, TrustAnchor, error) {
	if p.Validate() != nil {
		return TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return edgeTrustAnchorsFields(p.TrustEdges, p.TrustAnchors, edgeID)
}

func (p ProfileV2) ConsumerTrustAnchor(anchorID, consumer, purpose string) (TrustAnchor, error) {
	if p.Validate() != nil {
		return TrustAnchor{}, ErrInvalidProfile
	}
	return consumerTrustAnchorFields(p.TrustAnchors, anchorID, consumer, purpose)
}

func (p ProfileV2) IngressRelayConfig() (ingressrelay.Config, Principal, error) {
	if p.Validate() != nil {
		return ingressrelay.Config{}, Principal{}, ErrInvalidProfile
	}
	var relay Principal
	for _, principal := range p.Principals {
		if principal.Name == "public-ingress-relay" {
			relay = principal
		}
	}
	config := ingressrelay.Config{Mappings: make([]ingressrelay.Mapping, 0, len(p.IngressBindings))}
	for _, binding := range p.IngressBindings {
		config.Mappings = append(config.Mappings, ingressrelay.Mapping{
			ID:              binding.ID,
			FrontendAddress: binding.FrontendAddress,
			UpstreamAddress: binding.UpstreamAddress,
			MaxConnections:  binding.MaxConnections,
			DialTimeout:     time.Duration(binding.DialTimeoutMillis) * time.Millisecond,
			IdleTimeout:     time.Duration(binding.IdleTimeoutSeconds) * time.Second,
			MaxLifetime:     time.Duration(binding.MaxLifetimeSeconds) * time.Second,
			DrainTimeout:    time.Duration(binding.DrainTimeoutSeconds) * time.Second,
			BufferBytes:     binding.BufferBytes,
		})
	}
	return config, relay, nil
}

func VerifySlice6ProfileV2ForDeployment(actualPath, deployment string) (ProfileV2, error) {
	profile, err := VerifyFileV2(actualPath)
	if err != nil || VerifySlice6PrivateConfigPathV2(profile, deployment, Slice6ProfileConfigFile, actualPath) != nil {
		return ProfileV2{}, ErrInvalidProfile
	}
	return profile, nil
}

func (p ProfileV2) BrokerBoundaryForPolicy(policyID string) (TrustEdge, Principal, Principal, Network, error) {
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, Network{}, ErrInvalidProfile
	}
	return p.validatedEvidenceView().brokerBoundaryForPolicyValidated(policyID)
}

func (p ProfileV2) GatewayBrowserActionIngressBoundary(origin string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return privateRuntimeBoundaryFields(p.TrustEdges, p.Principals, p.Networks, p.TrustAnchors,
		"gateway-runtime", "browser-action-ingress-runtime", GatewayBrowserActionIngressEdgeID,
		"gateway-browser-action-ingress", "/browser/action", "action", origin)
}

func (p ProfileV2) BrowserActionIngressProviderBoundary(origin string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return privateRuntimeBoundaryFields(p.TrustEdges, p.Principals, p.Networks, p.TrustAnchors,
		"browser-action-ingress-runtime", "provider-browser-runtime", BrowserActionIngressProviderPrivateEdgeID,
		"browser-action-ingress-provider", "/private/browser", "private", origin)
}

func (p ProfileV2) ExecutorTLSBoundary(subjectName string, port int) (TLSAgentBinding, Principal, Principal, Principal, error) {
	if p.Validate() != nil {
		return TLSAgentBinding{}, Principal{}, Principal{}, Principal{}, ErrInvalidProfile
	}
	return executorTLSBoundaryFields(p.TLSAgentBindings, p.Principals, p.Networks, p.TrustEdges, subjectName, port)
}

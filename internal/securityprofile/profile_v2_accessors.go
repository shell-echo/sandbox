package securityprofile

import (
	"net/netip"
	"slices"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/ingressrelay"
	"github.com/shell-echo/sandbox-runtime/internal/sandboxidentity"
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

func (p ProfileV2) GatewayProviderBoundary(origin string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	return p.GatewayProviderInstanceBoundary("provider-runtime", origin)
}

func (p ProfileV2) GatewayProviderInstanceBoundary(providerName, origin string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	var edgeID, networkName, route string
	switch providerName {
	case "provider-runtime":
		edgeID, networkName, route = GatewayProviderPrivateEdgeID, "gateway-provider", "/private/terminal"
	case "provider-desktop-runtime":
		edgeID, networkName, route = GatewayProviderDesktopPrivateEdgeID, "gateway-provider-desktop", "/desktop"
	default:
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return privateRuntimeBoundaryFields(p.TrustEdges, p.Principals, p.Networks, p.TrustAnchors,
		"gateway-runtime", providerName, edgeID, networkName, route, "private", origin)
}

func (p ProfileV2) PublicTLSBoundary(id string, port int) (TLSAgentBinding, Principal, Principal, TrustAnchor, error) {
	if p.Validate() != nil {
		return TLSAgentBinding{}, Principal{}, Principal{}, TrustAnchor{}, ErrInvalidProfile
	}
	for _, listener := range p.PublicListeners {
		if listener.ID != id || listener.Port != port {
			continue
		}
		binding, agent, subject, err := tlsAgentForSubjectFields(p.TLSAgentBindings, p.Principals, listener.DeploymentName)
		if err != nil {
			return TLSAgentBinding{}, Principal{}, Principal{}, TrustAnchor{}, ErrInvalidProfile
		}
		anchor, err := consumerTrustAnchorFields(p.TrustAnchors, listener.IssuerAnchorID, listener.DeploymentName, "server_verification")
		if err != nil {
			return TLSAgentBinding{}, Principal{}, Principal{}, TrustAnchor{}, ErrInvalidProfile
		}
		return binding, agent, subject, anchor, nil
	}
	return TLSAgentBinding{}, Principal{}, Principal{}, TrustAnchor{}, ErrInvalidProfile
}

func (p ProfileV2) GuestProductBoundary(origin string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	var edge TrustEdge
	var guest, product Principal
	for _, candidate := range p.TrustEdges {
		if candidate.ID == "guest-product" {
			edge = candidate
		}
	}
	for _, principal := range p.Principals {
		switch principal.Name {
		case "guest-runtime":
			guest = principal
		case "product-runtime":
			product = principal
		}
	}
	if edge.ID != "guest-product" || edge.From != guest.Name || edge.To != product.Name ||
		edge.Protocol != "wss" || edge.Authentication != "mtls" || edge.RoutePath != "/agent" ||
		origin != "wss://"+edge.TargetAddress+edge.RoutePath || guest.TLS == nil || product.TLS == nil ||
		edge.FromPrincipalDigest != guest.PrincipalDigest || edge.ToPrincipalDigest != product.PrincipalDigest ||
		edge.FromURI != guest.TLS.URI || edge.ToURI != product.TLS.URI ||
		!slices.Contains(guest.TLS.Usages, "client_auth") ||
		!slices.Contains(product.TLS.Usages, "server_auth") || len(product.TLS.DNSNames) != 1 ||
		!validDNSName(product.TLS.DNSNames[0]) {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	serverAnchor, clientAnchor, err := edgeTrustAnchorsFields(p.TrustEdges, p.TrustAnchors, edge.ID)
	if err != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return edge, guest, product, serverAnchor, clientAnchor, nil
}

func (p ProfileV2) PrivateRoleAttachBoundary(role, listenAddress string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	var edgeID, providerName, roleName string
	switch role {
	case "browser":
		edgeID, providerName, roleName = "provider-browser-attach", "provider-browser-runtime", "browser-runtime-role"
	case "desktop":
		edgeID, providerName, roleName = "provider-desktop-attach", "provider-desktop-runtime", "desktop-runtime-role"
	default:
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	var edge TrustEdge
	var provider, receiver Principal
	for _, candidate := range p.TrustEdges {
		if candidate.ID == edgeID {
			edge = candidate
		}
	}
	for _, candidate := range p.Principals {
		switch candidate.Name {
		case providerName:
			provider = candidate
		case roleName:
			receiver = candidate
		}
	}
	target, targetErr := netip.ParseAddrPort(listenAddress)
	if edge.ID != edgeID || edge.From != providerName || edge.To != roleName ||
		edge.Protocol != "wss" || edge.Authentication != "mtls" || edge.RoutePath != "/executor" ||
		edge.TargetAddress != listenAddress || targetErr != nil || int(target.Port()) != edge.Port ||
		provider.TLS == nil || receiver.TLS == nil ||
		edge.FromPrincipalDigest != provider.PrincipalDigest || edge.ToPrincipalDigest != receiver.PrincipalDigest ||
		edge.FromURI != provider.TLS.URI || edge.ToURI != receiver.TLS.URI ||
		!slices.Contains(provider.TLS.Usages, "client_auth") ||
		!slices.Contains(receiver.TLS.Usages, "server_auth") || len(receiver.TLS.DNSNames) != 1 {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	serverAnchor, clientAnchor, err := edgeTrustAnchorsFields(p.TrustEdges, p.TrustAnchors, edgeID)
	if err != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return edge, provider, receiver, serverAnchor, clientAnchor, nil
}

func (p ProfileV2) PrivateRoleBackendBoundary(role, origin string) (TrustEdge, Principal, Principal, TrustAnchor, TrustAnchor, error) {
	var edgeID, roleName, backendName string
	switch role {
	case "browser":
		edgeID, roleName, backendName = "executor-browser", "browser-runtime-role", "browser-executor-backend"
	case "desktop":
		edgeID, roleName, backendName = "executor-desktop", "desktop-runtime-role", "desktop-executor-backend"
	default:
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	if p.Validate() != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	var edge TrustEdge
	var caller, backend Principal
	for _, candidate := range p.TrustEdges {
		if candidate.ID == edgeID {
			edge = candidate
		}
	}
	for _, candidate := range p.Principals {
		switch candidate.Name {
		case roleName:
			caller = candidate
		case backendName:
			backend = candidate
		}
	}
	if edge.ID != edgeID || edge.From != roleName || edge.To != backendName ||
		edge.Protocol != "wss" || edge.Authentication != "mtls" || edge.RoutePath != "/executor" ||
		origin != "wss://"+edge.TargetAddress+edge.RoutePath || caller.TLS == nil || backend.TLS == nil ||
		edge.FromPrincipalDigest != caller.PrincipalDigest || edge.ToPrincipalDigest != backend.PrincipalDigest ||
		edge.FromURI != caller.TLS.URI || edge.ToURI != backend.TLS.URI ||
		!slices.Contains(caller.TLS.Usages, "client_auth") ||
		!slices.Equal(backend.TLS.Usages, []string{"server_auth"}) ||
		len(backend.TLS.DNSNames) != 1 || !validDNSName(backend.TLS.DNSNames[0]) {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	serverAnchor, clientAnchor, err := edgeTrustAnchorsFields(p.TrustEdges, p.TrustAnchors, edgeID)
	if err != nil {
		return TrustEdge{}, Principal{}, Principal{}, TrustAnchor{}, TrustAnchor{}, ErrInvalidProfile
	}
	return edge, caller, backend, serverAnchor, clientAnchor, nil
}

func (p ProfileV2) ProviderDatabaseAuthority(owner string) (ProviderDatabaseBinding, ExternalService, TrustEdge, TrustAnchor, error) {
	if p.Validate() != nil {
		return ProviderDatabaseBinding{}, ExternalService{}, TrustEdge{}, TrustAnchor{}, ErrInvalidProfile
	}
	for _, binding := range p.ProviderDatabases {
		if binding.OwnerDeployment != owner {
			continue
		}
		var service ExternalService
		var edge TrustEdge
		var anchor TrustAnchor
		for _, item := range p.External {
			if item.Name == binding.ServiceName {
				service = item
			}
		}
		for _, item := range p.TrustEdges {
			if item.ID == binding.TrustEdgeID {
				edge = item
			}
		}
		for _, item := range p.TrustAnchors {
			if item.ID == edge.ServerAnchorID {
				anchor = item
			}
		}
		if service.Name != "" && edge.ID != "" && anchor.ID != "" {
			return binding, service, edge, anchor, nil
		}
	}
	return ProviderDatabaseBinding{}, ExternalService{}, TrustEdge{}, TrustAnchor{}, ErrInvalidProfile
}

func (p ProfileV2) AssertProviderDatabaseRuntime(owner, namespace, controllerID, runtimeRole, materialBindingID string) error {
	binding, _, _, _, err := p.ProviderDatabaseAuthority(owner)
	if err != nil || binding.Namespace != namespace || binding.ControllerID != controllerID ||
		binding.RuntimeRole != runtimeRole || binding.RuntimeDSNBindingID != materialBindingID {
		return ErrInvalidProfile
	}
	return nil
}

func (p ProfileV2) ProjectSandboxIdentityPlan(template, owner string, capacity int) (sandboxidentity.Plan, error) {
	if p.Validate() != nil || capacity < 1 || capacity > maxSandboxSlotsPerTemplate ||
		sandboxTemplateOwners[template] != owner {
		return sandboxidentity.Plan{}, ErrInvalidProfile
	}
	slots := make([]SandboxIdentitySlot, 0, capacity)
	for _, slot := range p.SandboxIdentitySlots {
		if slot.Template == template {
			slots = append(slots, slot)
		}
	}
	if len(slots) < capacity {
		return sandboxidentity.Plan{}, ErrInvalidProfile
	}
	var binding ProviderDatabaseBinding
	for _, candidate := range p.ProviderDatabases {
		if candidate.OwnerDeployment == owner {
			binding = candidate
			break
		}
	}
	if binding.Template != template {
		return sandboxidentity.Plan{}, ErrInvalidProfile
	}
	var ownerDigest string
	for _, principal := range p.Principals {
		if principal.Name == owner {
			ownerDigest = principal.PrincipalDigest
			break
		}
	}
	plan := sandboxidentity.Plan{ProfileDigest: p.ProfileDigest, OwnerDeployment: owner,
		OwnerPrincipalDigest: ownerDigest, Namespace: binding.Namespace, ControllerID: binding.ControllerID,
		ServiceName: binding.ServiceName, ServiceIdentityDigest: binding.ServiceIdentityDigest,
		TrustEdgeID: binding.TrustEdgeID, EgressPolicyID: binding.EgressPolicyID,
		BrokerDeployment: binding.BrokerDeployment, BrokerRoleEdgeID: binding.BrokerRoleEdgeID,
		BrokerExternalEdgeID: binding.BrokerExternalEdgeID, MaterialBindingID: binding.RuntimeDSNBindingID,
		DatabaseName: binding.DatabaseName, RuntimeRole: binding.RuntimeRole,
		Template: template, TemplateDigest: slots[0].TemplateDigest,
		Capacity: capacity, Slots: make([]sandboxidentity.Slot, 0, len(slots))}
	for _, slot := range slots {
		if slot.TemplateDigest != plan.TemplateDigest || slot.OwnerPrincipalDigest != ownerDigest {
			return sandboxidentity.Plan{}, ErrInvalidProfile
		}
		plan.Slots = append(plan.Slots, sandboxidentity.Slot{ID: slot.SlotID, WorkloadUID: slot.WorkloadUID,
			WorkloadGID: slot.WorkloadGID, GatewayUID: slot.GatewayUID, GatewayGID: slot.GatewayGID})
	}
	if plan.Validate() != nil {
		return sandboxidentity.Plan{}, ErrInvalidProfile
	}
	return plan, nil
}

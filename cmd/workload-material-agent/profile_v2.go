package main

import (
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
)

const configProtocolV3 = "sandbox-runtime.workload-material-agent-config.v3"

// materialProfileView carries the validated fields shared by Profile (v2
// config protocol) and ProfileV2 (v3 config protocol). A rejected ProfileV2
// document never falls back to v1.
type materialProfileView struct {
	ProfileDigest          string
	Principals             []phase6security.Principal
	External               []phase6security.ExternalService
	Networks               []phase6security.Network
	TrustEdges             []phase6security.TrustEdge
	MaterialSockets        []phase6security.Slice6MaterialSocketBinding
	BreakGlassSockets      []phase6security.Slice6BreakGlassSocketBinding
	BreakGlassKeyAuthority phase6security.Slice6BreakGlassKeyAuthority
	registry               *securityprincipal.Registry
	materialPlan           []phase6security.Slice6MaterialAccess
	issuerSocketForClient  func(string) (phase6security.CredentialIssuerSocketBinding, phase6security.Principal, phase6security.Principal, error)
	tlsAgentForSubject     func(string) (phase6security.TLSAgentBinding, phase6security.Principal, phase6security.Principal, error)
	edgeTrustAnchors       func(string) (phase6security.TrustAnchor, phase6security.TrustAnchor, error)
	consumerTrustAnchor    func(string, string, string) (phase6security.TrustAnchor, error)
}

func materialViewV1(p phase6security.Profile) materialProfileView {
	return materialProfileView{
		ProfileDigest:          p.ProfileDigest,
		Principals:             p.Principals,
		External:               p.External,
		Networks:               p.Networks,
		TrustEdges:             p.TrustEdges,
		MaterialSockets:        p.MaterialSockets,
		BreakGlassSockets:      p.BreakGlassSockets,
		BreakGlassKeyAuthority: p.BreakGlassKeyAuthority,
		issuerSocketForClient:  p.CredentialIssuerSocketForClient,
		tlsAgentForSubject:     p.TLSAgentForSubject,
		edgeTrustAnchors:       p.EdgeTrustAnchors,
		consumerTrustAnchor:    p.ConsumerTrustAnchor,
	}
}

func materialViewV2(p phase6security.ProfileV2) materialProfileView {
	return materialProfileView{
		ProfileDigest:          p.ProfileDigest,
		Principals:             p.Principals,
		External:               p.External,
		Networks:               p.Networks,
		TrustEdges:             p.TrustEdges,
		MaterialSockets:        p.MaterialSockets,
		BreakGlassSockets:      p.BreakGlassSockets,
		BreakGlassKeyAuthority: p.BreakGlassKeyAuthority,
		issuerSocketForClient:  p.CredentialIssuerSocketForClient,
		tlsAgentForSubject:     p.TLSAgentForSubject,
		edgeTrustAnchors:       p.EdgeTrustAnchors,
		consumerTrustAnchor:    p.ConsumerTrustAnchor,
	}
}

func loadMaterialProfileForIssuer(config configDocument, v2 configDocumentV2) (materialProfileView, error) {
	if v2.Protocol == configProtocolV3 {
		p, err := phase6security.VerifyFileV2(v2.SecurityProfilePath)
		if err != nil || p.ProfileDigest != v2.SecurityProfileDigest ||
			phase6security.VerifySlice6PrivateConfigPathV2(p, config.CredentialAgentID,
				phase6security.Slice6ProfileConfigFile, v2.SecurityProfilePath) != nil ||
			v2.CredentialMaxTTLSeconds < v2.CredentialTTLSeconds || v2.CredentialMaxTTLSeconds > 900 {
			return materialProfileView{}, secretref.ErrUnavailable
		}
		registry, err := p.PrincipalRegistry()
		if err != nil {
			return materialProfileView{}, secretref.ErrUnavailable
		}
		plan, err := phase6security.BuildSlice6DesiredMaterialAccessV2(p)
		if err != nil {
			return materialProfileView{}, secretref.ErrUnavailable
		}
		view := materialViewV2(p)
		view.registry = registry
		view.materialPlan = plan
		return view, nil
	}
	if v2.Protocol != configProtocolV2 {
		return materialProfileView{}, secretref.ErrUnavailable
	}
	p, err := phase6security.VerifyFile(v2.SecurityProfilePath)
	if err != nil || p.ProfileDigest != v2.SecurityProfileDigest ||
		phase6security.VerifySlice6PrivateConfigPath(p, config.CredentialAgentID,
			phase6security.Slice6ProfileConfigFile, v2.SecurityProfilePath) != nil ||
		phase6security.VerifySlice6FinalGateProfile(p) != nil ||
		v2.CredentialMaxTTLSeconds < v2.CredentialTTLSeconds || v2.CredentialMaxTTLSeconds > 900 {
		return materialProfileView{}, secretref.ErrUnavailable
	}
	registry, err := p.PrincipalRegistry()
	if err != nil {
		return materialProfileView{}, secretref.ErrUnavailable
	}
	plan, err := phase6security.BuildSlice6DesiredMaterialAccess(p)
	if err != nil {
		return materialProfileView{}, secretref.ErrUnavailable
	}
	view := materialViewV1(p)
	view.registry = registry
	view.materialPlan = plan
	return view, nil
}

func loadMaterialProfileForVaultMTLS(config configDocument, v2 configDocumentV2) (materialProfileView, error) {
	if len(config.VaultCABundle) != 0 {
		return materialProfileView{}, vaultMTLSUnavailable("profile")
	}
	if config.Protocol == configProtocolV3 && v2.Protocol == configProtocolV3 {
		p, err := phase6security.VerifyFileV2(v2.SecurityProfilePath)
		if err != nil || p.ProfileDigest != v2.SecurityProfileDigest ||
			phase6security.VerifySlice6PrivateConfigPathV2(p, config.CredentialAgentID,
				phase6security.Slice6ProfileConfigFile, v2.SecurityProfilePath) != nil {
			return materialProfileView{}, vaultMTLSUnavailable("profile")
		}
		return materialViewV2(p), nil
	}
	if config.Protocol != configProtocolV2 || v2.Protocol != configProtocolV2 {
		return materialProfileView{}, vaultMTLSUnavailable("profile")
	}
	p, err := phase6security.VerifyFile(v2.SecurityProfilePath)
	if err != nil || phase6security.VerifySlice6FinalExternalDependencyClosure(p) != nil ||
		p.ProfileDigest != v2.SecurityProfileDigest ||
		phase6security.VerifySlice6PrivateConfigPath(p, config.CredentialAgentID,
			phase6security.Slice6ProfileConfigFile, v2.SecurityProfilePath) != nil {
		return materialProfileView{}, vaultMTLSUnavailable("profile")
	}
	return materialViewV1(p), nil
}

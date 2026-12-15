package main

import (
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const configProtocolV3 = "sandbox-runtime.workload-credential-controller-config.v3"

// credentialProfileView carries the validated fields shared by Profile (v2
// config protocol) and ProfileV2 (v3 config protocol). A rejected ProfileV2
// document never falls back to v1.
type credentialProfileView struct {
	ProfileDigest           string
	EnvironmentDigest       string
	PrincipalProfileDigest  string
	Principals              []securityprofile.Principal
	External                []securityprofile.ExternalService
	TrustEdges              []securityprofile.TrustEdge
	CertificateController   securityprofile.CertificateControllerAuthority
	CredentialIssuerSockets []securityprofile.CredentialIssuerSocketBinding
	registry                *securityprincipal.Registry
	materialPlan            []securityprofile.Slice6MaterialAccess
	issuerSocketForClient   func(string) (securityprofile.CredentialIssuerSocketBinding, securityprofile.Principal, securityprofile.Principal, error)
	edgeTrustAnchors        func(string) (securityprofile.TrustAnchor, securityprofile.TrustAnchor, error)
	consumerTrustAnchor     func(string, string, string) (securityprofile.TrustAnchor, error)
}

func credentialViewV1(p securityprofile.Profile) credentialProfileView {
	return credentialProfileView{
		ProfileDigest:           p.ProfileDigest,
		EnvironmentDigest:       p.EnvironmentDigest,
		PrincipalProfileDigest:  p.PrincipalProfileDigest,
		Principals:              p.Principals,
		External:                p.External,
		TrustEdges:              p.TrustEdges,
		CertificateController:   p.CertificateController,
		CredentialIssuerSockets: p.CredentialIssuerSockets,
		issuerSocketForClient:   p.CredentialIssuerSocketForClient,
		edgeTrustAnchors:        p.EdgeTrustAnchors,
		consumerTrustAnchor:     p.ConsumerTrustAnchor,
	}
}

func credentialViewV2(p securityprofile.ProfileV2) credentialProfileView {
	return credentialProfileView{
		ProfileDigest:           p.ProfileDigest,
		EnvironmentDigest:       p.EnvironmentDigest,
		PrincipalProfileDigest:  p.PrincipalProfileDigest,
		Principals:              p.Principals,
		External:                p.External,
		TrustEdges:              p.TrustEdges,
		CertificateController:   p.CertificateController,
		CredentialIssuerSockets: p.CredentialIssuerSockets,
		issuerSocketForClient:   p.CredentialIssuerSocketForClient,
		edgeTrustAnchors:        p.EdgeTrustAnchors,
		consumerTrustAnchor:     p.ConsumerTrustAnchor,
	}
}

func loadCredentialProfile(config configDocument) (credentialProfileView, error) {
	_, ledgerPath, ledgerErr := securityprofile.Slice6ControllerLedgerMount("workload-credential-controller")
	if ledgerErr != nil || config.LedgerPath != ledgerPath {
		return credentialProfileView{}, stageError("ledger-binding")
	}
	if config.Protocol == configProtocolV3 {
		p, err := securityprofile.VerifyFileV2(config.SecurityProfilePath)
		if err != nil || p.ProfileDigest != config.SecurityProfileDigest ||
			p.EnvironmentDigest != config.EnvironmentDigest || p.PrincipalProfileDigest != config.ProfileDigest ||
			!vaultTrustEdgeMatchesView(credentialViewV2(p), config.VaultEndpoint, config.VaultServerName) ||
			securityprofile.VerifySlice6PrivateConfigPathV2(p, "workload-credential-controller",
				securityprofile.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil {
			return credentialProfileView{}, stageError("security-profile")
		}
		if securityprofile.VerifySlice6ControllerLedgerMountsV2(p) != nil {
			return credentialProfileView{}, stageError("ledger-binding")
		}
		view := credentialViewV2(p)
		materialPlan, err := securityprofile.BuildSlice6DesiredMaterialAccessV2(p)
		if err != nil || !validateMaterialPolicyBindingsView(view, config.Policies, materialPlan) {
			return credentialProfileView{}, stageError("material-policy-binding")
		}
		registry, err := p.PrincipalRegistry()
		if err != nil {
			return credentialProfileView{}, stageError("profile-principal-registry")
		}
		view.registry = registry
		view.materialPlan = materialPlan
		return view, nil
	}

	p, err := securityprofile.VerifyFile(config.SecurityProfilePath)
	if err != nil || p.ProfileDigest != config.SecurityProfileDigest ||
		p.EnvironmentDigest != config.EnvironmentDigest || p.PrincipalProfileDigest != config.ProfileDigest ||
		!vaultTrustEdgeMatches(p, config.VaultEndpoint, config.VaultServerName) ||
		securityprofile.VerifySlice6PrivateConfigPath(p, "workload-credential-controller",
			securityprofile.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil {
		return credentialProfileView{}, stageError("security-profile")
	}
	if securityprofile.VerifySlice6ControllerLedgerMounts(p) != nil {
		return credentialProfileView{}, stageError("ledger-binding")
	}
	view := credentialViewV1(p)
	materialPlan, err := securityprofile.BuildSlice6DesiredMaterialAccess(p)
	if err != nil || !validateMaterialPolicyBindingsView(view, config.Policies, materialPlan) {
		return credentialProfileView{}, stageError("material-policy-binding")
	}
	registry, err := p.PrincipalRegistry()
	if err != nil {
		return credentialProfileView{}, stageError("profile-principal-registry")
	}
	view.registry = registry
	view.materialPlan = materialPlan
	return view, nil
}

package main

import (
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
)

const configProtocolV3 = "sandbox-runtime.workload-credential-controller-config.v3"

// credentialProfileView carries the validated fields shared by Profile (v2
// config protocol) and ProfileV2 (v3 config protocol). A rejected ProfileV2
// document never falls back to v1.
type credentialProfileView struct {
	ProfileDigest           string
	EnvironmentDigest       string
	PrincipalProfileDigest  string
	Principals              []phase6security.Principal
	External                []phase6security.ExternalService
	TrustEdges              []phase6security.TrustEdge
	CertificateController   phase6security.CertificateControllerAuthority
	CredentialIssuerSockets []phase6security.CredentialIssuerSocketBinding
	registry                *securityprincipal.Registry
	materialPlan            []phase6security.Slice6MaterialAccess
	issuerSocketForClient   func(string) (phase6security.CredentialIssuerSocketBinding, phase6security.Principal, phase6security.Principal, error)
	edgeTrustAnchors        func(string) (phase6security.TrustAnchor, phase6security.TrustAnchor, error)
	consumerTrustAnchor     func(string, string, string) (phase6security.TrustAnchor, error)
}

func credentialViewV1(p phase6security.Profile) credentialProfileView {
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

func credentialViewV2(p phase6security.ProfileV2) credentialProfileView {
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
	_, ledgerPath, ledgerErr := phase6security.Slice6ControllerLedgerMount("workload-credential-controller")
	if ledgerErr != nil || config.LedgerPath != ledgerPath {
		return credentialProfileView{}, stageError("ledger-binding")
	}
	if config.Protocol == configProtocolV3 {
		p, err := phase6security.VerifyFileV2(config.SecurityProfilePath)
		if err != nil || p.ProfileDigest != config.SecurityProfileDigest ||
			p.EnvironmentDigest != config.EnvironmentDigest || p.PrincipalProfileDigest != config.ProfileDigest ||
			!vaultTrustEdgeMatchesView(credentialViewV2(p), config.VaultEndpoint, config.VaultServerName) ||
			phase6security.VerifySlice6PrivateConfigPathV2(p, "workload-credential-controller",
				phase6security.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil {
			return credentialProfileView{}, stageError("security-profile")
		}
		if phase6security.VerifySlice6ControllerLedgerMountsV2(p) != nil {
			return credentialProfileView{}, stageError("ledger-binding")
		}
		view := credentialViewV2(p)
		materialPlan, err := phase6security.BuildSlice6DesiredMaterialAccessV2(p)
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

	p, err := phase6security.VerifyFile(config.SecurityProfilePath)
	if err != nil || p.ProfileDigest != config.SecurityProfileDigest ||
		p.EnvironmentDigest != config.EnvironmentDigest || p.PrincipalProfileDigest != config.ProfileDigest ||
		!vaultTrustEdgeMatches(p, config.VaultEndpoint, config.VaultServerName) ||
		phase6security.VerifySlice6PrivateConfigPath(p, "workload-credential-controller",
			phase6security.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil {
		return credentialProfileView{}, stageError("security-profile")
	}
	if phase6security.VerifySlice6ControllerLedgerMounts(p) != nil {
		return credentialProfileView{}, stageError("ledger-binding")
	}
	view := credentialViewV1(p)
	materialPlan, err := phase6security.BuildSlice6DesiredMaterialAccess(p)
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

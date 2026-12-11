package main

import (
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/phase6tls"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

const configProtocolV4 = "sandbox-runtime.egress-policy-broker-config.v4"

// brokerProfileView holds the validated Profile (v3 protocol) or ProfileV2
// (v4 protocol) fields without allowing silent fallback from v2 to v1.
type brokerProfileView struct {
	v1                     *phase6security.Profile
	v2                     *phase6security.ProfileV2
	ProfileDigest          string
	EnvironmentDigest      string
	PrincipalProfileDigest string
	Principals             []phase6security.Principal
	External               []phase6security.ExternalService
	TrustEdges             []phase6security.TrustEdge
	EgressPolicies         []phase6security.EgressPolicy
}

func brokerViewV1(p phase6security.Profile) brokerProfileView {
	return brokerProfileView{
		v1:                     &p,
		ProfileDigest:          p.ProfileDigest,
		EnvironmentDigest:      p.EnvironmentDigest,
		PrincipalProfileDigest: p.PrincipalProfileDigest,
		Principals:             p.Principals,
		External:               p.External,
		TrustEdges:             p.TrustEdges,
		EgressPolicies:         p.EgressPolicies,
	}
}

func brokerViewV2(p phase6security.ProfileV2) brokerProfileView {
	return brokerProfileView{
		v2:                     &p,
		ProfileDigest:          p.ProfileDigest,
		EnvironmentDigest:      p.EnvironmentDigest,
		PrincipalProfileDigest: p.PrincipalProfileDigest,
		Principals:             p.Principals,
		External:               p.External,
		TrustEdges:             p.TrustEdges,
		EgressPolicies:         p.EgressPolicies,
	}
}

func loadBrokerProfile(config configDocument) (brokerProfileView, phase6security.EgressPolicy, error) {
	var profilePolicy phase6security.EgressPolicy
	if config.Protocol == configProtocolV4 {
		p, err := phase6security.VerifyFileV2(config.SecurityProfilePath)
		if err != nil {
			return brokerProfileView{}, phase6security.EgressPolicy{}, stageError("security-profile")
		}
		for _, policy := range p.EgressPolicies {
			if policy.ID == config.PolicyID {
				profilePolicy = policy
			}
		}
		if profilePolicy.ID == "" {
			return brokerProfileView{}, phase6security.EgressPolicy{}, stageError("policy")
		}
		if phase6security.VerifySlice6PrivateConfigPathV2(p, profilePolicy.Broker,
			phase6security.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil ||
			phase6security.VerifySlice6PrivateConfigPathV2(p, profilePolicy.Broker,
				phase6security.Slice6PeerCRLRoleFile, config.PeerCRLRoleFile) != nil {
			return brokerProfileView{}, phase6security.EgressPolicy{}, stageError("private-config")
		}
		return brokerViewV2(p), profilePolicy, nil
	}

	p, err := phase6security.VerifyFile(config.SecurityProfilePath)
	if err != nil {
		return brokerProfileView{}, phase6security.EgressPolicy{}, stageError("security-profile")
	}
	for _, policy := range p.EgressPolicies {
		if policy.ID == config.PolicyID {
			profilePolicy = policy
		}
	}
	if profilePolicy.ID == "" {
		return brokerProfileView{}, phase6security.EgressPolicy{}, stageError("policy")
	}
	if phase6security.VerifySlice6PrivateConfigPath(p, profilePolicy.Broker,
		phase6security.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil ||
		phase6security.VerifySlice6PrivateConfigPath(p, profilePolicy.Broker,
			phase6security.Slice6PeerCRLRoleFile, config.PeerCRLRoleFile) != nil {
		return brokerProfileView{}, phase6security.EgressPolicy{}, stageError("private-config")
	}
	return brokerViewV1(p), profilePolicy, nil
}

func (v brokerProfileView) tlsAgentForSubject(name string) (phase6security.TLSAgentBinding, phase6security.Principal, phase6security.Principal, error) {
	if v.v2 != nil {
		return v.v2.TLSAgentForSubject(name)
	}
	return v.v1.TLSAgentForSubject(name)
}

func (v brokerProfileView) verifyPeerCRLRoleFile(path, mappingDigest, roleDigest, principalDigest string) (phase6security.PeerCRLRoleDocument, error) {
	if v.v2 != nil {
		return phase6security.VerifyPeerCRLRoleFileV2(path, *v.v2, mappingDigest, roleDigest, principalDigest)
	}
	doc, err := phase6security.VerifyPeerCRLRoleFile(path, *v.v1, mappingDigest, roleDigest)
	if err != nil || doc.LocalPrincipalDigest != principalDigest {
		return phase6security.PeerCRLRoleDocument{}, phase6security.ErrInvalidProfile
	}
	return doc, nil
}

func (v brokerProfileView) brokerBoundaryForPolicy(policyID string) (phase6security.TrustEdge, phase6security.Principal, phase6security.Principal, phase6security.Network, error) {
	if v.v2 != nil {
		return v.v2.BrokerBoundaryForPolicy(policyID)
	}
	return v.v1.BrokerBoundaryForPolicy(policyID)
}

func (v brokerProfileView) edgeTrustAnchors(edgeID string) (phase6security.TrustAnchor, phase6security.TrustAnchor, error) {
	if v.v2 != nil {
		return v.v2.EdgeTrustAnchors(edgeID)
	}
	return v.v1.EdgeTrustAnchors(edgeID)
}

func (v brokerProfileView) newPeerCRLGuard(role phase6security.PeerCRLRoleDocument, mappingDigest, roleDigest, edgeID, principalDigest, direction string,
	client *workloadtlsagent.Client, timeout time.Duration, now func() time.Time) (*phase6tls.PeerCRLGuard, error) {
	if v.v2 != nil {
		return phase6tls.NewPeerCRLGuardV2(*v.v2, role, mappingDigest, roleDigest, edgeID, principalDigest, direction, client, timeout, now)
	}
	return phase6tls.NewPeerCRLGuard(*v.v1, role, edgeID, principalDigest, direction, client, timeout, now)
}

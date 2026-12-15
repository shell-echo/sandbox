package main

import (
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/internaltls"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

const configProtocolV4 = "sandbox-runtime.egress-policy-broker-config.v4"

// brokerProfileView holds the validated Profile (v3 protocol) or ProfileV2
// (v4 protocol) fields without allowing silent fallback from v2 to v1.
type brokerProfileView struct {
	v1                     *securityprofile.Profile
	v2                     *securityprofile.ProfileV2
	ProfileDigest          string
	EnvironmentDigest      string
	PrincipalProfileDigest string
	Principals             []securityprofile.Principal
	External               []securityprofile.ExternalService
	TrustEdges             []securityprofile.TrustEdge
	EgressPolicies         []securityprofile.EgressPolicy
}

func brokerViewV1(p securityprofile.Profile) brokerProfileView {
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

func brokerViewV2(p securityprofile.ProfileV2) brokerProfileView {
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

func loadBrokerProfile(config configDocument) (brokerProfileView, securityprofile.EgressPolicy, error) {
	var profilePolicy securityprofile.EgressPolicy
	if config.Protocol == configProtocolV4 {
		p, err := securityprofile.VerifyFileV2(config.SecurityProfilePath)
		if err != nil {
			return brokerProfileView{}, securityprofile.EgressPolicy{}, stageError("security-profile")
		}
		for _, policy := range p.EgressPolicies {
			if policy.ID == config.PolicyID {
				profilePolicy = policy
			}
		}
		if profilePolicy.ID == "" {
			return brokerProfileView{}, securityprofile.EgressPolicy{}, stageError("policy")
		}
		if securityprofile.VerifySlice6PrivateConfigPathV2(p, profilePolicy.Broker,
			securityprofile.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil ||
			securityprofile.VerifySlice6PrivateConfigPathV2(p, profilePolicy.Broker,
				securityprofile.Slice6PeerCRLRoleFile, config.PeerCRLRoleFile) != nil {
			return brokerProfileView{}, securityprofile.EgressPolicy{}, stageError("private-config")
		}
		return brokerViewV2(p), profilePolicy, nil
	}

	p, err := securityprofile.VerifyFile(config.SecurityProfilePath)
	if err != nil {
		return brokerProfileView{}, securityprofile.EgressPolicy{}, stageError("security-profile")
	}
	for _, policy := range p.EgressPolicies {
		if policy.ID == config.PolicyID {
			profilePolicy = policy
		}
	}
	if profilePolicy.ID == "" {
		return brokerProfileView{}, securityprofile.EgressPolicy{}, stageError("policy")
	}
	if securityprofile.VerifySlice6PrivateConfigPath(p, profilePolicy.Broker,
		securityprofile.Slice6ProfileConfigFile, config.SecurityProfilePath) != nil ||
		securityprofile.VerifySlice6PrivateConfigPath(p, profilePolicy.Broker,
			securityprofile.Slice6PeerCRLRoleFile, config.PeerCRLRoleFile) != nil {
		return brokerProfileView{}, securityprofile.EgressPolicy{}, stageError("private-config")
	}
	return brokerViewV1(p), profilePolicy, nil
}

func (v brokerProfileView) tlsAgentForSubject(name string) (securityprofile.TLSAgentBinding, securityprofile.Principal, securityprofile.Principal, error) {
	if v.v2 != nil {
		return v.v2.TLSAgentForSubject(name)
	}
	return v.v1.TLSAgentForSubject(name)
}

func (v brokerProfileView) verifyPeerCRLRoleFile(path, mappingDigest, roleDigest, principalDigest string) (securityprofile.PeerCRLRoleDocument, error) {
	if v.v2 != nil {
		return securityprofile.VerifyPeerCRLRoleFileV2(path, *v.v2, mappingDigest, roleDigest, principalDigest)
	}
	doc, err := securityprofile.VerifyPeerCRLRoleFile(path, *v.v1, mappingDigest, roleDigest)
	if err != nil || doc.LocalPrincipalDigest != principalDigest {
		return securityprofile.PeerCRLRoleDocument{}, securityprofile.ErrInvalidProfile
	}
	return doc, nil
}

func (v brokerProfileView) brokerBoundaryForPolicy(policyID string) (securityprofile.TrustEdge, securityprofile.Principal, securityprofile.Principal, securityprofile.Network, error) {
	if v.v2 != nil {
		return v.v2.BrokerBoundaryForPolicy(policyID)
	}
	return v.v1.BrokerBoundaryForPolicy(policyID)
}

func (v brokerProfileView) edgeTrustAnchors(edgeID string) (securityprofile.TrustAnchor, securityprofile.TrustAnchor, error) {
	if v.v2 != nil {
		return v.v2.EdgeTrustAnchors(edgeID)
	}
	return v.v1.EdgeTrustAnchors(edgeID)
}

func (v brokerProfileView) newPeerCRLGuard(role securityprofile.PeerCRLRoleDocument, mappingDigest, roleDigest, edgeID, principalDigest, direction string,
	client *workloadtlsagent.Client, timeout time.Duration, now func() time.Time) (*internaltls.PeerCRLGuard, error) {
	if v.v2 != nil {
		return internaltls.NewPeerCRLGuardV2(*v.v2, role, mappingDigest, roleDigest, edgeID, principalDigest, direction, client, timeout, now)
	}
	return internaltls.NewPeerCRLGuard(*v.v1, role, edgeID, principalDigest, direction, client, timeout, now)
}

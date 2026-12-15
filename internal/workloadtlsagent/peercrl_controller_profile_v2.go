package workloadtlsagent

import (
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func NewControllerPeerCRLProviderV2(profile securityprofile.ProfileV2, sources securityprofile.PeerCRLSources,
	expectedMappingDigest, subjectDigest string, client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	return newControllerPeerCRLProviderV2(profile, sources, expectedMappingDigest, subjectDigest, "", client, now)
}

func NewPostgresControllerPeerCRLProviderV2(profile securityprofile.ProfileV2, sources securityprofile.PeerCRLSources,
	expectedMappingDigest, owner, subjectDigest string, client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	if owner == "" {
		return nil, ErrUnavailable
	}
	return newControllerPeerCRLProviderV2(profile, sources, expectedMappingDigest, subjectDigest, owner, client, now)
}

func newControllerPeerCRLProviderV2(profile securityprofile.ProfileV2, sources securityprofile.PeerCRLSources,
	expectedMappingDigest, subjectDigest, postgresOwner string, client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	if client == nil || now == nil || now().IsZero() {
		return nil, ErrUnavailable
	}
	privateProfile, _, identity, err := securityprofile.CompilePrivatePeerCRLAuthorizerV2(profile, sources, expectedMappingDigest)
	if err != nil {
		return nil, ErrUnavailable
	}
	return newControllerPeerCRLProviderFromSnapshot(privateProfile.ProfileDigest, privateProfile.TLSAgentBindings,
		identity, subjectDigest, postgresOwner, client, now)
}

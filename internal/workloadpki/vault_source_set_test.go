package workloadpki

import (
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestVaultPeerSourcesRequireExactSet(t *testing.T) {
	general := securityprofile.PeerCRLSource{ID: "general-peer", Mount: "pki",
		IssuerID: "11111111-1111-4111-8111-111111111111", IssuerDigest: "sha256:" + strings.Repeat("a", 64)}
	broker := securityprofile.PeerCRLSource{ID: "broker-peer", Mount: "pki",
		IssuerID: "22222222-2222-4222-8222-222222222222", IssuerDigest: "sha256:" + strings.Repeat("b", 64)}
	client := &VaultClient{requireImmediateCompleteCRL: true, peerIssuerSources: map[string]VaultPeerIssuerSource{}}
	for _, source := range []securityprofile.PeerCRLSource{general, broker} {
		client.peerIssuerSources[source.ID] = VaultPeerIssuerSource{SourceID: source.ID,
			Mount: source.Mount, IssuerID: source.IssuerID, IssuerDigest: source.IssuerDigest}
	}
	for _, sources := range [][]securityprofile.PeerCRLSource{{general, broker}, {broker, general}} {
		if err := client.ValidatePeerSources(sources); err != nil {
			t.Fatal("exact source set rejected", err)
		}
	}
	for name, sources := range map[string][]securityprofile.PeerCRLSource{
		"duplicate general omits broker": {general, general},
		"duplicate broker omits general": {broker, broker},
		"missing":                        {general},
		"extra":                          {general, broker, general},
	} {
		t.Run(name, func(t *testing.T) {
			if client.ValidatePeerSources(sources) == nil {
				t.Fatal("non-exact source set accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*securityprofile.PeerCRLSource){
		"id":     func(s *securityprofile.PeerCRLSource) { s.ID = "unknown" },
		"mount":  func(s *securityprofile.PeerCRLSource) { s.Mount = "other" },
		"issuer": func(s *securityprofile.PeerCRLSource) { s.IssuerID = broker.IssuerID },
		"digest": func(s *securityprofile.PeerCRLSource) { s.IssuerDigest = broker.IssuerDigest },
	} {
		t.Run(name, func(t *testing.T) {
			changed := general
			mutate(&changed)
			if client.ValidatePeerSources([]securityprofile.PeerCRLSource{changed, broker}) == nil {
				t.Fatal("source identity drift accepted")
			}
		})
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/internaltls"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type recordingDNSDeadlineConn struct {
	net.Conn
	deadline, readDeadline, writeDeadline time.Time
}

func (c *recordingDNSDeadlineConn) SetDeadline(value time.Time) error {
	c.deadline = value
	return nil
}

func (c *recordingDNSDeadlineConn) SetReadDeadline(value time.Time) error {
	c.readDeadline = value
	return nil
}

func (c *recordingDNSDeadlineConn) SetWriteDeadline(value time.Time) error {
	c.writeDeadline = value
	return nil
}

func TestGuardedDNSConnectionNeverExtendsProfileLifetime(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	recording := &recordingDNSDeadlineConn{Conn: left}
	expires := time.Now().Add(time.Minute)
	connection := &guardedDNSConn{Conn: recording, guard: new(internaltls.PeerCRLGuard), expiresAt: expires}
	later := expires.Add(time.Hour)
	if connection.SetDeadline(later) != nil || connection.SetReadDeadline(later) != nil ||
		connection.SetWriteDeadline(later) != nil || recording.deadline != expires ||
		recording.readDeadline != expires || recording.writeDeadline != expires {
		t.Fatal("resolver extended a profile-bounded DNS connection")
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDNSConfigMustMatchExternalIdentityAndNumericEndpoint(t *testing.T) {
	address, err := securityprofile.Slice6DesiredServiceEndpointAddress("service-product-dns", "dns")
	if err != nil {
		t.Fatal(err)
	}
	address += ":853"
	profile := securityprofile.Profile{
		External: []securityprofile.ExternalService{{Name: "dns", URI: "spiffe://example.test/dns", DNSNames: []string{"dns.example.test"}, IdentityDigest: "identity-digest"}},
		TrustEdges: []securityprofile.TrustEdge{{ID: "egress-dns", From: "egress-broker-product", To: "dns", CrossDomain: true,
			ExternalIdentityDigest: "identity-digest", Protocol: "dns_tcp", Authentication: "mtls", Port: 853}},
	}
	if _, ok := validateDNSConfig(profile, "egress-broker-product", "dns.example.test", address); !ok {
		t.Fatal("exact DNS identity and numeric endpoint rejected")
	}
	for name, change := range map[string]func(*securityprofile.Profile, *string, *string){
		"wrong SAN":            func(_ *securityprofile.Profile, serverName, _ *string) { *serverName = "attacker.example.test" },
		"DNS bootstrap bypass": func(_ *securityprofile.Profile, _, address *string) { *address = "dns.example.test:853" },
		"wrong port":           func(_ *securityprofile.Profile, _, address *string) { *address = "192.0.2.53:53" },
		"other numeric IP":     func(_ *securityprofile.Profile, _, address *string) { *address = "192.0.2.53:853" },
		"edge identity drift":  func(p *securityprofile.Profile, _, _ *string) { p.TrustEdges[0].ExternalIdentityDigest = "other" },
		"extra SAN": func(p *securityprofile.Profile, _, _ *string) {
			p.External[0].DNSNames = append(p.External[0].DNSNames, "extra.example.test")
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := profile
			candidate.External = append([]securityprofile.ExternalService(nil), profile.External...)
			candidate.TrustEdges = append([]securityprofile.TrustEdge(nil), profile.TrustEdges...)
			serverName, candidateAddress := "dns.example.test", address
			change(&candidate, &serverName, &candidateAddress)
			if _, ok := validateDNSConfig(candidate, "egress-broker-product", serverName, candidateAddress); ok {
				t.Fatal("DNS identity/endpoint drift accepted")
			}
		})
	}
}

func TestConfigRequiresBoundedOperatorPolicyState(t *testing.T) {
	valid := func() configDocument {
		return configDocument{Protocol: configProtocol, SecurityProfilePath: "/private/profile.json",
			PeerCRLRoleFile: "/private/peer-crl-role.json", PeerCRLRoleDigest: "sha256:" + string(bytes.Repeat([]byte{'a'}, 64)),
			PeerCRLSourceMappingDigest: "sha256:" + string(bytes.Repeat([]byte{'b'}, 64)), PolicyID: "product-egress",
			ListenAddress: "127.0.0.1:8443", DNSAddress: "192.0.2.53:853", DNSServerName: "dns.example.test",
			MaxConnections: 4, ReplayCapacity: 16, OperationTimeoutSeconds: 5,
			PolicyStateKeyID: "operator-1", PolicyStatePublicKey: make([]byte, 32), PolicyCurrentPollMillis: 1000,
			PolicyAuthoritySocket: "/private/authority/current.sock", PolicyAuthorityUID: 501,
			PolicyAuthorityGID: 502, PolicyBrokerGID: 503, PolicyAuthorityTimeoutMS: 1000}
	}
	encode := func(value configDocument) []byte {
		t.Helper()
		document, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	if _, err := decodeConfig(encode(valid())); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*configDocument){
		"v2 downgrade":          func(c *configDocument) { c.Protocol = "sandbox-runtime.egress-policy-broker-config.v2" },
		"missing peer role":     func(c *configDocument) { c.PeerCRLRoleFile = "" },
		"wrong peer digest":     func(c *configDocument) { c.PeerCRLRoleDigest = "sha256:ABC" },
		"same profile and role": func(c *configDocument) { c.PeerCRLRoleFile = c.SecurityProfilePath },
		"wrong key":             func(c *configDocument) { c.PolicyStatePublicKey = nil },
		"slow polling":          func(c *configDocument) { c.PolicyCurrentPollMillis = 1001 },
		"missing authority":     func(c *configDocument) { c.PolicyAuthoritySocket = "" },
		"relative authority":    func(c *configDocument) { c.PolicyAuthoritySocket = "authority.sock" },
		"slow attestation":      func(c *configDocument) { c.PolicyAuthorityTimeoutMS = 5001 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid()
			change(&candidate)
			if _, err := decodeConfig(encode(candidate)); err == nil {
				t.Fatal("unsafe policy-state config accepted")
			}
		})
	}
	document := encode(valid())
	for name, candidate := range map[string][]byte{
		"unknown":      bytes.Replace(document, []byte(`"protocol":`), []byte(`"extra":true,"protocol":`), 1),
		"duplicate":    bytes.Replace(document, []byte(`"protocol":`), []byte(`"protocol":"x","protocol":`), 1),
		"noncanonical": append([]byte(" "), document...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeConfig(candidate); err == nil {
				t.Fatal("noncanonical config accepted")
			}
		})
	}
}

func TestBrokerPolicyAuthorityConfigMustMatchProfile(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	config := configDocument{PolicyAuthoritySocket: "/run/egress-authority/current.sock", PolicyStateKeyID: "operator-product-1",
		PolicyStatePublicKey: key, PolicyAuthorityUID: 20001, PolicyAuthorityGID: 30001, PolicyBrokerGID: 30000,
		PolicyCurrentPollMillis: 500, PolicyAuthorityTimeoutMS: 1000}
	broker := securityprofile.Principal{Name: "egress-broker-product", GID: 30000}
	authority := securityprofile.Principal{Name: "egress-policy-authority-product", Kind: "controller", UID: 20001,
		GID: 30001, PrincipalDigest: "authority-digest"}
	profile := securityprofile.Profile{Principals: []securityprofile.Principal{broker, authority}}
	policy := securityprofile.EgressPolicy{Authority: securityprofile.PolicyAuthority{DeploymentName: authority.Name,
		PrincipalDigest: authority.PrincipalDigest, KeyID: config.PolicyStateKeyID,
		PublicKeyDigest: securityprofile.OperatorPublicKeyDigest(key),
		SocketDirectory: "/run/egress-authority", PollMillis: 500, CurrentTimeoutMS: 1000}}
	if !validatePolicyAuthorityConfig(profile, policy, broker, config) {
		t.Fatal("exact broker authority config rejected")
	}
	for name, change := range map[string]func(*configDocument){
		"socket":        func(c *configDocument) { c.PolicyAuthoritySocket = "/run/other/current.sock" },
		"poll":          func(c *configDocument) { c.PolicyCurrentPollMillis++ },
		"key":           func(c *configDocument) { c.PolicyStatePublicKey = bytes.Repeat([]byte{8}, 32) },
		"authority UID": func(c *configDocument) { c.PolicyAuthorityUID++ },
		"broker GID":    func(c *configDocument) { c.PolicyBrokerGID++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := config
			change(&candidate)
			if validatePolicyAuthorityConfig(profile, policy, broker, candidate) {
				t.Fatal("broker authority drift accepted")
			}
		})
	}
}

func TestBrokerTLSAgentConfigMustMatchProfile(t *testing.T) {
	broker := securityprofile.Principal{Name: "egress-broker-product", PrincipalDigest: "broker-digest", GID: 30001}
	subject := broker
	agent := securityprofile.Principal{Name: "egress-broker-product-tls-agent", Kind: "tls_agent", PrincipalDigest: "agent-digest",
		UID: 20001, GID: 30002}
	binding := securityprofile.TLSAgentBinding{AgentDeployment: agent.Name, AgentPrincipalDigest: agent.PrincipalDigest,
		SubjectDeployment: broker.Name, SubjectPrincipalDigest: broker.PrincipalDigest,
		AgentUID: 20001, AgentGID: 30002, SubjectGID: broker.GID, SocketPath: "/run/tls/egress-broker-product-tls-agent/signer.sock"}
	config := configDocument{TLSAgentSocket: binding.SocketPath, TLSAgentExpectedUID: binding.AgentUID, TLSAgentExpectedGID: binding.AgentGID}
	if !matchesTLSAgentConfig(binding, agent, subject, broker, config) {
		t.Fatal("exact broker TLS-agent binding rejected")
	}
	for name, change := range map[string]func(*configDocument){
		"socket":    func(c *configDocument) { c.TLSAgentSocket += "-other" },
		"agent UID": func(c *configDocument) { c.TLSAgentExpectedUID++ },
		"agent GID": func(c *configDocument) { c.TLSAgentExpectedGID++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := config
			change(&candidate)
			if matchesTLSAgentConfig(binding, agent, subject, broker, candidate) {
				t.Fatal("broker TLS-agent drift accepted")
			}
		})
	}
	broker.GID++
	if matchesTLSAgentConfig(binding, agent, subject, broker, config) {
		t.Fatal("broker GID substitution accepted")
	}
}

func TestBrokerListenerMustMatchClosedProfile(t *testing.T) {
	broker := securityprofile.Principal{Listeners: []securityprofile.Listener{
		{Name: "egress", Protocol: "tcp", Port: 8443, Exposure: "trust_edge"}}}
	if !validateBrokerListenConfig(broker, "10.28.0.3:8443") {
		t.Fatal("bound egress listener rejected")
	}
	for _, address := range []string{"127.0.0.1:8443", "0.0.0.0:8443", "10.28.0.3:9443", "[::]:8443", "broker.test:8443", "10.28.0.3:0"} {
		if validateBrokerListenConfig(broker, address) {
			t.Fatalf("listener drift %q accepted", address)
		}
	}
	broker.Listeners = append(broker.Listeners, securityprofile.Listener{Name: "extra", Protocol: "tcp", Port: 9443, Exposure: "public"})
	if validateBrokerListenConfig(broker, "10.28.0.3:8443") {
		t.Fatal("extra listener accepted")
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
)

func TestControllerShutdownErrorKeepsDrainAndRevokeFailures(t *testing.T) {
	failed := errors.New("private backend diagnostic")
	const unavailable = ": workload certificate authority unavailable"
	for _, tc := range []struct {
		name                    string
		normal, drained         bool
		serve, certificate, pki error
		want                    string
	}{
		{name: "clean shutdown", normal: true, drained: true},
		{name: "canceled serve", drained: true, serve: context.Canceled},
		{name: "only credential revoke", normal: true, drained: true, pki: failed,
			want: "stage credential-revoke" + unavailable},
		{name: "incomplete drain and credential revoke", normal: true, pki: failed,
			want: "stage managed-run-drain" + unavailable + "\nstage credential-revoke" + unavailable},
		{name: "certificate revoke after cancellation", drained: true, serve: context.Canceled, certificate: failed,
			want: "stage managed-certificate-revoke" + unavailable},
		{name: "both revocations fail", normal: true, drained: true, certificate: failed, pki: failed,
			want: "stage managed-certificate-revoke" + unavailable + "\nstage credential-revoke" + unavailable},
		{name: "serve and credential revoke", drained: true, serve: failed, pki: failed,
			want: "stage serve" + unavailable + "\nstage credential-revoke" + unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := controllerShutdownError(tc.normal, tc.drained, tc.serve, tc.certificate, tc.pki)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected shutdown error: %v", err)
				}
			} else if !errors.Is(err, workloadpki.ErrUnavailable) || err.Error() != tc.want {
				t.Fatalf("shutdown error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestControllerShutdownKeepsBufferedListenerFailure(t *testing.T) {
	failed := errors.New("listener failed before stop")
	completed := make(chan error, 3)
	completed <- context.Canceled
	completed <- failed
	completed <- context.Canceled
	if err := collectControllerServeError(context.Canceled, completed); err != failed || len(completed) != 0 {
		t.Fatal("shutdown lost the queued non-cancellation failure")
	}
	completed <- context.Canceled
	if err := collectControllerServeError(nil, completed); err != nil {
		t.Fatal("shutdown accepted a cancellation as a listener failure")
	}
}

func TestReadBoundedAcceptsOnlyPrivateRegularDescriptorAtStart(t *testing.T) {
	file, err := os.CreateTemp("/tmp", "certificate-controller-secret-")
	if err != nil {
		t.Fatal(err)
	}
	name := file.Name()
	t.Cleanup(func() { _ = os.Remove(name) })
	t.Cleanup(func() { _ = file.Close() })
	if err := file.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	descriptor, err := syscall.Dup(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	value, err := readBounded(uintptr(descriptor), "test-secret", 32)
	if err != nil || string(value) != "secret" {
		t.Fatalf("readBounded() = %q, %v", value, err)
	}
	clear(value)
	if _, err := file.Seek(1, 0); err != nil {
		t.Fatal(err)
	}
	descriptor, err = syscall.Dup(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(uintptr(descriptor), "offset-secret", 32); !errors.Is(err, workloadpki.ErrUnavailable) {
		t.Fatalf("offset descriptor error = %v", err)
	}
	if err := file.Chmod(0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	descriptor, err = syscall.Dup(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(uintptr(descriptor), "public-secret", 32); !errors.Is(err, workloadpki.ErrUnavailable) {
		t.Fatalf("public descriptor error = %v", err)
	}
}

func TestVaultEndpointMustMatchDeclaredTrustEdge(t *testing.T) {
	profile := securityprofile.Profile{
		External: []securityprofile.ExternalService{{Name: "vault", URI: "spiffe://sandbox-runtime.test/external/vault",
			DNSNames: []string{"vault.sandbox-runtime.test"}}},
		TrustEdges: []securityprofile.TrustEdge{{ID: "certificate-vault", From: "certificate-controller", To: "vault",
			Protocol: "https", Authentication: "mtls", Port: 8200, ToURI: "spiffe://sandbox-runtime.test/external/vault"}},
	}
	if !vaultTrustEdgeMatches(profile, "https://vault.sandbox-runtime.test:8200", "vault.sandbox-runtime.test") {
		t.Fatal("declared Vault endpoint rejected")
	}
	for _, endpoint := range []string{"https://other.test:8200", "https://vault.sandbox-runtime.test:8300",
		"http://vault.sandbox-runtime.test:8200", "https://vault.sandbox-runtime.test:8200/other",
		"https://vault.sandbox-runtime.test:8200?", "https://vault.sandbox-runtime.test:8200/%2f"} {
		if vaultTrustEdgeMatches(profile, endpoint, "vault.sandbox-runtime.test") {
			t.Fatalf("Vault endpoint drift accepted: %s", endpoint)
		}
	}
}

func TestControllerRequiresCompleteProfileBoundBrokerAgentInventory(t *testing.T) {
	responsePublic := bytes.Repeat([]byte{3}, 32)
	managedPublic := bytes.Repeat([]byte{4}, 32)
	agentPublic := bytes.Repeat([]byte{5}, 32)
	controllerIdentity := securityprincipal.Principal{Name: "certificate_controller", PrincipalDigest: "controller-digest"}
	agentIdentity := securityprincipal.Principal{Name: "product_egress_broker_tls_agent", PrincipalDigest: "agent-digest"}
	brokerIdentity := securityprincipal.Principal{Name: "product_egress_broker", PrincipalDigest: "broker-digest"}
	postgresAgentIdentity := securityprincipal.Principal{Name: "provider_tls_agent", PrincipalDigest: "postgres-agent-digest"}
	credentialIdentity := securityprincipal.Principal{Name: "credential_controller", PrincipalDigest: "credential-controller-digest"}
	providerIdentity := securityprincipal.Principal{Name: "provider", PrincipalDigest: "provider-digest"}
	postgresPublic := bytes.Repeat([]byte{6}, 32)
	credentialPublic := bytes.Repeat([]byte{7}, 32)
	controllerTLS := securityprofile.TLSIdentity{TrustDomain: "sandbox.test", URI: "spiffe://sandbox.test/certificate-controller",
		Usages: []string{"client_auth"}, TTLSeconds: 600, RotateAfterSeconds: 300, OverlapSeconds: 30,
		RevocationMaxStalenessSeconds: 10}
	brokerTLS := securityprofile.TLSIdentity{TrustDomain: "sandbox.test", URI: "spiffe://sandbox.test/egress-broker",
		Usages: []string{"client_auth", "server_auth"}, TTLSeconds: 600, RotateAfterSeconds: 300, OverlapSeconds: 30,
		RevocationMaxStalenessSeconds: 10}
	controller := securityprofile.Principal{Name: "certificate-controller", UID: uint32(os.Getuid()), GID: uint32(os.Getgid()),
		AuthorizationPrincipal: &controllerIdentity, TLS: &controllerTLS}
	agent := securityprofile.Principal{Name: "egress-broker-product-tls-agent", UID: 20001, GID: 30001,
		AuthorizationPrincipal: &agentIdentity}
	broker := securityprofile.Principal{Name: "egress-broker-product", AuthorizationPrincipal: &brokerIdentity, TLS: &brokerTLS}
	providerTLS := securityprofile.TLSIdentity{TrustDomain: "sandbox.test", URI: "spiffe://sandbox.test/provider-browser-runtime",
		DNSNames: []string{"provider-browser.sandbox.test"}, Usages: []string{"client_auth", "server_auth"},
		TTLSeconds: 600, RotateAfterSeconds: 300, OverlapSeconds: 30, RevocationMaxStalenessSeconds: 10}
	provider := securityprofile.Principal{Name: "provider-browser-runtime", AuthorizationPrincipal: &providerIdentity, TLS: &providerTLS}
	postgresAgent := securityprofile.Principal{Name: "provider-browser-postgres-tls-agent", UID: 20011, GID: 30011,
		AuthorizationPrincipal: &postgresAgentIdentity}
	credentialTLS := securityprofile.TLSIdentity{TrustDomain: "sandbox.test", URI: "spiffe://sandbox.test/workload-credential-controller",
		Usages: []string{"client_auth"}, TTLSeconds: 600, RotateAfterSeconds: 300, OverlapSeconds: 30,
		RevocationMaxStalenessSeconds: 10}
	credential := securityprofile.Principal{Name: "workload-credential-controller", UID: 20021, GID: 30021,
		AuthorizationPrincipal: &credentialIdentity, TLS: &credentialTLS}
	authority := securityprofile.CertificateControllerAuthority{DeploymentName: controller.Name, UID: controller.UID, GID: controller.GID,
		ResponseKeyID: "controller-response", ResponsePublicKeyDigest: securityprofile.CertificateControllerPublicKeyDigest(responsePublic),
		ManagedPolicyID: "managed-policy", ManagedVaultRole: "managed-vault",
		ManagedRequestKeyID: "managed-request", ManagedRequestKeyDigest: securityprofile.TLSAgentRequestPublicKeyDigest(managedPublic),
		SelfSocketPath: "/run/certificate-controller/self/managed.sock",
		CredentialController: securityprofile.CredentialControllerManagedAuthority{PolicyID: "credential-managed-policy",
			VaultRole: "credential-managed-vault", RequestKeyID: "credential-managed-request",
			RequestKeyDigest: securityprofile.TLSAgentRequestPublicKeyDigest(credentialPublic),
			SocketPath:       "/run/certificate-controller/workload-credential-controller/request.sock"}}
	binding := securityprofile.TLSAgentBinding{AgentDeployment: agent.Name, SubjectDeployment: broker.Name,
		AgentUID: agent.UID, AgentGID: agent.GID, ControllerSocketPath: "/run/certificate-controller/egress-broker-product-tls-agent/request.sock",
		IssuerPolicyID: "broker-policy", IssuerVaultRole: "broker-vault", AgentRequestKeyID: "broker-request",
		AgentRequestKeyDigest: securityprofile.TLSAgentRequestPublicKeyDigest(agentPublic)}
	postgresBinding := securityprofile.PostgresClientAgentBinding{TLSAgentBinding: securityprofile.TLSAgentBinding{
		AgentDeployment: postgresAgent.Name, SubjectDeployment: provider.Name,
		AgentUID: postgresAgent.UID, AgentGID: postgresAgent.GID,
		ControllerSocketPath: "/run/certificate-controller/provider-browser-postgres-tls-agent/request.sock",
		IssuerPolicyID:       "postgres-policy", IssuerVaultRole: "postgres-vault", AgentRequestKeyID: "postgres-request",
		AgentRequestKeyDigest: securityprofile.TLSAgentRequestPublicKeyDigest(postgresPublic)},
		CommonName: "browser_provider_runtime", IssuerAnchorID: "postgres-client-ca"}
	profile := securityprofile.Profile{CertificateController: authority, TLSAgentBindings: []securityprofile.TLSAgentBinding{binding},
		CredentialIssuerSockets: []securityprofile.CredentialIssuerSocketBinding{{ClientDeployment: controller.Name,
			SocketDirectory: "/run/workload-credential-controller/certificate-controller",
			SocketStorageID: "credential-issuer-certificate-controller-socket",
			SocketPath:      "/run/workload-credential-controller/certificate-controller/issuer.sock",
			UnixEdgeID:      "credential-issuer-certificate-controller"}},
		PostgresClientAgents: []securityprofile.PostgresClientAgentBinding{postgresBinding},
		ProviderDatabases: []securityprofile.ProviderDatabaseBinding{{OwnerDeployment: provider.Name,
			DatabaseName: "provider_browser", RuntimeRole: "browser_provider_runtime"}},
		Principals: []securityprofile.Principal{controller, agent, broker, postgresAgent, provider, credential}}
	policy := func(id, keyID, vaultRole string, requester, subject securityprincipal.Principal, identity securityprofile.TLSIdentity,
		uid, gid uint32, public []byte) certificatePolicy {
		return certificatePolicy{ID: id, AgentRequestKeyID: keyID, Requester: requester, Subject: subject,
			TrustDomain: identity.TrustDomain, URI: identity.URI, DNSNames: identity.DNSNames, Usages: identity.Usages,
			VaultRole: vaultRole, MaxTTLSeconds: identity.TTLSeconds, ExpectedUID: uid, ExpectedGID: gid,
			AgentPublicKey: base64.RawURLEncoding.EncodeToString(public)}
	}
	valid := func() configDocument {
		return configDocument{Protocol: peerCRLConfigProtocol, ControllerKeyID: authority.ResponseKeyID,
			PeerCRLSourcesPath: "/run/phase6/config/peer-crl-sources.json", PeerCRLSourcesDigest: "pinned",
			Credential: credentialDocument{Principal: controllerIdentity,
				SocketPath:  profile.CredentialIssuerSockets[0].SocketPath,
				ExpectedUID: credential.UID, ExpectedGID: credential.GID,
				ControllerUID: controller.UID, ControllerGID: controller.GID},
			ManagedVaultTLS: managedTLSConfig{PolicyID: authority.ManagedPolicyID, ControllerSocket: authority.SelfSocketPath,
				CertificateTTLSeconds: 569, RotateAfterSeconds: 300, OverlapSeconds: 30, RevocationMaxStalenessSeconds: 10},
			Policies: []certificatePolicy{
				policy(authority.ManagedPolicyID, authority.ManagedRequestKeyID, authority.ManagedVaultRole,
					controllerIdentity, controllerIdentity, controllerTLS, controller.UID, controller.GID, managedPublic),
				policy(authority.CredentialController.PolicyID, authority.CredentialController.RequestKeyID,
					authority.CredentialController.VaultRole, credentialIdentity, credentialIdentity, credentialTLS,
					credential.UID, credential.GID, credentialPublic),
				policy(binding.IssuerPolicyID, binding.AgentRequestKeyID, binding.IssuerVaultRole,
					agentIdentity, brokerIdentity, brokerTLS, agent.UID, agent.GID, agentPublic),
				func() certificatePolicy {
					postgresIdentity := providerTLS
					postgresIdentity.DNSNames = nil
					postgresIdentity.Usages = []string{"client_auth"}
					value := policy(postgresBinding.IssuerPolicyID, postgresBinding.AgentRequestKeyID, postgresBinding.IssuerVaultRole,
						postgresAgentIdentity, providerIdentity, postgresIdentity, postgresAgent.UID, postgresAgent.GID, postgresPublic)
					value.Purpose = workloadpki.PostgresClientPurpose
					value.Postgres = &postgresClientConfig{OwnerDeployment: provider.Name, DatabaseName: "provider_browser",
						RuntimeRole: "browser_provider_runtime", CommonName: postgresBinding.CommonName,
						IssuerAnchorID: postgresBinding.IssuerAnchorID}
					return value
				}(),
			},
			Listeners: []listenerDocument{
				{SocketPath: authority.SelfSocketPath, SocketUID: authority.UID, SocketGID: authority.GID,
					MaxConnections: 8, ExpectedClientUID: authority.UID, ExpectedClientGID: authority.GID},
				{SocketPath: authority.CredentialController.SocketPath, SocketUID: authority.UID, SocketGID: credential.GID,
					MaxConnections: 8, ExpectedClientUID: credential.UID, ExpectedClientGID: credential.GID},
				{SocketPath: binding.ControllerSocketPath, SocketUID: authority.UID, SocketGID: agent.GID,
					MaxConnections: 8, ExpectedClientUID: agent.UID, ExpectedClientGID: agent.GID},
				{SocketPath: postgresBinding.ControllerSocketPath, SocketUID: authority.UID, SocketGID: postgresAgent.GID,
					MaxConnections: 8, ExpectedClientUID: postgresAgent.UID, ExpectedClientGID: postgresAgent.GID},
			}}
	}
	if !validateControllerProfileConfig(profile, valid(), responsePublic, managedPublic) {
		t.Fatal("exact controller/agent inventory rejected")
	}
	fields, err := controllerFieldsV1(profile)
	if err != nil {
		t.Fatal(err)
	}
	v2 := valid()
	v2.Protocol = profileV2ConfigProtocol
	if !validateControllerConfigFields(fields, v2) {
		t.Fatal("v5 field preflight rejected exact inherited bindings")
	}
	for name, change := range map[string]func(*configDocument){
		"request-key-ID":     func(c *configDocument) { c.Policies[2].AgentRequestKeyID += "-drift" },
		"requester-instance": func(c *configDocument) { c.Policies[2].Requester.InstanceDigest += "-drift" },
		"subject-instance":   func(c *configDocument) { c.Policies[2].Subject.InstanceDigest += "-drift" },
		"response-key-ID":    func(c *configDocument) { c.ControllerKeyID += "-drift" },
		"listener-owner":     func(c *configDocument) { c.Listeners[2].SocketUID++ },
		"old-TTL":            func(c *configDocument) { c.ManagedVaultTLS.CertificateTTLSeconds = 600 },
	} {
		t.Run("v5-"+name, func(t *testing.T) {
			c := valid()
			c.Protocol = profileV2ConfigProtocol
			c.ManagedVaultTLS.CertificateTTLSeconds = 569
			change(&c)
			if validateControllerConfigFields(fields, c) {
				t.Fatal("v5 binding drift accepted")
			}
		})
	}
	production := valid()
	production.ManagedVaultTLS.CertificateTTLSeconds = 600
	if validateControllerProfileConfig(profile, production, responsePublic, managedPublic) {
		t.Fatal("v4 accepted pre-backdate request lifetime")
	}
	for name, change := range map[string]func(*configDocument){
		"retired protocol":      func(c *configDocument) { c.Protocol = "sandbox-runtime.certificate-controller-config.v3" },
		"missing source path":   func(c *configDocument) { c.PeerCRLSourcesPath = "" },
		"relative source path":  func(c *configDocument) { c.PeerCRLSourcesPath = "relative" },
		"missing source digest": func(c *configDocument) { c.PeerCRLSourcesDigest = "" },
		"missing broker policy": func(c *configDocument) { c.Policies = c.Policies[:2] },
		"extra broker policy":   func(c *configDocument) { c.Policies = append(c.Policies, c.Policies[2]) },
		"wrong requester":       func(c *configDocument) { c.Policies[2].Requester.Name = "other" },
		"wrong CSR key": func(c *configDocument) {
			c.Policies[2].AgentPublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
		},
		"wrong issuer":                func(c *configDocument) { c.Policies[2].VaultRole = "other" },
		"zero listener budget":        func(c *configDocument) { c.Listeners[2].MaxConnections = 0 },
		"oversized listener budget":   func(c *configDocument) { c.Listeners[2].MaxConnections = 257 },
		"missing listener":            func(c *configDocument) { c.Listeners = c.Listeners[:1] },
		"extra listener":              func(c *configDocument) { c.Listeners = append(c.Listeners, c.Listeners[2]) },
		"wrong peer":                  func(c *configDocument) { c.Listeners[2].ExpectedClientUID++ },
		"swapped endpoint":            func(c *configDocument) { c.Listeners[2].SocketPath = "/run/certificate-controller/other/request.sock" },
		"wrong managed socket":        func(c *configDocument) { c.ManagedVaultTLS.ControllerSocket += "-other" },
		"credential issuer socket":    func(c *configDocument) { c.Credential.SocketPath += "-other" },
		"credential server UID":       func(c *configDocument) { c.Credential.ExpectedUID++ },
		"credential directory group":  func(c *configDocument) { c.Credential.ControllerGID++ },
		"missing PostgreSQL policy":   func(c *configDocument) { c.Policies = c.Policies[:3] },
		"missing PostgreSQL listener": func(c *configDocument) { c.Listeners = c.Listeners[:3] },
		"wrong PostgreSQL purpose":    func(c *configDocument) { c.Policies[3].Purpose = "" },
		"PostgreSQL signer ordinary downgrade": func(c *configDocument) {
			c.Policies[3].Purpose = ""
			c.Policies[3].Postgres = nil
			c.Policies[3].DNSNames = providerTLS.DNSNames
			c.Policies[3].Usages = providerTLS.Usages
		},
		"wrong PostgreSQL owner": func(c *configDocument) {
			c.Policies[3].Postgres.OwnerDeployment = "provider-desktop-runtime"
		},
		"wrong PostgreSQL URI": func(c *configDocument) {
			c.Policies[3].URI = "spiffe://sandbox.test/provider-desktop-runtime"
		},
		"wrong PostgreSQL requester instance": func(c *configDocument) {
			c.Policies[3].Requester.InstanceDigest = "other-instance"
		},
		"wrong PostgreSQL database":    func(c *configDocument) { c.Policies[3].Postgres.DatabaseName = "provider_desktop" },
		"wrong PostgreSQL role":        func(c *configDocument) { c.Policies[3].Postgres.RuntimeRole = "desktop_provider_runtime" },
		"wrong PostgreSQL CN":          func(c *configDocument) { c.Policies[3].Postgres.CommonName = "other" },
		"wrong PostgreSQL CA":          func(c *configDocument) { c.Policies[3].Postgres.IssuerAnchorID = "other" },
		"wrong PostgreSQL socket peer": func(c *configDocument) { c.Listeners[3].ExpectedClientUID++ },
		"missing credential policy":    func(c *configDocument) { c.Policies = append(c.Policies[:1], c.Policies[2:]...) },
		"wrong credential subject":     func(c *configDocument) { c.Policies[1].Subject.Name = "other" },
		"wrong credential key": func(c *configDocument) {
			c.Policies[1].AgentPublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
		},
		"wrong credential socket peer": func(c *configDocument) { c.Listeners[1].ExpectedClientUID++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid()
			change(&candidate)
			if validateControllerProfileConfig(profile, candidate, responsePublic, managedPublic) {
				t.Fatal("controller binding drift accepted")
			}
		})
	}
}

func TestReadBoundedRejectsPipeDirectoryMissingAndOversizedDescriptors(t *testing.T) {
	// readBounded takes ownership of a raw inherited descriptor. The fixture's
	// os.File must retain its own descriptor until Close disables its finalizer;
	// passing Fd directly would leave two owners of one descriptor number.
	readDuplicate := func(file *os.File, name string) error {
		descriptor, err := syscall.Dup(int(file.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = readBounded(uintptr(descriptor), name, 32)
		return err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	_ = writer.Close()
	if err := readDuplicate(reader, "pipe"); !errors.Is(err, workloadpki.ErrUnavailable) {
		t.Fatalf("pipe descriptor error = %v", err)
	}
	if _, err := reader.Stat(); err != nil {
		t.Fatalf("pipe fixture lost its owned descriptor: %v", err)
	}
	directory, err := os.Open("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directory.Close() })
	if err := readDuplicate(directory, "directory"); !errors.Is(err, workloadpki.ErrUnavailable) {
		t.Fatalf("directory descriptor error = %v", err)
	}
	if _, err := directory.Stat(); err != nil {
		t.Fatalf("directory fixture lost its owned descriptor: %v", err)
	}
	file, err := os.CreateTemp("/tmp", "certificate-controller-oversized-")
	if err != nil {
		t.Fatal(err)
	}
	name := file.Name()
	t.Cleanup(func() { _ = os.Remove(name) })
	t.Cleanup(func() { _ = file.Close() })
	if err := file.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(make([]byte, 33)); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := readDuplicate(file, "oversized"); !errors.Is(err, workloadpki.ErrUnavailable) {
		t.Fatalf("oversized descriptor error = %v", err)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatalf("oversized fixture lost its owned descriptor: %v", err)
	}
	if _, err := readBounded(^uintptr(0), "missing", 32); !errors.Is(err, workloadpki.ErrUnavailable) {
		t.Fatalf("missing descriptor error = %v", err)
	}
}

//go:build !nofleet

package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
	fleetserver "github.com/shell-echo/sandbox/server/fleet"
)

type stubCmdSource struct {
	snap fleet.SourceSnapshot
}

func (s *stubCmdSource) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{Name: "stub-local"}
}
func (s *stubCmdSource) Fetch(_ context.Context) (fleet.SourceSnapshot, error) {
	return s.snap, nil
}

type stubCmdOps struct{}

func (stubCmdOps) RevokeWorkspaceAccess(_ context.Context, _ string, _ uint64) error  { return nil }
func (stubCmdOps) RevokeSlotAccess(_ context.Context, _, _ string, _, _ uint64) error { return nil }
func (stubCmdOps) DetachSlot(_ context.Context, _, _ string, _, _ uint64) error       { return nil }
func (stubCmdOps) DestroyWorkspace(_ context.Context, _ string, _ uint64) error       { return nil }

// nonDistributedBreakGlassStub implements BreakGlassVerifier but NOT DistributedBreakGlassVerifier.
type nonDistributedBreakGlassStub struct{}

func (nonDistributedBreakGlassStub) VerifyAndConsume(_ context.Context, _ fleet.BreakGlassVerificationRequest) (fleet.VerifiedBreakGlassTicket, error) {
	return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassDenied
}

type testCmdPKI struct {
	caFile         string
	caPool         *x509.CertPool
	srvCertFile    string
	srvKeyFile     string
	srvCert        tls.Certificate
	clientCertFile string
	clientKeyFile  string
}

func writeTestCmdPKI(t *testing.T, dir, prefix string) testCmdPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: prefix + "-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, prefix+"-ca.crt")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: prefix + "-srv"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	srvCertFile := filepath.Join(dir, prefix+"-srv.crt")
	srvKeyFile := filepath.Join(dir, prefix+"-srv.key")
	_ = os.WriteFile(srvCertFile, srvPEM, 0o600)
	_ = os.WriteFile(srvKeyFile, srvKeyPEM, 0o600)
	srvCert, _ := tls.X509KeyPair(srvPEM, srvKeyPEM)

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "fleet-hub-main"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	cliPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})
	cliCertFile := filepath.Join(dir, prefix+"-cli.crt")
	cliKeyFile := filepath.Join(dir, prefix+"-cli.key")
	_ = os.WriteFile(cliCertFile, cliPEM, 0o600)
	_ = os.WriteFile(cliKeyFile, cliKeyPEM, 0o600)

	return testCmdPKI{
		caFile:         caFile,
		caPool:         pool,
		srvCertFile:    srvCertFile,
		srvKeyFile:     srvKeyFile,
		srvCert:        srvCert,
		clientCertFile: cliCertFile,
		clientKeyFile:  cliKeyFile,
	}
}

func TestEnterpriseAssemblyFederatedPeerAndHABreakGlassFailClosed(t *testing.T) {
	dir := t.TempDir()
	hubPKI := writeTestCmdPKI(t, dir, "hub")
	peerPKI := writeTestCmdPKI(t, dir, "peer")

	// Write Enterprise admin credentials file.
	tokSum := sha256.Sum256([]byte("enterprise-fed-test-admin-token-0123456789"))
	credsFile := filepath.Join(dir, "admins.json")
	credsJSON := `{"version":1,"admins":[{"subject":"alice","role":"fleet_admin","token_sha256":"` + hex.EncodeToString(tokSum[:]) + `","scopes":["fleet:read","fleet:ops","fleet:frame","fleet:breakglass"]}]}`
	if err := os.WriteFile(credsFile, []byte(credsJSON), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}

	// Write shared redaction key + Ed25519 delegation keypair + peer bearer token.
	redactKey := make([]byte, 32)
	_, _ = rand.Read(redactKey)
	redactFile := filepath.Join(dir, "redaction.key")
	_ = os.WriteFile(redactFile, redactKey, 0o600)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	delegKeyFile := filepath.Join(dir, "delegation.key")
	_ = os.WriteFile(delegKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600)
	pkixPub, _ := x509.MarshalPKIXPublicKey(pub)
	delegPubFile := filepath.Join(dir, "delegation.pub")
	_ = os.WriteFile(delegPubFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixPub}), 0o600)

	peerBearer := "peer-secret-bearer-token-0123456789"
	peerBearerFile := filepath.Join(dir, "peer.tok")
	_ = os.WriteFile(peerBearerFile, []byte(peerBearer+"\n"), 0o600)

	// Start a real mTLS PeerServer via NewEnterpriseFleetPeerAssembly (M27)!
	peerAsm, err := NewEnterpriseFleetPeerAssembly(context.Background(), EnterpriseFleetPeerOptions{
		PeerID:     "edge-1",
		ListenAddr: "127.0.0.1:0",
		TLS: config.FleetTLSConfig{
			Enabled:      true,
			CertFile:     peerPKI.srvCertFile,
			KeyFile:      peerPKI.srvKeyFile,
			ClientCAFile: peerPKI.caFile,
		},
		AllowedHubCNs:        []string{"fleet-hub-main"},
		BearerTokenFile:      peerBearerFile,
		DelegationIssuer:     "hub-main",
		DelegationPubKeyFile: delegPubFile,
		ExtraSources: []fleet.InventorySource{
			&stubCmdSource{snap: fleet.SourceSnapshot{
				ObservedAt: time.Now().UTC(),
				Workspaces: []fleet.RawWorkspace{{TenantID: "t1", WorkspaceID: "ws-peer-1", Generation: 2, State: "ready"}},
			}},
		},
		Ops: stubCmdOps{},
	})
	if err != nil {
		t.Fatalf("NewEnterpriseFleetPeerAssembly: %v", err)
	}
	defer peerAsm.Close()
	peerAsm.Projection.SyncOnce(context.Background())

	ts := httptest.NewUnstartedServer(peerAsm.PeerServer)
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{peerPKI.srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    peerPKI.caPool,
	}
	ts.StartTLS()
	defer ts.Close()

	// 1. Verify Enterprise assembly auto-wires mTLS Federation Peer inventory + Ops Router cleanly.
	cfg := config.FleetConfig{
		Enabled:               true,
		Mode:                  config.FleetModeEnterprise,
		Host:                  "127.0.0.1",
		Port:                  18443,
		AllowedOrigins:        []string{"https://127.0.0.1:18443"},
		TLS:                   config.FleetTLSConfig{Enabled: true, CertFile: hubPKI.srvCertFile, KeyFile: hubPKI.srvKeyFile},
		Auth:                  config.FleetAuthConfig{Mode: config.FleetAuthBearerFile, CredentialsFile: credsFile},
		RedactionKeyFile:      redactFile,
		DelegationIssuer:      "hub-main",
		DelegationKeyFile:     delegKeyFile,
		ReplicaID:             "hub-1",
		PolicyRevision:        1,
		AuditLogFile:          filepath.Join(dir, "audit.jsonl"),
		AuditMaxEntries:       64,
		SessionTTLSeconds:     1800,
		IdleTTLSeconds:        900,
		MaxSessions:           64,
		SyncIntervalSeconds:   5,
		MinSyncIntervalMs:     500,
		StaleAfterSeconds:     15,
		MaxWorkspaces:         256,
		MaxQuarantined:        64,
		MaxEventQueue:         64,
		MaxConcurrentRequests: 32,
		EnterpriseSource: config.FleetEnterpriseSourceConfig{
			Peers: []config.FleetFederationPeerConfig{{
				ID:              "edge-1",
				ClusterAlias:    "edge-us",
				Endpoint:        ts.URL,
				CAFile:          peerPKI.caFile,
				ClientCertFile:  peerPKI.clientCertFile,
				ClientKeyFile:   peerPKI.clientKeyFile,
				BearerTokenFile: peerBearerFile,
				EnableOps:       true,
			}},
		},
		Capabilities: config.FleetCapabilitiesConfig{
			Ops: config.FleetOpsCapabilityConfig{Enabled: true},
		},
		SessionStore: config.FleetSessionStoreConfig{RedisTLSRequired: true},
	}

	asm, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{FleetConfig: cfg})
	if err != nil {
		t.Fatalf("NewEnterpriseFleetAssembly with federated peer: %v", err)
	}
	defer asm.Close()

	asm.Projection.SyncOnce(context.Background())
	list, err := asm.Projection.ListWorkspaces(fleet.WorkspaceFilter{ClusterAlias: "edge-us", Limit: 10})
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("expected 1 federated workspace under edge-us, got %+v err=%v", list, err)
	}

	// 2. Verify H12: aliasing peer bearer_token_file to delegation_key_file OR
	//    cross-source peer client_key_file to another peer/k8s bearer_token_file
	//    (including via hardlink) MUST fail closed!
	aliasCfg := cfg
	aliasCfg.EnterpriseSource.Peers = []config.FleetFederationPeerConfig{cfg.EnterpriseSource.Peers[0]}
	aliasCfg.EnterpriseSource.Peers[0].BearerTokenFile = delegKeyFile
	if _, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{FleetConfig: aliasCfg}); err == nil {
		t.Fatalf("expected file-aliasing error when peer bearer_token_file aliases delegation_key_file")
	}
	hardlinkedKey := filepath.Join(dir, "k8s-bearer-hardlink.tok")
	if err := os.Link(peerPKI.clientKeyFile, hardlinkedKey); err != nil {
		t.Fatalf("hardlink clientKeyFile: %v", err)
	}
	crossCfg := cfg
	crossCfg.EnterpriseSource.KubernetesClusters = []config.FleetKubernetesClusterConfig{{
		ID:              "k8s-1",
		APIBaseURL:      "https://127.0.0.1:6443",
		CACertFile:      peerPKI.caFile,
		BearerTokenFile: hardlinkedKey,
		Namespace:       "sandbox",
		ControllerID:    "ctrl-1",
	}}
	if _, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{FleetConfig: crossCfg}); err == nil {
		t.Fatalf("expected H12 cross-source hardlink aliasing error between peer client_key_file and k8s bearer_token_file")
	}

	// 3. Verify ADR 0065 C1.1 / H09: ha_replica_mode=true with sensitive capability
	//    rejects BOTH nil AND non-distributed single-node BreakGlassVerifier!
	haCfg := cfg
	haCfg.HAReplicaMode = true
	haCfg.SessionStore = config.FleetSessionStoreConfig{
		Mode:             config.FleetSessionStoreRedis,
		RedisAddress:     "127.0.0.1:6379",
		RedisTLSRequired: true,
	}
	haCfg.Capabilities.FramePreview = config.FleetFramePreviewCapabilityConfig{
		Enabled:                 true,
		RequireBreakGlassTicket: true,
	}
	var dummyRepo fleetserver.SessionRepository
	_, err = NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{
		FleetConfig: haCfg,
		SessionRepo: dummyRepo,
		BreakGlass:  nonDistributedBreakGlassStub{},
	})
	if err == nil || !strings.Contains(err.Error(), "DistributedBreakGlassVerifier") {
		t.Fatalf("expected HA DistributedBreakGlassVerifier fail-closed error for single-node verifier, got %v", err)
	}
}

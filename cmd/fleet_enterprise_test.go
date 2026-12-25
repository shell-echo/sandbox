//go:build !nofleet

package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/breakglass"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/secretref"
)

func TestNewEnterpriseFleetAssemblyKubernetesOIDCAndADR0054BreakGlass(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	// 1. Mock Kubernetes TLS API returning verified gvisor RuntimeClass + 1 managed Pod.
	k8sSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/apis/node.k8s.io/v1/runtimeclasses":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"gvisor"},"handler":"runsc"}]}`))
		case "/api/v1/namespaces/sandbox-prod/pods":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[{
				"metadata":{"uid":"uid-prod-secret","name":"sbx-slot-1","namespace":"sandbox-prod","creationTimestamp":"2026-12-25T10:00:00Z","labels":{"sandbox.shell-echo.io/managed":"true","sandbox.shell-echo.io/controller-id":"ctrl-prod","sandbox.shell-echo.io/tenant-hash":"a111111111111111","sandbox.shell-echo.io/workspace-hash":"b222222222222222","sandbox.shell-echo.io/slot-id":"slot-1","sandbox.shell-echo.io/slot-generation":"1","sandbox.shell-echo.io/capability-id":"coding","sandbox.shell-echo.io/isolation-profile":"hardened","sandbox.shell-echo.io/network-policy-ref":"strict-egress"}},
				"spec":{"nodeName":"prod-node-99","runtimeClassName":"gvisor","containers":[{"name":"worker","resources":{"limits":{"memory":"2Gi"}}}]},
				"status":{"phase":"Running","podIP":"10.244.7.7","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"restartCount":0}]}
			}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer k8sSrv.Close()

	k8sCAPath := filepath.Join(dir, "k8s-ca.crt")
	k8sTokPath := filepath.Join(dir, "k8s-token")
	_ = os.WriteFile(k8sCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k8sSrv.Certificate().Raw}), 0o600)
	_ = os.WriteFile(k8sTokPath, []byte("k8s-sa-token"), 0o600)

	// 2. Write self-signed Fleet HTTPS cert/key + mode-0600 OIDC JWKS file.
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvKey.PublicKey, srvKey)
	keyDER, _ := x509.MarshalECPrivateKey(srvKey)
	certPath := filepath.Join(dir, "fleet.crt")
	keyPath := filepath.Join(dir, "fleet.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)

	oidcPub, _, _ := ed25519.GenerateKey(rand.Reader)
	jwksPath := filepath.Join(dir, "jwks.json")
	jwksRaw, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{"kid": "ent-ed-1", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(oidcPub)},
		},
	})
	_ = os.WriteFile(jwksPath, jwksRaw, 0o600)

	// 3. Assemble complete Enterprise Fleet Console (zero Local Composable!).
	assembly, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{
		FleetConfig: config.FleetConfig{
			Enabled:               true,
			Mode:                  config.FleetModeEnterprise,
			Host:                  "127.0.0.1",
			Port:                  18448,
			AllowedOrigins:        []string{"https://127.0.0.1:18448"},
			TLS:                   config.FleetTLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath},
			Auth:                  config.FleetAuthConfig{Mode: config.FleetAuthOIDCJWT, OIDCIssuer: "https://idp.example.internal", OIDCAudience: "sandbox-fleet", OIDCJWKSFile: jwksPath, OIDCClockSkewSecs: 30},
			Metrics:               config.FleetMetricsConfig{Enabled: true, Host: "127.0.0.1", Port: 19089},
			EnterpriseSource:      config.FleetEnterpriseSourceConfig{KubernetesEnabled: true},
			AuditLogFile:          filepath.Join(dir, "ent-audit.jsonl"),
			SessionTTLSeconds:     1800,
			IdleTTLSeconds:        900,
			MaxSessions:           32,
			SyncIntervalSeconds:   5,
			MinSyncIntervalMs:     1000,
			StaleAfterSeconds:     15,
			MaxWorkspaces:         512,
			MaxQuarantined:        256,
			MaxEventQueue:         256,
			MaxConcurrentRequests: 32,
		},
		K8sConfig: config.RuntimeKubernetesConfig{
			APIBaseURL:              k8sSrv.URL,
			Namespace:               "sandbox-prod",
			ControllerID:            "ctrl-prod",
			BearerTokenFile:         k8sTokPath,
			CACertFile:              k8sCAPath,
			RuntimeImage:            "registry.internal/sandbox/runtime:v1",
			SupervisorAuthSecret:    "sbx-sup-auth",
			BootstrapTokenSecret:    "sbx-boot-tok",
			SupervisorPort:          8443,
			HardenedRuntimeClass:    "gvisor",
			MicroVMRuntimeClass:     "kata-clh",
			DefaultIsolationProfile: "hardened",
			OperationTimeoutSeconds: 10,
			VerifyRuntimeClasses:    true,
		},
	})
	if err != nil {
		t.Fatalf("NewEnterpriseFleetAssembly: %v", err)
	}
	defer assembly.Close()

	assembly.Projection.SyncOnce(context.Background())
	ov := assembly.Projection.Overview()
	if ov.WorkspacesTotal != 1 || ov.WorkspacesByIsolation["hardened"] != 1 {
		t.Fatalf("unexpected Enterprise overview: %+v", ov)
	}
	if len(assembly.Servers()) != 2 {
		t.Fatalf("expected 2 servers (fleet + fleet-metrics), got %d", len(assembly.Servers()))
	}
	// H-05: ReloadAuth succeeds cleanly on live Enterprise assembly!
	if err := assembly.ReloadAuth(); err != nil {
		t.Fatalf("assembly.ReloadAuth: %v", err)
	}

	// M-01: Enabling ops without injecting Enterprise OpsController MUST fail closed!
	if _, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{
		FleetConfig: config.FleetConfig{
			Enabled:               true,
			Mode:                  config.FleetModeEnterprise,
			Host:                  "127.0.0.1",
			Port:                  18449,
			AllowedOrigins:        []string{"https://127.0.0.1:18449"},
			TLS:                   config.FleetTLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath},
			Auth:                  config.FleetAuthConfig{Mode: config.FleetAuthOIDCJWT, OIDCIssuer: "https://idp.example.internal", OIDCAudience: "sandbox-fleet", OIDCJWKSFile: jwksPath, OIDCClockSkewSecs: 30},
			EnterpriseSource:      config.FleetEnterpriseSourceConfig{KubernetesEnabled: true},
			AuditLogFile:          filepath.Join(dir, "ops-audit.jsonl"),
			Capabilities:          config.FleetCapabilitiesConfig{Ops: config.FleetOpsCapabilityConfig{Enabled: true}},
			SessionTTLSeconds:     1800,
			IdleTTLSeconds:        900,
			MaxSessions:           32,
			SyncIntervalSeconds:   5,
			MinSyncIntervalMs:     1000,
			StaleAfterSeconds:     15,
			MaxWorkspaces:         512,
			MaxQuarantined:        256,
			MaxEventQueue:         256,
			MaxConcurrentRequests: 32,
		},
		K8sConfig: config.RuntimeKubernetesConfig{
			APIBaseURL: k8sSrv.URL, Namespace: "sandbox-prod", ControllerID: "ctrl-prod",
			BearerTokenFile: k8sTokPath, CACertFile: k8sCAPath, RuntimeImage: "registry.internal/sandbox/runtime:v1",
			SupervisorAuthSecret: "sbx-sup-auth", BootstrapTokenSecret: "sbx-boot-tok", SupervisorPort: 8443,
			HardenedRuntimeClass: "gvisor", MicroVMRuntimeClass: "kata-clh", DefaultIsolationProfile: "hardened",
			OperationTimeoutSeconds: 10, VerifyRuntimeClasses: true,
		},
	}); err == nil || !strings.Contains(err.Error(), "OpsController") {
		t.Fatalf("expected M-01 fail-closed error when ops enabled without OpsController, got %v", err)
	}

	// M-06 + M-02: Aliasing audit_log_file or its derived .head checkpoint MUST fail closed!
	if _, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{
		FleetConfig: config.FleetConfig{
			Enabled:               true,
			Mode:                  config.FleetModeEnterprise,
			Host:                  "127.0.0.1",
			Port:                  18450,
			AllowedOrigins:        []string{"https://127.0.0.1:18450"},
			TLS:                   config.FleetTLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath},
			Auth:                  config.FleetAuthConfig{Mode: config.FleetAuthOIDCJWT, OIDCIssuer: "https://idp.example.internal", OIDCAudience: "sandbox-fleet", OIDCJWKSFile: jwksPath, OIDCClockSkewSecs: 30},
			EnterpriseSource:      config.FleetEnterpriseSourceConfig{KubernetesEnabled: true},
			AuditLogFile:          jwksPath,
			SessionTTLSeconds:     1800,
			IdleTTLSeconds:        900,
			MaxSessions:           32,
			SyncIntervalSeconds:   5,
			MinSyncIntervalMs:     1000,
			StaleAfterSeconds:     15,
			MaxWorkspaces:         512,
			MaxQuarantined:        256,
			MaxEventQueue:         256,
			MaxConcurrentRequests: 32,
		},
	}); err == nil || !strings.Contains(err.Error(), "must be distinct files") {
		t.Fatalf("expected M-06 file separation failure, got %v", err)
	}
	if _, err := NewEnterpriseFleetAssembly(context.Background(), EnterpriseFleetOptions{
		FleetConfig: config.FleetConfig{
			Enabled:               true,
			Mode:                  config.FleetModeEnterprise,
			Host:                  "127.0.0.1",
			Port:                  18451,
			AllowedOrigins:        []string{"https://127.0.0.1:18451"},
			TLS:                   config.FleetTLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath},
			Auth:                  config.FleetAuthConfig{Mode: config.FleetAuthOIDCJWT, OIDCIssuer: "https://idp.example.internal", OIDCAudience: "sandbox-fleet", OIDCJWKSFile: jwksPath, OIDCClockSkewSecs: 30},
			EnterpriseSource:      config.FleetEnterpriseSourceConfig{KubernetesEnabled: true},
			AuditLogFile:          filepath.Join(dir, "alias-check"),
			BreakGlass:            config.FleetBreakGlassConfig{Mode: config.FleetBreakGlassDualEd25519, KeyringFile: filepath.Join(dir, "alias-check.head"), ConsumedFile: filepath.Join(dir, "consumed.jsonl")},
			SessionTTLSeconds:     1800,
			IdleTTLSeconds:        900,
			MaxSessions:           32,
			SyncIntervalSeconds:   5,
			MinSyncIntervalMs:     1000,
			StaleAfterSeconds:     15,
			MaxWorkspaces:         512,
			MaxQuarantined:        256,
			MaxEventQueue:         256,
			MaxConcurrentRequests: 32,
		},
	}); err == nil || !strings.Contains(err.Error(), "audit_log_file.head") {
		t.Fatalf("expected M-02 .head checkpoint file separation failure, got %v", err)
	}

	// 4. End-to-end ADR 0054 Break-Glass Controller + ADR0054BreakGlassAdapter quorum & single-use consumption!
	bgDir, err := os.MkdirTemp("/tmp", "sbx-fleet-bg-")
	if err != nil {
		t.Fatalf("mkdir bg: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(bgDir) })
	if err := os.Chmod(bgDir, 0o700); err != nil {
		t.Fatalf("chmod bg: %v", err)
	}
	if err := os.Chown(bgDir, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("chown bg: %v", err)
	}
	ctrlPub, ctrlPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = ctrlPub
	reqPub, reqPriv, _ := ed25519.GenerateKey(rand.Reader)
	app1Pub, app1Priv, _ := ed25519.GenerateKey(rand.Reader)
	app2Pub, app2Priv, _ := ed25519.GenerateKey(rand.Reader)
	opPub, opPriv, _ := ed25519.GenerateKey(rand.Reader)
	tgtPub, tgtPriv, _ := ed25519.GenerateKey(rand.Reader)

	ctrl, err := breakglass.New(breakglass.Config{
		LedgerPath:           filepath.Join(bgDir, "ledger.json"),
		AuditPath:            filepath.Join(bgDir, "audit.jsonl"),
		ControllerPrivateKey: ctrlPriv,
		MaxTTL:               10 * time.Minute,
		Now:                  func() time.Time { return now },
		Random:               rand.Reader,
		Actors: []breakglass.Actor{
			{ID: "requester-a", Kind: breakglass.ActorRequester, PublicKey: reqPub},
			{ID: "approver-a", Kind: breakglass.ActorApprover, PublicKey: app1Pub},
			{ID: "approver-b", Kind: breakglass.ActorApprover, PublicKey: app2Pub},
			{ID: "operator-a", Kind: breakglass.ActorOperator, PublicKey: opPub},
			{ID: "fleet-agent", Kind: breakglass.ActorTarget, PublicKey: tgtPub},
		},
	})
	if err != nil {
		t.Fatalf("breakglass.New: %v", err)
	}
	defer ctrl.Close()

	wsRef := "ws_0123456789abcdef01234567"
	slotRef := "slot_0123456789abcdef01234567"
	reasonSum := sha256.Sum256([]byte("SEV-1 emergency live debug"))
	ticketSum := sha256.Sum256([]byte("INC-5400"))

	newJTI := func() string {
		var b [32]byte
		_, _ = rand.Read(b[:])
		return base64.RawURLEncoding.EncodeToString(b[:])
	}

	signedReq, err := breakglass.NewSignedAccessRequest(breakglass.AccessRequest{
		Protocol:            breakglass.ProtocolID,
		RequestID:           "bgreq_0123456789abcdef0123456789abcdef",
		RequesterID:         "requester-a",
		TargetAgentID:       "fleet-agent",
		Role:                secretref.RoleDesktop,
		Purpose:             secretref.Purpose("fleet-breakglass"),
		BindingDigest:       ComputeADR0054FleetBindingDigest("requester-a", wsRef, slotRef, "", "SEV-1 emergency live debug"),
		TenantID:            "tenant-prod",
		Operation:           "fleet.frame_preview",
		ReasonDigest:        "sha256:" + hex.EncodeToString(reasonSum[:]),
		TicketDigest:        "sha256:" + hex.EncodeToString(ticketSum[:]),
		RequestedTTLSeconds: 300,
		Deadline:            now.Add(30 * time.Second).Format(time.RFC3339Nano),
		JTI:                 newJTI(),
	}, reqPriv)
	if err != nil {
		t.Fatalf("NewSignedAccessRequest: %v", err)
	}
	rev, err := ctrl.Submit(context.Background(), signedReq)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	for _, ap := range []struct {
		id  string
		key ed25519.PrivateKey
	}{{"approver-a", app1Priv}, {"approver-b", app2Priv}} {
		signedApp, err := breakglass.NewSignedApproval(breakglass.Approval{
			Protocol:      breakglass.ProtocolID,
			RequestID:     signedReq.RequestID,
			RequestDigest: signedReq.RequestDigest,
			Revision:      rev,
			ApproverID:    ap.id,
			Deadline:      now.Add(30 * time.Second).Format(time.RFC3339Nano),
			JTI:           newJTI(),
		}, ap.key)
		if err != nil {
			t.Fatalf("NewSignedApproval(%s): %v", ap.id, err)
		}
		rev, err = ctrl.Approve(context.Background(), signedApp)
		if err != nil {
			t.Fatalf("Approve(%s): %v", ap.id, err)
		}
	}
	signedIssue, err := breakglass.NewSignedCommand(breakglass.Command{
		Protocol:  breakglass.ProtocolID,
		Type:      breakglass.CommandIssue,
		RequestID: signedReq.RequestID,
		Revision:  rev,
		ActorID:   "operator-a",
		Deadline:  now.Add(30 * time.Second).Format(time.RFC3339Nano),
		JTI:       newJTI(),
	}, opPriv)
	if err != nil {
		t.Fatalf("NewSignedCommand: %v", err)
	}
	capDoc, err := ctrl.Issue(context.Background(), signedIssue)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	capRaw, _ := json.Marshal(capDoc)
	capB64 := base64.RawURLEncoding.EncodeToString(capRaw)

	adapter, err := NewADR0054BreakGlassAdapter(ctrl, "fleet-agent", tgtPriv, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewADR0054BreakGlassAdapter: %v", err)
	}
	vReq := fleet.BreakGlassVerificationRequest{
		TicketRaw:    capB64,
		ActorSubject: "requester-a",
		Capability:   "frame_preview",
		ResourceRef:  wsRef,
		SlotRef:      slotRef,
		Reason:       "SEV-1 emergency live debug",
	}
	// H-02: Wrong operator or wrong incident reason MUST be denied before consumption!
	wrongActor := vReq
	wrongActor.ActorSubject = "other-operator"
	if _, err := adapter.VerifyAndConsume(context.Background(), wrongActor); !errors.Is(err, fleet.ErrBreakGlassDenied) {
		t.Fatalf("expected ErrBreakGlassDenied for mismatched requester, got %v", err)
	}
	wrongReason := vReq
	wrongReason.Reason = "Different unapproved incident"
	if _, err := adapter.VerifyAndConsume(context.Background(), wrongReason); !errors.Is(err, fleet.ErrBreakGlassDenied) {
		t.Fatalf("expected ErrBreakGlassDenied for mismatched reason, got %v", err)
	}
	verified, err := adapter.VerifyAndConsume(context.Background(), vReq)
	if err != nil || !strings.HasPrefix(verified.TicketID, "bgcap_") {
		t.Fatalf("ADR0054 VerifyAndConsume = (%+v, %v)", verified, err)
	}
	// Second consumption MUST fail closed with ErrBreakGlassReplayed!
	if _, err := adapter.VerifyAndConsume(context.Background(), vReq); !errors.Is(err, fleet.ErrBreakGlassReplayed) {
		t.Fatalf("expected ErrBreakGlassReplayed on ADR 0054 single-use replay, got %v", err)
	}
}

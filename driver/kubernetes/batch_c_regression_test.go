package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

func TestBatchCK8sHandlerAllowlistAnchorMonotonicityAndQuantityGrammar(t *testing.T) {
	// H-12: Exact handler allowlist rejects arbitrary runsc-/kata- prefix wildcards.
	if isTrustedHardenedHandler("runsc-untrusted-custom") {
		t.Fatal("H-12: expected untrusted runsc- wildcard handler to be rejected")
	}
	if !isTrustedHardenedHandler("runsc") || !isTrustedHardenedHandler("runsc-systrap") {
		t.Fatal("H-12: expected exact runsc/runsc-systrap handlers to be accepted")
	}
	if isTrustedMicroVMHandler("kata-runc-fake") {
		t.Fatal("H-12: expected untrusted kata- wildcard handler to be rejected")
	}
	if !isTrustedMicroVMHandler("kata-clh") || !isTrustedMicroVMHandler("firecracker") {
		t.Fatal("H-12: expected exact kata-clh/firecracker handlers to be accepted")
	}

	// H-13 + M-16a: RegisterSlotAnchor rejects lower generation and conflicting same-gen overwrite.
	drv, err := NewDriver(Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-1",
		Client:       &fakePodClient{},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	a1 := SlotIdentityAnchor{
		PodUID:           "uid-10",
		IsolationProfile: multitenant.IsolationStandard,
		InstanceID:       "inst-10",
		BootGeneration:   "boot-10",
	}
	if err := drv.RegisterSlotAnchor("tenant-a", "ws-1", "slot-1", 10, a1); err != nil {
		t.Fatalf("RegisterSlotAnchor gen 10: %v", err)
	}
	// Identical re-registration is idempotent.
	if err := drv.RegisterSlotAnchor("tenant-a", "ws-1", "slot-1", 10, a1); err != nil {
		t.Fatalf("idempotent RegisterSlotAnchor gen 10: %v", err)
	}
	// Conflicting same-gen overwrite MUST fail.
	aConflict := a1
	aConflict.PodUID = "uid-spoof"
	if err := drv.RegisterSlotAnchor("tenant-a", "ws-1", "slot-1", 10, aConflict); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("M-16a: expected ErrOwnershipMismatch on conflicting anchor overwrite, got %v", err)
	}
	// Regressing generation MUST fail.
	if err := drv.RegisterSlotAnchor("tenant-a", "ws-1", "slot-1", 9, a1); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("M-16a: expected ErrOwnershipMismatch on lower-gen anchor, got %v", err)
	}
	if err := drv.reserveMonotonicSlotGen("tenant-a", "ws-1", "slot-1", 9); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("H-13: expected ErrOwnershipMismatch when reserving stale slot gen 9 < 10, got %v", err)
	}

	// L-06: parseK8sQuantityBytes rejects Go hex/underscore literals while accepting valid K8s decimals.
	for _, bad := range []string{"0x10Gi", "0b100Mi", "1_000Mi", "1/2Gi", "+"} {
		if _, err := parseK8sQuantityBytes(bad); err == nil {
			t.Fatalf("L-06: expected parseK8sQuantityBytes(%q) to fail", bad)
		}
	}
	if got, err := parseK8sQuantityBytes("1.5Gi"); err != nil || got != 1610612736 {
		t.Fatalf("parseK8sQuantityBytes(1.5Gi) = (%d, %v)", got, err)
	}
}

func TestBatchCSupervisorTLSSpecProjectionAndProductionMTLSHandshake(t *testing.T) {
	drv, err := NewDriver(Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-tls",
		Client:       &fakePodClient{},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	basePlan := RuntimePodPlan{
		TenantID:                 "tenant-tls",
		WorkspaceID:              "ws-tls",
		SlotID:                   "slot-tls",
		SlotGeneration:           1,
		InstanceID:               "inst-tls",
		BootGeneration:           "boot-tls",
		IsolationProfile:         multitenant.IsolationStandard,
		NetworkPolicyRef:         "dev-web",
		Image:                    "ghcr.io/shell-echo/sandbox-runtime:test",
		SupervisorAuthSecretName: "sup-auth",
		BootstrapTokenSecretName: "sup-boot",
		WorkerNanoCPUs:           500_000_000,
		WorkerMemoryBytes:        256 << 20,
	}

	// 1. One-way TLS projects tls.crt + tls.key ONLY into supervisor and sets HTTPS probes.
	tlsPlan := basePlan
	tlsPlan.SupervisorTLSSecretName = "sup-tls"
	specTLS, err := drv.BuildRuntimePodSpec(tlsPlan)
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec TLS: %v", err)
	}
	supC := specTLS.Containers[0]
	if !slices.Contains(supC.Args, "--tls-cert-file") || !slices.Contains(supC.Args, "/run/secrets/tls/tls.crt") {
		t.Fatalf("expected --tls-cert-file in supervisor args, got %v", supC.Args)
	}
	if supC.ReadinessProbe.Scheme != "HTTPS" || supC.LivenessProbe.Scheme != "HTTPS" {
		t.Fatalf("expected HTTPS probes for one-way TLS, got ready=%+v live=%+v", supC.ReadinessProbe, supC.LivenessProbe)
	}
	wireProbe := k8sProbe(supC.ReadinessProbe)
	if wireProbe["httpGet"].(map[string]any)["scheme"] != "HTTPS" {
		t.Fatalf("expected k8sProbe to serialize scheme=HTTPS, got %+v", wireProbe)
	}

	// 2. mTLS projects ca.crt, passes --tls-client-ca-file + --probe-listen, and points kubelet probes to HTTP probe port.
	mtlsPlan := basePlan
	mtlsPlan.SupervisorTLSSecretName = "sup-tls"
	mtlsPlan.SupervisorTLSRequireClientAuth = true
	specMTLS, err := drv.BuildRuntimePodSpec(mtlsPlan)
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec mTLS: %v", err)
	}
	supM := specMTLS.Containers[0]
	if !slices.Contains(supM.Args, "--tls-client-ca-file") || !slices.Contains(supM.Args, "--probe-listen") {
		t.Fatalf("expected --tls-client-ca-file and --probe-listen in mTLS args, got %v", supM.Args)
	}
	if supM.ReadinessProbe.Port != 8444 || supM.ReadinessProbe.Scheme != "HTTP" {
		t.Fatalf("expected dedicated HTTP probe port 8444 under mTLS, got %+v", supM.ReadinessProbe)
	}
	// Worker container must NEVER mount supervisor-tls secret.
	for _, vm := range specMTLS.Containers[1].VolumeMounts {
		if vm.Name == "supervisor-tls" {
			t.Fatal("worker container must never mount supervisor-tls secret")
		}
	}

	// 3. Live end-to-end RESTClient.CreateRuntimePodWithUID -> RESTClient.GetPod ->
	//    NewProductionRuntimePodExecutor (mTLS) WITHOUT EndpointAddress override,
	//    plus dedicated HTTP probe listener on a distinct port.
	caCert, caKey := mustSelfSignedCA(t)
	srvCert := mustSignedLeaf(t, caCert, caKey, "supervisor", []net.IP{net.ParseIP("127.0.0.1")}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	cliCert := mustSignedLeaf(t, caCert, caKey, "control-plane", nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	callerPub, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     "inst-tls",
		PodUID:         "uid-mtls-1",
		BootGeneration: "boot-tls",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   t.TempDir(),
		StagingDir:     t.TempDir(),
		StateDir:       t.TempDir(),
		InitialReady:   true,
	})
	if err != nil {
		t.Fatalf("podsup.NewServer: %v", err)
	}
	defer sup.Close()

	mtlsSrv := httptest.NewUnstartedServer(sup.Handler())
	mtlsSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()
	mtlsPort := mtlsSrv.Listener.Addr().(*net.TCPAddr).Port

	probeSrv := httptest.NewServer(sup.Probes().Handler())
	defer probeSrv.Close()
	probePort := probeSrv.Listener.Addr().(*net.TCPAddr).Port

	// Dedicated HTTP probe listener serves kubelet /livez without client cert.
	probeResp, err := http.Get(probeSrv.URL + "/livez")
	if err != nil {
		t.Fatalf("GET probe /livez: %v", err)
	}
	_ = probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on dedicated HTTP /livez probe, got %d", probeResp.StatusCode)
	}

	// Non-mTLS client (lacking client certificate) MUST be rejected on TLS RPC port.
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    caPool,
			},
		},
	}
	if resp, err := noCertClient.Get(mtlsSrv.URL + "/livez"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected non-mTLS client to fail TLS handshake on mTLS RPC port, got status %d", resp.StatusCode)
	}

	// Wire a real RESTClient backed by an in-memory K8s API server so
	// CreateRuntimePodWithUID -> GetPod exercises real JSON port/probe parsing.
	var (
		apiMu     sync.Mutex
		storedPod map[string]any
	)
	k8sAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods"):
			var obj map[string]any
			if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			meta := obj["metadata"].(map[string]any)
			meta["uid"] = "uid-mtls-1"
			obj["status"] = map[string]any{
				"phase": "Running",
				"podIP": "127.0.0.1",
				"conditions": []map[string]any{
					{"type": "Ready", "status": "True"},
				},
			}
			apiMu.Lock()
			storedPod = obj
			apiMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(obj)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/"):
			apiMu.Lock()
			obj := storedPod
			apiMu.Unlock()
			if obj == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(obj)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer k8sAPI.Close()

	restCli, err := NewRESTClient(RESTClientConfig{
		BaseURL:     k8sAPI.URL,
		BearerToken: "test-token",
		HTTPClient:  k8sAPI.Client(),
	})
	if err != nil {
		t.Fatalf("NewRESTClient: %v", err)
	}
	drvLive, err := NewDriver(Config{Namespace: "sandbox-prod", ControllerID: "ctrl-tls", Client: restCli})
	if err != nil {
		t.Fatalf("NewDriver live: %v", err)
	}
	livePlan := basePlan
	livePlan.SupervisorTLSSecretName = "sup-tls"
	livePlan.SupervisorTLSRequireClientAuth = true
	livePlan.SupervisorPort = mtlsPort
	livePlan.SupervisorProbePort = probePort
	liveSpec, err := drvLive.BuildRuntimePodSpec(livePlan)
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec live: %v", err)
	}
	uid, err := restCli.CreateRuntimePodWithUID(context.Background(), liveSpec)
	if err != nil || uid != "uid-mtls-1" {
		t.Fatalf("CreateRuntimePodWithUID = (%q, %v)", uid, err)
	}
	// Verify GetPod resolves SupervisorPort == mtlsPort (NOT probePort!).
	gotStatus, err := restCli.GetPod(context.Background(), "sandbox-prod", liveSpec.Name)
	if err != nil {
		t.Fatalf("RESTClient.GetPod: %v", err)
	}
	if gotStatus.SupervisorPort != mtlsPort {
		t.Fatalf("H-01: RESTClient.GetPod resolved SupervisorPort=%d, want RPC port %d (probePort=%d)", gotStatus.SupervisorPort, mtlsPort, probePort)
	}
	if err := drvLive.RegisterSlotAnchor("tenant-tls", "ws-tls", "slot-tls", 1, SlotIdentityAnchor{
		PodUID:           "uid-mtls-1",
		IsolationProfile: multitenant.IsolationStandard,
		InstanceID:       "inst-tls",
		BootGeneration:   "boot-tls",
	}); err != nil {
		t.Fatalf("RegisterSlotAnchor: %v", err)
	}
	mtlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      caPool,
				Certificates: []tls.Certificate{cliCert},
			},
		},
	}
	// ZERO EndpointAddress override: connects directly using RESTClient-discovered PodIP + SupervisorPort!
	execBridge, err := NewProductionRuntimePodExecutor(RuntimePodExecutorConfig{
		Driver: drvLive,
		Keys: staticKeyResolver{mat: SlotKeyMaterial{
			InstanceID:     "inst-tls",
			BootGeneration: "boot-tls",
			CallerPrivKey:  callerPriv,
			ServerPubKey:   serverPub,
		}},
		HTTPClient: mtlsClient,
	})
	if err != nil {
		t.Fatalf("NewProductionRuntimePodExecutor: %v", err)
	}
	if _, ep, err := execBridge.ClientForSlot(context.Background(), "tenant-tls", "ws-tls", "slot-tls", 1); err != nil || ep.PodUID != "uid-mtls-1" || ep.Port != mtlsPort {
		t.Fatalf("expected direct mTLS ClientForSlot without EndpointAddress override to succeed on port %d, got ep=%+v err=%v", mtlsPort, ep, err)
	}
}

type staticKeyResolver struct{ mat SlotKeyMaterial }

func (r staticKeyResolver) ResolveSlotKeys(_ context.Context, _, _, _ string, _ uint64, _ string) (SlotKeyMaterial, error) {
	return r.mat, nil
}

func mustSelfSignedCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}
	return cert, key
}

func mustSignedLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ips []net.IP, eku []x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestBatchCRestClientNamedProbePortAndUpperBoundProbePort(t *testing.T) {
	// M-03: k8sPodWire must unmarshal string named readinessProbe.httpGet.port
	// without error, resolving via container ports on fallback while preferring rpc port.
	rawNamedFallback := `{
		"metadata": {"name": "sb-named-1", "namespace": "sandbox-prod", "uid": "uid-named-1"},
		"spec": {
			"containers": [{
				"name": "supervisor",
				"image": "ghcr.io/shell-echo/sandbox-runtime:test",
				"ports": [{"name": "probe", "containerPort": 8444}],
				"readinessProbe": {"httpGet": {"path": "/readyz", "port": "probe"}}
			}]
		},
		"status": {"phase": "Running", "podIP": "10.0.0.8"}
	}`
	var wire1 k8sPodWire
	if err := json.Unmarshal([]byte(rawNamedFallback), &wire1); err != nil {
		t.Fatalf("M-03: unmarshal named readinessProbe port failed: %v", err)
	}
	info1 := wire1.toPodStatus()
	if info1.SupervisorPort != 8444 {
		t.Fatalf("M-03: expected fallback named port 'probe' -> 8444, got %d", info1.SupervisorPort)
	}

	rawNamedWithRPC := `{
		"metadata": {"name": "sb-named-2", "namespace": "sandbox-prod", "uid": "uid-named-2"},
		"spec": {
			"containers": [{
				"name": "supervisor",
				"image": "ghcr.io/shell-echo/sandbox-runtime:test",
				"ports": [
					{"name": "rpc", "containerPort": 8443},
					{"name": "probe", "containerPort": 8444}
				],
				"readinessProbe": {"httpGet": {"path": "/readyz", "port": "probe"}}
			}]
		},
		"status": {"phase": "Running", "podIP": "10.0.0.9"}
	}`
	var wire2 k8sPodWire
	if err := json.Unmarshal([]byte(rawNamedWithRPC), &wire2); err != nil {
		t.Fatalf("M-03: unmarshal named readinessProbe with rpc port failed: %v", err)
	}
	info2 := wire2.toPodStatus()
	if info2.SupervisorPort != 8443 {
		t.Fatalf("M-03: expected rpc named port 8443 to take precedence, got %d", info2.SupervisorPort)
	}

	rawNamedWithListen := `{
		"metadata": {"name": "sb-named-3", "namespace": "sandbox-prod", "uid": "uid-named-3"},
		"spec": {
			"containers": [{
				"name": "supervisor",
				"image": "ghcr.io/shell-echo/sandbox-runtime:test",
				"args": ["--listen=0.0.0.0:9443"],
				"ports": [{"name": "probe", "containerPort": 8444}],
				"readinessProbe": {"httpGet": {"path": "/readyz", "port": "probe"}}
			}]
		},
		"status": {"phase": "Running", "podIP": "10.0.0.10"}
	}`
	var wire3 k8sPodWire
	if err := json.Unmarshal([]byte(rawNamedWithListen), &wire3); err != nil {
		t.Fatalf("M-03: unmarshal named readinessProbe with --listen failed: %v", err)
	}
	info3 := wire3.toPodStatus()
	if info3.SupervisorPort != 9443 {
		t.Fatalf("M-03: expected --listen port 9443 to take precedence over named probe port, got %d", info3.SupervisorPort)
	}

	// L-01: Upper-bound SupervisorPort/BrowserCDPPort (65534/65535) must pick
	// a distinct HTTP probe port cleanly without colliding back into supPort.
	drv, err := NewDriver(Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-port",
		Client:       &fakePodClient{},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	for _, tc := range []struct {
		name    string
		supPort int
		cdpPort int
		want    int
	}{
		{name: "sup65534_cdp65535", supPort: 65534, cdpPort: 65535, want: 65533},
		{name: "sup65535_cdp65534", supPort: 65535, cdpPort: 65534, want: 65533},
		{name: "sup65535_cdp9222", supPort: 65535, cdpPort: 9222, want: 65534},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := drv.BuildRuntimePodSpec(RuntimePodPlan{
				TenantID:                       "tenant-p",
				WorkspaceID:                    "ws-p",
				SlotID:                         "slot-p",
				SlotGeneration:                 1,
				InstanceID:                     "inst-p",
				BootGeneration:                 "boot-p",
				IsolationProfile:               multitenant.IsolationStandard,
				NetworkPolicyRef:               "dev-web",
				Image:                          "ghcr.io/shell-echo/sandbox-runtime:test",
				SupervisorAuthSecretName:       "sup-auth",
				BootstrapTokenSecretName:       "sup-boot",
				SupervisorTLSSecretName:        "sup-tls",
				SupervisorTLSRequireClientAuth: true,
				SupervisorPort:                 tc.supPort,
				EnableBrowser:                  true,
				BrowserImage:                   "ghcr.io/shell-echo/browser:test",
				BrowserSeccompLocalhost:        "profiles/sandbox-browser.json",
				BrowserCDPPort:                 tc.cdpPort,
				WorkerNanoCPUs:                 500_000_000,
				WorkerMemoryBytes:              256 << 20,
			})
			if err != nil {
				t.Fatalf("L-01: BuildRuntimePodSpec(%s): %v", tc.name, err)
			}
			got := spec.Containers[0].ReadinessProbe.Port
			if got != tc.want || got == tc.supPort || got == tc.cdpPort {
				t.Fatalf("L-01: probePort=%d, want %d (must differ from sup=%d and cdp=%d)", got, tc.want, tc.supPort, tc.cdpPort)
			}
		})
	}
}

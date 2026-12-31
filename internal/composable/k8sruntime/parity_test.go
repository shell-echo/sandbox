package k8sruntime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/multitenant"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

type memSecretClient struct {
	mu      sync.Mutex
	secrets map[string]k8sdriver.SecretSpec
}

func newMemSecretClient() *memSecretClient {
	return &memSecretClient{secrets: make(map[string]k8sdriver.SecretSpec)}
}

func (m *memSecretClient) CreateSecret(_ context.Context, spec k8sdriver.SecretSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := spec.Namespace + "/" + spec.Name
	if _, exists := m.secrets[key]; exists {
		return k8sdriver.ErrSecretAlreadyExists
	}
	cp := k8sdriver.SecretSpec{
		Name:      spec.Name,
		Namespace: spec.Namespace,
		Type:      spec.Type,
		Immutable: spec.Immutable,
		Labels:    make(map[string]string, len(spec.Labels)),
		Data:      make(map[string][]byte, len(spec.Data)),
	}
	for k, v := range spec.Labels {
		cp.Labels[k] = v
	}
	for k, v := range spec.Data {
		cp.Data[k] = append([]byte(nil), v...)
	}
	m.secrets[key] = cp
	return nil
}

func (m *memSecretClient) GetSecret(_ context.Context, ns, name string) (k8sdriver.SecretSpec, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sec, ok := m.secrets[ns+"/"+name]
	if !ok {
		return k8sdriver.SecretSpec{}, k8sdriver.ErrSecretNotFound
	}
	return sec, nil
}

func (m *memSecretClient) DeleteSecret(_ context.Context, ns, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ns + "/" + name
	if _, ok := m.secrets[key]; !ok {
		return k8sdriver.ErrSecretNotFound
	}
	delete(m.secrets, key)
	return nil
}

func TestK8sSecretManagerProvisionResolveMultiReplicaAndCleanup(t *testing.T) {
	ctx := context.Background()
	secStore := newMemSecretClient()

	mgrA, err := NewK8sSecretManager(K8sSecretManagerConfig{
		Client:                         secStore,
		Namespace:                      "sandbox-prod",
		ControllerID:                   "ctrl-ha",
		SupervisorTLSSecretName:        "sbx-shared-tls",
		SupervisorTLSRequireClientAuth: true,
	})
	if err != nil {
		t.Fatalf("NewK8sSecretManager A: %v", err)
	}
	// Replica B shares the K8s Secret store with a completely cold local cache.
	mgrB, err := NewK8sSecretManager(K8sSecretManagerConfig{
		Client:                         secStore,
		Namespace:                      "sandbox-prod",
		ControllerID:                   "ctrl-ha",
		SupervisorTLSSecretName:        "sbx-shared-tls",
		SupervisorTLSRequireClientAuth: true,
	})
	if err != nil {
		t.Fatalf("NewK8sSecretManager B: %v", err)
	}

	slotSecs, err := mgrA.EnsureSlotSecrets(ctx, "tenant-a", "ws-1", "slot-sec-1", 1, "inst-1", "boot-1")
	if err != nil {
		t.Fatalf("EnsureSlotSecrets: %v", err)
	}
	if slotSecs.SupervisorAuthSecretName == "" || slotSecs.BootstrapTokenSecretName == "" ||
		slotSecs.SupervisorAuthSecretName == slotSecs.BootstrapTokenSecretName ||
		slotSecs.SupervisorTLSSecretName != "sbx-shared-tls" || !slotSecs.SupervisorTLSRequireClientAuth {
		t.Fatalf("unexpected SlotSecrets: %+v", slotSecs)
	}

	// Verify 3 distinct immutable secrets exist and auth secret matches supervisor base64 key format.
	authName, bootName, ctrlName := DeterministicSlotSecretNames("tenant-a", "ws-1", "slot-sec-1", 1)
	authSec, err := secStore.GetSecret(ctx, "sandbox-prod", authName)
	if err != nil || !authSec.Immutable {
		t.Fatalf("auth secret missing or mutable: %+v err=%v", authSec, err)
	}
	bootSec, err := secStore.GetSecret(ctx, "sandbox-prod", bootName)
	if err != nil || len(bootSec.Data["token"]) != 64 {
		t.Fatalf("boot secret invalid: err=%v len=%d", err, len(bootSec.Data["token"]))
	}
	if _, err := secStore.GetSecret(ctx, "sandbox-prod", ctrlName); err != nil {
		t.Fatalf("ctrl secret missing: %v", err)
	}

	// Cold Replica B hydrates SlotKeyMaterial directly from K8s Secret!
	matB, err := mgrB.ResolveSlotKeys(ctx, "tenant-a", "ws-1", "slot-sec-1", 1, "uid-pod-1")
	if err != nil {
		t.Fatalf("Replica B ResolveSlotKeys: %v", err)
	}
	if matB.InstanceID != "inst-1" || matB.BootGeneration != "boot-1" ||
		len(matB.CallerPrivKey) != ed25519.PrivateKeySize || len(matB.ServerPubKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected hydrated SlotKeyMaterial: %+v", matB)
	}

	// Verify caller.pub in authSec matches callerPriv.Public()!
	callerPubRaw, err := base64.StdEncoding.DecodeString(string(authSec.Data["caller.pub"]))
	if err != nil || !bytes.Equal(callerPubRaw, matB.CallerPrivKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("authSec caller.pub does not match ctrlSec caller.priv")
	}

	// Cross-tenant or wrong-generation lookup fails closed.
	if _, err := mgrB.ResolveSlotKeys(ctx, "tenant-other", "ws-1", "slot-sec-1", 1, "uid-pod-1"); !errors.Is(err, k8sdriver.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound for cross-tenant lookup, got %v", err)
	}

	// CleanupSlotSecrets removes all 3 secrets idempotently.
	if err := mgrA.CleanupSlotSecrets(ctx, "tenant-a", "ws-1", "slot-sec-1", 1); err != nil {
		t.Fatalf("CleanupSlotSecrets: %v", err)
	}
	for _, nm := range []string{authName, bootName, ctrlName} {
		if _, err := secStore.GetSecret(ctx, "sandbox-prod", nm); !errors.Is(err, k8sdriver.ErrSecretNotFound) {
			t.Fatalf("secret %s survived CleanupSlotSecrets: err=%v", nm, err)
		}
	}
	if err := mgrA.CleanupSlotSecrets(ctx, "tenant-a", "ws-1", "slot-sec-1", 1); err != nil {
		t.Fatalf("idempotent second CleanupSlotSecrets: %v", err)
	}
}

func makeParityTarGz(t *testing.T, files map[string]string, gzipped bool) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
		}); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	if !gzipped {
		return tarBuf.Bytes()
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatalf("gw.Write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gw.Close: %v", err)
	}
	return gzBuf.Bytes()
}

func setupEndToEndParityHarness(t *testing.T) (*Runtime, *composable.Manager, string, string) {
	t.Helper()
	// Allocate baseDir before registering cancel/server cleanups so LIFO
	// t.Cleanup drains all HTTP/RPC/supervisor goroutines before TempDir RemoveAll.
	baseDir := t.TempDir()
	wsDir := filepath.Join(baseDir, "workspace")
	projectedDir := filepath.Join(baseDir, "projected")
	t.Cleanup(func() {
		_ = filepath.Walk(projectedDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	podCli := newFakeK8sPodClient()
	secStore := newMemSecretClient()
	secMgr, err := NewK8sSecretManager(K8sSecretManagerConfig{
		Client:       secStore,
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-parity",
	})
	if err != nil {
		t.Fatalf("NewK8sSecretManager: %v", err)
	}

	drv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:             "sandbox-prod",
		ControllerID:          "ctrl-parity",
		Client:                podCli,
		RequireIdentityAnchor: true,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("k8sdriver.NewDriver: %v", err)
	}

	// Spin up a real in-process podruntime supervisor + worker pair lazily
	// whenever a RuntimePod is created so every HTTP RPC is 100% real Ed25519!

	var (
		srvMu   sync.Mutex
		addrByU = make(map[string]string)
	)

	// Wrap CreateRuntimePodWithUID by embedding podCli.
	livePodCli := &livePodSupervisorClient{
		fakeK8sPodClient: podCli,
		onCreate: func(spec k8sdriver.RuntimePodSpec, uid string) {
			var authSecretName, instID, bootGen string
			for _, sv := range spec.SecretVolumes {
				if sv.Name == "supervisor-auth" {
					authSecretName = sv.SecretName
				}
			}
			instID = spec.Containers[0].Env["SANDBOX_INSTANCE_ID"]
			bootGen = spec.Containers[0].Env["SANDBOX_BOOT_GENERATION"]
			authSec, err := secStore.GetSecret(context.Background(), spec.Namespace, authSecretName)
			if err != nil {
				t.Errorf("lookup auth secret %s: %v", authSecretName, err)
				return
			}
			callerPub, _ := base64.StdEncoding.DecodeString(string(authSec.Data["caller.pub"]))
			serverPriv, _ := base64.StdEncoding.DecodeString(string(authSec.Data["server.priv"]))

			sup, err := podsup.NewServer(podsup.Config{
				InstanceID:     instID,
				PodUID:         uid,
				BootGeneration: bootGen,
				CallerPubKey:   ed25519.PublicKey(callerPub),
				ServerPrivKey:  ed25519.PrivateKey(serverPriv),
				WorkspaceDir:   wsDir,
				ProjectedDir:   projectedDir,
				StagingDir:     filepath.Join(baseDir, "staging-"+uid),
				StateDir:       filepath.Join(baseDir, "state-"+uid),
				InitialReady:   true,
			})
			if err != nil {
				t.Errorf("podsup.NewServer: %v", err)
				return
			}

			runner, err := podexec.NewRunner(podexec.Config{
				ScriptDir:      filepath.Join(baseDir, "scripts-"+uid),
				StateDir:       filepath.Join(baseDir, "wstate-"+uid),
				BootGeneration: bootGen,
			})
			if err != nil {
				t.Errorf("podexec.NewRunner: %v", err)
				return
			}
			sConn, wConn := net.Pipe()
			sup.AttachWorker(sConn)
			rpcDone := make(chan struct{})
			go func() {
				defer close(rpcDone)
				_ = podrpc.Serve(ctx, wConn, runner)
			}()

			ts := httptest.NewServer(sup.Handler())
			t.Cleanup(func() {
				cancel()
				ts.Close()
				_ = sConn.Close()
				_ = wConn.Close()
				<-rpcDone
				_ = sup.Close()
			})
			u, _ := url.Parse(ts.URL)
			srvMu.Lock()
			addrByU[uid] = u.Host
			srvMu.Unlock()
		},
	}

	drvLive, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:             "sandbox-prod",
		ControllerID:          "ctrl-parity",
		Client:                livePodCli,
		RequireIdentityAnchor: true,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver(live): %v", err)
	}
	_ = drv

	execBridge, err := k8sdriver.NewRuntimePodExecutor(k8sdriver.RuntimePodExecutorConfig{
		Driver:                drvLive,
		Keys:                  secMgr,
		Scheme:                "http",
		RequireIdentityAnchor: true,
		EndpointAddress: func(ep k8sdriver.SupervisorEndpoint) string {
			srvMu.Lock()
			defer srvMu.Unlock()
			return addrByU[ep.PodUID]
		},
	})
	if err != nil {
		t.Fatalf("NewRuntimePodExecutor: %v", err)
	}

	rt, err := New(Config{
		Driver:                  drvLive,
		Executor:                execBridge,
		Secrets:                 secMgr,
		DefaultIsolationProfile: multitenant.IsolationHardened,
		PollInterval:            10 * time.Millisecond,
		ReadyTimeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("k8sruntime.New: %v", err)
	}

	boolTrue := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding: {Enabled: &boolTrue},
		},
	})
	if err != nil {
		t.Fatalf("composable.Compile: %v", err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(rt),
		composable.WithRuntimeReconciler(rt),
		composable.WithSlotExecutor(rt),
		composable.WithSlotStreamExecutor(rt),
		composable.WithSlotFileTransfer(rt),
	)
	if err != nil {
		t.Fatalf("composable.NewManager: %v", err)
	}
	return rt, mgr, wsDir, projectedDir
}

type livePodSupervisorClient struct {
	*fakeK8sPodClient
	onCreate func(spec k8sdriver.RuntimePodSpec, uid string)
}

func (c *livePodSupervisorClient) CreateRuntimePodWithUID(ctx context.Context, spec k8sdriver.RuntimePodSpec) (string, error) {
	uid, err := c.fakeK8sPodClient.CreateRuntimePodWithUID(ctx, spec)
	if err != nil {
		return "", err
	}
	if c.onCreate != nil {
		c.onCreate(spec, uid)
	}
	return uid, nil
}

func TestK8sRuntimeFullParityFilesArchivesStreamingExecAndCounters(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rt, mgr, wsDir, projectedDir := setupEndToEndParityHarness(t)
	counters := &instance.FileTransferCounters{}
	rt.SetFileCounters(counters)

	// Create a composable workspace with coding slot (backed by real K8s RuntimePod + supervisor + worker!).
	ws, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-parity-1",
		TenantID:     "tenant-parity",
		Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	codingSlot, ok := ws.Slots[composable.CapabilityCoding]
	if !ok {
		t.Fatal("missing coding slot")
	}

	// 1. Native /files write, append, read, delete on /mnt/user-data AND /mnt/projected.
	wRes, err := mgr.WriteWorkspaceFileForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.FileWriteRequest{
		Path: "/mnt/user-data/src/app.txt",
		Mode: 0o644,
	}, strings.NewReader("hello "))
	if err != nil || wRes.SizeBytes != 6 {
		t.Fatalf("WriteWorkspaceFileForTenant = (%+v, %v)", wRes, err)
	}
	if _, err := mgr.WriteWorkspaceFileForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.FileWriteRequest{
		Path:   "/mnt/user-data/src/app.txt",
		Append: true,
	}, strings.NewReader("k8s")); err != nil {
		t.Fatalf("append workspace file: %v", err)
	}
	var readBuf bytes.Buffer
	rRes, err := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.FileReadRequest{
		Path: "/mnt/user-data/src/app.txt",
	}, &readBuf)
	if err != nil || readBuf.String() != "hello k8s" || rRes.SizeBytes != 9 {
		t.Fatalf("ReadWorkspaceFileForTenant = (%+v, %q, %v)", rRes, readBuf.String(), err)
	}
	if raw, err := os.ReadFile(filepath.Join(wsDir, "src/app.txt")); err != nil || string(raw) != "hello k8s" {
		t.Fatalf("disk workspace file mismatch: (%q, %v)", string(raw), err)
	}

	// EISDIR parity on regular-only delete of directory.
	if _, err := mgr.DeleteWorkspaceFileForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.FileDeleteRequest{
		Path: "/mnt/user-data/src",
	}); !errors.Is(err, instance.ErrFileIsDirectory) {
		t.Fatalf("expected ErrFileIsDirectory deleting dir, got %v", err)
	}
	// Delete regular file + ignore_missing.
	dRes, err := mgr.DeleteWorkspaceFileForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.FileDeleteRequest{
		Path: "/mnt/user-data/src/app.txt",
	})
	if err != nil || !dRes.Deleted {
		t.Fatalf("DeleteWorkspaceFileForTenant = (%+v, %v)", dRes, err)
	}
	dMiss, err := mgr.DeleteWorkspaceFileForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.FileDeleteRequest{
		Path:          "/mnt/user-data/src/app.txt",
		IgnoreMissing: true,
	})
	if err != nil || dMiss.Deleted {
		t.Fatalf("DeleteWorkspaceFileForTenant(ignoreMissing) = (%+v, %v)", dMiss, err)
	}

	// 2. Archive extract (tar.gz) into /mnt/projected with replace=["public"] & read_only=true!
	projectedGz := makeParityTarGz(t, map[string]string{
		"public/pdf/BUNDLE.md": "# PDF Bundle",
		"public/pdf/run.sh":    "echo ok",
	}, true)
	extRes, err := mgr.ExtractWorkspaceArchiveForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.ArchiveExtractRequest{
		Dest:     "/mnt/projected",
		Replace:  []string{"public"},
		ReadOnly: true,
		Gzipped:  true,
	}, bytes.NewReader(projectedGz))
	if err != nil || extRes.FilesExtracted != 2 || len(extRes.Replaced) != 1 || extRes.Replaced[0] != "public" {
		t.Fatalf("ExtractWorkspaceArchiveForTenant(/mnt/projected) = (%+v, %v)", extRes, err)
	}
	if raw, err := os.ReadFile(filepath.Join(projectedDir, "public/pdf/BUNDLE.md")); err != nil || string(raw) != "# PDF Bundle" {
		t.Fatalf("projected file not extracted: (%q, %v)", string(raw), err)
	}

	// Verify host-side SanitizeTarArchive rejects symlink tar BEFORE touching Pod!
	var evilTar bytes.Buffer
	etw := tar.NewWriter(&evilTar)
	_ = etw.WriteHeader(&tar.Header{Name: "pwn", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = etw.Close()
	if _, err := rt.ExtractSlotArchive(ctx, codingSlot.SlotID, codingSlot.ResourceKind, instance.ArchiveExtractRequest{
		Dest: "/mnt/user-data",
	}, bytes.NewReader(evilTar.Bytes())); !errors.Is(err, instance.ErrArchiveInvalid) {
		t.Fatalf("expected ErrArchiveInvalid for malicious symlink tar, got %v", err)
	}

	// 3. Pack archive from /mnt/projected and verify host-sanitized tar stream.
	var packedProjected bytes.Buffer
	pRes, err := mgr.PackWorkspaceArchiveForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.ArchivePackRequest{
		Path: "/mnt/projected/public",
	}, &packedProjected)
	if err != nil || pRes.FilesPacked != 2 {
		t.Fatalf("PackWorkspaceArchiveForTenant = (%+v, %v)", pRes, err)
	}

	// 4. Verify FileTransferCounters recorded ops, bytes, projected syncs, and archive rejection!
	snap := counters.Snapshot()
	if snap.ReadOps < 1 || snap.WriteOps < 2 || snap.DeleteOps < 3 ||
		snap.ArchiveExtractOps < 2 || snap.ArchivePackOps < 1 ||
		snap.ProjectedSyncOps < 1 || snap.ArchiveRejected < 1 ||
		snap.BytesRx == 0 || snap.BytesTx == 0 {
		t.Fatalf("unexpected FileTransferCounters snapshot: %+v", snap)
	}

	// 5. Synchronous SlotExecutor (ExecInSlot) with split stdout & stderr.
	execRes, err := rt.ExecInSlot(ctx, codingSlot.SlotID, codingSlot.ResourceKind, instance.ExecRequest{
		Command: `printf "out-sync"; printf "err-sync" >&2; exit 3`,
	})
	if err != nil || execRes.ExitCode != 3 || execRes.Stdout != "out-sync" || execRes.Stderr != "err-sync" {
		t.Fatalf("ExecInSlot = (%+v, %v)", execRes, err)
	}

	// 6. Asynchronous streaming exec jobs via composable.Manager (Start -> Wait -> Poll -> Cancel)!
	jobSnap, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.ExecJobRequest{
		Command: `printf "chunk-1\n"; printf "stderr-1\n" >&2; sleep 0.05; printf "chunk-2\n"`,
	})
	if err != nil || jobSnap.JobID == "" {
		t.Fatalf("StartWorkspaceExecJobForTenant = (%+v, %v)", jobSnap, err)
	}
	var (
		seenSeq uint64
		gotOut  strings.Builder
		gotErr  strings.Builder
		finalJS composable.WorkspaceExecJobSnapshot
	)
	for i := 0; i < 30; i++ {
		upd, wErr := mgr.WaitWorkspaceExecJobUpdateForTenant(ctx, "tenant-parity", ws.ID, jobSnap.JobID, seenSeq)
		if wErr != nil {
			t.Fatalf("WaitWorkspaceExecJobUpdateForTenant: %v", wErr)
		}
		for _, ch := range upd.Chunks {
			seenSeq = ch.Seq
			if ch.Stream == "stderr" {
				gotErr.WriteString(ch.Data)
			} else {
				gotOut.WriteString(ch.Data)
			}
		}
		if upd.State.IsTerminal() {
			finalJS = upd
			break
		}
	}
	if finalJS.State != instance.ExecJobExited || finalJS.ExitCode == nil || *finalJS.ExitCode != 0 {
		t.Fatalf("unexpected streaming job final state: %+v", finalJS)
	}
	if gotOut.String() != "chunk-1\nchunk-2\n" || gotErr.String() != "stderr-1\n" {
		t.Fatalf("streaming job chunks mismatch: out=%q err=%q", gotOut.String(), gotErr.String())
	}

	// Cancel running async streaming exec job and confirm ExecJobCancelled.
	longJob, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-parity", ws.ID, ws.Generation, composable.CapabilityCoding, instance.ExecJobRequest{
		Command: `printf "running\n"; sleep 10`,
	})
	if err != nil {
		t.Fatalf("StartWorkspaceExecJobForTenant(long): %v", err)
	}
	_, _ = mgr.WaitWorkspaceExecJobUpdateForTenant(ctx, "tenant-parity", ws.ID, longJob.JobID, 0)
	if _, err := mgr.CancelWorkspaceExecJobForTenant(ctx, "tenant-parity", ws.ID, longJob.JobID); err != nil {
		t.Fatalf("CancelWorkspaceExecJobForTenant: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		polled, pErr := mgr.PollWorkspaceExecJobForTenant(ctx, "tenant-parity", ws.ID, longJob.JobID, 0)
		if pErr == nil && polled.State == instance.ExecJobCancelled {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	polled, _ := mgr.PollWorkspaceExecJobForTenant(ctx, "tenant-parity", ws.ID, longJob.JobID, 0)
	t.Fatalf("expected long job to reach ExecJobCancelled, got %+v", polled)
}

func TestAllocatePeerPodWiresProjectedTmpfsReadOnlyOnWorkerAndBrowser(t *testing.T) {
	ctx := context.Background()
	podClient := newFakeK8sPodClient()
	secClient := newMemSecretClient()
	drv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:    "sandbox-projected",
		ControllerID: "ctrl-projected",
		Client:       podClient,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses:         []string{"gvisor"},
			PreferredHardenedK8sClass: "gvisor",
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	secMgr, err := NewK8sSecretManager(K8sSecretManagerConfig{
		Client:       secClient,
		Namespace:    "sandbox-projected",
		ControllerID: "ctrl-projected",
	})
	if err != nil {
		t.Fatalf("NewK8sSecretManager: %v", err)
	}
	rt, err := New(Config{
		Driver:                  drv,
		Secrets:                 secMgr,
		DefaultIsolationProfile: multitenant.IsolationHardened,
		PollInterval:            5 * time.Millisecond,
		ReadyTimeout:            2 * time.Second,
	})
	if err != nil {
		t.Fatalf("k8sruntime.New: %v", err)
	}

	// Allocate a browser slot with /mnt/projected tmpfs (size=32m) so both worker AND browser containers exist.
	allocRes, err := rt.Allocate(ctx, composable.AllocationRequest{
		TenantID:       "tenant-projected",
		WorkspaceID:    "ws-projected",
		SlotID:         "slot-projected-1",
		SlotGeneration: 1,
		AccessMode:     composable.AccessModeControl,
		Spec: composable.CapabilitySpec{
			ID:          composable.PresetBrowser,
			Adapter:     composable.AdapterCDP,
			Image:       "example/browser:v1",
			NanoCPUs:    1_000_000_000,
			MemoryBytes: 512 << 20,
			Tmpfs: map[string]string{
				"/tmp":           "rw,noexec,nosuid,nodev,size=64m",
				"/mnt/projected": "rw,nosuid,nodev,size=32m,mode=0755",
			},
		},
	})
	if err != nil {
		t.Fatalf("Allocate with /mnt/projected tmpfs: %v", err)
	}
	if allocRes.RuntimeRef == nil {
		t.Fatal("expected non-nil RuntimeRef")
	}

	podClient.mu.Lock()
	defer podClient.mu.Unlock()
	if len(podClient.specs) != 1 {
		t.Fatalf("expected 1 created RuntimePodSpec, got %d", len(podClient.specs))
	}
	var spec k8sdriver.RuntimePodSpec
	for _, s := range podClient.specs {
		spec = s
	}

	// 1. Verify projected-vol memory EmptyDir with 32 MiB size limit.
	var foundProjectedVol bool
	for _, v := range spec.Volumes {
		if v.Name == "projected-vol" {
			foundProjectedVol = true
			if v.Medium != "Memory" || v.SizeLimitBytes != 32<<20 {
				t.Fatalf("unexpected projected-vol: %+v", v)
			}
		}
	}
	if !foundProjectedVol {
		t.Fatalf("PodSpec missing projected-vol: %+v", spec.Volumes)
	}

	// 2. Verify supervisor mounts /mnt/projected RW + --projected-dir /mnt/projected,
	// while worker AND browser mount /mnt/projected kernel-enforced ReadOnly: true.
	var sawSup, sawWorker, sawBrowser bool
	for _, c := range spec.Containers {
		var projectedMount *k8sdriver.VolumeMountSpec
		for i := range c.VolumeMounts {
			if c.VolumeMounts[i].MountPath == instance.DefaultProjectedTargetPath {
				projectedMount = &c.VolumeMounts[i]
				break
			}
		}
		if projectedMount == nil || projectedMount.Name != "projected-vol" {
			t.Fatalf("container %q missing projected-vol mount at /mnt/projected: %+v", c.Name, c.VolumeMounts)
		}
		switch c.Name {
		case "supervisor":
			sawSup = true
			if projectedMount.ReadOnly {
				t.Fatal("supervisor /mnt/projected mount must be RW (ReadOnly=false)")
			}
			hasFlag := false
			for i := 0; i+1 < len(c.Args); i++ {
				if c.Args[i] == "--projected-dir" && c.Args[i+1] == instance.DefaultProjectedTargetPath {
					hasFlag = true
					break
				}
			}
			if !hasFlag {
				t.Fatalf("supervisor args missing --projected-dir /mnt/projected: %v", c.Args)
			}
		case "worker":
			sawWorker = true
			if !projectedMount.ReadOnly {
				t.Fatal("worker /mnt/projected mount MUST be kernel-enforced ReadOnly=true")
			}
		case "browser":
			sawBrowser = true
			if !projectedMount.ReadOnly {
				t.Fatal("browser /mnt/projected mount MUST be kernel-enforced ReadOnly=true")
			}
		}
	}
	if !sawSup || !sawWorker || !sawBrowser {
		t.Fatalf("missing expected containers: sup=%v worker=%v browser=%v", sawSup, sawWorker, sawBrowser)
	}
}

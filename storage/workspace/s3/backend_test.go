package s3_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	instancefile "github.com/shell-echo/sandbox/instance/file"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/storage/workspace"
	ws3 "github.com/shell-echo/sandbox/storage/workspace/s3"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

type s3Obj struct {
	data []byte
	etag string
}

type faultS3Server struct {
	mu               sync.Mutex
	objects          map[string]s3Obj
	etagSeq          int
	requestCount     atomic.Int64
	failAllPuts      bool
	failHeadGets     bool
	dropHeadPutReply bool
	tamperSnapshots  bool
	onSnapshotPut    func()
}

func startFaultS3(t *testing.T) (*httptest.Server, *faultS3Server, *s3client.Client) {
	t.Helper()
	fs := &faultS3Server{objects: make(map[string]s3Obj)}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(fs.handle))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	client, err := s3client.New(s3client.Config{
		Endpoint:        srv.URL,
		Bucket:          "local-ws-test",
		Region:          "ap-guangzhou",
		AddressingStyle: s3client.AddressingPath,
		KeyPrefix:       "local-workspaces/v1",
		Credentials: s3client.Credentials{
			AccessKeyID: "AKID_TEST",
			SecretKey:   "SECRET_TEST",
		},
		TLSConfig: tlsCfg,
	})
	if err != nil {
		t.Fatalf("s3client.New: %v", err)
	}
	return srv, fs, client
}

func (f *faultS3Server) handle(w http.ResponseWriter, r *http.Request) {
	f.requestCount.Add(1)
	key := strings.TrimPrefix(r.URL.Path, "/")
	if r.Method == http.MethodPut && strings.HasSuffix(key, ".tar") {
		f.mu.Lock()
		hook := f.onSnapshotPut
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch r.Method {
	case http.MethodHead:
		obj, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.Header().Set("ETag", obj.etag)
		w.WriteHeader(http.StatusOK)

	case http.MethodPut:
		if f.failAllPuts {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Header.Get("If-None-Match") == "*" {
			if _, exists := f.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		if im := r.Header.Get("If-Match"); im != "" {
			obj, exists := f.objects[key]
			if !exists || obj.etag != im {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if s3client.SHA256Hex(body) != r.Header.Get("X-Amz-Content-Sha256") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.etagSeq++
		etag := `"etag-` + strconv.Itoa(f.etagSeq) + `"`
		f.objects[key] = s3Obj{data: body, etag: etag}

		// Simulate lost reply AFTER server committed HEAD.
		if f.dropHeadPutReply && strings.HasSuffix(key, "/HEAD") {
			f.dropHeadPutReply = false
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		if f.failHeadGets && strings.HasSuffix(key, "/HEAD") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		obj, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out := append([]byte(nil), obj.data...)
		if f.tamperSnapshots && strings.HasSuffix(key, ".tar") && len(out) > 0 {
			out[0] ^= 0xff
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.Header().Set("ETag", obj.etag)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)

	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

type localMountDriver struct {
	mu                   sync.Mutex
	containers           map[string]*localContainer
	onStop               func(id string)
	failNextInspectMount bool
}

type localContainer struct {
	spec  instance.Spec
	state instance.RuntimeState
	mount instance.WorkspaceMountEvidence
}

func newLocalMountDriver() *localMountDriver {
	return &localMountDriver{containers: make(map[string]*localContainer)}
}

func (d *localMountDriver) Create(_ context.Context, id string, spec instance.Spec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers[id] = &localContainer{spec: spec, state: instance.RuntimeStopped}
	return nil
}

func (d *localMountDriver) CreateWithWorkspace(_ context.Context, id string, spec instance.Spec, mount instance.WorkspaceMountPlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	labels := make(map[string]string, len(mount.Labels))
	for k, v := range mount.Labels {
		labels[k] = v
	}
	d.containers[id] = &localContainer{
		spec:  spec,
		state: instance.RuntimeStopped,
		mount: instance.WorkspaceMountEvidence{
			Present:   true,
			Kind:      mount.Kind,
			Source:    mount.Source,
			Target:    mount.Target,
			ReadWrite: true,
			Labels:    labels,
		},
	}
	return nil
}

func (d *localMountDriver) InspectWorkspaceMount(_ context.Context, id string) (instance.WorkspaceMountEvidence, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failNextInspectMount {
		d.failNextInspectMount = false
		return instance.WorkspaceMountEvidence{}, errors.New("simulated post-stop inspect failure before commit")
	}
	c, ok := d.containers[id]
	if !ok {
		return instance.WorkspaceMountEvidence{}, instance.ErrNotFound
	}
	return c.mount, nil
}

func (d *localMountDriver) mountSource(id string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.containers[id].mount.Source
}

func (d *localMountDriver) List(_ context.Context) ([]instance.RuntimeResource, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]instance.RuntimeResource, 0, len(d.containers))
	for id, c := range d.containers {
		out = append(out, instance.RuntimeResource{ID: id, Spec: c.spec})
	}
	return out, nil
}

func (d *localMountDriver) Inspect(_ context.Context, id string) (instance.RuntimeObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.containers[id]
	if !ok {
		return instance.RuntimeObservation{}, instance.ErrNotFound
	}
	return instance.RuntimeObservation{State: c.state}, nil
}

func (d *localMountDriver) Start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers[id].state = instance.RuntimeRunning
	return nil
}

func (d *localMountDriver) Stop(_ context.Context, id string) error {
	d.mu.Lock()
	hook := d.onStop
	d.containers[id].state = instance.RuntimeStopped
	d.mu.Unlock()
	if hook != nil {
		hook(id)
	}
	return nil
}

func (d *localMountDriver) Remove(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.containers, id)
	return nil
}

func TestS3LifecycleRoundTripUnknownHeadRecoveryAndCASConflict(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{
		Client:      client,
		ScratchRoot: scratch,
	})
	if err != nil {
		t.Fatalf("ws3.New: %v", err)
	}
	reg, err := workspace.OpenRegistry(filepath.Join(t.TempDir(), "bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	mgr, err := workspace.NewManager("deerflow-prod", backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	drv := newLocalMountDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))
	if err != nil {
		t.Fatal(err)
	}

	// Session 1: Create -> Start -> write files -> Stop (with lost HEAD reply!) -> Remove.
	inst1, err := svc.Create(ctx, instance.Spec{Name: "s1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-0011223344556677"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst1.ID); err != nil {
		t.Fatalf("Start s1: %v", err)
	}
	mount1 := drv.mountSource(inst1.ID)
	if err := os.WriteFile(filepath.Join(mount1, "notes.txt"), []byte("session-1-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	fs.mu.Lock()
	fs.dropHeadPutReply = true
	fs.mu.Unlock()
	if _, err := svc.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("Stop s1 with recoverable lost HEAD reply: %v", err)
	}
	if err := svc.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("Remove s1: %v", err)
	}
	if _, err := os.Stat(mount1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scratch mount1 should be cleaned up after committed remove, stat err = %v", err)
	}

	// Session 2: Re-attach same logical workspace, verify hydrated data, test CAS conflict protection.
	inst2, err := svc.Create(ctx, instance.Spec{Name: "s2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-0011223344556677"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst2.ID); err != nil {
		t.Fatalf("Start s2: %v", err)
	}
	mount2 := drv.mountSource(inst2.ID)
	got, err := os.ReadFile(filepath.Join(mount2, "notes.txt"))
	if err != nil || string(got) != "session-1-data" {
		t.Fatalf("hydrated notes.txt = (%q, %v), want session-1-data", string(got), err)
	}

	if err := os.WriteFile(filepath.Join(mount2, "notes.txt"), []byte("session-2-conflict"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	for k, v := range fs.objects {
		if strings.HasSuffix(k, "/HEAD") {
			v.etag = `"concurrent-writer-etag"`
			fs.objects[k] = v
		}
	}
	fs.mu.Unlock()

	if _, err := svc.Stop(ctx, inst2.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Stop s2 under CAS conflict = %v, want ErrWorkspaceProtected", err)
	}
	if err := svc.Remove(ctx, inst2.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Remove s2 under CAS conflict = %v, want ErrWorkspaceProtected", err)
	}
	stillThere, err := os.ReadFile(filepath.Join(mount2, "notes.txt"))
	if err != nil || string(stillThere) != "session-2-conflict" {
		t.Fatalf("conflicted local copy lost: (%q, %v)", string(stillThere), err)
	}
}

// P0-R3: Pre-existing remote snapshot with SAME byte length but CORRUPTED content
// MUST NOT be deduplicated/reused; Commit MUST quarantine and retain local copy!
func TestS3SameSizeCorruptedExistingSnapshotRefusesHeadPublishAndRetainsLocalCopy(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, _ := workspace.NewManager("ns-dedup", backend, reg)
	drv := newLocalMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst, err := svc.Create(ctx, instance.Spec{Name: "d1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-dedup"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	mountDir := drv.mountSource(inst.ID)
	if err := os.WriteFile(filepath.Join(mountDir, "good.txt"), []byte("precious-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Precompute the exact archive bytes & SHA-256 that Commit will generate, then
	// plant a SAME-SIZE CORRUPTED object at snapshots/<sha256>.tar on the remote store.
	var expectedArchive bytes.Buffer
	stats, err := snapshot.Archive(ctx, mountDir, &expectedArchive, snapshot.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	corrupted := append([]byte(nil), expectedArchive.Bytes()...)
	corrupted[0] ^= 0xff
	shaHex := strings.TrimPrefix(stats.ArchiveSHA256, "sha256:")
	wsID := workspace.DeriveWorkspaceID("ns-dedup", "df-ws-dedup")
	scopeHash := workspace.DeriveScopeHash("ns-dedup")
	snapKey := "local-ws-test/local-workspaces/v1/" + scopeHash + "/" + wsID + "/snapshots/" + shaHex + ".tar"

	fs.mu.Lock()
	fs.objects[snapKey] = s3Obj{data: corrupted, etag: `"corrupt-etag"`}
	fs.mu.Unlock()

	// Stop MUST detect digest mismatch on existing object and fail with ErrWorkspaceProtected!
	if _, err := svc.Stop(ctx, inst.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Stop with same-size corrupted remote snapshot = %v, want ErrWorkspaceProtected", err)
	}
	// HEAD MUST NOT have been published!
	fs.mu.Lock()
	for k := range fs.objects {
		if strings.HasSuffix(k, "/HEAD") {
			t.Fatalf("HEAD was published pointing to corrupted snapshot: %s", k)
		}
	}
	fs.mu.Unlock()
	// Remove MUST refuse and preserve local copy!
	if err := svc.Remove(ctx, inst.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Remove after quarantined dedup = %v, want ErrWorkspaceProtected", err)
	}
	got, err := os.ReadFile(filepath.Join(mountDir, "good.txt"))
	if err != nil || string(got) != "precious-content" {
		t.Fatalf("local copy lost: (%q, %v)", string(got), err)
	}
}

// P1-R1: HEAD PUT succeeds on server, reply is lost, AND immediate HEAD re-read
// also fails -> controller restarts -> PendingCommit persisted on disk lets the
// restarted process idempotently recognize its own commit instead of Conflict!
func TestS3PendingCommitCrossProcessRecoveryAfterDoubleNetworkFailure(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	dir := t.TempDir()
	scratch := filepath.Join(dir, "scratch")
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	backend1, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	mgr1, _ := workspace.NewManager("ns-p1r1", backend1, reg1)
	drv := newLocalMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	inst, err := svc1.Create(ctx, instance.Spec{Name: "p1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p1r1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	mountDir := drv.mountSource(inst.ID)
	if err := os.WriteFile(filepath.Join(mountDir, "data.txt"), []byte("must-survive-restart"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Inject BOTH dropped HEAD PUT reply AND failed immediate HEAD GET re-check!
	fs.mu.Lock()
	fs.dropHeadPutReply = true
	fs.failHeadGets = true
	fs.mu.Unlock()
	if _, err := svc1.Stop(ctx, inst.ID); err == nil {
		t.Fatal("expected Stop to fail when both HEAD reply and immediate re-check failed")
	}
	// Close controller 1 (simulating process restart).
	_ = repo1.Close()
	_ = reg1.Close()

	// Network heals; start controller 2 against the same disk files!
	fs.mu.Lock()
	fs.failHeadGets = false
	fs.mu.Unlock()

	backend2, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-p1r1", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); err != nil {
		t.Fatalf("Recover controller 2: %v", err)
	}
	// Remove runs compensating commit which MUST recognize its own PendingCommit on HEAD (NO Conflict!).
	if err := svc2.Remove(ctx, inst.ID); err != nil {
		t.Fatalf("Remove after restart must idempotently confirm PendingCommit, got: %v", err)
	}

	// Verify data is genuinely readable by a brand-new instance.
	inst2, err := svc2.Create(ctx, instance.Spec{Name: "p2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p1r1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Start(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(drv.mountSource(inst2.ID), "data.txt"))
	if err != nil || string(got) != "must-survive-restart" {
		t.Fatalf("rehydrated data.txt = (%q, %v)", string(got), err)
	}
}

// P2-01 / P2-02 / Section 6.1: Independent workspaces MUST genuinely overlap
// concurrently up to MaxConcurrentTransfers=2, MUST NOT exceed the cap of 2
// when 3 workspaces flush at once, and a serial implementation MUST FAIL!
func TestIndependentWorkspacesFlushConcurrently(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{
		Client:                 client,
		ScratchRoot:            scratch,
		MaxConcurrentTransfers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, _ := workspace.NewManager("ns-conc", backend, reg)
	drv := newLocalMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	instA, _ := svc.Create(ctx, instance.Spec{Name: "a", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-conc-a"})
	instB, _ := svc.Create(ctx, instance.Spec{Name: "b", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-conc-b"})
	instC, _ := svc.Create(ctx, instance.Spec{Name: "c", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-conc-c"})
	for _, inst := range []*instance.Instance{instA, instB, instC} {
		if _, err := svc.Start(ctx, inst.ID); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(drv.mountSource(inst.ID), "f.txt"), []byte(inst.Name), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var inFlight atomic.Int32
	var peakInFlight atomic.Int32
	twoActive := make(chan struct{})
	releaseFirstTwo := make(chan struct{})
	var twoOnce sync.Once

	fs.mu.Lock()
	fs.onSnapshotPut = func() {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := peakInFlight.Load()
			if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur == 2 {
			twoOnce.Do(func() { close(twoActive) })
		}
		<-releaseFirstTwo
	}
	fs.mu.Unlock()

	errCh := make(chan error, 3)
	for _, inst := range []*instance.Instance{instA, instB, instC} {
		id := inst.ID
		go func() {
			_, stopErr := svc.Stop(ctx, id)
			errCh <- stopErr
		}()
	}

	// Strictly require 2 snapshot PUTs to overlap simultaneously within 2s;
	// a serialized implementation will time out here and FAIL the test.
	select {
	case <-twoActive:
	case <-time.After(2 * time.Second):
		close(releaseFirstTwo)
		t.Fatal("timed out waiting for 2 concurrent workspace flushes to overlap simultaneously")
	}

	// While the first 2 are held in flight, the 3rd MUST stay gated by the
	// semaphore (peakInFlight must never exceed MaxConcurrentTransfers=2).
	time.Sleep(100 * time.Millisecond)
	if got := inFlight.Load(); got != 2 {
		close(releaseFirstTwo)
		t.Fatalf("inFlight while barrier held = %d, want 2", got)
	}
	if peak := peakInFlight.Load(); peak != 2 {
		close(releaseFirstTwo)
		t.Fatalf("peakInFlight = %d, want exactly 2", peak)
	}

	close(releaseFirstTwo)
	for range 3 {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent Stop failed: %v", err)
		}
	}
	if peak := peakInFlight.Load(); peak != 2 {
		t.Fatalf("final peakInFlight = %d, want 2", peak)
	}
}

// P0-N1: Initializing S3 Backend MUST NOT delete unknown/pre-existing files in
// scratch_root/staging or scratch_root/archives.
func TestS3StartupPreservesUnknownFilesInScratchSubdirs(t *testing.T) {
	_, _, client := startFaultS3(t)
	scratch := t.TempDir()
	for _, sub := range []string{"staging", "archives"} {
		if err := os.MkdirAll(filepath.Join(scratch, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stagingForeign := filepath.Join(scratch, "staging", "other-service.dat")
	archivesForeign := filepath.Join(scratch, "archives", "important-backup.tar")
	if err := os.WriteFile(stagingForeign, []byte("keep-staging"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivesForeign, []byte("keep-archives"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch}); err != nil {
		t.Fatalf("ws3.New: %v", err)
	}
	if got, err := os.ReadFile(stagingForeign); err != nil || string(got) != "keep-staging" {
		t.Fatalf("startup sweep destroyed foreign staging file: (%q, %v)", string(got), err)
	}
	if got, err := os.ReadFile(archivesForeign); err != nil || string(got) != "keep-archives" {
		t.Fatalf("startup sweep destroyed foreign archives file: (%q, %v)", string(got), err)
	}
}

// P1-N2: Full non-root lifecycle with a read-only 0500 directory containing a
// 0400 file: Stop -> Start (re-hydrate over 0500 dir) -> Stop -> Remove ->
// re-attach on new instance -> verify perms & content -> Remove!
func TestS3ReadOnlyDirFullNonRootLifecycle(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root UID to enforce 0500 read-only directory semantics")
	}
	ctx := context.Background()
	_, _, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, _ := workspace.NewManager("ns-ro", backend, reg)
	drv := newLocalMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst1, err := svc.Create(ctx, instance.Spec{Name: "ro1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-ro"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	mount1 := drv.mountSource(inst1.ID)
	roDir := filepath.Join(mount1, "rodir")
	roFile := filepath.Join(roDir, "data.txt")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roFile, []byte("immutable-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roFile, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}

	// Stop commits snapshot containing 0500 dir + 0400 file.
	if _, err := svc.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("Stop 1 with 0500 dir: %v", err)
	}
	// Second Start on same instance MUST cleanly clear old 0500 dir and re-hydrate!
	if _, err := svc.Start(ctx, inst1.ID); err != nil {
		t.Fatalf("Start 2 re-hydrating over 0500 dir: %v", err)
	}
	if _, err := svc.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("Stop 2 with 0500 dir: %v", err)
	}
	// Remove MUST cleanly delete the 0500 scratch dir and detach the binding!
	if err := svc.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("Remove 1 with 0500 dir: %v", err)
	}
	if _, err := os.Stat(mount1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mount1 still exists after Remove: %v", err)
	}

	// New instance attaches same workspace and verifies 0500/0400 + content survived.
	inst2, err := svc.Create(ctx, instance.Spec{Name: "ro2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-ro"})
	if err != nil {
		t.Fatalf("Create inst2 after ro1 remove: %v", err)
	}
	if _, err := svc.Start(ctx, inst2.ID); err != nil {
		t.Fatalf("Start inst2: %v", err)
	}
	mount2 := drv.mountSource(inst2.ID)
	dirInfo, err := os.Stat(filepath.Join(mount2, "rodir"))
	if err != nil || dirInfo.Mode().Perm() != 0o500 {
		t.Fatalf("rehydrated rodir perm = (%v, %v), want 0500", dirInfo, err)
	}
	fileInfo, err := os.Stat(filepath.Join(mount2, "rodir", "data.txt"))
	if err != nil || fileInfo.Mode().Perm() != 0o400 {
		t.Fatalf("rehydrated data.txt perm = (%v, %v), want 0400", fileInfo, err)
	}
	got, err := os.ReadFile(filepath.Join(mount2, "rodir", "data.txt"))
	if err != nil || string(got) != "immutable-data" {
		t.Fatalf("rehydrated data.txt = (%q, %v)", string(got), err)
	}
	if _, err := svc.Stop(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Remove(ctx, inst2.ID); err != nil {
		t.Fatalf("Remove inst2 with 0500 dir: %v", err)
	}
}

// Section 6.2: Verify REAL s3client + ws3.New produce distinct StorageProfileID
// when target config changes, and identical StorageProfileID on SecretKey rotation.
func TestRealS3StorageProfileIDChangesOnTargetChangeNotSecretRotation(t *testing.T) {
	scratch1 := t.TempDir()
	scratch2 := t.TempDir()
	buildProfile := func(endpoint, bucket, region string, style s3client.AddressingStyle, prefix, secret, scratch string) string {
		t.Helper()
		c, err := s3client.New(s3client.Config{
			Endpoint:        endpoint,
			Bucket:          bucket,
			Region:          region,
			AddressingStyle: style,
			KeyPrefix:       prefix,
			Credentials:     s3client.Credentials{AccessKeyID: "AKID", SecretKey: secret},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := ws3.New(ws3.Config{Client: c, ScratchRoot: scratch})
		if err != nil {
			t.Fatal(err)
		}
		return b.StorageProfileID()
	}

	base := buildProfile("https://s3.example.com", "bucket-a", "us-east-1", s3client.AddressingVirtualHosted, "v1", "secret-1", scratch1)
	rotated := buildProfile("https://s3.example.com", "bucket-a", "us-east-1", s3client.AddressingVirtualHosted, "v1", "secret-2-rotated", scratch1)
	if base != rotated {
		t.Fatalf("secret key rotation must NOT change StorageProfileID (%q != %q)", base, rotated)
	}

	variants := map[string]string{
		"endpoint":         buildProfile("https://other.example.com", "bucket-a", "us-east-1", s3client.AddressingVirtualHosted, "v1", "secret-1", scratch1),
		"bucket":           buildProfile("https://s3.example.com", "bucket-b", "us-east-1", s3client.AddressingVirtualHosted, "v1", "secret-1", scratch1),
		"region":           buildProfile("https://s3.example.com", "bucket-a", "ap-guangzhou", s3client.AddressingVirtualHosted, "v1", "secret-1", scratch1),
		"addressing_style": buildProfile("https://s3.example.com", "bucket-a", "us-east-1", s3client.AddressingPath, "v1", "secret-1", scratch1),
		"key_prefix":       buildProfile("https://s3.example.com", "bucket-a", "us-east-1", s3client.AddressingVirtualHosted, "v2", "secret-1", scratch1),
		"scratch_root":     buildProfile("https://s3.example.com", "bucket-a", "us-east-1", s3client.AddressingVirtualHosted, "v1", "secret-1", scratch2),
	}
	for field, got := range variants {
		if got == base {
			t.Fatalf("changing %s did not change StorageProfileID", field)
		}
	}
}

func TestS3RemoteMissingAfterInitAndTamperedSnapshotFailClosed(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := workspace.NewManager("ns-integrity", backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	drv := newLocalMountDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))
	if err != nil {
		t.Fatal(err)
	}

	inst1, err := svc.Create(ctx, instance.Spec{Name: "i1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-integrity"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(drv.mountSource(inst1.ID), "a.txt"), []byte("trusted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Stop(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Remove(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}

	// Tamper remote snapshot: next Start must fail closed on digest check.
	fs.mu.Lock()
	fs.tamperSnapshots = true
	fs.mu.Unlock()
	inst2, err := svc.Create(ctx, instance.Spec{Name: "i2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-integrity"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst2.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Start with tampered snapshot = %v, want ErrWorkspaceProtected", err)
	}

	// Delete remote HEAD completely while workspace is known-initialized (P1-07).
	fs.mu.Lock()
	fs.tamperSnapshots = false
	for k := range fs.objects {
		if strings.HasSuffix(k, "/HEAD") {
			delete(fs.objects, k)
		}
	}
	fs.mu.Unlock()

	reg2, _ := workspace.OpenRegistry("")
	_ = reg2.Transact(ctx, func(_ map[string]*workspace.Binding, workspaces map[string]*workspace.WorkspaceRecord) error {
		wsID := workspace.DeriveWorkspaceID("ns-integrity", "df-ws-integrity")
		workspaces[wsID] = &workspace.WorkspaceRecord{
			WorkspaceID:      wsID,
			Namespace:        "ns-integrity",
			Backend:          workspace.BackendS3,
			StorageProfileID: backend.StorageProfileID(),
			Initialized:      true,
			LastCommitID:     "c-1-previous",
		}
		return nil
	})
	mgr2, _ := workspace.NewManager("ns-integrity", backend, reg2)
	drv2 := newLocalMountDriver()
	svc2, _ := instance.NewService(memory.NewRepository(), drv2, instance.WithWorkspaceCoordinator(mgr2))
	inst3, err := svc2.Create(ctx, instance.Spec{Name: "i3", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-integrity"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Start(ctx, inst3.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Start with missing remote HEAD on initialized workspace = %v, want ErrWorkspaceProtected", err)
	}
}

func TestS3UploadFailureRetainedAndRecoveredOnCompensatingRemove(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, _ := workspace.NewManager("ns-retry", backend, reg)
	drv := newLocalMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst1, err := svc.Create(ctx, instance.Spec{Name: "r1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-retry"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(drv.mountSource(inst1.ID), "important.txt"), []byte("never-lose-me"), 0o644); err != nil {
		t.Fatal(err)
	}

	fs.mu.Lock()
	fs.failAllPuts = true
	fs.mu.Unlock()
	if _, err := svc.Stop(ctx, inst1.ID); err == nil {
		t.Fatal("expected Stop to fail during S3 outage")
	}
	if err := svc.Remove(ctx, inst1.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Remove during outage = %v, want ErrWorkspaceProtected", err)
	}

	fs.mu.Lock()
	fs.failAllPuts = false
	fs.mu.Unlock()
	if err := svc.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("compensating Remove after outage healed: %v", err)
	}

	inst2, err := svc.Create(ctx, instance.Spec{Name: "r2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-retry"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(drv.mountSource(inst2.ID), "important.txt"))
	if err != nil || string(got) != "never-lose-me" {
		t.Fatalf("recovered important.txt = (%q, %v)", string(got), err)
	}
}

// P0-T1: External restart after Committed -> Stop crashes AFTER driver.Stop()
// succeeds and BEFORE CommitOnStop() runs -> reopen repo + registry -> Recover:
// MUST NOT lose new writes B on Start or Remove!
func TestExternalRestartStopCrashBeforeCommitPreservesNewWrites(t *testing.T) {
	ctx := context.Background()
	_, _, client := startFaultS3(t)
	dir := t.TempDir()
	scratch := filepath.Join(dir, "scratch")
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	backend1, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo1, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	reg1, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr1, _ := workspace.NewManager("ns-p0t1", backend1, reg1)
	drv := newLocalMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	// 1. Normal Start -> write A -> Stop succeeds (Committed, WritePossible=false).
	inst1, err := svc1.Create(ctx, instance.Spec{Name: "p0t1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	mount1 := drv.mountSource(inst1.ID)
	if err := os.WriteFile(filepath.Join(mount1, "state.txt"), []byte("version-A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	bAfterFirst, ok := reg1.GetBinding(inst1.ID)
	if !ok || bAfterFirst.State != workspace.BindingCommitted || bAfterFirst.WritePossible {
		t.Fatalf("binding after first stop = %+v, want committed with WritePossible=false", bAfterFirst)
	}

	// 2. Simulate external container restart + new write B.
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeRunning
	drv.mu.Unlock()
	if err := os.WriteFile(filepath.Join(mount1, "state.txt"), []byte("version-B-external"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Call Stop: verify WritePossible=true is ALREADY persisted on disk when
	// driver.Stop() runs, then simulate crash/abort right after driver.Stop()
	// BEFORE CommitOnStop() executes!
	var bindingStateAtDriverStop workspace.BindingState
	var writePossibleAtDriverStop bool
	drv.mu.Lock()
	drv.onStop = func(id string) {
		bNow, exists := reg1.GetBinding(id)
		if exists {
			bindingStateAtDriverStop = bNow.State
			writePossibleAtDriverStop = bNow.WritePossible
		}
		drv.mu.Lock()
		drv.failNextInspectMount = true
		drv.mu.Unlock()
	}
	drv.mu.Unlock()

	if _, err := svc1.Stop(ctx, inst1.ID); err == nil {
		t.Fatal("expected Stop to abort before CommitOnStop on simulated crash")
	}
	if bindingStateAtDriverStop != workspace.BindingActive || !writePossibleAtDriverStop {
		t.Fatalf("binding at driver.Stop = (%s, WritePossible=%v), want (active, true) persisted BEFORE stopping container",
			bindingStateAtDriverStop, writePossibleAtDriverStop)
	}

	// Close controller 1 and reopen fresh file repository + registry (process restart).
	_ = repo1.Close()
	_ = reg1.Close()
	drv.mu.Lock()
	drv.onStop = nil
	drv.failNextInspectMount = false
	drv.mu.Unlock()

	backend2, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo2, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo2.Close()
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-p0t1", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); err != nil {
		t.Fatalf("Recover after stop crash: %v", err)
	}
	bRecovered, ok := reg2.GetBinding(inst1.ID)
	if !ok || bRecovered.State != workspace.BindingCommitPending || !bRecovered.WritePossible {
		t.Fatalf("binding after Recover = %+v, want commit_pending with WritePossible=true", bRecovered)
	}

	// Start MUST refuse to overwrite local B by re-hydrating old remote A!
	if _, err := svc2.Start(ctx, inst1.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Start with uncommitted B = %v, want ErrWorkspaceProtected", err)
	}
	localGot, err := os.ReadFile(filepath.Join(mount1, "state.txt"))
	if err != nil || string(localGot) != "version-B-external" {
		t.Fatalf("local state.txt after refused Start = (%q, %v), want version-B-external", string(localGot), err)
	}

	// Remove MUST run compensating commit for B before deleting scratch!
	if err := svc2.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("Remove compensating commit for B: %v", err)
	}

	// New instance mounts same workspace and MUST read B!
	inst2, err := svc2.Create(ctx, instance.Spec{Name: "p0t1-check", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Start(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(drv.mountSource(inst2.ID), "state.txt"))
	if err != nil || string(got) != "version-B-external" {
		t.Fatalf("rehydrated state.txt = (%q, %v), want version-B-external", string(got), err)
	}
}

// P1-T1: S3 Commit MUST recompute expected ManifestKey from trusted config +
// Binding and quarantine mismatched PendingCommit BEFORE any S3 HTTP request.
func TestS3CommitRejectsMismatchedPendingCommitManifestKeyWithoutRemoteCalls(t *testing.T) {
	ctx := context.Background()
	_, fs, client := startFaultS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	ns := "ns-pc-scope"
	wsID := workspace.DeriveWorkspaceID(ns, "df-ws-pc")
	binding := workspace.Binding{
		InstanceID:              "inst-pc",
		WorkspaceID:             wsID,
		Namespace:               ns,
		VolumeName:              "df-ws-pc",
		Backend:                 workspace.BackendS3,
		StorageProfileID:        backend.StorageProfileID(),
		FormatVersion:           workspace.FormatVersionV1,
		AttachmentID:            "att-pc-1",
		Generation:              1,
		Fence:                   1,
		BaseETag:                `"etag-1"`,
		State:                   workspace.BindingCommitPending,
		MaterializationComplete: true,
		WritePossible:           true,
		PendingCommit: &workspace.PendingCommit{
			CommitID:         "c-1-abc",
			ArchiveDigest:    "sha256:" + strings.Repeat("a", 64),
			ManifestKey:      "wrong-prefix/" + workspace.DeriveScopeHash(ns) + "/" + wsID + "/manifests/c-1-abc.json",
			ExpectedBaseETag: `"etag-1"`,
		},
	}
	if _, err := backend.PrepareMount(ctx, binding); err != nil {
		t.Fatal(err)
	}
	record := workspace.WorkspaceRecord{
		WorkspaceID:      wsID,
		Namespace:        ns,
		VolumeName:       "df-ws-pc",
		Backend:          workspace.BackendS3,
		StorageProfileID: backend.StorageProfileID(),
		Initialized:      true,
	}

	beforeReqs := fs.requestCount.Load()
	err = backend.Commit(ctx, &binding, &record, workspace.CommitHooks{})
	if !errors.Is(err, workspace.ErrQuarantined) {
		t.Fatalf("Commit with wrong PendingCommit.ManifestKey = %v, want ErrQuarantined", err)
	}
	if gotReqs := fs.requestCount.Load() - beforeReqs; gotReqs != 0 {
		t.Fatalf("S3 received %d HTTP requests for mismatched PendingCommit, want 0", gotReqs)
	}

	// Also verify ExpectedBaseETag mismatch against Binding.BaseETag is quarantined with 0 S3 calls.
	binding.PendingCommit.ManifestKey = "local-workspaces/v1/" + workspace.DeriveScopeHash(ns) + "/" + wsID + "/manifests/c-1-abc.json"
	binding.PendingCommit.ExpectedBaseETag = `"etag-other"`
	beforeReqs = fs.requestCount.Load()
	err = backend.Commit(ctx, &binding, &record, workspace.CommitHooks{})
	if !errors.Is(err, workspace.ErrQuarantined) {
		t.Fatalf("Commit with mismatched PendingCommit.ExpectedBaseETag = %v, want ErrQuarantined", err)
	}
	if gotReqs := fs.requestCount.Load() - beforeReqs; gotReqs != 0 {
		t.Fatalf("S3 received %d HTTP requests for mismatched ExpectedBaseETag, want 0", gotReqs)
	}
}

// P0-T1 (Round 4 gate): External restart -> FIRST mount-evidence inspect fails
// during reconcile() -> container exits on its own -> Start & Remove MUST NOT
// overwrite or delete local writes B based on stale Committed state.
func TestExternalRestartMountInspectFailureThenExitProtectsNewWrites(t *testing.T) {
	ctx := context.Background()
	_, _, client := startFaultS3(t)
	dir := t.TempDir()
	scratch := filepath.Join(dir, "scratch")
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	backend1, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo1, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	reg1, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr1, _ := workspace.NewManager("ns-p0t1-ev", backend1, reg1)
	drv := newLocalMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	// 1. Commit A cleanly (StateStopped, BindingCommitted, WritePossible=false).
	inst1, err := svc1.Create(ctx, instance.Spec{Name: "ev1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1-ev"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	mount1 := drv.mountSource(inst1.ID)
	if err := os.WriteFile(filepath.Join(mount1, "data.txt"), []byte("version-A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("Stop 1: %v", err)
	}

	// 2. External restart + write B, with mount-evidence inspect failing on first observation.
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeRunning
	drv.failNextInspectMount = true
	drv.mu.Unlock()
	if err := os.WriteFile(filepath.Join(mount1, "data.txt"), []byte("version-B-inspect-fail"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := svc1.Inspect(ctx, inst1.ID); err == nil {
		t.Fatal("expected Inspect to fail when mount evidence inspect fails on observed Running")
	}

	// 3. Container exits on its own and mount inspect recovers; reopen fresh repo + registry.
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeStopped
	drv.failNextInspectMount = false
	drv.mu.Unlock()
	_ = repo1.Close()
	_ = reg1.Close()

	backend2, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo2, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo2.Close()
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-p0t1-ev", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	bPersisted, ok := reg2.GetBinding(inst1.ID)
	if !ok || bPersisted.State != workspace.BindingQuarantined {
		t.Fatalf("binding after mount-inspect failure on Running = %+v, want quarantined", bPersisted)
	}

	// Start and Remove MUST both refuse, preserving local B untouched!
	if _, err := svc2.Start(ctx, inst1.ID); err == nil {
		t.Fatal("Start succeeded after quarantined external Running; must refuse to overwrite B")
	}
	if err := svc2.Remove(ctx, inst1.ID); err == nil {
		t.Fatal("Remove succeeded after quarantined external Running; must refuse to delete B")
	}
	localGot, err := os.ReadFile(filepath.Join(mount1, "data.txt"))
	if err != nil || string(localGot) != "version-B-inspect-fail" {
		t.Fatalf("local data.txt = (%q, %v), want version-B-inspect-fail preserved", string(localGot), err)
	}
}

// P0-T1 (Round 4 gate): External restart -> FIRST registry write fails during
// reconcile() -> container exits on its own -> while registry is still down,
// Remove MUST fail and retain B -> after registry heals and restart/Recover,
// Start refuses to overwrite B and Remove compensates-commits B to S3!
func TestExternalRestartRegistryFailureThenExitPreservesAndCommitsNewWrites(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root UID to simulate read-only registry directory EACCES")
	}
	ctx := context.Background()
	_, _, client := startFaultS3(t)
	dir := t.TempDir()
	scratch := filepath.Join(dir, "scratch")
	repoDir := filepath.Join(dir, "repo")
	regDir := filepath.Join(dir, "reg")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(regDir, 0o700) })

	repoPath := filepath.Join(repoDir, "instances.json")
	regPath := filepath.Join(regDir, "bindings.json")

	backend1, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo1, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	reg1, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr1, _ := workspace.NewManager("ns-p0t1-reg", backend1, reg1)
	drv := newLocalMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	// 1. Commit A cleanly (StateStopped, BindingCommitted, WritePossible=false).
	inst1, err := svc1.Create(ctx, instance.Spec{Name: "reg1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1-reg"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	mount1 := drv.mountSource(inst1.ID)
	if err := os.WriteFile(filepath.Join(mount1, "data.txt"), []byte("version-A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("Stop 1: %v", err)
	}

	// 2. External restart + write B, while workspace registry persistence fails (0500 dir).
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeRunning
	drv.mu.Unlock()
	if err := os.WriteFile(filepath.Join(mount1, "data.txt"), []byte("version-B-registry-fail"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(regDir, 0o500); err != nil {
		t.Fatal(err)
	}

	if _, err := svc1.Inspect(ctx, inst1.ID); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Inspect = %v, want ErrPermission from unwritable registry", err)
	}
	// Confirm registry write truly failed (still Committed/false) while repo durably recorded StateRunning!
	bBeforeExit, _ := reg1.GetBinding(inst1.ID)
	if bBeforeExit.State != workspace.BindingCommitted || bBeforeExit.WritePossible {
		t.Fatalf("expected registry still Committed/false after EACCES, got %+v", bBeforeExit)
	}
	storedInst, err := repo1.Get(ctx, inst1.ID)
	if err != nil || storedInst.State != instance.StateRunning {
		t.Fatalf("expected repo to retain StateRunning, got (%+v, %v)", storedInst, err)
	}

	// 3. Container exits on its own while registry is STILL unwritable: Remove MUST fail & keep B!
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeStopped
	drv.mu.Unlock()
	if err := svc1.Remove(ctx, inst1.ID); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Remove while registry unwritable = %v, want ErrPermission", err)
	}
	localStill, err := os.ReadFile(filepath.Join(mount1, "data.txt"))
	if err != nil || string(localStill) != "version-B-registry-fail" {
		t.Fatalf("local data.txt lost while registry unwritable: (%q, %v)", string(localStill), err)
	}

	// 4. Registry recovers; reopen fresh repo + registry and Recover.
	if err := os.Chmod(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = repo1.Close()
	_ = reg1.Close()

	backend2, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo2, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo2.Close()
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-p0t1-reg", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); err != nil {
		t.Fatalf("Recover after registry healed: %v", err)
	}
	bRecovered, ok := reg2.GetBinding(inst1.ID)
	if !ok || bRecovered.State != workspace.BindingCommitPending || !bRecovered.WritePossible {
		t.Fatalf("binding after Recover = %+v, want commit_pending with WritePossible=true", bRecovered)
	}

	// Start MUST refuse to overwrite local B!
	if _, err := svc2.Start(ctx, inst1.ID); err == nil {
		t.Fatal("Start succeeded over uncommitted B; must refuse")
	}
	localAfterStart, err := os.ReadFile(filepath.Join(mount1, "data.txt"))
	if err != nil || string(localAfterStart) != "version-B-registry-fail" {
		t.Fatalf("local data.txt after refused Start = (%q, %v)", string(localAfterStart), err)
	}

	// Remove MUST execute compensating commit for B to S3!
	if err := svc2.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("Remove compensating commit for B: %v", err)
	}

	// New instance mounts same workspace and MUST read B!
	inst2, err := svc2.Create(ctx, instance.Spec{Name: "reg2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1-reg"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Start(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(drv.mountSource(inst2.ID), "data.txt"))
	if err != nil || string(got) != "version-B-registry-fail" {
		t.Fatalf("rehydrated data.txt = (%q, %v), want version-B-registry-fail", string(got), err)
	}
}

// P0-T1 (Round 5 final gate): External restart -> FIRST Instance Repository write
// fails (0500 repoDir) while Workspace Registry remains writable -> container exits
// on its own -> repo recovers -> Start refuses to overwrite B, Remove commits B ->
// new instance mounts & reads B!
func TestExternalRestartInstanceRepoFailureThenExitPreservesAndCommitsNewWrites(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root UID to simulate read-only repository directory EACCES")
	}
	ctx := context.Background()
	_, _, client := startFaultS3(t)
	dir := t.TempDir()
	scratch := filepath.Join(dir, "scratch")
	repoDir := filepath.Join(dir, "repo")
	regDir := filepath.Join(dir, "reg")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(repoDir, 0o700) })

	repoPath := filepath.Join(repoDir, "instances.json")
	regPath := filepath.Join(regDir, "bindings.json")

	backend1, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo1, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	reg1, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr1, _ := workspace.NewManager("ns-p0t1-repo", backend1, reg1)
	drv := newLocalMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	// 1. Commit A cleanly (StateStopped, BindingCommitted, WritePossible=false).
	inst1, err := svc1.Create(ctx, instance.Spec{Name: "repo1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1-repo"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	mount1 := drv.mountSource(inst1.ID)
	if err := os.WriteFile(filepath.Join(mount1, "data.txt"), []byte("version-A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Stop(ctx, inst1.ID); err != nil {
		t.Fatalf("Stop 1: %v", err)
	}

	// 2. External restart + write B, while Instance Repository persistence fails (0500 dir)
	//    and Workspace Registry remains writable.
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeRunning
	drv.mu.Unlock()
	if err := os.WriteFile(filepath.Join(mount1, "data.txt"), []byte("version-B-repo-fail"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(repoDir, 0o500); err != nil {
		t.Fatal(err)
	}

	if _, err := svc1.Inspect(ctx, inst1.ID); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Inspect with unwritable repo = %v, want ErrPermission", err)
	}
	// Verify repo write truly failed (still StateStopped) while registry ALREADY
	// durably persisted BindingActive + WritePossible=true!
	storedInst, err := repo1.Get(ctx, inst1.ID)
	if err != nil || storedInst.State != instance.StateStopped {
		t.Fatalf("expected repo to remain StateStopped after EACCES, got (%+v, %v)", storedInst, err)
	}
	bProtected, ok := reg1.GetBinding(inst1.ID)
	if !ok || bProtected.State != workspace.BindingActive || !bProtected.WritePossible {
		t.Fatalf("expected registry to durably persist Active/WritePossible=true despite repo failure, got %+v", bProtected)
	}

	// 3. Container exits on its own while repo is still unwritable; then restore repo,
	//    close controller 1, reopen fresh repo + registry, and Recover.
	drv.mu.Lock()
	drv.containers[inst1.ID].state = instance.RuntimeStopped
	drv.mu.Unlock()
	if err := os.Chmod(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = repo1.Close()
	_ = reg1.Close()

	backend2, err := ws3.New(ws3.Config{Client: client, ScratchRoot: scratch})
	if err != nil {
		t.Fatal(err)
	}
	repo2, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo2.Close()
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-p0t1-repo", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); err != nil {
		t.Fatalf("Recover after repo healed: %v", err)
	}
	bRecovered, ok := reg2.GetBinding(inst1.ID)
	if !ok || bRecovered.State != workspace.BindingCommitPending || !bRecovered.WritePossible {
		t.Fatalf("binding after Recover = %+v, want commit_pending with WritePossible=true", bRecovered)
	}

	// Start MUST refuse to overwrite local B!
	if _, err := svc2.Start(ctx, inst1.ID); err == nil {
		t.Fatal("Start succeeded over uncommitted B; must refuse")
	}
	localAfterStart, err := os.ReadFile(filepath.Join(mount1, "data.txt"))
	if err != nil || string(localAfterStart) != "version-B-repo-fail" {
		t.Fatalf("local data.txt after refused Start = (%q, %v)", string(localAfterStart), err)
	}

	// Remove MUST execute compensating commit for B to S3!
	if err := svc2.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("Remove compensating commit for B: %v", err)
	}

	// New instance mounts same workspace and MUST read B!
	inst2, err := svc2.Create(ctx, instance.Spec{Name: "repo2", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-p0t1-repo"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Start(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(drv.mountSource(inst2.ID), "data.txt"))
	if err != nil || string(got) != "version-B-repo-fail" {
		t.Fatalf("rehydrated data.txt = (%q, %v), want version-B-repo-fail", string(got), err)
	}
}

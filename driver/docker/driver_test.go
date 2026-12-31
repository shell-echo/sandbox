package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/mount"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/execbroker"
)

func testOptions() Options {
	return Options{
		Image:                   "example/shell:v1",
		PullPolicy:              PullIfNotPresent,
		MemoryBytes:             256 << 20,
		NanoCPUs:                500_000_000,
		PidsLimit:               128,
		OperationTimeoutSeconds: 2,
		PullTimeoutSeconds:      2,
		StopTimeoutSeconds:      5,
		User:                    "65532:65532",
		Command:                 []string{"/bin/sh", "-c", "sleep 3600"},
		Namespace:               "test",
		ControllerID:            "controller-test",
	}
}

func TestDriverLifecycle(t *testing.T) {
	engine := newFakeEngine()
	driver, err := newDriver(engine, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	ctx := context.Background()
	spec := instance.Spec{Name: "terminal", Workload: instance.WorkloadShell}

	if err := driver.Create(ctx, "instance-one", spec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if engine.ensuredImage != testOptions().Image || engine.ensurePolicy != PullIfNotPresent {
		t.Fatalf("ensure image = %q, %q", engine.ensuredImage, engine.ensurePolicy)
	}
	created := engine.lastCreate
	if created.name != containerName("instance-one") || created.image != testOptions().Image {
		t.Fatalf("create request = %+v", created)
	}
	if created.labels[instanceLabel] != "instance-one" || created.labels[workloadLabel] != "shell" {
		t.Fatalf("labels = %+v", created.labels)
	}
	if created.labels[nameLabel] != spec.Name || created.labels[namespaceLabel] != "test" || created.labels[controllerLabel] != "controller-test" {
		t.Fatalf("ownership labels = %+v", created.labels)
	}
	if created.memoryBytes != testOptions().MemoryBytes || created.pidsLimit != testOptions().PidsLimit {
		t.Fatalf("resource limits = %+v", created)
	}
	if created.user != testOptions().User || !created.readonly || created.tmpfs["/tmp"] == "" {
		t.Fatalf("sandbox filesystem/user = %+v", created)
	}
	engine.containers["foreign-controller"] = containerInfo{labels: map[string]string{
		managedLabel: "true", namespaceLabel: "test", controllerLabel: "controller-other",
	}}
	resources, err := driver.List(ctx)
	if err != nil || len(resources) != 1 || resources[0].ID != "instance-one" || resources[0].Spec != spec {
		t.Fatalf("List = %+v, %v", resources, err)
	}

	if state, err := driver.Inspect(ctx, "instance-one"); err != nil || state.State != instance.RuntimeStopped {
		t.Fatalf("Inspect after Create = %+v, %v", state, err)
	}
	if err := driver.Start(ctx, "instance-one"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if state, err := driver.Inspect(ctx, "instance-one"); err != nil || state.State != instance.RuntimeRunning {
		t.Fatalf("Inspect after Start = %+v, %v", state, err)
	}
	if err := driver.Stop(ctx, "instance-one"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := driver.Remove(ctx, "instance-one"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := driver.Remove(ctx, "instance-one"); err != nil {
		t.Fatalf("idempotent Remove: %v", err)
	}
}

func TestDriverCreatePropagatesImagePreparationError(t *testing.T) {
	engine := newFakeEngine()
	engine.ensureErr = errors.New("registry unavailable")
	driver, err := newDriver(engine, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := driver.Create(context.Background(), "instance-one", instance.Spec{Workload: instance.WorkloadShell}); !errors.Is(err, engine.ensureErr) {
		t.Fatalf("Create = %v, want image error", err)
	}
	if engine.lastCreate.name != "" {
		t.Fatal("container creation attempted after image preparation failed")
	}
}

func TestDriverNeverMutatesForeignContainer(t *testing.T) {
	engine := newFakeEngine()
	name := containerName("instance-one")
	engine.containers[name] = containerInfo{
		id: "foreign-id",
		labels: map[string]string{
			managedLabel: "true", instanceLabel: "instance-one", namespaceLabel: "test", controllerLabel: "controller-other",
		},
		status: "running", running: true,
	}
	driver, err := newDriver(engine, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}

	if _, err := driver.Inspect(context.Background(), "instance-one"); !errors.Is(err, instance.ErrNotFound) || !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("Inspect foreign = %v, want ErrNotFound+ErrOwnershipMismatch", err)
	}
	if err := driver.Start(context.Background(), "instance-one"); !errors.Is(err, instance.ErrNotFound) || !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("Start foreign = %v, want ErrNotFound+ErrOwnershipMismatch", err)
	}
	if err := driver.Remove(context.Background(), "instance-one"); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("Remove foreign = %v, want ErrOwnershipMismatch", err)
	}
	if _, exists := engine.containers[name]; !exists || engine.removeCalls != 0 {
		t.Fatal("foreign container was removed")
	}
}

func TestDriverRejectsUnsupportedRuntimeStates(t *testing.T) {
	for _, state := range []containerInfo{
		{status: "paused", running: true, paused: true},
		{status: "restarting", running: true, restarting: true},
		{status: "dead", dead: true},
		{status: "removing"},
	} {
		t.Run(state.status, func(t *testing.T) {
			engine := newFakeEngine()
			state.id = "docker-id"
			state.labels = map[string]string{
				managedLabel: "true", instanceLabel: "instance-one", namespaceLabel: "test", controllerLabel: "controller-test",
			}
			engine.containers[containerName("instance-one")] = state
			driver, err := newDriver(engine, testOptions())
			if err != nil {
				t.Fatalf("newDriver: %v", err)
			}
			if _, err := driver.Inspect(context.Background(), "instance-one"); !errors.Is(err, instance.ErrInvalidRuntime) {
				t.Fatalf("Inspect = %v, want ErrInvalidRuntime", err)
			}
		})
	}
}

func TestDriverClassifiesRuntimeExitWithoutLeakingDiagnostics(t *testing.T) {
	tests := []struct {
		name       string
		info       containerInfo
		wantReason instance.RuntimeStopReason
	}{
		{
			name:       "oom takes precedence",
			info:       containerInfo{status: "exited", exitCode: 137, oomKilled: true, error: "failed to create shim task: /host/private/path"},
			wantReason: instance.RuntimeStopReasonOOMKilled,
		},
		{
			name:       "runtime error",
			info:       containerInfo{status: "exited", exitCode: 125, error: "runc failed at /host/private/path"},
			wantReason: instance.RuntimeStopReasonRuntimeError,
		},
		{
			name:       "ordinary exit",
			info:       containerInfo{status: "exited", exitCode: 1},
			wantReason: instance.RuntimeStopReasonNone,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			engine := newFakeEngine()
			tc.info.id = "docker-id"
			tc.info.labels = map[string]string{
				managedLabel: "true", instanceLabel: "instance-one", namespaceLabel: "test", controllerLabel: "controller-test",
			}
			engine.containers[containerName("instance-one")] = tc.info
			driver, err := newDriver(engine, testOptions())
			if err != nil {
				t.Fatal(err)
			}
			observation, err := driver.Inspect(context.Background(), "instance-one")
			if err != nil || observation.State != instance.RuntimeStopped || observation.ExitCode != tc.info.exitCode || observation.StopReason != tc.wantReason {
				t.Fatalf("Inspect exited = %+v, %v", observation, err)
			}
		})
	}
}

func TestDriverOptionsValidation(t *testing.T) {
	valid := testOptions()
	tests := []struct {
		name   string
		mutate func(*Options)
	}{
		{"image", func(o *Options) { o.Image = "" }},
		{"pull policy", func(o *Options) { o.PullPolicy = "sometimes" }},
		{"memory", func(o *Options) { o.MemoryBytes = 0 }},
		{"cpu", func(o *Options) { o.NanoCPUs = 0 }},
		{"pids", func(o *Options) { o.PidsLimit = 0 }},
		{"operation timeout", func(o *Options) { o.OperationTimeoutSeconds = 0 }},
		{"pull timeout", func(o *Options) { o.PullTimeoutSeconds = 0 }},
		{"timeout", func(o *Options) { o.StopTimeoutSeconds = -1 }},
		{"user", func(o *Options) { o.User = "" }},
		{"command", func(o *Options) { o.Command = nil }},
		{"namespace", func(o *Options) { o.Namespace = "invalid namespace" }},
		{"controller ID", func(o *Options) { o.ControllerID = "invalid controller" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			options := valid
			tc.mutate(&options)
			if _, err := newDriver(newFakeEngine(), options); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	if _, err := newDriver(nil, valid); err == nil {
		t.Fatal("expected nil engine error")
	}
}

type fakeEngine struct {
	containers        map[string]containerInfo
	lastCreate        createRequest
	removeCalls       int
	ensuredImage      string
	ensurePolicy      PullPolicy
	ensureErr         error
	ensureHasDeadline bool
	listHasDeadline   bool
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{containers: make(map[string]containerInfo)}
}

func (e *fakeEngine) ping(context.Context) error { return nil }
func (e *fakeEngine) ensureImage(ctx context.Context, image string, policy PullPolicy) error {
	e.ensuredImage = image
	e.ensurePolicy = policy
	_, e.ensureHasDeadline = ctx.Deadline()
	return e.ensureErr
}

func (e *fakeEngine) create(_ context.Context, request createRequest) (string, error) {
	if _, exists := e.containers[request.name]; exists {
		return "", errors.New("container already exists")
	}
	e.lastCreate = request
	id := "docker-" + request.name
	var mounts []containerMount
	if request.workspaceMount != nil {
		mounts = append(mounts, containerMount{
			kind:        request.workspaceMount.Kind,
			source:      request.workspaceMount.Source,
			destination: request.workspaceMount.Target,
			rw:          !request.workspaceMount.ReadOnly,
		})
	}
	for _, em := range request.extraMounts {
		if em.Type == mount.TypeBind {
			mounts = append(mounts, containerMount{
				kind:        instance.WorkspaceMountBind,
				source:      em.Source,
				destination: em.Target,
				rw:          !em.ReadOnly,
			})
		}
	}
	e.containers[request.name] = containerInfo{
		id:          id,
		labels:      request.labels,
		mounts:      mounts,
		status:      "created",
		tmpfs:       request.tmpfs,
		memoryLimit: request.memoryBytes,
		pidsLimit:   request.pidsLimit,
	}
	return id, nil
}

func (e *fakeEngine) inspect(_ context.Context, name string) (containerInfo, error) {
	info, exists := e.containers[name]
	if !exists {
		return containerInfo{}, cerrdefs.ErrNotFound
	}
	return info, nil
}

func (e *fakeEngine) listManaged(ctx context.Context, namespace, controllerID string) ([]managedContainer, error) {
	_, e.listHasDeadline = ctx.Deadline()
	containers := make([]managedContainer, 0, len(e.containers))
	for _, info := range e.containers {
		if info.labels[managedLabel] == "true" && info.labels[namespaceLabel] == namespace && info.labels[controllerLabel] == controllerID {
			containers = append(containers, managedContainer{id: info.id, labels: info.labels, running: info.running})
		}
	}
	return containers, nil
}

func (e *fakeEngine) start(_ context.Context, id string) error {
	name, info, err := e.byID(id)
	if err != nil {
		return err
	}
	info.status, info.running = "running", true
	e.containers[name] = info
	return nil
}

func (e *fakeEngine) stop(_ context.Context, id string, _ int) error {
	name, info, err := e.byID(id)
	if err != nil {
		return err
	}
	info.status, info.running = "exited", false
	e.containers[name] = info
	return nil
}

func (e *fakeEngine) remove(_ context.Context, id string) error {
	name, _, err := e.byID(id)
	if err != nil {
		return err
	}
	e.removeCalls++
	delete(e.containers, name)
	return nil
}

func (e *fakeEngine) close() error { return nil }

func (e *fakeEngine) byID(id string) (string, containerInfo, error) {
	for name, info := range e.containers {
		if info.id == id {
			return name, info, nil
		}
	}
	return "", containerInfo{}, fmt.Errorf("%w: %s", cerrdefs.ErrNotFound, id)
}

var _ engine = (*fakeEngine)(nil)

func TestDriverAppliesOperationDeadlines(t *testing.T) {
	engine := newFakeEngine()
	driver, err := newDriver(engine, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.Create(context.Background(), "instance-one", instance.Spec{Name: "shell", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if _, err := driver.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !engine.ensureHasDeadline || !engine.listHasDeadline {
		t.Fatalf("deadline propagation: pull=%v operation=%v", engine.ensureHasDeadline, engine.listHasDeadline)
	}
}

func TestDriverCreateWithWorkspaceAndInspectMountEvidence(t *testing.T) {
	engine := newFakeEngine()
	driver, err := newDriver(engine, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	spec := instance.Spec{Name: "ws-shell", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-abc"}

	// Reject labels outside the reserved workspace prefix.
	badPlan := instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: "/srv/sandbox/ws1",
		Target: instance.WorkspaceTargetPath,
		Labels: map[string]string{controllerLabel: "hijacked"},
	}
	if err := driver.CreateWithWorkspace(ctx, "inst-ws", spec, badPlan); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for non-workspace label, got %v", err)
	}

	// Valid bind mount plan persists workspace recovery labels and reports mount evidence.
	plan := instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: "/srv/sandbox/ws1",
		Target: instance.WorkspaceTargetPath,
		Labels: map[string]string{
			workspaceLabelPrefix + "binding-id": "att-123",
			workspaceLabelPrefix + "backend":    "posix",
		},
	}
	if err := driver.CreateWithWorkspace(ctx, "inst-ws", spec, plan); err != nil {
		t.Fatalf("CreateWithWorkspace: %v", err)
	}
	ev, err := driver.InspectWorkspaceMount(ctx, "inst-ws")
	if err != nil {
		t.Fatalf("InspectWorkspaceMount: %v", err)
	}
	if !ev.Present || ev.Kind != instance.WorkspaceMountBind || ev.Source != "/srv/sandbox/ws1" || ev.Target != instance.WorkspaceTargetPath {
		t.Fatalf("unexpected mount evidence: %+v", ev)
	}
	if ev.Labels[workspaceLabelPrefix+"binding-id"] != "att-123" || ev.Labels[workspaceLabelPrefix+"backend"] != "posix" {
		t.Fatalf("unexpected workspace labels: %+v", ev.Labels)
	}
	if _, leaked := ev.Labels[controllerLabel]; leaked {
		t.Fatalf("non-workspace label leaked into mount evidence: %+v", ev.Labels)
	}
}

func TestDriverProjectedTmpfsMountOption(t *testing.T) {
	ctx := context.Background()

	// Default (0) does NOT mount /mnt/projected tmpfs.
	eng0 := newFakeEngine()
	drv0, err := newDriver(eng0, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := drv0.Create(ctx, "inst-no-projected", instance.Spec{Name: "shell", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if _, exists := eng0.lastCreate.tmpfs[instance.DefaultProjectedTargetPath]; exists {
		t.Fatalf("unexpected /mnt/projected tmpfs when ProjectedTmpfsBytes=0: %+v", eng0.lastCreate.tmpfs)
	}
	if !eng0.lastCreate.readonly {
		t.Fatal("ReadonlyRootfs must remain true")
	}

	// Configured 64 MiB mounts /mnt/projected owned by workload uid:gid while
	// keeping ReadonlyRootfs=true and sticky /tmp unchanged.
	opts := testOptions()
	opts.User = "1000:1000"
	opts.ProjectedTmpfsBytes = 64 << 20
	eng1 := newFakeEngine()
	drv1, err := newDriver(eng1, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := drv1.Create(ctx, "inst-projected", instance.Spec{Name: "shell", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if !eng1.lastCreate.readonly {
		t.Fatal("ReadonlyRootfs must remain true with ProjectedTmpfsBytes > 0")
	}
	wantProjected := "rw,nosuid,nodev,size=67108864,mode=0755,uid=1000,gid=1000"
	if got := eng1.lastCreate.tmpfs[instance.DefaultProjectedTargetPath]; got != wantProjected {
		t.Fatalf("tmpfs[/mnt/projected] = %q, want %q", got, wantProjected)
	}
	wantTmp := "rw,noexec,nosuid,nodev,size=64m,mode=1777"
	if got := eng1.lastCreate.tmpfs["/tmp"]; got != wantTmp {
		t.Fatalf("tmpfs[/tmp] = %q, want %q", got, wantTmp)
	}

	// Custom ProjectedMountPath mounts tmpfs at /mnt/assets instead of /mnt/projected.
	customOpts := testOptions()
	customOpts.User = "1000:1000"
	customOpts.ProjectedTmpfsBytes = 64 << 20
	customOpts.ProjectedMountPath = "/mnt/assets"
	engCustom := newFakeEngine()
	drvCustom, err := newDriver(engCustom, customOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := drvCustom.Create(ctx, "inst-assets", instance.Spec{Name: "shell", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if got := engCustom.lastCreate.tmpfs["/mnt/assets"]; got != wantProjected {
		t.Fatalf("tmpfs[/mnt/assets] = %q, want %q", got, wantProjected)
	}
	if _, exists := engCustom.lastCreate.tmpfs[instance.DefaultProjectedTargetPath]; exists {
		t.Fatalf("unexpected default projected mount when custom path set: %+v", engCustom.lastCreate.tmpfs)
	}

	// Invalid ProjectedTmpfsBytes bounds rejected.
	for _, bad := range []int64{-1, 512 << 10, (256 << 20) + 1} {
		badOpts := testOptions()
		badOpts.ProjectedTmpfsBytes = bad
		if _, err := newDriver(newFakeEngine(), badOpts); err == nil {
			t.Fatalf("expected validation error for ProjectedTmpfsBytes=%d", bad)
		}
	}

	// Invalid ProjectedMountPath values rejected.
	for _, badPath := range []string{"/etc/bad", "/mnt/user-data", "/mnt/a/b", "/mnt/BadUpper"} {
		badOpts := testOptions()
		badOpts.ProjectedMountPath = badPath
		if _, err := newDriver(newFakeEngine(), badOpts); err == nil {
			t.Fatalf("expected validation error for ProjectedMountPath=%q", badPath)
		}
	}
}

func writeMinimalTestELF(t *testing.T) string {
	t.Helper()
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = 2                                    // ELFCLASS64
	hdr[5] = 1                                    // ELFDATA2LSB
	hdr[6] = 1                                    // EV_CURRENT
	hdr[7] = 3                                    // ELFOSABI_LINUX
	binary.LittleEndian.PutUint16(hdr[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(hdr[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(hdr[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[52:54], 64) // e_ehsize
	p := filepath.Join(t.TempDir(), "sandbox-exec-broker")
	if err := os.WriteFile(p, hdr, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

type pipeInteractiveProc struct {
	conn      net.Conn
	stderrR   *io.PipeReader
	stderrW   *io.PipeWriter
	closeOnce sync.Once
	onClose   func()
}

func (p *pipeInteractiveProc) Stdin() io.WriteCloser { return p.conn }
func (p *pipeInteractiveProc) Stdout() io.Reader     { return p.conn }
func (p *pipeInteractiveProc) Stderr() io.Reader     { return p.stderrR }
func (p *pipeInteractiveProc) Close() error {
	var err error
	p.closeOnce.Do(func() {
		err = p.conn.Close()
		_ = p.stderrW.Close()
		_ = p.stderrR.Close()
		if p.onClose != nil {
			p.onClose()
		}
	})
	return err
}

type fakeBrokerEngine struct {
	*fakeEngine
	launchCount     atomic.Int32
	fallbackCount   atomic.Int32
	streamFallbacks atomic.Int32
	failLaunch      atomic.Bool

	mu          sync.Mutex
	serverConns []net.Conn
	lastUser    string
}

func (e *fakeBrokerEngine) startDirectInteractiveExec(_ context.Context, _, user string, cmd, _ []string) (instance.InteractiveExecProcess, error) {
	if len(cmd) == 0 || cmd[0] != ExecBrokerContainerTargetPath {
		return nil, fmt.Errorf("unexpected broker cmd: %v", cmd)
	}
	if e.failLaunch.Load() {
		return nil, errors.New("broker exec attach unavailable")
	}
	e.launchCount.Add(1)
	e.mu.Lock()
	e.lastUser = user
	e.mu.Unlock()

	clientConn, serverConn := net.Pipe()
	srv := execbroker.NewServer(serverConn, execbroker.ServerConfig{CancelGrace: 50 * time.Millisecond})
	go func() {
		_ = srv.Serve(context.Background())
	}()
	e.mu.Lock()
	e.serverConns = append(e.serverConns, serverConn)
	e.mu.Unlock()

	stderrR, stderrW := io.Pipe()
	return &pipeInteractiveProc{
		conn:    clientConn,
		stderrR: stderrR,
		stderrW: stderrW,
		onClose: func() { _ = serverConn.Close() },
	}, nil
}

func (e *fakeBrokerEngine) killAllServerConns() {
	e.mu.Lock()
	conns := append([]net.Conn(nil), e.serverConns...)
	e.serverConns = nil
	e.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (e *fakeBrokerEngine) exec(_ context.Context, _, _ string, req instance.ExecRequest) (instance.ExecResult, error) {
	e.fallbackCount.Add(1)
	return instance.ExecResult{Stdout: "fallback:" + req.Command, ExitCode: 0}, nil
}

func (e *fakeBrokerEngine) execStream(_ context.Context, _, _ string, req instance.ExecRequest, stdout, _ io.Writer) (int, error) {
	e.streamFallbacks.Add(1)
	_, _ = io.WriteString(stdout, "fallback-stream:"+req.Command)
	return 0, nil
}

func TestWithExecBrokerBinaryValidationAndMount(t *testing.T) {
	// Non-ELF script rejected fail-closed.
	scriptPath := filepath.Join(t.TempDir(), "fake-broker.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := newDriver(newFakeEngine(), testOptions(), WithExecBrokerBinary(scriptPath)); err == nil {
		t.Fatal("expected ELF validation error for shell script")
	}

	// Valid Linux ELF accepted and mounted read-only at /run/sandbox-exec-broker.
	elfPath := writeMinimalTestELF(t)
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions(), WithExecBrokerBinary(elfPath))
	if err != nil {
		t.Fatalf("newDriver(WithExecBrokerBinary): %v", err)
	}
	defer func() { _ = drv.Close() }()
	if !drv.ExecBrokerEnabled() {
		t.Fatal("expected ExecBrokerEnabled() == true")
	}
	if err := drv.Create(context.Background(), "inst-broker", instance.Spec{Name: "sh", Workload: instance.WorkloadShell}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	found := false
	for _, m := range eng.lastCreate.extraMounts {
		if m.Target == ExecBrokerContainerTargetPath {
			found = true
			if m.Type != mount.TypeBind || m.Source != elfPath || !m.ReadOnly {
				t.Fatalf("unexpected broker mount: %+v", m)
			}
			if m.BindOptions == nil || m.BindOptions.Propagation != mount.PropagationRPrivate {
				t.Fatalf("broker mount must use rprivate propagation: %+v", m)
			}
		}
	}
	if !found {
		t.Fatalf("expected read-only broker bind mount at %s in %+v", ExecBrokerContainerTargetPath, eng.lastCreate.extraMounts)
	}
}

func TestExecBrokerLazyLaunchMultiplexIdleTTLAndFallback(t *testing.T) {
	elfPath := writeMinimalTestELF(t)
	eng := &fakeBrokerEngine{fakeEngine: newFakeEngine()}
	drv, err := newDriver(eng, testOptions(), WithExecBrokerBinary(elfPath), WithExecBrokerIdleTTL(60*time.Millisecond))
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	defer func() { _ = drv.Close() }()

	ctx := context.Background()
	if err := drv.Create(ctx, "inst-b1", instance.Spec{Name: "sh", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if err := drv.Start(ctx, "inst-b1"); err != nil {
		t.Fatal(err)
	}
	// Lazy launch: zero broker spawned at Start before first Exec.
	if eng.launchCount.Load() != 0 {
		t.Fatalf("expected lazy launch (0 before first exec), got %d", eng.launchCount.Load())
	}

	// Concurrent Exec + ExecStream share ONE persistent broker session.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				res, err := drv.Exec(ctx, "inst-b1", instance.ExecRequest{Command: fmt.Sprintf("printf 'ok-%d'", idx)})
				if err != nil || res.ExitCode != 0 || res.Stdout != fmt.Sprintf("ok-%d", idx) {
					errs <- fmt.Errorf("Exec %d = (%+v, %v)", idx, res, err)
				}
			} else {
				var out bytes.Buffer
				code, err := drv.ExecStream(ctx, "inst-b1", instance.ExecRequest{Command: fmt.Sprintf("printf 'st-%d'", idx)}, &out, io.Discard)
				if err != nil || code != 0 || out.String() != fmt.Sprintf("st-%d", idx) {
					errs <- fmt.Errorf("ExecStream %d = (%d, %q, %v)", idx, code, out.String(), err)
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if eng.launchCount.Load() != 1 || eng.fallbackCount.Load() != 0 || eng.streamFallbacks.Load() != 0 {
		t.Fatalf("expected 1 persistent broker launch and 0 fallbacks, got launches=%d fb=%d streamFb=%d",
			eng.launchCount.Load(), eng.fallbackCount.Load(), eng.streamFallbacks.Load())
	}

	// Wait past IdleTTL -> broker is torn down, next Exec lazily relaunches it.
	time.Sleep(110 * time.Millisecond)
	res, err := drv.Exec(ctx, "inst-b1", instance.ExecRequest{Command: "printf 'after-ttl'"})
	if err != nil || res.Stdout != "after-ttl" {
		t.Fatalf("Exec after idle TTL = (%+v, %v)", res, err)
	}
	if eng.launchCount.Load() != 2 {
		t.Fatalf("expected broker relaunch after idle TTL (launchCount=2), got %d", eng.launchCount.Load())
	}

	// Broken pipe on active broker evicts dead session and falls back cleanly.
	eng.killAllServerConns()
	eng.failLaunch.Store(true)
	resFB, err := drv.Exec(ctx, "inst-b1", instance.ExecRequest{Command: "echo recovered"})
	if err != nil || resFB.Stdout != "fallback:echo recovered" {
		t.Fatalf("expected transparent fallback on broken pipe, got (%+v, %v)", resFB, err)
	}
	var fbStream bytes.Buffer
	codeFB, err := drv.ExecStream(ctx, "inst-b1", instance.ExecRequest{Command: "echo srec"}, &fbStream, io.Discard)
	if err != nil || codeFB != 0 || fbStream.String() != "fallback-stream:echo srec" {
		t.Fatalf("expected stream transparent fallback, got (%d, %q, %v)", codeFB, fbStream.String(), err)
	}
	eng.failLaunch.Store(false)

	// Container without broker mount (e.g. legacy container or third-party plugin)
	// transparently bypasses broker and runs standard docker exec.
	eng.containers[containerName("inst-legacy")] = containerInfo{
		id:      "docker-inst-legacy",
		status:  "running",
		running: true,
		labels: map[string]string{
			managedLabel:      "true",
			resourceKindLabel: ResourceKindInstance,
			instanceLabel:     "inst-legacy",
			namespaceLabel:    testOptions().Namespace,
			controllerLabel:   testOptions().ControllerID,
		},
	}
	launchesBefore := eng.launchCount.Load()
	resLeg, err := drv.Exec(ctx, "inst-legacy", instance.ExecRequest{Command: "echo legacy"})
	if err != nil || resLeg.Stdout != "fallback:echo legacy" {
		t.Fatalf("legacy container Exec = (%+v, %v)", resLeg, err)
	}
	if eng.launchCount.Load() != launchesBefore {
		t.Fatalf("broker should not attempt launch on container without broker mount")
	}
}

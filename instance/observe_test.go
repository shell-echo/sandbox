package instance_test

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
)

type fullObserveDriver struct {
	mu           sync.Mutex
	states       map[string]instance.RuntimeState
	inspectCalls atomic.Int64
	statsCalls   atomic.Int64
	lastStatsIDs []string
	rtInfo       instance.RuntimeTelemetryInfo
	rtErr        error
	statsMap     map[string]instance.ContainerResourceStats
	statsErr     error
	execFn       func(ctx context.Context, id string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
	fileErr      error
}

func newFullObserveDriver() *fullObserveDriver {
	return &fullObserveDriver{
		states: make(map[string]instance.RuntimeState),
		rtInfo: instance.RuntimeTelemetryInfo{
			Kind:                    instance.RuntimeKindDocker,
			IsolationProfile:        "hardened",
			Healthy:                 true,
			Version:                 "27.5.1",
			Capabilities:            []string{"file_transfer", "exec_stream", "projected_tmpfs"},
			ExecBrokerEnabled:       true,
			ProjectedMountSupported: true,
		},
		statsMap: make(map[string]instance.ContainerResourceStats),
	}
}

func (d *fullObserveDriver) Create(_ context.Context, id string, _ instance.Spec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = instance.RuntimeStopped
	return nil
}

func (d *fullObserveDriver) List(context.Context) ([]instance.RuntimeResource, error) {
	return nil, nil
}

func (d *fullObserveDriver) Inspect(_ context.Context, id string) (instance.RuntimeObservation, error) {
	d.inspectCalls.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.states[id]
	if !ok {
		return instance.RuntimeObservation{}, instance.ErrNotFound
	}
	return instance.RuntimeObservation{State: st}, nil
}

func (d *fullObserveDriver) Start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = instance.RuntimeRunning
	return nil
}

func (d *fullObserveDriver) Stop(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = instance.RuntimeStopped
	return nil
}

func (d *fullObserveDriver) Remove(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.states, id)
	return nil
}

func (d *fullObserveDriver) ObserveRuntimeTelemetry(ctx context.Context) (instance.RuntimeTelemetryInfo, error) {
	if ctx.Err() != nil {
		return instance.RuntimeTelemetryInfo{}, ctx.Err()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rtInfo, d.rtErr
}

func (d *fullObserveDriver) ObserveContainerStats(ctx context.Context, ids []string) (map[string]instance.ContainerResourceStats, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d.statsCalls.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastStatsIDs = append([]string(nil), ids...)
	if d.statsErr != nil {
		return nil, d.statsErr
	}
	out := make(map[string]instance.ContainerResourceStats, len(ids))
	for _, id := range ids {
		if st, ok := d.statsMap[id]; ok {
			out[id] = st
		}
	}
	return out, nil
}

func (d *fullObserveDriver) ExecStream(ctx context.Context, id string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	if d.execFn != nil {
		return d.execFn(ctx, id, req, stdout, stderr)
	}
	_, _ = io.WriteString(stdout, "ok")
	return 0, nil
}

func (d *fullObserveDriver) ReadFile(_ context.Context, _ string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	d.mu.Lock()
	err := d.fileErr
	d.mu.Unlock()
	if err != nil {
		return instance.FileReadResult{}, err
	}
	payload := []byte("hello")
	_, _ = dst.Write(payload)
	return instance.FileReadResult{Path: req.Path, SizeBytes: int64(len(payload)), SHA256: "abc"}, nil
}

func (d *fullObserveDriver) WriteFile(_ context.Context, _ string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	d.mu.Lock()
	err := d.fileErr
	d.mu.Unlock()
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	n, _ := io.Copy(io.Discard, src)
	return instance.FileWriteResult{Path: req.Path, SizeBytes: n, SHA256: "def"}, nil
}

func (d *fullObserveDriver) DeleteFile(_ context.Context, _ string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	d.mu.Lock()
	err := d.fileErr
	d.mu.Unlock()
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	return instance.FileDeleteResult{Path: req.Path, Deleted: true}, nil
}

func (d *fullObserveDriver) ExtractArchive(_ context.Context, _ string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	d.mu.Lock()
	err := d.fileErr
	d.mu.Unlock()
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	_, _ = io.Copy(io.Discard, tarStream)
	return instance.ArchiveExtractResult{Dest: req.Dest, Replaced: req.Replace}, nil
}

func (d *fullObserveDriver) PackArchive(_ context.Context, _ string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	d.mu.Lock()
	err := d.fileErr
	d.mu.Unlock()
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	_, _ = dst.Write([]byte("tarbytes"))
	return instance.ArchivePackResult{Path: req.Path, FilesPacked: 1, BytesPacked: 8}, nil
}

func TestFileTransferCountersNilSafeAndConcurrent(t *testing.T) {
	var nilCtr *instance.FileTransferCounters
	if got := nilCtr.Snapshot(); got != (instance.ObservedFileSecurityCounters{}) {
		t.Fatalf("nil Snapshot = %+v, want zero", got)
	}
	nilCtr.RecordFileError(instance.ErrFileSymlinkBlocked) // must not panic

	var ctr instance.FileTransferCounters
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctr.ReadOps.Add(1)
			ctr.WriteOps.Add(1)
			ctr.DeleteOps.Add(1)
			ctr.ArchivePackOps.Add(1)
			ctr.ArchiveExtractOps.Add(1)
			ctr.BytesRx.Add(10)
			ctr.BytesTx.Add(20)
			ctr.ProjectedSyncOps.Add(1)
			ctr.ProjectedSyncErrors.Add(1)
			ctr.RecordFileError(instance.ErrFileSymlinkBlocked)
			ctr.RecordFileError(instance.ErrFilePathInvalid)
			ctr.RecordFileError(instance.ErrFilePermissionDenied)
			ctr.RecordFileError(instance.ErrFileTooLarge)
			ctr.RecordFileError(instance.ErrArchiveInvalid)
			ctr.RecordFileError(errors.New("unrelated"))
		}()
	}
	wg.Wait()

	snap := ctr.Snapshot()
	if snap.ReadOps != 8 || snap.WriteOps != 8 || snap.DeleteOps != 8 ||
		snap.ArchivePackOps != 8 || snap.ArchiveExtractOps != 8 ||
		snap.BytesRx != 80 || snap.BytesTx != 160 ||
		snap.ProjectedSyncOps != 8 || snap.ProjectedSyncErrors != 8 ||
		snap.SymlinkBlocked != 8 || snap.PathTraversalBlocked != 8 ||
		snap.PermissionDenied != 8 || snap.SizeLimitBlocked != 8 || snap.ArchiveRejected != 8 {
		t.Fatalf("unexpected concurrent counter snapshot: %+v", snap)
	}

	var sum instance.ObservedFileSecurityCounters
	sum.Add(snap)
	sum.Add(snap)
	if sum.BytesRx != 160 || sum.SymlinkBlocked != 16 {
		t.Fatalf("ObservedFileSecurityCounters.Add failed: %+v", sum)
	}
}

func TestNormalizeRuntimeKind(t *testing.T) {
	cases := map[string]instance.RuntimeKind{
		"docker":          instance.RuntimeKindDocker,
		"DOCKER":          instance.RuntimeKindDocker,
		"kubernetes":      instance.RuntimeKindKubernetes,
		"k8s":             instance.RuntimeKindKubernetes,
		"apple_container": instance.RuntimeKindAppleContainer,
		"apple-container": instance.RuntimeKindAppleContainer,
		"fake":            instance.RuntimeKindFake,
		"something-else":  instance.RuntimeKindUnknown,
		"":                instance.RuntimeKindUnknown,
	}
	for in, want := range cases {
		if got := instance.NormalizeRuntimeKind(in); got != want {
			t.Fatalf("NormalizeRuntimeKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestObservedInstanceExecJobContainsNoSensitiveFields(t *testing.T) {
	typ := reflect.TypeOf(instance.ObservedInstanceExecJob{})
	forbidden := []string{"command", "cwd", "env", "output", "chunk", "error", "call"}
	for i := range typ.NumField() {
		name := strings.ToLower(typ.Field(i).Name)
		if name == "outputbytes" {
			continue
		}
		for _, bad := range forbidden {
			if strings.Contains(name, bad) {
				t.Fatalf("ObservedInstanceExecJob must not contain sensitive field %q", typ.Field(i).Name)
			}
		}
	}
}

func TestServiceObserveInstancesReadOnlyTelemetryJobsAndFileCounters(t *testing.T) {
	ctx := context.Background()
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(time.Second)
		return now
	}

	drv := newFullObserveDriver()
	blockJob := make(chan struct{})
	drv.execFn = func(execCtx context.Context, _ string, req instance.ExecRequest, stdout, _ io.Writer) (int, error) {
		switch req.Command {
		case "block":
			<-execCtx.Done()
			return 0, execCtx.Err()
		case "fail":
			return 0, errors.New("boom")
		case "wait-signal":
			<-blockJob
			_, _ = io.WriteString(stdout, "done")
			return 0, nil
		default:
			_, _ = io.WriteString(stdout, "ok")
			return 0, nil
		}
	}

	svc, err := instance.NewService(
		memory.NewRepository(),
		drv,
		instance.WithClock(clock),
		instance.WithObserveMetadata("docker_volume", "rw", 64<<20),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	inst1, err := svc.Create(ctx, instance.Spec{Name: "secret-user-name-1", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatal(err)
	}
	inst2, err := svc.Create(ctx, instance.Spec{Name: "secret-user-name-2", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	// inst2 stays stopped.

	drv.mu.Lock()
	drv.statsMap[inst1.ID] = instance.ContainerResourceStats{
		Available:          true,
		CPUPercent:         12.5,
		MemoryUsedBytes:    128 << 20,
		MemoryLimitBytes:   512 << 20,
		PIDsUsed:           14,
		PIDsLimit:          256,
		UptimeSeconds:      42,
		NetworkMode:        "none",
		ProjectedMountMode: "ro",
		SampledAt:          clock(),
	}
	drv.mu.Unlock()

	// Exercise file operations + security blocks on inst1.
	ft := svc.(instance.FileTransferService)
	if _, err := ft.WriteFile(ctx, inst1.ID, instance.FileWriteRequest{Path: "/mnt/user-data/a.txt"}, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := ft.ReadFile(ctx, inst1.ID, instance.FileReadRequest{Path: "/mnt/user-data/a.txt"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := ft.DeleteFile(ctx, inst1.ID, instance.FileDeleteRequest{Path: "/mnt/projected/public/x.md"}); err != nil {
		t.Fatal(err)
	}
	goodTar := buildTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "public/a.md", Mode: 0o644, Size: 4})
		_, _ = tw.Write([]byte("1234"))
	})
	if _, err := ft.ExtractArchive(ctx, inst1.ID, instance.ArchiveExtractRequest{Dest: "/mnt/projected"}, bytes.NewReader(goodTar)); err != nil {
		t.Fatal(err)
	}
	if _, err := ft.PackArchive(ctx, inst1.ID, instance.ArchivePackRequest{Path: "/mnt/user-data"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	// Path traversal rejected before driver call.
	if _, err := ft.ReadFile(ctx, inst1.ID, instance.FileReadRequest{Path: "/mnt/user-data/../etc/passwd"}, io.Discard); !errors.Is(err, instance.ErrFilePathInvalid) {
		t.Fatalf("expected ErrFilePathInvalid, got %v", err)
	}
	// Symlink blocked from driver.
	drv.mu.Lock()
	drv.fileErr = instance.ErrFileSymlinkBlocked
	drv.mu.Unlock()
	if _, err := ft.WriteFile(ctx, inst1.ID, instance.FileWriteRequest{Path: "/mnt/projected/escape"}, strings.NewReader("x")); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
		t.Fatalf("expected ErrFileSymlinkBlocked, got %v", err)
	}
	drv.mu.Lock()
	drv.fileErr = nil
	drv.mu.Unlock()

	// Exercise 10 async exec jobs (> MaxObservedRecentExecJobs = 8) including active + failed + cancelled.
	jobSvc := svc.(instance.ExecJobService)
	waitCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWait()
	for range 8 {
		j, err := jobSvc.StartExecJob(ctx, inst1.ID, instance.ExecJobRequest{Command: "echo secret-cmd"})
		if err != nil {
			t.Fatal(err)
		}
		for {
			s, err := jobSvc.WaitExecJobUpdate(waitCtx, inst1.ID, j.JobID, 0)
			if err != nil {
				t.Fatal(err)
			}
			if s.State.IsTerminal() {
				break
			}
		}
	}
	failJob, err := jobSvc.StartExecJob(ctx, inst1.ID, instance.ExecJobRequest{Command: "fail"})
	if err != nil {
		t.Fatal(err)
	}
	for {
		s, err := jobSvc.WaitExecJobUpdate(waitCtx, inst1.ID, failJob.JobID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if s.State.IsTerminal() {
			break
		}
	}
	activeJob, err := jobSvc.StartExecJob(ctx, inst1.ID, instance.ExecJobRequest{Command: "wait-signal"})
	if err != nil {
		t.Fatal(err)
	}

	// Verify ObserveInstances is strictly read-only (does NOT call driver.Inspect).
	observer, ok := svc.(instance.InstanceInventoryObserver)
	if !ok {
		t.Fatal("Service does not implement InstanceInventoryObserver")
	}
	inspectBefore := drv.inspectCalls.Load()
	snap, err := observer.ObserveInstances(ctx)
	if err != nil {
		t.Fatalf("ObserveInstances: %v", err)
	}
	if drv.inspectCalls.Load() != inspectBefore {
		t.Fatalf("ObserveInstances must not invoke driver.Inspect (before=%d after=%d)", inspectBefore, drv.inspectCalls.Load())
	}

	// Verify runtime telemetry & running-only stats scoping.
	if snap.Runtime.Kind != instance.RuntimeKindDocker || snap.Runtime.IsolationProfile != "hardened" || !snap.Runtime.Healthy || !snap.Runtime.ExecBrokerEnabled || !snap.Runtime.ProjectedMountSupported {
		t.Fatalf("unexpected runtime telemetry: %+v", snap.Runtime)
	}
	drv.mu.Lock()
	queriedStatsIDs := append([]string(nil), drv.lastStatsIDs...)
	drv.mu.Unlock()
	if len(queriedStatsIDs) != 1 || queriedStatsIDs[0] != inst1.ID {
		t.Fatalf("expected stats queried only for running instance %q, got %v", inst1.ID, queriedStatsIDs)
	}

	if len(snap.Instances) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(snap.Instances))
	}
	var obs1, obs2 instance.ObservedInstanceSummary
	for _, it := range snap.Instances {
		switch it.ID {
		case inst1.ID:
			obs1 = it
		case inst2.ID:
			obs2 = it
		}
	}
	if obs1.State != instance.StateRunning || obs1.StartedAt.IsZero() || obs1.StorageBackend != "docker_volume" || obs1.ProjectedTmpfsBytes != 64<<20 {
		t.Fatalf("unexpected running instance summary: %+v", obs1)
	}
	if obs1.ProjectedMountMode != "ro" || !obs1.ResourceStats.Available || obs1.ResourceStats.CPUPercent != 12.5 || obs1.ResourceStats.UptimeSeconds != 42 {
		t.Fatalf("expected per-container ResourceStats override on inst1, got %+v", obs1)
	}
	if obs1.ActiveExecJobs != 1 || len(obs1.RecentExecJobs) != instance.MaxObservedRecentExecJobs {
		t.Fatalf("expected 1 active and %d recent jobs, got active=%d recent=%d", instance.MaxObservedRecentExecJobs, obs1.ActiveExecJobs, len(obs1.RecentExecJobs))
	}
	if obs1.RecentExecJobs[0].ID != activeJob.JobID || obs1.RecentExecJobs[0].State != instance.ExecJobRunning || obs1.RecentExecJobs[0].CompletedAt != nil {
		t.Fatalf("expected newest active job first, got %+v", obs1.RecentExecJobs[0])
	}
	if obs2.State != instance.StateStopped || !obs2.StartedAt.IsZero() || obs2.ProjectedMountMode != "rw" || obs2.ResourceStats.Available {
		t.Fatalf("unexpected stopped instance summary: %+v", obs2)
	}

	if snap.ExecJobs.Active != 1 || snap.ExecJobs.Exited != 8 || snap.ExecJobs.Failed != 1 {
		t.Fatalf("unexpected exec job totals: %+v", snap.ExecJobs)
	}
	if snap.FileSecurity.ReadOps != 1 || snap.FileSecurity.WriteOps != 2 || snap.FileSecurity.DeleteOps != 1 ||
		snap.FileSecurity.ArchiveExtractOps != 1 || snap.FileSecurity.ArchivePackOps != 1 ||
		snap.FileSecurity.BytesRx != 9 || snap.FileSecurity.BytesTx != 13 ||
		snap.FileSecurity.PathTraversalBlocked != 1 || snap.FileSecurity.SymlinkBlocked != 1 ||
		snap.FileSecurity.ProjectedSyncOps != 3 || snap.FileSecurity.ProjectedSyncErrors != 1 {
		t.Fatalf("unexpected global file security counters: %+v", snap.FileSecurity)
	}
	if obs1.FileSecurity != snap.FileSecurity {
		t.Fatalf("inst1 file counters mismatch: got %+v want %+v", obs1.FileSecurity, snap.FileSecurity)
	}

	// Stopping inst1 reaps active job -> Reaped + Cancelled incremented, StartedAt cleared.
	close(blockJob)
	block2, err := jobSvc.StartExecJob(ctx, inst1.ID, instance.ExecJobRequest{Command: "block"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Stop(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	for {
		s, err := jobSvc.WaitExecJobUpdate(waitCtx, inst1.ID, block2.JobID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if s.State.IsTerminal() {
			break
		}
	}
	snapAfterStop, err := observer.ObserveInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapAfterStop.ExecJobs.Reaped < 1 || snapAfterStop.ExecJobs.Cancelled < 1 {
		t.Fatalf("expected reaped & cancelled totals >= 1 after Stop, got %+v", snapAfterStop.ExecJobs)
	}

	// Removing inst1 clears per-instance map entry while global totals persist.
	if err := svc.Remove(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}
	snapAfterRemove, err := observer.ObserveInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapAfterRemove.Instances) != 1 || snapAfterRemove.FileSecurity.ReadOps != 1 {
		t.Fatalf("unexpected snapshot after remove: instances=%d file=%+v", len(snapAfterRemove.Instances), snapAfterRemove.FileSecurity)
	}
}

func TestObserveInstancesGracefulDegradationAndInlineStatsDisable(t *testing.T) {
	ctx := context.Background()
	drv := newFullObserveDriver()
	drv.rtErr = errors.New("daemon unreachable")
	drv.statsErr = errors.New("stats timeout")

	svc, err := instance.NewService(
		memory.NewRepository(),
		drv,
		instance.WithContainerStatsObserver(nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Create(ctx, instance.Spec{Name: "degrade", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}

	observer := svc.(instance.InstanceInventoryObserver)
	snap, err := observer.ObserveInstances(ctx)
	if err != nil {
		t.Fatalf("ObserveInstances should degrade gracefully on telemetry error, got %v", err)
	}
	if snap.Runtime.Kind != instance.RuntimeKindUnknown || snap.Runtime.IsolationProfile != "unknown" || snap.Runtime.Healthy {
		t.Fatalf("expected degraded unknown runtime info, got %+v", snap.Runtime)
	}
	if drv.statsCalls.Load() != 0 {
		t.Fatalf("WithContainerStatsObserver(nil) must disable inline driver stats calls, got %d", drv.statsCalls.Load())
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := observer.ObserveInstances(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

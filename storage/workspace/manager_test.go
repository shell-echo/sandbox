package workspace_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/instance"
	instancefile "github.com/shell-echo/sandbox/instance/file"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
)

type fakeMountDriver struct {
	mu                sync.Mutex
	containers        map[string]*fakeContainer
	foreignIDs        map[string]bool
	removeForeignOnce map[string]bool
	removeCalls       int
	stopErr           error
	stopStillRun      bool
}

type fakeContainer struct {
	spec  instance.Spec
	state instance.RuntimeState
	mount instance.WorkspaceMountEvidence
}

func newFakeMountDriver() *fakeMountDriver {
	return &fakeMountDriver{
		containers:        make(map[string]*fakeContainer),
		foreignIDs:        make(map[string]bool),
		removeForeignOnce: make(map[string]bool),
	}
}

func (d *fakeMountDriver) Create(_ context.Context, id string, spec instance.Spec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers[id] = &fakeContainer{spec: spec, state: instance.RuntimeStopped}
	return nil
}

func (d *fakeMountDriver) CreateWithWorkspace(_ context.Context, id string, spec instance.Spec, mount instance.WorkspaceMountPlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	labels := make(map[string]string, len(mount.Labels))
	for k, v := range mount.Labels {
		labels[k] = v
	}
	d.containers[id] = &fakeContainer{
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

func (d *fakeMountDriver) InspectWorkspaceMount(_ context.Context, id string) (instance.WorkspaceMountEvidence, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.foreignIDs[id] {
		return instance.WorkspaceMountEvidence{}, errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch)
	}
	c, ok := d.containers[id]
	if !ok {
		return instance.WorkspaceMountEvidence{}, instance.ErrNotFound
	}
	return c.mount, nil
}

func (d *fakeMountDriver) List(_ context.Context) ([]instance.RuntimeResource, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]instance.RuntimeResource, 0, len(d.containers))
	for id, c := range d.containers {
		out = append(out, instance.RuntimeResource{ID: id, Spec: c.spec})
	}
	return out, nil
}

func (d *fakeMountDriver) Inspect(_ context.Context, id string) (instance.RuntimeObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.foreignIDs[id] {
		return instance.RuntimeObservation{}, errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch)
	}
	c, ok := d.containers[id]
	if !ok {
		return instance.RuntimeObservation{}, instance.ErrNotFound
	}
	return instance.RuntimeObservation{State: c.state}, nil
}

func (d *fakeMountDriver) Start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.containers[id]
	if !ok {
		return instance.ErrNotFound
	}
	c.state = instance.RuntimeRunning
	return nil
}

func (d *fakeMountDriver) Stop(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.containers[id]
	if !ok {
		return instance.ErrNotFound
	}
	if !d.stopStillRun {
		c.state = instance.RuntimeStopped
	}
	return d.stopErr
}

func (d *fakeMountDriver) Remove(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.removeForeignOnce[id] {
		delete(d.removeForeignOnce, id)
		return errors.Join(instance.ErrNotFound, instance.ErrOwnershipMismatch)
	}
	d.removeCalls++
	delete(d.containers, id)
	return nil
}

type stubBackend struct {
	mu           sync.Mutex
	kind         workspace.BackendKind
	profileID    string
	hydrateErr   error
	commitErr    error
	hydrateCalls int
	commitCalls  int
	cleanupCalls int
}

func (b *stubBackend) Kind() workspace.BackendKind { return b.kind }

func (b *stubBackend) StorageProfileID() string {
	if b.profileID != "" {
		return b.profileID
	}
	return workspace.DeriveStorageProfileID(b.kind, "default-stub")
}

func (b *stubBackend) PrepareMount(_ context.Context, binding workspace.Binding) (instance.WorkspaceMountPlan, error) {
	return instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: "/srv/test/" + binding.AttachmentID,
		Target: instance.WorkspaceTargetPath,
		Labels: binding.RecoveryLabels(),
	}, nil
}

func (b *stubBackend) ValidateMountEvidence(_ context.Context, binding workspace.Binding, ev instance.WorkspaceMountEvidence) error {
	if !ev.Present || ev.Source != "/srv/test/"+binding.AttachmentID {
		return errors.New("mount source mismatch")
	}
	return nil
}

func (b *stubBackend) Hydrate(_ context.Context, _ *workspace.Binding, _ *workspace.WorkspaceRecord, _ workspace.HydrateHooks) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hydrateCalls++
	return b.hydrateErr
}

func (b *stubBackend) Commit(_ context.Context, binding *workspace.Binding, record *workspace.WorkspaceRecord, _ workspace.CommitHooks) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.commitCalls++
	if b.commitErr != nil {
		return b.commitErr
	}
	binding.CommitID = "c_01"
	record.Initialized = true
	record.LastCommitID = "c_01"
	return nil
}

func (b *stubBackend) CleanupOnAbort(_ context.Context, _ workspace.Binding) error { return nil }

func (b *stubBackend) CleanupAfterRemove(_ context.Context, _ workspace.Binding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cleanupCalls++
	return nil
}

func TestSingleWriterExclusivityAndCreateWithoutStartDoesNotCommit(t *testing.T) {
	ctx := context.Background()
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, err := workspace.NewManager("ns-test", backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	drv := newFakeMountDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))
	if err != nil {
		t.Fatal(err)
	}

	inst1, err := svc.Create(ctx, instance.Spec{Name: "one", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-0123456789abcdef"})
	if err != nil {
		t.Fatalf("Create inst1: %v", err)
	}
	if _, err := svc.Create(ctx, instance.Spec{Name: "two", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-0123456789abcdef"}); !errors.Is(err, instance.ErrWorkspaceBusy) {
		t.Fatalf("duplicate Create err = %v, want ErrWorkspaceBusy", err)
	}

	if err := svc.Remove(ctx, inst1.ID); err != nil {
		t.Fatalf("Remove unstarted inst1: %v", err)
	}
	if backend.commitCalls != 0 {
		t.Fatalf("commitCalls = %d, want 0 for unstarted instance", backend.commitCalls)
	}

	inst2, err := svc.Create(ctx, instance.Spec{Name: "two", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-0123456789abcdef"})
	if err != nil {
		t.Fatalf("re-attach Create inst2: %v", err)
	}
	if inst2.ID == "" {
		t.Fatal("expected valid inst2 ID")
	}
}

// P0-R1: Second Start on same instance whose Hydrate fails MUST NOT trigger a
// compensating commit on Remove or Recover (WritePossible was cleared on first commit).
func TestSecondStartHydrateFailureNeverCommitsPartialDirectory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo, err := instancefile.NewRepository(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	reg, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, err := workspace.NewManager("ns-r1", backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	drv := newFakeMountDriver()
	svc, err := instance.NewService(repo, drv, instance.WithWorkspaceCoordinator(mgr))
	if err != nil {
		t.Fatal(err)
	}

	// Round 1: Create -> Start -> Stop (commits revision 1).
	inst, err := svc.Create(ctx, instance.Spec{Name: "r1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-r1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Stop(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	if backend.commitCalls != 1 {
		t.Fatalf("commitCalls after round 1 = %d, want 1", backend.commitCalls)
	}
	b, _ := reg.GetBinding(inst.ID)
	if b.WritePossible {
		t.Fatal("WritePossible MUST be cleared after confirmed commit")
	}

	// Round 2: Same instance Starts again, Hydrate fails mid-publish!
	backend.hydrateErr = errors.New("simulated publish crash")
	if _, err := svc.Start(ctx, inst.ID); err == nil {
		t.Fatal("expected round 2 Start to fail when Hydrate fails")
	}
	b, _ = reg.GetBinding(inst.ID)
	if b.State != workspace.BindingRestoreFailed || b.WritePossible || b.MaterializationComplete {
		t.Fatalf("unexpected binding after failed hydrate: %+v", b)
	}

	// Remove after failed round-2 Hydrate MUST NOT invoke Commit!
	if err := svc.Remove(ctx, inst.ID); err != nil {
		t.Fatalf("Remove after failed round-2 Hydrate: %v", err)
	}
	if backend.commitCalls != 1 {
		t.Fatalf("commitCalls = %d after failed hydrate remove, want 1 (must NOT commit partial dir)", backend.commitCalls)
	}
}

// P0-R1: Process crash mid-Hydrate (binding stuck in BindingHydrating) recovers
// to BindingRestoreFailed with WritePossible=false and never commits partial dir.
func TestInterruptedHydrateCrashRecoverNeverTreatsPartialDirAsUserWrite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	backend1 := &stubBackend{kind: workspace.BackendS3}
	mgr1, _ := workspace.NewManager("ns-hyd", backend1, reg1)
	drv := newFakeMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	inst, err := svc1.Create(ctx, instance.Spec{Name: "h1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-hyd"})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash while BindingHydrating was persisted before Hydrate finished.
	_ = reg1.Transact(ctx, func(bindings map[string]*workspace.Binding, _ map[string]*workspace.WorkspaceRecord) error {
		bindings[inst.ID].State = workspace.BindingHydrating
		bindings[inst.ID].MaterializationComplete = false
		bindings[inst.ID].WritePossible = false
		return nil
	})
	_ = repo1.Close()
	_ = reg1.Close()

	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	backend2 := &stubBackend{kind: workspace.BackendS3}
	mgr2, _ := workspace.NewManager("ns-hyd", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); err != nil {
		t.Fatalf("Recover interrupted hydrate: %v", err)
	}
	b, _ := reg2.GetBinding(inst.ID)
	if b.State != workspace.BindingRestoreFailed || b.WritePossible || b.MaterializationComplete {
		t.Fatalf("binding after interrupted hydrate recover = %+v", b)
	}
	if err := svc2.Remove(ctx, inst.ID); err != nil {
		t.Fatalf("Remove after interrupted hydrate recover: %v", err)
	}
	if backend2.commitCalls != 0 {
		t.Fatalf("commitCalls = %d, want 0", backend2.commitCalls)
	}
}

// P0-R2: StateRemoving + missing Binding + managed workspace labels MUST NOT call driver.Remove!
func TestStateRemovingMissingBindingWithManagedLabelsRefusesRemove(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	backend1 := &stubBackend{kind: workspace.BackendS3}
	mgr1, _ := workspace.NewManager("ns-r2", backend1, reg1)
	drv := newFakeMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	inst, err := svc1.Create(ctx, instance.Spec{Name: "orphan", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-orphan"})
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := repo1.Get(ctx, inst.ID)
	stored.State = instance.StateRemoving
	_ = repo1.Update(ctx, stored)
	_ = repo1.Close()
	_ = reg1.Close()

	// Wipe workspace-bindings.json to simulate lost/stale registry while Docker container retains managed labels.
	_ = os.Remove(regPath)

	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	backend2 := &stubBackend{kind: workspace.BackendS3}
	mgr2, _ := workspace.NewManager("ns-r2", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Recover StateRemoving missing binding = %v, want ErrWorkspaceProtected", err)
	}
	if drv.removeCalls != 0 {
		t.Fatalf("driver.Remove called %d times on managed orphan without binding, want 0", drv.removeCalls)
	}
}

// P0-R2: StateRemoving + wrong mount source MUST NOT commit, remove, or clean scratch!
func TestStateRemovingWrongMountSourceRefusesCommitAndRemove(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	backend1 := &stubBackend{kind: workspace.BackendS3}
	mgr1, _ := workspace.NewManager("ns-mism", backend1, reg1)
	drv := newFakeMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	inst, err := svc1.Create(ctx, instance.Spec{Name: "m1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-mism"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	// Tamper container mount source to simulate replaced/wrong mount.
	drv.containers[inst.ID].state = instance.RuntimeStopped
	drv.containers[inst.ID].mount.Source = "/srv/tampered/other"

	stored, _ := repo1.Get(ctx, inst.ID)
	stored.State = instance.StateRemoving
	_ = repo1.Update(ctx, stored)
	_ = repo1.Close()
	_ = reg1.Close()

	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	backend2 := &stubBackend{kind: workspace.BackendS3}
	mgr2, _ := workspace.NewManager("ns-mism", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Recover StateRemoving wrong mount = %v, want ErrWorkspaceProtected", err)
	}
	if backend2.commitCalls != 0 || drv.removeCalls != 0 || backend2.cleanupCalls != 0 {
		t.Fatalf("wrong mount triggered side effects: commit=%d remove=%d cleanup=%d", backend2.commitCalls, drv.removeCalls, backend2.cleanupCalls)
	}
}

// P1-R2: Committed binding whose container is running externally MUST NOT skip committing new writes!
func TestCommittedBindingWithRuntimeRunningNeverSkipsNewWrites(t *testing.T) {
	ctx := context.Background()
	reg, _ := workspace.OpenRegistry("")
	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, _ := workspace.NewManager("ns-run", backend, reg)
	drv := newFakeMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst, err := svc.Create(ctx, instance.Spec{Name: "ext", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-ext"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Stop(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	if backend.commitCalls != 1 {
		t.Fatalf("commitCalls after first stop = %d, want 1", backend.commitCalls)
	}

	// Simulate external `docker start` while binding is BindingCommitted.
	drv.containers[inst.ID].state = instance.RuntimeRunning

	// Stop MUST detect the container was running and commit the new writes!
	if _, err := svc.Stop(ctx, inst.ID); err != nil {
		t.Fatalf("Stop after external start: %v", err)
	}
	if backend.commitCalls != 2 {
		t.Fatalf("commitCalls after external restart+stop = %d, want 2 (must not skip new writes)", backend.commitCalls)
	}
}

// P1-R3: Foreign-owned container (OwnershipMismatch) must NEVER be treated as absent during Remove!
func TestForeignOwnedContainerRefusesRemove(t *testing.T) {
	ctx := context.Background()
	reg, _ := workspace.OpenRegistry("")
	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, _ := workspace.NewManager("ns-own", backend, reg)
	drv := newFakeMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst, err := svc.Create(ctx, instance.Spec{Name: "f1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-own"})
	if err != nil {
		t.Fatal(err)
	}
	drv.foreignIDs[inst.ID] = true

	if err := svc.Remove(ctx, inst.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Remove on foreign-owned container = %v, want ErrWorkspaceProtected", err)
	}
	if drv.removeCalls != 0 {
		t.Fatalf("driver.Remove called %d times on foreign-owned container, want 0", drv.removeCalls)
	}
}

// P1-R5: Legacy Named Volume container adopted during Recover registers occupancy
// so a new instance cannot concurrently mount the same physical volume!
func TestLegacyNamedVolumeAdoptionPreventsConcurrentAttachment(t *testing.T) {
	ctx := context.Background()
	reg, _ := workspace.OpenRegistry("")
	backend := dockervolume.New()
	mgr, _ := workspace.NewManager("ns-legacy", backend, reg)
	drv := newFakeMountDriver()
	// Pre-populate a legacy container with a named volume and NO managed workspace labels.
	drv.containers["legacy-1"] = &fakeContainer{
		spec:  instance.Spec{Name: "old-shell", Workload: instance.WorkloadShell},
		state: instance.RuntimeRunning,
		mount: instance.WorkspaceMountEvidence{
			Present:   true,
			Kind:      instance.WorkspaceMountVolume,
			Source:    "df-ws-legacyvol",
			Target:    instance.WorkspaceTargetPath,
			ReadWrite: true,
			Labels:    map[string]string{},
		},
	}

	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))
	if err := svc.Recover(ctx); err != nil {
		t.Fatalf("Recover legacy named volume: %v", err)
	}

	// Attempting to attach the same named volume to a new instance MUST fail with ErrWorkspaceBusy!
	if _, err := svc.Create(ctx, instance.Spec{Name: "new-shell", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-legacyvol"}); !errors.Is(err, instance.ErrWorkspaceBusy) {
		t.Fatalf("Create on occupied legacy volume = %v, want ErrWorkspaceBusy", err)
	}
}

// P0-R4: Changing storage profile (e.g., S3 bucket or POSIX storage_id) under the
// SAME backend kind and namespace MUST fail closed as ErrConfigDrift!
func TestStorageProfileIDDriftRejectedEvenWithSameBackendAndNamespace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	regPath := filepath.Join(dir, "bindings.json")
	repoPath := filepath.Join(dir, "instances.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	drv := newFakeMountDriver()
	b1 := &stubBackend{
		kind:      workspace.BackendS3,
		profileID: workspace.DeriveStorageProfileID(workspace.BackendS3, "https://s3.example.com", "bucket-A", "us-east-1", "v1"),
	}
	mgr1, _ := workspace.NewManager("ns-prod", b1, reg1)
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))
	inst, err := svc1.Create(ctx, instance.Spec{Name: "s1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-bucket"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	_ = repo1.Close()
	_ = reg1.Close()

	// Restart with SAME mode="s3" and SAME namespace="ns-prod", but DIFFERENT bucket-B!
	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	b2 := &stubBackend{
		kind:      workspace.BackendS3,
		profileID: workspace.DeriveStorageProfileID(workspace.BackendS3, "https://s3.example.com", "bucket-B", "us-east-1", "v1"),
	}
	mgr2, _ := workspace.NewManager("ns-prod", b2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); !errors.Is(err, workspace.ErrConfigDrift) {
		t.Fatalf("Recover after bucket change = %v, want ErrConfigDrift", err)
	}
	// Stop/Remove must ALSO refuse to push uncommitted data to bucket-B or clean scratch!
	drv.containers[inst.ID].state = instance.RuntimeStopped
	if err := svc2.Remove(ctx, inst.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Remove after bucket drift = %v, want ErrWorkspaceProtected", err)
	}
	if b2.commitCalls != 0 || drv.removeCalls != 0 || b2.cleanupCalls != 0 {
		t.Fatalf("profile drift allowed commit/remove/cleanup: %d/%d/%d", b2.commitCalls, drv.removeCalls, b2.cleanupCalls)
	}
}

func TestStopCommitFailureCannotBeSwallowedAndRemoveProtectsData(t *testing.T) {
	ctx := context.Background()
	reg, _ := workspace.OpenRegistry("")
	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, _ := workspace.NewManager("ns-test", backend, reg)
	drv := newFakeMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst, err := svc.Create(ctx, instance.Spec{Name: "w1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-aaa"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}

	backend.commitErr = errors.New("s3 upload timed out")
	if _, err := svc.Stop(ctx, inst.ID); err == nil {
		t.Fatal("Stop succeeded despite S3 commit failure!")
	}
	got, err := svc.Inspect(ctx, inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != instance.StateFailed {
		t.Fatalf("state after failed commit = %s, want failed", got.State)
	}

	if err := svc.Remove(ctx, inst.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Remove during commit failure = %v, want ErrWorkspaceProtected", err)
	}
	if drv.removeCalls != 0 {
		t.Fatalf("driver.Remove called %d times while workspace protected, want 0", drv.removeCalls)
	}

	backend.commitErr = nil
	if err := svc.Remove(ctx, inst.ID); err != nil {
		t.Fatalf("Remove after S3 recovery: %v", err)
	}
	if drv.removeCalls != 1 || backend.cleanupCalls != 1 {
		t.Fatalf("removeCalls=%d cleanupCalls=%d, want 1/1", drv.removeCalls, backend.cleanupCalls)
	}
}

// P1-R12 / P1-T1: Registry.load() starts from a valid loadable baseline and
// rejects EVERY single-factor cross-record or state-machine mutation.
func TestRegistryCrossRecordIntegrityValidationOnLoad(t *testing.T) {
	dir := t.TempDir()
	ns := "ns-val"
	wsID := workspace.DeriveWorkspaceID(ns, "df-ws-val")
	scopeHash := workspace.DeriveScopeHash(ns)
	validManifest := "local-workspaces/v1/" + scopeHash + "/" + wsID + "/manifests/c-1-abc.json"
	validDigest := "sha256:" + strings.Repeat("a", 64)

	type snapshotDoc struct {
		Version    int                          `json:"version"`
		Bindings   []*workspace.Binding         `json:"bindings"`
		Workspaces []*workspace.WorkspaceRecord `json:"workspaces"`
	}

	makeValidBaseline := func() snapshotDoc {
		return snapshotDoc{
			Version: 1,
			Bindings: []*workspace.Binding{{
				InstanceID:              "inst-1",
				WorkspaceID:             wsID,
				Namespace:               ns,
				VolumeName:              "df-ws-val",
				Backend:                 workspace.BackendS3,
				StorageProfileID:        "prof-1",
				FormatVersion:           workspace.FormatVersionV1,
				AttachmentID:            "att-1",
				Generation:              1,
				Fence:                   1,
				BaseETag:                `"etag-1"`,
				State:                   workspace.BindingActive,
				MaterializationComplete: true,
				WritePossible:           true,
			}},
			Workspaces: []*workspace.WorkspaceRecord{{
				WorkspaceID:      wsID,
				Namespace:        ns,
				VolumeName:       "df-ws-val",
				Backend:          workspace.BackendS3,
				StorageProfileID: "prof-1",
				ActiveInstanceID: "inst-1",
				ActiveBindingID:  "att-1",
				Generation:       1,
				Fence:            1,
			}},
		}
	}

	writeAndOpen := func(t *testing.T, name string, doc snapshotDoc) (*workspace.Registry, error) {
		t.Helper()
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return workspace.OpenRegistry(p)
	}

	// First prove the baseline itself loads cleanly!
	baseReg, err := writeAndOpen(t, "baseline", makeValidBaseline())
	if err != nil {
		t.Fatalf("valid baseline failed to load: %v", err)
	}
	_ = baseReg.Close()

	mutations := []struct {
		name   string
		mutate func(*snapshotDoc)
	}{
		{
			name: "missing_workspace_record",
			mutate: func(d *snapshotDoc) {
				d.Workspaces = nil
			},
		},
		{
			name: "active_with_write_possible_false",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].WritePossible = false
			},
		},
		{
			name: "committed_with_write_possible_true",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].State = workspace.BindingCommitted
				d.Bindings[0].WritePossible = true
			},
		},
		{
			name: "prepared_with_pending_commit",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].State = workspace.BindingPrepared
				d.Bindings[0].WritePossible = false
				d.Bindings[0].PendingCommit = &workspace.PendingCommit{
					CommitID: "c-1-abc", ArchiveDigest: validDigest, ManifestKey: validManifest, ExpectedBaseETag: `"etag-1"`,
				}
			},
		},
		{
			name: "commit_pending_with_write_possible_false_and_no_pending_commit",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].State = workspace.BindingCommitPending
				d.Bindings[0].WritePossible = false
				d.Bindings[0].PendingCommit = nil
			},
		},
		{
			name: "reserved_with_pending_commit",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].State = workspace.BindingReserved
				d.Bindings[0].MaterializationComplete = false
				d.Bindings[0].WritePossible = false
				d.Bindings[0].PendingCommit = &workspace.PendingCommit{
					CommitID: "c-1-abc", ArchiveDigest: validDigest, ManifestKey: validManifest, ExpectedBaseETag: `"etag-1"`,
				}
			},
		},
		{
			name: "posix_backend_with_pending_commit",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].Backend = workspace.BackendPOSIX
				d.Workspaces[0].Backend = workspace.BackendPOSIX
				d.Bindings[0].State = workspace.BindingCommitPending
				d.Bindings[0].PendingCommit = &workspace.PendingCommit{
					CommitID: "c-1-abc", ArchiveDigest: validDigest, ManifestKey: validManifest, ExpectedBaseETag: `"etag-1"`,
				}
			},
		},
		{
			name: "one_sided_active_binding_id_without_instance_id",
			mutate: func(d *snapshotDoc) {
				d.Bindings = nil
				d.Workspaces[0].ActiveInstanceID = ""
				d.Workspaces[0].ActiveBindingID = "att-orphan"
			},
		},
		{
			name: "one_sided_active_instance_id_without_binding_id",
			mutate: func(d *snapshotDoc) {
				d.Workspaces[0].ActiveBindingID = ""
			},
		},
		{
			name: "dangling_active_instance_id",
			mutate: func(d *snapshotDoc) {
				d.Bindings = nil
			},
		},
		{
			name: "generation_mismatch",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].Generation = 99
			},
		},
		{
			name: "pending_commit_manifest_outside_workspace_scope",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].State = workspace.BindingCommitPending
				d.Bindings[0].PendingCommit = &workspace.PendingCommit{
					CommitID: "c-1-abc", ArchiveDigest: validDigest,
					ManifestKey: "local-workspaces/v1/other-scope/" + wsID + "/manifests/c-1-abc.json", ExpectedBaseETag: `"etag-1"`,
				}
			},
		},
		{
			name: "pending_commit_expected_base_etag_disagrees_with_binding",
			mutate: func(d *snapshotDoc) {
				d.Bindings[0].State = workspace.BindingCommitPending
				d.Bindings[0].PendingCommit = &workspace.PendingCommit{
					CommitID: "c-1-abc", ArchiveDigest: validDigest, ManifestKey: validManifest, ExpectedBaseETag: `"etag-different"`,
				}
			},
		},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			doc := makeValidBaseline()
			tc.mutate(&doc)
			reg, err := writeAndOpen(t, tc.name, doc)
			if err == nil {
				_ = reg.Close()
				t.Fatalf("expected OpenRegistry to reject %s, but it succeeded", tc.name)
			}
		})
	}
}

// Section 6.4: StateRemoving + BindingConflict + valid Mount MUST NOT commit,
// call driver.Remove, or clean up conflicted scratch!
func TestConflictAndInterruptedRemovingRecoverRespectPersistenceBarrier(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	backend1 := &stubBackend{kind: workspace.BackendS3}
	mgr1, _ := workspace.NewManager("ns-conf", backend1, reg1)
	drv := newFakeMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	inst, err := svc1.Create(ctx, instance.Spec{Name: "c1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-conflict"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	backend1.commitErr = workspace.ErrConflict
	if _, err := svc1.Stop(ctx, inst.ID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Stop on conflict = %v, want ErrWorkspaceProtected", err)
	}
	stored, _ := repo1.Get(ctx, inst.ID)
	stored.State = instance.StateRemoving
	_ = repo1.Update(ctx, stored)
	_ = repo1.Close()
	_ = reg1.Close()

	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	backend2 := &stubBackend{kind: workspace.BackendS3}
	mgr2, _ := workspace.NewManager("ns-conf", backend2, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("Recover StateRemoving+Conflict = %v, want ErrWorkspaceProtected", err)
	}
	if backend2.commitCalls != 0 || drv.removeCalls != 0 || backend2.cleanupCalls != 0 {
		t.Fatalf("StateRemoving+Conflict triggered side effects: commit=%d remove=%d cleanup=%d",
			backend2.commitCalls, drv.removeCalls, backend2.cleanupCalls)
	}
}

// Section 6.4: Switching backend kind (posix -> s3) MUST fail closed with ErrConfigDrift.
func TestBackendKindSwitchDriftRejected(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	drv := newFakeMountDriver()
	mgr1, _ := workspace.NewManager("ns-kind", &stubBackend{kind: workspace.BackendPOSIX}, reg1)
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))
	if _, err := svc1.Create(ctx, instance.Spec{Name: "p1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-kind"}); err != nil {
		t.Fatal(err)
	}
	_ = repo1.Close()
	_ = reg1.Close()

	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-kind", &stubBackend{kind: workspace.BackendS3}, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))
	if err := svc2.Recover(ctx); !errors.Is(err, workspace.ErrConfigDrift) {
		t.Fatalf("Recover after backend kind switch = %v, want ErrConfigDrift", err)
	}
}

// P1-N4: Container externally Running while PendingCommit is unconfirmed MUST
// be quarantined so old PendingCommit confirmation cannot swallow new writes!
func TestRunningContainerWithPendingCommitQuarantined(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repoPath := filepath.Join(dir, "instances.json")
	regPath := filepath.Join(dir, "bindings.json")

	repo1, _ := instancefile.NewRepository(repoPath)
	reg1, _ := workspace.OpenRegistry(regPath)
	backend1 := &stubBackend{kind: workspace.BackendS3}
	mgr1, _ := workspace.NewManager("ns-pend", backend1, reg1)
	drv := newFakeMountDriver()
	svc1, _ := instance.NewService(repo1, drv, instance.WithWorkspaceCoordinator(mgr1))

	inst, err := svc1.Create(ctx, instance.Spec{Name: "pc1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-pend"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	// Simulate CommitPending with persisted PendingCommit while container was externally started!
	wsID := workspace.DeriveWorkspaceID("ns-pend", "df-ws-pend")
	if err := reg1.Transact(ctx, func(bindings map[string]*workspace.Binding, _ map[string]*workspace.WorkspaceRecord) error {
		b := bindings[inst.ID]
		b.State = workspace.BindingCommitPending
		b.PendingCommit = &workspace.PendingCommit{
			CommitID:      "c-1-old",
			ArchiveDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ManifestKey:   "local-workspaces/v1/" + workspace.DeriveScopeHash("ns-pend") + "/" + wsID + "/manifests/c-1-old.json",
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = repo1.Close()
	_ = reg1.Close()

	repo2, _ := instancefile.NewRepository(repoPath)
	defer repo2.Close()
	reg2, _ := workspace.OpenRegistry(regPath)
	defer reg2.Close()
	mgr2, _ := workspace.NewManager("ns-pend", &stubBackend{kind: workspace.BackendS3}, reg2)
	svc2, _ := instance.NewService(repo2, drv, instance.WithWorkspaceCoordinator(mgr2))

	if err := svc2.Recover(ctx); !errors.Is(err, workspace.ErrQuarantined) {
		t.Fatalf("Recover Running+PendingCommit = %v, want ErrQuarantined", err)
	}
	b, _ := reg2.GetBinding(inst.ID)
	if b.State != workspace.BindingQuarantined {
		t.Fatalf("binding state = %s, want quarantined", b.State)
	}
}

// P1-T2: If container ownership changes in the TOCTOU window between BeforeRemove
// and Driver.Remove, Driver.Remove MUST return ErrOwnershipMismatch, Service MUST
// NOT invoke AfterRemove/cleanup, and the Binding MUST remain occupied!
func TestDriverRemoveOwnershipMismatchBlocksCleanupAndRetainsBinding(t *testing.T) {
	ctx := context.Background()
	reg, _ := workspace.OpenRegistry("")
	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, _ := workspace.NewManager("ns-toctou", backend, reg)
	drv := newFakeMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst, err := svc.Create(ctx, instance.Spec{Name: "t1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-toctou"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Stop(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}

	// Ownership flips AFTER BeforeRemove passes, right when Driver.Remove executes.
	drv.removeForeignOnce[inst.ID] = true
	err = svc.Remove(ctx, inst.ID)
	if !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("Remove on TOCTOU ownership mismatch = %v, want ErrOwnershipMismatch", err)
	}
	if drv.removeCalls != 0 {
		t.Fatalf("engine removeCalls = %d, want 0", drv.removeCalls)
	}
	if backend.cleanupCalls != 0 {
		t.Fatalf("backend cleanupCalls = %d, want 0 (AfterRemove must not run)", backend.cleanupCalls)
	}
	if _, stillBound := reg.GetBinding(inst.ID); !stillBound {
		t.Fatal("binding was released despite ErrOwnershipMismatch from Driver.Remove")
	}
	wsID := workspace.DeriveWorkspaceID("ns-toctou", "df-ws-toctou")
	rec, ok := reg.GetWorkspace(wsID)
	if !ok || rec.ActiveInstanceID != inst.ID {
		t.Fatalf("workspace record = %+v, want ActiveInstanceID=%s retained", rec, inst.ID)
	}
}

// Round 5 P1: ReconcileInstance quarantine paths (e.g. RuntimeForeignOwner or
// disallowed Running states) MUST propagate registry persistence errors instead of
// swallowing them via `_ =`.
func TestReconcileInstancePropagatesQuarantinePersistenceError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root UID to simulate EACCES on registry directory")
	}
	ctx := context.Background()
	regDir := filepath.Join(t.TempDir(), "reg")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(regDir, 0o700) })

	reg, err := workspace.OpenRegistry(filepath.Join(regDir, "bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	backend := &stubBackend{kind: workspace.BackendS3}
	mgr, _ := workspace.NewManager("ns-qerr", backend, reg)
	drv := newFakeMountDriver()
	svc, _ := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))

	inst, err := svc.Create(ctx, instance.Spec{Name: "q1", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-qerr"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(regDir, 0o500); err != nil {
		t.Fatal(err)
	}

	err = mgr.ReconcileInstance(ctx, inst.ID, instance.RuntimeForeignOwner, "", instance.WorkspaceMountEvidence{})
	if !errors.Is(err, workspace.ErrQuarantined) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("ReconcileInstance(RuntimeForeignOwner) = %v, want joined ErrQuarantined + ErrPermission", err)
	}
}

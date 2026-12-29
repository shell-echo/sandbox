package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/volume"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

type fakeEngineWithVolumePrep struct {
	*fakeEngine
	prepCalls []struct {
		image      string
		volumeName string
		targetPath string
		user       string
	}
}

func (f *fakeEngineWithVolumePrep) prepareWorkspaceVolumeOwnership(_ context.Context, image, volumeName, targetPath, user, _, _ string) error {
	f.prepCalls = append(f.prepCalls, struct {
		image      string
		volumeName string
		targetPath string
		user       string
	}{
		image:      image,
		volumeName: volumeName,
		targetPath: targetPath,
		user:       user,
	})
	return nil
}

func TestBuildWorkspaceVolumePrepArchive(t *testing.T) {
	now := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	raw, err := buildWorkspaceVolumePrepArchive("user-data", 1000, 1000, now)
	if err != nil {
		t.Fatalf("buildWorkspaceVolumePrepArchive: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	wantNames := []string{
		"user-data",
		"user-data/workspace",
		"user-data/uploads",
		"user-data/outputs",
	}
	for _, wantName := range wantNames {
		hdr, err := tr.Next()
		if err != nil {
			t.Fatalf("tar.Next (%s): %v", wantName, err)
		}
		if hdr.Name != wantName || hdr.Typeflag != tar.TypeDir || hdr.Mode != 0o755 || hdr.Uid != 1000 || hdr.Gid != 1000 || hdr.Size != 0 {
			t.Fatalf("unexpected tar header for %s: %+v", wantName, hdr)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatalf("expected exactly %d tar entries, got err=%v", len(wantNames), err)
	}

	for _, badName := range []string{"", ".", "..", "a/b", "a\\b", "bad\x00"} {
		if _, err := buildWorkspaceVolumePrepArchive(badName, 1000, 1000, now); err == nil {
			t.Fatalf("expected error for invalid dirName %q", badName)
		}
	}
	if _, err := buildWorkspaceVolumePrepArchive("user-data", 0, 1000, now); err == nil {
		t.Fatal("expected error for uid=0")
	}
	if _, err := buildWorkspaceVolumePrepArchive("user-data", 1000, 0, now); err == nil {
		t.Fatal("expected error for gid=0")
	}

	// PAX format MUST support valid high 32-bit UIDs/GIDs above USTAR's 2097151 limit.
	highRaw, err := buildWorkspaceVolumePrepArchive("user-data", 3000000, 3000001, now)
	if err != nil {
		t.Fatalf("buildWorkspaceVolumePrepArchive high uid/gid: %v", err)
	}
	highTR := tar.NewReader(bytes.NewReader(highRaw))
	highHdr, err := highTR.Next()
	if err != nil {
		t.Fatalf("high tar.Next: %v", err)
	}
	if highHdr.Uid != 3000000 || highHdr.Gid != 3000001 || highHdr.Name != "user-data" {
		t.Fatalf("unexpected high uid/gid tar header: %+v", highHdr)
	}
}

func TestVolumePrepCalledOnlyForRWVolumeMounts(t *testing.T) {
	eng := &fakeEngineWithVolumePrep{fakeEngine: newFakeEngine()}
	opts := testOptions()
	opts.User = "1000:1000"
	drv, err := newDriver(eng, opts)
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}

	// 1. Composable RW Docker volume -> MUST prepare volume ownership.
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:         "slot-vol-rw",
		SlotGeneration: 1,
		CapabilityID:   "coding",
		SpecDigest:     "sha256:abc",
		Image:          "alpine:3.23",
		Command:        []string{"/bin/sh", "-c", "sleep 60"},
		User:           "1000:1000",
		MemoryBytes:    128 << 20,
		NanoCPUs:       1_000_000_000,
		PidsLimit:      64,
		WorkspaceMount: &instance.WorkspaceMountPlan{
			Kind:     instance.WorkspaceMountVolume,
			Source:   "sbx-ws-demo1",
			Target:   instance.WorkspaceTargetPath,
			ReadOnly: false,
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot RW volume: %v", err)
	}
	if len(eng.prepCalls) != 1 || eng.prepCalls[0].volumeName != "sbx-ws-demo1" || eng.prepCalls[0].user != "1000:1000" {
		t.Fatalf("unexpected prepCalls after RW volume: %+v", eng.prepCalls)
	}

	// 2. Composable RO Docker volume (view mode) -> MUST also call prep so a
	// brand-new volume created by a first-slot view/web-http attach is owned by
	// 1000:1000 rather than root:root (pre-existing volumes remain untouched).
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:         "slot-vol-ro",
		SlotGeneration: 2,
		CapabilityID:   "vscode",
		SpecDigest:     "sha256:abc",
		Image:          "sandbox/vscode:local",
		Command:        []string{"/usr/local/bin/sandbox-vscode-entrypoint"},
		User:           "1000:1000",
		MemoryBytes:    128 << 20,
		NanoCPUs:       1_000_000_000,
		PidsLimit:      64,
		WorkspaceMount: &instance.WorkspaceMountPlan{
			Kind:     instance.WorkspaceMountVolume,
			Source:   "sbx-ws-demo1",
			Target:   instance.WorkspaceTargetPath,
			ReadOnly: true,
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot RO volume: %v", err)
	}
	if len(eng.prepCalls) != 2 || eng.prepCalls[1].volumeName != "sbx-ws-demo1" {
		t.Fatalf("expected RO volume to invoke prep (no-op if volume exists), got %+v", eng.prepCalls)
	}

	// 3. Composable POSIX bind mount -> MUST NOT prepare volume ownership.
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:         "slot-bind-rw",
		SlotGeneration: 3,
		CapabilityID:   "coding",
		SpecDigest:     "sha256:abc",
		Image:          "alpine:3.23",
		Command:        []string{"/bin/sh", "-c", "sleep 60"},
		User:           "1000:1000",
		MemoryBytes:    128 << 20,
		NanoCPUs:       1_000_000_000,
		PidsLimit:      64,
		WorkspaceMount: &instance.WorkspaceMountPlan{
			Kind:     instance.WorkspaceMountBind,
			Source:   "/srv/sandbox-workspaces/v1/demo",
			Target:   instance.WorkspaceTargetPath,
			ReadOnly: false,
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot bind mount: %v", err)
	}
	if len(eng.prepCalls) != 2 {
		t.Fatalf("expected bind mount to skip prep, got %+v", eng.prepCalls)
	}

	// 4. Ordinary /instances CreateWithWorkspace RW Docker volume -> MUST prepare volume ownership.
	if err := drv.CreateWithWorkspace(context.Background(), "inst-vol-1", instance.Spec{
		Name:     "inst-vol-1",
		Workload: instance.WorkloadShell,
	}, instance.WorkspaceMountPlan{
		Kind:     instance.WorkspaceMountVolume,
		Source:   "sbx-inst-vol1",
		Target:   instance.WorkspaceTargetPath,
		ReadOnly: false,
	}); err != nil {
		t.Fatalf("CreateWithWorkspace RW volume: %v", err)
	}
	if len(eng.prepCalls) != 3 || eng.prepCalls[2].volumeName != "sbx-inst-vol1" {
		t.Fatalf("expected CreateWithWorkspace RW volume to run prep, got %+v", eng.prepCalls)
	}
}

type fakeVolumePrepAPI struct {
	volumes           map[string]volume.Volume
	containers        map[string]client.ContainerCreateOptions
	raceExternalVol   bool
	createErr         error
	createErrLeavesID bool
	copyErr           error
	removeErr         error
	copiedCount       int
	removedContainers []string
	removedVolumes    []string
}

func newFakeVolumePrepAPI() *fakeVolumePrepAPI {
	return &fakeVolumePrepAPI{
		volumes:    make(map[string]volume.Volume),
		containers: make(map[string]client.ContainerCreateOptions),
	}
}

func (f *fakeVolumePrepAPI) VolumeInspect(_ context.Context, volumeID string, _ client.VolumeInspectOptions) (client.VolumeInspectResult, error) {
	v, ok := f.volumes[volumeID]
	if !ok {
		return client.VolumeInspectResult{}, cerrdefs.ErrNotFound
	}
	return client.VolumeInspectResult{Volume: v}, nil
}

func (f *fakeVolumePrepAPI) VolumeCreate(_ context.Context, options client.VolumeCreateOptions) (client.VolumeCreateResult, error) {
	if f.raceExternalVol {
		v := volume.Volume{Name: options.Name, Driver: "local", Labels: map[string]string{"external": "true"}}
		f.volumes[options.Name] = v
		return client.VolumeCreateResult{Volume: v}, nil
	}
	if existing, ok := f.volumes[options.Name]; ok {
		return client.VolumeCreateResult{Volume: existing}, nil
	}
	labels := make(map[string]string, len(options.Labels))
	for k, v := range options.Labels {
		labels[k] = v
	}
	v := volume.Volume{Name: options.Name, Driver: options.Driver, Labels: labels}
	f.volumes[options.Name] = v
	return client.VolumeCreateResult{Volume: v}, nil
}

func (f *fakeVolumePrepAPI) VolumeRemove(_ context.Context, volumeID string, _ client.VolumeRemoveOptions) (client.VolumeRemoveResult, error) {
	f.removedVolumes = append(f.removedVolumes, volumeID)
	if _, ok := f.volumes[volumeID]; !ok {
		return client.VolumeRemoveResult{}, cerrdefs.ErrNotFound
	}
	delete(f.volumes, volumeID)
	return client.VolumeRemoveResult{}, nil
}

func (f *fakeVolumePrepAPI) ContainerCreate(_ context.Context, options client.ContainerCreateOptions) (client.ContainerCreateResult, error) {
	if f.createErr != nil {
		if f.createErrLeavesID {
			f.containers[options.Name] = options
		}
		return client.ContainerCreateResult{}, f.createErr
	}
	id := "cid-" + options.Name
	f.containers[id] = options
	return client.ContainerCreateResult{ID: id}, nil
}

func (f *fakeVolumePrepAPI) ContainerRemove(_ context.Context, containerID string, _ client.ContainerRemoveOptions) (client.ContainerRemoveResult, error) {
	f.removedContainers = append(f.removedContainers, containerID)
	if f.removeErr != nil {
		return client.ContainerRemoveResult{}, f.removeErr
	}
	if _, ok := f.containers[containerID]; !ok {
		return client.ContainerRemoveResult{}, cerrdefs.ErrNotFound
	}
	delete(f.containers, containerID)
	return client.ContainerRemoveResult{}, nil
}

func (f *fakeVolumePrepAPI) CopyToContainer(_ context.Context, _ string, _ client.CopyToContainerOptions) (client.CopyToContainerResult, error) {
	f.copiedCount++
	if f.copyErr != nil {
		return client.CopyToContainerResult{}, f.copyErr
	}
	return client.CopyToContainerResult{}, nil
}

func TestPrepareWorkspaceVolumeOwnershipWithAPIRacesAndRollback(t *testing.T) {
	// 1. Existing volume is untouched (no VolumeCreate, no carrier, no CopyToContainer).
	apiExisting := newFakeVolumePrepAPI()
	apiExisting.volumes["vol-existing"] = volume.Volume{Name: "vol-existing", Labels: map[string]string{"keep": "yes"}}
	if err := prepareWorkspaceVolumeOwnershipWithAPI(context.Background(), apiExisting, "alpine:3.23", "vol-existing", instance.WorkspaceTargetPath, "1000:1000", "ns", "ctrl"); err != nil {
		t.Fatalf("existing volume prep: %v", err)
	}
	if apiExisting.copiedCount != 0 || len(apiExisting.removedContainers) != 0 || len(apiExisting.removedVolumes) != 0 {
		t.Fatalf("existing volume should not be modified: copied=%d rmC=%v rmV=%v", apiExisting.copiedCount, apiExisting.removedContainers, apiExisting.removedVolumes)
	}

	// 2. Concurrent external VolumeCreate race: mismatched prep token MUST skip
	// ownership mutation and MUST NOT remove the external volume!
	apiRace := newFakeVolumePrepAPI()
	apiRace.raceExternalVol = true
	if err := prepareWorkspaceVolumeOwnershipWithAPI(context.Background(), apiRace, "alpine:3.23", "vol-race", instance.WorkspaceTargetPath, "1000:1000", "ns", "ctrl"); err != nil {
		t.Fatalf("raced volume prep: %v", err)
	}
	if apiRace.copiedCount != 0 || len(apiRace.removedVolumes) != 0 {
		t.Fatalf("raced volume must neither be copied nor deleted: copied=%d rmV=%v", apiRace.copiedCount, apiRace.removedVolumes)
	}
	if _, stillPresent := apiRace.volumes["vol-race"]; !stillPresent {
		t.Fatal("external raced volume was erroneously deleted")
	}

	// 3. ContainerCreate error after daemon created carrier (lost response):
	// pre-registered defer removes carrier by carrierName AND rolls back our volume!
	apiLostCreate := newFakeVolumePrepAPI()
	apiLostCreate.createErr = errors.New("connection reset after create")
	apiLostCreate.createErrLeavesID = true
	if err := prepareWorkspaceVolumeOwnershipWithAPI(context.Background(), apiLostCreate, "alpine:3.23", "vol-lost", instance.WorkspaceTargetPath, "1000:1000", "ns", "ctrl"); err == nil {
		t.Fatal("expected ContainerCreate error")
	}
	if len(apiLostCreate.containers) != 0 {
		t.Fatalf("expected orphan carrier cleaned by name, remaining=%+v", apiLostCreate.containers)
	}
	if _, stillPresent := apiLostCreate.volumes["vol-lost"]; stillPresent {
		t.Fatal("expected newly created volume rolled back after ContainerCreate error")
	}

	// 4. CopyToContainer error + ContainerRemove error: BOTH errors are joined
	// into return error, and owned volume is rolled back!
	apiCopyFail := newFakeVolumePrepAPI()
	apiCopyFail.copyErr = errors.New("archive failed")
	apiCopyFail.removeErr = errors.New("remove failed")
	err := prepareWorkspaceVolumeOwnershipWithAPI(context.Background(), apiCopyFail, "alpine:3.23", "vol-copyfail", instance.WorkspaceTargetPath, "1000:1000", "ns", "ctrl")
	if err == nil || !strings.Contains(err.Error(), "archive failed") || !strings.Contains(err.Error(), "remove failed") {
		t.Fatalf("expected joined copy + cleanup error, got %v", err)
	}
	if _, stillPresent := apiCopyFail.volumes["vol-copyfail"]; stillPresent {
		t.Fatal("expected uninitialized volume rolled back after CopyToContainer failure")
	}

	// 5. Happy path: brand-new volume created with token, archive applied, carrier removed, volume retained!
	apiOK := newFakeVolumePrepAPI()
	if err := prepareWorkspaceVolumeOwnershipWithAPI(context.Background(), apiOK, "alpine:3.23", "vol-fresh", instance.WorkspaceTargetPath, "1000:1000", "ns", "ctrl"); err != nil {
		t.Fatalf("fresh volume prep: %v", err)
	}
	if apiOK.copiedCount != 1 || len(apiOK.containers) != 0 || len(apiOK.removedVolumes) != 0 {
		t.Fatalf("unexpected happy path state: copied=%d leftC=%d rmV=%v", apiOK.copiedCount, len(apiOK.containers), apiOK.removedVolumes)
	}
	if _, ok := apiOK.volumes["vol-fresh"]; !ok {
		t.Fatal("expected prepared fresh volume retained")
	}
}

func TestMobyEngineLockVolumePrepPerVolumeConcurrencyAndCancel(t *testing.T) {
	eng := &mobyEngine{}

	// 1. Distinct volumes MUST acquire concurrently without blocking each other.
	unlockA, err := eng.lockVolumePrep(context.Background(), "sbx-ws-alpha")
	if err != nil {
		t.Fatalf("lock alpha: %v", err)
	}
	unlockB, err := eng.lockVolumePrep(context.Background(), "sbx-ws-beta")
	if err != nil {
		unlockA()
		t.Fatalf("lock beta concurrently: %v", err)
	}

	// 2. Second caller targeting the SAME volume must block and honor ctx cancel.
	waitCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := eng.lockVolumePrep(waitCtx, "sbx-ws-alpha"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded waiting on same volume, got %v", err)
	}

	// 3. Same-volume serialization succeeds once the first holder unlocks.
	var (
		wg       sync.WaitGroup
		acquired = make(chan struct{})
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		u, lErr := eng.lockVolumePrep(context.Background(), "sbx-ws-alpha")
		if lErr != nil {
			t.Errorf("second alpha lock failed: %v", lErr)
			return
		}
		close(acquired)
		u()
	}()
	select {
	case <-acquired:
		t.Fatal("second caller acquired same volume lock before first holder released")
	case <-time.After(25 * time.Millisecond):
	}

	unlockA()
	unlockB()
	wg.Wait()

	// 4. All ref-counted lock entries MUST be pruned after release (zero map leak).
	eng.volPrepLocksMu.Lock()
	remaining := len(eng.volPrepLocks)
	eng.volPrepLocksMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining volPrepLocks after unlock, got %d", remaining)
	}
}

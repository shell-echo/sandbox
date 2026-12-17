//go:build integration

package docker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	instancefile "github.com/shell-echo/sandbox/instance/file"
)

func TestDockerDriverIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	image := os.Getenv("SANDBOX_DOCKER_TEST_IMAGE")
	if image == "" {
		image = "alpine:3.23"
	}
	driver, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   image,
		PullPolicy:              PullIfNotPresent,
		MemoryBytes:             128 << 20,
		NanoCPUs:                250_000_000,
		PidsLimit:               64,
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      90,
		StopTimeoutSeconds:      5,
		User:                    "65532:65532",
		Command:                 []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		Namespace:               "integration-test",
		ControllerID:            "integration-controller",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer driver.Close()

	id := fmt.Sprintf("integration-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = driver.Remove(cleanupCtx, id)
	})
	if err := driver.Create(ctx, id, instance.Spec{Name: "integration", Workload: instance.WorkloadShell}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if state, err := driver.Inspect(ctx, id); err != nil || state.State != instance.RuntimeStopped {
		t.Fatalf("Inspect created = %+v, %v", state, err)
	}
	if err := driver.Start(ctx, id); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if state, err := driver.Inspect(ctx, id); err != nil || state.State != instance.RuntimeRunning {
		t.Fatalf("Inspect running = %+v, %v", state, err)
	}
	execRes, err := driver.Exec(ctx, id, instance.ExecRequest{
		Command: `printf '%s|%s' "$SANDBOX_ENV_TEST" "$SECOND_VAR"`,
		Env: map[string]string{
			"SANDBOX_ENV_TEST": "hello env",
			"SECOND_VAR":       "value'with$chars",
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("Exec with env: %v", err)
	}
	if execRes.ExitCode != 0 || execRes.Stdout != "hello env|value'with$chars" {
		t.Fatalf("Exec result = %+v", execRes)
	}
	if err := driver.Stop(ctx, id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := driver.Remove(ctx, id); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

func TestDockerServiceRestartIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	image := os.Getenv("SANDBOX_DOCKER_TEST_IMAGE")
	if image == "" {
		image = "alpine:3.23"
	}
	id := fmt.Sprintf("restart-%d", time.Now().UnixNano())
	driver, err := New(ctx, Options{
		Host: os.Getenv("DOCKER_HOST"), Image: image, PullPolicy: PullIfNotPresent,
		MemoryBytes: 128 << 20, NanoCPUs: 250_000_000, PidsLimit: 64,
		OperationTimeoutSeconds: 30, PullTimeoutSeconds: 90, StopTimeoutSeconds: 5,
		User: "65532:65532", Command: []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		Namespace: "integration-test", ControllerID: id,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer driver.Close()
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = driver.Remove(cleanupCtx, id)
	})

	path := t.TempDir() + "/instances.json"
	repository, err := instancefile.NewRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	service, err := instance.NewService(repository, driver, instance.WithIDGenerator(func() (string, error) { return id, nil }))
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(ctx, instance.Spec{Name: "restart-shell", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Start(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	stored, err := repository.Get(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored.State = instance.StateStarting
	if err := repository.Update(ctx, stored); err != nil {
		t.Fatal(err)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := instancefile.NewRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted, err := instance.NewService(reopened, driver)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	running, err := restarted.Inspect(ctx, created.ID)
	if err != nil || running.State != instance.StateRunning {
		t.Fatalf("Inspect after restart = %+v, %v", running, err)
	}
	if _, err := restarted.Stop(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Remove(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
}

func TestDockerWorkspaceBindMountIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	image := os.Getenv("SANDBOX_DOCKER_TEST_IMAGE")
	if image == "" {
		image = "alpine:3.23"
	}
	hostDir := t.TempDir()
	// Verify real non-0777 ownership permissions by aligning container uid:gid
	// with the host controller user owning the 0750 directory.
	if err := os.Chmod(hostDir, 0o750); err != nil {
		t.Fatal(err)
	}
	userSpec := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	id := fmt.Sprintf("wsbind-%d", time.Now().UnixNano())
	driver, err := New(ctx, Options{
		Host: os.Getenv("DOCKER_HOST"), Image: image, PullPolicy: PullIfNotPresent,
		MemoryBytes: 128 << 20, NanoCPUs: 250_000_000, PidsLimit: 64,
		OperationTimeoutSeconds: 30, PullTimeoutSeconds: 90, StopTimeoutSeconds: 5,
		User: userSpec, Command: []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		Namespace: "integration-test", ControllerID: id,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer driver.Close()
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = driver.Remove(cleanupCtx, id)
	})

	plan := instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: hostDir,
		Target: instance.WorkspaceTargetPath,
		Labels: map[string]string{
			workspaceLabelPrefix + "binding-id": "att-integration-1",
			workspaceLabelPrefix + "backend":    "posix",
		},
	}
	if err := driver.CreateWithWorkspace(ctx, id, instance.Spec{Name: "ws-bind", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-int"}, plan); err != nil {
		t.Fatalf("CreateWithWorkspace: %v", err)
	}
	ev, err := driver.InspectWorkspaceMount(ctx, id)
	if err != nil {
		t.Fatalf("InspectWorkspaceMount: %v", err)
	}
	if !ev.Present || ev.Kind != instance.WorkspaceMountBind || ev.Target != instance.WorkspaceTargetPath {
		t.Fatalf("unexpected mount evidence: %+v", ev)
	}
	if ev.Labels[workspaceLabelPrefix+"binding-id"] != "att-integration-1" || ev.Labels[workspaceLabelPrefix+"backend"] != "posix" {
		t.Fatalf("unexpected workspace labels: %+v", ev.Labels)
	}
	if err := driver.Start(ctx, id); err != nil {
		t.Fatalf("Start: %v", err)
	}
	res, err := driver.Exec(ctx, id, instance.ExecRequest{
		Command:        `printf 'persisted-from-container' > /mnt/user-data/hello.txt`,
		TimeoutSeconds: 15,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Exec write: res=%+v err=%v", res, err)
	}
	if err := driver.Stop(ctx, id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := driver.Remove(ctx, id); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(hostDir, "hello.txt"))
	if err != nil || string(got) != "persisted-from-container" {
		t.Fatalf("host persisted file = (%q, %v)", string(got), err)
	}
}

func TestDockerComposableSlotIsolationAndROMountIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	image := os.Getenv("SANDBOX_DOCKER_TEST_IMAGE")
	if image == "" {
		image = "alpine:3.23"
	}
	ctrlID := fmt.Sprintf("comp-int-%d", time.Now().UnixNano())
	driver, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   image,
		PullPolicy:              PullIfNotPresent,
		MemoryBytes:             128 << 20,
		NanoCPUs:                250_000_000,
		PidsLimit:               64,
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      90,
		StopTimeoutSeconds:      5,
		User:                    "1000:1000",
		Command:                 []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		Namespace:               "integration-test",
		ControllerID:            ctrlID,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer driver.Close()

	// Verify real Docker Engine PlatformInfo inspection works.
	pInfo, err := driver.InspectPlatformInfo(ctx)
	if err != nil || pInfo.OSType != "linux" {
		t.Fatalf("InspectPlatformInfo = (%+v, %v), want linux", pInfo, err)
	}

	sharedDir := t.TempDir()
	slotRW := fmt.Sprintf("slot-rw-%d", time.Now().UnixNano())
	slotRO := fmt.Sprintf("slot-ro-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanCancel()
		_ = driver.StopAndRemoveComposableSlot(cleanCtx, slotRW)
		_ = driver.StopAndRemoveComposableSlot(cleanCtx, slotRO)
	})

	wsLabels := map[string]string{
		workspaceLabelPrefix + "binding-id": "sess-int-1",
		workspaceLabelPrefix + "backend":    "posix",
		workspaceLabelPrefix + "key-hash":   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		workspaceLabelPrefix + "generation": "1",
		workspaceLabelPrefix + "format":     "1",
	}

	// 1. Create RW composable slot.
	if err := driver.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           slotRW,
		WorkspaceKeyHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SessionID:        "sess-int-1",
		SlotGeneration:   1,
		CapabilityID:     "coding",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            image,
		Command:          []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		WorkingDirectory: instance.WorkspaceTargetPath,
		User:             "1000:1000",
		MemoryBytes:      128 << 20,
		NanoCPUs:         250_000_000,
		PidsLimit:        64,
		WorkspaceMount: &instance.WorkspaceMountPlan{
			Kind:     instance.WorkspaceMountBind,
			Source:   sharedDir,
			Target:   instance.WorkspaceTargetPath,
			ReadOnly: false,
			Labels:   wsLabels,
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot RW: %v", err)
	}

	// 2. Create RO composable slot sharing the exact same workspace directory.
	if err := driver.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           slotRO,
		WorkspaceKeyHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SessionID:        "sess-int-1",
		SlotGeneration:   2,
		CapabilityID:     "ro-reader",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000002",
		Image:            image,
		Command:          []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		WorkingDirectory: instance.WorkspaceTargetPath,
		User:             "1000:1000",
		MemoryBytes:      128 << 20,
		NanoCPUs:         250_000_000,
		PidsLimit:        64,
		WorkspaceMount: &instance.WorkspaceMountPlan{
			Kind:     instance.WorkspaceMountBind,
			Source:   sharedDir,
			Target:   instance.WorkspaceTargetPath,
			ReadOnly: true,
			Labels:   wsLabels,
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot RO: %v", err)
	}

	// 3. Verify observed mount evidence on real Docker Engine distinguishes RW vs RO.
	obsRW, err := driver.InspectComposableSlot(ctx, slotRW)
	if err != nil || !obsRW.Present || !obsRW.Running || obsRW.ContainerPID <= 0 {
		t.Fatalf("InspectComposableSlot RW = (%+v, %v)", obsRW, err)
	}
	if !obsRW.WorkspaceEvidence.Present || !obsRW.WorkspaceEvidence.ReadWrite || obsRW.WorkspaceEvidence.ExtraWorkspaceMounts != 0 {
		t.Fatalf("expected RW workspace mount evidence, got %+v", obsRW.WorkspaceEvidence)
	}

	obsRO, err := driver.InspectComposableSlot(ctx, slotRO)
	if err != nil || !obsRO.Present || !obsRO.Running || obsRO.ContainerPID <= 0 {
		t.Fatalf("InspectComposableSlot RO = (%+v, %v)", obsRO, err)
	}
	if !obsRO.WorkspaceEvidence.Present || obsRO.WorkspaceEvidence.ReadWrite || obsRO.WorkspaceEvidence.ExtraWorkspaceMounts != 0 {
		t.Fatalf("expected RO workspace mount evidence (ReadWrite=false), got %+v", obsRO.WorkspaceEvidence)
	}

	// 4. Verify /instances Driver is completely isolated from composable-slot containers.
	listedInstances, err := driver.List(ctx)
	if err != nil {
		t.Fatalf("Driver.List: %v", err)
	}
	if len(listedInstances) != 0 {
		t.Fatalf("Driver.List leaked composable-slot containers: %+v", listedInstances)
	}
	if _, err := driver.Inspect(ctx, slotRW); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("Driver.Inspect(slotRW) = %v, want ErrOwnershipMismatch", err)
	}
	if err := driver.Remove(ctx, slotRW); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("Driver.Remove(slotRW) = %v, want ErrOwnershipMismatch", err)
	}

	// 5. ListComposableSlots finds both slots with accurate labels.
	listedSlots, err := driver.ListComposableSlots(ctx)
	if err != nil || len(listedSlots) != 2 {
		t.Fatalf("ListComposableSlots = (%+v, %v), want 2 slots", listedSlots, err)
	}

	// 6. Clean teardown.
	if err := driver.StopAndRemoveComposableSlot(ctx, slotRW); err != nil {
		t.Fatalf("StopAndRemoveComposableSlot RW: %v", err)
	}
	if err := driver.StopAndRemoveComposableSlot(ctx, slotRO); err != nil {
		t.Fatalf("StopAndRemoveComposableSlot RO: %v", err)
	}
	remaining, err := driver.ListComposableSlots(ctx)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 remaining composable slots, got %+v err=%v", remaining, err)
	}
}

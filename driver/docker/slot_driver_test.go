package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/instance"
)

func TestResourceKindIsolatesInstancesFromWarmAndComposableContainers(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	ctx := context.Background()

	// 1. Create an ordinary /instances container.
	if err := drv.Create(ctx, "inst-1", instance.Spec{Name: "shell-1", Workload: instance.WorkloadShell}); err != nil {
		t.Fatalf("Create instance: %v", err)
	}
	if got := eng.containers[containerName("inst-1")].labels[resourceKindLabel]; got != ResourceKindInstance {
		t.Fatalf("instance resource-kind = %q, want %q", got, ResourceKindInstance)
	}

	// 2. Create a Composable slot container.
	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           "slot-vscode-1",
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-1",
		SlotGeneration:   1,
		CapabilityID:     "vscode",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            "sandbox/vscode:local",
		Command:          []string{"/usr/local/bin/sandbox-vscode-entrypoint"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
		SocketHostDir:    "/tmp/sbx-uds/abc/1",
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// 3. Create a WarmPool idle container.
	wpBackend, err := NewWarmPoolBackend(drv, map[string]WarmPoolProfileSpec{
		"coding": {Image: "alpine:3.23", MemoryBytes: 128 << 20, NanoCPUs: 500_000_000, PidsLimit: 64},
	})
	if err != nil {
		t.Fatalf("NewWarmPoolBackend: %v", err)
	}
	idle, err := wpBackend.CreateIdle(ctx, "coding")
	if err != nil {
		t.Fatalf("CreateIdle: %v", err)
	}

	// 4. Plant an unknown resource-kind container (must be ignored/quarantined, not adopted).
	eng.containers[containerName("mystery-1")] = containerInfo{
		id:      "mystery-docker-id",
		status:  "running",
		running: true,
		labels: map[string]string{
			managedLabel:      "true",
			resourceKindLabel: "future-unknown-kind",
			instanceLabel:     "mystery-1",
			workloadLabel:     string(instance.WorkloadShell),
			nameLabel:         "mystery",
			namespaceLabel:    testOptions().Namespace,
			controllerLabel:   testOptions().ControllerID,
		},
	}

	// 5. Plant a legacy pre-resource-kind /instances container (must remain compatible).
	eng.containers[containerName("legacy-inst")] = containerInfo{
		id:      "legacy-docker-id",
		status:  "running",
		running: true,
		labels: map[string]string{
			managedLabel:    "true",
			instanceLabel:   "legacy-inst",
			workloadLabel:   string(instance.WorkloadShell),
			nameLabel:       "legacy",
			namespaceLabel:  testOptions().Namespace,
			controllerLabel: testOptions().ControllerID,
		},
	}

	// instance.Driver.List MUST return ONLY inst-1 and legacy-inst.
	resources, err := drv.List(ctx)
	if err != nil {
		t.Fatalf("Driver.List: %v", err)
	}
	if len(resources) != 2 || resources[0].ID != "inst-1" || resources[1].ID != "legacy-inst" {
		t.Fatalf("Driver.List leaked non-instance containers: %+v", resources)
	}

	// instance.Driver operations MUST reject composable-slot, warm-idle, and unknown containers.
	for _, forbiddenID := range []string{"slot-vscode-1", idle.ID, "mystery-1"} {
		if _, err := drv.Inspect(ctx, forbiddenID); !errors.Is(err, instance.ErrOwnershipMismatch) {
			t.Fatalf("Driver.Inspect(%q) = %v, want ErrOwnershipMismatch", forbiddenID, err)
		}
		if err := drv.Start(ctx, forbiddenID); !errors.Is(err, instance.ErrOwnershipMismatch) {
			t.Fatalf("Driver.Start(%q) = %v, want ErrOwnershipMismatch", forbiddenID, err)
		}
		if err := drv.Stop(ctx, forbiddenID); !errors.Is(err, instance.ErrOwnershipMismatch) {
			t.Fatalf("Driver.Stop(%q) = %v, want ErrOwnershipMismatch", forbiddenID, err)
		}
		if err := drv.Remove(ctx, forbiddenID); !errors.Is(err, instance.ErrOwnershipMismatch) {
			t.Fatalf("Driver.Remove(%q) = %v, want ErrOwnershipMismatch", forbiddenID, err)
		}
	}

	// Composable inspection and listing see ONLY slot-vscode-1.
	slots, err := drv.ListComposableSlots(ctx)
	if err != nil || len(slots) != 1 || slots[0].SlotID != "slot-vscode-1" || slots[0].CapabilityID != "vscode" {
		t.Fatalf("ListComposableSlots = %+v, err=%v", slots, err)
	}
	obs, err := drv.InspectComposableSlot(ctx, "slot-vscode-1")
	if err != nil || !obs.Present || !obs.Running {
		t.Fatalf("InspectComposableSlot = %+v, err=%v", obs, err)
	}
	// Composable inspection rejects ordinary instance.
	if _, err := drv.InspectComposableSlot(ctx, "inst-1"); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("InspectComposableSlot(inst-1) = %v, want ErrOwnershipMismatch", err)
	}

	// WarmIdle listing sees ONLY idle.ID.
	warmSlots, err := drv.ListWarmIdleSlots(ctx)
	if err != nil || len(warmSlots) != 1 || warmSlots[0].SlotID != idle.ID {
		t.Fatalf("ListWarmIdleSlots = %+v, err=%v", warmSlots, err)
	}

	// StopAndRemoveComposableSlot cleans up cleanly and idempotently.
	if err := drv.StopAndRemoveComposableSlot(ctx, "slot-vscode-1"); err != nil {
		t.Fatalf("StopAndRemoveComposableSlot: %v", err)
	}
	if err := drv.StopAndRemoveComposableSlot(ctx, "slot-vscode-1"); err != nil {
		t.Fatalf("idempotent StopAndRemoveComposableSlot: %v", err)
	}
	obsAfter, err := drv.InspectComposableSlot(ctx, "slot-vscode-1")
	if err != nil || obsAfter.Present {
		t.Fatalf("expected absent after remove, got %+v err=%v", obsAfter, err)
	}

	// P0-7: InspectSlotByKind and StopAndRemoveSlotByKind handle warm-idle slots even when WarmPool is disabled.
	warmObs, err := drv.InspectSlotByKind(ctx, idle.ID, ResourceKindWarmIdle)
	if err != nil || !warmObs.Present || !warmObs.Running {
		t.Fatalf("InspectSlotByKind(warm-idle) = %+v, err=%v", warmObs, err)
	}
	if _, err := drv.InspectSlotByKind(ctx, idle.ID, ResourceKindComposableSlot); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("InspectSlotByKind(wrong kind) = %v, want ErrOwnershipMismatch", err)
	}
	if err := drv.StopAndRemoveSlotByKind(ctx, idle.ID, ResourceKindWarmIdle); err != nil {
		t.Fatalf("StopAndRemoveSlotByKind(warm-idle): %v", err)
	}
	if afterWarm, err := drv.InspectSlotByKind(ctx, idle.ID, ResourceKindWarmIdle); err != nil || afterWarm.Present {
		t.Fatalf("expected warm-idle slot removed, got %+v err=%v", afterWarm, err)
	}
}

func TestComposableSlotTmpfsOwnershipInjection(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:           "slot-ide-tmpfs",
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-1",
		SlotGeneration:   1,
		CapabilityID:     "vscode",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            "sandbox/vscode:local",
		Command:          []string{"/usr/local/bin/sandbox-vscode-entrypoint"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
		Tmpfs: map[string]string{
			"/tmp":                  "rw,noexec,nosuid,nodev,size=128m,mode=1777",
			"/home/sandbox/.config": "rw,nosuid,nodev,size=64m,mode=0700",
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	gotTmp := eng.lastCreate.tmpfs["/tmp"]
	if strings.Contains(gotTmp, "uid=1000") {
		t.Fatalf("sticky /tmp should not be rewritten with workload uid: %q", gotTmp)
	}
	gotCfg := eng.lastCreate.tmpfs["/home/sandbox/.config"]
	if !strings.Contains(gotCfg, "uid=1000") || !strings.Contains(gotCfg, "gid=1000") {
		t.Fatalf("expected workload uid/gid injected into non-sticky tmpfs mount, got %q", gotCfg)
	}
}

// P0-04 regression test: a managed composable/warm container lacking its slot
// ID label MUST cause ListComposableSlots to return an incomplete-inventory error
// rather than silently skipping it.
func TestListComposableSlotsFailsClosedOnMissingSlotIDLabel(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	eng.containers["sandbox-broken-slot"] = containerInfo{
		id:      "docker-broken-1",
		status:  "running",
		running: true,
		labels: map[string]string{
			managedLabel:             "true",
			resourceKindLabel:        ResourceKindComposableSlot,
			LabelComposableSessionID: "sess-occupied",
			namespaceLabel:           testOptions().Namespace,
			controllerLabel:          testOptions().ControllerID,
			// LabelComposableSlotID intentionally omitted!
		},
	}
	if _, err := drv.ListComposableSlots(context.Background()); err == nil {
		t.Fatal("P0-04: expected ListComposableSlots error when a managed composable container lacks slot ID label")
	}
}

func TestComposableSlotEgressBridgeValidationAndEntrypointWrap(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}

	basePlan := func() SlotCreatePlan {
		return SlotCreatePlan{
			SlotID:               "slot-egress-bridge",
			WorkspaceKeyHash:     "a1b2c3d4",
			SessionID:            "sess-1",
			SlotGeneration:       1,
			CapabilityID:         "coding-dev",
			SpecDigest:           "sha256:0000000000000000000000000000000000000000000000000000000000000001",
			Image:                "sandbox/coding-dev:local",
			Command:              []string{"/bin/sh", "-c", "sleep 60"},
			WorkingDirectory:     "/mnt/user-data/workspace",
			User:                 "1000:1000",
			MemoryBytes:          1 << 30,
			NanoCPUs:             1_000_000_000,
			PidsLimit:            256,
			EgressSocketHostDir:  "/tmp/egress/slot-1",
			EgressBridgeHostPath: "/usr/local/bin/sandbox-egress-bridge",
			EgressBridgePort:     18080,
			Env: []string{
				"SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock",
				"HTTP_PROXY=http://127.0.0.1:18080",
				"HTTPS_PROXY=http://127.0.0.1:18080",
				"http_proxy=http://127.0.0.1:18080",
				"https_proxy=http://127.0.0.1:18080",
				"NO_PROXY=localhost,127.0.0.1,::1",
				"no_proxy=localhost,127.0.0.1,::1",
			},
		}
	}

	if err := drv.CreateComposableSlot(context.Background(), basePlan()); err != nil {
		t.Fatalf("CreateComposableSlot with egress bridge: %v", err)
	}
	wantEP := []string{
		EgressBridgeContainerTargetPath,
		"--listen", "127.0.0.1:18080",
		"--socket", EgressSocketContainerTargetDir + "/egress.sock",
		"--exec", "--",
	}
	if strings.Join(eng.lastCreate.entrypoint, "\x00") != strings.Join(wantEP, "\x00") {
		t.Fatalf("entrypoint = %v, want %v", eng.lastCreate.entrypoint, wantEP)
	}
	foundROBridge := false
	for _, m := range eng.lastCreate.extraMounts {
		if m.Target == EgressBridgeContainerTargetPath && m.Source == "/usr/local/bin/sandbox-egress-bridge" && m.ReadOnly {
			foundROBridge = true
		}
	}
	if !foundROBridge {
		t.Fatalf("expected read-only bind mount for egress bridge in %+v", eng.lastCreate.extraMounts)
	}

	// Forged proxy URL must fail closed.
	forged := basePlan()
	forged.Env[1] = "HTTP_PROXY=http://evil.example:9999"
	if err := drv.CreateComposableSlot(context.Background(), forged); err == nil {
		t.Fatal("expected forged HTTP_PROXY rejected")
	}

	// Bridge without egress socket dir must fail closed.
	noSock := basePlan()
	noSock.EgressSocketHostDir = ""
	if err := drv.CreateComposableSlot(context.Background(), noSock); err == nil {
		t.Fatal("expected EgressBridgeHostPath without EgressSocketHostDir rejected")
	}
}

func TestComposableSlotSetsEntrypointDirectlyWithoutBridge(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:           "slot-browser-direct",
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-1",
		SlotGeneration:   1,
		CapabilityID:     "browser",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            "sandbox/browser:local",
		Command:          []string{"/usr/local/bin/browser-runtime"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}
	if got := strings.Join(eng.lastCreate.entrypoint, "\x00"); got != "/usr/local/bin/browser-runtime" {
		t.Fatalf("entrypoint = %v, want [/usr/local/bin/browser-runtime]", eng.lastCreate.entrypoint)
	}
	if len(eng.lastCreate.command) != 0 {
		t.Fatalf("command = %v, want empty Cmd so image ENTRYPOINT does not receive duplicate args", eng.lastCreate.command)
	}
}

type fakeStreamEngine struct {
	*fakeEngine
	streamFn func(ctx context.Context, containerID, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

func (e *fakeStreamEngine) execStream(ctx context.Context, containerID, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	return e.streamFn(ctx, containerID, user, req, stdout, stderr)
}

func TestExecComposableSlotStream(t *testing.T) {
	var capturedUser string
	eng := &fakeStreamEngine{
		fakeEngine: newFakeEngine(),
		streamFn: func(ctx context.Context, _, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
			capturedUser = user
			_, _ = io.WriteString(stdout, "out:"+req.Command)
			_, _ = io.WriteString(stderr, "err")
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 42, nil
		},
	}
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           "slot-stream-1",
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-1",
		SlotGeneration:   1,
		CapabilityID:     "coding",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            "alpine:3.24",
		Command:          []string{"/bin/sh", "-c", "sleep 3600"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code, err := drv.ExecComposableSlotStream(ctx, "slot-stream-1", ResourceKindComposableSlot, instance.ExecRequest{Command: "echo hi"}, &stdout, &stderr)
	if err != nil || code != 42 || stdout.String() != "out:echo hi" || stderr.String() != "err" || capturedUser != "" {
		t.Fatalf("ExecComposableSlotStream = (code=%d, out=%q, err=%q, user=%q, err=%v)", code, stdout.String(), stderr.String(), capturedUser, err)
	}

	// Wrong resource kind must fail ownership check.
	if _, err := drv.ExecComposableSlotStream(ctx, "slot-stream-1", ResourceKindWarmIdle, instance.ExecRequest{Command: "echo hi"}, io.Discard, io.Discard); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("wrong resource kind = %v, want ErrOwnershipMismatch", err)
	}

	// Stopped slot must return ErrInvalidTransition.
	info := eng.containers[containerName("slot-stream-1")]
	info.running = false
	info.status = "exited"
	eng.containers[containerName("slot-stream-1")] = info
	if _, err := drv.ExecComposableSlotStream(ctx, "slot-stream-1", ResourceKindComposableSlot, instance.ExecRequest{Command: "echo hi"}, io.Discard, io.Discard); !errors.Is(err, instance.ErrInvalidTransition) {
		t.Fatalf("stopped slot = %v, want ErrInvalidTransition", err)
	}
}

func TestComposableSlotExecBrokerMountExecutionAndCleanup(t *testing.T) {
	elfPath := writeMinimalTestELF(t)
	eng := &fakeBrokerEngine{fakeEngine: newFakeEngine()}
	drv, err := newDriver(eng, testOptions(), WithExecBrokerBinary(elfPath))
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	defer func() { _ = drv.Close() }()

	ctx := context.Background()
	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           "slot-broker-1",
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-1",
		SlotGeneration:   1,
		CapabilityID:     "coding",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            "alpine:3.24",
		Command:          []string{"/bin/sh", "-c", "sleep 3600"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// ExecComposableSlot and ExecComposableSlotStream route through single broker with empty user override.
	res, err := drv.ExecComposableSlot(ctx, "slot-broker-1", ResourceKindComposableSlot, instance.ExecRequest{Command: "printf 'slot-ok'"})
	if err != nil || res.ExitCode != 0 || res.Stdout != "slot-ok" {
		t.Fatalf("ExecComposableSlot = (%+v, %v)", res, err)
	}
	var out bytes.Buffer
	code, err := drv.ExecComposableSlotStream(ctx, "slot-broker-1", ResourceKindComposableSlot, instance.ExecRequest{Command: "printf 'slot-stream'"}, &out, io.Discard)
	if err != nil || code != 0 || out.String() != "slot-stream" {
		t.Fatalf("ExecComposableSlotStream = (%d, %q, %v)", code, out.String(), err)
	}
	if eng.launchCount.Load() != 1 || eng.fallbackCount.Load() != 0 || eng.streamFallbacks.Load() != 0 {
		t.Fatalf("expected 1 broker launch and 0 fallbacks, got launches=%d fb=%d streamFb=%d",
			eng.launchCount.Load(), eng.fallbackCount.Load(), eng.streamFallbacks.Load())
	}
	eng.mu.Lock()
	gotUser := eng.lastUser
	eng.mu.Unlock()
	if gotUser != "" {
		t.Fatalf("expected empty user override for composable slot broker, got %q", gotUser)
	}

	// StopAndRemoveComposableSlot evicts cached broker session cleanly.
	if err := drv.StopAndRemoveComposableSlot(ctx, "slot-broker-1"); err != nil {
		t.Fatalf("StopAndRemoveComposableSlot: %v", err)
	}
}

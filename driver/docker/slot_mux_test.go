package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/mount"

	"github.com/shell-echo/sandbox/instance"
)

func TestCreateComposableSlotWithShimMountsROAndProvisionsCapTmpfs(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}

	plan := SlotCreatePlan{
		SlotID:           "slot-mux-web-1",
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-mux-1",
		SlotGeneration:   3,
		CapabilityID:     "vscode",
		SpecDigest:       "sha256:muxspec",
		Image:            "sandbox/vscode:local",
		Command:          []string{"/usr/local/bin/sandbox-vscode-entrypoint"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
		SlotShimHostPath: "/usr/local/libexec/sandbox-slot-shim",
		Tmpfs:            map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"},
	}
	if err := drv.CreateComposableSlot(context.Background(), plan); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	if eng.lastCreate.name == "" {
		t.Fatal("expected engine.create to be called")
	}
	foundShim := false
	for _, m := range eng.lastCreate.extraMounts {
		if m.Target == SlotShimContainerTargetPath {
			foundShim = true
			if m.Type != mount.TypeBind || m.Source != plan.SlotShimHostPath || !m.ReadOnly {
				t.Fatalf("unexpected shim mount: %+v", m)
			}
			if m.BindOptions == nil || m.BindOptions.Propagation != mount.PropagationRPrivate {
				t.Fatalf("shim mount must use rprivate propagation: %+v", m)
			}
		}
		if m.Target == SocketContainerTargetDir {
			t.Fatalf("unexpected host bind mount for %s in exec_mux mode: %+v", SocketContainerTargetDir, m)
		}
	}
	if !foundShim {
		t.Fatalf("expected RO bind mount at %s, got %+v", SlotShimContainerTargetPath, eng.lastCreate.extraMounts)
	}
	capTmpfs, ok := eng.lastCreate.tmpfs[SocketContainerTargetDir]
	if !ok {
		t.Fatalf("expected private tmpfs at %s when SocketHostDir is empty, got %+v", SocketContainerTargetDir, eng.lastCreate.tmpfs)
	}
	if !strings.Contains(capTmpfs, "uid=1000") || !strings.Contains(capTmpfs, "gid=1000") || !strings.Contains(capTmpfs, "noexec") {
		t.Fatalf("expected workload uid/gid and noexec on %s tmpfs, got %q", SocketContainerTargetDir, capTmpfs)
	}
}

func TestSlotCreatePlanRejectsInvalidSlotShimHostPath(t *testing.T) {
	base := SlotCreatePlan{
		SlotID:           "slot-mux-bad",
		SlotGeneration:   1,
		CapabilityID:     "vscode",
		SpecDigest:       "sha256:mux",
		Image:            "sandbox/vscode:local",
		Command:          []string{"/bin/true"},
		User:             "1000:1000",
		MemoryBytes:      128 << 20,
		NanoCPUs:         500_000_000,
		PidsLimit:        64,
		SlotShimHostPath: "relative/shim",
	}
	if err := base.validate(); err == nil {
		t.Fatal("expected relative slot_shim_host_path to fail validation")
	}
	base.SlotShimHostPath = "/usr/local/../bin/shim"
	if err := base.validate(); err == nil {
		t.Fatal("expected unclean slot_shim_host_path to fail validation")
	}
	base.SlotShimHostPath = "/"
	if err := base.validate(); err == nil {
		t.Fatal("expected root slot_shim_host_path to fail validation")
	}
}

func TestOpenComposableSlotMuxFixedArgvGenerationCheckAndCleanup(t *testing.T) {
	eng := &fakeRFBEngine{
		fakeEngine:  newFakeEngine(),
		stdoutBytes: []byte("SM-frame-bytes"),
	}
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:           "slot-mux-2",
		SlotGeneration:   7,
		CapabilityID:     "vscode",
		SpecDigest:       "sha256:mux2",
		Image:            "sandbox/vscode:local",
		Command:          []string{"/usr/local/bin/sandbox-vscode-entrypoint"},
		User:             "1000:1000",
		MemoryBytes:      256 << 20,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        128,
		SlotShimHostPath: "/usr/local/libexec/sandbox-slot-shim",
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// Wrong slot generation MUST fail closed with ErrOwnershipMismatch.
	if _, err := drv.OpenComposableSlotMux(context.Background(), "slot-mux-2", ResourceKindComposableSlot, 8, ""); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch on wrong slot_generation, got %v", err)
	}

	// Invalid socket path MUST fail closed.
	if _, err := drv.OpenComposableSlotMux(context.Background(), "slot-mux-2", ResourceKindComposableSlot, 7, "/etc/passwd"); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for non-run/tmp socket path, got %v", err)
	}
	if _, err := drv.OpenComposableSlotMux(context.Background(), "slot-mux-2", ResourceKindComposableSlot, 7, "/run/../etc/shadow"); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for path traversal socket path, got %v", err)
	}

	// Valid open uses fixed argv and default /run/sandbox-cap/cap.sock.
	stream, err := drv.OpenComposableSlotMux(context.Background(), "slot-mux-2", ResourceKindComposableSlot, 7, "")
	if err != nil {
		t.Fatalf("OpenComposableSlotMux: %v", err)
	}

	wantCmd := []string{SlotShimContainerTargetPath, "uds-mux", "--socket", defaultMuxSocketPath, "--slot-gen", "7", "--max-streams", "64"}
	if !slices.Equal(eng.lastCmd, wantCmd) {
		t.Fatalf("exec cmd = %v, want %v", eng.lastCmd, wantCmd)
	}
	if len(eng.lastEnv) != 1 || !strings.HasPrefix(eng.lastEnv[0], "SANDBOX_MUX_TAG=") || len(eng.lastEnv[0]) <= len("SANDBOX_MUX_TAG=") {
		t.Fatalf("expected unique SANDBOX_MUX_TAG env, got %v", eng.lastEnv)
	}

	// Read & write pass through stdout/stdin cleanly.
	got, err := io.ReadAll(stream)
	if err != nil || !bytes.Equal(got, []byte("SM-frame-bytes")) {
		t.Fatalf("ReadAll = (%q, %v)", string(got), err)
	}
	if _, err := stream.Write([]byte("hello-mux")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if eng.activeProc.inBuf.String() != "hello-mux" {
		t.Fatalf("stdin buffer = %q, want hello-mux", eng.activeProc.inBuf.String())
	}

	// Clean Close does NOT invoke redundant /bin/sh forceKill sweep when proc.Close() succeeds.
	if err := stream.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := stream.Write([]byte("after-close")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close = %v, want io.ErrClosedPipe", err)
	}
	if len(eng.killCmds) != 0 {
		t.Fatalf("expected 0 redundant cleanup execs on clean Close, got %v", eng.killCmds)
	}
}

func TestOpenComposableSlotPortMuxReservedPortsAndCleanup(t *testing.T) {
	eng := &fakeRFBEngine{
		fakeEngine:  newFakeEngine(),
		stdoutBytes: []byte("port-mux-bytes"),
	}
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:           "slot-coding-mux",
		SlotGeneration:   4,
		CapabilityID:     "coding",
		SpecDigest:       "sha256:coding",
		Image:            "alpine:3.23",
		Command:          []string{"/bin/sh", "-c", "sleep 60"},
		User:             "1000:1000",
		MemoryBytes:      128 << 20,
		NanoCPUs:         500_000_000,
		PidsLimit:        64,
		SlotShimHostPath: "/usr/local/libexec/sandbox-slot-shim",
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// Reserved ports fail closed.
	for _, badPort := range []int{80, 5900, 5999, 8443, 8444, 9222, 9223, 18080} {
		if _, err := drv.OpenComposableSlotPortMux(context.Background(), "slot-coding-mux", ResourceKindComposableSlot, 4, []int{badPort}, 32); !errors.Is(err, instance.ErrInvalidSpec) {
			t.Fatalf("port %d: expected ErrInvalidSpec, got %v", badPort, err)
		}
	}

	// Generation mismatch fails closed.
	if _, err := drv.OpenComposableSlotPortMux(context.Background(), "slot-coding-mux", ResourceKindComposableSlot, 5, []int{3000}, 32); !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch on wrong gen, got %v", err)
	}

	stream, err := drv.OpenComposableSlotPortMux(context.Background(), "slot-coding-mux", ResourceKindComposableSlot, 4, []int{3000, 5173, 3000}, 64)
	if err != nil {
		t.Fatalf("OpenComposableSlotPortMux: %v", err)
	}
	wantCmd := []string{SlotShimContainerTargetPath, "port-mux", "--allow-ports", "3000,5173", "--slot-gen", "4", "--max-conns", "64"}
	if !slices.Equal(eng.lastCmd, wantCmd) {
		t.Fatalf("exec cmd = %v, want %v", eng.lastCmd, wantCmd)
	}
	if len(eng.lastEnv) != 1 || !strings.HasPrefix(eng.lastEnv[0], "SANDBOX_PREVIEW_TAG=") {
		t.Fatalf("expected SANDBOX_PREVIEW_TAG env, got %v", eng.lastEnv)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(eng.killCmds) != 0 {
		t.Fatalf("expected 0 redundant cleanup execs on clean port-mux Close, got %v", eng.killCmds)
	}
}

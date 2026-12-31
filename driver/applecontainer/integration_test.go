//go:build applecontainer

package applecontainer

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

// TestAppleContainerRealCLIIntegration verifies end-to-end microVM lifecycle,
// exec, cancel reaping, file/archive transfer, /mnt/projected non-root writeability,
// and runtime telemetry/stats against a running local Apple Container apiserver.
//
// It NEVER auto-starts the apiserver or downloads kernels; if `container` is
// absent or `container system status` is not running, the test skips cleanly.
func TestAppleContainerRealCLIIntegration(t *testing.T) {
	binPath := os.Getenv("SANDBOX_APPLE_CONTAINER_BIN")
	if binPath == "" {
		binPath = DefaultBinaryPath
	}
	if _, err := exec.LookPath(binPath); err != nil {
		t.Skipf("Apple Container CLI not installed at %s: %v", binPath, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	projectedRoot := filepath.Join(t.TempDir(), "projected")
	wsDir := filepath.Join(t.TempDir(), "workspace")
	if err := os.MkdirAll(wsDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wsDir, 0o777); err != nil {
		t.Fatal(err)
	}

	image := os.Getenv("SANDBOX_APPLE_CONTAINER_TEST_IMAGE")
	if image == "" {
		image = DefaultImage
	}

	cfg := Config{
		BinaryPath:           binPath,
		Image:                image,
		PullPolicy:           PullIfNotPresent,
		CPUs:                 1,
		MemoryBytes:          256 << 20,
		PIDsLimit:            128,
		User:                 DefaultUser,
		Command:              []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"},
		Namespace:            "it-apple",
		ControllerID:         fmt.Sprintf("it-%d", time.Now().UnixNano()),
		ProjectedTmpfsBytes:  16 << 20,
		ProjectedBackingRoot: projectedRoot,
		NetworkMode:          "none",
	}

	drv, err := New(ctx, cfg)
	if errors.Is(err, ErrDaemonNotRunning) || errors.Is(err, ErrKernelNotConfigured) {
		t.Skipf("Apple Container system not ready (not auto-starting): %v", err)
	}
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	id := fmt.Sprintf("it-ac-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = drv.Remove(context.Background(), id)
	})

	err = drv.CreateWithWorkspace(ctx, id, instance.Spec{
		Name:     "apple-it",
		Workload: instance.WorkloadShell,
	}, instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: wsDir,
		Target: instance.WorkspaceTargetPath,
	})
	if err != nil {
		t.Fatalf("CreateWithWorkspace: %v", err)
	}
	if err := drv.Start(ctx, id); err != nil {
		t.Fatalf("Start: %v", err)
	}

	obs, err := drv.Inspect(ctx, id)
	if err != nil || obs.State != instance.RuntimeRunning {
		t.Fatalf("expected running microVM, got %+v err=%v", obs, err)
	}

	res, err := drv.Exec(ctx, id, instance.ExecRequest{
		Command: "id -u && uname -s",
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "65532") || !strings.Contains(res.Stdout, "Linux") {
		t.Fatalf("unexpected Exec output: %+v", res)
	}

	// Verify file transfer + /mnt/projected writeability under non-root UID 65532.
	data := []byte("apple-container-file-transfer-ok\n")
	if _, err := drv.WriteFile(ctx, id, instance.FileWriteRequest{
		Path: "/mnt/user-data/hello.txt",
		Size: int64(len(data)),
	}, bytes.NewReader(data)); err != nil {
		t.Fatalf("WriteFile(/mnt/user-data): %v", err)
	}
	var got bytes.Buffer
	if _, err := drv.ReadFile(ctx, id, instance.FileReadRequest{
		Path: "/mnt/user-data/hello.txt",
	}, &got); err != nil {
		t.Fatalf("ReadFile(/mnt/user-data): %v", err)
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("file content mismatch: got %q want %q", got.String(), string(data))
	}

	// Verify /mnt/projected atomic archive extraction under non-root UID.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	bundleBody := []byte("# Apple Projected Bundle\n")
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     "demo-bundle/README.md",
		Mode:     0o644,
		Size:     int64(len(bundleBody)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(bundleBody); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.ExtractArchive(ctx, id, instance.ArchiveExtractRequest{
		Dest:     "/mnt/projected",
		Replace:  []string{"demo-bundle"},
		ReadOnly: true,
	}, bytes.NewReader(tarBuf.Bytes())); err != nil {
		t.Fatalf("ExtractArchive(/mnt/projected): %v", err)
	}

	// Verify exec cancel reaps background guest sleep.
	cancelCtx, cancelExec := context.WithTimeout(ctx, 500*time.Millisecond)
	_, err = drv.ExecStream(cancelCtx, id, instance.ExecRequest{Command: "sleep 60"}, io.Discard, io.Discard)
	cancelExec()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on cancelled exec, got %v", err)
	}

	// Verify runtime telemetry & batched stats.
	rtInfo, err := drv.ObserveRuntimeTelemetry(ctx)
	if err != nil || rtInfo.Kind != instance.RuntimeKindAppleContainer || !rtInfo.Healthy {
		t.Fatalf("unexpected ObserveRuntimeTelemetry: %+v err=%v", rtInfo, err)
	}
	stats, err := drv.ObserveContainerStats(ctx, []string{id})
	if err != nil {
		t.Fatalf("ObserveContainerStats: %v", err)
	}
	if st, ok := stats[id]; !ok || !st.Available {
		t.Fatalf("expected available stats for %s, got %+v", id, stats)
	}

	if err := drv.Stop(ctx, id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := drv.Remove(ctx, id); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

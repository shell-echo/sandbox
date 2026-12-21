//go:build integration

package docker

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

func TestOpenComposableSlotPTY_RealDockerSameContainerAndCleanExit(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run Docker PTY integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	image := strings.TrimSpace(os.Getenv("SANDBOX_PTY_TEST_IMAGE"))
	pullPolicy := PullIfNotPresent
	if image == "" {
		image = strings.TrimSpace(os.Getenv("SANDBOX_DOCKER_TEST_IMAGE"))
	}
	if image == "" {
		image = "alpine:3.23"
	}

	drv, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		ControllerID:            "pty-it-ctrl",
		Namespace:               "pty-it-ns",
		Image:                   image,
		Command:                 []string{"sleep", "3600"},
		PullPolicy:              pullPolicy,
		PullTimeoutSeconds:      90,
		User:                    "1000:1000",
		MemoryBytes:             512 << 20,
		NanoCPUs:                1_000_000_000,
		PidsLimit:               128,
		OperationTimeoutSeconds: 30,
		StopTimeoutSeconds:      5,
	})
	if err != nil {
		t.Fatalf("New driver: %v", err)
	}
	defer func() { _ = drv.Close() }()

	slotID := fmt.Sprintf("pty-slot-%d", time.Now().UnixNano())
	err = drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           slotID,
		WorkspaceKeyHash: "pty-hash",
		SessionID:        "pty-sess",
		SlotGeneration:   1,
		CapabilityID:     "coding",
		SpecDigest:       "sha256:pty-it",
		Image:            image,
		Command:          []string{"sleep", "3600"},
		WorkingDirectory: "/tmp",
		User:             "1000:1000",
		MemoryBytes:      256 << 20,
		NanoCPUs:         500_000_000,
		PidsLimit:        64,
		Tmpfs:            map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m"},
	})
	if err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}
	defer func() {
		_ = drv.StopAndRemoveComposableSlot(context.Background(), slotID)
	}()

	// Write a marker file via /exec, then read it through the live PTY to prove
	// both run inside the exact same container instance.
	execRes, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command: "printf 'same-container-token-42' > /tmp/pty_marker.txt",
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("seed marker exec failed: res=%+v err=%v", execRes, err)
	}

	ptyProc, err := drv.OpenComposableSlotPTY(ctx, slotID, ResourceKindComposableSlot, SlotPTYOptions{
		Cwd:  "/tmp",
		Cols: 100,
		Rows: 30,
	})
	if err != nil {
		t.Fatalf("OpenComposableSlotPTY: %v", err)
	}

	if err := ptyProc.Resize(ctx, 120, 40); err != nil {
		_ = ptyProc.Close()
		t.Fatalf("PTY Resize: %v", err)
	}
	if _, err := ptyProc.Write([]byte("cat /tmp/pty_marker.txt; echo ::DONE\n")); err != nil {
		_ = ptyProc.Close()
		t.Fatalf("PTY Write: %v", err)
	}

	var out strings.Builder
	buf := make([]byte, 4096)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			n, rErr := ptyProc.Read(buf)
			if n > 0 {
				out.Write(buf[:n])
				if strings.Contains(out.String(), "same-container-token-42::DONE") {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	select {
	case <-readDone:
	case <-time.After(10 * time.Second):
		_ = ptyProc.Close()
		t.Fatalf("timed out waiting for PTY output, got %q", out.String())
	}
	if !strings.Contains(out.String(), "same-container-token-42::DONE") {
		_ = ptyProc.Close()
		t.Fatalf("PTY output did not observe /exec marker: %q", out.String())
	}

	// Send exit and close PTY — verify zero lingering /bin/sh exec processes!
	_, _ = ptyProc.Write([]byte("exit\n"))
	if err := ptyProc.Close(); err != nil {
		t.Fatalf("PTY Close: %v", err)
	}

	// Now open a second PTY and close it ABRUPTLY (without sending "exit\n")
	// to verify server-initiated revocation / client disconnect also reaps the
	// shell cleanly with zero lingering processes!
	pty2, err := drv.OpenComposableSlotPTY(ctx, slotID, ResourceKindComposableSlot, SlotPTYOptions{
		Cwd:  "/tmp",
		Cols: 80,
		Rows: 24,
	})
	if err != nil {
		t.Fatalf("OpenComposableSlotPTY #2: %v", err)
	}
	if _, err := pty2.Write([]byte("tail -f /dev/null &\ntail -f /dev/null\n")); err != nil {
		_ = pty2.Close()
		t.Fatalf("PTY #2 write: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := pty2.Close(); err != nil {
		t.Fatalf("abrupt PTY #2 Close failed (lingering exec?): %v", err)
	}

	// Inspect /proc using pure POSIX shell builtins (zero pipeline forks) so
	// transient child processes from the check command itself cannot race with
	// /proc/[0-9]*/comm scanning. Only PID 1 (docker-init), the container's
	// main entrypoint (sleep 3600, ppid=1), and our own check shell ($$) may
	// remain alive after both PTYs have closed (zero lingering sh or tail).
	psRes, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command: `leaks=""; for f in /proc/[0-9]*/comm; do p=${f#/proc/}; p=${p%/comm}; [ "$p" = "1" ] || [ "$p" = "$$" ] && continue; read -r c < "$f" 2>/dev/null || continue; read -r statline < "/proc/$p/stat" 2>/dev/null || continue; rest=${statline##*) }; st=${rest%% *}; [ "$st" = "Z" ] && continue; ppid=${rest#* }; ppid=${ppid%% *}; [ "$c" = "sleep" ] && [ "$ppid" = "1" ] && continue; leaks="${leaks}${p}:${c}(${st},ppid=${ppid}) "; done; printf '%s' "$leaks"`,
	})
	if err != nil {
		t.Fatalf("check lingering processes: %v", err)
	}
	if leaks := strings.TrimSpace(psRes.Stdout); leaks != "" {
		t.Fatalf("expected zero lingering PTY processes, got %q", leaks)
	}
}

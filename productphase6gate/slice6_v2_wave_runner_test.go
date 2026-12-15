//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type fakeWaveLauncher struct {
	mu            sync.Mutex
	seq           atomic.Int64
	failStartName string
	startWaves    []int
	stopWaves     []int
	waveByID      map[string]int
	active        map[string]bool
}

func newFakeWaveLauncher() *fakeWaveLauncher {
	return &fakeWaveLauncher{
		waveByID: make(map[string]int, 96),
		active:   make(map[string]bool, 96),
	}
}

func (f *fakeWaveLauncher) StartPrincipal(_ context.Context, spec slice6V2ProductionLaunchSpec, _ []slice6V2VolumeBinding) (string, []byte, string, error) {
	if f.failStartName != "" && spec.DeploymentName == f.failStartName {
		return "", nil, "", errors.New("injected startup failure")
	}
	n := f.seq.Add(1)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", spec.ContainerName, n)))
	cid := hex.EncodeToString(sum[:])
	f.mu.Lock()
	f.startWaves = append(f.startWaves, spec.Wave)
	f.waveByID[cid] = spec.Wave
	f.active[cid] = true
	f.mu.Unlock()
	return cid, []byte(spec.BinaryPath + " " + strings.Join(spec.Args, " ")), "sha256:" + cid, nil
}

func (f *fakeWaveLauncher) WaitReady(_ context.Context, _ slice6V2ProductionLaunchSpec, _ string) error {
	return nil
}

func (f *fakeWaveLauncher) InspectPrincipal(_ context.Context, containerID string) ([]byte, error) {
	return []byte(`[{"Id":"` + containerID + `"}]`), nil
}

func (f *fakeWaveLauncher) StopPrincipal(_ context.Context, containerID string, _ time.Duration) (int, error) {
	f.mu.Lock()
	f.stopWaves = append(f.stopWaves, f.waveByID[containerID])
	delete(f.active, containerID)
	f.mu.Unlock()
	return 0, nil
}

func (f *fakeWaveLauncher) RemovePrincipal(_ context.Context, _ string) error {
	return nil
}

func TestSlice6V2WaveRunnerFull82LifecycleRestartAndRollbackFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test 6-wave 82-principal runner against real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	runID := strings.Repeat("f", 32)
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := buildSlice6V2MountLayout(profile, runID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Full 82-principal 6-wave startup -> 3 targeted restarts -> reverse-wave shutdown.
	launcher := newFakeWaveLauncher()
	runner, err := newSlice6V2WaveRunner(profile, plan, layout, launcher, runID, func(n string) string { return "p6-" + n })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := runner.StartAllWaves(ctx); err != nil {
		t.Fatalf("StartAllWaves: %v", err)
	}
	if runner.ActiveCount() != 82 {
		t.Fatalf("ActiveCount = %d, want 82", runner.ActiveCount())
	}
	// Verify start waves were monotonically non-decreasing (wave 1..6 barrier enforced).
	for i := 1; i < len(launcher.startWaves); i++ {
		if launcher.startWaves[i] < launcher.startWaves[i-1] {
			t.Fatalf("wave barrier violated at index %d: wave %d started after wave %d",
				i, launcher.startWaves[i], launcher.startWaves[i-1])
		}
	}

	// Perform the 3 mandatory restarts.
	for _, target := range []string{"provider-runtime", "browser-executor-backend", "desktop-executor-backend"} {
		if err := runner.RestartPrincipal(ctx, target, 10*time.Second); err != nil {
			t.Fatalf("RestartPrincipal(%s): %v", target, err)
		}
	}

	// Reset stop wave trace to verify strict reverse-wave shutdown (6 -> 1).
	launcher.mu.Lock()
	launcher.stopWaves = nil
	launcher.mu.Unlock()
	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}
	if runner.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after shutdown = %d, want 0", runner.ActiveCount())
	}
	// Verify reverse-wave shutdown (6 -> 1), allowing the single intentional
	// mutual-dependency transition where workload-credential-controller (wave 1)
	// stops right before certificate-controller (wave 2) so managed-close succeeds.
	wave2AfterCredCtrl := 0
	for i := 1; i < len(launcher.stopWaves); i++ {
		if launcher.stopWaves[i] > launcher.stopWaves[i-1] {
			if launcher.stopWaves[i-1] == 1 && launcher.stopWaves[i] == 2 && wave2AfterCredCtrl == 0 {
				wave2AfterCredCtrl++
				continue
			}
			t.Fatalf("reverse shutdown violated at index %d: wave %d stopped after wave %d",
				i, launcher.stopWaves[i], launcher.stopWaves[i-1])
		}
	}
	procs := runner.Processes()
	if len(procs) != 85 {
		t.Fatalf("Processes len = %d, want 85 (82 + 3 historical restarts)", len(procs))
	}

	// 2. Partial-startup failure in Wave 4 must automatically roll back Waves 1..4 to 0 active.
	failLauncher := newFakeWaveLauncher()
	failLauncher.failStartName = "product-runtime-agent" // Wave 4
	failRunner, err := newSlice6V2WaveRunner(profile, plan, layout, failLauncher, runID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := failRunner.StartAllWaves(ctx); err == nil {
		t.Fatal("expected StartAllWaves failure on injected Wave 4 error")
	}
	if failRunner.ActiveCount() != 0 || len(failLauncher.active) != 0 {
		t.Fatalf("rollback left active containers: runner=%d launcher=%d", failRunner.ActiveCount(), len(failLauncher.active))
	}
}

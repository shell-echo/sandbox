//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2LiveSealerProducesVerifyV2AdmittedBundleFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test live sealer end-to-end against real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID, err := securityprofile.NewSlice6RunID()
	if err != nil {
		t.Fatalf("NewSlice6RunID: %v", err)
	}
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	renderer, err := newSlice6V2ConfigRenderer(profile, plan, layout, runID, slice6V2ExternalEndpoints{
		PostgresAddr: "postgres:5432", ValkeyAddr: "valkey:6379", VaultAddr: "https://vault:8200",
	})
	if err != nil {
		t.Fatalf("newSlice6V2ConfigRenderer: %v", err)
	}
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}
	defer renderer.Zeroize()

	for _, p := range profile.Principals {
		att, ok, _ := renderer.ConfigFor(p.Name)
		if ok && att.ReadySocketHostPath != "" {
			_ = os.MkdirAll(filepath.Dir(att.ReadySocketHostPath), 0o750)
			_ = os.WriteFile(att.ReadySocketHostPath, nil, 0o600)
			if strings.HasSuffix(att.ReadySocketHostPath, "/current.sock") {
				_ = os.Chmod(att.ReadySocketHostPath, 0o666)
			}
		}
	}

	var mu sync.Mutex
	seqByName := make(map[string]int)
	depByCID := make(map[string]string)
	startedByCID := make(map[string]string)
	stoppedByCID := make(map[string]string)

	mockDocker := func(_ context.Context, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		switch args[0] {
		case "create":
			var name, dep string
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--name" {
					name = args[i+1]
				}
				if args[i] == "--label" && strings.HasPrefix(args[i+1], "io.github.shell-echo.sandbox-runtime.deployment=") {
					dep = strings.TrimPrefix(args[i+1], "io.github.shell-echo.sandbox-runtime.deployment=")
				}
			}
			seqByName[name]++
			cid := deterministicHex64(fmt.Sprintf("live-seal:%s:%s:%d", runID, name, seqByName[name]))
			depByCID[cid] = dep
			startedByCID[cid] = time.Now().UTC().Format(time.RFC3339Nano)
			return []byte(cid + "\n"), nil
		case "network", "start", "rm":
			return []byte(""), nil
		case "image":
			return []byte(fmt.Sprintf(`[{"Id":%q}]`, args[2])), nil
		case "stop":
			cid := args[len(args)-1]
			stoppedByCID[cid] = time.Now().UTC().Format(time.RFC3339Nano)
			return []byte(""), nil
		case "inspect":
			cid := args[1]
			dep := depByCID[cid]
			running := true
			status := "running"
			finishedAt := "0001-01-01T00:00:00Z"
			if stopTS, stopped := stoppedByCID[cid]; stopped {
				running = false
				status = "exited"
				finishedAt = stopTS
			} else if strings.HasSuffix(dep, "-migration-job") {
				running = false
				status = "exited"
				finishedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			return json.Marshal([]map[string]any{{
				"Id": cid,
				"State": map[string]any{
					"Status": status, "Running": running, "ExitCode": 0,
					"StartedAt": startedByCID[cid], "FinishedAt": finishedAt,
				},
				"Config": map[string]any{
					"Labels": map[string]string{
						slice6V2RunLabelKey: runID,
						"io.github.shell-echo.sandbox-runtime.deployment": dep,
					},
				},
			}})
		default:
			return nil, fmt.Errorf("unexpected docker subcommand: %v", args)
		}
	}
	mockStdin := func(_ context.Context, _ []byte, _ ...string) ([]byte, error) { return []byte(""), nil }

	netName := func(n string) string { return "p6v2-" + runID[:8] + "-" + n }
	launcher, err := newSlice6V2DockerLauncher(
		profile, netName,
		withSlice6V2RunID(runID),
		withSlice6V2DockerExec(mockDocker),
		withSlice6V2DockerExecStdin(mockStdin),
		withSlice6V2ConfigProvider(renderer.ConfigFor),
		withSlice6V2PollTiming(5*time.Millisecond, 2*time.Second),
		withSlice6V2SkipHostMkdir(true),
	)
	if err != nil {
		t.Fatalf("newSlice6V2DockerLauncher: %v", err)
	}
	runner, err := newSlice6V2WaveRunner(profile, plan, layout, launcher, runID, netName)
	if err != nil {
		t.Fatalf("newSlice6V2WaveRunner: %v", err)
	}

	ctx := context.Background()
	windowStart := time.Now().UTC()
	if err := runner.StartAllWaves(ctx); err != nil {
		t.Fatalf("StartAllWaves: %v", err)
	}
	for _, subj := range slice6V2FormalRestartSubjects {
		if err := runner.RestartPrincipal(ctx, subj, 10*time.Second); err != nil {
			t.Fatalf("RestartPrincipal(%s): %v", subj, err)
		}
	}

	liveCapture := &slice6V2LiveCaptureBundle{
		RunID:             runID,
		ProfileDigest:     profile.ProfileDigest,
		ContainerInspects: make(map[string][]byte, len(profile.Principals)),
		NetworkInspects:   make(map[string][]byte, len(profile.Networks)),
		ExternalInspects:  make(map[string][]byte, len(profile.External)),
	}
	netIDs := make(map[string]string, len(profile.Networks))
	for _, n := range profile.Networks {
		nid := deterministicHex64("net:" + runID + ":" + n.Name)
		netIDs[n.Name] = nid
		liveCapture.NetworkInspects[n.Name] = []byte(fmt.Sprintf(`[{"Id":%q}]`, nid))
	}
	extIDs := make(map[string]string, len(profile.External))
	for _, ext := range profile.External {
		eid := deterministicHex64("ext:" + runID + ":" + ext.Name)
		extIDs[ext.Name] = eid
		liveCapture.ExternalInspects[ext.Name] = []byte(fmt.Sprintf(`[{"Id":%q}]`, eid))
	}

	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}
	windowFinish := time.Now().UTC()

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	cleanRepo := filepath.Join(t.TempDir(), "clean-repo")
	if out, err := exec.CommandContext(ctx, "git", "clone", "--quiet", "--local", repoRoot, cleanRepo).CombinedOutput(); err != nil {
		t.Fatalf("git clone clean repo: %v: %s", err, string(out))
	}

	sealRoot := filepath.Join(t.TempDir(), "live-sealed-v2")
	admitted, manifestPath, err := sealLiveSlice6V2FormalRun(ctx, slice6V2LiveSealParams{
		SealRoot:        sealRoot,
		RuntimeRepoRoot: cleanRepo,
		EvidenceRepo:    cleanRepo,
		Profile:         profile,
		RunID:           runID,
		WindowStart:     windowStart,
		WindowFinish:    windowFinish,
		Runner:          runner,
		LiveCapture:     liveCapture,
		NetworkIDs:      netIDs,
		ExternalIDs:     extIDs,
		FormalCleanup12: expandDockerCleanupCountsToFormal12(map[string]int{
			"containers": 0, "networks": 0, "volumes": 0, "sockets": 0, "credential_files": 0, "ephemeral_keys": 0,
		}),
		ExecDocker: mockDocker,
	})
	if err != nil {
		t.Fatalf("sealLiveSlice6V2FormalRun: %v", err)
	}
	t.Logf("sealLiveSlice6V2FormalRun passed end-to-end VerifyV2 admission: run=%s manifest=%s path=%s",
		admitted.RunID, admitted.ManifestDigest, manifestPath)
}

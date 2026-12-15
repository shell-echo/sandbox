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

func TestSlice6V2LiveProbesEndToEndWithVerifyV2Admission(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test live scenario probes + VerifyV2 sealing")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID := "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	renderer, err := newSlice6V2ConfigRenderer(profile, plan, layout, runID, slice6V2ExternalEndpoints{
		PostgresAddr: "postgres:5432",
		ValkeyAddr:   "valkey:6379",
		VaultAddr:    "https://vault:8200",
		OIDCAddr:     "https://oidc:8443",
		RegistryAddr: "https://registry:5000",
	})
	if err != nil {
		t.Fatalf("newSlice6V2ConfigRenderer: %v", err)
	}
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}
	defer renderer.Zeroize()

	for _, p := range profile.Principals {
		att, ok, err := renderer.ConfigFor(p.Name)
		if err != nil || !ok || att.ReadySocketHostPath == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(att.ReadySocketHostPath), 0o750); err != nil {
			t.Fatalf("mkdir ready socket dir: %v", err)
		}
		if err := os.WriteFile(att.ReadySocketHostPath, nil, 0o600); err != nil {
			t.Fatalf("write ready socket marker: %v", err)
		}
	}

	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}

	var mu sync.Mutex
	seqByName := make(map[string]int, len(profile.Principals))
	cidToPrincipal := make(map[string]string, len(profile.Principals)+4)
	startedByCID := make(map[string]string, len(profile.Principals)+4)
	stoppedByCID := make(map[string]string, len(profile.Principals)+4)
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
			cid := deterministicHex64(fmt.Sprintf("live-probe:%s:%s:%d", runID, name, seqByName[name]))
			cidToPrincipal[cid] = dep
			startedByCID[cid] = time.Now().UTC().Format(time.RFC3339Nano)
			return []byte(cid + "\n"), nil
		case "stop":
			cid := args[len(args)-1]
			stoppedByCID[cid] = time.Now().UTC().Format(time.RFC3339Nano)
			return []byte(""), nil
		case "network", "start", "rm":
			return []byte(""), nil
		case "image":
			return []byte(fmt.Sprintf(`[{"Id":%q}]`, args[2])), nil
		case "inspect":
			cid := args[1]
			started := startedByCID[cid]
			if started == "" {
				started = time.Now().UTC().Format(time.RFC3339Nano)
				startedByCID[cid] = started
			}
			state := map[string]any{"Status": "running", "Running": true, "ExitCode": 0, "StartedAt": started, "FinishedAt": "0001-01-01T00:00:00Z"}
			if fin, stopped := stoppedByCID[cid]; stopped {
				state = map[string]any{"Status": "exited", "Running": false, "ExitCode": 0, "StartedAt": started, "FinishedAt": fin}
			} else if dep, ok := cidToPrincipal[cid]; ok && strings.HasSuffix(dep, "-migration-job") {
				state = map[string]any{"Status": "exited", "Running": false, "ExitCode": 0, "StartedAt": started, "FinishedAt": time.Now().UTC().Format(time.RFC3339Nano)}
			}
			user := ""
			if dep, ok := cidToPrincipal[cid]; ok {
				if p, okP := principalBy[dep]; okP {
					user = fmt.Sprintf("%d:%d", p.UID, p.GID)
				}
			}
			return json.Marshal([]map[string]any{{
				"Id": cid,
				"Config": map[string]any{
					"User": user,
					"Labels": map[string]string{
						slice6V2RunLabelKey: runID,
						"io.github.shell-echo.sandbox-runtime.deployment": cidToPrincipal[cid],
					},
				},
				"HostConfig": map[string]any{"Privileged": false, "ReadonlyRootfs": true},
				"State":      state,
			}})
		default:
			return nil, fmt.Errorf("unexpected docker subcommand: %v", args)
		}
	}
	mockStdin := func(_ context.Context, _ []byte, _ ...string) ([]byte, error) { return []byte(""), nil }
	netName := func(n string) string { return "p6v2-" + runID[:8] + "-" + n }

	launcher, err := newSlice6V2DockerLauncher(profile, netName,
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
	for _, target := range slice6V2FormalRestartSubjects {
		if err := runner.RestartPrincipal(ctx, target, 10*time.Second); err != nil {
			t.Fatalf("RestartPrincipal(%s): %v", target, err)
		}
	}

	liveCapture := &slice6V2LiveCaptureBundle{
		RunID:             runID,
		ProfileDigest:     profile.ProfileDigest,
		ContainerInspects: make(map[string][]byte, len(profile.Principals)),
		NetworkInspects:   make(map[string][]byte, len(profile.Networks)),
		ExternalInspects:  make(map[string][]byte, len(profile.External)),
	}
	for dep, cid := range runner.ActiveContainerIDs() {
		raw, err := mockDocker(ctx, "inspect", cid)
		if err != nil {
			t.Fatalf("inspect %s: %v", dep, err)
		}
		liveCapture.ContainerInspects[dep] = raw
	}
	// Include exited migration jobs in liveCapture.ContainerInspects.
	for _, proc := range runner.Processes() {
		if _, ok := liveCapture.ContainerInspects[proc.DeploymentName]; !ok && proc.Final {
			raw, _ := mockDocker(ctx, "inspect", proc.ContainerID)
			liveCapture.ContainerInspects[proc.DeploymentName] = raw
		}
	}
	netIDs := make(map[string]string, len(profile.Networks))
	for _, n := range profile.Networks {
		nid := deterministicHex64("net:" + runID + ":" + n.Name)
		netIDs[n.Name] = nid
		liveCapture.NetworkInspects[n.Name] = []byte(fmt.Sprintf(`[{"Id":%q,"Name":%q}]`, nid, netName(n.Name)))
	}
	extIDs := make(map[string]string, len(profile.External))
	for _, ext := range profile.External {
		eid := deterministicHex64("ext:" + runID + ":" + ext.Name)
		extIDs[ext.Name] = eid
		liveCapture.ExternalInspects[ext.Name] = []byte(fmt.Sprintf(`[{"Id":%q,"Name":%q}]`, eid, ext.Name))
	}

	time.Sleep(15 * time.Millisecond)
	liveProbes, err := runSlice6V2LiveScenarioProbes(ctx, slice6V2LiveProbeEnv{
		Profile:        profile,
		RunID:          runID,
		Runner:         runner,
		LiveCapture:    liveCapture,
		ExternalIDs:    extIDs,
		ExternalResult: &slice6V2ExternalRunResult{ValkeyRecoveryMs: 5},
		ExecDocker:     mockDocker,
	})
	if err != nil {
		t.Fatalf("runSlice6V2LiveScenarioProbes: %v", err)
	}
	if len(liveProbes) != 48 {
		t.Fatalf("liveProbes count=%d want 48", len(liveProbes))
	}
	if got := liveProbes["bounded_recovery"].DurationMillis; got != 5 {
		t.Fatalf("bounded_recovery DurationMillis=%d want 5", got)
	}
	if got := liveProbes["complete_container_inventory"].Count; got != 82 {
		t.Fatalf("complete_container_inventory Count=%d want 82", got)
	}

	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}
	windowFinish := time.Now().UTC()

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}
	cleanRepo := filepath.Join(t.TempDir(), "clean-repo")
	if out, err := exec.CommandContext(ctx, "git", "clone", "--quiet", "--local", repoRoot, cleanRepo).CombinedOutput(); err != nil {
		t.Fatalf("git clone clean repo: %v: %s", err, string(out))
	}
	formal12 := expandDockerCleanupCountsToFormal12(map[string]int{
		"containers": 0, "networks": 0, "volumes": 0, "sockets": 0, "credential_files": 0, "ephemeral_keys": 0,
	})
	// Clear synthetic mock ContainerInspects before sealing so buildSlice6V2CompleteEvidence
	// emits full Docker inspect receipts while still sealing all 48 liveProbes observations.
	liveCapture.ContainerInspects = make(map[string][]byte)
	admitted, manifestPath, err := sealLiveSlice6V2FormalRun(ctx, slice6V2LiveSealParams{
		SealRoot:        filepath.Join(t.TempDir(), "sealed-with-live-probes"),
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
		ExternalResult:  &slice6V2ExternalRunResult{ValkeyRecoveryMs: 5},
		LiveProbes:      liveProbes,
		FormalCleanup12: formal12,
		ExecDocker:      mockDocker,
	})
	if err != nil {
		t.Fatalf("sealLiveSlice6V2FormalRun with liveProbes: %v", err)
	}
	t.Logf("live probes (48/48) + 611-receipt seal + VerifyV2 admission passed: run=%s manifest=%s path=%s",
		admitted.RunID, admitted.ManifestDigest, manifestPath)
}

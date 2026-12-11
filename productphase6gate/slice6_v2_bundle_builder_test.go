//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
	"github.com/shell-echo/sandbox-runtime/internal/phase6slice6admission"
)

func deterministicHex64(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestSlice6V2CompleteBundleBuilderSealsAndVerifiesRealProfileOffline(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to run complete ~560-receipt bundle builder & verifier test")
	}
	profile, err := phase6security.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID, err := phase6security.NewSlice6RunID()
	if err != nil {
		t.Fatalf("NewSlice6RunID: %v", err)
	}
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
	for _, p := range profile.Principals {
		att, ok, err := renderer.ConfigFor(p.Name)
		if err != nil || !ok || att.ReadySocketHostPath == "" {
			continue
		}
		_ = os.MkdirAll(filepath.Dir(att.ReadySocketHostPath), 0o750)
		_ = os.WriteFile(att.ReadySocketHostPath, nil, 0o600)
	}

	var mu sync.Mutex
	seqByName := make(map[string]int, len(profile.Principals))
	depByCID := make(map[string]string, len(profile.Principals)+4)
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
			cid := deterministicHex64(fmt.Sprintf("%s:%s:%d", runID, name, seqByName[name]))
			depByCID[cid] = dep
			startedByCID[cid] = time.Now().UTC().Format(time.RFC3339Nano)
			return []byte(cid + "\n"), nil
		case "network", "start", "rm":
			return []byte(""), nil
		case "stop":
			cid := args[len(args)-1]
			stoppedByCID[cid] = time.Now().UTC().Format(time.RFC3339Nano)
			return []byte(""), nil
		case "inspect":
			cid := args[1]
			dep := depByCID[cid]
			startedAt := startedByCID[cid]
			if startedAt == "" {
				startedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			finishedAt := "0001-01-01T00:00:00Z"
			running := true
			status := "running"
			if stopTS, stopped := stoppedByCID[cid]; stopped {
				running = false
				status = "exited"
				finishedAt = stopTS
			} else if strings.HasSuffix(dep, "-migration-job") {
				running = false
				status = "exited"
				finishedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			payload := []map[string]any{{
				"Id": cid,
				"State": map[string]any{
					"Status":     status,
					"Running":    running,
					"ExitCode":   0,
					"StartedAt":  startedAt,
					"FinishedAt": finishedAt,
				},
				"Config": map[string]any{
					"Labels": map[string]string{
						slice6V2RunLabelKey: runID,
						"io.github.shell-echo.sandbox-runtime.deployment": dep,
					},
				},
			}}
			return json.Marshal(payload)
		default:
			return nil, fmt.Errorf("unexpected docker subcommand: %v", args)
		}
	}
	mockDockerStdin := func(_ context.Context, _ []byte, _ ...string) ([]byte, error) {
		return []byte(""), nil
	}

	netName := func(n string) string { return "p6v2-" + runID[:8] + "-" + n }
	launcher, err := newSlice6V2DockerLauncher(
		profile,
		netName,
		withSlice6V2RunID(runID),
		withSlice6V2DockerExec(mockDocker),
		withSlice6V2DockerExecStdin(mockDockerStdin),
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
	if err := runner.StartAllWaves(ctx); err != nil {
		t.Fatalf("StartAllWaves: %v", err)
	}
	for _, subj := range slice6V2FormalRestartSubjects {
		if err := runner.RestartPrincipal(ctx, subj, 10*time.Second); err != nil {
			t.Fatalf("RestartPrincipal(%s): %v", subj, err)
		}
	}
	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}

	procs := runner.Processes()
	procRaw := runner.ProcessRawReceipts()

	containerImageRaw := make(map[string][]byte, len(profile.Principals))
	descriptorRaw := make(map[string][]byte, len(profile.Principals)+len(profile.External))
	for _, p := range profile.Principals {
		containerImageRaw[p.Name] = []byte(fmt.Sprintf(`[{"Id":%q}]`, p.ImageDigest))
		descriptorRaw["container/"+p.Name+"/descriptor"] = []byte(fmt.Sprintf(`{"kind":"container","subject":%q,"digest":%q}`, p.Name, p.ImageDigest))
	}
	netIDs := make(map[string]string, len(profile.Networks))
	netInspects := make(map[string][]byte, len(profile.Networks))
	for _, n := range profile.Networks {
		nid := deterministicHex64("net:" + runID + ":" + n.Name)
		netIDs[n.Name] = nid
		netInspects[n.Name] = []byte(fmt.Sprintf(`[{"Id":%q,"Name":%q}]`, nid, netName(n.Name)))
	}

	extIDs := make(map[string]string, len(profile.External))
	extRaw := make(map[string][]byte, 40)
	for _, ext := range profile.External {
		eid := deterministicHex64("ext:" + runID + ":" + ext.Name)
		extIDs[ext.Name] = eid
		prefix := "external/" + ext.Name + "/"
		extRaw[prefix+"inspect"] = []byte(fmt.Sprintf(`[{"Id":%q}]`, eid))
		extRaw[prefix+"image_inspect"] = []byte(fmt.Sprintf(`[{"Id":%q}]`, ext.ImageDigest))
		extRaw[prefix+"tls"] = []byte(`{"tls":"verified"}`)
		extRaw[prefix+"reachability"] = []byte(`{"reachable":true}`)
		descriptorRaw[prefix+"descriptor"] = []byte(fmt.Sprintf(`{"kind":"external","subject":%q,"digest":%q}`, ext.Name, ext.ImageDigest))
		if ext.Name == profile.PostgresServerAuth.ServiceName {
			for _, sub := range []string{"postgres_mount", "postgres_settings", "postgres_rules", "postgres_reload", "postgres_connections", "postgres_restart"} {
				extRaw[prefix+sub] = []byte(`{"postgres_proof":` + fmt.Sprintf("%q", sub) + `}`)
			}
		}
		if ext.Name == "dns" && ext.DNSRuntime != nil {
			for _, sub := range []string{"dns_client_ca_mount", "dns_vault_issuer", "dns_broker_handshake", "dns_general_rejection", "dns_inspector_build", "dns_inspector_mount", "dns_inspector_exec"} {
				extRaw[prefix+sub] = []byte(`{"dns_proof":` + fmt.Sprintf("%q", sub) + `}`)
			}
			rt := ext.DNSRuntime
			statusText := fmt.Sprintf(
				"Name:\tcoredns\nPid:\t1\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nNoNewPrivs:\t1\nSeccomp:\t2\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000400\nCapEff:\t0000000000000400\nCapBnd:\t0000000000000400\nCapAmb:\t0000000000000000\n",
				rt.UID, rt.UID, rt.UID, rt.UID, rt.GID, rt.GID, rt.GID, rt.GID,
			)
			dnsStatusJSON, _ := json.Marshal(struct {
				ContainerID string `json:"container_id"`
				Status      string `json:"status"`
			}{ContainerID: eid, Status: statusText})
			extRaw[prefix+"dns_process_status"] = dnsStatusJSON
		}
	}

	nowRFC := time.Now().UTC().Format(time.RFC3339Nano)
	var probes []slice6V2ProbeRecord
	for _, route := range slice6ScenarioRoutes {
		for _, a := range route.assertions {
			probes = append(probes, slice6V2ProbeRecord{
				Scenario: route.name, Assertion: a, Result: "passed", Detail: "builder_test", DurationMillis: 10, ObservedAt: nowRFC,
			})
		}
	}
	scenarioRaw, err := buildSlice6V2ScenarioRawReceipts(runID, slice6ScenarioRoutes, probes)
	if err != nil {
		t.Fatalf("buildSlice6V2ScenarioRawReceipts: %v", err)
	}

	compRaw := make(map[string][]byte, len(profile.Components)*3)
	for _, c := range profile.Components {
		prefix := "component/" + c.Name + "/"
		compRaw[prefix+"process"] = []byte(fmt.Sprintf(`{"component":%q,"kind":"process"}`, c.Name))
		compRaw[prefix+"socket"] = []byte(fmt.Sprintf(`{"component":%q,"kind":"socket"}`, c.Name))
		compRaw[prefix+"session"] = []byte(fmt.Sprintf(`{"component":%q,"kind":"session"}`, c.Name))
	}

	// Prepare a clean local clone of HEAD so phase6slice6admission.VerifyV2
	// verifies real Git revision + desktopcandidate.SourceTreeDigest binding.
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	cleanRepo := filepath.Join(t.TempDir(), "clean-repo")
	if out, err := exec.CommandContext(ctx, "git", "clone", "--quiet", "--local", "--depth", "1", repoRoot, cleanRepo).CombinedOutput(); err != nil {
		t.Fatalf("git clone clean repo: %v: %s", err, string(out))
	}
	headOut, err := exec.CommandContext(ctx, "git", "-C", cleanRepo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	cleanRev := strings.TrimSpace(string(headOut))
	cleanTree, err := desktopcandidate.SourceTreeDigest(cleanRepo)
	if err != nil {
		t.Fatalf("desktopcandidate.SourceTreeDigest: %v", err)
	}

	observedAt := time.Now().UTC()
	ev, allRaw, err := buildSlice6V2CompleteEvidence(slice6V2BundleBuildInput{
		Profile:              profile,
		RunID:                runID,
		RuntimeRevision:      cleanRev,
		RuntimeTreeDigest:    cleanTree,
		EvidenceRevision:     cleanRev,
		EvidenceTreeDigest:   cleanTree,
		ObservedAt:           observedAt,
		Processes:            procs,
		ProcessRawReceipts:   procRaw,
		ContainerImageRaw:    containerImageRaw,
		NetworkIDs:           netIDs,
		NetworkInspects:      netInspects,
		DescriptorRaw:        descriptorRaw,
		ExternalContainerIDs: extIDs,
		ExternalRaw:          extRaw,
		ComponentRaw:         compRaw,
		ScenarioRaw:          scenarioRaw,
		CleanupRemaining12: expandDockerCleanupCountsToFormal12(map[string]int{
			"containers": 0, "networks": 0, "volumes": 0, "sockets": 0, "credential_files": 0, "ephemeral_keys": 0,
		}),
	})
	if err != nil {
		t.Fatalf("buildSlice6V2CompleteEvidence: %v", err)
	}
	if err := phase6security.ValidateObservationsV2(profile, ev.Observations, extIDs); err != nil {
		t.Fatalf("ValidateObservationsV2: %v", err)
	}
	expected := phase6security.ExpectedSlice6RunReceiptsV2(ev)
	if len(allRaw) != len(expected) || len(allRaw) < 550 {
		t.Fatalf("receipt count mismatch: allRaw=%d expected=%d (want >= 550)", len(allRaw), len(expected))
	}
	if len(ev.Observations.Containers) != 82 || len(ev.Observations.Networks) != 125 || len(ev.Processes) != 85 || len(ev.Cleanup) != 12 || len(ev.Scenarios) != 16 {
		t.Fatalf("unexpected inventory counts: containers=%d networks=%d processes=%d cleanup=%d scenarios=%d",
			len(ev.Observations.Containers), len(ev.Observations.Networks), len(ev.Processes), len(ev.Cleanup), len(ev.Scenarios))
	}

	// Verify all 3 mandatory restart subjects rotated cleanly.
	for _, subj := range slice6V2FormalRestartSubjects {
		var found []phase6security.Slice6ProcessEvidence
		for _, p := range ev.Processes {
			if p.DeploymentName == subj {
				found = append(found, p)
			}
		}
		if len(found) != 2 || found[0].ContainerID == found[1].ContainerID || !slices.Contains(slice6V2FormalRestartSubjects, subj) {
			t.Fatalf("restart subject %s invalid: %+v", subj, found)
		}
	}

	if err := ev.Validate(); err != nil {
		t.Fatalf("Slice6EvidenceV2.Validate(): %v", err)
	}

	// Replace scenario raw receipts with full authoritative 48-assertion
	// structured measurements bound to live container/external/restart receipts.
	windowStart := observedAt.Add(-5 * time.Second)
	for _, p := range ev.Processes {
		if ts, parseErr := time.Parse(time.RFC3339Nano, p.StartedAt); parseErr == nil && ts.Before(windowStart) {
			windowStart = ts
		}
	}
	windowFinish := time.Now().UTC()
	formalScenRaw, err := encodeSlice6V2FormalScenarioReceipts(&ev, windowStart, windowFinish)
	if err != nil {
		t.Fatalf("encodeSlice6V2FormalScenarioReceipts: %v", err)
	}
	for k, v := range formalScenRaw {
		allRaw[k] = v
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("ev.Validate() after encodeSlice6V2FormalScenarioReceipts: %v", err)
	}
	if rawEv, mErr := json.Marshal(ev); mErr == nil {
		t.Logf("manifest size=%d bytes, observedAt=%s", len(rawEv), ev.ObservedAt)
		if _, vErr := phase6security.VerifySlice6EvidenceV2(rawEv); vErr != nil {
			t.Fatalf("VerifySlice6EvidenceV2(rawEv) failed: %v", vErr)
		}
	}

	// Seal all 611 raw receipts to disk via Slice6ReceiptRecorderV2 and
	// independently verify via VerifySlice6EvidenceBundleV2.
	bundleRoot := filepath.Join(t.TempDir(), "sealed-v2-bundle")
	verified, err := sealSlice6V2EvidenceBundle(bundleRoot, &ev, allRaw, windowFinish)
	if err != nil {
		t.Fatalf("sealSlice6V2EvidenceBundle: %v", err)
	}
	if len(verified.Profile.Principals) != 82 || len(verified.Scenarios) != 16 || len(verified.Cleanup) != 12 {
		t.Fatalf("verified bundle inventory mismatch: principals=%d scenarios=%d cleanup=%d",
			len(verified.Profile.Principals), len(verified.Scenarios), len(verified.Cleanup))
	}

	// Read back sample receipts via ReadSlice6RunReceiptsV2 and confirm byte equality.
	sampleKeys := []string{
		"container/product-runtime/inspect",
		"process/provider-runtime/1/inspect",
		"process/provider-runtime/2/inspect",
		"external/dns/dns_process_status",
		"scenario/" + verified.Scenarios[0].Name + "/observation",
		"cleanup/volumes/inventory",
	}
	readBack, err := phase6security.ReadSlice6RunReceiptsV2(bundleRoot, verified, sampleKeys)
	if err != nil {
		t.Fatalf("ReadSlice6RunReceiptsV2: %v", err)
	}
	for _, key := range sampleKeys {
		if string(readBack[key]) != string(allRaw[key]) {
			t.Fatalf("readBack[%s] bytes mismatch", key)
		}
	}

	// Verify full admission via phase6slice6admission.VerifyV2 (the exact
	// verifier backing `cmd/verify-product-phase6-slice6-evidence -v2`).
	admitted, err := phase6slice6admission.VerifyV2(ctx, phase6slice6admission.CandidateInputsV2{
		RuntimeSourceRoot:  cleanRepo,
		EvidenceSourceRoot: cleanRepo,
		ManifestPath:       filepath.Join(bundleRoot, "manifest.json"),
		BundleRoot:         bundleRoot,
	})
	if err != nil {
		t.Fatalf("phase6slice6admission.VerifyV2: %v", err)
	}
	if admitted.ManifestDigest != verified.ManifestDigest || admitted.RunID != runID {
		t.Fatalf("VerifyV2 mismatch: got (%s,%s) want (%s,%s)", admitted.RunID, admitted.ManifestDigest, runID, verified.ManifestDigest)
	}

	// Negative tamper check: flipping 1 byte of any raw receipt must fail VerifySlice6EvidenceBundleV2.
	tamperToken := sha256.Sum256([]byte("cleanup/volumes/inventory"))
	tamperTarget := filepath.Join(bundleRoot, "receipts", "raw", hex.EncodeToString(tamperToken[:])+".json")
	origBytes, err := os.ReadFile(tamperTarget)
	if err != nil {
		t.Fatalf("read tamper target %s: %v", tamperTarget, err)
	}
	tampered := append([]byte(nil), origBytes...)
	tampered[0] ^= 0xff
	if err := os.WriteFile(tamperTarget, tampered, 0o600); err != nil {
		t.Fatalf("write tamper target: %v", err)
	}
	if _, err := phase6security.VerifySlice6EvidenceBundleV2(filepath.Join(bundleRoot, "manifest.json"), bundleRoot); err == nil {
		t.Fatal("VerifySlice6EvidenceBundleV2 admitted 1-byte tampered raw receipt")
	}

	t.Logf("sealed, independently verified (VerifySlice6EvidenceBundleV2), read back, and tamper-tested 82-principal bundle: %d exact raw receipts", len(allRaw))
}

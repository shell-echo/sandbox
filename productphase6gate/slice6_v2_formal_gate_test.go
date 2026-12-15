//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const slice6V2FormalGateEnvFlag = "SANDBOX_RUNTIME_PHASE6_SLICE6_FORMAL_V2"

var slice6V2MandatoryRestartPrincipals = slice6V2FormalRestartSubjects

// TestSlice6V2FormalOrchestratorEndToEndSealingDryRun exercises the complete
// 82-principal formal Slice 6 V2 pipeline offline against the real frozen
// ProfileV2: 6-wave DAG -> 225-binding mount layout -> 82 private 0600 configs
// -> Docker launcher -> 6-wave startup -> 3 mandatory restarts (85 process
// records / 170 raw receipts) -> 16-scenario / 48-assertion raw receipts ->
// reverse-wave shutdown -> 6-class zero-leak cleanup receipts -> exact
// ExpectedSlice6RunReceiptsV2 completeness verification.
func TestSlice6V2FormalOrchestratorEndToEndSealingDryRun(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to run the offline end-to-end 82-principal formal orchestrator dry run")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID, err := newSlice6V2RunID()
	if err != nil {
		t.Fatalf("newSlice6V2RunID: %v", err)
	}
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	if err := prepareSlice6V2HostMountDirectories(profile, layout); err != nil {
		t.Fatalf("prepareSlice6V2HostMountDirectories: %v", err)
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

	// Pre-populate pairwise socket markers under volumes/ so WaitReady socket
	// polling succeeds deterministically in the offline dry run.
	for _, p := range profile.Principals {
		att, ok, err := renderer.ConfigFor(p.Name)
		if err != nil || !ok || att.ReadySocketHostPath == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(att.ReadySocketHostPath), 0o750); err != nil {
			t.Fatalf("mkdir ready socket dir for %s: %v", p.Name, err)
		}
		if err := os.WriteFile(att.ReadySocketHostPath, nil, 0o600); err != nil {
			t.Fatalf("write ready socket marker for %s: %v", p.Name, err)
		}
	}

	var mu sync.Mutex
	seqByName := make(map[string]int, len(profile.Principals))
	mockDocker := func(_ context.Context, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		switch args[0] {
		case "create":
			var name string
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--name" {
					name = args[i+1]
				}
			}
			seqByName[name]++
			return []byte(fmt.Sprintf("cid-%s-%d\n", name, seqByName[name])), nil
		case "network", "start", "stop", "rm":
			return []byte(""), nil
		case "inspect":
			cid := args[1]
			state := slice6V2DockerState{Status: "running", Running: true, ExitCode: 0}
			if strings.Contains(cid, "-migration-job-") {
				state = slice6V2DockerState{Status: "exited", Running: false, ExitCode: 0}
			}
			return json.Marshal([]map[string]any{{"Id": cid, "State": state}})
		default:
			return nil, fmt.Errorf("unexpected docker subcommand: %v", args)
		}
	}

	netName := func(n string) string { return "p6v2-" + runID[:8] + "-" + n }
	mockDockerStdin := func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if len(args) != 3 || args[0] != "start" || args[1] != "-i" {
			return nil, fmt.Errorf("unexpected stdin docker args: %v", args)
		}
		return []byte(""), nil
	}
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
	for _, target := range slice6V2MandatoryRestartPrincipals {
		if err := runner.RestartPrincipal(ctx, target, 10*time.Second); err != nil {
			t.Fatalf("RestartPrincipal(%s): %v", target, err)
		}
	}

	// Synthesize all 16 scenario probe records (48 assertions) matching the
	// frozen routes, then drain in reverse wave order.
	nowRFC := time.Now().UTC().Format(time.RFC3339Nano)
	var probes []slice6V2ProbeRecord
	for _, route := range slice6ScenarioRoutes {
		for _, assertion := range route.assertions {
			probes = append(probes, slice6V2ProbeRecord{
				Scenario:       route.name,
				Assertion:      assertion,
				Result:         "passed",
				Detail:         "formal_orchestrator_dry_run",
				DurationMillis: 12,
				ObservedAt:     nowRFC,
			})
		}
	}
	scenarioRaw, err := buildSlice6V2ScenarioRawReceipts(runID, slice6ScenarioRoutes, probes)
	if err != nil {
		t.Fatalf("buildSlice6V2ScenarioRawReceipts: %v", err)
	}

	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}
	if runner.ActiveCount() != 0 {
		t.Fatalf("ActiveCount()=%d after ShutdownReverse, want 0", runner.ActiveCount())
	}

	cleanupRemaining := expandDockerCleanupCountsToFormal12(map[string]int{
		"containers": 0, "networks": 0, "volumes": 0,
		"sockets": 0, "credential_files": 0, "ephemeral_keys": 0,
	})
	cleanups, cleanupRaw, err := buildSlice6V2FormalCleanupReceipts(runID, cleanupRemaining)
	if err != nil {
		t.Fatalf("buildSlice6V2FormalCleanupReceipts: %v", err)
	}

	procs := runner.Processes()
	procRaw := runner.ProcessRawReceipts()
	if err := verifySlice6V2FormalProcessLedger(profile, procs, procRaw); err != nil {
		t.Fatalf("verifySlice6V2FormalProcessLedger: %v", err)
	}

	// Build a Slice6EvidenceV2 projection covering processes, scenarios, and
	// 12-class formal cleanup, and verify 100% receipt completeness via
	// checkSlice6V2ReceiptCompleteness.
	allRaw := make(map[string][]byte, len(procRaw)+len(scenarioRaw)+len(cleanupRaw))
	for k, v := range procRaw {
		allRaw[k] = v
	}
	for k, v := range cleanupRaw {
		allRaw[k] = v
	}
	scenarios := make([]securityprofile.Slice6ScenarioEvidence, 0, len(slice6ScenarioRoutes))
	for _, route := range slice6ScenarioRoutes {
		key := "scenario/" + route.name + "/observation"
		raw := scenarioRaw[key]
		allRaw[key] = raw
		scenarios = append(scenarios, securityprofile.Slice6ScenarioEvidence{
			Name:           route.name,
			Outcome:        "passed",
			EvidenceDigest: securityprofile.Slice6ReceiptDigest(raw),
		})
	}

	ev := securityprofile.Slice6EvidenceV2{
		ID:        securityprofile.Slice6EvidenceID,
		Version:   securityprofile.Slice6EvidenceVersionV2,
		RunID:     runID,
		Processes: procs,
		Scenarios: scenarios,
		Cleanup:   cleanups,
	}
	if err := checkSlice6V2ReceiptCompleteness(ev, allRaw); err != nil {
		t.Fatalf("checkSlice6V2ReceiptCompleteness: %v", err)
	}
	t.Logf("offline formal orchestrator dry run passed: 82 principals (85 process records / 170 receipts, exact 3 formal restarts) + 16 scenarios + 12 formal cleanup classes = %d verified raw receipts",
		len(allRaw))
}

// TestSlice6V2Formal82PrincipalSingleRunGate is the live 32 GiB Linux ARM64
// formal single-run gate entry point. It launches all 125 isolated networks,
// 5 external services, and all 82 ProfileV2 production containers across 6
// barrier-synchronized waves, performs the 3 mandatory restarts, runs all 16
// live scenario probes, drains in reverse wave order, verifies zero leaks
// across all 6 cleanup classes, and writes the raw capture bundle for
// independent verification via `verify-product-phase6-slice6-evidence -v2`.
func TestSlice6V2Formal82PrincipalSingleRunGate(t *testing.T) {
	if os.Getenv(slice6V2FormalGateEnvFlag) != "1" {
		t.Skip("set " + slice6V2FormalGateEnvFlag + "=1 on a 32 GiB Linux ARM64 host to execute the formal 82-principal Slice 6 V2 gate")
	}
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Fatalf("required env %s is empty", slice6V2ProfilePathEnv)
	}
	evidenceRoot := os.Getenv(slice6V2EvidenceRootEnv)
	if evidenceRoot == "" {
		t.Fatalf("required env %s is empty", slice6V2EvidenceRootEnv)
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2(%s): %v", profilePath, err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID, err := newSlice6V2RunID()
	if err != nil {
		t.Fatalf("newSlice6V2RunID: %v", err)
	}

	workRoot := filepath.Join(evidenceRoot, "work-"+runID[:12])
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		t.Fatalf("mkdir workRoot: %v", err)
	}
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	if err := prepareSlice6V2HostMountDirectories(profile, layout); err != nil {
		t.Fatalf("prepareSlice6V2HostMountDirectories: %v", err)
	}

	env := &slice6V2TopologyEnv{
		runID:        runID,
		label:        slice6V2RunLabelKey + "=" + runID,
		profile:      profile,
		evidenceRoot: evidenceRoot,
		workRoot:     workRoot,
		containerIDs: make(map[string]string, len(profile.Principals)),
		externalIDs:  make(map[string]string, len(profile.External)),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanCancel()
		_, _ = env.cleanupAll(cleanCtx)
	}()

	resolvedImages, err := preflightSlice6V2LocalDockerImages(ctx, profile, env.docker)
	if err != nil {
		t.Fatalf("preflightSlice6V2LocalDockerImages: %v", err)
	}
	fdVault, err := newSlice6V2FDMaterialVault(profile, plan)
	if err != nil {
		t.Fatalf("newSlice6V2FDMaterialVault: %v", err)
	}
	runPKI, err := rebindSlice6V2ProfileCrypto(&profile, fdVault, "s6-"+runID[:12])
	if err != nil {
		fdVault.Zeroize()
		t.Fatalf("rebindSlice6V2ProfileCrypto: %v", err)
	}
	env.profile = profile
	env.runPKI = runPKI
	if err := materializeSlice6V2TrustAnchors(profile, layout, runPKI); err != nil {
		fdVault.Zeroize()
		t.Fatalf("materializeSlice6V2TrustAnchors: %v", err)
	}
	if err := env.createAllProfileNetworks(ctx); err != nil {
		fdVault.Zeroize()
		t.Fatalf("createAllProfileNetworks: %v", err)
	}
	extRes, err := env.startAllFiveExternals(ctx)
	if err != nil {
		fdVault.Zeroize()
		t.Fatalf("startAllFiveExternals: %v", err)
	}
	if extRes.VaultBootstrap != nil && extRes.VaultBootstrap.BrokerIssuerID != "" {
		for i := range profile.External {
			if profile.External[i].Name == "dns" && profile.External[i].DNSClientCA != nil {
				profile.External[i].DNSClientCA.IssuerID = extRes.VaultBootstrap.BrokerIssuerID
				profile.External[i].DNSClientCA.IssuerDigest = extRes.VaultBootstrap.BrokerIssuerDigest
				profile.External[i].DNSClientCA.BundleDigest = sha256HexPrefixed([]byte(extRes.VaultBootstrap.BrokerRootCertPEM))
				profile.External[i].IdentityDigest = profile.External[i].Digest()
				for j := range profile.TrustEdges {
					if profile.TrustEdges[j].To == "dns" {
						profile.TrustEdges[j].ExternalIdentityDigest = profile.External[i].IdentityDigest
					}
				}
			}
		}
		profile.ProfileDigest = ""
		profile.ProfileDigest = profile.Digest()
		if err := profile.Validate(); err != nil {
			fdVault.Zeroize()
			t.Fatalf("validate ProfileV2 after Vault issuer bind: %v", err)
		}
		env.profile = profile
	}
	clamavRulesDir := os.Getenv("SANDBOX_RUNTIME_PHASE6_SLICE6_CLAMAV_RULES_DIR")
	if clamavRulesDir == "" {
		if _, statErr := os.Stat("/root/slice6-v2-evidence/clamav-rules"); statErr == nil {
			clamavRulesDir = "/root/slice6-v2-evidence/clamav-rules"
		}
	}
	if clamavRulesDir == "" {
		for _, p := range profile.Principals {
			if p.Name == profile.ArtifactScanner.Deployment {
				imgRef := resolvedImages[p.ImageDigest]
				if imgRef == "" {
					imgRef = p.ImageDigest
				}
				extractedDir := filepath.Join(workRoot, "clamav-rules-src")
				if mkErr := os.MkdirAll(extractedDir, 0o755); mkErr == nil {
					if cidBytes, cErr := env.docker(ctx, "create", "--entrypoint", "/bin/true", imgRef); cErr == nil {
						cid := strings.TrimSpace(string(cidBytes))
						_, cpErr := env.docker(ctx, "cp", cid+":/var/lib/clamav/.", extractedDir)
						_, _ = env.docker(ctx, "rm", "-f", cid)
						if cpErr == nil {
							clamavRulesDir = extractedDir
						}
					}
				}
				break
			}
		}
	}
	if clamavRulesDir != "" {
		if err := prepareSlice6V2ScannerRules(&profile, layout, fdVault, clamavRulesDir); err != nil {
			fdVault.Zeroize()
			t.Fatalf("prepareSlice6V2ScannerRules: %v", err)
		}
		env.profile = profile
	}
	if err := initializeSlice6V2EgressAuthorityLedgers(profile, layout, fdVault); err != nil {
		fdVault.Zeroize()
		t.Fatalf("initializeSlice6V2EgressAuthorityLedgers: %v", err)
	}
	if err := initializeSlice6V2CodingReceiptLedger(ctx, profile, layout); err != nil {
		fdVault.Zeroize()
		t.Fatalf("initializeSlice6V2CodingReceiptLedger: %v", err)
	}
	if err := prepareSlice6V2GuestStorage(profile, layout, runID); err != nil {
		fdVault.Zeroize()
		t.Fatalf("prepareSlice6V2GuestStorage: %v", err)
	}
	desktopBrokerDir, closeDesktopBroker, err := prepareSlice6V2DesktopBrokerSocket(profile, workRoot, runID)
	if err != nil {
		fdVault.Zeroize()
		t.Fatalf("prepareSlice6V2DesktopBrokerSocket: %v", err)
	}
	defer closeDesktopBroker()

	repoRoot, _ := filepath.Abs("..")
	desktopCandDir, desktopCandImg, err := prepareSlice6V2DesktopCandidate(profile, repoRoot, workRoot)
	if err != nil {
		fdVault.Zeroize()
		t.Fatalf("prepareSlice6V2DesktopCandidate: %v", err)
	}

	var guestShellDigest string
	for _, p := range profile.Principals {
		if p.Name == "guest-runtime" {
			imgRef := resolvedImages[p.ImageDigest]
			if imgRef == "" {
				imgRef = p.ImageDigest
			}
			if out, shErr := env.docker(ctx, "run", "--rm", "--entrypoint", "/bin/sh", imgRef, "-c", "sha256sum /bin/busybox"); shErr == nil {
				fields := strings.Fields(string(out))
				if len(fields) > 0 && len(fields[0]) == 64 {
					guestShellDigest = "sha256:" + fields[0]
				}
			}
			break
		}
	}

	renderer, err := newSlice6V2ConfigRenderer(profile, plan, layout, runID, slice6V2ExternalEndpoints{
		PostgresAddr: "postgres:5432",
		ValkeyAddr:   "valkey:6379",
		VaultAddr:    "https://vault.sandbox-runtime.test:8200",
		OIDCAddr:     "https://oidc:8443",
		RegistryAddr: "https://registry:5000",
	})
	if err != nil {
		fdVault.Zeroize()
		t.Fatalf("newSlice6V2ConfigRenderer: %v", err)
	}
	renderer.fdVault = fdVault
	renderer.guestShellDigest = guestShellDigest
	renderer.desktopCandidateImageDigest = desktopCandImg
	if extRes.VaultBootstrap != nil {
		renderer.generalIssuerID = extRes.VaultBootstrap.PKIIssuerID
		renderer.generalIssuerDg = extRes.VaultBootstrap.PKIIssuerDigest
	}
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}
	defer renderer.Zeroize()

	launcher, err := newSlice6V2DockerLauncher(
		profile,
		env.dockerNetName,
		withSlice6V2RunID(runID),
		withSlice6V2ImageRefs(resolvedImages),
		withSlice6V2ConfigProvider(renderer.ConfigFor),
		withSlice6V2PollTiming(250*time.Millisecond, 60*time.Second),
	)
	if err != nil {
		t.Fatalf("newSlice6V2DockerLauncher: %v", err)
	}
	launcher.desktopBrokerHostDir = desktopBrokerDir
	launcher.desktopCandidateHostDir = desktopCandDir
	launcher.repoRootHostDir = repoRoot
	runner, err := newSlice6V2WaveRunner(profile, plan, layout, launcher, runID, env.dockerNetName)
	if err != nil {
		t.Fatalf("newSlice6V2WaveRunner: %v", err)
	}
	runner.onWaveDone = func(waveCtx context.Context, wave int) error {
		if wave == 5 {
			if err := env.grantPostMigrationRuntimePrivileges(waveCtx, extRes.PostgresID); err != nil {
				return err
			}
			if extRes.VaultBootstrap != nil && len(extRes.VaultBootstrap.GuestPublicKey) == 32 {
				return env.seedAuthorizedGuestBinding(waveCtx, extRes.PostgresID, extRes.VaultBootstrap.GuestPublicKey)
			}
		}
		return nil
	}

	windowStart := time.Now().UTC()
	if err := runner.StartAllWaves(ctx); err != nil {
		t.Fatalf("StartAllWaves: %v", err)
	}
	for _, target := range slice6V2MandatoryRestartPrincipals {
		if err := runner.RestartPrincipal(ctx, target, 10*time.Second); err != nil {
			t.Fatalf("RestartPrincipal(%s): %v", target, err)
		}
	}
	for k, v := range runner.ActiveContainerIDs() {
		env.containerIDs[k] = v
	}

	liveCapture, err := captureLiveSlice6V2Inspects(ctx, env)
	if err != nil {
		t.Fatalf("captureLiveSlice6V2Inspects: %v", err)
	}
	liveProbes, err := runSlice6V2LiveScenarioProbes(ctx, slice6V2LiveProbeEnv{
		Profile:        profile,
		RunID:          runID,
		Runner:         runner,
		LiveCapture:    liveCapture,
		ExternalIDs:    env.externalIDs,
		ExternalResult: extRes,
		ExecDocker:     env.docker,
	})
	if err != nil {
		t.Fatalf("runSlice6V2LiveScenarioProbes: %v", err)
	}

	if err := runner.ShutdownReverse(ctx, 10*time.Second); err != nil {
		t.Fatalf("ShutdownReverse: %v", err)
	}
	windowFinish := time.Now().UTC()
	remaining, err := env.cleanupAll(ctx)
	if err != nil {
		t.Fatalf("cleanupAll: %v", err)
	}
	formal12 := expandDockerCleanupCountsToFormal12(remaining)
	if _, _, err := buildSlice6V2FormalCleanupReceipts(runID, formal12); err != nil {
		t.Fatalf("buildSlice6V2FormalCleanupReceipts: %v", err)
	}
	procs := runner.Processes()
	if err := verifySlice6V2FormalProcessLedger(profile, procs, runner.ProcessRawReceipts()); err != nil {
		t.Fatalf("verifySlice6V2FormalProcessLedger: %v", err)
	}
	if sealDir := os.Getenv(slice6V2SealBundleDirEnv); sealDir != "" {
		repoRoot, absErr := filepath.Abs("..")
		if absErr != nil {
			t.Fatalf("resolve repo root: %v", absErr)
		}
		bundleDir := filepath.Join(sealDir, "bundle-"+runID[:12])
		admitted, manifestPath, sealErr := sealLiveSlice6V2FormalRun(ctx, slice6V2LiveSealParams{
			SealRoot:        bundleDir,
			RuntimeRepoRoot: repoRoot,
			EvidenceRepo:    repoRoot,
			Profile:         profile,
			RunID:           runID,
			WindowStart:     windowStart,
			WindowFinish:    windowFinish,
			Runner:          runner,
			LiveCapture:     liveCapture,
			NetworkIDs:      env.networkIDs,
			ExternalIDs:     env.externalIDs,
			ExternalResult:  extRes,
			LiveProbes:      liveProbes,
			FormalCleanup12: formal12,
			ExecDocker:      env.docker,
		})
		if sealErr != nil {
			t.Fatalf("sealLiveSlice6V2FormalRun: %v", sealErr)
		}
		t.Logf("sealed and VerifyV2-admitted live bundle: run_id=%s manifest=%s path=%s",
			admitted.RunID, admitted.ManifestDigest, manifestPath)
	}
	t.Logf("formal 82-principal live single-run gate completed cleanly: run_id=%s processes=%d containers=%d networks=%d externals=%d",
		runID, len(procs), len(liveCapture.ContainerInspects), len(liveCapture.NetworkInspects), len(liveCapture.ExternalInspects))
}

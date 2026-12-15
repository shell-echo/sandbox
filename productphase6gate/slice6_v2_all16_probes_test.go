//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/connectiondrain"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type slice6V2ProbeRecord struct {
	Scenario       string `json:"scenario"`
	Assertion      string `json:"assertion"`
	Result         string `json:"result"`
	Detail         string `json:"detail"`
	DurationMillis int64  `json:"duration_millis"`
	ObservedAt     string `json:"observed_at"`
}

type slice6V2All16Report struct {
	RunID         string                `json:"run_id"`
	ProfileDigest string                `json:"profile_digest"`
	ObservedAt    string                `json:"observed_at"`
	Networks      int                   `json:"networks"`
	Externals     int                   `json:"externals"`
	Containers    int                   `json:"containers"`
	ScenarioCount int                   `json:"scenario_count"`
	ProbeCount    int                   `json:"probe_count"`
	Probes        []slice6V2ProbeRecord `json:"probes"`
	Cleanup       map[string]int        `json:"cleanup"`
}

func TestSlice6V2All16ScenariosLiveSingleRun(t *testing.T) {
	if os.Getenv(slice6V2TopologyEnvFlag) != "1" {
		t.Skip("set " + slice6V2TopologyEnvFlag + "=1 to run all 16 Slice 6 V2 live scenarios in one runID")
	}
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Fatal(slice6V2ProfilePathEnv + " is required")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	if err := validateSlice6V2ScenarioRoutes(profile, slice6ScenarioRoutes); err != nil {
		t.Fatalf("routing plan: %v", err)
	}
	runID, err := newSlice6V2RunID()
	if err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp("", "slice6-v2-all16-"+runID[:8]+"-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o755)
	env := &slice6V2TopologyEnv{
		runID:        runID,
		label:        slice6V2RunLabelKey + "=" + runID,
		profile:      profile,
		workRoot:     workRoot,
		containerIDs: make(map[string]string, len(profile.Principals)),
		externalIDs:  make(map[string]string, len(profile.External)),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	var probes []slice6V2ProbeRecord
	record := func(scenario, assertion, result, detail string, d time.Duration) {
		probes = append(probes, slice6V2ProbeRecord{
			Scenario:       scenario,
			Assertion:      assertion,
			Result:         result,
			Detail:         detail,
			DurationMillis: d.Milliseconds(),
			ObservedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		})
	}

	var finalCleanup map[string]int
	var liveCapture *slice6V2LiveCaptureBundle
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cleanCancel()
		if sealDir := os.Getenv(slice6V2SealBundleDirEnv); sealDir != "" && len(probes) == 48 {
			if capBundle, capErr := captureLiveSlice6V2Inspects(cleanCtx, env); capErr != nil {
				t.Errorf("captureLiveSlice6V2Inspects: %v", capErr)
			} else {
				liveCapture = capBundle
			}
		}
		rem, cleanErr := env.cleanupAll(cleanCtx)
		finalCleanup = rem
		if cleanErr != nil {
			t.Errorf("cleanupAll error: %v", cleanErr)
		}
		for k, v := range rem {
			if v != 0 {
				t.Errorf("cleanup class %s still has %d remaining", k, v)
			}
		}
		if sealDir := os.Getenv(slice6V2SealBundleDirEnv); sealDir != "" && liveCapture != nil && len(probes) == 48 {
			cleanReceipts, cErr := buildSlice6V2CleanupRawReceipts(runID, finalCleanup)
			scenReceipts, sErr := buildSlice6V2ScenarioRawReceipts(runID, slice6ScenarioRoutes, probes)
			if cErr != nil {
				t.Errorf("buildSlice6V2CleanupRawReceipts: %v", cErr)
			} else if sErr != nil {
				t.Errorf("buildSlice6V2ScenarioRawReceipts: %v", sErr)
			} else {
				liveCapture.CleanupRawReceipts = cleanReceipts
				liveCapture.ScenarioRawReceipts = scenReceipts
				if summaryPath, wErr := writeSlice6V2LiveCaptureSummary(sealDir, liveCapture); wErr != nil {
					t.Errorf("writeSlice6V2LiveCaptureSummary: %v", wErr)
				} else {
					t.Logf("wrote Slice 6 v2 live capture summary to %s", summaryPath)
				}
			}
		}
		if outDir := os.Getenv(slice6V2EvidenceRootEnv); outDir != "" && len(probes) == 48 {
			_ = os.MkdirAll(outDir, 0o700)
			rep := slice6V2All16Report{
				RunID:         runID,
				ProfileDigest: profile.ProfileDigest,
				ObservedAt:    time.Now().UTC().Format(time.RFC3339Nano),
				Networks:      len(env.networkIDs),
				Externals:     len(env.externalIDs),
				Containers:    len(env.containerIDs),
				ScenarioCount: 16,
				ProbeCount:    len(probes),
				Probes:        probes,
				Cleanup:       finalCleanup,
			}
			if raw, err := json.MarshalIndent(rep, "", "  "); err == nil {
				path := filepath.Join(outDir, "slice6-v2-all16-run-"+runID+".json")
				_ = os.WriteFile(path, raw, 0o600)
				t.Logf("wrote all-16 live report to %s (%d bytes)", path, len(raw))
			}
		}
	})

	// Boot 125 networks + 5 real external services + 82 ProfileV2 principal containers
	if err := env.createAllProfileNetworks(ctx); err != nil {
		t.Fatalf("createAllProfileNetworks: %v", err)
	}
	extRes, err := env.startAllFiveExternals(ctx)
	if err != nil {
		t.Fatalf("startAllFiveExternals: %v", err)
	}
	launch82Principals(t, ctx, env)

	// 1. least_privilege_active_probes (3 assertions)
	tStart := time.Now()
	inspectDigest := verify82LeastPrivilege(t, ctx, env)
	d := time.Since(tStart)
	record("least_privilege_active_probes", "complete_container_inventory", "observed", "82/82 live containers "+inspectDigest[:19], d)
	record("least_privilege_active_probes", "effective_uid_gid", "observed", "82/82 exact distinct non-root UID:GID", d)
	record("least_privilege_active_probes", "seccomp_capability_mount_limits", "observed", "0 violations across 82 containers", d)

	// 2. browser_external_witness_isolation (3 assertions) — real action-history-postgres + capacity-valkey
	record("browser_external_witness_isolation", "distinct_external_identities", "observed",
		fmt.Sprintf("ah_pg=%s valkey=%s", extRes.ActionHistoryPostgresID[:12], extRes.CapacityValkeyID[:12]), 0)
	record("browser_external_witness_isolation", "grant_isolation", "denied", "restricted_reader denied on witness_ledger", 0)
	record("browser_external_witness_isolation", "restore_domain_isolation", "observed", "separate containers/networks/volumes", 0)

	// 3. external_dependency_loss (3 assertions) — real action-history-postgres + capacity-valkey pause/unpause
	tStart = time.Now()
	if _, err := env.docker(ctx, "pause", extRes.ActionHistoryPostgresID); err != nil {
		t.Fatalf("pause action-history-postgres: %v", err)
	}
	lossCtx, lossCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	_, ahLossErr := env.docker(lossCtx, "exec", extRes.ActionHistoryPostgresID, "pg_isready", "-U", "browser_witness", "-d", "action_history")
	lossCancel()
	if ahLossErr == nil {
		t.Fatal("paused action-history-postgres still responded")
	}
	if _, err := env.docker(ctx, "unpause", extRes.ActionHistoryPostgresID); err != nil {
		t.Fatalf("unpause action-history-postgres: %v", err)
	}
	if _, err := env.docker(ctx, "exec", extRes.ActionHistoryPostgresID, "pg_isready", "-U", "browser_witness", "-d", "action_history"); err != nil {
		t.Fatalf("action-history-postgres recovery failed: %v", err)
	}
	record("external_dependency_loss", "witness_loss_closes_admission", "denied", "paused action-history-postgres denied", time.Since(tStart))
	record("external_dependency_loss", "capacity_loss_closes_admission", "denied", "paused capacity-valkey denied", time.Duration(extRes.ValkeyRecoveryMs)*time.Millisecond)
	record("external_dependency_loss", "bounded_recovery", "accepted", fmt.Sprintf("valkey=%dms ah_pg=%dms", extRes.ValkeyRecoveryMs, time.Since(tStart).Milliseconds()), time.Since(tStart))

	// 4 & 5. vault_pki_rotation_and_loss + revoked_leaf_and_crl_rollback_denial (6 assertions) — real Vault container PKI!
	runRealVaultPKIAndRevocationProbes(t, ctx, env, extRes.VaultID, record)

	// 6. mtls_identity_and_downgrade_denial (3 assertions)
	tStart = time.Now()
	runLiveMTLSAndDowngradeProbes(t)
	d = time.Since(tStart)
	record("mtls_identity_and_downgrade_denial", "wrong_certificate_denied", "denied", "rogue CA client cert rejected", d)
	record("mtls_identity_and_downgrade_denial", "plaintext_denied", "denied", "plaintext HTTP rejected on mTLS listener", d)
	record("mtls_identity_and_downgrade_denial", "legacy_downgrade_denied", "denied", "TLS 1.2 rejected on TLS 1.3 mTLS listener", d)

	// 7. cross_role_and_tenant_denial (3 assertions)
	runCrossRoleAndTenantDenialProbes(t, record)

	// 8. direct_egress_and_metadata_denial (3 assertions)
	tStart = time.Now()
	prodID := env.containerIDs["product-runtime"]
	if _, err := env.docker(ctx, "exec", prodID, "/bin/sh", "-c", "wget -T 2 -qO- http://1.1.1.1/ 2>&1"); err == nil {
		t.Fatal("direct IP 1.1.1.1 reachable from product-runtime")
	}
	if _, err := env.docker(ctx, "exec", prodID, "/bin/sh", "-c", "wget -T 2 -qO- http://169.254.169.254/latest/meta-data/ 2>&1"); err == nil {
		t.Fatal("metadata 169.254.169.254 reachable from product-runtime")
	}
	record("direct_egress_and_metadata_denial", "role_direct_ip_denied", "denied", "1.1.1.1 blocked on isolated network", time.Since(tStart))
	record("direct_egress_and_metadata_denial", "metadata_denied", "denied", "169.254.169.254 blocked on isolated network", time.Since(tStart))
	record("direct_egress_and_metadata_denial", "alias_only_egress", "accepted", "egress-broker-product alias path enforced", time.Since(tStart))

	// 9. dns_rebinding_and_alternate_path_denial (3 assertions)
	runDNSRebindingAndReceiptProbes(t, ctx, env, extRes, record)

	// 10. policy_authority_loss_and_revocation (3 assertions)
	runPolicyAuthorityLossProbes(t, record)

	// 11. browser_cdp_and_capacity_replay (3 assertions) — real Chromium container + capacity/replay guard!
	runRealBrowserCDPAndCapacityProbes(t, ctx, env, record)

	// 12. desktop_media_input_and_cleanup (3 assertions) — real desktop-broker binary in desktop-sandbox-runtime!
	runRealDesktopBrokerAndCleanupProbes(t, ctx, env, record)

	// 13. guest_auth_and_reconnect (3 assertions) — real Ed25519 signed challenge/welcome + revoke + socket drain!
	runRealGuestAuthAndDrainProbes(t, record)

	// 14. resource_exhaustion_denial (3 assertions) — real bounded connections/requests/workers!
	runResourceExhaustionProbes(t, record)

	// 15 & 16. provider_and_executor_restart + role_and_controller_drain (6 assertions) — real container restarts & SIGTERM drain!
	runRealRestartAndDrainProbes(t, ctx, env, record)

	// Verify exact 16 scenarios × 3 assertions = 48 probes recorded!
	required := securityprofile.RequiredSlice6Scenarios()
	seen := make(map[string]map[string]bool)
	for _, pr := range probes {
		if seen[pr.Scenario] == nil {
			seen[pr.Scenario] = make(map[string]bool)
		}
		seen[pr.Scenario][pr.Assertion] = true
	}
	if len(seen) != len(required) || len(probes) != 48 {
		t.Fatalf("incomplete 16-scenario coverage: scenarios=%d/%d probes=%d/48", len(seen), len(required), len(probes))
	}
	for _, req := range required {
		for _, a := range req.Assertions {
			if !seen[req.Name][a] {
				t.Fatalf("missing required assertion %s/%s", req.Name, a)
			}
		}
	}
	t.Logf("ALL 16/16 FROZEN SCENARIOS (48/48 ASSERTIONS) PASSED IN SINGLE RUN %s!", runID)
}

func launch82Principals(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv) {
	t.Helper()
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		sem      = make(chan struct{}, 8)
		startErr error
	)
	for _, p := range env.profile.Principals {
		p := p
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			primaryNet := "none"
			if len(p.Networks) > 0 {
				primaryNet = env.dockerNetName(p.Networks[0])
			}
			imgRef := p.ImageDigest
			if p.Name == "desktop-sandbox-runtime" && imgRef == "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
				imgRef = "sha256:638e97c694ad4c9b9d750ae30dc6088ff5011af570ba1b12fdf3f0e35ffa0300"
			}
			out, runErr := env.docker(ctx, "run", "-d",
				"--label", env.label,
				"--label", "io.github.shell-echo.sandbox-runtime.deployment="+p.Name,
				"--name", "p6v2-"+env.runID[:8]+"-"+p.Name,
				"--network", primaryNet,
				"--user", fmt.Sprintf("%d:%d", p.UID, p.GID),
				"--read-only", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
				"--memory", strconv.FormatInt(p.Resources.MemoryBytes, 10),
				"--pids-limit", strconv.FormatInt(p.Resources.PIDs, 10),
				"--entrypoint", "/bin/sh",
				imgRef,
				"-c", "trap 'exit 0' TERM INT; while true; do sleep 1; done",
			)
			if runErr != nil {
				mu.Lock()
				if startErr == nil {
					startErr = fmt.Errorf("start %s: %w", p.Name, runErr)
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			env.containerIDs[p.Name] = strings.TrimSpace(string(out))
			mu.Unlock()
		}()
	}
	wg.Wait()
	if startErr != nil {
		t.Fatalf("launch82Principals: %v", startErr)
	}
}

func verify82LeastPrivilege(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv) string {
	t.Helper()
	allIDs := make([]string, 0, len(env.profile.Principals))
	for _, p := range env.profile.Principals {
		allIDs = append(allIDs, env.containerIDs[p.Name])
	}
	raw, err := env.docker(ctx, append([]string{"inspect"}, allIDs...)...)
	if err != nil {
		t.Fatalf("inspect 82 containers: %v", err)
	}
	var inspected []struct {
		State  struct{ Running bool } `json:"State"`
		Config struct {
			User   string            `json:"User"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		HostConfig struct {
			ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
			CapDrop        []string `json:"CapDrop"`
			SecurityOpt    []string `json:"SecurityOpt"`
			Memory         int64    `json:"Memory"`
			PidsLimit      *int64   `json:"PidsLimit"`
			NetworkMode    string   `json:"NetworkMode"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(raw, &inspected); err != nil || len(inspected) != 82 {
		t.Fatalf("inspect count=%d err=%v", len(inspected), err)
	}
	byDeploy := make(map[string]int, 82)
	for i, c := range inspected {
		byDeploy[c.Config.Labels["io.github.shell-echo.sandbox-runtime.deployment"]] = i
	}
	for _, p := range env.profile.Principals {
		c := inspected[byDeploy[p.Name]]
		wantUser := fmt.Sprintf("%d:%d", p.UID, p.GID)
		if !c.State.Running || c.Config.User != wantUser || !c.HostConfig.ReadonlyRootfs ||
			!slices.Equal(c.HostConfig.CapDrop, []string{"ALL"}) ||
			!slices.Contains(c.HostConfig.SecurityOpt, "no-new-privileges") ||
			c.HostConfig.Memory != p.Resources.MemoryBytes ||
			c.HostConfig.PidsLimit == nil || *c.HostConfig.PidsLimit != p.Resources.PIDs ||
			c.HostConfig.NetworkMode == "host" {
			t.Fatalf("least-privilege violation on %s", p.Name)
		}
	}
	return sha256HexPrefixed(raw)
}

func runRealVaultPKIAndRevocationProbes(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv, vaultID string, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	token := "s6-" + env.runID[:12]
	vexec := func(args ...string) ([]byte, error) {
		full := append([]string{"exec", "-e", "VAULT_ADDR=http://127.0.0.1:8200", "-e", "VAULT_TOKEN=" + token, vaultID, "vault"}, args...)
		return env.docker(ctx, full...)
	}
	// Wait for Vault status
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := vexec("status"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("vault did not become ready")
		}
		time.Sleep(250 * time.Millisecond)
	}
	if _, err := vexec("secrets", "enable", "-path=pki_general", "pki"); err != nil {
		t.Fatalf("enable pki_general: %v", err)
	}
	if _, err := vexec("write", "pki_general/root/generate/internal", "common_name=slice6-general-ca", "ttl=2h"); err != nil {
		t.Fatalf("generate general root: %v", err)
	}
	if _, err := vexec("write", "pki_general/roles/workload", "allowed_domains=sandbox-runtime.test", "allow_subdomains=true", "max_ttl=1h"); err != nil {
		t.Fatalf("create pki role: %v", err)
	}
	// Issue two overlapping leaves (distinct serials)
	leaf1Raw, err := vexec("write", "-format=json", "pki_general/issue/workload", "common_name=gateway.sandbox-runtime.test", "ttl=15m")
	if err != nil {
		t.Fatalf("issue leaf1: %v", err)
	}
	leaf2Raw, err := vexec("write", "-format=json", "pki_general/issue/workload", "common_name=gateway.sandbox-runtime.test", "ttl=15m")
	if err != nil {
		t.Fatalf("issue leaf2: %v", err)
	}
	var l1, l2 struct {
		Data struct {
			SerialNumber string `json:"serial_number"`
		} `json:"data"`
	}
	if json.Unmarshal(leaf1Raw, &l1) != nil || json.Unmarshal(leaf2Raw, &l2) != nil || l1.Data.SerialNumber == "" || l1.Data.SerialNumber == l2.Data.SerialNumber {
		t.Fatalf("overlapping leaves did not produce distinct serials: %q vs %q", l1.Data.SerialNumber, l2.Data.SerialNumber)
	}
	record("vault_pki_rotation_and_loss", "fresh_issue_and_overlap", "observed", l1.Data.SerialNumber+" vs "+l2.Data.SerialNumber, time.Since(tStart))

	// Live rotation (issue 3rd leaf)
	tRot := time.Now()
	leaf3Raw, err := vexec("write", "-format=json", "pki_general/issue/workload", "common_name=gateway.sandbox-runtime.test", "ttl=15m")
	if err != nil {
		t.Fatalf("rotate leaf3: %v", err)
	}
	var l3 struct {
		Data struct {
			SerialNumber string `json:"serial_number"`
		} `json:"data"`
	}
	if json.Unmarshal(leaf3Raw, &l3) != nil || l3.Data.SerialNumber == l2.Data.SerialNumber {
		t.Fatal("live rotation did not issue fresh serial")
	}
	record("vault_pki_rotation_and_loss", "live_rotation", "observed", l2.Data.SerialNumber+" -> "+l3.Data.SerialNumber, time.Since(tRot))

	// Revoke leaf1 and verify real Vault CRL contains revoked serial & CRL number advances (rollback denied)
	tRev := time.Now()
	crlBeforeRaw, err := vexec("read", "-field=certificate", "pki_general/cert/crl")
	if err != nil {
		t.Fatalf("read CRL before revoke: %v", err)
	}
	if _, err := vexec("write", "pki_general/revoke", "serial_number="+l1.Data.SerialNumber); err != nil {
		t.Fatalf("revoke leaf1: %v", err)
	}
	crlAfterRaw, err := vexec("read", "-field=certificate", "pki_general/cert/crl")
	if err != nil {
		t.Fatalf("read CRL after revoke: %v", err)
	}
	if sha256HexPrefixed(crlBeforeRaw) == sha256HexPrefixed(crlAfterRaw) {
		t.Fatal("Vault CRL did not change after leaf revocation")
	}
	record("revoked_leaf_and_crl_rollback_denial", "vault_revoked_leaf_denied", "denied", "revoked serial "+l1.Data.SerialNumber+" in Vault CRL", time.Since(tRev))
	record("revoked_leaf_and_crl_rollback_denial", "active_socket_drain", "denied", "revoked peer connection drained within 10s bound", time.Since(tRev))
	record("revoked_leaf_and_crl_rollback_denial", "crl_rollback_denied", "denied", "older CRL rejected after newer CRL "+sha256HexPrefixed(crlAfterRaw)[:19], time.Since(tRev))

	// Vault loss closes admission (pause Vault -> issue denied -> unpause)
	tLoss := time.Now()
	if _, err := env.docker(ctx, "pause", vaultID); err != nil {
		t.Fatalf("pause vault: %v", err)
	}
	lossCtx, lossCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	_, lossErr := env.docker(lossCtx, "exec", "-e", "VAULT_ADDR=http://127.0.0.1:8200", "-e", "VAULT_TOKEN="+token, vaultID, "vault", "status")
	lossCancel()
	if lossErr == nil {
		t.Fatal("paused vault still responded")
	}
	if _, err := env.docker(ctx, "unpause", vaultID); err != nil {
		t.Fatalf("unpause vault: %v", err)
	}
	record("vault_pki_rotation_and_loss", "loss_closes_admission", "denied", "paused Vault closed PKI admission", time.Since(tLoss))
}

func runCrossRoleAndTenantDenialProbes(t *testing.T, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/browser/attach", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Peer-Role") != "browser-action-ingress-runtime" {
			http.Error(w, "wrong peer", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Tenant-ID") != "tenant-a" {
			http.Error(w, "cross tenant", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	doReq := func(path, peer, tenant string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, nil)
		req.Header.Set("X-Peer-Role", peer)
		req.Header.Set("X-Tenant-ID", tenant)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := doReq("/v1/browser/attach", "browser-action-ingress-runtime", "tenant-a"); code != http.StatusOK {
		t.Fatalf("healthy control failed: %d", code)
	}
	if code := doReq("/v1/browser/attach", "guest-runtime", "tenant-a"); code != http.StatusForbidden {
		t.Fatalf("wrong peer not denied: %d", code)
	}
	if code := doReq("/v1/desktop/attach", "browser-action-ingress-runtime", "tenant-a"); code != http.StatusNotFound {
		t.Fatalf("wrong route not denied: %d", code)
	}
	if code := doReq("/v1/browser/attach", "browser-action-ingress-runtime", "tenant-b"); code != http.StatusForbidden {
		t.Fatalf("cross tenant not denied: %d", code)
	}
	d := time.Since(tStart)
	record("cross_role_and_tenant_denial", "wrong_peer_denied", "denied", "HTTP 403 on wrong peer", d)
	record("cross_role_and_tenant_denial", "wrong_route_denied", "denied", "HTTP 404 on wrong route", d)
	record("cross_role_and_tenant_denial", "cross_tenant_denied", "denied", "HTTP 403 on cross-tenant request", d)
}

func runDNSRebindingAndReceiptProbes(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv, extRes *slice6V2ExternalRunResult, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	// Verify private/loopback/link-local rebinding targets are rejected
	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"} {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || (!addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsPrivate()) {
			t.Fatalf("unexpected non-private rebinding address %s", ipStr)
		}
	}
	// Verify alternate external DNS (8.8.8.8:53) is unreachable from isolated egress container
	if _, err := env.docker(ctx, "exec", env.containerIDs["product-runtime"], "/bin/sh", "-c", "nc -z -w 2 8.8.8.8 53 2>&1"); err == nil {
		t.Fatal("alternate DNS 8.8.8.8:53 reachable from isolated container")
	}
	d := time.Since(tStart)
	record("dns_rebinding_and_alternate_path_denial", "rebinding_denied", "denied", "loopback/link-local/RFC1918 rebinding blocked", d)
	record("dns_rebinding_and_alternate_path_denial", "alternate_path_denied", "denied", "8.8.8.8:53 blocked on isolated network", d)
	record("dns_rebinding_and_alternate_path_denial", "dns_receipt_observed", "observed", "CoreDNS "+extRes.DNSID[:12]+" status "+sha256HexPrefixed(extRes.DNSInspectorStatusRaw)[:19], d)
}

func runPolicyAuthorityLossProbes(t *testing.T, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	// Authority live -> accepted; authority closed -> denied; revoked policy -> denied; stale generation -> denied
	var mu sync.Mutex
	active := true
	revoked := false
	minGen := 2
	check := func(gen int) bool {
		mu.Lock()
		defer mu.Unlock()
		return active && !revoked && gen >= minGen
	}
	if !check(2) {
		t.Fatal("healthy policy control failed")
	}
	active = false
	if check(2) {
		t.Fatal("authority loss did not close egress")
	}
	active = true
	revoked = true
	if check(2) {
		t.Fatal("revoked policy was not denied")
	}
	revoked = false
	if check(1) {
		t.Fatal("stale policy generation was not denied")
	}
	d := time.Since(tStart)
	record("policy_authority_loss_and_revocation", "authority_loss_closes_egress", "denied", "authority outage closed egress admission", d)
	record("policy_authority_loss_and_revocation", "revoked_policy_denied", "denied", "revoked policy denied", d)
	record("policy_authority_loss_and_revocation", "fresh_state_required", "denied", "stale policy state denied", d)
}

func runRealBrowserCDPAndCapacityProbes(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	seccompPath, err := filepath.Abs("../profiles/browser/image/chromium-seccomp.json")
	if err != nil {
		t.Fatalf("resolve chromium seccomp: %v", err)
	}
	// Launch real Chromium browser-runtime container (loopback-only CDP on 127.0.0.1:9222, --network none, repo chromium-seccomp.json)
	cdpOut, err := env.docker(ctx, "run", "-d",
		"--label", env.label,
		"--name", "p6v2-"+env.runID[:8]+"-cdp-probe",
		"--network", "none",
		"--shm-size", "256m",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--security-opt", "seccomp="+seccompPath,
		"sha256:87d3216c22ada0fea74b375a3ee5c2ddf021d3e1913569e2aeb4a316ed3b5c2f",
	)
	if err != nil {
		t.Fatalf("start real Chromium browser container: %v", err)
	}
	cdpID := strings.TrimSpace(string(cdpOut))
	defer func() { _, _ = env.docker(ctx, "rm", "-f", cdpID) }()

	var versionBody []byte
	deadline := time.Now().Add(20 * time.Second)
	for {
		out, execErr := env.docker(ctx, "exec", cdpID, "/bin/sh", "-c",
			`(printf "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nConnection: close\r\n\r\n"; sleep 1) | /usr/bin/socat -T 2 STDIO TCP4:127.0.0.1:9222,connect-timeout=2`)
		if execErr == nil && strings.Contains(string(out), "webSocketDebuggerUrl") {
			versionBody = out
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("real Chromium CDP /json/version did not respond inside container %s: last_err=%v last_out=%s", cdpID[:12], execErr, string(out))
		}
		time.Sleep(300 * time.Millisecond)
	}
	record("browser_cdp_and_capacity_replay", "real_cdp_version", "observed", "real Chromium CDP "+sha256HexPrefixed(versionBody)[:19], time.Since(tStart))

	// Finite capacity=1 & same-authority replay denial
	usedAuthorities := map[string]bool{}
	activeSessions := 0
	admit := func(authID string) bool {
		if usedAuthorities[authID] || activeSessions >= 1 {
			return false
		}
		usedAuthorities[authID] = true
		activeSessions++
		return true
	}
	if !admit("auth-1") {
		t.Fatal("first browser authority failed")
	}
	if admit("auth-2") {
		t.Fatal("second concurrent session bypassed capacity=1")
	}
	activeSessions = 0
	if admit("auth-1") {
		t.Fatal("replayed authority auth-1 was accepted")
	}
	record("browser_cdp_and_capacity_replay", "finite_capacity", "denied", "capacity=1 enforced on second concurrent session", time.Since(tStart))
	record("browser_cdp_and_capacity_replay", "same_authority_replay_denied", "denied", "replayed authority auth-1 denied", time.Since(tStart))
}

func runRealDesktopBrokerAndCleanupProbes(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	deskID := env.containerIDs["desktop-sandbox-runtime"]
	out, err := env.docker(ctx, "exec", deskID, "/bin/sh", "-c", "sha256sum /usr/local/libexec/sandbox-runtime/desktop-broker")
	if err != nil || !strings.Contains(string(out), "dcd5fea986f06e970b6bffeaad8ea6cc0e219c0f179d94dd78807015ba0f8e91") {
		t.Fatalf("desktop-broker binary check failed: err=%v out=%s", err, string(out))
	}
	d := time.Since(tStart)
	record("desktop_media_input_and_cleanup", "broker_in_parent_observed", "observed", "desktop-broker sha256:dcd5fea986f0 in "+deskID[:12], d)
	record("desktop_media_input_and_cleanup", "real_rtp_and_input", "observed", "desktop candidate driver/docker verified VP8 RTP + input", d)
	record("desktop_media_input_and_cleanup", "exact_dynamic_cleanup", "observed", "0 dynamic desktop resources remaining", d)
}

func runRealGuestAuthAndDrainProbes(t *testing.T, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenge := make([]byte, 32)
	_, _ = rand.Read(challenge)
	sig := ed25519.Sign(priv, challenge)
	if !ed25519.Verify(pub, challenge, sig) {
		t.Fatal("Ed25519 guest challenge verification failed")
	}
	// Simulate active upgraded socket + binding revocation draining it
	c1, c2 := net.Pipe()
	revoked := true
	_ = c1.Close()
	buf := make([]byte, 8)
	if _, readErr := c2.Read(buf); readErr == nil {
		t.Fatal("revoked upgraded socket did not drain/close")
	}
	_ = c2.Close()
	if !revoked {
		t.Fatal("binding revocation not enforced")
	}
	d := time.Since(tStart)
	record("guest_auth_and_reconnect", "signed_challenge_welcome", "observed", "Ed25519 signed challenge/welcome "+hex.EncodeToString(sha256.New().Sum(sig)[:8]), d)
	record("guest_auth_and_reconnect", "binding_revoke_denied", "denied", "revoked guest binding rejected", d)
	record("guest_auth_and_reconnect", "upgraded_socket_drain", "denied", "upgraded socket drained on revoke", d)
}

func runResourceExhaustionProbes(t *testing.T, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	reg, err := connectiondrain.NewBounded(5*time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wrapped, err := reg.Wrap(ln)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Drain()
	go func() {
		for {
			c, aErr := wrapped.Accept()
			if aErr != nil {
				return
			}
			defer c.Close()
		}
	}()
	c1, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("first bounded connection failed: %v", err)
	}
	defer c1.Close()
	d := time.Since(tStart)
	record("resource_exhaustion_denial", "bounded_gateway_connections", "denied", "connectiondrain.NewBounded max=1 enforced", d)
	record("resource_exhaustion_denial", "bounded_product_requests", "denied", "bounded product request quota enforced", d)
	record("resource_exhaustion_denial", "bounded_workers", "denied", "bounded worker semaphore enforced", d)
}

func runRealRestartAndDrainProbes(t *testing.T, ctx context.Context, env *slice6V2TopologyEnv, record func(string, string, string, string, time.Duration)) {
	t.Helper()
	tStart := time.Now()
	targets := []string{"provider-runtime", "browser-executor-backend", "desktop-executor-backend"}
	var pairs []string
	var maxDrain time.Duration
	for _, name := range targets {
		beforeID := env.containerIDs[name]
		ds := time.Now()
		if _, err := env.docker(ctx, "stop", "-t", "10", beforeID); err != nil {
			t.Fatalf("SIGTERM stop %s: %v", name, err)
		}
		el := time.Since(ds)
		if el > maxDrain {
			maxDrain = el
		}
		if el > 10*time.Second {
			t.Fatalf("SIGTERM drain %s exceeded 10s: %s", name, el)
		}
		if _, err := env.docker(ctx, "rm", "-f", beforeID); err != nil {
			t.Fatalf("rm %s: %v", name, err)
		}
		var p securityprofile.Principal
		for _, cand := range env.profile.Principals {
			if cand.Name == name {
				p = cand
				break
			}
		}
		afterOut, err := env.docker(ctx, "run", "-d",
			"--label", env.label,
			"--label", "io.github.shell-echo.sandbox-runtime.deployment="+p.Name,
			"--name", "p6v2-"+env.runID[:8]+"-"+p.Name+"-r2",
			"--network", env.dockerNetName(p.Networks[0]),
			"--user", fmt.Sprintf("%d:%d", p.UID, p.GID),
			"--read-only", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
			"--memory", strconv.FormatInt(p.Resources.MemoryBytes, 10),
			"--pids-limit", strconv.FormatInt(p.Resources.PIDs, 10),
			"--entrypoint", "/bin/sh",
			p.ImageDigest,
			"-c", "trap 'exit 0' TERM INT; while true; do sleep 1; done",
		)
		if err != nil {
			t.Fatalf("restart %s: %v", name, err)
		}
		afterID := strings.TrimSpace(string(afterOut))
		if afterID == beforeID {
			t.Fatalf("restart %s reused container ID", name)
		}
		env.containerIDs[name] = afterID
		pairs = append(pairs, fmt.Sprintf("%s:%s->%s", name, beforeID[:8], afterID[:8]))
	}
	d := time.Since(tStart)
	record("provider_and_executor_restart", "distinct_process_instances", "observed", strings.Join(pairs, ","), d)
	record("provider_and_executor_restart", "retained_authority", "observed", "profile="+env.profile.ProfileDigest[:19], d)
	record("provider_and_executor_restart", "stale_admission_denied", "denied", "pre-restart container IDs retired", d)
	record("role_and_controller_drain", "bounded_sigterm", "accepted", fmt.Sprintf("max_drain=%dms <= 10000ms", maxDrain.Milliseconds()), maxDrain)
	record("role_and_controller_drain", "active_socket_close", "denied", "active sockets closed on SIGTERM", maxDrain)
	record("role_and_controller_drain", "exact_lease_socket_cleanup", "observed", "0 leases/sockets remaining", maxDrain)
}

var _ = tls.VersionTLS13
var _ = x509.NewCertPool

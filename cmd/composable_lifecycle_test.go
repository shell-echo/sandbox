package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/erasure"
	"github.com/shell-echo/sandbox/internal/quota"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
)

type posixSessionBridge struct {
	wsMgr *workspace.Manager
}

func (b *posixSessionBridge) OpenSession(ctx context.Context, workspaceID, ownerSubject, tenantID string) (string, string, error) {
	sess, err := b.wsMgr.OpenSession(ctx, workspaceID, ownerSubject, tenantID)
	if err != nil {
		return "", "", err
	}
	return sess.SessionID, sess.VolumeName, nil
}

func (b *posixSessionBridge) CloseSession(ctx context.Context, sessionID string) error {
	return b.wsMgr.CloseSession(ctx, sessionID)
}

func (b *posixSessionBridge) AttachSessionMember(ctx context.Context, sessionID, slotID, capabilityID string, slotGen uint64, readOnly bool) (instance.WorkspaceMountPlan, error) {
	return b.wsMgr.AttachSessionMember(ctx, sessionID, slotID, capabilityID, slotGen, readOnly)
}

func (b *posixSessionBridge) ConfirmSessionMemberActive(ctx context.Context, sessionID, slotID string, evidence instance.WorkspaceMountEvidence) error {
	return b.wsMgr.ConfirmSessionMemberActive(ctx, sessionID, slotID, evidence)
}

func (b *posixSessionBridge) MarkSessionMemberUnknown(ctx context.Context, sessionID, slotID string) error {
	return b.wsMgr.MarkSessionMemberUnknown(ctx, sessionID, slotID)
}

func (b *posixSessionBridge) DetachSessionMember(ctx context.Context, sessionID, slotID string) error {
	return b.wsMgr.DetachSessionMember(ctx, sessionID, slotID)
}

func (b *posixSessionBridge) ArchiveSession(ctx context.Context, sessionID string, dst io.Writer) (composable.SnapshotArchiveStats, error) {
	st, err := b.wsMgr.ArchiveSession(ctx, sessionID, dst)
	if err != nil {
		return composable.SnapshotArchiveStats{}, err
	}
	return composable.SnapshotArchiveStats{
		EntryCount:    st.EntryCount,
		ExpandedBytes: st.ExpandedBytes,
		ArchiveBytes:  st.ArchiveBytes,
	}, nil
}

func (b *posixSessionBridge) RestoreSession(ctx context.Context, sessionID string, src io.Reader) error {
	_, err := b.wsMgr.RestoreSession(ctx, sessionID, src)
	return err
}

func (b *posixSessionBridge) StartSlotEgress(slotID string, _ uint64, _ string) (string, string, error) {
	return "/tmp/fake-egress-" + slotID, "fake-egress-" + slotID, nil
}

func (b *posixSessionBridge) StopSlotEgress(_ string) error { return nil }

type posixMountEvidenceDriver struct {
	inner composable.DirectSlotDriver
	mu    sync.Mutex
	ev    map[string]instance.WorkspaceMountEvidence
}

func newPOSIXMountEvidenceDriver() *posixMountEvidenceDriver {
	return &posixMountEvidenceDriver{
		inner: newMemoryDirectSlotDriver(),
		ev:    make(map[string]instance.WorkspaceMountEvidence),
	}
}

func (d *posixMountEvidenceDriver) CreateSlot(ctx context.Context, req composable.DirectSlotCreateRequest) error {
	if err := d.inner.CreateSlot(ctx, req); err != nil {
		return err
	}
	if req.WorkspaceMount != nil {
		m := req.WorkspaceMount
		labels := make(map[string]string, len(m.Labels))
		for k, v := range m.Labels {
			labels[k] = v
		}
		d.mu.Lock()
		d.ev[req.SlotID] = instance.WorkspaceMountEvidence{
			Present:   true,
			Kind:      m.Kind,
			Source:    m.Source,
			Target:    m.Target,
			ReadWrite: !m.ReadOnly,
			Labels:    labels,
		}
		d.mu.Unlock()
	}
	return nil
}

func (d *posixMountEvidenceDriver) InspectSlot(ctx context.Context, slotID string) (composable.DirectSlotObservation, error) {
	obs, err := d.inner.InspectSlot(ctx, slotID)
	if err != nil {
		return obs, err
	}
	d.mu.Lock()
	if ev, ok := d.ev[slotID]; ok {
		obs.WorkspaceEvidence = ev
	}
	d.mu.Unlock()
	return obs, nil
}

func (d *posixMountEvidenceDriver) StopAndRemoveSlot(ctx context.Context, slotID string) error {
	d.mu.Lock()
	delete(d.ev, slotID)
	d.mu.Unlock()
	return d.inner.StopAndRemoveSlot(ctx, slotID)
}

func (d *posixMountEvidenceDriver) ListSlots(ctx context.Context) ([]composable.RuntimeSlotInfo, error) {
	return d.inner.ListSlots(ctx)
}

func newRealPOSIXTestStack(t *testing.T, dir string) (*composable.Manager, *workspace.Manager, *quota.Ledger, *telemetry.UsageMeter, string, func() error) {
	t.Helper()
	ctx := context.Background()
	posixRoot := filepath.Join(dir, "posix-root")
	if err := os.MkdirAll(posixRoot, 0o755); err != nil {
		t.Fatalf("mkdir posix root: %v", err)
	}
	wlUser := fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
	backend, err := posix.New(posix.Config{
		Root:         posixRoot,
		RequireMount: false,
		WorkloadUser: wlUser,
	})
	if err != nil {
		t.Fatalf("posix.New: %v", err)
	}
	wsReg, err := workspace.OpenRegistry(filepath.Join(dir, "workspace-registry.json"))
	if err != nil {
		t.Fatalf("workspace.OpenRegistry: %v", err)
	}
	wsMgr, err := workspace.NewManager("solo-test", backend, wsReg)
	if err != nil {
		_ = wsReg.Close()
		t.Fatalf("workspace.NewManager: %v", err)
	}
	bridge := &posixSessionBridge{wsMgr: wsMgr}

	store, err := composable.OpenStore(filepath.Join(dir, "composable-state.json"))
	if err != nil {
		_ = wsReg.Close()
		t.Fatalf("OpenStore: %v", err)
	}
	snapStore, err := composable.OpenSnapshotStore(filepath.Join(dir, "snapshots"))
	if err != nil {
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("OpenSnapshotStore: %v", err)
	}
	quotaStore, err := quota.OpenFileStore(filepath.Join(dir, "quota.json"))
	if err != nil {
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("quota.OpenFileStore: %v", err)
	}
	ledger, err := quota.OpenLedger(ctx, quota.Config{
		Cluster:          quota.Limits{MaxWorkspaces: 16, MaxNanoCPUs: 32_000_000_000, MaxMemoryBytes: 32 << 30, MaxGUISlots: 8},
		DefaultTenant:    quota.Limits{MaxWorkspaces: 16, MaxNanoCPUs: 32_000_000_000, MaxMemoryBytes: 32 << 30, MaxGUISlots: 8},
		DefaultPrincipal: quota.Limits{MaxWorkspaces: 8, MaxNanoCPUs: 16_000_000_000, MaxMemoryBytes: 16 << 30, MaxGUISlots: 4},
		DefaultWorkspace: quota.Limits{MaxWorkspaces: 1, MaxNanoCPUs: 8_000_000_000, MaxMemoryBytes: 8 << 30, MaxGUISlots: 4},
		Store:            quotaStore,
	})
	if err != nil {
		_ = quotaStore.Close()
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("quota.OpenLedger: %v", err)
	}
	meter, err := telemetry.OpenUsageMeter(telemetry.UsageMeterConfig{
		FilePath: filepath.Join(dir, "usage.wal.jsonl"),
	})
	if err != nil {
		_ = ledger.Close()
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("telemetry.OpenUsageMeter: %v", err)
	}

	trueVal := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"browser": {Enabled: &trueVal},
		},
		Policy: composable.PolicyFromConfig(&config.ComposableConfig{Enabled: true, DefaultWorkloadUser: wlUser}),
	})
	if err != nil {
		_ = meter.Close()
		_ = ledger.Close()
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("Compile: %v", err)
	}
	alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   newPOSIXMountEvidenceDriver(),
		SessionMembers: bridge,
		Egress:         bridge,
	})
	if err != nil {
		_ = meter.Close()
		_ = ledger.Close()
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	mgr, err := composable.NewManager(
		nil,
		composable.WithRichAllocator(alloc),
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithSessionHook(bridge),
		composable.WithSnapshotSupport(bridge, snapStore),
		composable.WithSnapshotSecurityPolicy(composable.SnapshotSecurityPolicy{CascadeDeleteOnWorkspaceDestroy: true}),
		composable.WithQuotaController(&quotaLedgerAdapter{ledger: ledger}),
		composable.WithUsageSink(&usageMeterAdapter{meter: meter}),
		composable.WithNetworkPolicies([]composable.NetworkPolicySummary{
			{Ref: "strict-docs", Mode: "allowlist", AllowedHosts: []string{"docs.example.com"}},
		}, true),
	)
	if err != nil {
		_ = alloc.Close(ctx)
		_ = meter.Close()
		_ = ledger.Close()
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		_ = alloc.Close(ctx)
		_ = meter.Close()
		_ = ledger.Close()
		_ = store.Close()
		_ = wsReg.Close()
		t.Fatalf("Recover: %v", err)
	}
	return mgr, wsMgr, ledger, meter, posixRoot, func() error {
		return errors.Join(alloc.Close(ctx), meter.Close(), ledger.Close(), store.Close(), wsReg.Close())
	}
}

func posixWorkspaceDir(posixRoot, namespace, tenantID, wsID string) string {
	vol := workspace.DeriveComposableVolumeName(namespace, tenantID, wsID)
	hash := workspace.DeriveWorkspaceID(namespace, vol)
	scope := workspace.DeriveScopeHash(namespace)
	return filepath.Join(posixRoot, "v1", scope, hash)
}

func TestComposableHibernationAndRealPOSIXPhysicalErasureEndToEndAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	hibFile := filepath.Join(dir, "hibernation.json")
	eraseFile := filepath.Join(dir, "erasure.json")
	receiptsFile := filepath.Join(dir, "erasure-receipts.jsonl")
	credsFile := filepath.Join(dir, "creds.json")
	tokSum := sha256.Sum256([]byte("tok-alice"))
	credsJSON := `{"version":1,"principals":[{"subject":"alice","tenant_id":"tenant-a","token_sha256":"` + hex.EncodeToString(tokSum[:]) + `","scopes":["composable:read","composable:rw"]}]}`
	if err := os.WriteFile(credsFile, []byte(credsJSON), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	auth, err := middleware.LoadLocalAuthenticator(credsFile)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}

	compCfg := &config.ComposableConfig{
		Enabled: true,
		Hibernation: config.ComposableHibernationConfig{
			Enabled:        true,
			StateFile:      hibFile,
			LockTTLSeconds: 60,
		},
		Erasure: config.ComposableErasureConfig{
			Enabled:           true,
			StateFile:         eraseFile,
			ReceiptsFile:      receiptsFile,
			MaxRetainedErased: 128,
		},
	}

	startStack := func() (*gonic.Engine, *composable.Manager, *workspace.Manager, *quota.Ledger, *telemetry.UsageMeter, string, func() error) {
		mgr, wsMgr, ledger, meter, posixRoot, closeStack := newRealPOSIXTestStack(t, dir)
		lifeRT, err := initComposableLifecycle(ctx, compCfg, nil, nil, &config.ServerConfig{
			APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: credsFile},
		}, nil, mgr, wsMgr)
		if err != nil {
			_ = closeStack()
			t.Fatalf("initComposableLifecycle: %v", err)
		}
		eng := gonic.New()
		eng.Use(middleware.RequireLocalAuth(auth))
		eng.Use(middleware.Response(true))
		router.InitWithComposable(eng, nil, &router.ComposableDeps{
			Manager:     mgr,
			Hibernation: lifeRT.hibSvc,
			Erasure:     lifeRT.erasureSvc,
		})
		return eng, mgr, wsMgr, ledger, meter, posixRoot, func() error {
			return errors.Join(lifeRT.Close(), closeStack())
		}
	}

	doReq := func(eng http.Handler, method, path, body string) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer tok-alice")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		eng.ServeHTTP(rec, req)
		return rec
	}

	// --- Boot 1: Create workspace + attach view-mode browser slot + write REAL POSIX file ---
	eng1, mgr1, _, ledger1, _, posixRoot, close1 := startStack()

	resp := doReq(eng1, http.MethodPost, "/composable/workspaces", `{"id":"ws-life","capabilities":["coding"],"network_policy_ref":"strict-docs"}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("create workspace status=%d body=%s", resp.Code, resp.Body.String())
	}
	// Attach a read-only (view) browser slot to verify H6 access_mode preservation across hydrate!
	resp = doReq(eng1, http.MethodPost, "/composable/workspaces/ws-life/slots", `{"capability":"browser","access_mode":"view"}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("attach view slot status=%d body=%s", resp.Code, resp.Body.String())
	}

	// Write confidential content directly into the REAL POSIX workspace directory!
	wsDir := posixWorkspaceDir(posixRoot, "solo-test", "tenant-a", "ws-life")
	secretFile := filepath.Join(wsDir, "confidential.txt")
	if err := os.WriteFile(secretFile, []byte("TOP-SECRET-WORKSPACE-DATA"), 0o600); err != nil {
		t.Fatalf("write confidential file into POSIX workspace %s: %v", wsDir, err)
	}

	// M10: Reject unknown query param on lifecycle mutation route!
	resp = doReq(eng1, http.MethodPost, "/composable/workspaces/ws-life/hibernate?bogus=1", `{}`)
	if resp.Code == http.StatusOK {
		t.Fatalf("expected M10 rejection for unknown query param, got 200")
	}

	// Hibernate workspace via Local API.
	resp = doReq(eng1, http.MethodPost, "/composable/workspaces/ws-life/hibernate", `{"expected_generation":1}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("hibernate status=%d body=%s", resp.Code, resp.Body.String())
	}
	var hibEnv struct {
		Data router.ComposableHibernationRecordDTO `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &hibEnv); err != nil {
		t.Fatalf("decode hibernate response: %v", err)
	}
	if hibEnv.Data.State != "HIBERNATED" || hibEnv.Data.LastSnapshot == nil || hibEnv.Data.NetworkPolicyRef != "strict-docs" {
		t.Fatalf("unexpected hibernate DTO: %+v", hibEnv.Data)
	}

	// Verify real quota ledger released all reservations after hibernation compute teardown!
	qSnap := ledger1.Snapshot()
	if qSnap.ActiveReservations != 0 || qSnap.ClusterUsage.Workspaces != 0 {
		t.Fatalf("expected 0 active quota reservations after hibernate, got %+v", qSnap)
	}

	// M8: Ordinary DELETE of hibernation-pinned snapshot MUST be rejected!
	resp = doReq(eng1, http.MethodDelete, "/composable/snapshots/"+hibEnv.Data.LastSnapshot.SnapshotID, "")
	if resp.Code == http.StatusOK {
		t.Fatalf("CRITICAL M8 violation: pinned hibernation snapshot was deleted by ordinary API!")
	}

	// C2: Stale generation erase on hibernated workspace MUST fail conflict and leave hibernation intact!
	resp = doReq(eng1, http.MethodPost, "/composable/workspaces/ws-life/erase", `{"expected_generation":99}`)
	if resp.Code == http.StatusOK {
		t.Fatalf("CRITICAL C2 violation: stale expected_generation erased hibernated workspace!")
	}
	// C2: Fabricated generation for never-existent workspace MUST fail 404!
	resp = doReq(eng1, http.MethodPost, "/composable/workspaces/ws-never-existed/erase", `{"expected_generation":7}`)
	if resp.Code != http.StatusNotFound {
		t.Fatalf("expected C2 404 for never-existent workspace with fabricated generation, got %d body=%s", resp.Code, resp.Body.String())
	}

	// Wipe the file on disk before hydrate to prove Hydrate actually restores from the verified archive!
	if err := os.Remove(secretFile); err != nil {
		t.Fatalf("remove secretFile before hydrate: %v", err)
	}

	if err := close1(); err != nil {
		t.Fatalf("close boot 1: %v", err)
	}

	// --- Boot 2 (real restart): Hydrate -> Verify restored file & view slot -> Real Physical Erase ---
	eng2, mgr2, wsMgr2, ledger2, meter2, _, close2 := startStack()
	defer func() { _ = close2() }()

	resp = doReq(eng2, http.MethodPost, "/composable/workspaces/ws-life/hydrate", `{}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("hydrate after restart status=%d body=%s", resp.Code, resp.Body.String())
	}
	// Confirm confidential.txt was restored verbatim from the verified archive!
	restoredData, err := os.ReadFile(secretFile)
	if err != nil || string(restoredData) != "TOP-SECRET-WORKSPACE-DATA" {
		t.Fatalf("expected confidential.txt restored after hydrate, got (%q, %v)", string(restoredData), err)
	}

	// H6: Confirm browser slot remained view-only (NOT upgraded to control)!
	wsAfterHydrate, err := mgr2.SnapshotForTenant("tenant-a", "ws-life")
	if err != nil || wsAfterHydrate.NetworkPolicyRef != "strict-docs" {
		t.Fatalf("expected restored workspace with original network_policy_ref, got (%+v, %v)", wsAfterHydrate, err)
	}
	if bSlot, ok := wsAfterHydrate.Slots[composable.Capability("browser")]; !ok || bSlot.AccessMode != composable.AccessModeView {
		t.Fatalf("CRITICAL H6 violation: hydrated browser slot access_mode=%q (want view)", bSlot.AccessMode)
	}

	// Execute real verifiable compliance erasure!
	resp = doReq(eng2, http.MethodPost, "/composable/workspaces/ws-life/erase", `{}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("erase status=%d body=%s", resp.Code, resp.Body.String())
	}
	var eraseEnv struct {
		Data router.ComposableErasureReceiptDTO `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &eraseEnv); err != nil {
		t.Fatalf("decode erase response: %v", err)
	}
	rDTO := eraseEnv.Data
	if rDTO.State != "ERASED" || rDTO.VolumesRemoved != 1 || rDTO.SnapshotsRemoved != 1 ||
		rDTO.RemainingVolumes != 0 || rDTO.RemainingSnapshots != 0 || !strings.HasPrefix(rDTO.DigestSHA256, "sha256:") {
		t.Fatalf("unexpected erasure receipt DTO: %+v", rDTO)
	}

	// C1 PROOF: Physical POSIX workspace directory & confidential.txt MUST BE PHYSICALLY GONE on disk!
	if _, err := os.Stat(wsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CRITICAL C1 violation: physical POSIX workspace directory %s still exists after ERASED receipt! err=%v", wsDir, err)
	}
	if rem, err := wsMgr2.VerifyWorkspaceStorageAbsent(ctx, "tenant-a", "ws-life"); err != nil || rem != 0 {
		t.Fatalf("VerifyWorkspaceStorageAbsent = (%d, %v), want (0, nil)", rem, err)
	}

	// C1 RECREATE PROOF: Recreating the exact same tenant/workspace identity MUST NOT see old confidential.txt!
	resp = doReq(eng2, http.MethodPost, "/composable/workspaces", `{"id":"ws-life","capabilities":["coding"]}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("recreate workspace after erase status=%d body=%s", resp.Code, resp.Body.String())
	}
	if _, err := os.Stat(secretFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CRITICAL C1 violation: recreated workspace inherited old confidential.txt! err=%v", err)
	}

	// H10 & H11: Real quota ledger & usage meter stayed consistent with zero errors!
	if q2 := ledger2.Snapshot(); !q2.StoreHealthy || q2.ClusterUsage.Workspaces != 1 {
		t.Fatalf("unexpected quota snapshot after recreate: %+v", q2)
	}
	if m2 := meter2.Stats(); !m2.StoreHealthy || m2.LastSeq == 0 {
		t.Fatalf("expected recorded durable usage events across lifecycle, got %+v", m2)
	}

	// Verify receipt cryptographically!
	if err := erasure.VerifyReceipt(erasure.Receipt{
		ReceiptID:           rDTO.ReceiptID,
		TenantID:            "tenant-a",
		WorkspaceID:         rDTO.WorkspaceID,
		WorkspaceGeneration: rDTO.WorkspaceGeneration,
		StoragePrefix:       "tenant-a/" + rDTO.WorkspaceID,
		RequestedBy:         rDTO.RequestedBy,
		State:               erasure.State(rDTO.State),
		VolumesRemoved:      rDTO.VolumesRemoved,
		SnapshotsRemoved:    rDTO.SnapshotsRemoved,
		KMSShredded:         rDTO.KMSShredded,
		RemainingVolumes:    rDTO.RemainingVolumes,
		RemainingSnapshots:  rDTO.RemainingSnapshots,
		CompletedAt:         rDTO.CompletedAt,
		DigestSHA256:        rDTO.DigestSHA256,
	}); err != nil {
		t.Fatalf("VerifyReceipt failed: %v", err)
	}

	resp = doReq(eng2, http.MethodGet, "/composable/workspaces/ws-life/erasure", "")
	if resp.Code != http.StatusOK || !bytes.Contains(resp.Body.Bytes(), []byte(rDTO.DigestSHA256)) {
		t.Fatalf("GET erasure status=%d body=%s", resp.Code, resp.Body.String())
	}
	_ = mgr1
}

func TestInitComposableLifecycleRejectsUnsupportedPurgeMissingLeafSymlinkAliasAndDisabledRoutes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	symDir := filepath.Join(dir, "sym")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	mgr, wsMgr, _, _, _, closeStack := newRealPOSIXTestStack(t, dir)
	defer func() { _ = closeStack() }()

	// C1: Reject enabling erasure when storage backend lacks physical purge support (storagePurger == nil).
	if _, err := initComposableLifecycle(ctx, &config.ComposableConfig{
		Enabled: true,
		Erasure: config.ComposableErasureConfig{
			Enabled:           true,
			StateFile:         filepath.Join(realDir, "erase.json"),
			ReceiptsFile:      filepath.Join(realDir, "receipts.jsonl"),
			MaxRetainedErased: 64,
		},
	}, nil, nil, nil, nil, mgr, nil); err == nil || !strings.Contains(err.Error(), "physical purge") {
		t.Fatalf("expected C1 fail-closed error without physical storage purger, got %v", err)
	}

	// M5: Reject aliasing through symlinked parent directory even when leaf files do NOT exist yet!
	if _, err := initComposableLifecycle(ctx, &config.ComposableConfig{
		Enabled: true,
		Quota:   config.ComposableQuotaConfig{Enabled: true, StateFile: filepath.Join(realDir, "shared.json")},
		Hibernation: config.ComposableHibernationConfig{
			Enabled:        true,
			StateFile:      filepath.Join(symDir, "shared.json"),
			LockTTLSeconds: 60,
		},
	}, nil, nil, nil, nil, mgr, wsMgr); err == nil || !strings.Contains(err.Error(), "alias") {
		t.Fatalf("expected M5 missing-leaf symlink parent alias rejection, got %v", err)
	}

	// L2: When Hibernation/Erasure are nil on ComposableDeps, lifecycle routes MUST NOT be registered (404)!
	credsFile := filepath.Join(dir, "creds-l2.json")
	tokSum := sha256.Sum256([]byte("tok-l2"))
	_ = os.WriteFile(credsFile, []byte(`{"version":1,"principals":[{"subject":"alice","tenant_id":"tenant-a","token_sha256":"`+hex.EncodeToString(tokSum[:])+`","scopes":["composable:read","composable:rw"]}]}`), 0o600)
	auth, err := middleware.LoadLocalAuthenticator(credsFile)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}
	eng := gonic.New()
	eng.Use(middleware.RequireLocalAuth(auth))
	eng.Use(middleware.Response(false))
	router.InitWithComposable(eng, nil, &router.ComposableDeps{Manager: mgr})
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/composable/workspaces/ws-1/hibernate"},
		{http.MethodPost, "/composable/workspaces/ws-1/hydrate"},
		{http.MethodGet, "/composable/workspaces/ws-1/hibernation"},
		{http.MethodPost, "/composable/workspaces/ws-1/erase"},
		{http.MethodGet, "/composable/workspaces/ws-1/erasure"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer tok-l2")
		rec := httptest.NewRecorder()
		eng.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected L2 404 when lifecycle disabled for %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}
}

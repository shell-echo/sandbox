//go:build !nofleet

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/solosource"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

func TestComposableQuotaAndMeteringEndToEndDurabilityAndFleetProjection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	quotaPath := filepath.Join(dir, "quota.json")
	walPath := filepath.Join(dir, "usage.wal.jsonl")
	storePath := filepath.Join(dir, "composable-store.json")

	compCfg := &config.ComposableConfig{
		Enabled: true,
		Quota: config.ComposableQuotaConfig{
			Enabled:               true,
			StateFile:             quotaPath,
			ReservationTTLSeconds: 60,
			MaxRetainedReleased:   128,
			Cluster: config.ComposableQuotaTierLimits{
				MaxWorkspaces:  2,
				MaxNanoCPUs:    8_000_000_000,
				MaxMemoryBytes: 8 << 30,
				MaxGUISlots:    1,
			},
			DefaultTenant: config.ComposableQuotaTierLimits{
				MaxWorkspaces:  2,
				MaxNanoCPUs:    8_000_000_000,
				MaxMemoryBytes: 8 << 30,
				MaxGUISlots:    1,
			},
			DefaultPrincipal: config.ComposableQuotaTierLimits{
				MaxWorkspaces:  2,
				MaxNanoCPUs:    8_000_000_000,
				MaxMemoryBytes: 8 << 30,
				MaxGUISlots:    1,
			},
			DefaultWorkspace: config.ComposableQuotaTierLimits{
				MaxWorkspaces:  1,
				MaxNanoCPUs:    4_000_000_000,
				MaxMemoryBytes: 4 << 30,
				MaxGUISlots:    1,
			},
		},
		Metering: config.ComposableMeteringConfig{
			Enabled:                  true,
			WALFile:                  walPath,
			MaxPendingEvents:         128,
			MaxDedupeKeys:            512,
			AllowPartialTailRecovery: true,
		},
	}

	presets := composable.DefaultPresets("1000:1000")
	for _, k := range []string{composable.PresetCoding, composable.PresetBrowser} {
		sp := presets[k]
		sp.Enabled = true
		sp.WorkspaceMountMode = composable.MountNone
		presets[k] = sp
	}
	reg, err := composable.Compile(composable.CompileInput{Presets: presets})
	if err != nil {
		t.Fatal(err)
	}

	buildStack := func(drv composable.DirectSlotDriver) (*composable.Manager, func()) {
		st, err := composable.OpenStore(storePath)
		if err != nil {
			t.Fatal(err)
		}
		alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
			Registry:     reg,
			DirectDriver: drv,
		})
		if err != nil {
			t.Fatal(err)
		}
		ledger, meter, metrics, err := initComposableQuotaAndMetering(ctx, compCfg, nil, nil, nil)
		if err != nil {
			t.Fatalf("initComposableQuotaAndMetering: %v", err)
		}
		mgr, err := composable.NewManager(nil,
			composable.WithRegistry(reg),
			composable.WithStore(st),
			composable.WithRichAllocator(alloc),
			composable.WithQuotaController(&quotaLedgerAdapter{ledger: ledger}),
			composable.WithUsageSink(&usageMeterAdapter{meter: meter}),
			composable.WithLifecycleMetrics(metrics),
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.Recover(ctx); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		cleanup := func() {
			_ = meter.Close()
			_ = ledger.Close()
			_ = st.Close()
		}
		return mgr, cleanup
	}

	drv := newMemoryDirectSlotDriver()
	mgr1, close1 := buildStack(drv)

	ws1, err := mgr1.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-durable-1",
		OwnerSubject: "alice-secret",
		TenantID:     "tenant-secret-xyz",
		Capabilities: []composable.Capability{composable.CapabilityCoding, composable.CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws1: %v", err)
	}
	// Verify Fleet solosource projects sanitized Overview.Quota WITHOUT leaking raw tenant/workspace IDs!
	src, err := solosource.New(solosource.Options{Manager: mgr1, RuntimeDriver: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{StaleAfter: time.Minute}, []fleet.InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(ctx)
	ov := proj.Overview()
	if ov.Quota == nil || !ov.Quota.Available || !ov.Quota.Healthy || ov.Quota.ClusterUsage.Workspaces != 1 || ov.Quota.ClusterUsage.GUISlots != 1 || ov.Quota.ClusterLimits.MaxGUISlots != 1 {
		t.Fatalf("unexpected Fleet Overview.Quota: %+v", ov.Quota)
	}
	rawOverview, _ := json.Marshal(ov)
	for _, secret := range []string{"tenant-secret-xyz", "alice-secret", "ws-durable-1"} {
		if strings.Contains(string(rawOverview), secret) {
			t.Fatalf("Fleet Overview leaked secret %q: %s", secret, string(rawOverview))
		}
	}

	// Simulate process restart with the same persisted store + quota + WAL files!
	close1()
	mgr2, close2 := buildStack(drv)
	defer close2()

	// After restart, GUI quota (1/1) is STILL enforced because ws-durable-1 survived recovery!
	if _, err := mgr2.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-durable-2",
		OwnerSubject: "bob",
		TenantID:     "tenant-other",
		Capabilities: []composable.Capability{composable.CapabilityBrowser},
	}); !errors.Is(err, composable.ErrCapacityExceeded) {
		t.Fatalf("expected post-restart GUI quota rejection, got %v", err)
	}

	// Destroy ws-durable-1 -> releases quota AND writes durable usage events to WAL!
	if err := mgr2.DestroyWorkspaceForTenant(ctx, "tenant-secret-xyz", "ws-durable-1", ws1.Generation); err != nil {
		t.Fatalf("DestroyWorkspaceForTenant: %v", err)
	}
	close2()

	// M7/H3: Missing durable file path (with memory repo) and path aliasing MUST fail closed!
	noFileCfg := *compCfg
	noFileCfg.Quota.StateFile = ""
	if _, _, _, err := initComposableQuotaAndMetering(ctx, &noFileCfg, nil, nil, nil); err == nil {
		t.Fatal("expected fail-closed error when quota.enabled=true without durable state_file (M7)")
	}
	aliasCfg := *compCfg
	aliasCfg.Metering.WALFile = quotaPath
	if _, _, _, err := initComposableQuotaAndMetering(ctx, &aliasCfg, nil, nil, nil); err == nil {
		t.Fatal("expected fail-closed error when metering.wal_file aliases quota.state_file (H3/M7)")
	}

	// Re-open UsageMeter WAL directly and verify durable usage records + HTTP cursor drain/ack (M3)!
	_, meter3, _, err := initComposableQuotaAndMetering(ctx, compCfg, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = meter3.Close() }()
	recs, _, _ := meter3.ReadAfter(0, 10)
	if len(recs) != 2 {
		t.Fatalf("expected 2 durable usage records (coding + browser) in WAL after restart, got %d", len(recs))
	}

	// M3: Verify GET /composable/metering/events & POST /composable/metering/ack enforce composable:metering scope!
	tenantTok := "tenant-ordinary-token-0123456789abcdef"
	collectorTok := "collector-metering-token-9876543210abcd"
	shaHex := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	authPath := filepath.Join(dir, "local-metering-auth.json")
	if err := os.WriteFile(authPath, []byte(fmt.Sprintf(`{"version":1,"principals":[
		{"subject":"dev","tenant_id":"t1","token_sha256":%q,"scopes":["composable:read","composable:rw"]},
		{"subject":"collector","tenant_id":"system","token_sha256":%q,"scopes":["composable:metering"]}
	]}`, shaHex(tenantTok), shaHex(collectorTok))), 0o600); err != nil {
		t.Fatal(err)
	}
	localAuth, err := middleware.LoadLocalAuthenticator(authPath)
	if err != nil {
		t.Fatal(err)
	}
	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(localAuth))
	engine.Use(middleware.Response(true))
	router.InitWithComposable(engine, nil, &router.ComposableDeps{
		Manager:  mgr2,
		Metering: &usageMeterAdapter{meter: meter3},
	})

	// Ordinary tenant token MUST get 403 on metering drain/ack!
	reqDeny := httptest.NewRequest(http.MethodGet, "/composable/metering/events", nil)
	reqDeny.Header.Set("Authorization", "Bearer "+tenantTok)
	rrDeny := httptest.NewRecorder()
	engine.ServeHTTP(rrDeny, reqDeny)
	if rrDeny.Code != http.StatusForbidden {
		t.Fatalf("ordinary tenant GET /composable/metering/events got %d want 403", rrDeny.Code)
	}

	// Collector token with composable:metering drains 2 records and acknowledges up to seq 2!
	reqDrain := httptest.NewRequest(http.MethodGet, "/composable/metering/events?after_seq=0&limit=10", nil)
	reqDrain.Header.Set("Authorization", "Bearer "+collectorTok)
	rrDrain := httptest.NewRecorder()
	engine.ServeHTTP(rrDrain, reqDrain)
	if rrDrain.Code != http.StatusOK || !strings.Contains(rrDrain.Body.String(), `"next_seq":2`) {
		t.Fatalf("collector drain got %d body=%s", rrDrain.Code, rrDrain.Body.String())
	}

	reqAck := httptest.NewRequest(http.MethodPost, "/composable/metering/ack", strings.NewReader(`{"ack_seq":2}`))
	reqAck.Header.Set("Authorization", "Bearer "+collectorTok)
	reqAck.Header.Set("Content-Type", "application/json")
	rrAck := httptest.NewRecorder()
	engine.ServeHTTP(rrAck, reqAck)
	if rrAck.Code != http.StatusOK || !strings.Contains(rrAck.Body.String(), `"pending_events":0`) {
		t.Fatalf("collector ack got %d body=%s", rrAck.Code, rrAck.Body.String())
	}
}

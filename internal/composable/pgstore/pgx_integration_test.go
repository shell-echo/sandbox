//go:build integration

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

const pgstoreIntegrationImage = "postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5"

func startRealPostgres18(t *testing.T, ctx context.Context) (*pgxpool.Pool, int) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker binary unavailable")
	}
	name := fmt.Sprintf("sandbox-pgstore-pg18-%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanCtx, "docker", "rm", "-fv", name).Run()
	})

	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", name,
		"--restart=no", "--memory=512m", "--cpus=1", "--pids-limit=128",
		"-p", "127.0.0.1::5432",
		"-e", "POSTGRES_DB=composable_ha",
		"-e", "POSTGRES_USER=postgres",
		"-e", "POSTGRES_PASSWORD=pgstore-test-secret",
		pgstoreIntegrationImage,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("start postgres:18-alpine container: %v: %s", err, out)
	}

	portOut, err := exec.CommandContext(ctx, "docker", "port", name, "5432/tcp").Output()
	if err != nil {
		t.Fatalf("inspect postgres port: %v", err)
	}
	_, port, err := net.SplitHostPort(strings.TrimSpace(string(portOut)))
	if err != nil {
		t.Fatalf("parse postgres port %q: %v", string(portOut), err)
	}

	dsn := fmt.Sprintf("postgres://postgres:pgstore-test-secret@127.0.0.1:%s/composable_ha?sslmode=disable", port)
	var pool *pgxpool.Pool
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		cfg, pErr := pgxpool.ParseConfig(dsn)
		if pErr != nil {
			t.Fatalf("ParseConfig: %v", pErr)
		}
		cfg.MaxConns = 8
		p, cErr := pgxpool.NewWithConfig(ctx, cfg)
		if cErr == nil {
			pingCtx, pingCancel := context.WithTimeout(ctx, 2*time.Second)
			err = p.Ping(pingCtx)
			pingCancel()
			if err == nil {
				pool = p
				break
			}
			p.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	if pool == nil {
		logs, _ := exec.CommandContext(ctx, "docker", "logs", name).CombinedOutput()
		t.Fatalf("postgres:18-alpine did not become ready in time; logs:\n%s", string(logs))
	}
	t.Cleanup(pool.Close)

	var serverVersionNum int
	if err := pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&serverVersionNum); err != nil {
		t.Fatalf("query server_version_num: %v", err)
	}
	return pool, serverVersionNum
}

func TestPGXBackendRealPostgres18EndToEnd(t *testing.T) {
	if os.Getenv("SANDBOX_PGSTORE_INTEGRATION") != "1" && os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_PGSTORE_INTEGRATION=1 or SANDBOX_DOCKER_INTEGRATION=1 to run real PostgreSQL 18 pgstore integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pool, verNum := startRealPostgres18(t, ctx)
	if verNum < 180000 || verNum >= 190000 {
		t.Fatalf("expected PostgreSQL 18 (180000..189999), got server_version_num=%d", verNum)
	}
	t.Logf("verified live PostgreSQL server_version_num=%d", verNum)

	repA, err := New(pool, Config{StoreKey: "pg18-cluster", ReplicaID: "replica-a"})
	if err != nil {
		t.Fatalf("New(repA): %v", err)
	}
	repB, err := New(pool, Config{StoreKey: "pg18-cluster", ReplicaID: "replica-b"})
	if err != nil {
		t.Fatalf("New(repB): %v", err)
	}
	defer repA.Close()
	defer repB.Close()

	// 1. Concurrent EnsureSchema across replicas MUST serialize cleanly via pg_advisory_xact_lock (H-8).
	var schemaWG sync.WaitGroup
	schemaErrs := make(chan error, 4)
	for _, s := range []*Store{repA, repB, repA, repB} {
		schemaWG.Add(1)
		go func(st *Store) {
			defer schemaWG.Done()
			schemaErrs <- st.EnsureSchema(ctx)
		}(s)
	}
	schemaWG.Wait()
	close(schemaErrs)
	for err := range schemaErrs {
		if err != nil {
			t.Fatalf("concurrent EnsureSchema failed on PostgreSQL 18: %v", err)
		}
	}

	// 2. Workspace leases: DB clock_timestamp(), monotonic fence across release/re-acquire,
	//    same-replica conflict rejection, and expired renew rejection (C-6, C-7, H01).
	lease1, err := repA.AcquireWorkspaceLease(ctx, "tenant-pg18", "ws-1", 400*time.Millisecond)
	if err != nil || lease1.Fence != 1 {
		t.Fatalf("AcquireWorkspaceLease(1) = (%+v, %v), want Fence=1", lease1, err)
	}
	if _, err := repA.AcquireWorkspaceLease(ctx, "tenant-pg18", "ws-1", time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict on same replica concurrent acquire, got %v", err)
	}
	if _, err := repB.AcquireWorkspaceLease(ctx, "tenant-pg18", "ws-1", time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict on peer replica acquire, got %v", err)
	}
	if err := repA.ReleaseWorkspaceLease(ctx, lease1); err != nil {
		t.Fatalf("ReleaseWorkspaceLease(1): %v", err)
	}
	lease2, err := repB.AcquireWorkspaceLease(ctx, "tenant-pg18", "ws-1", 250*time.Millisecond)
	if err != nil || lease2.Fence != 2 {
		t.Fatalf("AcquireWorkspaceLease(after release) = (%+v, %v), want monotonic Fence=2", lease2, err)
	}
	// Wait past lease2 TTL -> renewing expired lease MUST fail with ErrStaleFence!
	time.Sleep(350 * time.Millisecond)
	if _, err := repB.RenewWorkspaceLease(ctx, lease2, time.Second); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("expected ErrStaleFence renewing expired lease on PG18, got %v", err)
	}
	lease3, err := repA.AcquireWorkspaceLease(ctx, "tenant-pg18", "ws-1", 2*time.Second)
	if err != nil || lease3.Fence != 3 {
		t.Fatalf("AcquireWorkspaceLease(after expiry) = (%+v, %v), want Fence=3", lease3, err)
	}
	if err := repA.ReleaseWorkspaceLease(ctx, lease3); err != nil {
		t.Fatalf("ReleaseWorkspaceLease(3): %v", err)
	}

	// 3. Single-flight operations: exact constraint distinction, cancel barrier, and expired completion guard (H-9).
	op1, err := repA.StartSingleFlightOp(ctx, OperationRecord{
		OperationID:         "op-pg18-1",
		TenantID:            "tenant-pg18",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 1,
		CapabilityID:        "browser",
	}, 2*time.Second)
	if err != nil {
		t.Fatalf("StartSingleFlightOp(op1): %v", err)
	}
	if _, err := repB.StartSingleFlightOp(ctx, OperationRecord{
		OperationID:         "op-pg18-2",
		TenantID:            "tenant-pg18",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 1,
		CapabilityID:        "browser",
	}, 2*time.Second); !errors.Is(err, ErrOperationInFlight) {
		t.Fatalf("expected ErrOperationInFlight on duplicate active capability, got %v", err)
	}
	// Duplicate operation_id on a DIFFERENT capability MUST map to ErrDuplicateOperationID, not ErrOperationInFlight!
	if _, err := repB.StartSingleFlightOp(ctx, OperationRecord{
		OperationID:         "op-pg18-1",
		TenantID:            "tenant-pg18",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 1,
		CapabilityID:        "vscode",
	}, 2*time.Second); !errors.Is(err, ErrDuplicateOperationID) {
		t.Fatalf("expected ErrDuplicateOperationID on reused primary key, got %v", err)
	}
	canceled, err := repB.RequestCancelWorkspaceOps(ctx, "tenant-pg18", "ws-1", 1)
	if err != nil || canceled != 1 {
		t.Fatalf("RequestCancelWorkspaceOps = (%d, %v), want (1, nil)", canceled, err)
	}
	if flag, err := repA.IsOperationCancelRequested(ctx, op1.OperationID); err != nil || !flag {
		t.Fatalf("IsOperationCancelRequested = (%v, %v), want (true, nil)", flag, err)
	}
	if err := repA.CompleteSingleFlightOp(ctx, op1, "aborted"); err != nil {
		t.Fatalf("CompleteSingleFlightOp(op1): %v", err)
	}
	if n, err := repB.CountActiveWorkspaceOps(ctx, "tenant-pg18", "ws-1", 1); err != nil || n != 0 {
		t.Fatalf("CountActiveWorkspaceOps after complete = (%d, %v), want (0, nil)", n, err)
	}

	// 4. Slot pins backed by PG clock_timestamp().
	if err := repA.AcquireSlotPin(ctx, "slot-pg18", 1, "holder-a", 250*time.Millisecond); err != nil {
		t.Fatalf("AcquireSlotPin: %v", err)
	}
	if pinned, err := repB.HasActiveSlotPins(ctx, "slot-pg18", 1); err != nil || !pinned {
		t.Fatalf("HasActiveSlotPins(active) = (%v, %v), want (true, nil)", pinned, err)
	}
	time.Sleep(350 * time.Millisecond)
	if pinned, err := repB.HasActiveSlotPins(ctx, "slot-pg18", 1); err != nil || pinned {
		t.Fatalf("HasActiveSlotPins(expired) = (%v, %v), want (false, nil)", pinned, err)
	}

	// 5. Outbox FOR UPDATE SKIP LOCKED + claimAttempts fencing (M03).
	if err := repA.EnqueueCompensation(ctx, "quota_release", "pg18-dedupe-1", map[string]string{"slot": "slot-pg18"}); err != nil {
		t.Fatalf("EnqueueCompensation(1): %v", err)
	}
	if err := repB.EnqueueCompensation(ctx, "quota_release", "pg18-dedupe-1", map[string]string{"slot": "slot-pg18"}); err != nil {
		t.Fatalf("EnqueueCompensation(dup): %v", err)
	}
	batchA, err := repA.ClaimCompensations(ctx, 10, 5*time.Second)
	if err != nil || len(batchA) != 1 || batchA[0].Attempts != 1 {
		t.Fatalf("ClaimCompensations(A) = (%+v, %v)", batchA, err)
	}
	batchB, err := repB.ClaimCompensations(ctx, 10, 5*time.Second)
	if err != nil || len(batchB) != 0 {
		t.Fatalf("ClaimCompensations(B while leased) = (%+v, %v), want 0", batchB, err)
	}
	if err := repA.CompleteCompensation(ctx, batchA[0].ID, batchA[0].Attempts+1); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("CompleteCompensation(stale attempts) = %v, want ErrStaleFence", err)
	}
	if err := repA.CompleteCompensation(ctx, batchA[0].ID, batchA[0].Attempts); err != nil {
		t.Fatalf("CompleteCompensation(valid): %v", err)
	}

	// 6. Full dual-replica composable.Manager with WithHACoordinator against real PG 18!
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding:  {Enabled: boolPtr(true)},
			composable.PresetBrowser: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	alloc := &fakeHAAllocator{}
	mgrA, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStateStore(repA),
		composable.WithHACoordinator(repA.HACoordinator()),
		composable.WithRichAllocator(alloc),
		composable.WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager(A): %v", err)
	}
	mgrB, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStateStore(repB),
		composable.WithHACoordinator(repB.HACoordinator()),
		composable.WithRichAllocator(alloc),
		composable.WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager(B): %v", err)
	}
	if err := mgrA.Recover(ctx); err != nil {
		t.Fatalf("mgrA.Recover: %v", err)
	}
	if err := mgrB.Recover(ctx); err != nil {
		t.Fatalf("mgrB.Recover: %v", err)
	}

	ws, err := mgrA.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-live-pg18",
		TenantID:     "tenant-pg18",
		OwnerSubject: "alice",
		Capabilities: []composable.Capability{composable.PresetCoding},
	})
	if err != nil {
		t.Fatalf("mgrA.CreateWorkspace: %v", err)
	}
	if _, err := mgrB.AttachSlotForTenant(ctx, "tenant-pg18", ws.ID, ws.Generation, composable.PresetBrowser); err != nil {
		t.Fatalf("mgrB.AttachSlotForTenant(browser): %v", err)
	}
	snapA, err := mgrA.SnapshotForTenant("tenant-pg18", ws.ID)
	if err != nil {
		t.Fatalf("mgrA.SnapshotForTenant: %v", err)
	}
	if _, ok := snapA.Slots[composable.PresetBrowser]; !ok {
		t.Fatalf("replica A did not observe browser slot attached via PG 18: %+v", snapA.Slots)
	}
	// Verify fenced slot update is a safe no-op on wrong generation.
	bSlot := snapA.Slots[composable.PresetBrowser]
	if err := repA.MarkSlotStateFenced(ctx, lifecycle.SlotFence{
		TenantID:            "tenant-pg18",
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		CapabilityID:        composable.PresetBrowser,
		SlotID:              bSlot.SlotID,
		SlotGeneration:      bSlot.SlotGeneration + 5,
	}, composable.SlotStateUpdate{State: composable.SlotRemoving}); err != nil {
		t.Fatalf("MarkSlotStateFenced(stale): %v", err)
	}
	if err := mgrB.DestroyWorkspaceForTenant(ctx, "tenant-pg18", ws.ID, ws.Generation); err != nil {
		t.Fatalf("mgrB.DestroyWorkspaceForTenant: %v", err)
	}
}

package composable_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressrelay"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
	"github.com/shell-echo/sandbox/storage/workspace/volumes"
)

// TestPlatformNegativeSecurityAcceptanceMatrix implements the 4 mandatory
// platform-level negative security gates defined in ADR 0057 / ADR 0058:
//  1. Cross-tenant same-path isolation on identical workspace file paths.
//  2. Mismatched tenant/node volume bind rejection prior to workload launch.
//  3. Valid-credential cross-tenant object-ID swap denial under SigV4 session policy.
//  4. Mid-transfer cancellation & policy tightening tearing down active tunnels.
func TestPlatformNegativeSecurityAcceptanceMatrix(t *testing.T) {
	ctx := context.Background()

	// Gate 1: Cross-tenant same-path isolation (/mnt/user-data/orders.csv).
	posixRoot := t.TempDir()
	uidGid := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	backend, err := posix.New(posix.Config{Root: posixRoot, RequireMount: false, WorkloadUser: uidGid})
	if err != nil {
		t.Fatalf("posix.New: %v", err)
	}
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	wsMgr, err := workspace.NewManager("neg-ns", backend, reg)
	if err != nil {
		t.Fatalf("workspace.NewManager: %v", err)
	}
	capReg, err := composable.Compile(composable.CompileInput{})
	if err != nil {
		t.Fatalf("composable.Compile: %v", err)
	}
	snapStore, err := composable.OpenSnapshotStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSnapshotStore: %v", err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(capReg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSessionHook(&posixSessionHook{mgr: wsMgr}),
		composable.WithSnapshotSupport(&posixSnapshotter{mgr: wsMgr}, snapStore),
	)
	if err != nil {
		t.Fatalf("composable.NewManager: %v", err)
	}
	wsA, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{ID: "ws-shared-name", TenantID: "tenant-alpha", Capabilities: []composable.Capability{composable.CapabilityCoding}})
	if err != nil {
		t.Fatalf("CreateWorkspace A: %v", err)
	}
	wsB, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{ID: "ws-shared-name", TenantID: "tenant-beta", Capabilities: []composable.Capability{composable.CapabilityCoding}})
	if err != nil {
		t.Fatalf("CreateWorkspace B: %v", err)
	}
	planA, err := wsMgr.AttachSessionMember(ctx, wsA.SessionID, "slot-alpha", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	planB, err := wsMgr.AttachSessionMember(ctx, wsB.SessionID, "slot-beta", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if planA.Source == planB.Source {
		t.Fatalf("cross-tenant physical storage collision: both mapped to %q", planA.Source)
	}
	if err := os.WriteFile(filepath.Join(planA.Source, "orders.csv"), []byte("alpha-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planB.Source, "orders.csv"), []byte("beta-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotB, err := os.ReadFile(filepath.Join(planB.Source, "orders.csv"))
	if err != nil || string(gotB) != "beta-only" {
		t.Fatalf("tenant-beta saw wrong data: %q err=%v", string(gotB), err)
	}

	// Gate 2: Mismatched tenant or node volume bind rejected BEFORE launch.
	volReg := volumes.NewRegistry(nil)
	if _, err := volReg.Create(volumes.Volume{
		ID: "vol-alpha", TenantID: "tenant-alpha", ReadOnly: true, PinToOrigin: true, OriginNodeID: "node-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := volReg.Mount("vol-alpha", "tenant-beta", "node-1", "sbx-beta", "/mnt/data", true); !errors.Is(err, volumes.ErrVolumeNotFound) {
		t.Fatalf("expected cross-tenant volume mount rejected, got %v", err)
	}
	if _, err := volReg.Mount("vol-alpha", "tenant-alpha", "node-2", "sbx-alpha", "/mnt/data", true); !errors.Is(err, volumes.ErrNodeAffinityDenied) {
		t.Fatalf("expected mismatched origin node rejected, got %v", err)
	}

	// Gate 3: Cross-tenant object-ID swap under valid cloud credentials fails closed.
	signer, err := egressrelay.NewSigV4RequestSigner(
		egressrelay.SigV4SessionPolicy{
			AllowedHost:         "s3.us-east-1.amazonaws.com",
			Region:              "us-east-1",
			Service:             "s3",
			AllowedMethods:      []string{"GET"},
			AllowedPathPrefixes: []string{"/prod-bucket/tenant-alpha/"},
		},
		&egressrelay.StaticCloudCredentials{
			SourceID: "sts-alpha",
			Creds:    egressrelay.CloudSTSCredentials{AccessKeyID: "AKIA_TEST", SecretAccessKey: "SECRET_TEST"},
		},
		time.Now,
	)
	if err != nil {
		t.Fatal(err)
	}
	swapReq, _ := http.NewRequest(http.MethodGet, "https://s3.us-east-1.amazonaws.com/prod-bucket/tenant-beta/orders.csv", nil)
	if err := signer.ReSignRequest(ctx, swapReq, nil); !errors.Is(err, egressrelay.ErrSessionPolicyDenied) {
		t.Fatalf("expected ErrSessionPolicyDenied on cross-tenant object-ID swap, got %v", err)
	}

	// Gate 4: Mid-transfer revocation immediately tears down active egress tunnels.
	tReg := egresscore.NewTunnelRegistry(16)
	var tunnelClosed atomic.Bool
	target := egresscore.Target{LeaseID: "lease-neg-1", TenantID: "tenant-alpha", Generation: 1, Fence: 1}
	if _, err := tReg.Register(target, 4, func() { tunnelClosed.Store(true) }); err != nil {
		t.Fatalf("Register tunnel: %v", err)
	}
	receipt := tReg.Revoke(target, egresscore.ReasonLeaseRevoked)
	if receipt.ClosedTunnels != 1 || !tunnelClosed.Load() {
		t.Fatalf("expected immediate tunnel teardown on revoke, receipt=%+v closed=%v", receipt, tunnelClosed.Load())
	}
	if _, err := tReg.Register(target, 4, func() {}); !errors.Is(err, egresscore.ErrRevoked) {
		t.Fatalf("expected post-revoke retry rejected with ErrRevoked, got %v", err)
	}
}

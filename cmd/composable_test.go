package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/uds"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

func writeTestAuthFile(t *testing.T) string {
	t.Helper()
	sum := sha256.Sum256([]byte("test-bearer-token"))
	raw, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "dev-user",
				"tenant_id":    "tenant-1",
				"token_sha256": hex.EncodeToString(sum[:]),
				"scopes":       []string{middleware.ScopeInstancesAdmin, middleware.ScopeComposableRd, middleware.ScopeComposableRW, middleware.ScopeComposableGrt},
			},
		},
	})
	path := filepath.Join(t.TempDir(), "local-auth.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewComposableRuntimeFailClosedGuards(t *testing.T) {
	ctx := context.Background()
	credPath := writeTestAuthFile(t)
	enabled := true

	baseServer := &config.ServerConfig{
		APIAuth: config.LocalAPIAuthConfig{
			Mode:            config.LocalAPIAuthBearerFile,
			CredentialsFile: credPath,
		},
	}
	baseComp := &config.ComposableConfig{
		Enabled:                 true,
		DefaultWorkloadUser:     "1000:1000",
		MaxTotalSlots:           8,
		MaxTotalMemoryBytes:     4 << 30,
		MaxWorkspaceSlots:       4,
		MaxWorkspaceMemoryBytes: 2 << 30,
	}

	// 1. Production mode MUST reject Local Composable runtime.
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationProductionMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryMemoryDriver},
		nil, nil, nil, baseComp, fake.NewDriver(), nil,
	); err == nil || !strings.Contains(err.Error(), "production mode") {
		t.Fatalf("expected production fail-closed error, got %v", err)
	}

	// 2. Missing server.api_auth MUST fail closed when composable.enabled=true.
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{},
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryMemoryDriver},
		nil, nil, nil, baseComp, fake.NewDriver(), nil,
	); err == nil || !strings.Contains(err.Error(), "bearer_file") {
		t.Fatalf("expected missing bearer_file auth error, got %v", err)
	}

	// 3. Enabled web capability (vscode) without gateway.enabled MUST fail closed.
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryMemoryDriver},
		nil, nil,
		map[string]config.CapabilityConfig{"vscode": {Enabled: &enabled}},
		baseComp, fake.NewDriver(), nil,
	); err == nil || !strings.Contains(err.Error(), "gateway.enabled") {
		t.Fatalf("expected gateway.enabled requirement error, got %v", err)
	}

	// 3b. Enabled UDS Web Gateway with isolated OCI runtime (gVisor/Kata) MUST fail closed
	// because SO_PEERCRED requires host-kernel PID namespace alignment.
	gwComp := *baseComp
	gwComp.Gateway.Enabled = true
	gwComp.Gateway.Port = 18085
	gwComp.UDS.SocketRoot = filepath.Join(t.TempDir(), "uds")
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{
			Driver: config.RuntimeDockerDriver,
			Docker: config.RuntimeDockerConfig{
				User:       "1000:1000",
				OCIRuntime: "runsc",
			},
		},
		&config.RepositoryConfig{Driver: config.RepositoryMemoryDriver},
		nil, nil, nil, &gwComp, fake.NewDriver(), nil,
	); err == nil || !strings.Contains(err.Error(), "SO_PEERCRED") {
		t.Fatalf("expected SO_PEERCRED fail-closed error for runsc + UDS gateway, got %v", err)
	}

	// 4. Valid non-web composable runtime (coding only, vscode/jupyter disabled) initializes cleanly.
	asm, closeFn, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryMemoryDriver},
		nil, nil, nil, baseComp, fake.NewDriver(), nil,
	)
	if err != nil {
		t.Fatalf("expected valid non-web composable runtime, got %v", err)
	}
	defer func() { _ = closeFn() }()
	if asm.auth == nil || asm.deps == nil || asm.deps.Manager == nil || asm.gateway != nil {
		t.Fatalf("unexpected assembly: %+v", asm)
	}
}

// P0-6, P0-C, P1-G regression test:
//   - Disabling Web capabilities without SocketRoot MUST fail closed when a
//     persisted slot carries SocketRelDir (no typed-nil panic, no silent record loss).
//   - Disabling Web capabilities WITH SocketRoot cleans up the real leaf UDS dir.
//   - Disabling Composable entirely with fake driver and historical slots fails closed.
//   - Production mode with historical store file fails closed BEFORE mutating state.
func TestRestartAfterDisablingWebAndComposableDoesNotPanicOnTypedNilUDS(t *testing.T) {
	ctx := context.Background()
	credPath := writeTestAuthFile(t)
	tmpRoot := t.TempDir()
	repoFile := filepath.Join(tmpRoot, "instances.json")
	storePath := repoFile + ".composable-state.json"

	// Seed persisted composable state with a historical vscode slot that has a SocketRelDir.
	seed := `{
  "version": 1,
  "next_generation": {"ws-web": 1},
  "workspaces": [
    {
      "id": "ws-web",
      "tenant_id": "tenant-1",
      "generation": 1,
      "state": "ready",
      "next_slot_gen": 1,
      "slots": {
        "vscode": {
          "slot_id": "slot-vsc-old",
          "resource_kind": "composable-slot",
          "capability_id": "vscode",
          "workspace_id": "ws-web",
          "workspace_generation": 1,
          "slot_generation": 1,
          "spec_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
          "state": "ready",
          "memory_bytes": 1073741824,
          "socket_rel_dir": "0123456789abcdef/g1"
        }
      }
    }
  ]
}`
	if err := os.WriteFile(storePath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	baseServer := &config.ServerConfig{
		APIAuth: config.LocalAPIAuthConfig{
			Mode:            config.LocalAPIAuthBearerFile,
			CredentialsFile: credPath,
		},
	}

	// Case 1a (P0-6 + P0-C): Web capabilities disabled, UDS SocketRoot missing ->
	// MUST NOT panic on typed-nil interface AND MUST fail closed rather than
	// silently deleting the slot record with an uncleaned SocketRelDir.
	baseCompNoRoot := &config.ComposableConfig{
		Enabled:                 true,
		DefaultWorkloadUser:     "1000:1000",
		MaxTotalSlots:           8,
		MaxTotalMemoryBytes:     4 << 30,
		MaxWorkspaceSlots:       4,
		MaxWorkspaceMemoryBytes: 2 << 30,
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: repoFile}},
		nil, nil, nil, baseCompNoRoot, fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-C: expected fail-closed recovery error when persisted SocketRelDir has no SocketRoot cleaner")
	}

	// Case 1b (P0-03): Even when composable.enabled=true and socket_root is configured,
	// a non-Docker (fake) driver MUST fail closed if persisted historical workspaces
	// exist on disk (cannot prove historical Docker containers are gone) and MUST NOT
	// erase the persisted state file.
	if err := os.WriteFile(storePath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	shortTmp, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		shortTmp = "/tmp"
	}
	sockRoot, err := os.MkdirTemp(shortTmp, "sbx-uds-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockRoot) }()
	leafDir := filepath.Join(sockRoot, "0123456789abcdef", "g1")
	if err := os.MkdirAll(leafDir, 0o700); err != nil {
		t.Fatal(err)
	}

	baseCompWithRoot := *baseCompNoRoot
	baseCompWithRoot.DefaultWorkloadUser = fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	baseCompWithRoot.UDS.SocketRoot = sockRoot
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: repoFile}},
		nil, nil, nil, &baseCompWithRoot, fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-03: enabled mode with fake driver must fail closed when persisted historical workspaces exist")
	}
	preservedBytes, err := os.ReadFile(storePath)
	if err != nil || !strings.Contains(string(preservedBytes), "slot-vsc-old") {
		t.Fatalf("P0-03: persisted historical workspace was unexpectedly modified: %s", string(preservedBytes))
	}

	// Case 1c (P0-6): Verify UDS DirManager + DualSlotAllocator cleanup directly
	// removes the real leaf directory on disk during disabled-capability recovery
	// without typed-nil panic, and empty-store startup with fake driver succeeds.
	udsMgr, err := uds.NewDirManager(sockRoot, baseCompWithRoot.DefaultWorkloadUser)
	if err != nil {
		t.Fatalf("NewDirManager: %v", err)
	}
	regDisabled, err := composable.Compile(composable.CompileInput{
		Policy: composable.PolicyFromConfig(&baseCompWithRoot),
	})
	if err != nil {
		t.Fatal(err)
	}
	allocClean, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:     regDisabled,
		DirectDriver: newMemoryDirectSlotDriver(),
		SocketDirs:   udsMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	stClean, err := composable.OpenStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	mgrClean, err := composable.NewManager(nil,
		composable.WithRegistry(regDisabled),
		composable.WithStore(stClean),
		composable.WithRichAllocator(allocClean),
		composable.WithRuntimeReconciler(allocClean),
		composable.WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrClean.Recover(ctx); err != nil {
		t.Fatalf("Recover with real UDS DirManager: %v", err)
	}
	_ = stClean.Close()
	_ = allocClean.Close(ctx)
	if _, statErr := os.Stat(leafDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected historical UDS leaf dir removed from disk, stat err=%v", statErr)
	}

	// Clean empty store + disabled web caps + fake driver starts cleanly with zero panic.
	emptyRepo := filepath.Join(tmpRoot, "empty-instances.json")
	asmEmpty, closeEmpty, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: emptyRepo}},
		nil, nil, nil, baseCompNoRoot, fake.NewDriver(), nil,
	)
	if err != nil || asmEmpty.deps == nil {
		t.Fatalf("empty store enabled startup failed: asm=%+v err=%v", asmEmpty, err)
	}
	_ = closeEmpty()

	// Case 2 (P0-C): composable.enabled=false with non-Docker driver and historical
	// workspaces on disk MUST fail closed rather than silently confirming cleanup
	// against an empty in-memory driver.
	if err := os.WriteFile(storePath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: repoFile}},
		nil, nil, nil,
		&config.ComposableConfig{Enabled: false, DefaultWorkloadUser: "1000:1000"},
		fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-C: expected fail-closed error when composable.enabled=false with historical slots and non-Docker driver")
	}

	// Case 3 (P1-G): Production mode with composable.enabled=false and historical
	// state file MUST fail closed BEFORE running any recovery or modifying files.
	beforeBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationProductionMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: repoFile}},
		nil, nil, nil,
		&config.ComposableConfig{Enabled: false, DefaultWorkloadUser: "1000:1000"},
		fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P1-G: expected production mode to reject startup when legacy composable state file exists")
	}
	afterBytes, err := os.ReadFile(storePath)
	if err != nil || string(afterBytes) != string(beforeBytes) {
		t.Fatal("P1-G: production mode must not mutate legacy composable state file")
	}

	// Case 4 (P0-01): Production mode and disabled mode MUST fail closed when
	// storePath is a symlink (Lstat rejects symlinks) or stat fails with non-ErrNotExist.
	symlinkRepo := filepath.Join(tmpRoot, "sym-instances.json")
	symlinkStore := symlinkRepo + ".composable-state.json"
	if err := os.Symlink(storePath, symlinkStore); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationProductionMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: symlinkRepo}},
		nil, nil, nil,
		&config.ComposableConfig{Enabled: false, DefaultWorkloadUser: "1000:1000"},
		fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-01: production mode must reject symlinked composable state path")
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: symlinkRepo}},
		nil, nil, nil,
		&config.ComposableConfig{Enabled: false, DefaultWorkloadUser: "1000:1000"},
		fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-01: disabled mode must reject symlinked composable state path")
	}

	// Case 5 (P0-03): Persisted store containing ONLY quarantined records (0 workspaces)
	// MUST fail closed when running with non-Docker driver (both disabled and enabled)
	// so quarantined Docker container evidence is never wiped.
	quarantineOnlyRepo := filepath.Join(tmpRoot, "qonly-instances.json")
	quarantineOnlyStore := quarantineOnlyRepo + ".composable-state.json"
	qSeed := `{
  "version": 1,
  "next_generation": {},
  "workspaces": [],
  "quarantined": [
    {
      "slot_id": "slot-orphan-docker-1",
      "resource_kind": "composable-slot",
      "running": true,
      "capability_id": "coding"
    }
  ]
}`
	if err := os.WriteFile(quarantineOnlyStore, []byte(qSeed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: quarantineOnlyRepo}},
		nil, nil, nil,
		&config.ComposableConfig{Enabled: false, DefaultWorkloadUser: "1000:1000"},
		fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-03: disabled mode must fail closed when only quarantined records exist and driver is non-Docker")
	}
	if _, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.RepositoryConfig{Driver: config.RepositoryFileDriver, File: config.RepositoryFileConfig{Path: quarantineOnlyRepo}},
		nil, nil, nil,
		baseCompNoRoot,
		fake.NewDriver(), nil,
	); err == nil {
		t.Fatal("P0-03: enabled mode must fail closed when quarantined records exist and driver is non-Docker")
	}
	// Verify quarantined record file was NOT wiped!
	qAfter, err := os.ReadFile(quarantineOnlyStore)
	if err != nil || !strings.Contains(string(qAfter), "slot-orphan-docker-1") {
		t.Fatalf("P0-03: quarantined record evidence was unexpectedly modified or wiped: %s", string(qAfter))
	}
}

func TestNewComposableRuntimeDockerExecMuxFailClosedGuards(t *testing.T) {
	ctx := context.Background()
	credPath := writeTestAuthFile(t)
	baseServer := &config.ServerConfig{
		APIAuth: config.LocalAPIAuthConfig{
			Mode:            config.LocalAPIAuthBearerFile,
			CredentialsFile: credPath,
		},
	}
	baseComp := config.ComposableConfig{
		Enabled:                 true,
		DefaultWorkloadUser:     "1000:1000",
		MaxTotalSlots:           8,
		MaxTotalMemoryBytes:     4 << 30,
		MaxWorkspaceSlots:       4,
		MaxWorkspaceMemoryBytes: 2 << 30,
		Gateway: config.ComposableGatewayConfig{
			Enabled:        true,
			Transport:      config.GatewayTransportDockerExecMux,
			Host:           "127.0.0.1",
			Port:           18085,
			BaseDomain:     "localhost",
			SlotShimBinary: filepath.Join(t.TempDir(), "not-an-elf"),
		},
	}
	if err := os.WriteFile(baseComp.Gateway.SlotShimBinary, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. docker_exec_mux with non-Docker driver MUST fail closed (and does NOT
	// trigger the Linux runc-only SO_PEERCRED error).
	_, _, err := newComposableRuntime(
		ctx,
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		baseServer,
		&config.RuntimeConfig{
			Driver: config.RuntimeDockerDriver,
			Docker: config.RuntimeDockerConfig{
				User:       "1000:1000",
				OCIRuntime: "runsc",
			},
		},
		&config.RepositoryConfig{Driver: config.RepositoryMemoryDriver},
		nil, nil, nil, &baseComp, fake.NewDriver(), nil,
	)
	if err == nil || !strings.Contains(err.Error(), `docker_exec_mux transport requires runtime.driver="docker"`) {
		t.Fatalf("expected docker driver requirement error for docker_exec_mux, got %v", err)
	}

	// 2. Production precheck rejects slot_shim_binary even when gateway.enabled=false.
	prodComp := config.ComposableConfig{
		Gateway: config.ComposableGatewayConfig{
			SlotShimBinary: baseComp.Gateway.SlotShimBinary,
		},
	}
	if err := validateProductionComposablePrecheck(
		&config.ApplicationConfig{Mode: config.ApplicationProductionMode},
		nil,
		&prodComp,
		nil,
	); err == nil || !strings.Contains(err.Error(), "production mode") {
		t.Fatalf("expected production precheck to reject slot_shim_binary, got %v", err)
	}
}

func TestConfiguredIdleReaperIntervalConsidersEnabledPerCapabilityTTL(t *testing.T) {
	enabled := true
	disabled := false
	ttl10 := 10
	ttl40 := 40
	ttl1200 := 1200

	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"fast-disabled": {
				Enabled:              &disabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl10,
			},
			"slow-enabled": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl1200,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newMemoryDirectSlotDriver(),
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	mgr, err := composable.NewManager(nil, composable.WithRegistry(reg), composable.WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Disabled capability with 10s TTL must be ignored; global 10m caps at 60s.
	if got := configuredIdleReaperInterval(mgr, 10*time.Minute); got != 60*time.Second {
		t.Fatalf("expected 60s interval ignoring disabled fast cap, got %v", got)
	}

	// Enabling a capability with 40s TTL shrinks minTTL -> 40s/4 = 10s.
	regWithFast, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"fast-enabled": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl40,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile regWithFast: %v", err)
	}
	if err := mgr.ReloadRegistry(regWithFast); err != nil {
		t.Fatalf("ReloadRegistry: %v", err)
	}
	if got := configuredIdleReaperInterval(mgr, 10*time.Minute); got != 10*time.Second {
		t.Fatalf("expected 10s interval for 40s per-capability TTL, got %v", got)
	}

	// Very short per-capability TTL clamps to minimum 5s interval.
	regVeryFast, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"very-fast": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl10,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile regVeryFast: %v", err)
	}
	if err := mgr.ReloadRegistry(regVeryFast); err != nil {
		t.Fatalf("ReloadRegistry very fast: %v", err)
	}
	if got := configuredIdleReaperInterval(mgr, 10*time.Minute); got != 5*time.Second {
		t.Fatalf("expected 5s floor interval, got %v", got)
	}
}

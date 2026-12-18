package composable

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/profiles"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
)

const testFlutterPluginYAML = `apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: flutter
  version: 1.0.0
  description: "Flutter & Dart SDK build and test toolchain"
  category: toolchain
  tags:
    - flutter
    - dart
    - mobile
  maintainer: community
spec:
  adapter: exec
  default_enabled: true
  runtime:
    image: "ghcr.io/example/sandbox-flutter:3.29"
    command:
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data"
    env:
      PUB_CACHE: "/home/sandbox/.cache/pub-cache"
      GRADLE_USER_HOME: "/home/sandbox/.gradle"
      FLUTTER_SUPPRESS_ANALYTICS: "true"
    tmpfs:
      "/tmp": "rw,nosuid,nodev,size=256m,mode=1777"
      "/home/sandbox/.gradle": "rw,nosuid,nodev,size=256m,mode=0700"
      "/home/sandbox/.cache/pub-cache": "rw,nosuid,nodev,size=256m,mode=0700"
  resources:
    memory_bytes: 2147483648
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  lifecycle:
    idle_detach_ttl_seconds: 600
`

func TestAllBuiltinProfilesPassStandardValidation(t *testing.T) {
	manifests, err := profiles.BuiltinManifests()
	if err != nil {
		t.Fatalf("BuiltinManifests() failed: %v", err)
	}
	policy := DefaultRuntimePolicy()
	for _, m := range manifests {
		t.Run(m.Metadata.ID, func(t *testing.T) {
			spec, err := CompileManifestForValidation(m, policy)
			if err != nil {
				t.Fatalf("built-in %q failed CompileManifestForValidation: %v", m.Metadata.ID, err)
			}
			if spec.Source != capabilities.SourceBuiltin {
				t.Fatalf("built-in %q source = %q, want %q", m.Metadata.ID, spec.Source, capabilities.SourceBuiltin)
			}
			if spec.Version != m.Metadata.Version {
				t.Fatalf("built-in %q version = %q, want %q", m.Metadata.ID, spec.Version, m.Metadata.Version)
			}
		})
	}
}

func TestExternalPluginDefaultDisabledAndShadowingRejected(t *testing.T) {
	m, err := capabilities.Parse([]byte(testFlutterPluginYAML))
	if err != nil {
		t.Fatalf("Parse() failed: %v", err)
	}
	cat, err := capabilities.NewCatalog([]capabilities.Manifest{m})
	if err != nil {
		t.Fatalf("NewCatalog() failed: %v", err)
	}

	// External plugin with default_enabled=true MUST still compile disabled unless explicitly enabled.
	reg, err := Compile(CompileInput{Plugins: cat})
	if err != nil {
		t.Fatalf("Compile() failed: %v", err)
	}
	spec, ok := reg.Get("flutter")
	if !ok {
		t.Fatal("expected flutter capability in registry")
	}
	if spec.Enabled {
		t.Fatal("external plugin must NEVER auto-enable")
	}
	if spec.Source != capabilities.SourcePlugin {
		t.Fatalf("source = %q, want %q", spec.Source, capabilities.SourcePlugin)
	}

	// Enabling via EnabledPlugins activates it cleanly.
	regEnabled, err := Compile(CompileInput{
		Plugins:        cat,
		EnabledPlugins: []string{"flutter"},
	})
	if err != nil {
		t.Fatalf("Compile(EnabledPlugins) failed: %v", err)
	}
	enabledSpec, err := regEnabled.GetEnabled("flutter")
	if err != nil {
		t.Fatalf("GetEnabled(flutter) failed: %v", err)
	}
	envSlice := enabledSpec.BuildContainerEnv(AccessModeView)
	wantEnv := []string{
		"FLUTTER_SUPPRESS_ANALYTICS=true",
		"GRADLE_USER_HOME=/home/sandbox/.gradle",
		"PUB_CACHE=/home/sandbox/.cache/pub-cache",
		"SANDBOX_ACCESS_MODE=view",
	}
	if fmt.Sprint(envSlice) != fmt.Sprint(wantEnv) {
		t.Fatalf("BuildContainerEnv = %v, want %v", envSlice, wantEnv)
	}

	// Shadowing a built-in ID from plugins_dir must fail closed.
	shadow := m.Clone()
	shadow.Metadata.ID = PresetCoding
	shadowCat, err := capabilities.NewCatalog([]capabilities.Manifest{shadow})
	if err != nil {
		t.Fatalf("NewCatalog(shadow) failed: %v", err)
	}
	if _, err := Compile(CompileInput{Plugins: shadowCat}); !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry on built-in shadowing, got %v", err)
	}
}

func TestSpecDigestTracksEnvButIgnoresCosmeticMetadata(t *testing.T) {
	m1, err := capabilities.Parse([]byte(testFlutterPluginYAML))
	if err != nil {
		t.Fatal(err)
	}
	m2 := m1.Clone()
	m2.Metadata.Version = "1.0.1"
	m2.Metadata.Tags = []string{"flutter", "updated"}
	m2.Metadata.Category = capabilities.CategoryCustom

	s1, err := CompileManifestForValidation(m1, DefaultRuntimePolicy())
	if err != nil {
		t.Fatal(err)
	}
	s2, err := CompileManifestForValidation(m2, DefaultRuntimePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if s1.SpecDigest != s2.SpecDigest {
		t.Fatalf("cosmetic metadata changed SpecDigest: %s vs %s", s1.SpecDigest, s2.SpecDigest)
	}

	m3 := m1.Clone()
	m3.Spec.Runtime.Env["FLUTTER_SUPPRESS_ANALYTICS"] = "false"
	s3, err := CompileManifestForValidation(m3, DefaultRuntimePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if s1.SpecDigest == s3.SpecDigest {
		t.Fatal("changing static env MUST change SpecDigest")
	}
}

func TestTmpfsMountCapAndOverlapRejectedByCompiler(t *testing.T) {
	many := make(map[string]string, capabilities.MaxTmpfsMounts+1)
	for i := 0; i <= capabilities.MaxTmpfsMounts; i++ {
		many[fmt.Sprintf("/home/sandbox/.dir%d", i)] = "rw,nosuid,nodev,size=1m,mode=0700"
	}
	enabled := true
	_, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"many-tmpfs": {
				Enabled: &enabled,
				Image:   "alpine:3.23",
				Command: []string{"/bin/sh", "-c", "sleep 60"},
				Tmpfs:   many,
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for >MaxTmpfsMounts, got %v", err)
	}

	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"overlap-tmpfs": {
				Enabled: &enabled,
				Image:   "alpine:3.23",
				Command: []string{"/bin/sh", "-c", "sleep 60"},
				Tmpfs: map[string]string{
					"/home/sandbox/.cache":     "rw,nosuid,nodev,size=32m,mode=0700",
					"/home/sandbox/.cache/pub": "rw,nosuid,nodev,size=16m,mode=0700",
				},
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for overlapping tmpfs, got %v", err)
	}
}

type testSessionHook struct {
	mgr *workspace.Manager
}

func (h testSessionHook) OpenSession(ctx context.Context, workspaceID, ownerSubject, tenantID string) (string, string, error) {
	sess, err := h.mgr.OpenSession(ctx, workspaceID, ownerSubject, tenantID)
	if err != nil {
		return "", "", err
	}
	return sess.SessionID, sess.VolumeName, nil
}

func (h testSessionHook) CloseSession(ctx context.Context, sessionID string) error {
	return h.mgr.CloseSession(ctx, sessionID)
}

func TestManagerAndAllocatorAtomicHotReload(t *testing.T) {
	reg1, err := Compile(CompileInput{})
	if err != nil {
		t.Fatal(err)
	}
	wsReg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), wsReg)
	if err != nil {
		t.Fatal(err)
	}
	drv := newFakeDirectDriver()
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg1,
		DirectDriver:   drv,
		SessionMembers: wsMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(nil,
		WithRegistry(reg1),
		WithStartupGatewayFlags(false, false),
		WithRichAllocator(alloc),
		WithSessionHook(testSessionHook{mgr: wsMgr}),
		WithClock(func() time.Time { return time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC) }),
	)
	if err != nil {
		t.Fatal(err)
	}

	ws, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID:           "ws-reload-1",
		TenantID:     "tenant-a",
		Capabilities: []Capability{PresetCoding},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Before reload, flutter is unknown.
	if _, err := mgr.EnsureCapabilityForTenant(context.Background(), "tenant-a", ws.ID, ws.Generation, "flutter", ""); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability before reload, got %v", err)
	}

	// 2. Reload with flutter enabled succeeds atomically across Manager + DualSlotAllocator!
	m, err := capabilities.Parse([]byte(testFlutterPluginYAML))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := capabilities.NewCatalog([]capabilities.Manifest{m})
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := Compile(CompileInput{
		Plugins:        cat,
		EnabledPlugins: []string{"flutter"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRegistry(reg2); err != nil {
		t.Fatalf("ReloadRegistry(flutter) failed: %v", err)
	}

	ensured, err := mgr.EnsureCapabilityForTenant(context.Background(), "tenant-a", ws.ID, ws.Generation, "flutter", "")
	if err != nil {
		t.Fatalf("EnsureCapability(flutter) after hot reload failed: %v", err)
	}
	if ensured.ProvidedBy != "flutter" || ensured.Reused {
		t.Fatalf("unexpected ensure result: %+v", ensured)
	}
	drv.mu.Lock()
	req := drv.created[ensured.Slot.SlotID]
	drv.mu.Unlock()
	if len(req.Env) != 4 || req.Env[len(req.Env)-1] != "SANDBOX_ACCESS_MODE=control" {
		t.Fatalf("flutter slot missing static env or authoritative SANDBOX_ACCESS_MODE: %v", req.Env)
	}

	// 3. Reload enabling a Web capability when Gateway was NOT started must fail closed and preserve reg2.
	enabled := true
	regWeb, err := Compile(CompileInput{
		Plugins:        cat,
		EnabledPlugins: []string{"flutter"},
		Overrides:      map[string]config.CapabilityConfig{PresetVSCode: {Enabled: &enabled}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRegistry(regWeb); !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry when hot-enabling web without gateway, got %v", err)
	}
	if _, err := mgr.Registry().GetEnabled("flutter"); err != nil {
		t.Fatalf("previous registry should remain intact after failed reload: %v", err)
	}

	// 4. Reload with changed RuntimePolicy must fail closed.
	diffPolicy := DefaultRuntimePolicy()
	diffPolicy.MaxTotalSlots = 64
	regDiffPolicy, err := Compile(CompileInput{
		Plugins:        cat,
		EnabledPlugins: []string{"flutter"},
		Policy:         diffPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRegistry(regDiffPolicy); !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds on policy change, got %v", err)
	}
}

func TestValidatePinnedExternalPluginAndBuiltinViewPolicyInvariants(t *testing.T) {
	// P1-1: Validating a sha256-pinned external plugin with RequirePinnedImages=true
	// must NOT fail because of unpinned built-in defaults (e.g. coding alpine:3.23).
	pinnedYAML := `apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: flutter
  version: 1.0.0
  category: toolchain
spec:
  adapter: exec
  runtime:
    image: "ghcr.io/example/sandbox-flutter@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    command: ["/bin/sh", "-c", "sleep 60"]
`
	m, err := capabilities.Parse([]byte(pinnedYAML))
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultRuntimePolicy()
	policy.RequirePinnedImages = true
	if _, err := CompileManifestForValidation(m, policy); err != nil {
		t.Fatalf("expected pinned external plugin to pass RequirePinnedImages validation, got %v", err)
	}

	// P1-2: Validating a built-in vscode manifest with illegal allow_websocket=true
	// MUST fail closed with ErrPolicyCeilingExceeds.
	badVSCodeYAML := `apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: vscode
  version: 1.0.0
  category: ide
spec:
  adapter: web-vscode
  runtime:
    image: "sandbox/vscode:local"
    command: ["/usr/local/bin/sandbox-vscode-entrypoint"]
  access:
    supported_modes: [view, control]
    default_mode: control
    view_policy:
      allow_methods: [GET, HEAD, OPTIONS]
      allow_websocket: true
      require_readonly_mount: false
`
	badVSCode, err := capabilities.Parse([]byte(badVSCodeYAML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileManifestForValidation(badVSCode, DefaultRuntimePolicy()); !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for illegal built-in vscode view_policy, got %v", err)
	}
}

func TestAllocatorRejectsStaleDigestAndReloadRevokesDisabledLiveSlots(t *testing.T) {
	m1, err := capabilities.Parse([]byte(testFlutterPluginYAML))
	if err != nil {
		t.Fatal(err)
	}
	cat1, err := capabilities.NewCatalog([]capabilities.Manifest{m1})
	if err != nil {
		t.Fatal(err)
	}
	reg1, err := Compile(CompileInput{
		Plugins:        cat1,
		EnabledPlugins: []string{"flutter"},
	})
	if err != nil {
		t.Fatal(err)
	}

	wsReg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), wsReg)
	if err != nil {
		t.Fatal(err)
	}
	drv := newFakeDirectDriver()
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg1,
		DirectDriver:   drv,
		SessionMembers: wsMgr,
	})
	if err != nil {
		t.Fatal(err)
	}

	var revoked []string
	mgr, err := NewManager(nil,
		WithRegistry(reg1),
		WithStartupGatewayFlags(false, false),
		WithRichAllocator(alloc),
		WithSessionHook(testSessionHook{mgr: wsMgr}),
		WithOnSlotRevoke(func(_ string, slotID string, _ uint64) {
			revoked = append(revoked, slotID)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	ws, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID:           "ws-revoke-reload",
		TenantID:     "tenant-a",
		Capabilities: []Capability{PresetCoding, "flutter"},
	})
	if err != nil {
		t.Fatal(err)
	}
	oldFlutterSpec, err := reg1.GetEnabled("flutter")
	if err != nil {
		t.Fatal(err)
	}

	// Reload disabling flutter must trigger onSlotRevoke for the live flutter slot (P1-5).
	regDisabled, err := Compile(CompileInput{Plugins: cat1})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRegistry(regDisabled); err != nil {
		t.Fatalf("ReloadRegistry(disabled) failed: %v", err)
	}
	if len(revoked) != 1 {
		t.Fatalf("expected 1 revoked slot after disabling flutter on reload, got %v", revoked)
	}

	// Re-enable flutter with a modified env (new SpecDigest), then verify
	// DualSlotAllocator rejects an allocation request carrying the stale SpecDigest (P1-4).
	m2 := m1.Clone()
	m2.Spec.Runtime.Env["FLUTTER_SUPPRESS_ANALYTICS"] = "false"
	cat2, err := capabilities.NewCatalog([]capabilities.Manifest{m2})
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := Compile(CompileInput{
		Plugins:        cat2,
		EnabledPlugins: []string{"flutter"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRegistry(reg2); err != nil {
		t.Fatalf("ReloadRegistry(reg2) failed: %v", err)
	}
	if _, err := alloc.Allocate(context.Background(), AllocationRequest{
		TenantID:       "tenant-a",
		WorkspaceID:    ws.ID,
		SlotID:         "slot-stale-digest-1",
		SlotGeneration: 1,
		Spec:           oldFlutterSpec,
	}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration on stale SpecDigest during Allocate, got %v", err)
	}
}

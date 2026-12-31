package composable

import (
	"errors"
	"testing"

	"github.com/shell-echo/sandbox/blocks"
	"github.com/shell-echo/sandbox/config"
)

func boolPtr(v bool) *bool    { return &v }
func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestCompileDefaultPresetsDisableOptionalCapabilities(t *testing.T) {
	reg, err := Compile(CompileInput{})
	if err != nil {
		t.Fatalf("Compile default: %v", err)
	}

	// coding is enabled by default and pure on-demand (0/0).
	coding, err := reg.GetEnabled(PresetCoding)
	if err != nil {
		t.Fatalf("expected coding enabled: %v", err)
	}
	if coding.WarmMinReady != 0 || coding.WarmMaxIdle != 0 || coding.CanWarmPool() {
		t.Fatalf("expected coding pure on-demand (0/0), got min=%d max=%d", coding.WarmMinReady, coding.WarmMaxIdle)
	}
	if coding.SpecDigest == "" {
		t.Fatal("expected non-empty deterministic SpecDigest")
	}

	// vscode, jupyter, browser, desktop, full are disabled by default.
	for _, disabledID := range []string{PresetVSCode, PresetJupyter, PresetBrowser, PresetDesktop, PresetFull} {
		spec, exists := reg.Get(disabledID)
		if !exists {
			t.Fatalf("expected preset %q to exist in registry", disabledID)
		}
		if spec.Enabled {
			t.Fatalf("expected preset %q disabled by default", disabledID)
		}
		if spec.WarmMinReady != 0 || spec.WarmMaxIdle != 0 {
			t.Fatalf("expected preset %q warm counts 0/0, got %d/%d", disabledID, spec.WarmMinReady, spec.WarmMaxIdle)
		}
		if _, err := reg.GetEnabled(disabledID); !errors.Is(err, ErrCapabilityDisabled) {
			t.Fatalf("GetEnabled(%q) = %v, want ErrCapabilityDisabled", disabledID, err)
		}
	}

	if reg.HasEnabledWebCapabilities() || reg.HasEnabledUDSCapabilities() {
		t.Fatal("default registry must not have enabled Web or UDS capabilities")
	}
	enabled := reg.ListEnabled()
	if len(enabled) != 1 || enabled[0].ID != PresetCoding {
		t.Fatalf("ListEnabled = %+v, want only coding", enabled)
	}
}

func TestCompileCustomDeclarativeCapabilityNeedsNoOrchestrationCode(t *testing.T) {
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"rust-build": {
				Enabled:            boolPtr(true),
				Adapter:            "exec",
				Image:              "rust:1.85-slim",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "rw",
				MemoryBytes:        int64Ptr(1 << 30),
				NanoCPUs:           int64Ptr(2_000_000_000),
				PidsLimit:          int64Ptr(256),
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile custom capability: %v", err)
	}
	spec, err := reg.GetEnabled("rust-build")
	if err != nil {
		t.Fatalf("GetEnabled(rust-build): %v", err)
	}
	if spec.Adapter != AdapterExec || spec.WorkspaceMountMode != MountRW || spec.RequiresUDS {
		t.Fatalf("unexpected compiled spec: %+v", spec)
	}
}

func TestCompileCompositeEnforcementAndDisabledBypassPrevention(t *testing.T) {
	// P0-06: enabled composite providing a disabled capability must fail at compile time.
	_, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetBrowser: {Enabled: boolPtr(false)},
			PresetDesktop: {Enabled: boolPtr(true)},
			PresetFull:    {Enabled: boolPtr(true)},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry when enabled composite provides disabled browser, got %v", err)
	}

	// Self-reference rejected.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"loop-self": {
				Enabled:           boolPtr(true),
				Image:             "alpine:3.23",
				Command:           []string{"/bin/sh"},
				CompositeProvides: []string{"loop-self"},
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for self-reference, got %v", err)
	}

	// Cycle rejected.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"comp-a": {
				Enabled:           boolPtr(true),
				Image:             "alpine:3.23",
				Command:           []string{"/bin/sh"},
				CompositeProvides: []string{"comp-b"},
			},
			"comp-b": {
				Enabled:           boolPtr(true),
				Image:             "alpine:3.23",
				Command:           []string{"/bin/sh"},
				CompositeProvides: []string{"comp-a"},
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for cycle, got %v", err)
	}

	// Unknown composite target rejected.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"comp-x": {
				Enabled:           boolPtr(true),
				Image:             "alpine:3.23",
				Command:           []string{"/bin/sh"},
				CompositeProvides: []string{"does-not-exist"},
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for unknown composite target, got %v", err)
	}

	// Ambiguous active composites fail closed in ResolveActiveSlot.
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"comp-1": {
				Enabled:           boolPtr(true),
				Image:             "alpine:3.23",
				Command:           []string{"/bin/sh"},
				CompositeProvides: []string{PresetCoding},
			},
			"comp-2": {
				Enabled:           boolPtr(true),
				Image:             "alpine:3.23",
				Command:           []string{"/bin/sh"},
				CompositeProvides: []string{PresetCoding},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile two composites: %v", err)
	}
	if _, _, err := reg.ResolveActiveSlot(PresetCoding, map[string]string{
		"comp-1": "slot-1",
		"comp-2": "slot-2",
	}); !errors.Is(err, ErrAmbiguousProvider) {
		t.Fatalf("expected ErrAmbiguousProvider, got %v", err)
	}

	// Disabled capability cannot resolve even if a slot map falsely contains it.
	if _, _, err := reg.ResolveActiveSlot(PresetVSCode, map[string]string{
		PresetVSCode: "rogue-slot",
	}); !errors.Is(err, ErrCapabilityDisabled) {
		t.Fatalf("expected ErrCapabilityDisabled for disabled vscode, got %v", err)
	}
}

func TestCompileWarmPoolConstraintsAndLegacyConflict(t *testing.T) {
	// Warm pool rejected for UDS web capability.
	_, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {
				Enabled:            boolPtr(true),
				WorkspaceMountMode: "none",
				WarmMinReady:       intPtr(1),
				WarmMaxIdle:        intPtr(2),
				WarmMaxAgeSeconds:  intPtr(300),
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for UDS capability with warm pool, got %v", err)
	}

	// Warm pool rejected when workspace_mount_mode != none.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding: {
				Enabled:            boolPtr(true),
				WorkspaceMountMode: "rw",
				WarmMinReady:       intPtr(1),
				WarmMaxIdle:        intPtr(2),
				WarmMaxAgeSeconds:  intPtr(300),
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for rw-mounted capability with warm pool, got %v", err)
	}

	// Legacy warm_pool compat succeeds when no conflict.
	reg, err := Compile(CompileInput{
		LegacyWarmPool: config.WarmPoolConfig{
			Enabled:           true,
			CodingMinReady:    1,
			CodingMaxIdle:     4,
			IdleMaxAgeSeconds: 600,
		},
		LegacyWarmPoolExplicit: map[string]bool{
			"enabled":              true,
			"coding_min_ready":     true,
			"coding_max_idle":      true,
			"idle_max_age_seconds": true,
		},
	})
	if err != nil {
		t.Fatalf("Compile legacy warm pool: %v", err)
	}
	coding, err := reg.GetEnabled(PresetCoding)
	if err != nil || !coding.CanWarmPool() || coding.WarmMinReady != 1 || coding.WarmMaxIdle != 4 {
		t.Fatalf("unexpected legacy warm coding spec: %+v err=%v", coding, err)
	}

	// Explicit conflict between legacy warm_pool and [capabilities.coding] fails closed.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding: {
				WarmMaxIdle: intPtr(2),
			},
		},
		LegacyWarmPool: config.WarmPoolConfig{
			Enabled:           true,
			CodingMinReady:    1,
			CodingMaxIdle:     4,
			IdleMaxAgeSeconds: 600,
		},
		LegacyWarmPoolExplicit: map[string]bool{
			"enabled":         true,
			"coding_max_idle": true,
		},
	})
	if !errors.Is(err, ErrConfigConflict) {
		t.Fatalf("expected ErrConfigConflict, got %v", err)
	}
}

func TestCompileBlocksImportAndPolicyCeilings(t *testing.T) {
	bReg, err := blocks.NewRegistry([]blocks.Manifest{
		{
			APIVersion: blocks.APIVersion,
			Kind:       blocks.Kind,
			Metadata:   blocks.Metadata{Name: "custom-tool", Version: "1.0.0", Description: "Custom tool block"},
			Runtime: blocks.RuntimeSpec{
				RuntimeProfile:   "custom-v1",
				Image:            "registry.example.invalid/custom@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Command:          []string{"/bin/sh", "-c", "sleep 3600"},
				WorkingDirectory: "/workspace",
			},
			Capabilities: []blocks.Capability{{ID: "sandbox.custom-tool", Version: "1.0.0"}},
		},
	})
	if err != nil {
		t.Fatalf("blocks.NewRegistry: %v", err)
	}

	// Imported block is default-disabled until explicitly enabled in TOML.
	reg, err := Compile(CompileInput{Blocks: bReg})
	if err != nil {
		t.Fatalf("Compile with block: %v", err)
	}
	if _, err := reg.GetEnabled("custom-tool"); !errors.Is(err, ErrCapabilityDisabled) {
		t.Fatalf("imported block must stay disabled by default, got %v", err)
	}

	// Policy require_pinned_images rejects unpinned image on enabled capability.
	policy := DefaultRuntimePolicy()
	policy.RequirePinnedImages = true
	_, err = Compile(CompileInput{Policy: policy})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected unpinned coding image rejected when RequirePinnedImages=true, got %v", err)
	}

	// Tmpfs outside allowlist rejected.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding: {
				Tmpfs: map[string]string{"/etc": "rw,nosuid,nodev,size=16m"},
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for disallowed tmpfs path, got %v", err)
	}

	// /mnt/user-data tmpfs is forbidden on mounted (rw/ro) capabilities so it
	// can never shadow a persistent WorkspaceSession mount.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding: {
				WorkspaceMountMode: string(MountRW),
				Tmpfs:              map[string]string{"/mnt/user-data": "rw,nosuid,nodev,size=128m,mode=0770"},
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for /mnt/user-data tmpfs on rw capability, got %v", err)
	}

	// /mnt/user-data tmpfs IS allowed on mount=none stateless WarmPool capabilities.
	warmReg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCodingDev: {
				Enabled:            boolPtr(true),
				WorkspaceMountMode: string(MountNone),
				WarmMinReady:       intPtr(1),
				WarmMaxIdle:        intPtr(2),
				WarmMaxAgeSeconds:  intPtr(300),
				Tmpfs:              map[string]string{"/mnt/user-data": "rw,nosuid,nodev,size=128m,mode=0770"},
			},
		},
	})
	if err != nil {
		t.Fatalf("expected mount=none WarmPool coding-dev with /mnt/user-data tmpfs to compile: %v", err)
	}
	warmDev, err := warmReg.GetEnabled(PresetCodingDev)
	if err != nil || !warmDev.CanWarmPool() || warmDev.Tmpfs["/mnt/user-data"] == "" {
		t.Fatalf("unexpected warm coding-dev spec: %+v err=%v", warmDev, err)
	}

	// Cross-manifest capability conflict rejected.
	conflictBlocks, err := blocks.NewRegistry([]blocks.Manifest{
		{
			APIVersion:   blocks.APIVersion,
			Kind:         blocks.Kind,
			Metadata:     blocks.Metadata{Name: "block-a", Version: "1.0.0"},
			Runtime:      blocks.RuntimeSpec{RuntimeProfile: "p1", Image: "registry.example.invalid/a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			Capabilities: []blocks.Capability{{ID: "sandbox.dup", Version: "1.0.0"}},
		},
		{
			APIVersion:   blocks.APIVersion,
			Kind:         blocks.Kind,
			Metadata:     blocks.Metadata{Name: "block-b", Version: "1.0.0"},
			Runtime:      blocks.RuntimeSpec{RuntimeProfile: "p2", Image: "registry.example.invalid/b@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			Capabilities: []blocks.Capability{{ID: "sandbox.dup", Version: "1.0.0"}},
		},
	})
	if err != nil {
		t.Fatalf("blocks.NewRegistry conflict setup: %v", err)
	}
	if _, err := Compile(CompileInput{Blocks: conflictBlocks}); !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry on cross-manifest capability conflict, got %v", err)
	}
}

func TestCompileUnifiedAccessModesAndWebHTTPExtensionPolicy(t *testing.T) {
	trueVal := true
	falseVal := false
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode:  {Enabled: &trueVal},
			PresetJupyter: {Enabled: &trueVal},
			"tensorboard": {
				Enabled:     &trueVal,
				Adapter:     "web-http",
				Description: "Custom Web UI extension",
				Image:       "registry.example.invalid/tb:1.0",
				Command:     []string{"/usr/local/bin/tb-entrypoint"},
			},
			"ws-viewer": {
				Enabled: &trueVal,
				Adapter: "web-http",
				Image:   "registry.example.invalid/ws-viewer:1.0",
				Command: []string{"/usr/local/bin/ws-viewer"},
				ViewPolicy: &config.CapabilityViewPolicyConfig{
					AllowWebSocket:       &trueVal,
					RequireReadOnlyMount: &falseVal, // MUST be overridden fail-closed to true!
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	vsc, _ := reg.GetEnabled(PresetVSCode)
	if vsc.ViewPolicy.AllowWebSocket || !vsc.ViewPolicy.RequireReadOnlyMount {
		t.Fatalf("vscode view policy unexpected (must disable WS and require RO mount): %+v", vsc.ViewPolicy)
	}

	jup, _ := reg.GetEnabled(PresetJupyter)
	if jup.ViewPolicy.AllowWebSocket || jup.ViewPolicy.RequireReadOnlyMount || !jup.ViewPolicy.InjectReadOnlyBanner {
		t.Fatalf("jupyter view policy unexpected: %+v", jup.ViewPolicy)
	}

	tb, err := reg.GetEnabled("tensorboard")
	if err != nil {
		t.Fatalf("GetEnabled tensorboard: %v", err)
	}
	if tb.DefaultAccessMode != AccessModeView || !tb.SupportsAccessMode(AccessModeView) || !tb.SupportsAccessMode(AccessModeControl) {
		t.Fatalf("web-http extension should default to view and support view+control, got default=%q supported=%v", tb.DefaultAccessMode, tb.SupportedAccessModes)
	}
	if tb.ViewPolicy.AllowWebSocket || !tb.ViewPolicy.RequireReadOnlyMount || !tb.ViewPolicy.InjectReadOnlyBanner {
		t.Fatalf("web-http default view policy unexpected (must default RequireReadOnlyMount=true): %+v", tb.ViewPolicy)
	}

	wsv, _ := reg.GetEnabled("ws-viewer")
	if !wsv.ViewPolicy.RequireReadOnlyMount {
		t.Fatal("expected AllowWebSocket=true in view_policy to force RequireReadOnlyMount=true fail-closed")
	}

	// Explicit empty supported_access_modes=[] and view_policy.allow_methods=[] MUST fail closed.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"empty-modes": {
				Enabled:              &trueVal,
				Adapter:              "exec",
				Image:                "registry.example.invalid/empty:1.0",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				SupportedAccessModes: []string{},
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for explicit empty supported_access_modes=[], got %v", err)
	}
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"empty-methods": {
				Enabled: &trueVal,
				Adapter: "web-http",
				Image:   "registry.example.invalid/empty-m:1.0",
				Command: []string{"/usr/local/bin/app"},
				ViewPolicy: &config.CapabilityViewPolicyConfig{
					AllowMethods: []string{},
				},
			},
		},
	})
	if !errors.Is(err, ErrInvalidRegistry) {
		t.Fatalf("expected ErrInvalidRegistry for explicit empty view_policy.allow_methods=[], got %v", err)
	}

	// Non-relaxable VS Code invariants: cannot enable allow_websocket or disable require_readonly_mount.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {
				Enabled: &trueVal,
				ViewPolicy: &config.CapabilityViewPolicyConfig{
					AllowWebSocket: &trueVal,
				},
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds when overriding vscode allow_websocket=true, got %v", err)
	}
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {
				Enabled: &trueVal,
				ViewPolicy: &config.CapabilityViewPolicyConfig{
					RequireReadOnlyMount: &falseVal,
				},
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds when overriding vscode require_readonly_mount=false, got %v", err)
	}

	// Permanently ro capability MUST reject supported_access_modes containing control.
	_, err = Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"ro-tool": {
				Enabled:              &trueVal,
				Adapter:              "exec",
				Image:                "registry.example.invalid/ro:1.0",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode:   "ro",
				SupportedAccessModes: []string{"view", "control"},
			},
		},
	})
	if !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for ro capability allowing control, got %v", err)
	}
}

func TestRegistryAllowsProjectedTmpfsAndRejectsUnapprovedTmpfs(t *testing.T) {
	policy := DefaultRuntimePolicy()
	if _, ok := policy.AllowedTmpfsPaths["/mnt/projected"]; !ok {
		t.Fatal("expected /mnt/projected in DefaultRuntimePolicy().AllowedTmpfsPaths")
	}

	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"projected-cap": {
				Enabled: boolPtr(true),
				Adapter: "exec",
				Image:   "alpine:3.24",
				Command: []string{"/bin/sh", "-c", "sleep 3600"},
				Tmpfs: map[string]string{
					"/tmp":           "rw,noexec,nosuid,nodev,size=64m,mode=1777",
					"/mnt/projected": "rw,nosuid,nodev,size=64m,mode=0755",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile with /mnt/projected tmpfs: %v", err)
	}
	spec, err := reg.GetEnabled("projected-cap")
	if err != nil || spec.Tmpfs["/mnt/projected"] == "" {
		t.Fatalf("projected-cap spec = (%+v, %v)", spec, err)
	}

	// Custom operator-configured projected mount path via AllowProjectedMountPath.
	customPolicy := DefaultRuntimePolicy()
	customPolicy.AllowProjectedMountPath("/mnt/assets")
	customPolicy.AllowProjectedMountPath("/etc")           // invalid, must be ignored
	customPolicy.AllowProjectedMountPath("/mnt/user-data") // reserved, must be ignored
	if _, ok := customPolicy.AllowedTmpfsPaths["/mnt/assets"]; !ok {
		t.Fatal("expected /mnt/assets added by AllowProjectedMountPath")
	}
	if _, ok := customPolicy.AllowedTmpfsPaths["/etc"]; ok {
		t.Fatal("invalid /etc must not be added by AllowProjectedMountPath")
	}
	if _, ok := customPolicy.AllowedTmpfsPaths["/mnt/user-data"]; ok {
		t.Fatal("reserved /mnt/user-data must not be added by AllowProjectedMountPath")
	}
	customReg, err := Compile(CompileInput{
		Policy: customPolicy,
		Overrides: map[string]config.CapabilityConfig{
			"assets-cap": {
				Enabled: boolPtr(true),
				Adapter: "exec",
				Image:   "alpine:3.24",
				Command: []string{"/bin/sh", "-c", "sleep 3600"},
				Tmpfs: map[string]string{
					"/tmp":        "rw,noexec,nosuid,nodev,size=64m,mode=1777",
					"/mnt/assets": "rw,nosuid,nodev,size=32m,mode=0755",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile with custom /mnt/assets tmpfs: %v", err)
	}
	if aSpec, err := customReg.GetEnabled("assets-cap"); err != nil || aSpec.Tmpfs["/mnt/assets"] == "" {
		t.Fatalf("assets-cap spec = (%+v, %v)", aSpec, err)
	}

	if _, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"bad-tmpfs": {
				Enabled: boolPtr(true),
				Adapter: "exec",
				Image:   "alpine:3.24",
				Command: []string{"/bin/sh", "-c", "sleep 3600"},
				Tmpfs: map[string]string{
					"/etc": "rw,nosuid,nodev,size=16m",
				},
			},
		},
	}); !errors.Is(err, ErrPolicyCeilingExceeds) {
		t.Fatalf("expected ErrPolicyCeilingExceeds for /etc tmpfs, got %v", err)
	}
}

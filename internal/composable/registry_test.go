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

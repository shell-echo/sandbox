package composable

import (
	"testing"
)

func TestPlanStorageTiersEnforcesTrustDomainSeparation(t *testing.T) {
	cfg := StorageTierConfig{
		Toolchains: []ToolchainMount{
			{ID: "go-1.26", VolumeID: "vol-tc-go126"},
			{ID: "node-22", VolumeID: "vol-tc-node22"},
		},
		Extensions: &ExtensionMount{
			Source:        "/var/lib/sandbox/extensions",
			BundleDigests: []string{"sha256:abc"},
		},
		Cache: &WorkspaceCacheSpec{
			VolumeName: "vol-ws-cache-1",
		},
	}

	// 1. coding (dev-rw, control) receives Tier 1 RO + Tier 2 RO + Tier 3 RW cache + cache env vars.
	codingPlan, err := PlanStorageTiers(CapabilitySpec{ID: PresetCoding, Adapter: AdapterExec}, AccessModeControl, cfg)
	if err != nil {
		t.Fatalf("PlanStorageTiers(coding): %v", err)
	}
	if len(codingPlan.Mounts) != 4 {
		t.Fatalf("coding mount count = %d, want 4 (%+v)", len(codingPlan.Mounts), codingPlan.Mounts)
	}
	for _, m := range codingPlan.Mounts {
		if m.Tier == 1 && (!m.ReadOnly || m.NoExec) {
			t.Fatalf("tier-1 toolchain must be ReadOnly=true NoExec=false: %+v", m)
		}
		if m.Tier == 2 && !m.ReadOnly {
			t.Fatalf("tier-2 extensions must be ReadOnly=true: %+v", m)
		}
		if m.Tier == 3 && (m.ReadOnly || !m.NoExec || m.Target != WorkspaceCacheMountPath) {
			t.Fatalf("tier-3 cache must be RW+NoExec at %s: %+v", WorkspaceCacheMountPath, m)
		}
	}
	if codingPlan.Env["GOMODCACHE"] != WorkspaceCacheMountPath+"/go/pkg/mod" ||
		codingPlan.Env["UV_CACHE_DIR"] != WorkspaceCacheMountPath+"/uv" {
		t.Fatalf("missing expected cache env vars: %+v", codingPlan.Env)
	}

	// 2. browser (untrusted GUI) MUST NEVER receive Tier-2 extensions or Tier-3 RW cache.
	browserPlan, err := PlanStorageTiers(CapabilitySpec{ID: PresetBrowser, Adapter: AdapterCDP}, AccessModeControl, cfg)
	if err != nil {
		t.Fatalf("PlanStorageTiers(browser): %v", err)
	}
	for _, m := range browserPlan.Mounts {
		if m.Tier != 1 {
			t.Fatalf("browser must only receive Tier-1 RO toolchains, got %+v", m)
		}
	}
	if len(browserPlan.Env) != 0 {
		t.Fatalf("browser must not receive cache env vars, got %+v", browserPlan.Env)
	}

	// 3. vscode in view-only mode MUST NOT receive Tier-2 extensions or Tier-3 RW cache.
	viewPlan, err := PlanStorageTiers(CapabilitySpec{ID: PresetVSCode, Adapter: AdapterWebVSCode}, AccessModeView, cfg)
	if err != nil {
		t.Fatalf("PlanStorageTiers(vscode view): %v", err)
	}
	for _, m := range viewPlan.Mounts {
		if m.Tier != 1 {
			t.Fatalf("view-only slot must not receive Tier-2/Tier-3 mounts, got %+v", m)
		}
	}

	// 4. Duplicate or unsafe toolchain IDs fail closed.
	if _, err := PlanStorageTiers(CapabilitySpec{ID: PresetCoding}, AccessModeControl, StorageTierConfig{
		Toolchains: []ToolchainMount{{ID: "../escape", VolumeID: "v1"}},
	}); err == nil {
		t.Fatal("expected invalid toolchain ID to fail")
	}
}

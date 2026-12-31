package profiles

import (
	"slices"
	"testing"
)

func TestBuiltinCatalogCompleteValidAndCodingOnlyEnabled(t *testing.T) {
	cat, err := BuiltinCatalog()
	if err != nil {
		t.Fatalf("BuiltinCatalog() failed: %v", err)
	}
	list := cat.List()
	if len(list) != len(ExpectedBuiltinIDs) {
		t.Fatalf("built-in manifest count = %d, want %d", len(list), len(ExpectedBuiltinIDs))
	}
	var ids []string
	var enabled []string
	for _, m := range list {
		ids = append(ids, m.Metadata.ID)
		if m.Spec.DefaultEnabled {
			enabled = append(enabled, m.Metadata.ID)
		}
	}
	if !slices.Equal(ids, ExpectedBuiltinIDs) {
		t.Fatalf("built-in IDs = %v, want %v", ids, ExpectedBuiltinIDs)
	}
	if !slices.Equal(enabled, []string{"coding"}) {
		t.Fatalf("default-enabled built-ins = %v, want [coding]", enabled)
	}

	// Security baseline (ADR 0066): browser defaults to read-only workspace mount
	// so compromised web content cannot poison /mnt/user-data for coding slots.
	browserManifest, ok := cat.Get("browser")
	if !ok {
		t.Fatal("missing built-in browser manifest")
	}
	if browserManifest.Spec.Workspace.MountMode != "ro" {
		t.Fatalf("browser default workspace.mount_mode = %q, want ro", browserManifest.Spec.Workspace.MountMode)
	}

	// coding baseline must remain untouched (minimal alpine:3.24 without /mnt/projected).
	codingManifest, ok := cat.Get("coding")
	if !ok {
		t.Fatal("missing built-in coding manifest")
	}
	if _, hasProjected := codingManifest.Spec.Runtime.Tmpfs["/mnt/projected"]; hasProjected {
		t.Fatalf("coding baseline must not mount /mnt/projected tmpfs: %+v", codingManifest.Spec.Runtime.Tmpfs)
	}

	// coding-data built-in profile baseline checks.
	codingDataManifest, ok := cat.Get("coding-data")
	if !ok {
		t.Fatal("missing built-in coding-data manifest")
	}
	if codingDataManifest.Spec.Adapter != "exec" || codingDataManifest.Spec.DefaultEnabled {
		t.Fatalf("unexpected coding-data spec: adapter=%q default_enabled=%v", codingDataManifest.Spec.Adapter, codingDataManifest.Spec.DefaultEnabled)
	}
	if codingDataManifest.Spec.Runtime.Image != "sandbox/coding-data:local" {
		t.Fatalf("coding-data image = %q, want sandbox/coding-data:local", codingDataManifest.Spec.Runtime.Image)
	}
	if codingDataManifest.Spec.Workspace.MountMode != "rw" {
		t.Fatalf("coding-data workspace.mount_mode = %q, want rw", codingDataManifest.Spec.Workspace.MountMode)
	}
	for _, id := range []string{"coding-data", "coding-dev", "full"} {
		m, ok := cat.Get(id)
		if !ok {
			t.Fatalf("missing built-in %q manifest", id)
		}
		if got := m.Spec.Runtime.Tmpfs["/mnt/projected"]; got != "rw,nosuid,nodev,size=64m,mode=0755" {
			t.Fatalf("%s /mnt/projected tmpfs = %q, want rw,nosuid,nodev,size=64m,mode=0755", id, got)
		}
	}
	fullManifest, _ := cat.Get("full")
	if got := fullManifest.Spec.Runtime.Tmpfs["/tmp"]; got != "rw,nosuid,nodev,size=512m,mode=1777" {
		t.Fatalf("full /tmp tmpfs = %q, want rw,nosuid,nodev,size=512m,mode=1777", got)
	}
}

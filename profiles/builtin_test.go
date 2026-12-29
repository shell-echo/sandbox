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
}

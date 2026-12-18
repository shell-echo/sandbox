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
}

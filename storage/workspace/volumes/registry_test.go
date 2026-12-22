package volumes

import (
	"errors"
	"testing"
)

func TestVolumeLifecyclePinToOriginReadOnlyRefCountAndDeclarativeReconcile(t *testing.T) {
	reg := NewRegistry(nil)

	vol, err := reg.Create(Volume{
		ID:           "vol-dataset-1",
		TenantID:     "tenant-a",
		Name:         "shared-corpus",
		ReadOnly:     true,
		PinToOrigin:  true,
		OriginNodeID: "node-1",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !vol.ReadOnly {
		t.Fatalf("expected ReadOnly=true")
	}

	// Read-only volume rejects rw mount.
	if _, err := reg.Mount("vol-dataset-1", "tenant-a", "node-1", "sbx-1", "/mnt/data", false); !errors.Is(err, ErrVolumeReadOnly) {
		t.Fatalf("expected ErrVolumeReadOnly, got %v", err)
	}
	// PinToOrigin rejects mount on different node.
	if _, err := reg.Mount("vol-dataset-1", "tenant-a", "node-2", "sbx-1", "/mnt/data", true); !errors.Is(err, ErrNodeAffinityDenied) {
		t.Fatalf("expected ErrNodeAffinityDenied, got %v", err)
	}
	// Cross-tenant mount rejected.
	if _, err := reg.Mount("vol-dataset-1", "tenant-b", "node-1", "sbx-1", "/mnt/data", true); !errors.Is(err, ErrVolumeNotFound) {
		t.Fatalf("expected ErrVolumeNotFound for cross-tenant mount, got %v", err)
	}

	// Valid ro mount on origin node succeeds and blocks deletion (409).
	if _, err := reg.Mount("vol-dataset-1", "tenant-a", "node-1", "sbx-1", "/mnt/data", true); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	if err := reg.Delete("vol-dataset-1", "tenant-a"); !errors.Is(err, ErrVolumeBusy) {
		t.Fatalf("expected ErrVolumeBusy while mounted, got %v", err)
	}

	// Snapshot external reference validation rejects mountpoint mutation on resume.
	saved := reg.SnapshotRefsForSandbox("sbx-1")
	if len(saved) != 1 || saved[0].MountPath != "/mnt/data" {
		t.Fatalf("unexpected snapshot refs: %+v", saved)
	}
	if err := ValidateResumeMountRefs(saved, []SnapshotVolumeRef{{VolumeID: "vol-dataset-1", MountPath: "/mnt/changed", ReadOnly: true}}); !errors.Is(err, ErrMountPathImmutable) {
		t.Fatalf("expected ErrMountPathImmutable on mount path change, got %v", err)
	}

	// Declarative reconciliation prunes crashed sandbox mount so Delete succeeds.
	report := reg.ReconcileNodeMounts("node-1", nil)
	if report.PrunedStale != 1 || reg.RefCount("vol-dataset-1") != 0 {
		t.Fatalf("expected 1 stale mount pruned, got %+v refcount=%d", report, reg.RefCount("vol-dataset-1"))
	}
	if err := reg.Delete("vol-dataset-1", "tenant-a"); err != nil {
		t.Fatalf("Delete after reconcile: %v", err)
	}
}

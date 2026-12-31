package workspace_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
)

type telemetryFakeBackend struct {
	*fakeMultiSlotS3Backend
	stats workspace.BackendTelemetryStats
}

func (b *telemetryFakeBackend) ObserveBackendTelemetry() workspace.BackendTelemetryStats {
	return b.stats
}

func TestObserveWorkspaceStorageSanitizationAndIsolation(t *testing.T) {
	ctx := context.Background()
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatal(err)
	}

	flushedAt := time.Date(2026, 12, 31, 6, 30, 0, 0, time.UTC)
	backend := &telemetryFakeBackend{
		fakeMultiSlotS3Backend: &fakeMultiSlotS3Backend{
			enabled: true,
			onHydrate: func(sess *workspace.WorkspaceSession, rec *workspace.WorkspaceRecord, _ workspace.HydrateHooks) error {
				sess.BaseRevision = "c-1-abc"
				sess.BaseETag = `"A1B2C3D4E5F607080910111213141516"`
				sess.ChunkManifestID = "cm-obs-1"
				rec.Initialized = true
				rec.LastCommitID = "c-1-abc"
				rec.LastETag = sess.BaseETag
				return nil
			},
		},
	}
	mgr, err := workspace.NewManager("prod-ns", backend, reg, workspace.WithClock(func() time.Time { return flushedAt }))
	if err != nil {
		t.Fatal(err)
	}

	// Unknown workspace returns safe closed-enum defaults without error or leak.
	unknown := mgr.ObserveWorkspaceStorage(ctx, "tenant-a", "ws-does-not-exist", "")
	if unknown.BackendKind != workspace.BackendS3 || unknown.SyncState != workspace.SyncStateLocalOnly || unknown.ETagShort != "" || unknown.DirtyPending {
		t.Fatalf("unexpected unknown workspace observation: %+v", unknown)
	}

	// Open multi-slot S3 session + attach 2 members (1 RO, 1 RW).
	sess, err := mgr.OpenSession(ctx, "ws-alpha", "alice", "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-1", "browser", 1, true); err != nil {
		t.Fatal(err)
	}
	obsHydrated := mgr.ObserveWorkspaceStorage(ctx, "tenant-a", "ws-alpha", sess.SessionID)
	if obsHydrated.BackendKind != workspace.BackendS3 ||
		obsHydrated.SyncState != workspace.SyncStateHydrated ||
		obsHydrated.DirtyPending ||
		obsHydrated.Generation != 1 ||
		obsHydrated.ETagShort != "a1b2c3d4e5f6" ||
		obsHydrated.MultiSlotActiveMembers != 1 ||
		obsHydrated.LastFlushedAt != nil {
		t.Fatalf("unexpected hydrated observation: %+v", obsHydrated)
	}

	// Tenant isolation: another tenant passing sess.SessionID MUST NOT see tenant-a's metadata!
	crossTenant := mgr.ObserveWorkspaceStorage(ctx, "tenant-evil", "ws-alpha", sess.SessionID)
	if crossTenant.Generation != 0 || crossTenant.ETagShort != "" || crossTenant.MultiSlotActiveMembers != 0 {
		t.Fatalf("cross-tenant session observation leaked metadata: %+v", crossTenant)
	}

	// Attach RW slot -> DirtyPending becomes true, MultiSlotActiveMembers == 2.
	if _, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-2", "coding", 2, false); err != nil {
		t.Fatal(err)
	}
	obsDirty := mgr.ObserveWorkspaceStorage(ctx, "tenant-a", "ws-alpha", "")
	if !obsDirty.DirtyPending || obsDirty.MultiSlotActiveMembers != 2 {
		t.Fatalf("expected dirty=true members=2 when resolving by (tenant, logicalID), got %+v", obsDirty)
	}

	// FlushSession -> LastFlushedAt populated and deep-copied, SyncState == committed.
	if err := mgr.FlushSession(ctx, sess.SessionID); err != nil {
		t.Fatal(err)
	}
	obsFlushed := mgr.ObserveWorkspaceStorage(ctx, "tenant-a", "ws-alpha", sess.SessionID)
	if obsFlushed.SyncState != workspace.SyncStateCommitted || obsFlushed.LastFlushedAt == nil || !obsFlushed.LastFlushedAt.Equal(flushedAt) {
		t.Fatalf("unexpected flushed observation: %+v", obsFlushed)
	}
	if len(obsFlushed.ETagShort) != 12 {
		t.Fatalf("ETagShort len = %d (%q), want 12 lowercase hex", len(obsFlushed.ETagShort), obsFlushed.ETagShort)
	}
	// Mutating returned LastFlushedAt pointer must not corrupt registry.
	*obsFlushed.LastFlushedAt = time.Unix(0, 0)
	obsFlushed2 := mgr.ObserveWorkspaceStorage(ctx, "tenant-a", "ws-alpha", sess.SessionID)
	if obsFlushed2.LastFlushedAt == nil || !obsFlushed2.LastFlushedAt.Equal(flushedAt) {
		t.Fatalf("mutating returned LastFlushedAt affected internal registry: %+v", obsFlushed2.LastFlushedAt)
	}

	// Verify hostile non-hex ETag on a standalone binding is strictly sanitized to 12 hex (zero leak).
	if _, err := mgr.PrepareCreate(ctx, "inst-obs-1", instance.Spec{
		Name: "obs1", Workload: instance.WorkloadShell, WorkspaceVolume: "vol-obs-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Transact(ctx, func(bindings map[string]*workspace.Binding, _ map[string]*workspace.WorkspaceRecord) error {
		b := bindings["inst-obs-1"]
		b.BaseETag = `"s3://secret-bucket/private/key"`
		b.MaterializationComplete = true
		b.WritePossible = true
		b.State = workspace.BindingCommitPending
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	obsBinding := mgr.ObserveWorkspaceStorage(ctx, "prod-ns", "inst-obs-1", "")
	if obsBinding.SyncState != workspace.SyncStateCommitPending || !obsBinding.DirtyPending {
		t.Fatalf("unexpected binding observation: %+v", obsBinding)
	}
	if len(obsBinding.ETagShort) != 12 || strings.Contains(obsBinding.ETagShort, "secret") || strings.Contains(obsBinding.ETagShort, "/") {
		t.Fatalf("hostile ETag was not sanitized to 12 hex: %q", obsBinding.ETagShort)
	}
	for _, r := range obsBinding.ETagShort {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			t.Fatalf("ETagShort contains non-hex char %q in %q", r, obsBinding.ETagShort)
		}
	}
}

func TestObserveStorageTelemetryAndNilSafety(t *testing.T) {
	ctx := context.Background()

	// Nil manager must not panic.
	var nilMgr *workspace.Manager
	if got := nilMgr.ObserveWorkspaceStorage(ctx, "t", "w", "s"); got != (workspace.ObservedWorkspaceStorage{}) {
		t.Fatalf("nil manager ObserveWorkspaceStorage = %+v, want zero", got)
	}
	if got := nilMgr.ObserveStorageTelemetry(); got != (workspace.StorageTelemetrySnapshot{}) {
		t.Fatalf("nil manager ObserveStorageTelemetry = %+v, want zero", got)
	}

	// Local docker_volume backend reports MultiSlotEnabled=true and zero cache bytes.
	localReg, _ := workspace.OpenRegistry("")
	localMgr, err := workspace.NewManager("default", dockervolume.New(), localReg)
	if err != nil {
		t.Fatal(err)
	}
	localSess, err := localMgr.OpenSession(ctx, "ws-dv", "u1", "t1")
	if err != nil {
		t.Fatal(err)
	}
	localObs := localMgr.ObserveWorkspaceStorage(ctx, "t1", "ws-dv", localSess.SessionID)
	if localObs.BackendKind != workspace.BackendDockerVolume || localObs.SyncState != workspace.SyncStateLocalOnly || localObs.DirtyPending {
		t.Fatalf("unexpected docker_volume observe: %+v", localObs)
	}
	localTel := localMgr.ObserveStorageTelemetry()
	if localTel.BackendKind != workspace.BackendDockerVolume || !localTel.MultiSlotEnabled || localTel.ActiveSessions != 1 || localTel.ActiveBindings != 0 {
		t.Fatalf("unexpected docker_volume telemetry: %+v", localTel)
	}

	// Telemetry-enabled S3 backend merges registry counts + backend stats cleanly without double-counting.
	s3Reg, _ := workspace.OpenRegistry("")
	s3Backend := &telemetryFakeBackend{
		fakeMultiSlotS3Backend: &fakeMultiSlotS3Backend{enabled: true},
		stats: workspace.BackendTelemetryStats{
			ChunkCacheBytes:    12 << 20,
			ChunkCacheMaxBytes: 256 << 20,
			PinnedArtifacts:    2,
			HydrateOps:         5,
			FlushOps:           4,
			FlushFailures:      1,
			ConflictCount:      1,
			QuarantinedCount:   1,
		},
	}
	s3Mgr, err := workspace.NewManager("ns-tel", s3Backend, s3Reg)
	if err != nil {
		t.Fatal(err)
	}
	sess1, err := s3Mgr.OpenSession(ctx, "ws-tel-1", "u1", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3Mgr.PrepareCreate(ctx, "inst-tel-1", instance.Spec{
		Name: "tel1", Workload: instance.WorkloadShell, WorkspaceVolume: "vol-tel-1",
	}); err != nil {
		t.Fatal(err)
	}
	// Mark sess1 conflicted in registry (also counted as 1 in backend stats -> max(1, 1) == 1, no double-count).
	if err := s3Reg.TransactFull(ctx, func(_ map[string]*workspace.Binding, _ map[string]*workspace.WorkspaceRecord, sessions map[string]*workspace.WorkspaceSession) error {
		sessions[sess1.SessionID].State = workspace.SessionQuarantined
		sessions[sess1.SessionID].SyncState = workspace.SyncStateConflict
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	tel := s3Mgr.ObserveStorageTelemetry()
	if tel.BackendKind != workspace.BackendS3 ||
		!tel.MultiSlotEnabled ||
		tel.ActiveSessions != 1 ||
		tel.ActiveBindings != 1 ||
		tel.ChunkCacheBytes != 12<<20 ||
		tel.ChunkCacheMaxBytes != 256<<20 ||
		tel.PinnedArtifacts != 2 ||
		tel.HydrateOps != 5 ||
		tel.FlushOps != 4 ||
		tel.FlushFailures != 1 ||
		tel.ConflictCount != 1 ||
		tel.QuarantinedCount != 1 {
		t.Fatalf("unexpected S3 telemetry snapshot: %+v", tel)
	}
}

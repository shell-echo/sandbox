package workspace_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
)

type fakeS3Backend struct{}

func (fakeS3Backend) Kind() workspace.BackendKind { return workspace.BackendS3 }
func (fakeS3Backend) StorageProfileID() string {
	return workspace.DeriveStorageProfileID(workspace.BackendS3, "fake")
}
func (fakeS3Backend) PrepareMount(context.Context, workspace.Binding) (instance.WorkspaceMountPlan, error) {
	return instance.WorkspaceMountPlan{}, nil
}
func (fakeS3Backend) ValidateMountEvidence(context.Context, workspace.Binding, instance.WorkspaceMountEvidence) error {
	return nil
}
func (fakeS3Backend) Hydrate(context.Context, *workspace.Binding, *workspace.WorkspaceRecord, workspace.HydrateHooks) error {
	return nil
}
func (fakeS3Backend) Commit(context.Context, *workspace.Binding, *workspace.WorkspaceRecord, workspace.CommitHooks) error {
	return nil
}
func (fakeS3Backend) CleanupOnAbort(context.Context, workspace.Binding) error     { return nil }
func (fakeS3Backend) CleanupAfterRemove(context.Context, workspace.Binding) error { return nil }

func TestWorkspaceSessionMultiSlotDockerVolumeAndExclusivity(t *testing.T) {
	regPath := filepath.Join(t.TempDir(), "bindings.json")
	reg, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defer func() { _ = reg.Close() }()

	mgr, err := workspace.NewManager("default", dockervolume.New(), reg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()

	// 1. Open multi-slot session -> derives server-controlled physical volume.
	sess, err := mgr.OpenSession(ctx, "ws-alpha", "user-1", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if sess.VolumeName == "" || sess.VolumeName == "ws-alpha" {
		t.Fatalf("expected server-derived volume name, got %q", sess.VolumeName)
	}

	// 2. Ordinary /instances MUST NOT be able to acquire the same physical workspace.
	if _, err := mgr.PrepareCreate(ctx, "inst-rogue", instance.Spec{
		Name: "rogue", Workload: instance.WorkloadShell, WorkspaceVolume: sess.VolumeName,
	}); !errors.Is(err, instance.ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy when /instances competes with active session, got %v", err)
	}

	// 3. Second session on same logical workspace MUST be rejected.
	if _, err := mgr.OpenSession(ctx, "ws-alpha", "user-1", "tenant-1"); !errors.Is(err, instance.ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy for concurrent session, got %v", err)
	}

	// 4. Attach coding (RW) and inspector (RO) slots to the same Session.
	planRW, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-coding", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember RW: %v", err)
	}
	if planRW.ReadOnly || planRW.Source != sess.VolumeName {
		t.Fatalf("unexpected RW plan: %+v", planRW)
	}
	planRO, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-ro", "inspector", 2, true)
	if err != nil {
		t.Fatalf("AttachSessionMember RO: %v", err)
	}
	if !planRO.ReadOnly || planRO.Source != sess.VolumeName {
		t.Fatalf("unexpected RO plan: %+v", planRO)
	}

	// 5. Confirm mount evidence: RO slot presenting ReadWrite=true MUST fail closed!
	if err := mgr.ConfirmSessionMemberActive(ctx, sess.SessionID, "slot-ro", instance.WorkspaceMountEvidence{
		Present: true, Kind: instance.WorkspaceMountVolume, Source: sess.VolumeName,
		Target: instance.WorkspaceTargetPath, ReadWrite: true, Labels: planRO.Labels,
	}); !errors.Is(err, workspace.ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined when RO slot runs RW, got %v", err)
	}
	// Member is now outcome_unknown -> CloseSession MUST fail!
	if err := mgr.CloseSession(ctx, sess.SessionID); !errors.Is(err, workspace.ErrSessionActiveMembers) {
		t.Fatalf("expected ErrSessionActiveMembers while member outcome_unknown, got %v", err)
	}

	// 6. Confirm RW slot with matching evidence succeeds.
	if err := mgr.ConfirmSessionMemberActive(ctx, sess.SessionID, "slot-coding", instance.WorkspaceMountEvidence{
		Present: true, Kind: instance.WorkspaceMountVolume, Source: sess.VolumeName,
		Target: instance.WorkspaceTargetPath, ReadWrite: true, Labels: planRW.Labels,
	}); err != nil {
		t.Fatalf("ConfirmSessionMemberActive RW: %v", err)
	}

	// 7. Re-open persisted v2 registry from disk and verify session + members survived!
	if err := reg.Close(); err != nil {
		t.Fatalf("reg.Close: %v", err)
	}
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatalf("OpenRegistry reload v2: %v", err)
	}
	defer func() { _ = reg2.Close() }()
	mgr2, err := workspace.NewManager("default", dockervolume.New(), reg2)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	reloaded, ok := reg2.GetSession(sess.SessionID)
	if !ok || len(reloaded.Members) != 2 || reloaded.Members["slot-coding"].State != workspace.MemberActive || reloaded.Members["slot-ro"].State != workspace.MemberOutcomeUnknown {
		t.Fatalf("unexpected reloaded session: ok=%v sess=%+v", ok, reloaded)
	}

	// 8. Detach both members -> CloseSession succeeds -> /instances still cannot
	// claim the reserved sbx-ws-* prefix, while a new Composable session can open cleanly.
	if err := mgr2.DetachSessionMember(ctx, sess.SessionID, "slot-coding"); err != nil {
		t.Fatalf("DetachSessionMember coding: %v", err)
	}
	if err := mgr2.DetachSessionMember(ctx, sess.SessionID, "slot-ro"); err != nil {
		t.Fatalf("DetachSessionMember ro: %v", err)
	}
	if err := mgr2.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession after all detached: %v", err)
	}
	if _, err := mgr2.PrepareCreate(ctx, "inst-after", instance.Spec{
		Name: "after", Workload: instance.WorkloadShell, WorkspaceVolume: sess.VolumeName,
	}); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected /instances PrepareCreate to reject reserved sbx-ws-* prefix even after session closed, got %v", err)
	}
	sess2, err := mgr2.OpenSession(ctx, "ws-alpha", "user-1", "tenant-1")
	if err != nil {
		t.Fatalf("expected new OpenSession to succeed after previous session closed, got %v", err)
	}
	if err := mgr2.CloseSession(ctx, sess2.SessionID); err != nil {
		t.Fatalf("CloseSession 2: %v", err)
	}
}

func TestWorkspaceSessionPOSIXMultiSlotAndROMountEvidence(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, posix.StorageIDMarkerFile), []byte("test-posix\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	gid := os.Getgid()
	user := itoa(uid) + ":" + itoa(gid)
	if uid == 0 {
		user = "1000:1000"
	}
	backend, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: false,
		StorageID:    "test-posix",
		WorkloadUser: user,
		MountChecker: func(string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatalf("posix.New: %v", err)
	}
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	mgr, err := workspace.NewManager("default", backend, reg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()

	sess, err := mgr.OpenSession(ctx, "ws-posix", "u1", "t1")
	if err != nil {
		t.Fatalf("OpenSession posix: %v", err)
	}
	p1, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-1", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember 1: %v", err)
	}
	p2, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-2", "vscode", 2, true)
	if err != nil {
		t.Fatalf("AttachSessionMember 2 RO: %v", err)
	}
	if p1.Source != p2.Source || p1.Kind != instance.WorkspaceMountBind || !p2.ReadOnly {
		t.Fatalf("POSIX session slots must share controlled host dir: p1=%+v p2=%+v", p1, p2)
	}
	if err := mgr.ConfirmSessionMemberActive(ctx, sess.SessionID, "slot-2", instance.WorkspaceMountEvidence{
		Present: true, Kind: instance.WorkspaceMountBind, Source: p2.Source,
		Target: instance.WorkspaceTargetPath, ReadWrite: false, Labels: p2.Labels,
	}); err != nil {
		t.Fatalf("ConfirmSessionMemberActive RO valid evidence: %v", err)
	}
}

func TestWorkspaceSessionRejectsS3BackendBeforeDockerCreation(t *testing.T) {
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	mgr, err := workspace.NewManager("default", fakeS3Backend{}, reg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := mgr.OpenSession(context.Background(), "ws-s3", "u1", "t1"); !errors.Is(err, workspace.ErrMultiSlotUnsupported) {
		t.Fatalf("expected ErrMultiSlotUnsupported on S3 backend, got %v", err)
	}
}

func TestLegacyV1RegistryRemainsCompatibleOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.json")
	vol := "legacy-vol"
	wsID := workspace.DeriveWorkspaceID("default", vol)
	prof := dockervolume.New().StorageProfileID()
	raw, err := json.Marshal(map[string]any{
		"version": 1,
		"bindings": []any{
			map[string]any{
				"instance_id":              "inst-v1",
				"workspace_id":             wsID,
				"namespace":                "default",
				"volume_name":              vol,
				"backend":                  "docker_volume",
				"storage_profile_id":       prof,
				"format_version":           1,
				"attachment_id":            "att-v1",
				"generation":               1,
				"fence":                    1,
				"state":                    "active",
				"materialization_complete": true,
				"write_possible":           true,
				"updated_at":               time.Now().UTC(),
			},
		},
		"workspaces": []any{
			map[string]any{
				"workspace_id":       wsID,
				"namespace":          "default",
				"volume_name":        vol,
				"backend":            "docker_volume",
				"storage_profile_id": prof,
				"active_instance_id": "inst-v1",
				"active_binding_id":  "att-v1",
				"generation":         1,
				"fence":              1,
				"created_at":         time.Now().UTC(),
				"last_attached_at":   time.Now().UTC(),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := workspace.OpenRegistry(path)
	if err != nil {
		t.Fatalf("OpenRegistry v1 compat: %v", err)
	}
	defer func() { _ = reg.Close() }()
	if _, ok := reg.GetBinding("inst-v1"); !ok {
		t.Fatal("expected v1 binding loaded cleanly")
	}
}

// P1-01 regression test: ConfirmSessionMemberActive must wrap ErrOwnershipMismatch
// ONLY for confirmed mount mismatches, NOT for context cancellation / infra errors.
func TestConfirmSessionMemberActiveSeparatesInfraFromOwnershipMismatch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, posix.StorageIDMarkerFile), []byte("posix-p101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	user := itoa(os.Getuid()) + ":" + itoa(os.Getgid())
	if os.Getuid() == 0 {
		user = "1000:1000"
	}
	backend, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: false,
		StorageID:    "posix-p101",
		WorkloadUser: user,
		MountChecker: func(string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatalf("posix.New: %v", err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, err := workspace.NewManager("default", backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(ctx, "ws-p101", "alice", "t1")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-1", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Context canceled during mount validation -> infra error, MUST NOT wrap ErrOwnershipMismatch!
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	infraErr := mgr.ConfirmSessionMemberActive(canceledCtx, sess.SessionID, "slot-1", instance.WorkspaceMountEvidence{
		Present: true, Kind: plan.Kind, Source: plan.Source, Target: plan.Target, ReadWrite: true, Labels: plan.Labels,
	})
	if infraErr == nil {
		t.Fatal("expected error for canceled context")
	}
	if errors.Is(infraErr, instance.ErrOwnershipMismatch) {
		t.Fatalf("P1-01: canceled context MUST NOT be misclassified as ErrOwnershipMismatch: %v", infraErr)
	}

	// 2. Confirmed wrong bind mount source -> MUST wrap BOTH ErrQuarantined and ErrOwnershipMismatch!
	mismatchErr := mgr.ConfirmSessionMemberActive(ctx, sess.SessionID, "slot-1", instance.WorkspaceMountEvidence{
		Present: true, Kind: plan.Kind, Source: "/wrong/host/path", Target: plan.Target, ReadWrite: true, Labels: plan.Labels,
	})
	if !errors.Is(mismatchErr, workspace.ErrQuarantined) || !errors.Is(mismatchErr, instance.ErrOwnershipMismatch) {
		t.Fatalf("P1-01: confirmed source mismatch must wrap ErrQuarantined + ErrOwnershipMismatch, got %v", mismatchErr)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

type fakeMultiSlotS3Backend struct {
	enabled         bool
	hydrateCalls    int
	flushCalls      int
	cleanupCalls    int
	prepareCalls    int
	hydrateErr      error
	flushErr        error
	cleanupErr      error
	onHydrate       func(sess *workspace.WorkspaceSession, rec *workspace.WorkspaceRecord, hooks workspace.HydrateHooks) error
	onFlush         func(sess *workspace.WorkspaceSession, rec *workspace.WorkspaceRecord, hooks workspace.CommitHooks) error
	profileOverride string
}

func (f *fakeMultiSlotS3Backend) Kind() workspace.BackendKind { return workspace.BackendS3 }
func (f *fakeMultiSlotS3Backend) StorageProfileID() string {
	if f.profileOverride != "" {
		return f.profileOverride
	}
	return workspace.DeriveStorageProfileID(workspace.BackendS3, "fake-multislot")
}
func (f *fakeMultiSlotS3Backend) PrepareMount(_ context.Context, b workspace.Binding) (instance.WorkspaceMountPlan, error) {
	f.prepareCalls++
	return instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: "/tmp/fake-s3-mounts/" + b.AttachmentID,
		Target: instance.WorkspaceTargetPath,
		Labels: b.RecoveryLabels(),
	}, nil
}
func (f *fakeMultiSlotS3Backend) ValidateMountEvidence(_ context.Context, b workspace.Binding, ev instance.WorkspaceMountEvidence) error {
	if !ev.Present || ev.Kind != instance.WorkspaceMountBind || ev.Source != "/tmp/fake-s3-mounts/"+b.AttachmentID {
		return instance.ErrOwnershipMismatch
	}
	return nil
}
func (f *fakeMultiSlotS3Backend) Hydrate(context.Context, *workspace.Binding, *workspace.WorkspaceRecord, workspace.HydrateHooks) error {
	return nil
}
func (f *fakeMultiSlotS3Backend) Commit(context.Context, *workspace.Binding, *workspace.WorkspaceRecord, workspace.CommitHooks) error {
	return nil
}
func (f *fakeMultiSlotS3Backend) CleanupOnAbort(context.Context, workspace.Binding) error { return nil }
func (f *fakeMultiSlotS3Backend) CleanupAfterRemove(context.Context, workspace.Binding) error {
	return nil
}
func (f *fakeMultiSlotS3Backend) SupportsMultiSlotSession() bool { return f.enabled }
func (f *fakeMultiSlotS3Backend) HydrateSession(_ context.Context, sess *workspace.WorkspaceSession, rec *workspace.WorkspaceRecord, hooks workspace.HydrateHooks) error {
	f.hydrateCalls++
	if f.onHydrate != nil {
		return f.onHydrate(sess, rec, hooks)
	}
	if f.hydrateErr != nil {
		return f.hydrateErr
	}
	sess.ChunkManifestID = "cm-init-1"
	return nil
}
func (f *fakeMultiSlotS3Backend) FlushSession(_ context.Context, sess *workspace.WorkspaceSession, rec *workspace.WorkspaceRecord, hooks workspace.CommitHooks) error {
	f.flushCalls++
	if f.onFlush != nil {
		return f.onFlush(sess, rec, hooks)
	}
	if f.flushErr != nil {
		return f.flushErr
	}
	commitID := "c-" + itoa(f.flushCalls) + "-deadbeef"
	manifestKey := "prefix/" + workspace.DeriveScopeHash(sess.Namespace) + "/" + sess.WorkspaceID + "/manifests/" + commitID + ".json"
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if hooks.PersistPendingCommit != nil {
		if err := hooks.PersistPendingCommit(context.Background(), workspace.PendingCommit{
			CommitID:         commitID,
			ArchiveDigest:    digest,
			ManifestKey:      manifestKey,
			ExpectedBaseETag: sess.BaseETag,
		}); err != nil {
			return err
		}
	}
	etag := `"0123456789abcdef0123456789abcde` + itoa(f.flushCalls) + `"`
	sess.BaseRevision = commitID
	sess.BaseETag = etag
	sess.SnapshotDigest = digest
	sess.ChunkManifestID = "cm-flush-" + itoa(f.flushCalls)
	rec.Initialized = true
	rec.RemoteObserved = true
	rec.LastCommitID = commitID
	rec.LastETag = etag
	return nil
}
func (f *fakeMultiSlotS3Backend) CleanupSessionScratch(context.Context, workspace.WorkspaceSession) error {
	f.cleanupCalls++
	return f.cleanupErr
}

func TestSessionLifecycleBackendOpenAttachFlushCloseAndRegistryValidation(t *testing.T) {
	ctx := context.Background()
	regPath := filepath.Join(t.TempDir(), "bindings.json")
	reg, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defer func() { _ = reg.Close() }()

	// Disabled SessionLifecycleBackend fails closed.
	disabled := &fakeMultiSlotS3Backend{enabled: false}
	mgrDisabled, err := workspace.NewManager("ns-s3", disabled, reg)
	if err != nil {
		t.Fatal(err)
	}
	if mgrDisabled.SupportsMultiSlotSessions() {
		t.Fatal("expected SupportsMultiSlotSessions=false when SupportsMultiSlotSession() is false")
	}
	if _, err := mgrDisabled.OpenSession(ctx, "ws-s3", "alice", "t1"); !errors.Is(err, workspace.ErrMultiSlotUnsupported) {
		t.Fatalf("expected ErrMultiSlotUnsupported, got %v", err)
	}

	// Enabled SessionLifecycleBackend hydrates under lock before marking SessionActive.
	now := time.Date(2026, 12, 31, 4, 0, 0, 0, time.UTC)
	var stateDuringHydrate workspace.SessionState
	var matDuringHydrate bool
	backend := &fakeMultiSlotS3Backend{enabled: true}
	backend.onHydrate = func(sess *workspace.WorkspaceSession, rec *workspace.WorkspaceRecord, _ workspace.HydrateHooks) error {
		cur, ok := reg.GetSession(sess.SessionID)
		if !ok {
			return errors.New("session not persisted before HydrateSession")
		}
		stateDuringHydrate = cur.State
		matDuringHydrate = cur.MaterializationComplete
		sess.ChunkManifestID = "cm-hydrated-1"
		return nil
	}
	mgr, err := workspace.NewManager("ns-s3", backend, reg, workspace.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	if !mgr.SupportsMultiSlotSessions() {
		t.Fatal("expected SupportsMultiSlotSessions=true for enabled SessionLifecycleBackend")
	}

	sess, err := mgr.OpenSession(ctx, "ws-cloud", "alice", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if stateDuringHydrate != workspace.SessionHydrating || matDuringHydrate {
		t.Fatalf("during HydrateSession got state=%s mat=%v, want hydrating/false", stateDuringHydrate, matDuringHydrate)
	}
	if sess.State != workspace.SessionActive || !sess.MaterializationComplete || sess.WritePossible || sess.SyncState != workspace.SyncStateHydrated || sess.ChunkManifestID != "cm-hydrated-1" {
		t.Fatalf("unexpected active session after OpenSession: %+v", sess)
	}

	// RO attach must NOT flip WritePossible to true.
	planRO, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-ro", "browser", 1, true)
	if err != nil {
		t.Fatalf("AttachSessionMember RO: %v", err)
	}
	gotRO, _ := reg.GetSession(sess.SessionID)
	if gotRO.WritePossible {
		t.Fatal("RO attach must not set WritePossible=true")
	}
	if err := mgr.ConfirmSessionMemberActive(ctx, sess.SessionID, "slot-ro", instance.WorkspaceMountEvidence{
		Present: true, Kind: planRO.Kind, Source: planRO.Source, Target: planRO.Target, ReadWrite: false, Labels: planRO.Labels,
	}); err != nil {
		t.Fatalf("ConfirmSessionMemberActive RO: %v", err)
	}

	// RW attach MUST durably set WritePossible=true BEFORE returning mount plan.
	planRW, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-rw", "coding", 2, false)
	if err != nil {
		t.Fatalf("AttachSessionMember RW: %v", err)
	}
	gotRW, _ := reg.GetSession(sess.SessionID)
	if !gotRW.WritePossible {
		t.Fatal("RW attach must durably set WritePossible=true")
	}
	if err := mgr.ConfirmSessionMemberActive(ctx, sess.SessionID, "slot-rw", instance.WorkspaceMountEvidence{
		Present: true, Kind: planRW.Kind, Source: planRW.Source, Target: planRW.Target, ReadWrite: true, Labels: planRW.Labels,
	}); err != nil {
		t.Fatalf("ConfirmSessionMemberActive RW on uninitialized S3 workspace: %v", err)
	}

	// Mid-session FlushSession while RW slot is active commits and retains WritePossible=true!
	now = now.Add(5 * time.Minute)
	if err := mgr.FlushSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("FlushSession mid-session: %v", err)
	}
	flushed, _ := reg.GetSession(sess.SessionID)
	if flushed.SyncState != workspace.SyncStateCommitted || flushed.LastFlushedAt == nil || !flushed.WritePossible || flushed.PendingCommit != nil {
		t.Fatalf("unexpected session after mid-session FlushSession: %+v", flushed)
	}

	// Verify S3 session survives persistence reload from disk.
	if err := reg.Close(); err != nil {
		t.Fatal(err)
	}
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatalf("OpenRegistry reload S3 session: %v", err)
	}
	defer func() { _ = reg2.Close() }()
	reloaded, ok := reg2.GetSession(sess.SessionID)
	if !ok || reloaded.Backend != workspace.BackendS3 || reloaded.ChunkManifestID != "cm-flush-1" || reloaded.LastFlushedAt == nil {
		t.Fatalf("unexpected reloaded S3 session: ok=%v sess=%+v", ok, reloaded)
	}

	mgr2, err := workspace.NewManager("ns-s3", backend, reg2, workspace.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.DetachSessionMember(ctx, sess.SessionID, "slot-ro"); err != nil {
		t.Fatal(err)
	}
	if err := mgr2.DetachSessionMember(ctx, sess.SessionID, "slot-rw"); err != nil {
		t.Fatal(err)
	}

	// Transient flush failure on CloseSession -> commit_pending, retains session & skips cleanup.
	backend.flushErr = errors.New("transient s3 503")
	if err := mgr2.CloseSession(ctx, sess.SessionID); err == nil {
		t.Fatal("expected CloseSession to fail on transient flush error")
	}
	if backend.cleanupCalls != 0 {
		t.Fatalf("CleanupSessionScratch called %d times on failed flush, want 0", backend.cleanupCalls)
	}
	pendingSess, ok := reg2.GetSession(sess.SessionID)
	if !ok || pendingSess.SyncState != workspace.SyncStateCommitPending || !pendingSess.WritePossible {
		t.Fatalf("expected commit_pending session retained, got ok=%v sess=%+v", ok, pendingSess)
	}

	// Retry CloseSession after transient error clears -> commits, cleans scratch, releases session!
	backend.flushErr = nil
	if err := mgr2.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession retry: %v", err)
	}
	if backend.cleanupCalls != 1 {
		t.Fatalf("cleanupCalls = %d, want 1", backend.cleanupCalls)
	}
	if _, still := reg2.GetSession(sess.SessionID); still {
		t.Fatal("session should be removed after confirmed CloseSession")
	}
}

func TestRegistryValidationRejectsMalformedS3Sessions(t *testing.T) {
	dir := t.TempDir()
	ns := "ns-s3-val"
	vol := workspace.DeriveComposableVolumeName(ns, "tenant-1", "ws-1")
	wsID := workspace.DeriveWorkspaceID(ns, vol)
	scopeHash := workspace.DeriveScopeHash(ns)
	validManifest := "prefix/" + scopeHash + "/" + wsID + "/manifests/c-1-abc.json"
	validDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	type doc struct {
		Version    int                           `json:"version"`
		Bindings   []*workspace.Binding          `json:"bindings"`
		Workspaces []*workspace.WorkspaceRecord  `json:"workspaces"`
		Sessions   []*workspace.WorkspaceSession `json:"sessions"`
	}
	baseline := func() doc {
		return doc{
			Version: 2,
			Workspaces: []*workspace.WorkspaceRecord{{
				WorkspaceID:      wsID,
				Namespace:        ns,
				VolumeName:       vol,
				Backend:          workspace.BackendS3,
				StorageProfileID: "prof-s3",
				ActiveSessionID:  "sess-1",
				Generation:       1,
				Fence:            1,
			}},
			Sessions: []*workspace.WorkspaceSession{{
				SessionID:               "sess-1",
				WorkspaceID:             wsID,
				LogicalID:               "ws-1",
				TenantID:                "tenant-1",
				Namespace:               ns,
				VolumeName:              vol,
				Backend:                 workspace.BackendS3,
				StorageProfileID:        "prof-s3",
				FormatVersion:           workspace.FormatVersionV1,
				Generation:              1,
				Fence:                   1,
				State:                   workspace.SessionActive,
				BaseETag:                `"0123456789abcdef"`,
				SnapshotDigest:          validDigest,
				MaterializationComplete: true,
				WritePossible:           true,
				ChunkManifestID:         "cm-sess-1",
				SyncState:               workspace.SyncStateHydrated,
				Members:                 map[string]*workspace.SessionMember{},
			}},
		}
	}
	writeAndOpen := func(name string, d doc) error {
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := workspace.OpenRegistry(p)
		if r != nil {
			_ = r.Close()
		}
		return err
	}

	if err := writeAndOpen("baseline", baseline()); err != nil {
		t.Fatalf("valid S3 session baseline failed: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*doc)
	}{
		{"invalid_sync_state", func(d *doc) { d.Sessions[0].SyncState = "bogus" }},
		{"weak_base_etag", func(d *doc) { d.Sessions[0].BaseETag = `W/"abc"` }},
		{"bad_snapshot_digest", func(d *doc) { d.Sessions[0].SnapshotDigest = "md5:1234" }},
		{"bad_chunk_manifest_id", func(d *doc) { d.Sessions[0].ChunkManifestID = "../escape" }},
		{"hydrating_with_mat_true", func(d *doc) {
			d.Sessions[0].State = workspace.SessionHydrating
			d.Sessions[0].MaterializationComplete = true
		}},
		{"active_s3_without_mat", func(d *doc) { d.Sessions[0].MaterializationComplete = false }},
		{"commit_pending_without_write_possible", func(d *doc) {
			d.Sessions[0].SyncState = workspace.SyncStateCommitPending
			d.Sessions[0].WritePossible = false
		}},
		{"pending_commit_outside_scope", func(d *doc) {
			d.Sessions[0].PendingCommit = &workspace.PendingCommit{
				CommitID:         "c-1-abc",
				ArchiveDigest:    validDigest,
				ManifestKey:      "other/manifests/c-1-abc.json",
				ExpectedBaseETag: `"0123456789abcdef"`,
			}
		}},
		{"pending_commit_etag_mismatch", func(d *doc) {
			d.Sessions[0].PendingCommit = &workspace.PendingCommit{
				CommitID:         "c-1-abc",
				ArchiveDigest:    validDigest,
				ManifestKey:      validManifest,
				ExpectedBaseETag: `"other-etag"`,
			}
		}},
		{"pending_commit_on_posix", func(d *doc) {
			d.Workspaces[0].Backend = workspace.BackendPOSIX
			d.Sessions[0].Backend = workspace.BackendPOSIX
			d.Sessions[0].PendingCommit = &workspace.PendingCommit{
				CommitID:         "c-1-abc",
				ArchiveDigest:    validDigest,
				ManifestKey:      validManifest,
				ExpectedBaseETag: `"0123456789abcdef"`,
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := baseline()
			tc.mutate(&d)
			if err := writeAndOpen(tc.name, d); err == nil {
				t.Fatalf("expected OpenRegistry to reject mutation %s", tc.name)
			}
		})
	}
}

func TestFlushSessionNoOpOnLocalBackends(t *testing.T) {
	ctx := context.Background()
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := workspace.NewManager("default", dockervolume.New(), reg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(ctx, "ws-local", "u1", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.FlushSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("FlushSession on docker_volume: %v", err)
	}
	if err := mgr.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatal(err)
	}
}

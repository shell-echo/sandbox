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

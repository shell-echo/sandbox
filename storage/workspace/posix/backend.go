// Package posix implements a pre-mounted shared POSIX workspace backend
// (such as host-mounted CFS, NAS, EFS, JuiceFS, CephFS, or NFS) with
// kernel-bounded directory operations (os.OpenRoot), mount-point verification,
// workload UID/GID verification, and single-controller persistence semantics.
package posix

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

const (
	// StorageIDMarkerFile is the optional administrator-provisioned identity
	// marker placed at <posix.root>/.sandbox-storage-id to prove the mounted
	// filesystem matches the configured storage_id (P1-N3).
	StorageIDMarkerFile     = ".sandbox-storage-id"
	maxStorageIDMarkerBytes = 128
)

// Config configures the POSIX shared directory backend.
type Config struct {
	Root         string
	RequireMount bool
	StorageID    string
	WorkloadUser string
	// MountChecker optionally overrides workspace.IsMountPoint (for tests).
	MountChecker func(path string) (bool, error)
}

// Backend maps logical workspaces onto versioned, fixed-length directories
// under a controlled administrator-mounted POSIX root:
//
//	<root>/v1/<scope-hash>/<workspace-hash>
type Backend struct {
	root         string
	requireMount bool
	storageID    string
	profileID    string
	leafDirPerm  os.FileMode
	mountChecker func(path string) (bool, error)
}

// New validates the POSIX root directory, mount state, workload UID/GID access,
// and real write access before accepting traffic. It never weakens permissions
// to 0777 or runs privileged recursive chown.
func New(cfg Config) (*Backend, error) {
	if cfg.Root == "" || !filepath.IsAbs(cfg.Root) || filepath.Clean(cfg.Root) != cfg.Root || cfg.Root == "/" {
		return nil, errors.New("posix workspace root must be a clean non-root absolute path")
	}
	leafPerm, err := workspace.VerifyWorkloadDirectoryAccess(cfg.WorkloadUser)
	if err != nil {
		return nil, err
	}
	checker := cfg.MountChecker
	if checker == nil {
		checker = workspace.IsMountPoint
	}
	b := &Backend{
		root:         cfg.Root,
		requireMount: cfg.RequireMount,
		storageID:    cfg.StorageID,
		profileID:    workspace.DeriveStorageProfileID(workspace.BackendPOSIX, cfg.Root, cfg.StorageID),
		leafDirPerm:  leafPerm,
		mountChecker: checker,
	}
	if err := b.preflight(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Backend) preflight() error {
	if err := b.verifyRootAndMount(); err != nil {
		return err
	}
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return fmt.Errorf("open posix workspace root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureDirInRoot(rootFS, "v1", 0o755); err != nil {
		return fmt.Errorf("prepare posix v1 directory: %w", err)
	}
	// Use a randomized exclusive probe filename so an interrupted preflight
	// never wedges future startups (P2-08).
	probeName := "v1/.sandbox-preflight-" + randomHex8()
	f, err := rootFS.OpenFile(probeName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("posix root write preflight failed (check export permissions and UID/GID mapping): %w", err)
	}
	closeErr := f.Close()
	removeErr := rootFS.Remove(probeName)
	if closeErr != nil || removeErr != nil {
		return fmt.Errorf("posix root write preflight cleanup failed: %w", errors.Join(closeErr, removeErr))
	}
	return nil
}

// ArchiveWorkspace streams a kernel-confined tar archive of the workspace's
// POSIX leaf directory while rejecting symlinks, hardlinks, devices, and
// oversized trees.
func (b *Backend) ArchiveWorkspace(ctx context.Context, binding workspace.Binding, dst io.Writer) (snapshot.ArchiveStats, error) {
	if err := ctx.Err(); err != nil {
		return snapshot.ArchiveStats{}, err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return snapshot.ArchiveStats{}, err
	}
	_, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		return snapshot.ArchiveStats{}, err
	}
	hostDir := filepath.Join(b.root, filepath.FromSlash(relWorkspace))
	return snapshot.Archive(ctx, hostDir, dst, snapshot.Limits{})
}

// RestoreWorkspace stages and validates the incoming tar archive in an isolated
// sibling directory before clearing existing children inside the workspace leaf
// directory and moving staged entries into place. Keeping the leaf directory
// inode intact ensures already-mounted containers observe the restored tree.
func (b *Backend) RestoreWorkspace(ctx context.Context, binding workspace.Binding, src io.Reader) (snapshot.RestoreStats, error) {
	if err := ctx.Err(); err != nil {
		return snapshot.RestoreStats{}, err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return snapshot.RestoreStats{}, err
	}
	relScope, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		return snapshot.RestoreStats{}, err
	}

	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("open posix root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureDirInRoot(rootFS, "v1", 0o755); err != nil {
		return snapshot.RestoreStats{}, err
	}
	if err := ensureDirInRoot(rootFS, relScope, 0o755); err != nil {
		return snapshot.RestoreStats{}, err
	}
	if err := ensureDirInRoot(rootFS, relWorkspace, b.leafDirPerm); err != nil {
		return snapshot.RestoreStats{}, err
	}

	stageRel := relScope + "/." + binding.WorkspaceID + ".restore-" + randomHex8()
	if err := rootFS.Mkdir(stageRel, 0o700); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("create snapshot staging dir: %w", err)
	}
	stageHost := filepath.Join(b.root, filepath.FromSlash(stageRel))
	defer func() { _ = os.RemoveAll(stageHost) }()

	stats, err := snapshot.Restore(ctx, src, stageHost, snapshot.Limits{})
	if err != nil {
		return snapshot.RestoreStats{}, err
	}

	// Swap children inside the workspace leaf directory while preserving the
	// leaf directory inode for live bind-mounted containers. Existing entries
	// are moved into a same-filesystem backup directory first so any promotion
	// failure rolls back cleanly without leaving a partial or empty workspace.
	hostDir := filepath.Join(b.root, filepath.FromSlash(relWorkspace))
	wsRoot, err := os.OpenRoot(hostDir)
	if err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("open workspace dir for restore: %w", err)
	}
	defer wsRoot.Close()

	backupRel := relScope + "/." + binding.WorkspaceID + ".restore-backup-" + randomHex8()
	if err := rootFS.Mkdir(backupRel, 0o700); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("create snapshot restore backup dir: %w", err)
	}
	backupHost := filepath.Join(b.root, filepath.FromSlash(backupRel))
	removeBackup := true
	defer func() {
		if removeBackup {
			_ = os.RemoveAll(backupHost)
		}
	}()

	existing, err := os.ReadDir(hostDir)
	if err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("list workspace dir for restore: %w", err)
	}
	movedExisting := make([]string, 0, len(existing))
	rollbackExisting := func() {
		for i := len(movedExisting) - 1; i >= 0; i-- {
			name := movedExisting[i]
			if err := os.Rename(filepath.Join(backupHost, name), filepath.Join(hostDir, name)); err != nil {
				removeBackup = false
			}
		}
	}
	for _, entry := range existing {
		name := entry.Name()
		if err := os.Rename(filepath.Join(hostDir, name), filepath.Join(backupHost, name)); err != nil {
			rollbackExisting()
			return snapshot.RestoreStats{}, fmt.Errorf("backup workspace entry %q: %w", name, err)
		}
		movedExisting = append(movedExisting, name)
	}

	stagedEntries, err := os.ReadDir(stageHost)
	if err != nil {
		rollbackExisting()
		return snapshot.RestoreStats{}, fmt.Errorf("list staged snapshot entries: %w", err)
	}
	promoted := make([]string, 0, len(stagedEntries))
	for _, entry := range stagedEntries {
		name := entry.Name()
		srcEntry := filepath.Join(stageHost, name)
		dstEntry := filepath.Join(hostDir, name)
		if err := os.Rename(srcEntry, dstEntry); err != nil {
			for i := len(promoted) - 1; i >= 0; i-- {
				_ = wsRoot.RemoveAll(promoted[i])
			}
			rollbackExisting()
			return snapshot.RestoreStats{}, fmt.Errorf("promote staged entry %q: %w", name, err)
		}
		promoted = append(promoted, name)
	}
	return stats, nil
}

func (b *Backend) Kind() workspace.BackendKind {
	return workspace.BackendPOSIX
}

func (b *Backend) StorageProfileID() string {
	return b.profileID
}

func (b *Backend) PrepareMount(ctx context.Context, binding workspace.Binding) (instance.WorkspaceMountPlan, error) {
	if err := ctx.Err(); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	relScope, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		return instance.WorkspaceMountPlan{}, err
	}

	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return instance.WorkspaceMountPlan{}, fmt.Errorf("open posix root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureDirInRoot(rootFS, "v1", 0o755); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	if err := ensureDirInRoot(rootFS, relScope, 0o755); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	if err := ensureDirInRoot(rootFS, relWorkspace, b.leafDirPerm); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}

	hostDir := filepath.Join(b.root, filepath.FromSlash(relWorkspace))
	return instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountBind,
		Source: hostDir,
		Target: instance.WorkspaceTargetPath,
		Labels: binding.RecoveryLabels(),
	}, nil
}

func (b *Backend) ValidateMountEvidence(ctx context.Context, binding workspace.Binding, evidence instance.WorkspaceMountEvidence) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return fmt.Errorf("%w: %v", workspace.ErrQuarantined, err)
	}
	_, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		return err
	}
	expectedHost := filepath.Join(b.root, filepath.FromSlash(relWorkspace))
	if !evidence.Present || evidence.Kind != instance.WorkspaceMountBind || filepath.Clean(evidence.Source) != expectedHost {
		return fmt.Errorf("%w: posix bind mount source mismatch", instance.ErrOwnershipMismatch)
	}
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return fmt.Errorf("open posix root: %w", err)
	}
	defer rootFS.Close()

	info, err := rootFS.Lstat(relWorkspace)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: posix workspace leaf directory missing", instance.ErrOwnershipMismatch)
		}
		return fmt.Errorf("lstat posix workspace leaf directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: posix workspace leaf directory replaced", instance.ErrOwnershipMismatch)
	}
	return nil
}

func (b *Backend) Hydrate(ctx context.Context, binding *workspace.Binding, _ *workspace.WorkspaceRecord, _ workspace.HydrateHooks) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return fmt.Errorf("%w: %v", workspace.ErrQuarantined, err)
	}
	_, relWorkspace, err := relativeWorkspaceDirs(*binding)
	if err != nil {
		return err
	}
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return fmt.Errorf("open posix root: %w", err)
	}
	defer rootFS.Close()

	info, err := rootFS.Lstat(relWorkspace)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: posix workspace directory missing or symlinked", workspace.ErrQuarantined)
	}
	return nil
}

func (b *Backend) Commit(ctx context.Context, binding *workspace.Binding, record *workspace.WorkspaceRecord, _ workspace.CommitHooks) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return fmt.Errorf("%w: %v", workspace.ErrQuarantined, err)
	}
	_, relWorkspace, err := relativeWorkspaceDirs(*binding)
	if err != nil {
		return err
	}
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return fmt.Errorf("open posix root: %w", err)
	}
	defer rootFS.Close()

	info, err := rootFS.Lstat(relWorkspace)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: posix workspace directory missing or symlinked", workspace.ErrQuarantined)
	}
	record.Initialized = true
	return nil
}

func (b *Backend) CleanupOnAbort(_ context.Context, _ workspace.Binding) error {
	// Never delete shared POSIX workspace directories on instance creation abort.
	return nil
}

func (b *Backend) CleanupAfterRemove(_ context.Context, _ workspace.Binding) error {
	// Remove(instance) MUST preserve shared POSIX workspace directories.
	return nil
}

// PurgeWorkspace physically deletes the workspace's kernel-confined POSIX
// directory tree under <root>/v1/<scope-hash>/<workspace-id> and fsyncs the
// parent scope directory (ADR 0062).
func (b *Backend) PurgeWorkspace(ctx context.Context, binding workspace.Binding) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	relScope, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		return false, err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return false, err
	}
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return false, fmt.Errorf("open posix workspace root: %w", err)
	}
	defer rootFS.Close()

	removedAny := false
	if _, err := rootFS.Lstat(relWorkspace); err == nil {
		if err := rootFS.RemoveAll(relWorkspace); err != nil {
			return false, fmt.Errorf("remove posix workspace dir: %w", err)
		}
		removedAny = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("lstat posix workspace dir: %w", err)
	}

	tempDirs, err := workspaceRestoreTempEntries(rootFS, relScope, binding.WorkspaceID, false)
	if err != nil {
		return false, fmt.Errorf("scan posix workspace restore artifacts: %w", err)
	}
	for _, entryName := range tempDirs {
		if err := rootFS.RemoveAll(relScope + "/" + entryName); err != nil {
			return false, fmt.Errorf("remove posix restore artifact %q: %w", entryName, err)
		}
		removedAny = true
	}
	if !removedAny {
		return false, nil
	}

	scopeDir, err := rootFS.Open(relScope)
	if err == nil {
		syncErr := scopeDir.Sync()
		closeErr := scopeDir.Close()
		if syncErr != nil || closeErr != nil {
			return false, fmt.Errorf("sync posix scope dir after purge: %w", errors.Join(syncErr, closeErr))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("open posix scope dir for sync: %w", err)
	}
	return true, nil
}

// VerifyWorkspaceAbsent independently inspects the POSIX root via os.OpenRoot
// to verify whether any physical directory or restore artifact remains for
// binding (ADR 0062).
func (b *Backend) VerifyWorkspaceAbsent(ctx context.Context, binding workspace.Binding) (bool, error) {
	if err := ctx.Err(); err != nil {
		return true, err
	}
	relScope, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		return true, err
	}
	if err := b.verifyRootAndMount(); err != nil {
		return true, err
	}
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return true, fmt.Errorf("open posix workspace root: %w", err)
	}
	defer rootFS.Close()

	_, err = rootFS.Lstat(relWorkspace)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("verify posix workspace absence: %w", err)
	}
	tempDirs, err := workspaceRestoreTempEntries(rootFS, relScope, binding.WorkspaceID, true)
	if err != nil {
		return true, fmt.Errorf("verify posix restore artifact absence: %w", err)
	}
	return len(tempDirs) > 0, nil
}

func workspaceRestoreTempEntries(rootFS *os.Root, relScope, workspaceID string, includeLegacyUnbound bool) ([]string, error) {
	scopeDir, err := rootFS.Open(relScope)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, readErr := scopeDir.ReadDir(-1)
	closeErr := scopeDir.Close()
	if readErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	prefix := "." + workspaceID + ".restore-"
	var matches []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, prefix) || (includeLegacyUnbound && strings.HasPrefix(name, ".restore-")) {
			matches = append(matches, name)
		}
	}
	return matches, nil
}

func (b *Backend) verifyRootAndMount() error {
	info, err := os.Lstat(b.root)
	if err != nil {
		return fmt.Errorf("stat posix root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("posix root must be a real directory, not a symlink")
	}
	if b.requireMount {
		mounted, err := b.mountChecker(b.root)
		if err != nil {
			return fmt.Errorf("verify posix mount: %w", err)
		}
		if !mounted {
			return errors.New("posix root is not an active mount point (refusing to write to local fallback directory)")
		}
	}
	if b.storageID != "" {
		if err := b.verifyStorageIDMarker(); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) verifyStorageIDMarker() error {
	rootFS, err := os.OpenRoot(b.root)
	if err != nil {
		return fmt.Errorf("open posix root for storage_id verification: %w", err)
	}
	defer rootFS.Close()

	info, err := rootFS.Lstat(StorageIDMarkerFile)
	if err != nil {
		return fmt.Errorf("posix storage_id marker %q missing or unreadable: %w", StorageIDMarkerFile, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxStorageIDMarkerBytes {
		return fmt.Errorf("posix storage_id marker %q must be a bounded regular non-symlink file", StorageIDMarkerFile)
	}
	f, err := rootFS.Open(StorageIDMarkerFile)
	if err != nil {
		return fmt.Errorf("open posix storage_id marker: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxStorageIDMarkerBytes+1))
	if err != nil || int64(len(raw)) > maxStorageIDMarkerBytes {
		return errors.New("read posix storage_id marker failed")
	}
	got := strings.TrimSpace(string(raw))
	if got != b.storageID {
		return fmt.Errorf("posix mounted storage_id mismatch: marker has %q, configured %q", got, b.storageID)
	}
	return nil
}

func ensureDirInRoot(rootFS *os.Root, rel string, perm os.FileMode) error {
	info, err := rootFS.Lstat(rel)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("posix path %q exists but is not a real directory", rel)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := rootFS.Mkdir(rel, perm); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err = rootFS.Lstat(rel)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("posix path %q could not be verified as a directory", rel)
	}
	return nil
}

func relativeWorkspaceDirs(binding workspace.Binding) (string, string, error) {
	if binding.Namespace == "" || !isLowerHex64(binding.WorkspaceID) {
		return "", "", errors.New("invalid posix workspace binding identity")
	}
	scopeHash := workspace.DeriveScopeHash(binding.Namespace)
	relScope := "v1/" + scopeHash
	relWorkspace := relScope + "/" + binding.WorkspaceID
	return relScope, relWorkspace, nil
}

func isLowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return !strings.Contains(v, "/")
}

func randomHex8() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var _ workspace.Backend = (*Backend)(nil)

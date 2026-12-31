// Package s3 implements the S3 Snapshot Local Workspace backend using
// internal/s3client and storage/workspace/snapshot. It stores immutable
// content-addressed tar snapshots (created with If-None-Match: * and verified
// by full SHA-256 on deduplication), immutable commit manifests, and a
// conditionally-updated HEAD pointer (If-None-Match / If-Match CAS) with
// durable PendingCommit recovery.
package s3

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/chunkstore"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

const (
	maxControlJSONBytes = 64 << 10
	defaultHydrateTime  = 300 * time.Second
	defaultFlushTime    = 300 * time.Second
	defaultConcurrency  = 2
)

// Config configures the S3 workspace snapshot backend.
type Config struct {
	Client                 *s3client.Client
	ScratchRoot            string
	WorkloadUser           string
	HydrateTimeout         time.Duration
	FlushTimeout           time.Duration
	Limits                 snapshot.Limits
	MaxConcurrentTransfers int
	Now                    func() time.Time

	// Optional multi-slot chunkstore configuration (safe defaults when zero).
	ChunkSize              int
	ChunkCacheMaxBytes     int64
	ChunkCacheWatermarkPct int
	ChunkCacheTTL          time.Duration
	ChunkSubPrefix         string
	DisableMultiSlot       bool
}

// Backend implements workspace.Backend, workspace.SessionLifecycleBackend,
// workspace.SessionSnapshotBackend, and workspace.StorageTelemetryBackend over
// an S3-compatible object store with os.OpenRoot-confined local scratch
// directories under ScratchRoot.
type Backend struct {
	client             *s3client.Client
	scratchRoot        string
	profileID          string
	leafDirPerm        os.FileMode
	hydrateTimeout     time.Duration
	flushTimeout       time.Duration
	limits             snapshot.Limits
	transferSem        chan struct{}
	now                func() time.Time
	multiSlotEnabled   bool
	chunkSize          int
	chunkCacheMaxBytes int64
	chunkOrigin        *deltaS3ChunkOrigin
	chunkStore         *chunkstore.Store
	hydrator           *chunkstore.MultiSlotHydrator

	pinMu             sync.Mutex
	sessionPins       map[string]*activeSessionPin
	manifestPinCounts map[string]int

	hydrateFlightMu sync.Mutex
	hydrateFlights  map[string]*hydrateSessionCall

	hydrateOps       atomic.Int64
	flushOps         atomic.Int64
	flushFailures    atomic.Int64
	conflictCount    atomic.Int64
	quarantinedCount atomic.Int64
}

// New validates cfg, verifies workload UID/GID directory access, prepares
// isolated scratch subdirectories (mounts, staging, archives) under
// os.OpenRoot(ScratchRoot), and sweeps orphaned temp artifacts from prior crashes.
func New(cfg Config) (*Backend, error) {
	if cfg.Client == nil {
		return nil, errors.New("s3 workspace backend requires an s3client.Client")
	}
	if cfg.ScratchRoot == "" || !filepath.IsAbs(cfg.ScratchRoot) || filepath.Clean(cfg.ScratchRoot) != cfg.ScratchRoot || cfg.ScratchRoot == "/" {
		return nil, errors.New("s3 scratch_root must be a clean non-root absolute path")
	}
	leafPerm, err := workspace.VerifyWorkloadDirectoryAccess(cfg.WorkloadUser)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.ScratchRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create s3 scratch_root: %w", err)
	}
	info, err := os.Lstat(cfg.ScratchRoot)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("s3 scratch_root must be a real directory, not a symlink")
	}
	rootFS, err := os.OpenRoot(cfg.ScratchRoot)
	if err != nil {
		return nil, fmt.Errorf("open s3 scratch_root: %w", err)
	}
	defer rootFS.Close()

	for _, sub := range []string{"mounts", "staging", "archives"} {
		if err := ensureSubdir(rootFS, sub, 0o700); err != nil {
			return nil, fmt.Errorf("prepare s3 scratch subdirectory %q: %w", sub, err)
		}
	}

	hydrateTimeout := cfg.HydrateTimeout
	if hydrateTimeout <= 0 {
		hydrateTimeout = defaultHydrateTime
	}
	flushTimeout := cfg.FlushTimeout
	if flushTimeout <= 0 {
		flushTimeout = defaultFlushTime
	}
	concurrency := cfg.MaxConcurrentTransfers
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	chunkSize := cfg.ChunkSize
	if chunkSize <= 0 {
		chunkSize = chunkstore.DefaultChunkBytes
	}
	cacheMaxBytes := cfg.ChunkCacheMaxBytes
	if cacheMaxBytes <= 0 {
		cacheMaxBytes = defaultChunkCacheMaxBytes
	}
	watermarkPct := cfg.ChunkCacheWatermarkPct
	if watermarkPct <= 0 {
		watermarkPct = chunkstore.DefaultWatermarkPct
	}
	cacheTTL := cfg.ChunkCacheTTL
	if cacheTTL <= 0 {
		cacheTTL = chunkstore.DefaultCacheTTL
	}
	subPrefix := strings.TrimSpace(cfg.ChunkSubPrefix)
	if subPrefix == "" {
		subPrefix = defaultChunkSubPrefix
	}
	chunkOrigin, err := newDeltaS3ChunkOrigin(cfg.Client, subPrefix)
	if err != nil {
		return nil, fmt.Errorf("initialize s3 chunkstore origin: %w", err)
	}
	chunkStore, err := chunkstore.NewStore(chunkOrigin, chunkSize, chunkstore.CacheConfig{
		MaxBytes:     cacheMaxBytes,
		WatermarkPct: watermarkPct,
		TTL:          cacheTTL,
		Now:          nowFn,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize s3 chunkstore cache: %w", err)
	}
	hydrator, err := chunkstore.NewMultiSlotHydrator(chunkStore)
	if err != nil {
		return nil, fmt.Errorf("initialize s3 multi-slot hydrator: %w", err)
	}

	profileParts := append(cfg.Client.ProfileComponents(), cfg.ScratchRoot, "scratch-v1")
	return &Backend{
		client:             cfg.Client,
		scratchRoot:        cfg.ScratchRoot,
		profileID:          workspace.DeriveStorageProfileID(workspace.BackendS3, profileParts...),
		leafDirPerm:        leafPerm,
		hydrateTimeout:     hydrateTimeout,
		flushTimeout:       flushTimeout,
		limits:             cfg.Limits.Normalized(),
		transferSem:        make(chan struct{}, concurrency),
		now:                nowFn,
		multiSlotEnabled:   !cfg.DisableMultiSlot,
		chunkSize:          chunkSize,
		chunkCacheMaxBytes: cacheMaxBytes,
		chunkOrigin:        chunkOrigin,
		chunkStore:         chunkStore,
		hydrator:           hydrator,
		sessionPins:        make(map[string]*activeSessionPin),
		manifestPinCounts:  make(map[string]int),
		hydrateFlights:     make(map[string]*hydrateSessionCall),
	}, nil
}

func (b *Backend) Kind() workspace.BackendKind {
	return workspace.BackendS3
}

func (b *Backend) StorageProfileID() string {
	return b.profileID
}

func (b *Backend) PrepareMount(ctx context.Context, binding workspace.Binding) (instance.WorkspaceMountPlan, error) {
	if err := ctx.Err(); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	relMount, err := relativeMountDir(binding.AttachmentID)
	if err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return instance.WorkspaceMountPlan{}, fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureSubdir(rootFS, relMount, b.leafDirPerm); err != nil {
		return instance.WorkspaceMountPlan{}, fmt.Errorf("prepare s3 scratch mount directory: %w", err)
	}
	hostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relMount))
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
	relMount, err := relativeMountDir(binding.AttachmentID)
	if err != nil {
		return err
	}
	expectedHost := filepath.Join(b.scratchRoot, filepath.FromSlash(relMount))
	if !evidence.Present || evidence.Kind != instance.WorkspaceMountBind || filepath.Clean(evidence.Source) != expectedHost {
		return fmt.Errorf("%w: s3 scratch bind mount source mismatch", instance.ErrOwnershipMismatch)
	}
	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()
	info, err := rootFS.Lstat(relMount)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: s3 scratch mount directory missing", instance.ErrOwnershipMismatch)
		}
		return fmt.Errorf("lstat s3 scratch mount directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: s3 scratch mount directory replaced", instance.ErrOwnershipMismatch)
	}
	return nil
}

// Hydrate downloads the remote HEAD snapshot into an os.OpenRoot-confined
// staging area, verifies strong ETag, byte size, and SHA-256 through EOF,
// extracts safely, and publishes into the container's stable mount path.
// It supports both legacy FormatVersionV1 monolithic .tar HEADs and
// FormatVersionV2 chunked manifests seamlessly.
func (b *Backend) Hydrate(ctx context.Context, binding *workspace.Binding, record *workspace.WorkspaceRecord, hooks workspace.HydrateHooks) (retErr error) {
	b.hydrateOps.Add(1)
	defer func() { b.recordHydrateResult(retErr) }()

	release, err := b.acquireTransfer(ctx)
	if err != nil {
		return err
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, b.hydrateTimeout)
	defer cancel()

	relMount, err := relativeMountDir(binding.AttachmentID)
	if err != nil {
		return err
	}

	wsPrefix, err := b.workspaceObjectPrefix(binding.Namespace, binding.WorkspaceID)
	if err != nil {
		return err
	}
	headKey := wsPrefix + "/HEAD"

	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	headBytes, headMeta, err := b.client.GetObjectBounded(opCtx, headKey, maxControlJSONBytes)
	if errors.Is(err, s3client.ErrNotFound) {
		// Distinguish brand-new workspace from remote data loss / wrong prefix (P1-07 / P2-11).
		if record.Initialized || record.RemoteObserved {
			return fmt.Errorf("%w: workspace %s was previously initialized/observed (last commit %s) but remote HEAD is missing",
				workspace.ErrRemoteMissing, binding.WorkspaceID[:12], record.LastCommitID)
		}
		if err := clearDirContentsInRoot(rootFS, relMount); err != nil {
			return fmt.Errorf("prepare empty mount dir: %w", err)
		}
		binding.BaseRevision = ""
		binding.BaseETag = ""
		binding.SnapshotDigest = ""
		return nil
	}
	if err != nil {
		return fmt.Errorf("fetch remote workspace HEAD: %w", err)
	}

	// P1-S3: Require a strong single ETag so subsequent If-Match CAS is exact.
	if err := s3client.ValidateStrongETag(headMeta.ETag); err != nil {
		return fmt.Errorf("%w: remote HEAD did not return a valid strong ETag", workspace.ErrQuarantined)
	}

	// P2-11: Durably record that remote HEAD exists before downloading/extracting.
	record.RemoteObserved = true
	if hooks.MarkRemoteObserved != nil {
		if err := hooks.MarkRemoteObserved(opCtx); err != nil {
			return fmt.Errorf("persist remote observation evidence: %w", err)
		}
	}

	var head snapshot.HeadPointer
	if err := decodeStrictJSON(headBytes, &head); err != nil {
		return fmt.Errorf("%w: invalid remote HEAD JSON: %v", workspace.ErrQuarantined, err)
	}
	if (head.FormatVersion != snapshot.FormatVersionV1 && head.FormatVersion != FormatVersionV2) ||
		head.CommitID == "" || !isValidDigest(head.ArchiveSHA256) {
		return fmt.Errorf("%w: remote HEAD metadata is invalid", workspace.ErrQuarantined)
	}
	expectedManifestKey := wsPrefix + "/manifests/" + head.CommitID + ".json"
	if head.ManifestKey != expectedManifestKey {
		return fmt.Errorf("%w: remote HEAD manifest key outside workspace scope", workspace.ErrQuarantined)
	}

	if head.FormatVersion == FormatVersionV2 {
		digest, err := b.hydrateV2IntoMount(opCtx, rootFS, relMount, binding.AttachmentID, head, false)
		if err != nil {
			return err
		}
		binding.BaseRevision = head.CommitID
		binding.BaseETag = headMeta.ETag
		binding.SnapshotDigest = digest
		record.Initialized = true
		record.RemoteObserved = true
		record.LastCommitID = head.CommitID
		record.LastETag = headMeta.ETag
		return nil
	}

	manifestBytes, _, err := b.client.GetObjectBounded(opCtx, head.ManifestKey, maxControlJSONBytes)
	if err != nil {
		return fmt.Errorf("fetch remote workspace manifest: %w", err)
	}
	var manifest snapshot.Manifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return fmt.Errorf("%w: invalid remote manifest JSON: %v", workspace.ErrQuarantined, err)
	}
	if manifest.FormatVersion != snapshot.FormatVersionV1 ||
		manifest.CommitID != head.CommitID ||
		manifest.ArchiveSHA256 != head.ArchiveSHA256 ||
		manifest.ArchiveBytes < 0 || manifest.ArchiveBytes > b.limits.MaxArchiveBytes ||
		manifest.ExpandedBytes < 0 || manifest.ExpandedBytes > b.limits.MaxExpandedBytes ||
		manifest.EntryCount < 0 || manifest.EntryCount > b.limits.MaxEntries {
		return fmt.Errorf("%w: remote manifest violates schema or quota", workspace.ErrQuarantined)
	}

	shaHex := strings.TrimPrefix(manifest.ArchiveSHA256, "sha256:")
	snapshotKey := wsPrefix + "/snapshots/" + shaHex + ".tar"

	relStage := "staging/" + binding.AttachmentID + "-" + randomHex8()
	relUnpacked := relStage + "/unpacked"
	if err := ensureSubdir(rootFS, relStage, 0o700); err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = removeTreeInRoot(rootFS, relStage) }()

	if err := ensureSubdir(rootFS, relUnpacked, 0o700); err != nil {
		return fmt.Errorf("create staging unpacked directory: %w", err)
	}

	relDownload := relStage + "/download.tar"
	dlFile, err := rootFS.OpenFile(relDownload, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("create staging archive file: %w", err)
	}
	defer dlFile.Close()

	dlMeta, gotSHA, err := b.client.GetObjectToWriter(opCtx, snapshotKey, dlFile, b.limits.MaxArchiveBytes)
	if err != nil {
		return fmt.Errorf("download remote workspace snapshot: %w", err)
	}
	if dlMeta.Size != manifest.ArchiveBytes || gotSHA != shaHex {
		return fmt.Errorf("%w: snapshot digest or size verification failed", workspace.ErrQuarantined)
	}
	if _, err := dlFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind staged snapshot: %w", err)
	}

	unpackedHostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relUnpacked))
	restoreStats, err := snapshot.Restore(opCtx, dlFile, unpackedHostDir, b.limits)
	if err != nil {
		return fmt.Errorf("restore workspace snapshot: %w", err)
	}
	if restoreStats.EntryCount != manifest.EntryCount || restoreStats.ExpandedBytes != manifest.ExpandedBytes {
		return fmt.Errorf("%w: restored snapshot metrics diverge from manifest", workspace.ErrQuarantined)
	}

	// Publish verified contents into the stable mount directory inside os.OpenRoot.
	if err := publishDirectoryContentsInRoot(rootFS, relUnpacked, relMount); err != nil {
		return fmt.Errorf("publish hydrated workspace: %w", err)
	}

	binding.BaseRevision = head.CommitID
	binding.BaseETag = headMeta.ETag
	binding.SnapshotDigest = manifest.ArchiveSHA256
	record.Initialized = true
	record.RemoteObserved = true
	record.LastCommitID = head.CommitID
	record.LastETag = headMeta.ETag
	return nil
}

// Commit packs the confirmed-stopped container's mount directory, ensures the
// immutable snapshot object exists with verified full SHA-256 (P0-R3), durably
// records PendingCommit before updating remote HEAD (P1-R1), and performs a
// conditional CAS update of HEAD.
func (b *Backend) Commit(ctx context.Context, binding *workspace.Binding, record *workspace.WorkspaceRecord, hooks workspace.CommitHooks) (retErr error) {
	b.flushOps.Add(1)
	defer func() { b.recordFlushResult(retErr) }()

	release, err := b.acquireTransfer(ctx)
	if err != nil {
		return err
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, b.flushTimeout)
	defer cancel()

	relMount, err := relativeMountDir(binding.AttachmentID)
	if err != nil {
		return err
	}
	wsPrefix, err := b.workspaceObjectPrefix(binding.Namespace, binding.WorkspaceID)
	if err != nil {
		return err
	}
	headKey := wsPrefix + "/HEAD"

	// P1-R1 / P1-T1: Cross-process PendingCommit recovery. Recompute the exact
	// expected ManifestKey from trusted config + Binding and verify ExpectedBaseETag
	// BEFORE issuing any remote S3 request or reusing PendingCommit!
	if binding.PendingCommit != nil {
		expectedPendingManifestKey := wsPrefix + "/manifests/" + binding.PendingCommit.CommitID + ".json"
		if binding.PendingCommit.CommitID == "" ||
			binding.PendingCommit.ManifestKey != expectedPendingManifestKey ||
			binding.PendingCommit.ExpectedBaseETag != binding.BaseETag {
			return fmt.Errorf("%w: pending commit %q manifest key or base ETag disagrees with active workspace config/binding",
				workspace.ErrQuarantined, binding.PendingCommit.CommitID)
		}
		if reconciledMeta, landed, err := b.checkPendingCommitOnHead(opCtx, headKey, *binding.PendingCommit); err != nil {
			return err
		} else if landed {
			binding.CommitID = binding.PendingCommit.CommitID
			binding.BaseRevision = binding.PendingCommit.CommitID
			binding.BaseETag = reconciledMeta.ETag
			binding.SnapshotDigest = binding.PendingCommit.ArchiveDigest
			record.Initialized = true
			record.RemoteObserved = true
			record.LastCommitID = binding.PendingCommit.CommitID
			record.LastETag = reconciledMeta.ETag
			return nil
		}
	}

	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	// Verify mount dir is still a real directory inside scratchRoot.
	mountInfo, err := rootFS.Lstat(relMount)
	if err != nil || !mountInfo.IsDir() || mountInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: scratch mount directory missing or replaced", workspace.ErrQuarantined)
	}
	mountDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relMount))

	relArchive := "archives/" + binding.AttachmentID + "-" + randomHex8() + ".tar"
	archiveFile, err := rootFS.OpenFile(relArchive, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("create temp archive file: %w", err)
	}
	defer func() {
		_ = archiveFile.Close()
		_ = rootFS.Remove(relArchive)
	}()

	stats, err := snapshot.Archive(opCtx, mountDir, archiveFile, b.limits)
	if err != nil {
		return fmt.Errorf("archive workspace: %w", err)
	}
	if _, err := archiveFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind archive file: %w", err)
	}

	shaHex := strings.TrimPrefix(stats.ArchiveSHA256, "sha256:")
	snapshotKey := wsPrefix + "/snapshots/" + shaHex + ".tar"

	// P0-R3: Create immutable snapshot with If-None-Match: *. If it already exists,
	// verify BOTH exact byte size AND full SHA-256 through EOF before reusing!
	_, putSnapErr := b.client.PutObjectStream(opCtx, snapshotKey, archiveFile, stats.ArchiveBytes, shaHex, s3client.PutOptions{
		ContentType: "application/x-tar",
		IfNoneMatch: "*",
	})
	if errors.Is(putSnapErr, s3client.ErrPreconditionFailed) {
		existingMeta, existingSHA, verifyErr := b.client.GetObjectToWriter(opCtx, snapshotKey, io.Discard, b.limits.MaxArchiveBytes)
		if verifyErr != nil {
			return fmt.Errorf("verify existing immutable snapshot: %w", verifyErr)
		}
		if existingMeta.Size != stats.ArchiveBytes || existingSHA != shaHex {
			return fmt.Errorf("%w: existing remote snapshot %s failed integrity verification", workspace.ErrQuarantined, shaHex[:12])
		}
	} else if putSnapErr != nil {
		return fmt.Errorf("upload immutable snapshot: %w", putSnapErr)
	}

	// Determine expected base ETag and commit identity (reusing PendingCommit if retrying same digest).
	expectedBaseETag := binding.BaseETag
	commitID := fmt.Sprintf("c-%d-%s", binding.Generation, randomHex8())
	manifestKey := wsPrefix + "/manifests/" + commitID + ".json"
	if binding.PendingCommit != nil && binding.PendingCommit.ArchiveDigest == stats.ArchiveSHA256 {
		expectedPendingManifestKey := wsPrefix + "/manifests/" + binding.PendingCommit.CommitID + ".json"
		if binding.PendingCommit.ManifestKey != expectedPendingManifestKey ||
			binding.PendingCommit.ExpectedBaseETag != binding.BaseETag {
			return fmt.Errorf("%w: pending commit %q manifest key or base ETag disagrees with active workspace config/binding",
				workspace.ErrQuarantined, binding.PendingCommit.CommitID)
		}
		commitID = binding.PendingCommit.CommitID
		manifestKey = expectedPendingManifestKey
		expectedBaseETag = binding.PendingCommit.ExpectedBaseETag
	}

	var putHeadOpts s3client.PutOptions
	putHeadOpts.ContentType = "application/json"
	switch {
	case expectedBaseETag != "":
		if err := s3client.ValidateStrongETag(expectedBaseETag); err != nil {
			return fmt.Errorf("%w: invalid base ETag for conditional HEAD update", workspace.ErrQuarantined)
		}
		putHeadOpts.IfMatch = expectedBaseETag
	case !record.Initialized && !record.RemoteObserved:
		putHeadOpts.IfNoneMatch = "*"
	default:
		return fmt.Errorf("%w: missing base ETag for initialized/observed workspace", workspace.ErrConflict)
	}

	pending := workspace.PendingCommit{
		CommitID:         commitID,
		ArchiveDigest:    stats.ArchiveSHA256,
		ManifestKey:      manifestKey,
		ExpectedBaseETag: expectedBaseETag,
	}
	// P1-R1: Persist PendingCommit BEFORE uploading manifest and updating HEAD!
	if hooks.PersistPendingCommit != nil {
		if err := hooks.PersistPendingCommit(opCtx, pending); err != nil {
			return fmt.Errorf("persist pending commit identity: %w", err)
		}
	}

	now := b.now()
	manifest := snapshot.Manifest{
		FormatVersion:  snapshot.FormatVersionV1,
		CommitID:       commitID,
		ParentRevision: binding.BaseRevision,
		Generation:     binding.Generation,
		Fence:          binding.Fence,
		ArchiveSHA256:  stats.ArchiveSHA256,
		ArchiveBytes:   stats.ArchiveBytes,
		ExpandedBytes:  stats.ExpandedBytes,
		EntryCount:     stats.EntryCount,
		CreatedAt:      now,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encode snapshot manifest: %w", err)
	}
	_, putManErr := b.client.PutObject(opCtx, manifestKey, manifestBytes, s3client.PutOptions{
		ContentType: "application/json",
		IfNoneMatch: "*",
	})
	if errors.Is(putManErr, s3client.ErrPreconditionFailed) {
		// Retry with the same PendingCommitID: verify ALL manifest fields match our exact commit.
		existingManBytes, _, getErr := b.client.GetObjectBounded(opCtx, manifestKey, maxControlJSONBytes)
		if getErr != nil {
			return fmt.Errorf("verify existing commit manifest: %w", getErr)
		}
		var existingMan snapshot.Manifest
		if err := decodeStrictJSON(existingManBytes, &existingMan); err != nil ||
			existingMan.FormatVersion != manifest.FormatVersion ||
			existingMan.CommitID != manifest.CommitID ||
			existingMan.ParentRevision != manifest.ParentRevision ||
			existingMan.Generation != manifest.Generation ||
			existingMan.Fence != manifest.Fence ||
			existingMan.ArchiveSHA256 != manifest.ArchiveSHA256 ||
			existingMan.ArchiveBytes != manifest.ArchiveBytes ||
			existingMan.ExpandedBytes != manifest.ExpandedBytes ||
			existingMan.EntryCount != manifest.EntryCount {
			return fmt.Errorf("%w: existing manifest for %s does not match pending commit", workspace.ErrQuarantined, commitID)
		}
	} else if putManErr != nil {
		return fmt.Errorf("upload snapshot manifest: %w", putManErr)
	}

	headPtr := snapshot.HeadPointer{
		FormatVersion: snapshot.FormatVersionV1,
		CommitID:      commitID,
		ManifestKey:   manifestKey,
		ArchiveSHA256: stats.ArchiveSHA256,
		UpdatedAt:     now,
	}
	headBytes, err := json.Marshal(headPtr)
	if err != nil {
		return fmt.Errorf("encode HEAD pointer: %w", err)
	}

	headMeta, err := b.client.PutObject(opCtx, headKey, headBytes, putHeadOpts)
	if err != nil {
		if errors.Is(err, s3client.ErrPreconditionFailed) {
			// Double-check whether our own PendingCommit already landed. If the
			// verification GET itself fails with a transient error, propagate
			// that transient error (CommitPending) instead of falsely declaring Conflict.
			reconciledMeta, landed, checkErr := b.checkPendingCommitOnHead(opCtx, headKey, pending)
			if checkErr != nil {
				return checkErr
			}
			if landed {
				headMeta = reconciledMeta
			} else {
				return fmt.Errorf("%w: remote HEAD changed concurrently", workspace.ErrConflict)
			}
		} else {
			// Unknown network outcome: re-read HEAD to verify commitID + digest + manifestKey.
			reconciledMeta, landed, checkErr := b.checkPendingCommitOnHead(opCtx, headKey, pending)
			if checkErr == nil && landed {
				headMeta = reconciledMeta
			} else {
				return fmt.Errorf("update remote HEAD: %w", err)
			}
		}
	}
	if err := s3client.ValidateStrongETag(headMeta.ETag); err != nil {
		return fmt.Errorf("%w: remote HEAD update returned invalid ETag", workspace.ErrQuarantined)
	}

	binding.CommitID = commitID
	binding.BaseRevision = commitID
	binding.BaseETag = headMeta.ETag
	binding.SnapshotDigest = stats.ArchiveSHA256
	record.Initialized = true
	record.RemoteObserved = true
	record.LastCommitID = commitID
	record.LastETag = headMeta.ETag
	return nil
}

func (b *Backend) checkPendingCommitOnHead(ctx context.Context, headKey string, pending workspace.PendingCommit) (s3client.ObjectMeta, bool, error) {
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	data, meta, err := b.client.GetObjectBounded(checkCtx, headKey, maxControlJSONBytes)
	if errors.Is(err, s3client.ErrNotFound) {
		return s3client.ObjectMeta{}, false, nil
	}
	if err != nil {
		return s3client.ObjectMeta{}, false, fmt.Errorf("reconcile pending commit against HEAD: %w", err)
	}
	var ptr snapshot.HeadPointer
	if err := decodeStrictJSON(data, &ptr); err != nil {
		return s3client.ObjectMeta{}, false, fmt.Errorf("%w: invalid remote HEAD JSON during recovery", workspace.ErrQuarantined)
	}
	if ptr.FormatVersion != snapshot.FormatVersionV1 && ptr.FormatVersion != FormatVersionV2 {
		return s3client.ObjectMeta{}, false, fmt.Errorf("%w: unsupported remote HEAD format version %d during recovery", workspace.ErrQuarantined, ptr.FormatVersion)
	}
	if ptr.CommitID == pending.CommitID &&
		ptr.ArchiveSHA256 == pending.ArchiveDigest &&
		ptr.ManifestKey == pending.ManifestKey {
		if err := s3client.ValidateStrongETag(meta.ETag); err != nil {
			return s3client.ObjectMeta{}, false, fmt.Errorf("%w: reconciled HEAD has invalid strong ETag", workspace.ErrQuarantined)
		}
		return meta, true, nil
	}
	// If HEAD moved away from our ExpectedBaseETag to some other commit, fail with Conflict.
	if pending.ExpectedBaseETag != "" && meta.ETag != pending.ExpectedBaseETag {
		return s3client.ObjectMeta{}, false, fmt.Errorf("%w: remote HEAD advanced to %s while pending commit %s was in flight",
			workspace.ErrConflict, ptr.CommitID, pending.CommitID)
	}
	return s3client.ObjectMeta{}, false, nil
}

func (b *Backend) CleanupOnAbort(_ context.Context, binding workspace.Binding) error {
	return b.removeScratchMount(binding.AttachmentID)
}

func (b *Backend) CleanupAfterRemove(_ context.Context, binding workspace.Binding) error {
	return b.removeScratchMount(binding.AttachmentID)
}

func (b *Backend) removeScratchMount(attachmentID string) error {
	relMount, err := relativeMountDir(attachmentID)
	if err != nil {
		return err
	}
	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return fmt.Errorf("open s3 scratch root for cleanup: %w", err)
	}
	defer rootFS.Close()
	if _, err := rootFS.Lstat(relMount); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return removeTreeInRoot(rootFS, relMount)
}

func (b *Backend) acquireTransfer(ctx context.Context) (func(), error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case b.transferSem <- struct{}{}:
		return func() { <-b.transferSem }, nil
	}
}

func (b *Backend) workspaceObjectPrefix(namespace, workspaceID string) (string, error) {
	if namespace == "" || len(workspaceID) != 64 {
		return "", errors.New("invalid s3 workspace identity")
	}
	scopeHash := workspace.DeriveScopeHash(namespace)
	return b.client.WithPrefix(scopeHash + "/" + workspaceID), nil
}

func relativeMountDir(attachmentID string) (string, error) {
	if attachmentID == "" || strings.ContainsAny(attachmentID, "/\\\x00.") {
		return "", errors.New("invalid workspace attachment ID")
	}
	return "mounts/" + attachmentID, nil
}

func ensureSubdir(rootFS *os.Root, rel string, perm os.FileMode) error {
	info, err := rootFS.Lstat(rel)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path %q exists and is not a real directory", rel)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := rootFS.Mkdir(rel, perm); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// Re-verify after Mkdir / ErrExist (P1-R8).
	info, err = rootFS.Lstat(rel)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("path %q could not be verified as a real directory", rel)
	}
	return nil
}

func clearDirContentsInRoot(rootFS *os.Root, relDir string) error {
	info, err := rootFS.Lstat(relDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("target directory %q is missing or not a real directory", relDir)
	}
	if err := ensureDirOwnerWritableInRoot(rootFS, relDir); err != nil {
		return err
	}
	d, err := rootFS.Open(relDir)
	if err != nil {
		return err
	}
	entries, readErr := d.ReadDir(-1)
	closeErr := d.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	for _, e := range entries {
		childRel := relDir + "/" + e.Name()
		if err := removeTreeInRoot(rootFS, childRel); err != nil {
			return err
		}
	}
	return nil
}

// removeTreeInRoot safely removes a confirmed-disposable private S3 scratch
// subtree confined within rootFS. For real directories (never symlinks) whose
// owner write/exec bits were cleared (e.g., restored 0500 directories), it
// restores owner rwx via the open directory FD so non-root cleanup succeeds (P1-N2).
func removeTreeInRoot(rootFS *os.Root, relPath string) error {
	info, err := rootFS.Lstat(relPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
		if err := makeDirsWritableInRoot(rootFS, relPath); err != nil {
			return err
		}
	}
	return rootFS.RemoveAll(relPath)
}

func makeDirsWritableInRoot(rootFS *os.Root, relDir string) error {
	if err := ensureDirOwnerWritableInRoot(rootFS, relDir); err != nil {
		return err
	}
	d, err := rootFS.Open(relDir)
	if err != nil {
		return err
	}
	entries, readErr := d.ReadDir(-1)
	closeErr := d.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	for _, e := range entries {
		childRel := relDir + "/" + e.Name()
		info, err := rootFS.Lstat(childRel)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			if err := makeDirsWritableInRoot(rootFS, childRel); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureDirOwnerWritableInRoot(rootFS *os.Root, relDir string) error {
	info, err := rootFS.Lstat(relDir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("path %q is not a real directory", relDir)
	}
	perm := info.Mode().Perm()
	if perm&0o700 == 0o700 {
		return nil
	}
	d, err := rootFS.Open(relDir)
	if err != nil {
		return err
	}
	chmodErr := d.Chmod(perm | 0o700)
	closeErr := d.Close()
	return errors.Join(chmodErr, closeErr)
}

func publishDirectoryContentsInRoot(rootFS *os.Root, relSrc, relDst string) error {
	if err := clearDirContentsInRoot(rootFS, relDst); err != nil {
		return err
	}
	d, err := rootFS.Open(relSrc)
	if err != nil {
		return err
	}
	entries, readErr := d.ReadDir(-1)
	closeErr := d.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	for _, e := range entries {
		srcChild := relSrc + "/" + e.Name()
		dstChild := relDst + "/" + e.Name()
		// Moving a read-only directory (e.g. 0500) across parent directories
		// updates its ".." link and requires temporary owner-write permission
		// during rename; restore the exact original mode immediately after.
		var restorePerm os.FileMode
		needRestore := false
		if info, err := rootFS.Lstat(srcChild); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			perm := info.Mode().Perm()
			if perm&0o700 != 0o700 {
				if err := chmodDirInRoot(rootFS, srcChild, perm|0o700); err != nil {
					return err
				}
				restorePerm = perm
				needRestore = true
			}
		}
		if err := rootFS.Rename(srcChild, dstChild); err != nil {
			return err
		}
		if needRestore {
			if err := chmodDirInRoot(rootFS, dstChild, restorePerm); err != nil {
				return err
			}
		}
	}
	return nil
}

func chmodDirInRoot(rootFS *os.Root, relDir string, perm os.FileMode) error {
	d, err := rootFS.Open(relDir)
	if err != nil {
		return err
	}
	chmodErr := d.Chmod(perm)
	closeErr := d.Close()
	return errors.Join(chmodErr, closeErr)
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func isValidDigest(v string) bool {
	if len(v) != 71 || !strings.HasPrefix(v, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(v, "sha256:"))
	return err == nil
}

func randomHex8() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var _ workspace.Backend = (*Backend)(nil)

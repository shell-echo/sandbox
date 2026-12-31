package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/chunkstore"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

const (
	// FormatVersionV2 is the chunked-manifest S3 HEAD and Manifest format
	// version used for multi-slot incremental 4 MiB delta synchronization.
	FormatVersionV2 uint32 = 2

	defaultChunkCacheMaxBytes int64 = 256 << 20 // 256 MiB node read-through chunk cache
	defaultChunkSubPrefix           = "chunks"
	maxV2ManifestJSONBytes    int64 = 2 << 20
	maxKnownChunkCacheEntries       = 4096
	sessionAnchorSlot               = "__session__"
)

// ChunkedManifest is stored immutably at manifests/<commit-id>.json when
// FormatVersion == FormatVersionV2. Individual 4 MiB chunks are stored
// content-addressed under <prefix>/<subPrefix>/sha256/<aa>/<hex> via
// chunkstore.S3Origin.
type ChunkedManifest struct {
	FormatVersion  uint32                `json:"format_version"`
	CommitID       string                `json:"commit_id"`
	ParentRevision string                `json:"parent_revision,omitempty"`
	Generation     uint64                `json:"generation"`
	Fence          uint64                `json:"fence"`
	ChunkSize      int                   `json:"chunk_size"`
	ArchiveBytes   int64                 `json:"archive_bytes"`
	StreamSHA256   string                `json:"stream_sha256"`
	ExpandedBytes  int64                 `json:"expanded_bytes"`
	EntryCount     int                   `json:"entry_count"`
	Chunks         []chunkstore.ChunkRef `json:"chunks"`
	CreatedAt      time.Time             `json:"created_at"`
}

type activeSessionPin struct {
	manifestID       string
	hydratorHeld     bool
	hydratorPinnedID string
}

type hydrateSessionCall struct {
	done           chan struct{}
	err            error
	baseRevision   string
	baseETag       string
	snapshotDigest string
	manifestID     string
	initialized    bool
	remoteObserved bool
	lastCommitID   string
	lastETag       string
}

// deltaS3ChunkOrigin wraps chunkstore.S3Origin so unchanged 4 MiB chunks that
// were already SHA-256-verified on this node against the active S3 store avoid
// redundant 4 MiB PUT bodies while still confirming object presence & byte
// length via a 0-byte HEAD request (auto-healing via PutChunk on 404).
type deltaS3ChunkOrigin struct {
	inner     *chunkstore.S3Origin
	client    *s3client.Client
	subPrefix string

	mu          sync.RWMutex
	knownChunks map[string]int64
}

func newDeltaS3ChunkOrigin(client *s3client.Client, subPrefix string) (*deltaS3ChunkOrigin, error) {
	inner, err := chunkstore.NewS3Origin(client, subPrefix)
	if err != nil {
		return nil, err
	}
	cleanSub := strings.Trim(strings.TrimSpace(subPrefix), "/")
	if cleanSub == "" {
		cleanSub = defaultChunkSubPrefix
	}
	return &deltaS3ChunkOrigin{
		inner:       inner,
		client:      client,
		subPrefix:   cleanSub,
		knownChunks: make(map[string]int64),
	}, nil
}

func (o *deltaS3ChunkOrigin) chunkKey(digest string) (string, error) {
	hexPart, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if !ok || len(hexPart) != 64 {
		return "", fmt.Errorf("%w: invalid chunk digest %q", chunkstore.ErrChunkCorrupted, digest)
	}
	if _, err := hex.DecodeString(hexPart); err != nil {
		return "", fmt.Errorf("%w: non-hex chunk digest %q", chunkstore.ErrChunkCorrupted, digest)
	}
	rel := fmt.Sprintf("%s/sha256/%s/%s", o.subPrefix, hexPart[:2], hexPart)
	return o.client.WithPrefix(rel), nil
}

func (o *deltaS3ChunkOrigin) PutChunk(ctx context.Context, digest string, data []byte) error {
	sum := sha256.Sum256(data)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if got != digest {
		return fmt.Errorf("%w: chunk digest mismatch", chunkstore.ErrChunkCorrupted)
	}

	o.mu.RLock()
	knownSize, known := o.knownChunks[digest]
	o.mu.RUnlock()

	if known && knownSize == int64(len(data)) {
		key, err := o.chunkKey(digest)
		if err != nil {
			return err
		}
		meta, headErr := o.client.HeadObject(ctx, key)
		if headErr == nil && meta.Size == knownSize {
			return nil
		}
		if errors.Is(headErr, s3client.ErrNotFound) {
			o.forget(digest)
		} else if headErr != nil {
			return headErr
		}
	}

	if err := o.inner.PutChunk(ctx, digest, data); err != nil {
		return err
	}
	o.remember(digest, int64(len(data)))
	return nil
}

func (o *deltaS3ChunkOrigin) GetChunk(ctx context.Context, digest string) ([]byte, error) {
	raw, err := o.inner.GetChunk(ctx, digest)
	if err != nil {
		return nil, err
	}
	o.remember(digest, int64(len(raw)))
	return raw, nil
}

func (o *deltaS3ChunkOrigin) remember(digest string, size int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.knownChunks) >= maxKnownChunkCacheEntries {
		clear(o.knownChunks)
	}
	o.knownChunks[digest] = size
}

func (o *deltaS3ChunkOrigin) forget(digest string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.knownChunks, digest)
}

// SupportsMultiSlotSession reports whether this S3 backend is enabled for
// multi-slot WorkspaceSession sharing via chunkstore.
func (b *Backend) SupportsMultiSlotSession() bool {
	return b != nil && b.multiSlotEnabled && b.chunkStore != nil && b.hydrator != nil
}

// EvictChunkCache triggers pin-aware eviction on the local node chunk cache.
// Actively pinned session manifests are never evicted.
func (b *Backend) EvictChunkCache() (evictedArtifacts int, freedBytes int64) {
	if b == nil || b.chunkStore == nil {
		return 0, 0
	}
	return b.chunkStore.Evict()
}

// ObserveBackendTelemetry returns sanitized cache and transfer counters without
// exposing S3 endpoints, bucket names, credentials, or host paths.
func (b *Backend) ObserveBackendTelemetry() workspace.BackendTelemetryStats {
	if b == nil {
		return workspace.BackendTelemetryStats{}
	}
	var cachedBytes int64
	if b.chunkStore != nil {
		cachedBytes = b.chunkStore.CachedBytes()
	}
	b.pinMu.Lock()
	pinned := len(b.manifestPinCounts)
	b.pinMu.Unlock()
	return workspace.BackendTelemetryStats{
		ChunkCacheBytes:    cachedBytes,
		ChunkCacheMaxBytes: b.chunkCacheMaxBytes,
		PinnedArtifacts:    pinned,
		HydrateOps:         b.hydrateOps.Load(),
		FlushOps:           b.flushOps.Load(),
		FlushFailures:      b.flushFailures.Load(),
		ConflictCount:      b.conflictCount.Load(),
		QuarantinedCount:   b.quarantinedCount.Load(),
	}
}

func (b *Backend) recordHydrateResult(err error) {
	if err == nil {
		return
	}
	if errors.Is(err, workspace.ErrQuarantined) || errors.Is(err, workspace.ErrRemoteMissing) {
		b.quarantinedCount.Add(1)
	}
}

func (b *Backend) recordFlushResult(err error) {
	if err == nil {
		return
	}
	b.flushFailures.Add(1)
	if errors.Is(err, workspace.ErrConflict) {
		b.conflictCount.Add(1)
	}
	if errors.Is(err, workspace.ErrQuarantined) {
		b.quarantinedCount.Add(1)
	}
}

// HydrateSession performs single-flight hydration of a multi-slot session's
// shared scratch directory (<scratch_root>/mounts/<session_id>), supporting
// both FormatVersionV2 chunked manifests (pinned in chunkstore BEFORE
// returning) and legacy FormatVersionV1 monolithic .tar HEADs.
func (b *Backend) HydrateSession(ctx context.Context, session *workspace.WorkspaceSession, record *workspace.WorkspaceRecord, hooks workspace.HydrateHooks) (retErr error) {
	if !b.SupportsMultiSlotSession() {
		return workspace.ErrMultiSlotUnsupported
	}
	if session == nil || record == nil || session.SessionID == "" {
		return errors.New("invalid workspace session for hydration")
	}

	// Single-flight coalescing across concurrent HydrateSession callers for the
	// same SessionID so remote HEAD/manifest/chunks are fetched at most once.
	b.hydrateFlightMu.Lock()
	if inflight, exists := b.hydrateFlights[session.SessionID]; exists {
		b.hydrateFlightMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-inflight.done:
			if inflight.err != nil {
				return inflight.err
			}
			session.BaseRevision = inflight.baseRevision
			session.BaseETag = inflight.baseETag
			session.SnapshotDigest = inflight.snapshotDigest
			session.ChunkManifestID = inflight.manifestID
			record.Initialized = inflight.initialized
			if inflight.remoteObserved {
				record.RemoteObserved = true
			}
			record.LastCommitID = inflight.lastCommitID
			record.LastETag = inflight.lastETag
			return nil
		}
	}
	flight := &hydrateSessionCall{done: make(chan struct{})}
	b.hydrateFlights[session.SessionID] = flight
	b.hydrateFlightMu.Unlock()

	defer func() {
		flight.err = retErr
		if retErr == nil {
			flight.baseRevision = session.BaseRevision
			flight.baseETag = session.BaseETag
			flight.snapshotDigest = session.SnapshotDigest
			flight.manifestID = session.ChunkManifestID
			flight.initialized = record.Initialized
			flight.remoteObserved = record.RemoteObserved
			flight.lastCommitID = record.LastCommitID
			flight.lastETag = record.LastETag
		}
		b.hydrateFlightMu.Lock()
		delete(b.hydrateFlights, session.SessionID)
		b.hydrateFlightMu.Unlock()
		close(flight.done)
	}()

	b.hydrateOps.Add(1)
	defer func() { b.recordHydrateResult(retErr) }()

	release, err := b.acquireTransfer(ctx)
	if err != nil {
		return err
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, b.hydrateTimeout)
	defer cancel()

	relMount, err := relativeMountDir(session.SessionID)
	if err != nil {
		return err
	}
	wsPrefix, err := b.workspaceObjectPrefix(session.Namespace, session.WorkspaceID)
	if err != nil {
		return err
	}
	headKey := wsPrefix + "/HEAD"

	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureSubdir(rootFS, relMount, b.leafDirPerm); err != nil {
		return fmt.Errorf("prepare s3 session mount directory: %w", err)
	}
	mountHostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relMount))

	headBytes, headMeta, err := b.client.GetObjectBounded(opCtx, headKey, maxControlJSONBytes)
	if errors.Is(err, s3client.ErrNotFound) {
		if record.Initialized || record.RemoteObserved {
			return fmt.Errorf("%w: workspace %s was previously initialized/observed (last commit %s) but remote HEAD is missing",
				workspace.ErrRemoteMissing, session.WorkspaceID[:12], record.LastCommitID)
		}
		if err := clearDirContentsInRoot(rootFS, relMount); err != nil {
			return fmt.Errorf("prepare empty session mount dir: %w", err)
		}
		if _, err := b.hydrator.AcquireSlot(opCtx, session.SessionID, sessionAnchorSlot, mountHostDir, nil, ""); err != nil {
			return fmt.Errorf("register empty session in hydrator: %w", err)
		}
		b.trackSessionPin(session.SessionID, "", true, "")
		session.BaseRevision = ""
		session.BaseETag = ""
		session.SnapshotDigest = ""
		session.ChunkManifestID = ""
		return nil
	}
	if err != nil {
		return fmt.Errorf("fetch remote workspace HEAD: %w", err)
	}

	if err := s3client.ValidateStrongETag(headMeta.ETag); err != nil {
		return fmt.Errorf("%w: remote HEAD did not return a valid strong ETag", workspace.ErrQuarantined)
	}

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

	switch head.FormatVersion {
	case snapshot.FormatVersionV1:
		digest, err := b.hydrateV1IntoMount(opCtx, rootFS, relMount, session.SessionID, wsPrefix, head)
		if err != nil {
			return err
		}
		if _, err := b.hydrator.AcquireSlot(opCtx, session.SessionID, sessionAnchorSlot, mountHostDir, nil, ""); err != nil {
			return fmt.Errorf("register v1 session in hydrator: %w", err)
		}
		b.trackSessionPin(session.SessionID, "", true, "")
		session.BaseRevision = head.CommitID
		session.BaseETag = headMeta.ETag
		session.SnapshotDigest = digest
		session.ChunkManifestID = ""

	case FormatVersionV2:
		manifestID, digest, err := b.hydrateV2SessionIntoMount(opCtx, rootFS, relMount, mountHostDir, session.SessionID, head)
		if err != nil {
			return err
		}
		session.BaseRevision = head.CommitID
		session.BaseETag = headMeta.ETag
		session.SnapshotDigest = digest
		session.ChunkManifestID = manifestID
	}

	record.Initialized = true
	record.RemoteObserved = true
	record.LastCommitID = head.CommitID
	record.LastETag = headMeta.ETag
	return nil
}

func (b *Backend) hydrateV1IntoMount(ctx context.Context, rootFS *os.Root, relMount, ownerID, wsPrefix string, head snapshot.HeadPointer) (string, error) {
	manifestBytes, _, err := b.client.GetObjectBounded(ctx, head.ManifestKey, maxControlJSONBytes)
	if err != nil {
		return "", fmt.Errorf("fetch remote workspace manifest: %w", err)
	}
	var manifest snapshot.Manifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return "", fmt.Errorf("%w: invalid remote manifest JSON: %v", workspace.ErrQuarantined, err)
	}
	if manifest.FormatVersion != snapshot.FormatVersionV1 ||
		manifest.CommitID != head.CommitID ||
		manifest.ArchiveSHA256 != head.ArchiveSHA256 ||
		manifest.ArchiveBytes < 0 || manifest.ArchiveBytes > b.limits.MaxArchiveBytes ||
		manifest.ExpandedBytes < 0 || manifest.ExpandedBytes > b.limits.MaxExpandedBytes ||
		manifest.EntryCount < 0 || manifest.EntryCount > b.limits.MaxEntries {
		return "", fmt.Errorf("%w: remote manifest violates schema or quota", workspace.ErrQuarantined)
	}

	shaHex := strings.TrimPrefix(manifest.ArchiveSHA256, "sha256:")
	snapshotKey := wsPrefix + "/snapshots/" + shaHex + ".tar"

	relStage := "staging/" + ownerID + "-" + randomHex8()
	relUnpacked := relStage + "/unpacked"
	if err := ensureSubdir(rootFS, relStage, 0o700); err != nil {
		return "", fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = removeTreeInRoot(rootFS, relStage) }()

	if err := ensureSubdir(rootFS, relUnpacked, 0o700); err != nil {
		return "", fmt.Errorf("create staging unpacked directory: %w", err)
	}

	relDownload := relStage + "/download.tar"
	dlFile, err := rootFS.OpenFile(relDownload, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return "", fmt.Errorf("create staging archive file: %w", err)
	}
	defer dlFile.Close()

	dlMeta, gotSHA, err := b.client.GetObjectToWriter(ctx, snapshotKey, dlFile, b.limits.MaxArchiveBytes)
	if err != nil {
		return "", fmt.Errorf("download remote workspace snapshot: %w", err)
	}
	if dlMeta.Size != manifest.ArchiveBytes || gotSHA != shaHex {
		return "", fmt.Errorf("%w: snapshot digest or size verification failed", workspace.ErrQuarantined)
	}
	if _, err := dlFile.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind staged snapshot: %w", err)
	}

	unpackedHostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relUnpacked))
	restoreStats, err := snapshot.Restore(ctx, dlFile, unpackedHostDir, b.limits)
	if err != nil {
		return "", fmt.Errorf("restore workspace snapshot: %w", err)
	}
	if restoreStats.EntryCount != manifest.EntryCount || restoreStats.ExpandedBytes != manifest.ExpandedBytes {
		return "", fmt.Errorf("%w: restored snapshot metrics diverge from manifest", workspace.ErrQuarantined)
	}

	if err := publishDirectoryContentsInRoot(rootFS, relUnpacked, relMount); err != nil {
		return "", fmt.Errorf("publish hydrated workspace: %w", err)
	}
	return manifest.ArchiveSHA256, nil
}

func (b *Backend) hydrateV2SessionIntoMount(ctx context.Context, rootFS *os.Root, relMount, mountHostDir, sessionID string, head snapshot.HeadPointer) (string, string, error) {
	v2Man, err := b.fetchAndValidateV2Manifest(ctx, head)
	if err != nil {
		return "", "", err
	}

	manifestID := fmt.Sprintf("cm-%s-%s", sessionID, head.CommitID)
	cm := chunkstore.Manifest{
		ID:           manifestID,
		ChunkSize:    v2Man.ChunkSize,
		TotalBytes:   v2Man.ArchiveBytes,
		StreamSHA256: v2Man.StreamSHA256,
		Chunks:       v2Man.Chunks,
	}

	relStage := "staging/" + sessionID + "-" + randomHex8()
	relUnpacked := relStage + "/unpacked"
	if err := ensureSubdir(rootFS, relStage, 0o700); err != nil {
		return "", "", fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = removeTreeInRoot(rootFS, relStage) }()

	if err := ensureSubdir(rootFS, relUnpacked, 0o700); err != nil {
		return "", "", fmt.Errorf("create staging unpacked directory: %w", err)
	}

	relDownload := relStage + "/download.tar"
	stagedArchivePath := filepath.Join(b.scratchRoot, filepath.FromSlash(relDownload))

	// AcquireSlot pins cm.ID in b.chunkStore BEFORE fetching/writing chunks.
	if _, err := b.hydrator.AcquireSlot(ctx, sessionID, sessionAnchorSlot, mountHostDir, &cm, stagedArchivePath); err != nil {
		if errors.Is(err, chunkstore.ErrChunkCorrupted) {
			return "", "", fmt.Errorf("%w: %v", workspace.ErrQuarantined, err)
		}
		return "", "", fmt.Errorf("hydrate chunked workspace manifest: %w", err)
	}

	pinnedID := ""
	if len(cm.Chunks) > 0 {
		pinnedID = cm.ID
	}
	b.trackSessionPin(sessionID, pinnedID, true, pinnedID)
	rollbackPin := true
	defer func() {
		if rollbackPin {
			b.releaseSessionPin(context.WithoutCancel(ctx), sessionID)
		}
	}()

	if len(cm.Chunks) == 0 {
		if err := clearDirContentsInRoot(rootFS, relMount); err != nil {
			return "", "", fmt.Errorf("clear empty chunked workspace mount: %w", err)
		}
		rollbackPin = false
		return "", v2Man.StreamSHA256, nil
	}

	dlFile, err := rootFS.Open(relDownload)
	if err != nil {
		return "", "", fmt.Errorf("open reconstructed chunk archive: %w", err)
	}
	defer dlFile.Close()

	unpackedHostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relUnpacked))
	restoreStats, err := snapshot.Restore(ctx, dlFile, unpackedHostDir, b.limits)
	if err != nil {
		return "", "", fmt.Errorf("restore chunked workspace snapshot: %w", err)
	}
	if restoreStats.EntryCount != v2Man.EntryCount || restoreStats.ExpandedBytes != v2Man.ExpandedBytes {
		return "", "", fmt.Errorf("%w: restored chunked snapshot metrics diverge from manifest", workspace.ErrQuarantined)
	}

	if err := publishDirectoryContentsInRoot(rootFS, relUnpacked, relMount); err != nil {
		return "", "", fmt.Errorf("publish hydrated chunked workspace: %w", err)
	}
	rollbackPin = false
	return pinnedID, v2Man.StreamSHA256, nil
}

// hydrateV2IntoMount reconstructs a FormatVersionV2 chunked manifest for the
// single-instance Hydrate path (without retaining a multi-slot session pin).
func (b *Backend) hydrateV2IntoMount(ctx context.Context, rootFS *os.Root, relMount, ownerID string, head snapshot.HeadPointer, _ bool) (string, error) {
	v2Man, err := b.fetchAndValidateV2Manifest(ctx, head)
	if err != nil {
		return "", err
	}
	if len(v2Man.Chunks) == 0 {
		if err := clearDirContentsInRoot(rootFS, relMount); err != nil {
			return "", fmt.Errorf("clear empty v2 workspace mount: %w", err)
		}
		return v2Man.StreamSHA256, nil
	}

	manifestID := fmt.Sprintf("cm-inst-%s-%s", ownerID, head.CommitID)
	cm := chunkstore.Manifest{
		ID:           manifestID,
		ChunkSize:    v2Man.ChunkSize,
		TotalBytes:   v2Man.ArchiveBytes,
		StreamSHA256: v2Man.StreamSHA256,
		Chunks:       v2Man.Chunks,
	}

	relStage := "staging/" + ownerID + "-" + randomHex8()
	relUnpacked := relStage + "/unpacked"
	if err := ensureSubdir(rootFS, relStage, 0o700); err != nil {
		return "", fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = removeTreeInRoot(rootFS, relStage) }()
	if err := ensureSubdir(rootFS, relUnpacked, 0o700); err != nil {
		return "", fmt.Errorf("create staging unpacked directory: %w", err)
	}

	relDownload := relStage + "/download.tar"
	dlFile, err := rootFS.OpenFile(relDownload, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return "", fmt.Errorf("create staging v2 archive file: %w", err)
	}
	defer dlFile.Close()

	if err := b.chunkStore.ReadStreamVerified(ctx, cm, dlFile); err != nil {
		if errors.Is(err, chunkstore.ErrChunkCorrupted) {
			return "", fmt.Errorf("%w: %v", workspace.ErrQuarantined, err)
		}
		return "", fmt.Errorf("download chunked workspace snapshot: %w", err)
	}
	if _, err := dlFile.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind staged v2 archive: %w", err)
	}

	unpackedHostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relUnpacked))
	restoreStats, err := snapshot.Restore(ctx, dlFile, unpackedHostDir, b.limits)
	if err != nil {
		return "", fmt.Errorf("restore v2 workspace snapshot: %w", err)
	}
	if restoreStats.EntryCount != v2Man.EntryCount || restoreStats.ExpandedBytes != v2Man.ExpandedBytes {
		return "", fmt.Errorf("%w: restored v2 snapshot metrics diverge from manifest", workspace.ErrQuarantined)
	}
	if err := publishDirectoryContentsInRoot(rootFS, relUnpacked, relMount); err != nil {
		return "", fmt.Errorf("publish hydrated v2 workspace: %w", err)
	}
	return v2Man.StreamSHA256, nil
}

func (b *Backend) fetchAndValidateV2Manifest(ctx context.Context, head snapshot.HeadPointer) (ChunkedManifest, error) {
	manifestBytes, _, err := b.client.GetObjectBounded(ctx, head.ManifestKey, maxV2ManifestJSONBytes)
	if err != nil {
		return ChunkedManifest{}, fmt.Errorf("fetch remote v2 workspace manifest: %w", err)
	}
	var man ChunkedManifest
	if err := decodeStrictJSON(manifestBytes, &man); err != nil {
		return ChunkedManifest{}, fmt.Errorf("%w: invalid remote v2 manifest JSON: %v", workspace.ErrQuarantined, err)
	}
	if err := b.validateChunkedManifest(man, head); err != nil {
		return ChunkedManifest{}, err
	}
	return man, nil
}

func (b *Backend) validateChunkedManifest(man ChunkedManifest, head snapshot.HeadPointer) error {
	if man.FormatVersion != FormatVersionV2 ||
		man.CommitID != head.CommitID ||
		man.StreamSHA256 != head.ArchiveSHA256 ||
		!isValidDigest(man.StreamSHA256) ||
		man.ChunkSize <= 0 ||
		man.ArchiveBytes < 0 || man.ArchiveBytes > b.limits.MaxArchiveBytes ||
		man.ExpandedBytes < 0 || man.ExpandedBytes > b.limits.MaxExpandedBytes ||
		man.EntryCount < 0 || man.EntryCount > b.limits.MaxEntries {
		return fmt.Errorf("%w: remote v2 manifest violates schema or quota", workspace.ErrQuarantined)
	}
	var sumBytes int64
	for _, c := range man.Chunks {
		if c.Size <= 0 || !isValidDigest(c.Digest) {
			return fmt.Errorf("%w: remote v2 manifest contains invalid chunk reference", workspace.ErrQuarantined)
		}
		sumBytes += c.Size
		if sumBytes > b.limits.MaxArchiveBytes {
			return fmt.Errorf("%w: remote v2 manifest chunk sizes exceed archive limit", workspace.ErrQuarantined)
		}
	}
	if sumBytes != man.ArchiveBytes {
		return fmt.Errorf("%w: remote v2 manifest chunk total (%d) != archive_bytes (%d)", workspace.ErrQuarantined, sumBytes, man.ArchiveBytes)
	}
	return nil
}

// FlushSession archives the session's shared mount confined via os.OpenRoot,
// streams it through chunkstore.Store.PutStream (uploading ONLY changed 4 MiB
// chunks), persists PendingCommit BEFORE conditional S3 HEAD CAS, and rotates
// the chunk manifest pin ONLY after confirmed commit. On transient failure or
// CAS conflict, scratch and old manifest pins are strictly retained.
func (b *Backend) FlushSession(ctx context.Context, session *workspace.WorkspaceSession, record *workspace.WorkspaceRecord, hooks workspace.CommitHooks) (retErr error) {
	if !b.SupportsMultiSlotSession() {
		return workspace.ErrMultiSlotUnsupported
	}
	if session == nil || record == nil || session.SessionID == "" {
		return errors.New("invalid workspace session for flush")
	}

	b.flushOps.Add(1)
	defer func() { b.recordFlushResult(retErr) }()

	release, err := b.acquireTransfer(ctx)
	if err != nil {
		return err
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, b.flushTimeout)
	defer cancel()

	relMount, err := relativeMountDir(session.SessionID)
	if err != nil {
		return err
	}
	wsPrefix, err := b.workspaceObjectPrefix(session.Namespace, session.WorkspaceID)
	if err != nil {
		return err
	}
	headKey := wsPrefix + "/HEAD"

	// P1-R1 / P1-T1: Cross-process PendingCommit recovery BEFORE any upload or
	// HEAD mutation.
	if session.PendingCommit != nil {
		expectedPendingManifestKey := wsPrefix + "/manifests/" + session.PendingCommit.CommitID + ".json"
		if session.PendingCommit.CommitID == "" ||
			session.PendingCommit.ManifestKey != expectedPendingManifestKey ||
			session.PendingCommit.ExpectedBaseETag != session.BaseETag {
			return fmt.Errorf("%w: pending commit %q manifest key or base ETag disagrees with active session",
				workspace.ErrQuarantined, session.PendingCommit.CommitID)
		}
		if reconciledMeta, landed, err := b.checkPendingCommitOnHead(opCtx, headKey, *session.PendingCommit); err != nil {
			return err
		} else if landed {
			now := b.now()
			session.BaseRevision = session.PendingCommit.CommitID
			session.BaseETag = reconciledMeta.ETag
			session.SnapshotDigest = session.PendingCommit.ArchiveDigest
			session.LastFlushedAt = &now
			record.Initialized = true
			record.RemoteObserved = true
			record.LastCommitID = session.PendingCommit.CommitID
			record.LastETag = reconciledMeta.ETag
			return nil
		}
	}

	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	mountInfo, err := rootFS.Lstat(relMount)
	if err != nil || !mountInfo.IsDir() || mountInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: scratch session mount directory missing or replaced", workspace.ErrQuarantined)
	}
	mountDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relMount))

	nextChunkManifestID := fmt.Sprintf("cm-%s-%d-%s", session.SessionID, session.Generation, randomHex8())
	// Pin new manifest BEFORE PutStream so concurrent Evict() cannot drop
	// newly cached chunks before HEAD CAS completes. Unpin on any error path
	// while keeping the old session manifest pin intact!
	b.chunkStore.Pin(nextChunkManifestID)
	unpinNewOnErr := true
	defer func() {
		if unpinNewOnErr {
			b.chunkStore.Unpin(nextChunkManifestID)
		}
	}()

	stats, chunkMan, err := b.archiveAndPutChunks(opCtx, mountDir, nextChunkManifestID)
	if err != nil {
		return err
	}

	expectedBaseETag := session.BaseETag
	commitID := fmt.Sprintf("c-%d-%s", session.Generation, randomHex8())
	manifestKey := wsPrefix + "/manifests/" + commitID + ".json"
	if session.PendingCommit != nil && session.PendingCommit.ArchiveDigest == stats.ArchiveSHA256 {
		expectedPendingManifestKey := wsPrefix + "/manifests/" + session.PendingCommit.CommitID + ".json"
		if session.PendingCommit.ManifestKey != expectedPendingManifestKey ||
			session.PendingCommit.ExpectedBaseETag != session.BaseETag {
			return fmt.Errorf("%w: pending commit %q manifest key or base ETag disagrees with active session",
				workspace.ErrQuarantined, session.PendingCommit.CommitID)
		}
		commitID = session.PendingCommit.CommitID
		manifestKey = expectedPendingManifestKey
		expectedBaseETag = session.PendingCommit.ExpectedBaseETag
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
	// Persist PendingCommit BEFORE uploading manifest and updating HEAD!
	if hooks.PersistPendingCommit != nil {
		if err := hooks.PersistPendingCommit(opCtx, pending); err != nil {
			return fmt.Errorf("persist pending commit identity: %w", err)
		}
	}

	now := b.now()
	v2Man := ChunkedManifest{
		FormatVersion:  FormatVersionV2,
		CommitID:       commitID,
		ParentRevision: session.BaseRevision,
		Generation:     session.Generation,
		Fence:          session.Fence,
		ChunkSize:      chunkMan.ChunkSize,
		ArchiveBytes:   stats.ArchiveBytes,
		StreamSHA256:   stats.ArchiveSHA256,
		ExpandedBytes:  stats.ExpandedBytes,
		EntryCount:     stats.EntryCount,
		Chunks:         chunkMan.Chunks,
		CreatedAt:      now,
	}
	manifestBytes, err := json.Marshal(v2Man)
	if err != nil {
		return fmt.Errorf("encode v2 chunked manifest: %w", err)
	}

	_, putManErr := b.client.PutObject(opCtx, manifestKey, manifestBytes, s3client.PutOptions{
		ContentType: "application/json",
		IfNoneMatch: "*",
	})
	if errors.Is(putManErr, s3client.ErrPreconditionFailed) {
		existingBytes, _, getErr := b.client.GetObjectBounded(opCtx, manifestKey, maxV2ManifestJSONBytes)
		if getErr != nil {
			return fmt.Errorf("verify existing v2 commit manifest: %w", getErr)
		}
		var existingMan ChunkedManifest
		if err := decodeStrictJSON(existingBytes, &existingMan); err != nil || !chunkedManifestsEqual(existingMan, v2Man) {
			return fmt.Errorf("%w: existing v2 manifest for %s does not match pending commit", workspace.ErrQuarantined, commitID)
		}
	} else if putManErr != nil {
		return fmt.Errorf("upload v2 chunked manifest: %w", putManErr)
	}

	headPtr := snapshot.HeadPointer{
		FormatVersion: FormatVersionV2,
		CommitID:      commitID,
		ManifestKey:   manifestKey,
		ArchiveSHA256: stats.ArchiveSHA256,
		UpdatedAt:     now,
	}
	headBytes, err := json.Marshal(headPtr)
	if err != nil {
		return fmt.Errorf("encode v2 HEAD pointer: %w", err)
	}

	headMeta, err := b.client.PutObject(opCtx, headKey, headBytes, putHeadOpts)
	if err != nil {
		if errors.Is(err, s3client.ErrPreconditionFailed) {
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

	// Confirmed remote commit: transfer pin to nextChunkManifestID and unpin
	// the superseded manifest cleanly!
	unpinNewOnErr = false
	b.rotateSessionPin(context.WithoutCancel(ctx), session.SessionID, nextChunkManifestID)

	session.BaseRevision = commitID
	session.BaseETag = headMeta.ETag
	session.SnapshotDigest = stats.ArchiveSHA256
	session.ChunkManifestID = nextChunkManifestID
	session.LastFlushedAt = &now
	record.Initialized = true
	record.RemoteObserved = true
	record.LastCommitID = commitID
	record.LastETag = headMeta.ETag
	return nil
}

func (b *Backend) archiveAndPutChunks(ctx context.Context, mountDir, manifestID string) (snapshot.ArchiveStats, chunkstore.Manifest, error) {
	pr, pw := io.Pipe()
	type archiveOutcome struct {
		stats snapshot.ArchiveStats
		err   error
	}
	archCh := make(chan archiveOutcome, 1)
	go func() {
		st, aErr := snapshot.Archive(ctx, mountDir, pw, b.limits)
		if aErr != nil {
			_ = pw.CloseWithError(aErr)
		} else {
			_ = pw.Close()
		}
		archCh <- archiveOutcome{stats: st, err: aErr}
	}()

	chunkMan, putErr := b.chunkStore.PutStream(ctx, manifestID, pr)
	if putErr != nil {
		_ = pr.CloseWithError(putErr)
	} else {
		_ = pr.Close()
	}
	arch := <-archCh
	if arch.err != nil {
		return snapshot.ArchiveStats{}, chunkstore.Manifest{}, fmt.Errorf("archive session workspace: %w", arch.err)
	}
	if putErr != nil {
		if errors.Is(putErr, chunkstore.ErrChunkCorrupted) {
			return snapshot.ArchiveStats{}, chunkstore.Manifest{}, fmt.Errorf("%w: %v", workspace.ErrQuarantined, putErr)
		}
		return snapshot.ArchiveStats{}, chunkstore.Manifest{}, fmt.Errorf("upload workspace chunks: %w", putErr)
	}
	if chunkMan.StreamSHA256 != arch.stats.ArchiveSHA256 || chunkMan.TotalBytes != arch.stats.ArchiveBytes {
		return snapshot.ArchiveStats{}, chunkstore.Manifest{}, fmt.Errorf("%w: chunk stream digest/size diverged from archive stats", workspace.ErrQuarantined)
	}
	return arch.stats, chunkMan, nil
}

// CleanupSessionScratch unpins the session's chunkstore manifest, releases its
// hydrator registration, and removes <scratch_root>/mounts/<session_id>.
func (b *Backend) CleanupSessionScratch(ctx context.Context, session workspace.WorkspaceSession) error {
	if session.SessionID == "" {
		return nil
	}
	b.releaseSessionPin(ctx, session.SessionID)
	return b.removeScratchMount(session.SessionID)
}

func (b *Backend) trackSessionPin(sessionID, manifestID string, hydratorHeld bool, hydratorPinnedID string) {
	b.pinMu.Lock()
	defer b.pinMu.Unlock()
	if prev, ok := b.sessionPins[sessionID]; ok && prev.manifestID != "" {
		b.decManifestPinCountLocked(prev.manifestID)
	}
	b.sessionPins[sessionID] = &activeSessionPin{
		manifestID:       manifestID,
		hydratorHeld:     hydratorHeld,
		hydratorPinnedID: hydratorPinnedID,
	}
	if manifestID != "" {
		b.manifestPinCounts[manifestID]++
	}
}

// rotateSessionPin transfers active pin ownership for sessionID to newManifestID
// (which MUST already be pinned in b.chunkStore by the caller) and unpins any
// superseded manifest.
func (b *Backend) rotateSessionPin(ctx context.Context, sessionID, newManifestID string) {
	var (
		releaseHydrator  bool
		hydratorPinnedID string
		directUnpinID    string
	)
	b.pinMu.Lock()
	cur := b.sessionPins[sessionID]
	if cur != nil {
		if cur.hydratorHeld && cur.hydratorPinnedID != "" {
			releaseHydrator = true
			hydratorPinnedID = cur.hydratorPinnedID
			b.decManifestPinCountLocked(cur.hydratorPinnedID)
			cur.hydratorHeld = false
			cur.hydratorPinnedID = ""
		} else if cur.manifestID != "" {
			directUnpinID = cur.manifestID
			b.decManifestPinCountLocked(cur.manifestID)
		}
		cur.manifestID = newManifestID
	} else {
		b.sessionPins[sessionID] = &activeSessionPin{
			manifestID: newManifestID,
		}
	}
	if newManifestID != "" {
		b.manifestPinCounts[newManifestID]++
	}
	b.pinMu.Unlock()

	if releaseHydrator {
		_, _, _ = b.hydrator.ReleaseSlot(ctx, sessionID, sessionAnchorSlot, "", nil)
	}
	if directUnpinID != "" && directUnpinID != hydratorPinnedID {
		b.chunkStore.Unpin(directUnpinID)
	}
}

func (b *Backend) releaseSessionPin(ctx context.Context, sessionID string) {
	var (
		releaseHydrator  bool
		hydratorPinnedID string
		directUnpinID    string
	)
	b.pinMu.Lock()
	cur, ok := b.sessionPins[sessionID]
	if ok {
		delete(b.sessionPins, sessionID)
		if cur.hydratorHeld {
			releaseHydrator = true
			hydratorPinnedID = cur.hydratorPinnedID
			if cur.hydratorPinnedID != "" {
				b.decManifestPinCountLocked(cur.hydratorPinnedID)
			}
			if cur.manifestID != "" && cur.manifestID != cur.hydratorPinnedID {
				directUnpinID = cur.manifestID
				b.decManifestPinCountLocked(cur.manifestID)
			}
		} else if cur.manifestID != "" {
			directUnpinID = cur.manifestID
			b.decManifestPinCountLocked(cur.manifestID)
		}
	}
	b.pinMu.Unlock()

	if releaseHydrator {
		_, _, _ = b.hydrator.ReleaseSlot(ctx, sessionID, sessionAnchorSlot, "", nil)
	}
	if directUnpinID != "" && directUnpinID != hydratorPinnedID {
		b.chunkStore.Unpin(directUnpinID)
	}
}

func (b *Backend) decManifestPinCountLocked(manifestID string) {
	if manifestID == "" {
		return
	}
	if n := b.manifestPinCounts[manifestID]; n <= 1 {
		delete(b.manifestPinCounts, manifestID)
	} else {
		b.manifestPinCounts[manifestID] = n - 1
	}
}

// ArchiveWorkspace implements workspace.SessionSnapshotBackend strictly
// confined to the session's scratch mount via os.OpenRoot, unlocking Composable
// workspace snapshots on S3 cloud storage.
func (b *Backend) ArchiveWorkspace(ctx context.Context, binding workspace.Binding, dst io.Writer) (snapshot.ArchiveStats, error) {
	if err := ctx.Err(); err != nil {
		return snapshot.ArchiveStats{}, err
	}
	if dst == nil {
		return snapshot.ArchiveStats{}, errors.New("snapshot destination writer is required")
	}
	relMount, err := relativeMountDir(binding.AttachmentID)
	if err != nil {
		return snapshot.ArchiveStats{}, err
	}
	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return snapshot.ArchiveStats{}, fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	info, err := rootFS.Lstat(relMount)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: s3 session mount directory missing or replaced", workspace.ErrQuarantined)
	}
	mountDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relMount))
	return snapshot.Archive(ctx, mountDir, dst, b.limits)
}

// RestoreWorkspace implements workspace.SessionSnapshotBackend strictly
// confined inside os.OpenRoot(ScratchRoot). It validates and extracts the tar
// stream into an isolated staging directory before swapping entries into the
// session mount directory (preserving the mount directory inode for live
// bind-mounted slots and rolling back cleanly on error).
func (b *Backend) RestoreWorkspace(ctx context.Context, binding workspace.Binding, src io.Reader) (snapshot.RestoreStats, error) {
	if err := ctx.Err(); err != nil {
		return snapshot.RestoreStats{}, err
	}
	if src == nil {
		return snapshot.RestoreStats{}, errors.New("snapshot source reader is required")
	}
	relMount, err := relativeMountDir(binding.AttachmentID)
	if err != nil {
		return snapshot.RestoreStats{}, err
	}
	rootFS, err := os.OpenRoot(b.scratchRoot)
	if err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("open s3 scratch root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureSubdir(rootFS, relMount, b.leafDirPerm); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("ensure s3 session mount directory: %w", err)
	}

	relStage := "staging/snap-" + binding.AttachmentID + "-" + randomHex8()
	relUnpacked := relStage + "/unpacked"
	relBackup := relStage + "/backup"
	if err := ensureSubdir(rootFS, relStage, 0o700); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("create snapshot staging dir: %w", err)
	}
	defer func() { _ = removeTreeInRoot(rootFS, relStage) }()

	if err := ensureSubdir(rootFS, relUnpacked, 0o700); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("create snapshot unpacked dir: %w", err)
	}
	if err := ensureSubdir(rootFS, relBackup, 0o700); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("create snapshot backup dir: %w", err)
	}

	unpackedHostDir := filepath.Join(b.scratchRoot, filepath.FromSlash(relUnpacked))
	stats, err := snapshot.Restore(ctx, src, unpackedHostDir, b.limits)
	if err != nil {
		return snapshot.RestoreStats{}, err
	}

	// Atomically swap children inside os.OpenRoot(ScratchRoot) while preserving
	// relMount's directory inode for live containers.
	if err := swapDirectoryContentsInRoot(rootFS, relUnpacked, relMount, relBackup); err != nil {
		return snapshot.RestoreStats{}, fmt.Errorf("apply restored snapshot to session mount: %w", err)
	}
	return stats, nil
}

func swapDirectoryContentsInRoot(rootFS *os.Root, relSrc, relDst, relBackup string) error {
	if err := ensureDirOwnerWritableInRoot(rootFS, relDst); err != nil {
		return err
	}
	dstDir, err := rootFS.Open(relDst)
	if err != nil {
		return err
	}
	existing, readErr := dstDir.ReadDir(-1)
	closeErr := dstDir.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}

	movedToBackup := make([]string, 0, len(existing))
	rollbackBackup := func() {
		for i := len(movedToBackup) - 1; i >= 0; i-- {
			name := movedToBackup[i]
			_ = renameEntryPreservePermInRoot(rootFS, relBackup+"/"+name, relDst+"/"+name)
		}
	}
	for _, e := range existing {
		name := e.Name()
		if err := renameEntryPreservePermInRoot(rootFS, relDst+"/"+name, relBackup+"/"+name); err != nil {
			rollbackBackup()
			return err
		}
		movedToBackup = append(movedToBackup, name)
	}

	srcDir, err := rootFS.Open(relSrc)
	if err != nil {
		rollbackBackup()
		return err
	}
	staged, readErr := srcDir.ReadDir(-1)
	closeErr = srcDir.Close()
	if readErr != nil {
		rollbackBackup()
		return readErr
	}
	if closeErr != nil {
		rollbackBackup()
		return closeErr
	}

	promoted := make([]string, 0, len(staged))
	for _, e := range staged {
		name := e.Name()
		if err := renameEntryPreservePermInRoot(rootFS, relSrc+"/"+name, relDst+"/"+name); err != nil {
			for i := len(promoted) - 1; i >= 0; i-- {
				_ = removeTreeInRoot(rootFS, relDst+"/"+promoted[i])
			}
			rollbackBackup()
			return err
		}
		promoted = append(promoted, name)
	}
	return nil
}

func renameEntryPreservePermInRoot(rootFS *os.Root, srcRel, dstRel string) error {
	var restorePerm os.FileMode
	needRestore := false
	if info, err := rootFS.Lstat(srcRel); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
		perm := info.Mode().Perm()
		if perm&0o700 != 0o700 {
			if err := chmodDirInRoot(rootFS, srcRel, perm|0o700); err != nil {
				return err
			}
			restorePerm = perm
			needRestore = true
		}
	}
	if err := rootFS.Rename(srcRel, dstRel); err != nil {
		if needRestore {
			_ = chmodDirInRoot(rootFS, srcRel, restorePerm)
		}
		return err
	}
	if needRestore {
		return chmodDirInRoot(rootFS, dstRel, restorePerm)
	}
	return nil
}

func chunkedManifestsEqual(a, b ChunkedManifest) bool {
	if a.FormatVersion != b.FormatVersion ||
		a.CommitID != b.CommitID ||
		a.ParentRevision != b.ParentRevision ||
		a.Generation != b.Generation ||
		a.Fence != b.Fence ||
		a.ChunkSize != b.ChunkSize ||
		a.ArchiveBytes != b.ArchiveBytes ||
		a.StreamSHA256 != b.StreamSHA256 ||
		a.ExpandedBytes != b.ExpandedBytes ||
		a.EntryCount != b.EntryCount ||
		len(a.Chunks) != len(b.Chunks) {
		return false
	}
	for i := range a.Chunks {
		if a.Chunks[i] != b.Chunks[i] {
			return false
		}
	}
	return true
}

var (
	_ workspace.SessionLifecycleBackend = (*Backend)(nil)
	_ workspace.SessionSnapshotBackend  = (*Backend)(nil)
	_ workspace.StorageTelemetryBackend = (*Backend)(nil)
)

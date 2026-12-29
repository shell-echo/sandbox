package chunkstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/shell-echo/sandbox/internal/s3client"
)

var validSubPrefixPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)

// ObjectStore is the narrow S3 object subset required by S3Origin (satisfied
// directly by *s3client.Client).
type ObjectStore interface {
	WithPrefix(rel string) string
	PutObject(ctx context.Context, key string, data []byte, opts s3client.PutOptions) (s3client.ObjectMeta, error)
	GetObjectBounded(ctx context.Context, key string, limit int64) ([]byte, s3client.ObjectMeta, error)
}

var _ ObjectStore = (*s3client.Client)(nil)

// S3Origin implements OriginBackend over an S3-compatible object store using
// immutable content-addressed keys (`chunks/sha256/<hex>`) with If-None-Match: *
// deduplication and strict SHA-256 verification on read (ADR 0066).
type S3Origin struct {
	client     ObjectStore
	subPrefix  string
	maxChunkSz int64
}

// NewS3Origin wraps client as a content-addressed chunkstore OriginBackend.
func NewS3Origin(client ObjectStore, subPrefix string) (*S3Origin, error) {
	if client == nil {
		return nil, errors.New("s3 object store client is required")
	}
	cleanSub := strings.Trim(strings.TrimSpace(subPrefix), "/")
	if cleanSub == "" {
		cleanSub = "chunks"
	}
	if strings.Contains(cleanSub, "..") || !validSubPrefixPattern.MatchString(cleanSub) {
		return nil, fmt.Errorf("invalid chunkstore S3 sub-prefix %q", subPrefix)
	}
	return &S3Origin{
		client:     client,
		subPrefix:  cleanSub,
		maxChunkSz: maxChunkBytes,
	}, nil
}

func (o *S3Origin) chunkKey(digest string) (string, error) {
	hexPart, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if !ok || len(hexPart) != 64 {
		return "", fmt.Errorf("%w: invalid chunk digest %q", ErrChunkCorrupted, digest)
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("%w: non-hex chunk digest %q", ErrChunkCorrupted, digest)
		}
	}
	rel := fmt.Sprintf("%s/sha256/%s/%s", o.subPrefix, hexPart[:2], hexPart)
	return o.client.WithPrefix(rel), nil
}

func (o *S3Origin) PutChunk(ctx context.Context, digest string, data []byte) error {
	if int64(len(data)) > o.maxChunkSz {
		return fmt.Errorf("%w: chunk exceeds max size %d", ErrChunkCorrupted, o.maxChunkSz)
	}
	if err := verifyChunkDigest(digest, data); err != nil {
		return err
	}
	key, err := o.chunkKey(digest)
	if err != nil {
		return err
	}
	_, err = o.client.PutObject(ctx, key, data, s3client.PutOptions{
		ContentType: "application/octet-stream",
		IfNoneMatch: "*",
	})
	if errors.Is(err, s3client.ErrPreconditionFailed) {
		existing, _, getErr := o.client.GetObjectBounded(ctx, key, o.maxChunkSz)
		if getErr != nil {
			return fmt.Errorf("verify deduplicated chunk %s: %w", digest, getErr)
		}
		return verifyChunkDigest(digest, existing)
	}
	return err
}

func (o *S3Origin) GetChunk(ctx context.Context, digest string) ([]byte, error) {
	key, err := o.chunkKey(digest)
	if err != nil {
		return nil, err
	}
	raw, _, err := o.client.GetObjectBounded(ctx, key, o.maxChunkSz)
	if err != nil {
		if errors.Is(err, s3client.ErrNotFound) {
			return nil, ErrChunkNotFound
		}
		return nil, err
	}
	if err := verifyChunkDigest(digest, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

type hydratorState int

const (
	hydratorHydrating hydratorState = iota + 1
	hydratorActive
	hydratorFlushing
)

type hydratedSession struct {
	state           hydratorState
	manifestID      string
	scratchDir      string
	destArchivePath string
	slots           map[string]struct{}
	hydrateCh       chan struct{}
	hydrateErr      error
	flushCh         chan struct{}
	pendingSlotID   string // retained on failed flush so ReleaseSlot can be safely retried
}

// MultiSlotHydrator coordinates single-flight multi-slot shared scratch
// hydration and crash-safe final flushing backed by a chunkstore.Store:
//   - Concurrent initial AcquireSlot calls coalesce via hydratorHydrating so
//     only ONE goroutine downloads & atomically writes destArchivePath.
//   - Manifest chunks are pinned BEFORE hydration completes so Evict() can
//     never race during download.
//   - Final ReleaseSlot transitions to hydratorFlushing (blocking concurrent
//     re-Acquire until flush finishes) and preserves retryable state + pin if
//     PutStream fails transiently (ADR 0066).
type MultiSlotHydrator struct {
	store *Store

	mu       sync.Mutex
	sessions map[string]*hydratedSession
}

// NewMultiSlotHydrator builds a MultiSlotHydrator backed by store.
func NewMultiSlotHydrator(store *Store) (*MultiSlotHydrator, error) {
	if store == nil {
		return nil, errors.New("chunk store is required")
	}
	return &MultiSlotHydrator{
		store:    store,
		sessions: make(map[string]*hydratedSession),
	}, nil
}

// AcquireSlot attaches slotID to sessionID's shared scratch directory.
func (h *MultiSlotHydrator) AcquireSlot(
	ctx context.Context,
	sessionID, slotID, scratchDir string,
	manifest *Manifest,
	destArchivePath string,
) (hydratedNow bool, err error) {
	if sessionID == "" || slotID == "" || scratchDir == "" {
		return false, errors.New("session_id, slot_id, and scratch_dir are required")
	}
	wantManifestID := ""
	if manifest != nil && len(manifest.Chunks) > 0 {
		if destArchivePath == "" {
			return false, errors.New("dest_archive_path is required when hydrating a non-empty manifest")
		}
		wantManifestID = manifest.ID
	}

	for {
		h.mu.Lock()
		cur, ok := h.sessions[sessionID]
		if ok {
			switch cur.state {
			case hydratorActive:
				if cur.scratchDir != scratchDir || (wantManifestID != "" && cur.manifestID != "" && cur.manifestID != wantManifestID) {
					h.mu.Unlock()
					return false, fmt.Errorf("session %q already hydrated with different scratch/manifest", sessionID)
				}
				cur.slots[slotID] = struct{}{}
				h.mu.Unlock()
				return false, nil

			case hydratorHydrating:
				waitCh := cur.hydrateCh
				h.mu.Unlock()
				select {
				case <-ctx.Done():
					return false, ctx.Err()
				case <-waitCh:
					if cur.hydrateErr != nil {
						return false, cur.hydrateErr
					}
					continue
				}

			case hydratorFlushing:
				waitCh := cur.flushCh
				h.mu.Unlock()
				select {
				case <-ctx.Done():
					return false, ctx.Err()
				case <-waitCh:
					continue
				}
			}
		}

		// Register single-flight hydratorHydrating entry BEFORE performing I/O.
		sess := &hydratedSession{
			state:           hydratorHydrating,
			manifestID:      wantManifestID,
			scratchDir:      scratchDir,
			destArchivePath: destArchivePath,
			slots:           map[string]struct{}{slotID: {}},
			hydrateCh:       make(chan struct{}),
		}
		h.sessions[sessionID] = sess
		h.mu.Unlock()

		var hydErr error
		pinned := false
		if manifest != nil && len(manifest.Chunks) > 0 {
			// Pin BEFORE ReadStreamToFileAtomic so concurrent Evict() cannot
			// drop chunks while hydration is still in flight.
			h.store.Pin(manifest.ID)
			pinned = true
			if err := os.MkdirAll(filepath.Dir(destArchivePath), 0o700); err != nil {
				hydErr = err
			} else if err := h.store.ReadStreamToFileAtomic(ctx, *manifest, destArchivePath, 0o600); err != nil {
				hydErr = err
			}
		}

		h.mu.Lock()
		if hydErr != nil {
			if pinned {
				h.store.Unpin(manifest.ID)
			}
			sess.hydrateErr = hydErr
			delete(h.sessions, sessionID)
			close(sess.hydrateCh)
			h.mu.Unlock()
			return false, hydErr
		}
		sess.state = hydratorActive
		close(sess.hydrateCh)
		h.mu.Unlock()
		return true, nil
	}
}

// ReleaseSlot detaches slotID from sessionID. When the last slot detaches, it
// transitions the session to hydratorFlushing and streams srcArchive through
// chunkstore. On flush error, the session remains retryable (preserving the
// old manifest pin and slot ownership); on success, the session is removed and
// the old manifest pin is released.
func (h *MultiSlotHydrator) ReleaseSlot(
	ctx context.Context,
	sessionID, slotID, nextManifestID string,
	srcArchive io.Reader,
) (lastSlot bool, nextManifest Manifest, err error) {
	for {
		h.mu.Lock()
		cur, ok := h.sessions[sessionID]
		if !ok {
			h.mu.Unlock()
			return false, Manifest{}, nil
		}
		if cur.state == hydratorHydrating {
			waitCh := cur.hydrateCh
			h.mu.Unlock()
			select {
			case <-ctx.Done():
				return false, Manifest{}, ctx.Err()
			case <-waitCh:
				continue
			}
		}
		if cur.state == hydratorFlushing {
			waitCh := cur.flushCh
			h.mu.Unlock()
			select {
			case <-ctx.Done():
				return false, Manifest{}, ctx.Err()
			case <-waitCh:
				continue
			}
		}

		// Check if other sibling slots remain attached.
		if _, held := cur.slots[slotID]; !held && cur.pendingSlotID != slotID {
			h.mu.Unlock()
			return false, Manifest{}, nil
		}
		if len(cur.slots) > 1 {
			delete(cur.slots, slotID)
			h.mu.Unlock()
			return false, Manifest{}, nil
		}

		// Transition last slot to hydratorFlushing BEFORE releasing lock so no
		// concurrent AcquireSlot can observe a torn or half-flushed state.
		cur.state = hydratorFlushing
		cur.pendingSlotID = slotID
		cur.flushCh = make(chan struct{})
		prevManifestID := cur.manifestID
		h.mu.Unlock()

		var flushErr error
		if srcArchive != nil {
			if nextManifestID == "" {
				nextManifestID = sessionID + "-flush"
			}
			nextManifest, flushErr = h.store.PutStream(ctx, nextManifestID, srcArchive)
		}

		h.mu.Lock()
		if flushErr != nil {
			// Restore active state with slotID still registered so the caller
			// can safely retry ReleaseSlot without losing the old pin or data.
			cur.state = hydratorActive
			cur.slots[slotID] = struct{}{}
			close(cur.flushCh)
			cur.flushCh = nil
			h.mu.Unlock()
			return true, Manifest{}, flushErr
		}
		delete(h.sessions, sessionID)
		close(cur.flushCh)
		h.mu.Unlock()

		if prevManifestID != "" {
			h.store.Unpin(prevManifestID)
		}
		return true, nextManifest, nil
	}
}

// ActiveSlotCount reports how many slots currently share sessionID's scratch dir.
func (h *MultiSlotHydrator) ActiveSlotCount(sessionID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.sessions[sessionID]; ok {
		return len(cur.slots)
	}
	return 0
}

// ComputeStreamSHA256 is a convenience helper for callers computing expected
// manifest stream digests.
func ComputeStreamSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

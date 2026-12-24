// Package chunkstore implements a content-addressed 4 MiB chunk store with a
// read-through local node cache enforcing disk watermark ceilings, TTL expiry,
// active-use pin refcounting, and coldest-artifact-first eviction (ADR 0058).
package chunkstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultChunkBytes matches the 4 MiB chunk granularity used for
	// content-addressed workspace and snapshot distribution.
	DefaultChunkBytes   = 4 << 20
	DefaultWatermarkPct = 85
	DefaultCacheTTL     = 24 * time.Hour
	minChunkBytes       = 4 << 10
	maxChunkBytes       = 16 << 20
	maxManifestChunks   = 8192
	maxTrackedArtifacts = 4096
)

var (
	ErrChunkNotFound  = errors.New("content-addressed chunk not found")
	ErrChunkCorrupted = errors.New("content-addressed chunk failed sha256 verification")
	ErrCachePinned    = errors.New("cache capacity exceeded with all entries pinned")
)

// ChunkRef identifies one immutable content-addressed chunk.
type ChunkRef struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Manifest describes an ordered stream of content-addressed chunks.
type Manifest struct {
	ID           string     `json:"id"`
	ChunkSize    int        `json:"chunk_size"`
	TotalBytes   int64      `json:"total_bytes"`
	StreamSHA256 string     `json:"stream_sha256"`
	Chunks       []ChunkRef `json:"chunks"`
}

// OriginBackend stores immutable content-addressed chunks durably (e.g., S3).
type OriginBackend interface {
	PutChunk(ctx context.Context, digest string, data []byte) error
	GetChunk(ctx context.Context, digest string) ([]byte, error)
}

// MemoryOrigin is a concurrency-safe in-memory OriginBackend (for Solo / tests).
type MemoryOrigin struct {
	mu     sync.RWMutex
	chunks map[string][]byte
	puts   int
	gets   atomic.Int64
}

func NewMemoryOrigin() *MemoryOrigin {
	return &MemoryOrigin{chunks: make(map[string][]byte)}
}

func (m *MemoryOrigin) PutChunk(ctx context.Context, digest string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.chunks[digest]; !exists {
		m.chunks[digest] = append([]byte(nil), data...)
		m.puts++
	}
	return nil
}

func (m *MemoryOrigin) GetChunk(ctx context.Context, digest string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	m.gets.Add(1)
	raw, ok := m.chunks[digest]
	if !ok {
		return nil, ErrChunkNotFound
	}
	return append([]byte(nil), raw...), nil
}

func (m *MemoryOrigin) Stats() (uniqueChunks, puts, gets int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.chunks), m.puts, int(m.gets.Load())
}

// CacheConfig configures the local read-through node cache.
type CacheConfig struct {
	MaxBytes     int64
	WatermarkPct int           // 1..100, default 85
	TTL          time.Duration // default 24h
	Now          func() time.Time
}

type cachedArtifact struct {
	manifestID string
	chunks     []string
	lastUsed   time.Time
	createdAt  time.Time
	pins       int
}

// Store pairs an authoritative OriginBackend with a pin-aware read-through
// local chunk cache.
type Store struct {
	origin       OriginBackend
	chunkSize    int
	maxBytes     int64
	watermarkPct int
	ttl          time.Duration
	now          func() time.Time

	mu           sync.Mutex
	chunkData    map[string][]byte
	chunkRefs    map[string]int // how many cached artifacts reference this chunk
	artifacts    map[string]*cachedArtifact
	currentBytes int64
}

// NewStore creates a content-addressed chunk Store with local cache governance.
func NewStore(origin OriginBackend, chunkSize int, cacheCfg CacheConfig) (*Store, error) {
	if origin == nil {
		return nil, errors.New("origin backend is required")
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkBytes
	}
	if chunkSize < minChunkBytes || chunkSize > maxChunkBytes {
		return nil, fmt.Errorf("chunk_size %d out of bounds [%d..%d]", chunkSize, minChunkBytes, maxChunkBytes)
	}
	if cacheCfg.MaxBytes < 0 {
		return nil, fmt.Errorf("cache max_bytes must be >= 0, got %d", cacheCfg.MaxBytes)
	}
	if cacheCfg.WatermarkPct <= 0 || cacheCfg.WatermarkPct > 100 {
		cacheCfg.WatermarkPct = DefaultWatermarkPct
	}
	if cacheCfg.TTL <= 0 {
		cacheCfg.TTL = DefaultCacheTTL
	}
	if cacheCfg.Now == nil {
		cacheCfg.Now = time.Now
	}
	return &Store{
		origin:       origin,
		chunkSize:    chunkSize,
		maxBytes:     cacheCfg.MaxBytes,
		watermarkPct: cacheCfg.WatermarkPct,
		ttl:          cacheCfg.TTL,
		now:          cacheCfg.Now,
		chunkData:    make(map[string][]byte),
		chunkRefs:    make(map[string]int),
		artifacts:    make(map[string]*cachedArtifact),
	}, nil
}

// PutStream splits src into immutable SHA-256 chunks, deduplicates them in
// OriginBackend, and populates the local cache.
func (s *Store) PutStream(ctx context.Context, manifestID string, src io.Reader) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	buf := make([]byte, s.chunkSize)
	streamHasher := sha256.New()
	var (
		refs  []ChunkRef
		total int64
	)
	for {
		n, err := io.ReadFull(src, buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = streamHasher.Write(chunk)
			sum := sha256.Sum256(chunk)
			digest := "sha256:" + hex.EncodeToString(sum[:])
			if len(refs) >= maxManifestChunks {
				return Manifest{}, fmt.Errorf("%w: stream exceeds max manifest chunk count %d", ErrChunkCorrupted, maxManifestChunks)
			}
			if pErr := s.origin.PutChunk(ctx, digest, chunk); pErr != nil {
				return Manifest{}, fmt.Errorf("put chunk %s: %w", digest, pErr)
			}
			refs = append(refs, ChunkRef{Digest: digest, Size: int64(n)})
			total += int64(n)
			s.cacheChunk(manifestID, digest, chunk)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return Manifest{}, err
		}
	}
	return Manifest{
		ID:           manifestID,
		ChunkSize:    s.chunkSize,
		TotalBytes:   total,
		StreamSHA256: "sha256:" + hex.EncodeToString(streamHasher.Sum(nil)),
		Chunks:       refs,
	}, nil
}

// ReadStream reconstructs manifest into dst, reading from local cache first and
// falling back to OriginBackend with per-chunk SHA-256 verification.
func (s *Store) ReadStream(ctx context.Context, m Manifest, dst io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(m.Chunks) > maxManifestChunks {
		return fmt.Errorf("%w: manifest chunk count %d exceeds limit %d", ErrChunkCorrupted, len(m.Chunks), maxManifestChunks)
	}
	if m.TotalBytes < 0 {
		return fmt.Errorf("%w: negative manifest total_bytes", ErrChunkCorrupted)
	}
	var declaredTotal int64
	for _, ref := range m.Chunks {
		if ref.Size < 0 || ref.Size > maxChunkBytes {
			return fmt.Errorf("%w: chunk %q size %d out of bounds", ErrChunkCorrupted, ref.Digest, ref.Size)
		}
		declaredTotal += ref.Size
	}
	if declaredTotal != m.TotalBytes {
		return fmt.Errorf("%w: manifest total_bytes mismatch (%d != %d)", ErrChunkCorrupted, declaredTotal, m.TotalBytes)
	}

	streamHasher := sha256.New()
	var writtenTotal int64
	for _, ref := range m.Chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, hit := s.getCachedChunk(m.ID, ref.Digest)
		if !hit {
			var err error
			data, err = s.origin.GetChunk(ctx, ref.Digest)
			if err != nil {
				return err
			}
			if int64(len(data)) > maxChunkBytes || int64(len(data)) != ref.Size {
				return fmt.Errorf("%w: fetched chunk size mismatch", ErrChunkCorrupted)
			}
			if err := verifyChunkDigest(ref.Digest, data); err != nil {
				return err
			}
			s.cacheChunk(m.ID, ref.Digest, data)
		} else {
			if int64(len(data)) != ref.Size {
				return fmt.Errorf("%w: cached chunk size mismatch", ErrChunkCorrupted)
			}
			if err := verifyChunkDigest(ref.Digest, data); err != nil {
				return err
			}
			// Bind this manifest ID to the shared cached chunk so Pin(m.ID) protects it.
			s.cacheChunk(m.ID, ref.Digest, data)
		}
		writtenTotal += int64(len(data))
		_, _ = streamHasher.Write(data)
		if _, err := io.Copy(dst, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	if writtenTotal != m.TotalBytes {
		return fmt.Errorf("%w: reconstructed stream size mismatch (%d != %d)", ErrChunkCorrupted, writtenTotal, m.TotalBytes)
	}
	gotStream := "sha256:" + hex.EncodeToString(streamHasher.Sum(nil))
	if m.StreamSHA256 != "" && gotStream != m.StreamSHA256 {
		return fmt.Errorf("%w: manifest stream digest mismatch", ErrChunkCorrupted)
	}
	return nil
}

// ReadStreamVerified behaves like ReadStream but fails closed if the manifest
// omits a stream-level SHA-256 digest.
func (s *Store) ReadStreamVerified(ctx context.Context, m Manifest, dst io.Writer) error {
	if strings.TrimSpace(m.StreamSHA256) == "" {
		return fmt.Errorf("%w: manifest stream_sha256 is required for verified reads", ErrChunkCorrupted)
	}
	return s.ReadStream(ctx, m, dst)
}

// ReadStreamToFileAtomic reconstructs a verified stream into a sibling staging
// file, validates every chunk, total length, and full stream SHA-256, fsyncs
// the staged file, renames it onto destPath, and fsyncs the parent directory.
// Any failure before rename removes the staging file without touching destPath;
// a post-rename directory fsync error means destPath has already been replaced
// while directory entry durability remains unconfirmed.
func (s *Store) ReadStreamToFileAtomic(ctx context.Context, m Manifest, destPath string, perm os.FileMode) error {
	if strings.TrimSpace(m.StreamSHA256) == "" {
		return fmt.Errorf("%w: manifest stream_sha256 is required for atomic file restore", ErrChunkCorrupted)
	}
	if perm == 0 {
		perm = 0o644
	}
	parent := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(parent, ".chunkstore-stage-*")
	if err != nil {
		return fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := s.ReadStreamVerified(ctx, m, tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod staging file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync staging file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staging file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("atomic rename onto destination: %w", err)
	}
	cleanup = false
	if err := fsyncDir(parent); err != nil {
		return fmt.Errorf("fsync destination directory: %w", err)
	}
	return nil
}

// Pin increments the active-use reference count for manifestID so the eviction
// cleaner can NEVER delete its cached chunks while a sandbox is running.
func (s *Store) Pin(manifestID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	art := s.ensureArtifactLocked(manifestID)
	art.pins++
	art.lastUsed = s.now().UTC()
}

// Unpin decrements the active-use reference count for manifestID.
func (s *Store) Unpin(manifestID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if art, ok := s.artifacts[manifestID]; ok && art.pins > 0 {
		art.pins--
		art.lastUsed = s.now().UTC()
	}
}

// Evict runs the coldest-artifact-first cleaner: first purging expired
// unpinned artifacts beyond TTL, then evicting the coldest unpinned artifacts
// until cached bytes fall below the configured watermark percentage.
func (s *Store) Evict() (evictedArtifacts int, freedBytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	// Pass 1: TTL expiry for unpinned artifacts.
	var expired []string
	for id, art := range s.artifacts {
		if art.pins == 0 && now.Sub(art.lastUsed) >= s.ttl {
			expired = append(expired, id)
		}
	}
	for _, id := range expired {
		freedBytes += s.evictArtifactLocked(id)
		evictedArtifacts++
	}

	// Pass 2: Watermark enforcement (coldest-artifact-first, unpinned only).
	if s.maxBytes <= 0 {
		return evictedArtifacts, freedBytes
	}
	targetBytes := (s.maxBytes * int64(s.watermarkPct)) / 100
	if s.currentBytes <= targetBytes {
		return evictedArtifacts, freedBytes
	}

	var candidates []*cachedArtifact
	for _, art := range s.artifacts {
		if art.pins == 0 {
			candidates = append(candidates, art)
		}
	}
	slices.SortFunc(candidates, func(a, b *cachedArtifact) int {
		if !a.lastUsed.Equal(b.lastUsed) {
			if a.lastUsed.Before(b.lastUsed) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.manifestID, b.manifestID)
	})

	for _, cand := range candidates {
		if s.currentBytes <= targetBytes {
			break
		}
		freedBytes += s.evictArtifactLocked(cand.manifestID)
		evictedArtifacts++
	}
	return evictedArtifacts, freedBytes
}

// CachedBytes returns the current local cache footprint in bytes.
func (s *Store) CachedBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentBytes
}

func (s *Store) ensureArtifactLocked(manifestID string) *cachedArtifact {
	art, ok := s.artifacts[manifestID]
	if !ok {
		now := s.now().UTC()
		art = &cachedArtifact{
			manifestID: manifestID,
			createdAt:  now,
			lastUsed:   now,
		}
		s.artifacts[manifestID] = art
	}
	return art
}

func (s *Store) cacheChunk(manifestID, digest string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if manifestID == "" {
		return
	}
	if _, exists := s.artifacts[manifestID]; !exists && len(s.artifacts) >= maxTrackedArtifacts {
		return
	}
	if s.maxBytes > 0 {
		if _, already := s.chunkData[digest]; !already && s.currentBytes+int64(len(data)) > s.maxBytes*2 {
			return
		}
	}
	art := s.ensureArtifactLocked(manifestID)
	art.lastUsed = s.now().UTC()
	if !slices.Contains(art.chunks, digest) {
		art.chunks = append(art.chunks, digest)
		s.chunkRefs[digest]++
	}
	if _, exists := s.chunkData[digest]; !exists {
		cp := append([]byte(nil), data...)
		s.chunkData[digest] = cp
		s.currentBytes += int64(len(cp))
	}
}

func (s *Store) getCachedChunk(manifestID, digest string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.chunkData[digest]
	if !ok {
		return nil, false
	}
	if art, exists := s.artifacts[manifestID]; exists {
		art.lastUsed = s.now().UTC()
	}
	return append([]byte(nil), data...), true
}

func (s *Store) evictArtifactLocked(manifestID string) int64 {
	art, ok := s.artifacts[manifestID]
	if !ok || art.pins > 0 {
		return 0
	}
	delete(s.artifacts, manifestID)
	var freed int64
	for _, digest := range art.chunks {
		if s.chunkRefs[digest] > 0 {
			s.chunkRefs[digest]--
		}
		if s.chunkRefs[digest] == 0 {
			delete(s.chunkRefs, digest)
			if raw, exists := s.chunkData[digest]; exists {
				freed += int64(len(raw))
				s.currentBytes -= int64(len(raw))
				delete(s.chunkData, digest)
			}
		}
	}
	return freed
}

func verifyChunkDigest(want string, data []byte) error {
	sum := sha256.Sum256(data)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if got != want {
		return fmt.Errorf("%w: chunk %s != %s", ErrChunkCorrupted, got, want)
	}
	return nil
}

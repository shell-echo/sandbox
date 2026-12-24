// Package workspace provides general-purpose, workspace-isolated immutable
// generational storage and local change-sequence tracking for cross-node
// workspace mobility.
//
// Design properties:
//   - No global cross-tenant CAS: every workspace owns its own isolated
//     generations/ tree, eliminating cross-tenant side channels and global CAS
//     GC reuse races.
//   - Every immutable data/pack file is published at mode 0444 with st_nlink==1
//     through a staging -> fsync(file) -> rename -> fsync(dir) barrier.
//   - Small files are packed into bounded pack files to amortize fsync latency;
//     unchanged files reference prior committed generations of the same
//     workspace with zero re-transfer and zero duplication.
//   - LocalStateTracker enforces monotonic local_change_seq / committed_seq so
//     late commit ACKs can never erase newer local modifications or clear
//     dirty state across epochs.
package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	DefaultPackThresholdBytes = 64 << 10 // pack files <= 64 KiB
	DefaultMaxPackBytes       = 4 << 20  // 4 MiB max per pack file
	MaxPathBytes              = 4096
	MaxSegmentBytes           = 255
	EmptyFileSHA256           = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	EmptyDataRel              = "empty"
)

var (
	ErrUnsafePath         = errors.New("unsafe workspace relative path")
	ErrCaseConflict       = errors.New("case-folding path conflict")
	ErrEpochMismatch      = errors.New("commit receipt epoch does not match active epoch")
	ErrEpochRegression    = errors.New("workspace epoch must be monotonic")
	ErrWritesDisabled     = errors.New("workspace writes are not enabled")
	ErrWritersActive      = errors.New("workspace has active exec or file writers")
	ErrWorkspaceBusy      = errors.New("workspace is currently sealing or materializing")
	ErrWorkerUnhealthy    = errors.New("worker cleanup is pending or quarantined")
	ErrReceiptInvalid     = errors.New("commit receipt does not match any sealed checkpoint")
	ErrGenerationPinned   = errors.New("generation is pinned and cannot be deleted")
	ErrGenerationDeleting = errors.New("generation is currently being deleted")
	ErrIntegrity          = errors.New("workspace integrity verification failed")
	ErrInvalidWorkspace   = errors.New("invalid workspace identifier")
	ErrBaselineMismatch   = errors.New("target workspace baseline manifest mismatch")
	ErrSessionState       = errors.New("invalid upload session state transition")
)

// CommitReceipt represents a durable commit acknowledgement from the authority.
type CommitReceipt struct {
	OperationID    string `json:"operation_id"`
	Epoch          int64  `json:"epoch"`
	WorkRev        int64  `json:"work_rev"`
	CommitID       string `json:"commit_id"`
	SealedSeq      uint64 `json:"sealed_seq"`
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
}

// LocalStateTracker tracks pod-local mutation sequence numbers against
// authority-confirmed commits so late ACKs can never clear newer local edits.
type LocalStateTracker struct {
	mu                 sync.Mutex
	workspaceID        string
	epoch              int64
	baseWorkRev        int64
	observedUploadsRev int64
	localChangeSeq     uint64
	committedSeq       uint64
	inFlightWrites     int
	writePossible      bool
}

func NewLocalStateTracker(workspaceID string, epoch, baseWorkRev, observedUploadsRev int64) *LocalStateTracker {
	return &LocalStateTracker{
		workspaceID:        workspaceID,
		epoch:              epoch,
		baseWorkRev:        baseWorkRev,
		observedUploadsRev: observedUploadsRev,
	}
}

func (t *LocalStateTracker) EnableWrites() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.writePossible = true
}

func (t *LocalStateTracker) DisableWrites() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.writePossible = false
}

func (t *LocalStateTracker) WritePossible() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.writePossible
}

func (t *LocalStateTracker) BeginWrite() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inFlightWrites++
}

func (t *LocalStateTracker) EndWrite(mutated bool) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inFlightWrites > 0 {
		t.inFlightWrites--
	}
	if mutated {
		t.localChangeSeq++
	}
	return t.localChangeSeq
}

func (t *LocalStateTracker) RecordMutation() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.localChangeSeq++
	return t.localChangeSeq
}

// ApplyReceipt reconciles an authority commit receipt. Foreign epochs and
// future sealed sequences (> local_change_seq) are rejected; out-of-order late
// ACKs never regress baseWorkRev or committedSeq and never mark newer local
// edits as clean.
func (t *LocalStateTracker) ApplyReceipt(r CommitReceipt) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.Epoch != t.epoch {
		return ErrEpochMismatch
	}
	if r.SealedSeq > t.localChangeSeq {
		return fmt.Errorf("%w: sealed_seq %d exceeds local_change_seq %d", ErrReceiptInvalid, r.SealedSeq, t.localChangeSeq)
	}
	// Reject receipts carrying an older WorkRev paired with a newer SealedSeq.
	if r.SealedSeq > t.committedSeq && r.WorkRev < t.baseWorkRev {
		return fmt.Errorf("%w: work_rev %d regresses below base_work_rev %d", ErrReceiptInvalid, r.WorkRev, t.baseWorkRev)
	}
	if r.WorkRev > t.baseWorkRev {
		t.baseWorkRev = r.WorkRev
	}
	if r.SealedSeq > t.committedSeq {
		t.committedSeq = r.SealedSeq
	}
	return nil
}

// IsClean returns true only when every local mutation has been confirmed by
// the authority and no writes are currently in flight.
func (t *LocalStateTracker) IsClean() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.localChangeSeq == t.committedSeq && t.inFlightWrites == 0
}

func (t *LocalStateTracker) Snapshot() (epoch, baseWorkRev, observedUploadsRev int64, localSeq, committedSeq uint64, inFlight int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.epoch, t.baseWorkRev, t.observedUploadsRev, t.localChangeSeq, t.committedSeq, t.inFlightWrites
}

// EntryType distinguishes regular files and explicit empty directories.
type EntryType string

const (
	EntryFile EntryType = "file"
	EntryDir  EntryType = "dir"
)

// ManifestEntry records one normalized file or directory in an immutable
// generation. Unchanged files may reference a prior committed generation of
// the same workspace via CommitID.
type ManifestEntry struct {
	Path       string    `json:"path"`
	Type       EntryType `json:"type"`
	Mode       uint32    `json:"mode"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256,omitempty"`
	CommitID   string    `json:"commit_id,omitempty"`
	DataRel    string    `json:"data_rel,omitempty"` // data/<sha> or packs/<pack>
	PackOffset int64     `json:"pack_offset,omitempty"`
	PackLength int64     `json:"pack_length,omitempty"`
	RenameFrom string    `json:"rename_from,omitempty"` // optional audit hint
}

// Manifest is the canonical, deterministically sorted target tree of one
// committed workspace generation.
type Manifest struct {
	WorkspaceID        string          `json:"workspace_id"`
	CommitID           string          `json:"commit_id"`
	ParentCommitID     string          `json:"parent_commit_id,omitempty"`
	ObservedUploadsRev int64           `json:"observed_uploads_rev,omitempty"`
	Entries            []ManifestEntry `json:"entries"`
	Deletes            []string        `json:"deletes,omitempty"`
	SkippedUnsupported []string        `json:"skipped_unsupported,omitempty"`
	ManifestSHA256     string          `json:"manifest_sha256,omitempty"`
}

// FileInput represents a file to publish in a new generation.
type FileInput struct {
	Path       string
	Mode       uint32
	Data       []byte
	RenameFrom string
}

// GenerationalStore manages workspace-isolated immutable generational storage
// on a POSIX filesystem with two-phase pin-aware GC.
type GenerationalStore struct {
	root               string
	packThresholdBytes int
	maxPackBytes       int

	mu            sync.Mutex
	pins          map[string]map[string]int  // wsID -> commitID -> refcount
	markedDeleted map[string]map[string]bool // wsID -> commitID -> marked
	deleting      map[string]map[string]bool // wsID -> commitID -> active sweep
}

func NewGenerationalStore(root string) (*GenerationalStore, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("generational store root is required")
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("create generational store root: %w", err)
	}
	return &GenerationalStore{
		root:               root,
		packThresholdBytes: DefaultPackThresholdBytes,
		maxPackBytes:       DefaultMaxPackBytes,
		pins:               make(map[string]map[string]int),
		markedDeleted:      make(map[string]map[string]bool),
		deleting:           make(map[string]map[string]bool),
	}, nil
}

// NormalizeRelativePath validates UTF-8, rejects absolute paths, traversal,
// backslashes, control characters, and oversized segments.
func NormalizeRelativePath(raw string) (string, error) {
	if raw == "" || len(raw) > MaxPathBytes || !utf8.ValidString(raw) {
		return "", ErrUnsafePath
	}
	if strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') {
		return "", ErrUnsafePath
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", ErrUnsafePath
		}
	}
	clean := path.Clean(raw)
	if clean != raw || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", ErrUnsafePath
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." || len(seg) > MaxSegmentBytes {
			return "", ErrUnsafePath
		}
	}
	return clean, nil
}

func validateWorkspaceID(id string) error {
	if id == "" || len(id) > 128 {
		return ErrInvalidWorkspace
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return ErrInvalidWorkspace
		}
	}
	return nil
}

func (s *GenerationalStore) wsDir(wsID string) string {
	return filepath.Join(s.root, "workspaces", wsID)
}

func (s *GenerationalStore) genDir(wsID, commitID string) string {
	return filepath.Join(s.wsDir(wsID), "generations", commitID)
}

// WriteGeneration stages and durably publishes a new immutable generation for
// wsID. When parentCommitID is provided and NOT marked for GC, unchanged files
// matching the same SHA-256 reuse the parent's immutable object reference with
// zero duplication.
func (s *GenerationalStore) WriteGeneration(
	ctx context.Context,
	wsID, commitID, operationID, parentCommitID string,
	observedUploadsRev int64,
	files []FileInput,
	emptyDirs []string,
	enforceCaseFold bool,
) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if err := validateWorkspaceID(wsID); err != nil {
		return Manifest{}, err
	}
	if err := validateWorkspaceID(commitID); err != nil {
		return Manifest{}, fmt.Errorf("invalid commit_id: %w", err)
	}
	if err := validateWorkspaceID(operationID); err != nil {
		return Manifest{}, fmt.Errorf("invalid operation_id: %w", err)
	}

	// Load parent manifest for same-workspace incremental reuse (only if parent
	// is not marked for GC).
	parentByPath := make(map[string]ManifestEntry)
	if parentCommitID != "" {
		s.mu.Lock()
		parentMarked := s.markedDeleted[wsID][parentCommitID]
		s.mu.Unlock()
		if !parentMarked {
			if pm, err := s.LoadManifest(wsID, parentCommitID); err == nil {
				for _, e := range pm.Entries {
					if e.Type == EntryFile {
						parentByPath[e.Path] = e
					}
				}
			}
		}
	}

	seenExact := make(map[string]EntryType, len(files)+len(emptyDirs))
	seenFold := make(map[string]string, len(files)+len(emptyDirs))

	registerPath := func(raw string, typ EntryType) (string, error) {
		clean, err := NormalizeRelativePath(raw)
		if err != nil {
			return "", err
		}
		if _, dup := seenExact[clean]; dup {
			return "", fmt.Errorf("%w: duplicate path %q", ErrUnsafePath, clean)
		}
		if enforceCaseFold {
			folded := strings.ToLower(clean)
			if prev, clash := seenFold[folded]; clash {
				return "", fmt.Errorf("%w: %q conflicts with %q", ErrCaseConflict, clean, prev)
			}
			seenFold[folded] = clean
		}
		seenExact[clean] = typ
		return clean, nil
	}

	stageDir := filepath.Join(s.wsDir(wsID), "staging", operationID)
	dataDir := filepath.Join(stageDir, "data")
	packsDir := filepath.Join(stageDir, "packs")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return Manifest{}, err
	}
	if err := os.MkdirAll(packsDir, 0o750); err != nil {
		return Manifest{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stageDir)
		}
	}()

	entries := make([]ManifestEntry, 0, len(files)+len(emptyDirs))
	var (
		packBuf   bytes.Buffer
		packIndex int
	)

	flushPack := func() (string, error) {
		if packBuf.Len() == 0 {
			return "", nil
		}
		packName := fmt.Sprintf("pack-%04d.bin", packIndex)
		packIndex++
		if err := writeImmutableFile(filepath.Join(packsDir, packName), packBuf.Bytes()); err != nil {
			return "", err
		}
		packBuf.Reset()
		return "packs/" + packName, nil
	}

	// Track staged small files that belong to the current in-memory pack so we
	// can fill in their DataRel when the pack flushes.
	var pendingPackIndices []int

	// Track parent generations pinned during reuse so concurrent GC cannot delete
	// referenced blobs before this new generation is published.
	reusedPins := make(map[string]bool)
	defer func() {
		for cid := range reusedPins {
			s.Unpin(wsID, cid)
		}
	}()

	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		clean, err := registerPath(f.Path, EntryFile)
		if err != nil {
			return Manifest{}, err
		}
		sum := sha256.Sum256(f.Data)
		hexSHA := hex.EncodeToString(sum[:])
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}

		// Same-workspace incremental reuse: atomically verify not marked/deleting AND pin under s.mu!
		if prev, ok := parentByPath[clean]; ok && prev.SHA256 == hexSHA && prev.Size == int64(len(f.Data)) && prev.CommitID != "" {
			if s.tryPinReusable(wsID, prev.CommitID, reusedPins) {
				reused := prev
				reused.Mode = mode
				reused.RenameFrom = f.RenameFrom
				entries = append(entries, reused)
				continue
			}
		}

		if len(f.Data) == 0 {
			entries = append(entries, ManifestEntry{
				Path:       clean,
				Type:       EntryFile,
				Mode:       mode,
				Size:       0,
				SHA256:     EmptyFileSHA256,
				CommitID:   commitID,
				DataRel:    EmptyDataRel,
				RenameFrom: f.RenameFrom,
			})
		} else if len(f.Data) <= s.packThresholdBytes {
			if packBuf.Len()+len(f.Data) > s.maxPackBytes && packBuf.Len() > 0 {
				rel, err := flushPack()
				if err != nil {
					return Manifest{}, err
				}
				for _, idx := range pendingPackIndices {
					entries[idx].DataRel = rel
				}
				pendingPackIndices = pendingPackIndices[:0]
			}
			offset := int64(packBuf.Len())
			_, _ = packBuf.Write(f.Data)
			entries = append(entries, ManifestEntry{
				Path:       clean,
				Type:       EntryFile,
				Mode:       mode,
				Size:       int64(len(f.Data)),
				SHA256:     hexSHA,
				CommitID:   commitID,
				PackOffset: offset,
				PackLength: int64(len(f.Data)),
				RenameFrom: f.RenameFrom,
			})
			pendingPackIndices = append(pendingPackIndices, len(entries)-1)
		} else {
			dataRel := "data/" + hexSHA
			dataPath := filepath.Join(dataDir, hexSHA)
			if _, statErr := os.Lstat(dataPath); errors.Is(statErr, os.ErrNotExist) {
				if err := writeImmutableFile(dataPath, f.Data); err != nil {
					return Manifest{}, err
				}
			}
			entries = append(entries, ManifestEntry{
				Path:       clean,
				Type:       EntryFile,
				Mode:       mode,
				Size:       int64(len(f.Data)),
				SHA256:     hexSHA,
				CommitID:   commitID,
				DataRel:    dataRel,
				RenameFrom: f.RenameFrom,
			})
		}
	}

	if packBuf.Len() > 0 {
		rel, err := flushPack()
		if err != nil {
			return Manifest{}, err
		}
		for _, idx := range pendingPackIndices {
			entries[idx].DataRel = rel
		}
	}

	for _, dirPath := range emptyDirs {
		clean, err := registerPath(dirPath, EntryDir)
		if err != nil {
			return Manifest{}, err
		}
		entries = append(entries, ManifestEntry{
			Path: clean,
			Type: EntryDir,
			Mode: 0o755,
		})
	}

	// Reject file/directory prefix collisions (e.g. file "a/b" and path "a/b/c").
	for p, typ := range seenExact {
		if typ != EntryFile {
			continue
		}
		prefix := p + "/"
		for other := range seenExact {
			if strings.HasPrefix(other, prefix) {
				return Manifest{}, fmt.Errorf("%w: file %q collides with descendant %q", ErrUnsafePath, p, other)
			}
		}
	}

	// Compute deletes relative to parent.
	var deletes []string
	for prevPath := range parentByPath {
		if _, exists := seenExact[prevPath]; !exists {
			deletes = append(deletes, prevPath)
		}
	}
	sort.Strings(deletes)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	if err := fsyncDirPath(dataDir); err != nil {
		return Manifest{}, err
	}
	if err := fsyncDirPath(packsDir); err != nil {
		return Manifest{}, err
	}

	manifest := Manifest{
		WorkspaceID:        wsID,
		CommitID:           commitID,
		ParentCommitID:     parentCommitID,
		ObservedUploadsRev: observedUploadsRev,
		Entries:            entries,
		Deletes:            deletes,
	}
	rawNoHash, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, err
	}
	msum := sha256.Sum256(rawNoHash)
	manifest.ManifestSHA256 = "sha256:" + hex.EncodeToString(msum[:])
	rawWithHash, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, err
	}
	if err := writeImmutableFile(filepath.Join(stageDir, "manifest.json"), rawWithHash); err != nil {
		return Manifest{}, err
	}
	if err := fsyncDirPath(stageDir); err != nil {
		return Manifest{}, err
	}

	gensRoot := filepath.Join(s.wsDir(wsID), "generations")
	if err := os.MkdirAll(gensRoot, 0o750); err != nil {
		return Manifest{}, err
	}
	finalDir := filepath.Join(gensRoot, commitID)
	if err := os.Rename(stageDir, finalDir); err != nil {
		return Manifest{}, fmt.Errorf("publish generation %s: %w", commitID, err)
	}
	cleanup = false
	if err := fsyncDirPath(gensRoot); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func (s *GenerationalStore) LoadManifest(wsID, commitID string) (Manifest, error) {
	if err := validateWorkspaceID(wsID); err != nil {
		return Manifest{}, err
	}
	if err := validateWorkspaceID(commitID); err != nil {
		return Manifest{}, err
	}
	raw, err := readNoFollow(filepath.Join(s.genDir(wsID, commitID), "manifest.json"))
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	declared := m.ManifestSHA256
	m.ManifestSHA256 = ""
	checkRaw, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, err
	}
	sum := sha256.Sum256(checkRaw)
	if "sha256:"+hex.EncodeToString(sum[:]) != declared {
		return Manifest{}, fmt.Errorf("%w: manifest digest mismatch", ErrIntegrity)
	}
	m.ManifestSHA256 = declared
	return m, nil
}

// ReadFile reads and SHA-256-verifies one file from a committed generation,
// pinning both the target generation and the referenced source generation for
// the duration of the read so concurrent GC cannot remove reused blobs.
func (s *GenerationalStore) ReadFile(wsID, commitID, relPath string) ([]byte, error) {
	if err := s.TryPin(wsID, commitID); err != nil {
		return nil, err
	}
	defer s.Unpin(wsID, commitID)

	m, err := s.LoadManifest(wsID, commitID)
	if err != nil {
		return nil, err
	}
	clean, err := NormalizeRelativePath(relPath)
	if err != nil {
		return nil, err
	}
	for _, entry := range m.Entries {
		if entry.Path != clean || entry.Type != EntryFile {
			continue
		}
		if entry.CommitID != "" && entry.CommitID != commitID {
			if err := s.TryPin(wsID, entry.CommitID); err != nil {
				return nil, err
			}
			defer s.Unpin(wsID, entry.CommitID)
		}
		return s.readEntryBytes(wsID, entry)
	}
	return nil, os.ErrNotExist
}

func (s *GenerationalStore) readEntryBytes(wsID string, entry ManifestEntry) ([]byte, error) {
	if entry.DataRel == EmptyDataRel {
		if entry.Size != 0 || entry.SHA256 != EmptyFileSHA256 {
			return nil, fmt.Errorf("%w: invalid empty file entry %q", ErrIntegrity, entry.Path)
		}
		return []byte{}, nil
	}
	if err := validateWorkspaceID(entry.CommitID); err != nil {
		return nil, fmt.Errorf("%w: invalid entry commit_id", ErrIntegrity)
	}
	cleanRel, err := NormalizeRelativePath(entry.DataRel)
	if err != nil {
		return nil, fmt.Errorf("%w: unsafe data_rel %q", ErrIntegrity, entry.DataRel)
	}
	targetPath := filepath.Join(s.genDir(wsID, entry.CommitID), filepath.FromSlash(cleanRel))
	raw, err := readNoFollowSingleLink(targetPath)
	if err != nil {
		return nil, err
	}
	var body []byte
	if strings.HasPrefix(entry.DataRel, "packs/") {
		end := entry.PackOffset + entry.PackLength
		if entry.PackOffset < 0 || entry.PackLength < 0 || end > int64(len(raw)) {
			return nil, fmt.Errorf("%w: pack slice out of bounds", ErrIntegrity)
		}
		body = raw[entry.PackOffset:end]
	} else {
		body = raw
	}
	if int64(len(body)) != entry.Size {
		return nil, fmt.Errorf("%w: file size mismatch for %q", ErrIntegrity, entry.Path)
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != entry.SHA256 {
		return nil, fmt.Errorf("%w: file sha256 mismatch for %q", ErrIntegrity, entry.Path)
	}
	return append([]byte(nil), body...), nil
}

// tryPinReusable atomically checks that commitID is neither marked for deletion
// nor actively being swept and pins it so concurrent GC cannot delete it before
// the caller finishes publishing a new generation referencing it.
func (s *GenerationalStore) tryPinReusable(wsID, commitID string, held map[string]bool) bool {
	if held[commitID] {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.markedDeleted[wsID][commitID] || s.deleting[wsID][commitID] {
		return false
	}
	if s.pins[wsID] == nil {
		s.pins[wsID] = make(map[string]int)
	}
	s.pins[wsID][commitID]++
	held[commitID] = true
	return true
}

// Pin increments the active reader/delivery reference count on commitID.
func (s *GenerationalStore) Pin(wsID, commitID string) {
	if validateWorkspaceID(wsID) != nil || validateWorkspaceID(commitID) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleting[wsID][commitID] {
		return
	}
	if s.pins[wsID] == nil {
		s.pins[wsID] = make(map[string]int)
	}
	s.pins[wsID][commitID]++
}

// TryPin validates identifiers and increments the pin refcount, returning
// ErrGenerationDeleting if commitID is already being swept.
func (s *GenerationalStore) TryPin(wsID, commitID string) error {
	if err := validateWorkspaceID(wsID); err != nil {
		return err
	}
	if err := validateWorkspaceID(commitID); err != nil {
		return fmt.Errorf("invalid commit_id: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleting[wsID][commitID] {
		return ErrGenerationDeleting
	}
	if s.pins[wsID] == nil {
		s.pins[wsID] = make(map[string]int)
	}
	s.pins[wsID][commitID]++
	return nil
}

// Unpin decrements the active reference count on commitID.
func (s *GenerationalStore) Unpin(wsID, commitID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pins[wsID] == nil {
		return
	}
	if s.pins[wsID][commitID] > 1 {
		s.pins[wsID][commitID]--
	} else {
		delete(s.pins[wsID], commitID)
	}
}

// MarkForDelete marks commitID non-reusable (first step of two-phase GC). New
// WriteGeneration calls immediately stop referencing objects in commitID.
func (s *GenerationalStore) MarkForDelete(wsID, commitID string) error {
	if err := validateWorkspaceID(wsID); err != nil {
		return err
	}
	if err := validateWorkspaceID(commitID); err != nil {
		return fmt.Errorf("invalid commit_id: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pins[wsID][commitID] > 0 {
		return ErrGenerationPinned
	}
	if s.markedDeleted[wsID] == nil {
		s.markedDeleted[wsID] = make(map[string]bool)
	}
	s.markedDeleted[wsID][commitID] = true
	return nil
}

// SweepMarked deletes marked generations that have zero active pins and are
// not referenced by any live generation in keepCommitIDs. Any failure reading
// a retained manifest aborts the sweep to prevent deleting referenced blobs.
func (s *GenerationalStore) SweepMarked(wsID string, keepCommitIDs []string) ([]string, error) {
	if err := validateWorkspaceID(wsID); err != nil {
		return nil, err
	}
	referenced := make(map[string]bool, len(keepCommitIDs))
	for _, cid := range keepCommitIDs {
		if err := validateWorkspaceID(cid); err != nil {
			return nil, fmt.Errorf("invalid keep commit_id %q: %w", cid, err)
		}
		referenced[cid] = true
		m, err := s.LoadManifest(wsID, cid)
		if err != nil {
			return nil, fmt.Errorf("abort gc: failed loading retained manifest %s: %w", cid, err)
		}
		for _, e := range m.Entries {
			if e.CommitID != "" {
				referenced[e.CommitID] = true
			}
		}
	}

	s.mu.Lock()
	var toRemove []string
	for cid := range s.markedDeleted[wsID] {
		if validateWorkspaceID(cid) != nil {
			delete(s.markedDeleted[wsID], cid)
			continue
		}
		if referenced[cid] || s.pins[wsID][cid] > 0 || s.deleting[wsID][cid] {
			continue
		}
		if s.deleting[wsID] == nil {
			s.deleting[wsID] = make(map[string]bool)
		}
		s.deleting[wsID][cid] = true
		toRemove = append(toRemove, cid)
	}
	s.mu.Unlock()

	defer func() {
		// Always release deleting flags for any remaining unswept generations on error.
		s.mu.Lock()
		for _, cid := range toRemove {
			delete(s.deleting[wsID], cid)
		}
		s.mu.Unlock()
	}()

	var deleted []string
	for _, cid := range toRemove {
		if err := os.RemoveAll(s.genDir(wsID, cid)); err != nil {
			return deleted, err
		}
		s.mu.Lock()
		delete(s.markedDeleted[wsID], cid)
		delete(s.deleting[wsID], cid)
		s.mu.Unlock()
		deleted = append(deleted, cid)
	}
	return deleted, nil
}

// Materialize populates targetDir from a committed generation.
//
// When targetDir and its parent reside on the same writable filesystem, it
// stages in parent and swaps using an exclusively created backup directory.
// When targetDir is a mountpoint (different st_dev) or its parent is read-only
// (e.g. /workspace under ReadOnlyRootFilesystem=true), it stages on the same
// volume inside targetDir and moves old entries into a rollback backup dir
// BEFORE moving new entries into place, restoring old entries on any error so
// a failed materialize never destroys the previous workspace.
func (s *GenerationalStore) Materialize(ctx context.Context, wsID, commitID, targetDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.TryPin(wsID, commitID); err != nil {
		return err
	}
	defer s.Unpin(wsID, commitID)

	m, err := s.LoadManifest(wsID, commitID)
	if err != nil {
		return err
	}
	// Pin every referenced parent generation for the duration of Materialize so
	// concurrent GC cannot delete blobs reused from older commits (P0-15).
	pinnedParents := make(map[string]bool)
	for _, entry := range m.Entries {
		if entry.CommitID != "" && entry.CommitID != commitID && !pinnedParents[entry.CommitID] {
			if err := s.TryPin(wsID, entry.CommitID); err != nil {
				for p := range pinnedParents {
					s.Unpin(wsID, p)
				}
				return err
			}
			pinnedParents[entry.CommitID] = true
		}
	}
	defer func() {
		for p := range pinnedParents {
			s.Unpin(wsID, p)
		}
	}()

	parent := filepath.Dir(targetDir)
	isMountpoint := sameDirMountpoint(targetDir, parent)
	parentWritable := !isMountpoint && os.MkdirAll(parent, 0o750) == nil
	var stage string
	inPlace := false
	if parentWritable {
		if st, mkErr := os.MkdirTemp(parent, ".materialize-*"); mkErr == nil {
			stage = st
		}
	}
	if stage == "" {
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return err
		}
		st, err := os.MkdirTemp(targetDir, ".materialize-*")
		if err != nil {
			return err
		}
		stage = st
		inPlace = true
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stage)
		}
	}()

	copyBuf := make([]byte, streamCopyBufferBytes)
	for _, entry := range m.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		dest := filepath.Join(stage, filepath.FromSlash(entry.Path))
		if entry.Type == EntryDir {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := s.CopyEntryToFile(wsID, entry, dest, copyBuf); err != nil {
			return err
		}
	}

	if !inPlace {
		var backup string
		if _, statErr := os.Lstat(targetDir); statErr == nil {
			bDir, bErr := os.MkdirTemp(parent, ".materialize-old-*")
			if bErr != nil {
				return bErr
			}
			// Remove the empty placeholder we exclusively created so rename can claim it.
			_ = os.Remove(bDir)
			backup = bDir
			if err := os.Rename(targetDir, backup); err != nil {
				return fmt.Errorf("backup existing target directory: %w", err)
			}
		}
		if err := os.Rename(stage, targetDir); err != nil {
			if backup != "" {
				if rbErr := os.Rename(backup, targetDir); rbErr != nil {
					return fmt.Errorf("replace target failed (%v) and rollback failed (%v)", err, rbErr)
				}
			}
			return err
		}
		cleanup = false
		if err := fsyncDirPath(parent); err != nil {
			return err
		}
		if backup != "" {
			_ = os.RemoveAll(backup)
		}
		return nil
	}

	if err := swapIntoMountpointRollbackSafe(stage, targetDir); err != nil {
		return err
	}
	return fsyncDirPath(targetDir)
}

func sameDirMountpoint(targetDir, parentDir string) bool {
	var tSt, pSt unix.Stat_t
	if err := unix.Stat(targetDir, &tSt); err != nil {
		return false
	}
	if err := unix.Stat(parentDir, &pSt); err != nil {
		return true
	}
	return tSt.Dev != pSt.Dev
}

// swapIntoMountpointRollbackSafe moves existing entries in targetDir to an
// exclusive same-volume backup dir before moving staged entries into place.
// If any rename fails, previously moved entries are restored so old data is
// never deleted before the new tree is completely switched.
func swapIntoMountpointRollbackSafe(stageDir, targetDir string) error {
	stageBase := filepath.Base(stageDir)
	backupDir, err := os.MkdirTemp(targetDir, ".materialize-backup-*")
	if err != nil {
		return err
	}
	backupBase := filepath.Base(backupDir)

	existing, err := os.ReadDir(targetDir)
	if err != nil {
		_ = os.RemoveAll(backupDir)
		return err
	}
	var movedOld []string
	rollbackOld := func() bool {
		allRestored := true
		for _, name := range movedOld {
			if err := os.Rename(filepath.Join(backupDir, name), filepath.Join(targetDir, name)); err != nil {
				allRestored = false
			}
		}
		if allRestored {
			_ = os.RemoveAll(backupDir)
		}
		return allRestored
	}
	for _, entry := range existing {
		name := entry.Name()
		if name == stageBase || name == backupBase {
			continue
		}
		if err := os.Rename(filepath.Join(targetDir, name), filepath.Join(backupDir, name)); err != nil {
			if !rollbackOld() {
				return fmt.Errorf("backup mountpoint entry %q failed (%w) and rollback left recovery backup intact", name, err)
			}
			return fmt.Errorf("backup mountpoint entry %q: %w", name, err)
		}
		movedOld = append(movedOld, name)
	}

	staged, err := os.ReadDir(stageDir)
	if err != nil {
		rollbackOld()
		return err
	}
	var movedNew []string
	for _, entry := range staged {
		name := entry.Name()
		if err := os.Rename(filepath.Join(stageDir, name), filepath.Join(targetDir, name)); err != nil {
			for _, n := range movedNew {
				_ = os.Rename(filepath.Join(targetDir, n), filepath.Join(stageDir, n))
			}
			if !rollbackOld() {
				return fmt.Errorf("install staged entry %q failed (%w) and rollback preserved backup directory", name, err)
			}
			return fmt.Errorf("install staged entry %q: %w", name, err)
		}
		movedNew = append(movedNew, name)
	}
	if err := fsyncDirPath(targetDir); err != nil {
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}

func writeImmutableFile(dest string, data []byte) error {
	fd, err := unix.Open(dest, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o444)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), dest)
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(dest)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(dest)
		return err
	}
	return file.Close()
}

func readNoFollow(target string) ([]byte, error) {
	fd, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), target)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsafePath
	}
	data := make([]byte, info.Size())
	if _, err := file.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return data, nil
}

func readNoFollowSingleLink(target string) ([]byte, error) {
	fd, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: unexpected hardlink count %d on immutable blob", ErrIntegrity, st.Nlink)
	}
	file := os.NewFile(uintptr(fd), target)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsafePath
	}
	data := make([]byte, info.Size())
	if _, err := file.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return data, nil
}

func fsyncDirPath(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

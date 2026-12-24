package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	streamCopyBufferBytes = 64 << 10
	DefaultMaxScanFiles   = 50000
	DefaultMaxScanBytes   = int64(32) << 30 // 32 GiB ceiling
)

var (
	ErrConcurrentModification = errors.New("workspace file changed while reading")
	ErrScanBoundsExceeded     = errors.New("workspace scan exceeded file or byte bounds")
)

// DirScanOptions configures bounded, O(1)-memory directory scanning and
// streaming generational publication.
type DirScanOptions struct {
	ExcludeDirs          []string // top-level or relative directory names to skip (e.g. ".venv", "node_modules")
	EnforceCaseFold      bool
	AllowSkipUnsupported bool // when true, symlinks/special files are recorded in SkippedUnsupported instead of failing
	BestEffortUnstable   bool // when true, concurrently modified files are recorded in DeferredUnstable instead of failing
	MaxFiles             int
	MaxTotalBytes        int64
}

func (o DirScanOptions) normalized() DirScanOptions {
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxScanFiles
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultMaxScanBytes
	}
	return o
}

// ScanResult captures a streaming directory manifest along with any skipped
// unsupported or deferred unstable paths.
type ScanResult struct {
	Manifest           Manifest `json:"manifest"`
	SkippedUnsupported []string `json:"skipped_unsupported,omitempty"`
	DeferredUnstable   []string `json:"deferred_unstable,omitempty"`
}

// ManifestDiff describes the exact incremental delta required to bring a base
// workspace tree to a target workspace tree.
//
// DeleteBeforeUpsert lists paths whose type changed (file <-> directory) so
// importers remove the conflicting node before writing the replacement.
// Deletes excludes any directory that remains a required ancestor in target
// (preventing empty-dir -> non-empty-dir deletion bugs) and is ordered deepest
// path first.
type ManifestDiff struct {
	DeleteBeforeUpsert []string        `json:"delete_before_upsert,omitempty"`
	Upserts            []ManifestEntry `json:"upserts"`
	Unchanged          []string        `json:"unchanged"`
	Deletes            []string        `json:"deletes"`
}

// DiffManifests computes the exact incremental diff between base and target.
// Unchanged regular files (matching path, type, size, mode, and SHA-256) are
// listed in Unchanged so cross-node callers avoid re-transferring them.
func DiffManifests(base, target Manifest) ManifestDiff {
	baseByPath := make(map[string]ManifestEntry, len(base.Entries))
	for _, e := range base.Entries {
		baseByPath[e.Path] = e
	}
	targetByPath := make(map[string]ManifestEntry, len(target.Entries))
	requiredAncestors := make(map[string]bool)
	for _, e := range target.Entries {
		targetByPath[e.Path] = e
		parts := strings.Split(e.Path, "/")
		for i := 1; i < len(parts); i++ {
			requiredAncestors[strings.Join(parts[:i], "/")] = true
		}
	}

	var diff ManifestDiff
	deleteBefore := make(map[string]bool)

	for _, e := range target.Entries {
		if prev, ok := baseByPath[e.Path]; ok {
			if prev.Type == e.Type && prev.Size == e.Size && prev.SHA256 == e.SHA256 && prev.Mode == e.Mode {
				diff.Unchanged = append(diff.Unchanged, e.Path)
				continue
			}
			if prev.Type != e.Type {
				// File <-> Directory swap at exact path.
				deleteBefore[e.Path] = true
			}
		}
		// If any ancestor of a target path was a regular file in base, delete that file first.
		parts := strings.Split(e.Path, "/")
		for i := 1; i < len(parts); i++ {
			anc := strings.Join(parts[:i], "/")
			if prev, ok := baseByPath[anc]; ok && prev.Type == EntryFile {
				deleteBefore[anc] = true
			}
		}
		diff.Upserts = append(diff.Upserts, e)
	}

	for p, prev := range baseByPath {
		if _, exists := targetByPath[p]; exists {
			continue
		}
		// Never delete a base directory that is now a required non-empty ancestor in target!
		if prev.Type == EntryDir && requiredAncestors[p] {
			continue
		}
		// If a base file/dir lies beneath a path that became a regular file in target,
		// delete it AND every intermediate directory down to that path before upserting.
		parts := strings.Split(p, "/")
		mustPreDelete := false
		for i := 1; i < len(parts); i++ {
			anc := strings.Join(parts[:i], "/")
			if tEntry, ok := targetByPath[anc]; ok && tEntry.Type == EntryFile {
				mustPreDelete = true
				for j := i; j <= len(parts); j++ {
					deleteBefore[strings.Join(parts[:j], "/")] = true
				}
				break
			}
		}
		if mustPreDelete || deleteBefore[p] {
			deleteBefore[p] = true
			continue
		}
		diff.Deletes = append(diff.Deletes, p)
	}

	for p := range deleteBefore {
		diff.DeleteBeforeUpsert = append(diff.DeleteBeforeUpsert, p)
	}
	sort.Strings(diff.Unchanged)
	sortDeepestFirst(diff.DeleteBeforeUpsert)
	sortDeepestFirst(diff.Deletes)
	sort.Slice(diff.Upserts, func(i, j int) bool { return diff.Upserts[i].Path < diff.Upserts[j].Path })
	return diff
}

func sortDeepestFirst(paths []string) {
	sort.Slice(paths, func(i, j int) bool {
		di := strings.Count(paths[i], "/")
		dj := strings.Count(paths[j], "/")
		if di != dj {
			return di > dj
		}
		return paths[i] > paths[j]
	})
}

// ScanDirectoryManifest hashes sourceDir using bounded O(1) memory, O_NOFOLLOW,
// st_nlink==1 verification, and read-time stability detection.
func ScanDirectoryManifest(ctx context.Context, sourceDir, wsID string, opts DirScanOptions) (ScanResult, error) {
	opts = opts.normalized()
	if wsID != "" {
		if err := validateWorkspaceID(wsID); err != nil {
			return ScanResult{}, err
		}
	}
	excluded := buildExcludeSet(opts.ExcludeDirs)
	buf := make([]byte, streamCopyBufferBytes)

	var (
		entries    []ManifestEntry
		skipped    []string
		deferred   []string
		seenFold   = make(map[string]string)
		totalFiles int
		totalBytes int64
	)

	var walk func(absDir, relPrefix string) (bool, error)
	walk = func(absDir, relPrefix string) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		dirEntries, err := os.ReadDir(absDir)
		if err != nil {
			return false, err
		}
		hasAny := false
		for _, de := range dirEntries {
			name := de.Name()
			if strings.HasPrefix(name, ".materialize-") {
				continue
			}
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			if excluded[name] || excluded[rel] {
				continue
			}
			clean, err := NormalizeRelativePath(rel)
			if err != nil {
				return false, err
			}
			if opts.EnforceCaseFold {
				folded := strings.ToLower(clean)
				if prev, clash := seenFold[folded]; clash {
					return false, fmt.Errorf("%w: %q conflicts with %q", ErrCaseConflict, clean, prev)
				}
				seenFold[folded] = clean
			}

			absPath := filepath.Join(absDir, name)
			info, err := os.Lstat(absPath)
			if err != nil {
				return false, err
			}
			mode := info.Mode()
			if mode&os.ModeSymlink != 0 || (!mode.IsRegular() && !mode.IsDir()) {
				if opts.AllowSkipUnsupported {
					skipped = append(skipped, clean)
					continue
				}
				return false, fmt.Errorf("%w: unsupported file type at %q", ErrUnsafePath, clean)
			}
			if mode.IsDir() {
				childHasAny, err := walk(absPath, clean)
				if err != nil {
					return false, err
				}
				if !childHasAny {
					entries = append(entries, ManifestEntry{
						Path: clean,
						Type: EntryDir,
						Mode: uint32(mode.Perm()),
					})
				}
				hasAny = true
				continue
			}

			totalFiles++
			if totalFiles > opts.MaxFiles {
				return false, fmt.Errorf("%w: file count exceeds %d", ErrScanBoundsExceeded, opts.MaxFiles)
			}
			hexSHA, size, perm, err := streamHashStableFile(ctx, absPath, buf)
			if err != nil {
				if errors.Is(err, ErrConcurrentModification) && opts.BestEffortUnstable {
					deferred = append(deferred, clean)
					hasAny = true
					continue
				}
				if errors.Is(err, ErrIntegrity) && opts.AllowSkipUnsupported {
					skipped = append(skipped, clean)
					continue
				}
				return false, err
			}
			totalBytes += size
			if totalBytes > opts.MaxTotalBytes {
				return false, fmt.Errorf("%w: total bytes exceeds %d", ErrScanBoundsExceeded, opts.MaxTotalBytes)
			}
			entries = append(entries, ManifestEntry{
				Path:   clean,
				Type:   EntryFile,
				Mode:   perm,
				Size:   size,
				SHA256: hexSHA,
			})
			hasAny = true
		}
		return hasAny, nil
	}

	if _, err := walk(sourceDir, ""); err != nil {
		return ScanResult{}, err
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	sort.Strings(skipped)
	sort.Strings(deferred)

	m := Manifest{
		WorkspaceID:        wsID,
		Entries:            entries,
		SkippedUnsupported: skipped,
	}
	rawNoHash, err := json.Marshal(m)
	if err != nil {
		return ScanResult{}, err
	}
	sum := sha256.Sum256(rawNoHash)
	m.ManifestSHA256 = "sha256:" + hex.EncodeToString(sum[:])

	return ScanResult{
		Manifest:           m,
		SkippedUnsupported: skipped,
		DeferredUnstable:   deferred,
	}, nil
}

// WriteGenerationFromDir streams sourceDir directly into an immutable
// workspace generation with O(1) memory overhead for large files (no full-file
// RAM buffering), reusing unchanged blobs from parentCommitID.
func (s *GenerationalStore) WriteGenerationFromDir(
	ctx context.Context,
	wsID, commitID, operationID, parentCommitID string,
	observedUploadsRev int64,
	sourceDir string,
	opts DirScanOptions,
) (Manifest, error) {
	opts = opts.normalized()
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

	scan, err := ScanDirectoryManifest(ctx, sourceDir, wsID, opts)
	if err != nil {
		return Manifest{}, err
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

	var (
		entries            = make([]ManifestEntry, 0, len(scan.Manifest.Entries))
		seenExact          = make(map[string]bool, len(scan.Manifest.Entries))
		packBuf            bytes.Buffer
		packIndex          int
		pendingPackIndices []int
		copyBuf            = make([]byte, streamCopyBufferBytes)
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

	reusedPins := make(map[string]bool)
	defer func() {
		for cid := range reusedPins {
			s.Unpin(wsID, cid)
		}
	}()

	for _, e := range scan.Manifest.Entries {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		seenExact[e.Path] = true
		if e.Type == EntryDir {
			entries = append(entries, e)
			continue
		}

		// Same-workspace incremental reuse: atomically verify not marked/deleting AND pin under s.mu!
		if prev, ok := parentByPath[e.Path]; ok && prev.SHA256 == e.SHA256 && prev.Size == e.Size && prev.CommitID != "" {
			if s.tryPinReusable(wsID, prev.CommitID, reusedPins) {
				reused := prev
				reused.Mode = e.Mode
				entries = append(entries, reused)
				continue
			}
		}

		srcAbs := filepath.Join(sourceDir, filepath.FromSlash(e.Path))
		if e.Size == 0 {
			entries = append(entries, ManifestEntry{
				Path:     e.Path,
				Type:     EntryFile,
				Mode:     e.Mode,
				Size:     0,
				SHA256:   EmptyFileSHA256,
				CommitID: commitID,
				DataRel:  EmptyDataRel,
			})
		} else if e.Size <= int64(s.packThresholdBytes) {
			data, err := readNoFollowSingleLink(srcAbs)
			if err != nil {
				return Manifest{}, err
			}
			sum := sha256.Sum256(data)
			if int64(len(data)) != e.Size || hex.EncodeToString(sum[:]) != e.SHA256 {
				return Manifest{}, ErrConcurrentModification
			}
			if packBuf.Len()+len(data) > s.maxPackBytes && packBuf.Len() > 0 {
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
			_, _ = packBuf.Write(data)
			entries = append(entries, ManifestEntry{
				Path:       e.Path,
				Type:       EntryFile,
				Mode:       e.Mode,
				Size:       e.Size,
				SHA256:     e.SHA256,
				CommitID:   commitID,
				PackOffset: offset,
				PackLength: e.Size,
			})
			pendingPackIndices = append(pendingPackIndices, len(entries)-1)
		} else {
			dataRel := "data/" + e.SHA256
			dataPath := filepath.Join(dataDir, e.SHA256)
			if _, statErr := os.Lstat(dataPath); errors.Is(statErr, os.ErrNotExist) {
				if err := streamCopyToImmutableFile(ctx, srcAbs, dataPath, e.Size, e.SHA256, copyBuf); err != nil {
					return Manifest{}, err
				}
			}
			entries = append(entries, ManifestEntry{
				Path:     e.Path,
				Type:     EntryFile,
				Mode:     e.Mode,
				Size:     e.Size,
				SHA256:   e.SHA256,
				CommitID: commitID,
				DataRel:  dataRel,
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

	var deletes []string
	for prevPath := range parentByPath {
		if !seenExact[prevPath] {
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
		SkippedUnsupported: scan.SkippedUnsupported,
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

// CopyEntryToFile streams one verified manifest entry directly into destPath
// with bounded buffer memory, verifying st_nlink==1, exact byte count, and SHA-256.
func (s *GenerationalStore) CopyEntryToFile(wsID string, entry ManifestEntry, destPath string, buf []byte) error {
	if entry.DataRel == EmptyDataRel {
		if entry.Size != 0 || entry.SHA256 != EmptyFileSHA256 {
			return fmt.Errorf("%w: invalid empty file entry %q", ErrIntegrity, entry.Path)
		}
		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return err
		}
		perm := os.FileMode(entry.Mode & 0o777)
		if perm == 0 {
			perm = 0o644
		}
		f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
	if err := validateWorkspaceID(entry.CommitID); err != nil {
		return fmt.Errorf("%w: invalid entry commit_id", ErrIntegrity)
	}
	cleanRel, err := NormalizeRelativePath(entry.DataRel)
	if err != nil {
		return fmt.Errorf("%w: unsafe data_rel %q", ErrIntegrity, entry.DataRel)
	}
	targetPath := filepath.Join(s.genDir(wsID, entry.CommitID), filepath.FromSlash(cleanRel))
	fd, err := unix.Open(targetPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return err
	}
	if st.Nlink != 1 {
		_ = unix.Close(fd)
		return fmt.Errorf("%w: unexpected hardlink count %d on immutable blob", ErrIntegrity, st.Nlink)
	}
	src := os.NewFile(uintptr(fd), targetPath)
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrUnsafePath
	}

	var reader io.Reader = src
	if strings.HasPrefix(cleanRel, "packs/") {
		end := entry.PackOffset + entry.PackLength
		if entry.PackOffset < 0 || entry.PackLength < 0 || end > info.Size() {
			return fmt.Errorf("%w: pack slice out of bounds", ErrIntegrity)
		}
		reader = io.NewSectionReader(src, entry.PackOffset, entry.PackLength)
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	perm := os.FileMode(entry.Mode & 0o777)
	if perm == 0 {
		perm = 0o644
	}
	dst, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if len(buf) == 0 {
		buf = make([]byte, streamCopyBufferBytes)
	}
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(dst, h), reader, buf)
	if err != nil {
		_ = dst.Close()
		_ = os.Remove(destPath)
		return err
	}
	if n != entry.Size || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
		_ = dst.Close()
		_ = os.Remove(destPath)
		return fmt.Errorf("%w: streamed entry verification failed for %q", ErrIntegrity, entry.Path)
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(destPath)
		return err
	}
	return dst.Close()
}

func buildExcludeSet(dirs []string) map[string]bool {
	out := make(map[string]bool, len(dirs))
	for _, d := range dirs {
		if trimmed := strings.Trim(strings.TrimSpace(d), "/"); trimmed != "" {
			out[trimmed] = true
		}
	}
	return out
}

func streamHashStableFile(ctx context.Context, absPath string, buf []byte) (string, int64, uint32, error) {
	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return "", 0, 0, err
	}
	if st.Nlink != 1 {
		_ = unix.Close(fd)
		return "", 0, 0, fmt.Errorf("%w: hardlinked file (nlink=%d) rejected", ErrIntegrity, st.Nlink)
	}
	f := os.NewFile(uintptr(fd), absPath)
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	if !before.Mode().IsRegular() {
		return "", 0, 0, ErrUnsafePath
	}

	h := sha256.New()
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, 0, err
		}
		n, rErr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += int64(n)
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return "", 0, 0, rErr
		}
	}

	after, err := f.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	if total != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", 0, 0, ErrConcurrentModification
	}
	return hex.EncodeToString(h.Sum(nil)), total, uint32(before.Mode().Perm()), nil
}

func streamCopyToImmutableFile(ctx context.Context, srcAbs, destPath string, expectedSize int64, expectedSHA string, buf []byte) error {
	fd, err := unix.Open(srcAbs, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return err
	}
	if st.Nlink != 1 {
		_ = unix.Close(fd)
		return fmt.Errorf("%w: hardlink rejected during copy", ErrIntegrity)
	}
	src := os.NewFile(uintptr(fd), srcAbs)
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(destPath), ".stream-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			_ = tmp.Close()
			return err
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			if _, wErr := tmp.Write(buf[:n]); wErr != nil {
				_ = tmp.Close()
				return wErr
			}
			_, _ = h.Write(buf[:n])
			total += int64(n)
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			_ = tmp.Close()
			return rErr
		}
	}
	after, err := src.Stat()
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if total != expectedSize || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || hex.EncodeToString(h.Sum(nil)) != expectedSHA {
		_ = tmp.Close()
		return ErrConcurrentModification
	}
	if err := tmp.Chmod(0o444); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

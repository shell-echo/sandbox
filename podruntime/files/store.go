// Package files implements FD-confined, TOCTOU-hardened workspace file
// operations (Range reads with exact length checks, path-locked atomic writes
// and appends, unlinkat deletion, glob find, and regex content search).
package files

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

const (
	DefaultMaxChunkBytes  = 8 << 20 // 8 MiB max per signed Range frame
	DefaultMaxSearchBytes = 4 << 20 // skip files larger than 4 MiB during grep search
	DefaultMaxSearchHits  = 500
	DefaultMaxFindHits    = 5000
	copyBufBytes          = 64 << 10
)

var (
	ErrNotFound             = errors.New("file not found")
	ErrUnsafePath           = errors.New("unsafe or symlink path rejected")
	ErrSymlink              = fmt.Errorf("%w: symlink blocked", ErrUnsafePath)
	ErrIsDirectory          = errors.New("path is a directory")
	ErrTooLarge             = errors.New("file or archive exceeds size limit")
	ErrInvalidArchive       = errors.New("invalid tar archive")
	ErrPermission           = errors.New("permission denied")
	ErrConcurrentTruncate   = errors.New("file changed or truncated during read")
	ErrChunkTooLarge        = errors.New("requested byte range exceeds maximum chunk size")
	ErrInvalidRange         = errors.New("invalid byte range")
	ErrDigestMismatch       = errors.New("content sha256 mismatch")
	ErrInvalidSearchPattern = errors.New("invalid search pattern")
	ErrPostMutationSync     = errors.New("mutation applied on disk but parent directory fsync failed")
)

// DeleteOptions configures regular-only and missing-file semantics for
// DeleteWithOptions.
type DeleteOptions struct {
	RegularOnly   bool
	IgnoreMissing bool
}

// Store provides confined file operations rooted at a workspace directory,
// using directory-FD openat/unlinkat/renameat traversal and per-path write
// locking to prevent concurrent append loss and symlink TOCTOU escapes.
type Store struct {
	root          string
	maxChunkBytes int64

	pathMu sync.Mutex
	locks  map[string]*pathLock
}

type pathLock struct {
	mu   sync.Mutex
	refs int
}

func NewStore(root string, maxChunkBytes int64) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("files store root is required")
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, err
	}
	if maxChunkBytes <= 0 {
		maxChunkBytes = DefaultMaxChunkBytes
	}
	return &Store{
		root:          root,
		maxChunkBytes: maxChunkBytes,
		locks:         make(map[string]*pathLock),
	}, nil
}

func (s *Store) lockPath(clean string) func() {
	s.pathMu.Lock()
	pl, ok := s.locks[clean]
	if !ok {
		pl = &pathLock{}
		s.locks[clean] = pl
	}
	pl.refs++
	s.pathMu.Unlock()

	pl.mu.Lock()
	return func() {
		pl.mu.Unlock()
		s.pathMu.Lock()
		pl.refs--
		if pl.refs == 0 {
			delete(s.locks, clean)
		}
		s.pathMu.Unlock()
	}
}

func (s *Store) openRootFD() (int, error) {
	return unix.Open(s.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

// openParentDirFD walks clean's parent components via openat(O_NOFOLLOW|O_DIRECTORY),
// optionally creating missing directories via mkdirat.
func (s *Store) openParentDirFD(clean string, createMissing bool) (parentFD int, baseName string, err error) {
	parts := strings.Split(clean, "/")
	baseName = parts[len(parts)-1]
	dirFD, err := s.openRootFD()
	if err != nil {
		return -1, "", mapUnixErr(err)
	}
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		nextFD, oErr := unix.Openat(dirFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if errors.Is(oErr, unix.ENOENT) && createMissing {
			if mErr := unix.Mkdirat(dirFD, part, 0o755); mErr != nil && !errors.Is(mErr, unix.EEXIST) {
				_ = unix.Close(dirFD)
				return -1, "", mapUnixErr(mErr)
			}
			_ = unix.Fsync(dirFD)
			nextFD, oErr = unix.Openat(dirFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		}
		_ = unix.Close(dirFD)
		if oErr != nil {
			return -1, "", mapUnixErr(oErr)
		}
		dirFD = nextFD
	}
	return dirFD, baseName, nil
}

func (s *Store) openReadOnlyFile(clean string) (*os.File, os.FileInfo, error) {
	parentFD, base, err := s.openParentDirFD(clean, false)
	if err != nil {
		return nil, nil, err
	}
	fd, oErr := unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	_ = unix.Close(parentFD)
	if oErr != nil {
		return nil, nil, mapUnixErr(oErr)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, nil, mapUnixErr(err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		_ = unix.Close(fd)
		return nil, nil, ErrIsDirectory
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, nil, ErrUnsafePath
	}
	if st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, nil, ErrSymlink
	}
	f := os.NewFile(uintptr(fd), base)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, mapUnixErr(err)
	}
	return f, info, nil
}

// RangeResult holds one verified byte slice returned by ReadRange.
type RangeResult struct {
	Data      []byte
	Start     int64
	End       int64
	TotalSize int64
	Partial   bool
	ChunkSHA  string
}

// ReadRange reads a bounded, exact-length byte slice using O_NOFOLLOW + O_NONBLOCK.
// Short reads or concurrent truncation return ErrConcurrentTruncate instead of
// zero-padded data.
func (s *Store) ReadRange(relPath string, hasRange bool, start, end int64) (RangeResult, error) {
	clean, err := podws.NormalizeRelativePath(relPath)
	if err != nil {
		return RangeResult{}, ErrUnsafePath
	}
	f, info, err := s.openReadOnlyFile(clean)
	if err != nil {
		return RangeResult{}, err
	}
	defer f.Close()

	totalSize := info.Size()
	if !hasRange {
		start = 0
		end = totalSize - 1
	} else {
		if start < 0 || (totalSize > 0 && start >= totalSize) {
			return RangeResult{}, ErrInvalidRange
		}
		if end < 0 || end >= totalSize {
			end = totalSize - 1
		}
		if totalSize > 0 && end < start {
			return RangeResult{}, ErrInvalidRange
		}
	}

	var length int64
	if totalSize > 0 {
		length = end - start + 1
	}
	if length > s.maxChunkBytes {
		return RangeResult{}, ErrChunkTooLarge
	}

	data := make([]byte, length)
	if length > 0 {
		n, rErr := f.ReadAt(data, start)
		if int64(n) != length || (rErr != nil && !errors.Is(rErr, io.EOF)) {
			return RangeResult{}, ErrConcurrentTruncate
		}
		after, sErr := f.Stat()
		if sErr != nil || after.Size() != totalSize || !after.ModTime().Equal(info.ModTime()) {
			return RangeResult{}, ErrConcurrentTruncate
		}
	}
	sum := sha256.Sum256(data)
	return RangeResult{
		Data:      data,
		Start:     start,
		End:       end,
		TotalSize: totalSize,
		Partial:   hasRange && totalSize > 0,
		ChunkSHA:  hex.EncodeToString(sum[:]),
	}, nil
}

// WriteAtomic writes or appends to relPath using per-path serialization,
// parent-FD openat(O_CREAT|O_EXCL|O_NOFOLLOW), fsync, renameat, and dir fsync.
// In append mode, unreadable existing files fail closed instead of truncating.
func (s *Store) WriteAtomic(ctx context.Context, relPath string, mode *os.FileMode, appendMode bool, expectedSHA string, body io.Reader) (size int64, actualSHA string, err error) {
	clean, err := podws.NormalizeRelativePath(relPath)
	if err != nil {
		return 0, "", ErrUnsafePath
	}
	unlock := s.lockPath(clean)
	defer unlock()

	parentFD, base, err := s.openParentDirFD(clean, true)
	if err != nil {
		return 0, "", err
	}
	defer unix.Close(parentFD)

	// Reject overwriting an existing symlink, directory, or non-regular file.
	var existingSt unix.Stat_t
	if statErr := unix.Fstatat(parentFD, base, &existingSt, unix.AT_SYMLINK_NOFOLLOW); statErr == nil {
		switch existingSt.Mode & unix.S_IFMT {
		case unix.S_IFREG:
		case unix.S_IFDIR:
			return 0, "", ErrIsDirectory
		case unix.S_IFLNK:
			return 0, "", ErrSymlink
		default:
			return 0, "", ErrUnsafePath
		}
	}

	tmpName, tmpFD, err := createTempAt(parentFD, ".write-")
	if err != nil {
		return 0, "", err
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpName)
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	h := sha256.New()
	buf := make([]byte, copyBufBytes)

	if appendMode {
		exFD, oErr := unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if oErr != nil && !errors.Is(oErr, unix.ENOENT) {
			_ = tmpFile.Close()
			return 0, "", mapUnixErr(oErr)
		}
		if oErr == nil {
			exFile := os.NewFile(uintptr(exFD), base)
			n, cErr := copyWithCtx(ctx, io.MultiWriter(tmpFile, h), exFile, buf)
			_ = exFile.Close()
			if cErr != nil {
				_ = tmpFile.Close()
				return 0, "", cErr
			}
			size += n
		}
	}

	n, cErr := copyWithCtx(ctx, io.MultiWriter(tmpFile, h), body, buf)
	if cErr != nil {
		_ = tmpFile.Close()
		return 0, "", cErr
	}
	size += n
	actualSHA = hex.EncodeToString(h.Sum(nil))
	if expectedSHA != "" && actualSHA != expectedSHA {
		_ = tmpFile.Close()
		return 0, "", ErrDigestMismatch
	}

	perm := os.FileMode(0o644)
	if mode != nil {
		perm = (*mode) & 0o777
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(perm)); err != nil {
		_ = tmpFile.Close()
		return 0, "", err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return 0, "", err
	}
	if err := tmpFile.Close(); err != nil {
		return 0, "", err
	}
	if err := unix.Renameat(parentFD, tmpName, parentFD, base); err != nil {
		return 0, "", mapUnixErr(err)
	}
	cleanupTmp = false
	if err := unix.Fsync(parentFD); err != nil {
		return size, actualSHA, fmt.Errorf("%w: %v", ErrPostMutationSync, err)
	}
	return size, actualSHA, nil
}

// Delete removes one regular file or empty directory using parent-FD unlinkat
// (preventing symlink TOCTOU escapes) and fsyncs the parent directory.
func (s *Store) Delete(relPath string) error {
	_, err := s.DeleteWithOptions(relPath, DeleteOptions{})
	return err
}

// DeleteWithOptions removes one regular file (or empty directory when
// opts.RegularOnly is false) using parent-FD unlinkat(O_NOFOLLOW) confinement.
// When opts.RegularOnly is true, attempting to delete a directory fails with
// ErrIsDirectory (EISDIR parity). When opts.IgnoreMissing is true, missing
// paths return (false, nil) while symlink/traversal errors still fail closed.
func (s *Store) DeleteWithOptions(relPath string, opts DeleteOptions) (bool, error) {
	clean, err := podws.NormalizeRelativePath(relPath)
	if err != nil {
		return false, ErrUnsafePath
	}
	unlock := s.lockPath(clean)
	defer unlock()

	parentFD, base, err := s.openParentDirFD(clean, false)
	if err != nil {
		if opts.IgnoreMissing && errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(parentFD)

	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if opts.IgnoreMissing && errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, mapUnixErr(err)
	}
	typ := st.Mode & unix.S_IFMT
	if typ == unix.S_IFLNK {
		return false, ErrSymlink
	}
	flags := 0
	if typ == unix.S_IFDIR {
		if opts.RegularOnly {
			return false, ErrIsDirectory
		}
		flags = unix.AT_REMOVEDIR
	} else if opts.RegularOnly && typ != unix.S_IFREG {
		return false, ErrUnsafePath
	}
	if err := unix.Unlinkat(parentFD, base, flags); err != nil {
		if opts.IgnoreMissing && errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, mapUnixErr(err)
	}
	if err := unix.Fsync(parentFD); err != nil {
		return true, fmt.Errorf("%w: %v", ErrPostMutationSync, err)
	}
	return true, nil
}

// MkdirConfined creates a directory tree strictly beneath root using openat +
// mkdirat with O_NOFOLLOW at every segment (preventing symlink TOCTOU).
func (s *Store) MkdirConfined(relPath string) error {
	clean, err := podws.NormalizeRelativePath(relPath)
	if err != nil {
		return ErrUnsafePath
	}
	parentFD, base, err := s.openParentDirFD(clean, true)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	if err := unix.Mkdirat(parentFD, base, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
		return mapUnixErr(err)
	}
	return unix.Fsync(parentFD)
}

// Find walks the confined workspace tree using directory-FD openat(O_NOFOLLOW)
// traversal and returns relative paths matching globPattern.
func (s *Store) Find(ctx context.Context, baseRel, globPattern string, includeHidden bool, limit int) ([]string, error) {
	if limit <= 0 || limit > DefaultMaxFindHits {
		limit = DefaultMaxFindHits
	}
	var startRel string
	if strings.TrimSpace(baseRel) != "" && baseRel != "." {
		var err error
		startRel, err = podws.NormalizeRelativePath(baseRel)
		if err != nil {
			return nil, ErrUnsafePath
		}
	}
	if globPattern != "" {
		if _, err := path.Match(globPattern, "test"); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSearchPattern, err)
		}
	}

	rootFD, err := s.openRootFD()
	if err != nil {
		return nil, mapUnixErr(err)
	}
	startFD := rootFD
	if startRel != "" {
		for _, seg := range strings.Split(startRel, "/") {
			nextFD, oErr := unix.Openat(startFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			_ = unix.Close(startFD)
			if oErr != nil {
				return nil, mapUnixErr(oErr)
			}
			startFD = nextFD
		}
	}

	var results []string
	var walk func(dirFD int, rel string) error
	walk = func(dirFD int, rel string) error {
		if err := ctx.Err(); err != nil {
			_ = unix.Close(dirFD)
			return err
		}
		if len(results) >= limit {
			_ = unix.Close(dirFD)
			return nil
		}
		dupFD, dErr := unix.Dup(dirFD)
		if dErr != nil {
			_ = unix.Close(dirFD)
			return mapUnixErr(dErr)
		}
		f := os.NewFile(uintptr(dupFD), rel)
		entries, rErr := f.ReadDir(-1)
		_ = f.Close()
		if rErr != nil {
			_ = unix.Close(dirFD)
			return rErr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		type subDir struct {
			name string
			rel  string
		}
		var subdirs []subDir
		for _, de := range entries {
			if len(results) >= limit {
				break
			}
			name := de.Name()
			if !includeHidden && strings.HasPrefix(name, ".") {
				continue
			}
			if de.Type()&os.ModeSymlink != 0 {
				continue
			}
			child := name
			if rel != "" {
				child = rel + "/" + name
			}
			matched := globPattern == ""
			if !matched {
				if ok, _ := path.Match(globPattern, name); ok {
					matched = true
				} else if ok, _ := path.Match(globPattern, child); ok {
					matched = true
				}
			}
			if matched {
				results = append(results, child)
			}
			if de.IsDir() {
				subdirs = append(subdirs, subDir{name: name, rel: child})
			}
		}
		// Open each child via parent dirFD BEFORE closing dirFD, then close dirFD.
		childFDs := make([]int, 0, len(subdirs))
		childRels := make([]string, 0, len(subdirs))
		for _, sd := range subdirs {
			cfd, oErr := unix.Openat(dirFD, sd.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if oErr != nil {
				continue
			}
			childFDs = append(childFDs, cfd)
			childRels = append(childRels, sd.rel)
		}
		_ = unix.Close(dirFD)
		for i, cfd := range childFDs {
			if err := walk(cfd, childRels[i]); err != nil {
				for j := i + 1; j < len(childFDs); j++ {
					_ = unix.Close(childFDs[j])
				}
				return err
			}
		}
		return nil
	}
	if err := walk(startFD, startRel); err != nil {
		return nil, err
	}
	return results, nil
}

// SearchHit records one regex match inside a confined workspace file.
type SearchHit struct {
	Path       string `json:"path"`
	LineNumber int    `json:"line_number"`
	Line       string `json:"line"`
}

// Search performs bounded regex search across regular files under baseRel.
func (s *Store) Search(ctx context.Context, baseRel, pattern string, includeHidden bool, limit int) ([]SearchHit, error) {
	if strings.TrimSpace(pattern) == "" || len(pattern) > 1024 {
		return nil, ErrInvalidSearchPattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSearchPattern, err)
	}
	if limit <= 0 || limit > DefaultMaxSearchHits {
		limit = DefaultMaxSearchHits
	}

	candidates, err := s.Find(ctx, baseRel, "", includeHidden, DefaultMaxFindHits)
	if err != nil {
		return nil, err
	}
	var hits []SearchHit
	for _, rel := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(hits) >= limit {
			break
		}
		f, info, oErr := s.openReadOnlyFile(rel)
		if oErr != nil {
			continue
		}
		if info.Size() > DefaultMaxSearchBytes {
			_ = f.Close()
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 32<<10), 256<<10)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			if re.MatchString(line) {
				if len(line) > 512 {
					line = line[:512]
				}
				hits = append(hits, SearchHit{Path: rel, LineNumber: lineNo, Line: line})
				if len(hits) >= limit {
					break
				}
			}
		}
		_ = f.Close()
	}
	return hits, nil
}

func createTempAt(dirFD int, prefix string) (string, int, error) {
	var randBuf [8]byte
	for i := 0; i < 16; i++ {
		_, _ = rand.Read(randBuf[:])
		name := prefix + hex.EncodeToString(randBuf[:])
		fd, err := unix.Openat(dirFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if err == nil {
			return name, fd, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", -1, mapUnixErr(err)
		}
	}
	return "", -1, errors.New("failed creating unique temp file")
}

func copyWithCtx(ctx context.Context, dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			nw, wErr := dst.Write(buf[:n])
			total += int64(nw)
			if wErr != nil {
				return total, wErr
			}
			if nw != n {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(rErr, io.EOF) {
			return total, nil
		}
		if rErr != nil {
			return total, rErr
		}
	}
}

func mapUnixErr(err error) error {
	switch {
	case errors.Is(err, unix.ENOENT):
		return ErrNotFound
	case errors.Is(err, unix.ELOOP):
		return ErrSymlink
	case errors.Is(err, unix.ENOTDIR):
		return ErrUnsafePath
	case errors.Is(err, unix.EISDIR):
		return ErrIsDirectory
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, unix.EROFS):
		return ErrPermission
	case errors.Is(err, unix.EFBIG), errors.Is(err, unix.ENOSPC):
		return ErrTooLarge
	default:
		return err
	}
}

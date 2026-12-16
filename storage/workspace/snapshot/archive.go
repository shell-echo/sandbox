package snapshot

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
)

const (
	readDirBatchSize = 256
	copyChunkBytes   = 64 << 10
)

type boundedHashWriter struct {
	dst     io.Writer
	hasher  io.Writer
	limit   int64
	written int64
}

func (w *boundedHashWriter) Write(p []byte) (int, error) {
	if w.written+int64(len(p)) > w.limit {
		return 0, fmt.Errorf("%w: archive exceeds %d bytes", ErrLimitExceeded, w.limit)
	}
	n, err := w.dst.Write(p)
	if n > 0 {
		w.written += int64(n)
		_, _ = w.hasher.Write(p[:n])
	}
	return n, err
}

// Archive packs srcDir into dst as an uncompressed tar stream while enforcing
// strict bidirectional security rules:
//   - Only regular files and directories are allowed; symlinks, hardlinks,
//     devices, FIFOs, and sockets fail closed immediately.
//   - All filesystem reads are confined inside os.OpenRoot(srcDir).
//   - Directory enumeration is batched against remaining MaxEntries to bound memory.
//   - SUID/SGID/sticky and group/world-write bits and host UID/GID are stripped.
//   - Actual bytes read and written are strictly counted against limits, honoring ctx.
func Archive(ctx context.Context, srcDir string, dst io.Writer, limits Limits) (ArchiveStats, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveStats{}, err
	}
	limits = limits.Normalized()

	srcInfo, err := os.Lstat(srcDir)
	if err != nil {
		return ArchiveStats{}, fmt.Errorf("stat workspace source: %w", err)
	}
	if srcInfo.Mode()&os.ModeSymlink != 0 || !srcInfo.IsDir() {
		return ArchiveStats{}, fmt.Errorf("%w: workspace source must be a real directory", ErrUnsafeArchive)
	}

	rootFS, err := os.OpenRoot(srcDir)
	if err != nil {
		return ArchiveStats{}, fmt.Errorf("open workspace root: %w", err)
	}
	defer rootFS.Close()

	hasher := sha256.New()
	bw := &boundedHashWriter{dst: dst, hasher: hasher, limit: limits.MaxArchiveBytes}
	tw := tar.NewWriter(bw)

	state := &archiveWalkState{
		ctx:        ctx,
		rootFS:     rootFS,
		tw:         tw,
		limits:     limits,
		seenInodes: make(map[inodeKey]struct{}),
	}
	if err := state.walkDir("", 0); err != nil {
		_ = tw.Close()
		return ArchiveStats{}, err
	}
	if err := tw.Close(); err != nil {
		return ArchiveStats{}, err
	}
	return ArchiveStats{
		ArchiveSHA256: "sha256:" + hex.EncodeToString(hasher.Sum(nil)),
		ArchiveBytes:  bw.written,
		ExpandedBytes: state.expandedBytes,
		EntryCount:    state.entryCount,
	}, nil
}

type archiveWalkState struct {
	ctx           context.Context
	rootFS        *os.Root
	tw            *tar.Writer
	limits        Limits
	seenInodes    map[inodeKey]struct{}
	expandedBytes int64
	entryCount    int
}

func (s *archiveWalkState) walkDir(relDir string, depth int) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	openPath := relDir
	if openPath == "" {
		openPath = "."
	}
	dirFile, err := s.rootFS.Open(openPath)
	if err != nil {
		return fmt.Errorf("open directory %q: %w", relDir, err)
	}
	remaining := s.limits.MaxEntries - s.entryCount
	entries, readErr := readDirBounded(s.ctx, dirFile, remaining)
	closeErr := dirFile.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}

	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	for _, entry := range entries {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return fmt.Errorf("%w: invalid directory entry name %q", ErrUnsafeArchive, name)
		}
		relPath := name
		if relDir != "" {
			relPath = relDir + "/" + name
		}
		entryDepth := depth + 1
		if entryDepth > s.limits.MaxPathDepth {
			return fmt.Errorf("%w: path depth exceeds %d", ErrLimitExceeded, s.limits.MaxPathDepth)
		}
		if len(relPath) > s.limits.MaxPathBytes {
			return fmt.Errorf("%w: path length exceeds %d bytes", ErrLimitExceeded, s.limits.MaxPathBytes)
		}

		info, err := s.rootFS.Lstat(relPath)
		if err != nil {
			return fmt.Errorf("lstat %q: %w", relPath, err)
		}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			return fmt.Errorf("%w: symlink %q is not supported in S3 snapshot mode", ErrUnsupportedEntry, relPath)
		case mode.IsDir():
			s.entryCount++
			if s.entryCount > s.limits.MaxEntries {
				return fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, s.limits.MaxEntries)
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     relPath + "/",
				Mode:     int64(sanitizePerm(mode.Perm())),
				ModTime:  info.ModTime().UTC(),
				Uid:      0,
				Gid:      0,
			}
			if err := s.tw.WriteHeader(hdr); err != nil {
				return err
			}
			if err := s.walkDir(relPath, entryDepth); err != nil {
				return err
			}
		case mode.IsRegular():
			if checkHardlink(info, s.seenInodes) {
				return fmt.Errorf("%w: hardlink %q is not supported in S3 snapshot mode", ErrUnsupportedEntry, relPath)
			}
			s.entryCount++
			if s.entryCount > s.limits.MaxEntries {
				return fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, s.limits.MaxEntries)
			}
			if info.Size() < 0 || info.Size() > s.limits.MaxFileBytes {
				return fmt.Errorf("%w: file %q exceeds max file size %d", ErrLimitExceeded, relPath, s.limits.MaxFileBytes)
			}
			if err := s.archiveRegularFile(relPath, info); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: special file %q (%s) is not supported", ErrUnsupportedEntry, relPath, mode.Type().String())
		}
	}
	return nil
}

func readDirBounded(ctx context.Context, dirFile *os.File, maxAllowed int) ([]fs.DirEntry, error) {
	var all []fs.DirEntry
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := dirFile.ReadDir(readDirBatchSize)
		if len(batch) > 0 {
			if len(all)+len(batch) > maxAllowed {
				return nil, fmt.Errorf("%w: directory entry count exceeds remaining budget", ErrLimitExceeded)
			}
			all = append(all, batch...)
		}
		if errors.Is(err, io.EOF) {
			return all, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read directory entries: %w", err)
		}
	}
}

func (s *archiveWalkState) archiveRegularFile(relPath string, lstatInfo fs.FileInfo) error {
	f, err := s.rootFS.Open(relPath)
	if err != nil {
		return fmt.Errorf("open file %q: %w", relPath, err)
	}
	defer f.Close()

	openedInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat opened file %q: %w", relPath, err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, openedInfo) {
		return fmt.Errorf("%w: file %q changed during archiving", ErrUnsafeArchive, relPath)
	}
	size := openedInfo.Size()
	if size < 0 || size > s.limits.MaxFileBytes {
		return fmt.Errorf("%w: file %q exceeds max file size %d", ErrLimitExceeded, relPath, s.limits.MaxFileBytes)
	}
	if s.expandedBytes+size > s.limits.MaxExpandedBytes {
		return fmt.Errorf("%w: expanded size exceeds %d bytes", ErrLimitExceeded, s.limits.MaxExpandedBytes)
	}

	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     relPath,
		Size:     size,
		Mode:     int64(sanitizePerm(openedInfo.Mode().Perm())),
		ModTime:  openedInfo.ModTime().UTC(),
		Uid:      0,
		Gid:      0,
	}
	if err := s.tw.WriteHeader(hdr); err != nil {
		return err
	}
	copied, err := copyWithContext(s.ctx, s.tw, io.LimitReader(f, size+1))
	if err != nil {
		return err
	}
	if copied != size {
		return fmt.Errorf("%w: file %q size changed during read", ErrUnsafeArchive, relPath)
	}
	s.expandedBytes += copied
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, copyChunkBytes)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(rerr, io.EOF) {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

// sanitizePerm clears SUID/SGID/sticky and group/world write bits (0o022) while
// preserving read-only owner/group/world read and execute bits cleanly.
func sanitizePerm(raw fs.FileMode) fs.FileMode {
	return raw & 0o755
}

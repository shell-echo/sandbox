package snapshot

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
)

var allowedPAXKeys = map[string]struct{}{
	"path":  {},
	"size":  {},
	"mtime": {},
	"atime": {},
	"ctime": {},
}

type deferredDirPerm struct {
	relPath string
	depth   int
	perm    fs.FileMode
}

// Restore extracts an already digest-verified uncompressed tar stream into
// an isolated, empty dstDir confined by os.OpenRoot(dstDir).
//
// Security invariants:
//   - Rejects absolute paths, '..', '.', backslashes, NUL bytes, empty segments.
//   - Rejects symlinks, hardlinks, devices, FIFOs, sockets, and unknown PAX keys.
//   - Rejects duplicate paths and file/directory conflicts.
//   - Strips SUID/SGID/sticky and group/world write bits (0o022); preserves
//     read-only permissions by staging with temporary owner-write modes and
//     restoring final permissions via open file descriptors (reverse-depth for dirs).
//   - Counts implicitly created parent directories against MaxEntries.
//   - Counts actual extracted bytes independently of tar header declarations and honors ctx.
func Restore(ctx context.Context, src io.Reader, dstDir string, limits Limits) (RestoreStats, error) {
	if err := ctx.Err(); err != nil {
		return RestoreStats{}, err
	}
	limits = limits.Normalized()

	dstInfo, err := os.Lstat(dstDir)
	if err != nil {
		return RestoreStats{}, fmt.Errorf("stat restore destination: %w", err)
	}
	if dstInfo.Mode()&os.ModeSymlink != 0 || !dstInfo.IsDir() {
		return RestoreStats{}, fmt.Errorf("%w: restore destination must be a real directory", ErrUnsafeArchive)
	}
	rootFS, err := os.OpenRoot(dstDir)
	if err != nil {
		return RestoreStats{}, fmt.Errorf("open restore root: %w", err)
	}
	defer rootFS.Close()

	limitedSrc := io.LimitReader(src, limits.MaxArchiveBytes+1)
	tr := tar.NewReader(limitedSrc)

	seenDirs := make(map[string]struct{})
	seenFiles := make(map[string]struct{})
	var deferredDirs []deferredDirPerm
	var stats RestoreStats

	for {
		if err := ctx.Err(); err != nil {
			return RestoreStats{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return RestoreStats{}, fmt.Errorf("%w: read tar header: %v", ErrUnsafeArchive, err)
		}

		if err := validateHeaderExtensions(hdr); err != nil {
			return RestoreStats{}, err
		}

		relPath, isExplicitDir, err := sanitizeTarPath(hdr.Name, limits)
		if err != nil {
			return RestoreStats{}, err
		}
		if relPath == "" {
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			return RestoreStats{}, fmt.Errorf("%w: empty entry path", ErrUnsafeArchive)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if _, dup := seenDirs[relPath]; dup {
				return RestoreStats{}, fmt.Errorf("%w: duplicate directory %q", ErrUnsafeArchive, relPath)
			}
			if _, conflict := seenFiles[relPath]; conflict {
				return RestoreStats{}, fmt.Errorf("%w: directory %q conflicts with file", ErrUnsafeArchive, relPath)
			}
			if err := ensureParentDirs(rootFS, relPath, seenDirs, seenFiles, &stats, limits.MaxEntries); err != nil {
				return RestoreStats{}, err
			}
			stats.EntryCount++
			if stats.EntryCount > limits.MaxEntries {
				return RestoreStats{}, fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, limits.MaxEntries)
			}
			// Create with owner rwx so child entries can be created; restore final
			// sanitized permission in reverse depth order once extraction completes.
			if err := createDirStrict(rootFS, relPath, 0o700); err != nil {
				return RestoreStats{}, err
			}
			seenDirs[relPath] = struct{}{}
			deferredDirs = append(deferredDirs, deferredDirPerm{
				relPath: relPath,
				depth:   strings.Count(relPath, "/"),
				perm:    sanitizePerm(fs.FileMode(hdr.Mode)),
			})

		case tar.TypeReg:
			if isExplicitDir {
				return RestoreStats{}, fmt.Errorf("%w: regular file %q has trailing slash", ErrUnsafeArchive, hdr.Name)
			}
			if _, dup := seenFiles[relPath]; dup {
				return RestoreStats{}, fmt.Errorf("%w: duplicate file %q", ErrUnsafeArchive, relPath)
			}
			if _, conflict := seenDirs[relPath]; conflict {
				return RestoreStats{}, fmt.Errorf("%w: file %q conflicts with directory", ErrUnsafeArchive, relPath)
			}
			if hdr.Size < 0 || hdr.Size > limits.MaxFileBytes {
				return RestoreStats{}, fmt.Errorf("%w: file %q exceeds max file size %d", ErrLimitExceeded, relPath, limits.MaxFileBytes)
			}
			if err := ensureParentDirs(rootFS, relPath, seenDirs, seenFiles, &stats, limits.MaxEntries); err != nil {
				return RestoreStats{}, err
			}
			stats.EntryCount++
			if stats.EntryCount > limits.MaxEntries {
				return RestoreStats{}, fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, limits.MaxEntries)
			}
			finalPerm := sanitizePerm(fs.FileMode(hdr.Mode))
			copied, err := extractRegularFile(ctx, rootFS, relPath, tr, hdr.Size, finalPerm, limits.MaxFileBytes, limits.MaxExpandedBytes-stats.ExpandedBytes)
			if err != nil {
				return RestoreStats{}, err
			}
			stats.ExpandedBytes += copied
			seenFiles[relPath] = struct{}{}

		default:
			return RestoreStats{}, fmt.Errorf("%w: tar entry %q has unsupported type %q", ErrUnsupportedEntry, relPath, string(hdr.Typeflag))
		}
	}

	// Restore final directory permissions deepest-first so read-only parent
	// directories (e.g., 0500/0555) do not block child permission restoration.
	slices.SortFunc(deferredDirs, func(a, b deferredDirPerm) int {
		if a.depth != b.depth {
			return b.depth - a.depth
		}
		return strings.Compare(b.relPath, a.relPath)
	})
	for _, d := range deferredDirs {
		if err := chmodInRoot(rootFS, d.relPath, d.perm); err != nil {
			return RestoreStats{}, fmt.Errorf("restore directory permissions %q: %w", d.relPath, err)
		}
	}

	return stats, nil
}

func validateHeaderExtensions(hdr *tar.Header) error {
	for k := range hdr.PAXRecords {
		if _, ok := allowedPAXKeys[k]; !ok {
			return fmt.Errorf("%w: unsupported PAX record %q", ErrUnsupportedEntry, k)
		}
	}
	return nil
}

func sanitizeTarPath(raw string, limits Limits) (string, bool, error) {
	if raw == "" || strings.ContainsAny(raw, "\x00\\") {
		return "", false, fmt.Errorf("%w: invalid tar path", ErrUnsafeArchive)
	}
	if strings.HasPrefix(raw, "/") {
		return "", false, fmt.Errorf("%w: absolute path %q forbidden", ErrUnsafeArchive, raw)
	}
	isDir := strings.HasSuffix(raw, "/")
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "." || trimmed == "" {
		if raw == "." || raw == "./" {
			return "", true, nil
		}
		return "", false, fmt.Errorf("%w: empty tar path", ErrUnsafeArchive)
	}
	trimmed = strings.TrimPrefix(trimmed, "./")
	if len(trimmed) > limits.MaxPathBytes {
		return "", false, fmt.Errorf("%w: path exceeds %d bytes", ErrLimitExceeded, limits.MaxPathBytes)
	}
	segments := strings.Split(trimmed, "/")
	if len(segments) > limits.MaxPathDepth {
		return "", false, fmt.Errorf("%w: path depth exceeds %d", ErrLimitExceeded, limits.MaxPathDepth)
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", false, fmt.Errorf("%w: unsafe path segment in %q", ErrUnsafeArchive, raw)
		}
	}
	return trimmed, isDir, nil
}

func ensureParentDirs(rootFS *os.Root, relPath string, seenDirs, seenFiles map[string]struct{}, stats *RestoreStats, maxEntries int) error {
	parts := strings.Split(relPath, "/")
	if len(parts) <= 1 {
		return nil
	}
	cur := ""
	for _, seg := range parts[:len(parts)-1] {
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if _, isFile := seenFiles[cur]; isFile {
			return fmt.Errorf("%w: parent %q conflicts with existing file", ErrUnsafeArchive, cur)
		}
		if _, exists := seenDirs[cur]; exists {
			continue
		}
		stats.EntryCount++
		if stats.EntryCount > maxEntries {
			return fmt.Errorf("%w: implicit parent directory exceeds max entries %d", ErrLimitExceeded, maxEntries)
		}
		if err := createDirStrict(rootFS, cur, 0o755); err != nil {
			return err
		}
		seenDirs[cur] = struct{}{}
	}
	return nil
}

func createDirStrict(rootFS *os.Root, rel string, perm fs.FileMode) error {
	info, err := rootFS.Lstat(rel)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%w: %q exists and is not a directory", ErrUnsafeArchive, rel)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := rootFS.Mkdir(rel, perm); err != nil {
		return err
	}
	return nil
}

func extractRegularFile(ctx context.Context, rootFS *os.Root, relPath string, tr io.Reader, declaredSize int64, finalPerm fs.FileMode, maxFileBytes, remainingExpanded int64) (int64, error) {
	if remainingExpanded < 0 || declaredSize > remainingExpanded {
		return 0, fmt.Errorf("%w: expanded bytes exceed limit", ErrLimitExceeded)
	}
	// Open with private owner-write mode first so read-only files can be populated.
	f, err := rootFS.OpenFile(relPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create restored file %q: %w", relPath, err)
	}

	limit := min(maxFileBytes, remainingExpanded)
	copied, copyErr := copyWithContext(ctx, f, io.LimitReader(tr, limit+1))
	chmodErr := f.Chmod(finalPerm)
	closeErr := f.Close()
	if copyErr != nil {
		return 0, copyErr
	}
	if chmodErr != nil {
		return 0, chmodErr
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if copied > limit {
		return 0, fmt.Errorf("%w: file %q exceeded byte bound during extraction", ErrLimitExceeded, relPath)
	}
	if copied != declaredSize {
		return 0, fmt.Errorf("%w: file %q extracted %d bytes, header declared %d", ErrUnsafeArchive, relPath, copied, declaredSize)
	}
	return copied, nil
}

func chmodInRoot(rootFS *os.Root, rel string, perm fs.FileMode) error {
	f, err := rootFS.Open(rel)
	if err != nil {
		return err
	}
	chmodErr := f.Chmod(perm)
	closeErr := f.Close()
	return errors.Join(chmodErr, closeErr)
}

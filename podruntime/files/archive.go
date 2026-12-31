package files

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

const (
	MaxArchiveExpandedBytes int64 = 64 << 20 // 64 MiB
	MaxArchiveFiles               = 2048
	MaxArchivePathBytes           = 4096
	MaxArchiveReplaceDirs         = 16
)

// ArchiveExtractOptions configures an FD-confined tar extraction into a Store.
type ArchiveExtractOptions struct {
	DestRel          string   // "" or "." targets store root; otherwise a clean relative subdirectory
	Replace          []string // single-component subdirs under DestRel atomically replaced via renameat
	ReadOnly         bool     // mark extracted regular files 0444 and directories 0555
	MaxExpandedBytes int64    // defaults to MaxArchiveExpandedBytes
	MaxFiles         int      // defaults to MaxArchiveFiles
}

// ArchiveExtractResult reports counts and replaced subtrees from ExtractArchive.
type ArchiveExtractResult struct {
	FilesExtracted int      `json:"files_extracted"`
	BytesExtracted int64    `json:"bytes_extracted"`
	Replaced       []string `json:"replaced"`
}

// ArchivePackOptions configures an FD-confined tar pack from a Store.
type ArchivePackOptions struct {
	PathRel  string // "" or "." packs store root; otherwise a clean relative file or directory
	MaxBytes int64  // defaults to MaxArchiveExpandedBytes
	MaxFiles int    // defaults to MaxArchiveFiles
}

// ArchivePackResult reports packed counts from PackArchive.
type ArchivePackResult struct {
	FilesPacked int   `json:"files_packed"`
	BytesPacked int64 `json:"bytes_packed"`
}

func isReservedStagingName(name string) bool {
	return strings.HasPrefix(name, ".sbxstage.") ||
		strings.HasPrefix(name, ".sbxold.") ||
		strings.HasPrefix(name, ".sbxtmp.") ||
		strings.HasPrefix(name, ".write-")
}

func isValidReplaceSubdir(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return false
			}
			continue
		}
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func normalizeReplaceSubdirs(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return []string{}, nil
	}
	if len(dirs) > MaxArchiveReplaceDirs {
		return nil, fmt.Errorf("%w: replace exceeds maximum %d directories", ErrUnsafePath, MaxArchiveReplaceDirs)
	}
	seen := make(map[string]struct{}, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if !isValidReplaceSubdir(d) || isReservedStagingName(d) {
			return nil, fmt.Errorf("%w: invalid replace directory name %q", ErrUnsafePath, d)
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out, nil
}

func normalizeOptionalRel(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	clean, err := podws.NormalizeRelativePath(trimmed)
	if err != nil {
		return "", ErrUnsafePath
	}
	for _, seg := range strings.Split(clean, "/") {
		if isReservedStagingName(seg) {
			return "", ErrUnsafePath
		}
	}
	return clean, nil
}

func sanitizeArchiveTarEntryPath(rawName string, isDir bool) (string, bool, error) {
	if rawName == "" || len(rawName) > MaxArchivePathBytes {
		return "", false, fmt.Errorf("%w: invalid archive entry path length", ErrInvalidArchive)
	}
	if strings.ContainsAny(rawName, "\x00\r\n") {
		return "", false, fmt.Errorf("%w: archive entry path contains control character", ErrInvalidArchive)
	}
	if strings.HasPrefix(rawName, "/") || strings.HasPrefix(rawName, "\\") {
		return "", false, fmt.Errorf("%w: absolute archive path rejected", ErrInvalidArchive)
	}
	trimmed := rawName
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		if isDir {
			return "", true, nil
		}
		return "", false, fmt.Errorf("%w: invalid regular file entry %q", ErrInvalidArchive, rawName)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." || isReservedStagingName(seg) {
			return "", false, fmt.Errorf("%w: forbidden path segment in %q", ErrInvalidArchive, rawName)
		}
	}
	cleaned := pathpkg.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false, fmt.Errorf("%w: unsafe archive entry path %q", ErrInvalidArchive, rawName)
	}
	if len(cleaned) > MaxArchivePathBytes {
		return "", false, fmt.Errorf("%w: archive entry path exceeds limit", ErrInvalidArchive)
	}
	return cleaned, false, nil
}

// openDirFD opens cleanRel ("" for root) strictly via openat(O_NOFOLLOW|O_DIRECTORY).
func (s *Store) openDirFD(cleanRel string, createMissing bool) (int, error) {
	dirFD, err := s.openRootFD()
	if err != nil {
		return -1, mapUnixErr(err)
	}
	if cleanRel == "" {
		return dirFD, nil
	}
	for _, part := range strings.Split(cleanRel, "/") {
		nextFD, oErr := unix.Openat(dirFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if errors.Is(oErr, unix.ENOENT) && createMissing {
			if mErr := unix.Mkdirat(dirFD, part, 0o755); mErr != nil && !errors.Is(mErr, unix.EEXIST) {
				_ = unix.Close(dirFD)
				return -1, mapUnixErr(mErr)
			}
			_ = unix.Fsync(dirFD)
			nextFD, oErr = unix.Openat(dirFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		}
		_ = unix.Close(dirFD)
		if oErr != nil {
			return -1, mapUnixErr(oErr)
		}
		dirFD = nextFD
	}
	return dirFD, nil
}

func randomArchiveSuffix() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func statModTimeFD(fd int) time.Time {
	dupFD, err := unix.Dup(fd)
	if err != nil {
		return time.Time{}
	}
	f := os.NewFile(uintptr(dupFD), "")
	info, sErr := f.Stat()
	_ = f.Close()
	if sErr != nil {
		return time.Time{}
	}
	return info.ModTime().UTC()
}

func readDirNamesFD(dirFD int) ([]string, error) {
	dupFD, err := unix.Dup(dirFD)
	if err != nil {
		return nil, mapUnixErr(err)
	}
	f := os.NewFile(uintptr(dupFD), "dir")
	// Rewind directory stream in case dirFD was previously read.
	_, _ = unix.Seek(dupFD, 0, io.SeekStart)
	names, rErr := f.Readdirnames(-1)
	_ = f.Close()
	if rErr != nil {
		return nil, rErr
	}
	sort.Strings(names)
	return names, nil
}

func chmodEntryFD(parentFD int, name string, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return mapUnixErr(err)
	}
	typ := st.Mode & unix.S_IFMT
	if typ == unix.S_IFLNK {
		return ErrSymlink
	}
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if typ == unix.S_IFDIR {
		flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	}
	fd, err := unix.Openat(parentFD, name, flags, 0)
	if err != nil {
		return mapUnixErr(err)
	}
	cErr := unix.Fchmod(fd, mode)
	_ = unix.Close(fd)
	if cErr != nil {
		return mapUnixErr(cErr)
	}
	return nil
}

// chmodTreeWritable recursively restores owner write/exec bits on an existing
// prior-RO directory subtree strictly via openat(O_NOFOLLOW) so atomic swap &
// cleanup can replace read-only directories cleanly.
func chmodTreeWritable(parentFD int, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return mapUnixErr(err)
	}
	typ := st.Mode & unix.S_IFMT
	if typ == unix.S_IFLNK {
		return ErrSymlink
	}
	if typ == unix.S_IFDIR {
		cfd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return mapUnixErr(err)
		}
		defer unix.Close(cfd)
		_ = unix.Fchmod(cfd, (uint32(st.Mode)&0o777)|0o700)
		names, err := readDirNamesFD(cfd)
		if err != nil {
			return err
		}
		for _, child := range names {
			if err := chmodTreeWritable(cfd, child); err != nil {
				return err
			}
		}
		return nil
	}
	if typ == unix.S_IFREG {
		_ = chmodEntryFD(parentFD, name, (uint32(st.Mode)&0o777)|0o600)
	}
	return nil
}

// chmodChildrenReadOnly marks all descendants under dirFD strictly 0444 (files)
// and 0555 (subdirs) bottom-up via openat(O_NOFOLLOW) so parent dirs stay
// traversable/writable until all children are locked down.
func chmodChildrenReadOnly(dirFD int) error {
	names, err := readDirNamesFD(dirFD)
	if err != nil {
		return err
	}
	for _, child := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, child, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return mapUnixErr(err)
		}
		typ := st.Mode & unix.S_IFMT
		if typ == unix.S_IFLNK {
			continue
		}
		if typ == unix.S_IFDIR {
			cfd, err := unix.Openat(dirFD, child, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return mapUnixErr(err)
			}
			recErr := chmodChildrenReadOnly(cfd)
			if recErr == nil {
				recErr = unix.Fchmod(cfd, 0o555)
			}
			_ = unix.Close(cfd)
			if recErr != nil {
				return mapUnixErr(recErr)
			}
		} else if typ == unix.S_IFREG {
			if err := chmodEntryFD(dirFD, child, 0o444); err != nil {
				return err
			}
		}
	}
	return nil
}

func rmtreeNofollow(parentFD int, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return mapUnixErr(err)
	}
	typ := st.Mode & unix.S_IFMT
	if typ == unix.S_IFDIR {
		cfd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return mapUnixErr(err)
		}
		_ = unix.Fchmod(cfd, 0o700)
		names, rErr := readDirNamesFD(cfd)
		if rErr != nil {
			_ = unix.Close(cfd)
			return rErr
		}
		for _, child := range names {
			if err := rmtreeNofollow(cfd, child); err != nil {
				_ = unix.Close(cfd)
				return err
			}
		}
		_ = unix.Close(cfd)
		if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
			return mapUnixErr(err)
		}
		return nil
	}
	if err := unix.Unlinkat(parentFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return mapUnixErr(err)
	}
	return nil
}

func mergeDirFD(srcFD, dstFD int, readOnly bool) error {
	names, err := readDirNamesFD(srcFD)
	if err != nil {
		return err
	}
	for _, name := range names {
		var sst unix.Stat_t
		if err := unix.Fstatat(srcFD, name, &sst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return mapUnixErr(err)
		}
		sTyp := sst.Mode & unix.S_IFMT
		if sTyp == unix.S_IFLNK {
			return ErrSymlink
		}
		if sTyp == unix.S_IFDIR {
			var dstSt unix.Stat_t
			dErr := unix.Fstatat(dstFD, name, &dstSt, unix.AT_SYMLINK_NOFOLLOW)
			if errors.Is(dErr, unix.ENOENT) {
				if readOnly {
					sfd, err := unix.Openat(srcFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
					if err != nil {
						return mapUnixErr(err)
					}
					cErr := chmodChildrenReadOnly(sfd)
					_ = unix.Close(sfd)
					if cErr != nil {
						return cErr
					}
				}
				if err := unix.Renameat(srcFD, name, dstFD, name); err != nil {
					return mapUnixErr(err)
				}
				if readOnly {
					if err := chmodEntryFD(dstFD, name, 0o555); err != nil {
						return err
					}
				}
				continue
			}
			if dErr != nil {
				return mapUnixErr(dErr)
			}
			dTyp := dstSt.Mode & unix.S_IFMT
			if dTyp == unix.S_IFLNK {
				return ErrSymlink
			}
			if dTyp != unix.S_IFDIR {
				return ErrUnsafePath
			}
			if readOnly {
				_ = chmodEntryFD(dstFD, name, (uint32(dstSt.Mode)&0o777)|0o700)
			}
			sfd, err := unix.Openat(srcFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return mapUnixErr(err)
			}
			dfd, err := unix.Openat(dstFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				_ = unix.Close(sfd)
				return mapUnixErr(err)
			}
			mErr := mergeDirFD(sfd, dfd, readOnly)
			_ = unix.Close(sfd)
			_ = unix.Close(dfd)
			if mErr != nil {
				return mErr
			}
			if readOnly {
				if err := chmodEntryFD(dstFD, name, 0o555); err != nil {
					return err
				}
			}
			continue
		}
		if sTyp == unix.S_IFREG {
			var dstSt unix.Stat_t
			if dErr := unix.Fstatat(dstFD, name, &dstSt, unix.AT_SYMLINK_NOFOLLOW); dErr == nil {
				dTyp := dstSt.Mode & unix.S_IFMT
				if dTyp == unix.S_IFLNK {
					return ErrSymlink
				}
				if dTyp == unix.S_IFDIR {
					return ErrIsDirectory
				}
			} else if !errors.Is(dErr, unix.ENOENT) {
				return mapUnixErr(dErr)
			}
			if readOnly {
				if err := chmodEntryFD(srcFD, name, 0o444); err != nil {
					return err
				}
			}
			if err := unix.Renameat(srcFD, name, dstFD, name); err != nil {
				return mapUnixErr(err)
			}
			continue
		}
		return ErrUnsafePath
	}
	return nil
}

// ExtractArchive extracts a POSIX tar stream strictly inside Store's root via
// FD-confined openat(O_NOFOLLOW) staging, optional atomic replace= renameat
// swaps (including prior-RO subtree cleanup), and optional read-only 0444/0555
// chmod. Only regular files and directories are accepted.
func (s *Store) ExtractArchive(ctx context.Context, opts ArchiveExtractOptions, tarStream io.Reader) (ArchiveExtractResult, error) {
	if tarStream == nil {
		return ArchiveExtractResult{}, fmt.Errorf("%w: archive stream is required", ErrInvalidArchive)
	}
	destRel, err := normalizeOptionalRel(opts.DestRel)
	if err != nil {
		return ArchiveExtractResult{}, err
	}
	replaceList, err := normalizeReplaceSubdirs(opts.Replace)
	if err != nil {
		return ArchiveExtractResult{}, err
	}
	maxExpanded := opts.MaxExpandedBytes
	if maxExpanded <= 0 || maxExpanded > MaxArchiveExpandedBytes {
		maxExpanded = MaxArchiveExpandedBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 || maxFiles > MaxArchiveFiles {
		maxFiles = MaxArchiveFiles
	}
	maxTotalEntries := maxFiles * 2

	unlock := s.lockPath("__archive__:" + destRel)
	defer unlock()

	destFD, err := s.openDirFD(destRel, true)
	if err != nil {
		return ArchiveExtractResult{}, err
	}
	defer unix.Close(destFD)

	stageName := ".sbxstage." + randomArchiveSuffix()
	if err := unix.Mkdirat(destFD, stageName, 0o700); err != nil {
		return ArchiveExtractResult{}, mapUnixErr(err)
	}
	defer func() {
		_ = rmtreeNofollow(destFD, stageName)
	}()

	stageFD, err := unix.Openat(destFD, stageName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ArchiveExtractResult{}, mapUnixErr(err)
	}
	defer unix.Close(stageFD)

	// Pre-create replaced categories in stageFD and verify existing destination
	// targets are not symlinks before doing any work.
	for _, cat := range replaceList {
		var st unix.Stat_t
		if err := unix.Fstatat(destFD, cat, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return ArchiveExtractResult{}, ErrSymlink
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return ArchiveExtractResult{}, mapUnixErr(err)
		}
		if err := unix.Mkdirat(stageFD, cat, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return ArchiveExtractResult{}, mapUnixErr(err)
		}
	}

	tr := tar.NewReader(tarStream)
	seen := make(map[string]bool)
	buf := make([]byte, copyBufBytes)
	var (
		filesExtracted int
		bytesExtracted int64
		totalEntries   int
	)

	for {
		if err := ctx.Err(); err != nil {
			return ArchiveExtractResult{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ArchiveExtractResult{}, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
		}

		isDir := false
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			isDir = false
		case tar.TypeDir:
			isDir = true
		default:
			return ArchiveExtractResult{}, fmt.Errorf("%w: unsupported tar entry type %d", ErrInvalidArchive, hdr.Typeflag)
		}

		cleaned, skip, pErr := sanitizeArchiveTarEntryPath(hdr.Name, isDir)
		if pErr != nil {
			return ArchiveExtractResult{}, pErr
		}
		if skip {
			continue
		}
		if _, dup := seen[cleaned]; dup {
			return ArchiveExtractResult{}, fmt.Errorf("%w: duplicate entry %q", ErrInvalidArchive, cleaned)
		}
		parent := pathpkg.Dir(cleaned)
		for parent != "." && parent != "/" {
			if prevIsDir, exists := seen[parent]; exists && !prevIsDir {
				return ArchiveExtractResult{}, fmt.Errorf("%w: path conflict with file %q", ErrInvalidArchive, parent)
			}
			parent = pathpkg.Dir(parent)
		}
		if !isDir {
			prefix := cleaned + "/"
			for existing := range seen {
				if strings.HasPrefix(existing, prefix) {
					return ArchiveExtractResult{}, fmt.Errorf("%w: file %q conflicts with child entry", ErrInvalidArchive, cleaned)
				}
			}
		}
		seen[cleaned] = isDir

		totalEntries++
		if totalEntries > maxTotalEntries {
			return ArchiveExtractResult{}, fmt.Errorf("%w: archive exceeds %d entries", ErrTooLarge, maxTotalEntries)
		}

		segs := strings.Split(cleaned, "/")
		curFD, dupErr := unix.Dup(stageFD)
		if dupErr != nil {
			return ArchiveExtractResult{}, mapUnixErr(dupErr)
		}
		walkErr := func() error {
			defer func() {
				if curFD >= 0 {
					_ = unix.Close(curFD)
				}
			}()
			for _, comp := range segs[:len(segs)-1] {
				nextFD, oErr := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
				if errors.Is(oErr, unix.ENOENT) {
					if mErr := unix.Mkdirat(curFD, comp, 0o755); mErr != nil && !errors.Is(mErr, unix.EEXIST) {
						return mapUnixErr(mErr)
					}
					nextFD, oErr = unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
				}
				if oErr != nil {
					return mapUnixErr(oErr)
				}
				_ = unix.Close(curFD)
				curFD = nextFD
			}
			leaf := segs[len(segs)-1]
			if isDir {
				dmode := uint32(hdr.Mode & 0o777)
				if dmode == 0 {
					dmode = 0o755
				}
				dmode |= 0o700
				if mErr := unix.Mkdirat(curFD, leaf, dmode); mErr != nil {
					if !errors.Is(mErr, unix.EEXIST) {
						return mapUnixErr(mErr)
					}
					var st unix.Stat_t
					if sErr := unix.Fstatat(curFD, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); sErr != nil {
						return mapUnixErr(sErr)
					}
					if st.Mode&unix.S_IFMT != unix.S_IFDIR {
						return ErrInvalidArchive
					}
				}
				return nil
			}

			filesExtracted++
			if filesExtracted > maxFiles {
				return fmt.Errorf("%w: archive exceeds %d files", ErrTooLarge, maxFiles)
			}
			if hdr.Size < 0 {
				return fmt.Errorf("%w: negative file size", ErrInvalidArchive)
			}
			if hdr.Size > maxExpanded-bytesExtracted {
				return fmt.Errorf("%w: archive expanded bytes exceed %d", ErrTooLarge, maxExpanded)
			}
			fmode := uint32(hdr.Mode & 0o777)
			if fmode == 0 {
				fmode = 0o644
			}
			ffd, oErr := unix.Openat(curFD, leaf, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, fmode)
			if oErr != nil {
				return mapUnixErr(oErr)
			}
			outFile := os.NewFile(uintptr(ffd), leaf)
			if hdr.Size > 0 {
				copied, cErr := copyWithCtx(ctx, outFile, io.LimitReader(tr, hdr.Size), buf)
				if cErr != nil {
					_ = outFile.Close()
					return cErr
				}
				if copied != hdr.Size {
					_ = outFile.Close()
					return fmt.Errorf("%w: truncated archive file body", ErrInvalidArchive)
				}
				bytesExtracted += copied
			}
			if cErr := unix.Fchmod(int(outFile.Fd()), fmode); cErr != nil {
				_ = outFile.Close()
				return mapUnixErr(cErr)
			}
			if err := outFile.Close(); err != nil {
				return err
			}
			return nil
		}()
		if walkErr != nil {
			return ArchiveExtractResult{}, walkErr
		}
	}

	if len(replaceList) > 0 {
		oldName := ".sbxold." + randomArchiveSuffix()
		if err := unix.Mkdirat(destFD, oldName, 0o700); err != nil {
			return ArchiveExtractResult{}, mapUnixErr(err)
		}
		defer func() {
			_ = rmtreeNofollow(destFD, oldName)
		}()
		oldFD, err := unix.Openat(destFD, oldName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return ArchiveExtractResult{}, mapUnixErr(err)
		}

		swapErr := func() error {
			defer unix.Close(oldFD)
			for _, cat := range replaceList {
				if opts.ReadOnly {
					cfd, err := unix.Openat(stageFD, cat, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
					if err != nil {
						return mapUnixErr(err)
					}
					cErr := chmodChildrenReadOnly(cfd)
					_ = unix.Close(cfd)
					if cErr != nil {
						return cErr
					}
				}
				var est unix.Stat_t
				if sErr := unix.Fstatat(destFD, cat, &est, unix.AT_SYMLINK_NOFOLLOW); sErr == nil {
					typ := est.Mode & unix.S_IFMT
					if typ == unix.S_IFLNK {
						return ErrSymlink
					}
					if typ == unix.S_IFDIR {
						if err := chmodTreeWritable(destFD, cat); err != nil {
							return err
						}
					}
					if err := unix.Renameat(destFD, cat, oldFD, cat); err != nil {
						return mapUnixErr(err)
					}
				} else if !errors.Is(sErr, unix.ENOENT) {
					return mapUnixErr(sErr)
				}
				if err := unix.Renameat(stageFD, cat, destFD, cat); err != nil {
					return mapUnixErr(err)
				}
				if opts.ReadOnly {
					if err := chmodEntryFD(destFD, cat, 0o555); err != nil {
						return err
					}
				}
			}
			return nil
		}()
		if swapErr != nil {
			return ArchiveExtractResult{}, swapErr
		}
		// Remove prior subtrees immediately after atomic swap succeeds.
		_ = rmtreeNofollow(destFD, oldName)

		// Merge any remaining non-replaced top-level entries from stageFD.
		if rem, rErr := readDirNamesFD(stageFD); rErr == nil && len(rem) > 0 {
			if err := mergeDirFD(stageFD, destFD, opts.ReadOnly); err != nil {
				return ArchiveExtractResult{}, err
			}
		}
	} else {
		if err := mergeDirFD(stageFD, destFD, opts.ReadOnly); err != nil {
			return ArchiveExtractResult{}, err
		}
	}

	if err := unix.Fsync(destFD); err != nil {
		return ArchiveExtractResult{
			FilesExtracted: filesExtracted,
			BytesExtracted: bytesExtracted,
			Replaced:       replaceList,
		}, fmt.Errorf("%w: %v", ErrPostMutationSync, err)
	}
	return ArchiveExtractResult{
		FilesExtracted: filesExtracted,
		BytesExtracted: bytesExtracted,
		Replaced:       replaceList,
	}, nil
}

// PackArchive writes a deterministic, FD-confined POSIX PAX tar stream for a
// regular file or directory subtree inside Store, skipping symlinks, hardlinks,
// special files, and internal staging directories.
func (s *Store) PackArchive(ctx context.Context, opts ArchivePackOptions, dst io.Writer) (ArchivePackResult, error) {
	if dst == nil {
		return ArchivePackResult{}, errors.New("pack archive destination writer is required")
	}
	pathRel, err := normalizeOptionalRel(opts.PathRel)
	if err != nil {
		return ArchivePackResult{}, err
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 || maxBytes > MaxArchiveExpandedBytes {
		maxBytes = MaxArchiveExpandedBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 || maxFiles > MaxArchiveFiles {
		maxFiles = MaxArchiveFiles
	}

	tw := tar.NewWriter(dst)
	buf := make([]byte, copyBufBytes)
	var (
		filesPacked int
		bytesPacked int64
	)

	addRegFile := func(dirFD int, name, arcName string, strictSingle bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		fd, oErr := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if oErr != nil {
			if !strictSingle && (errors.Is(oErr, unix.ENOENT) || errors.Is(oErr, unix.ELOOP)) {
				return nil
			}
			return mapUnixErr(oErr)
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()

		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return mapUnixErr(err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			if strictSingle {
				return ErrUnsafePath
			}
			return nil
		}
		if st.Nlink != 1 {
			if strictSingle {
				return ErrSymlink
			}
			return nil
		}
		info, err := f.Stat()
		if err != nil {
			return mapUnixErr(err)
		}
		size := info.Size()
		filesPacked++
		if filesPacked > maxFiles {
			return fmt.Errorf("%w: packed files exceed %d", ErrTooLarge, maxFiles)
		}
		if size > maxBytes-bytesPacked {
			return fmt.Errorf("%w: packed bytes exceed %d", ErrTooLarge, maxBytes)
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     arcName,
			Mode:     int64(info.Mode().Perm()),
			Size:     size,
			ModTime:  info.ModTime().UTC(),
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if size > 0 {
			copied, cErr := copyWithCtx(ctx, tw, io.LimitReader(f, size), buf)
			if cErr != nil {
				return cErr
			}
			if copied != size {
				return ErrConcurrentTruncate
			}
			bytesPacked += copied
		}
		return nil
	}

	var walkDir func(dirFD int, prefix string) error
	walkDir = func(dirFD int, prefix string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := readDirNamesFD(dirFD)
		if err != nil {
			return err
		}
		for _, name := range names {
			if isReservedStagingName(name) {
				continue
			}
			var st unix.Stat_t
			if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return mapUnixErr(err)
			}
			typ := st.Mode & unix.S_IFMT
			if typ == unix.S_IFLNK {
				continue
			}
			arcName := name
			if prefix != "" {
				arcName = prefix + "/" + name
			}
			switch typ {
			case unix.S_IFDIR:
				cfd, oErr := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
				if oErr != nil {
					if errors.Is(oErr, unix.ENOENT) || errors.Is(oErr, unix.ELOOP) {
						continue
					}
					return mapUnixErr(oErr)
				}
				dmode := int64(st.Mode & 0o777)
				if dmode == 0 {
					dmode = 0o755
				}
				dirHdr := &tar.Header{
					Typeflag: tar.TypeDir,
					Name:     arcName + "/",
					Mode:     dmode,
					Size:     0,
					ModTime:  statModTimeFD(cfd),
					Uid:      0,
					Gid:      0,
					Uname:    "",
					Gname:    "",
					Format:   tar.FormatPAX,
				}
				if wErr := tw.WriteHeader(dirHdr); wErr != nil {
					_ = unix.Close(cfd)
					return wErr
				}
				recErr := walkDir(cfd, arcName)
				_ = unix.Close(cfd)
				if recErr != nil {
					return recErr
				}
			case unix.S_IFREG:
				if err := addRegFile(dirFD, name, arcName, false); err != nil {
					return err
				}
			default:
				// Skip sockets, FIFOs, and device nodes.
			}
		}
		return nil
	}

	if pathRel == "" {
		rootFD, err := s.openRootFD()
		if err != nil {
			return ArchivePackResult{}, mapUnixErr(err)
		}
		wErr := walkDir(rootFD, "")
		_ = unix.Close(rootFD)
		if wErr != nil {
			return ArchivePackResult{}, wErr
		}
	} else {
		parentFD, leaf, err := s.openParentDirFD(pathRel, false)
		if err != nil {
			return ArchivePackResult{}, err
		}
		defer unix.Close(parentFD)

		var st unix.Stat_t
		if err := unix.Fstatat(parentFD, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return ArchivePackResult{}, mapUnixErr(err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return ArchivePackResult{}, ErrSymlink
		case unix.S_IFREG:
			if err := addRegFile(parentFD, leaf, leaf, true); err != nil {
				return ArchivePackResult{}, err
			}
		case unix.S_IFDIR:
			dirFD, oErr := unix.Openat(parentFD, leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if oErr != nil {
				return ArchivePackResult{}, mapUnixErr(oErr)
			}
			wErr := walkDir(dirFD, "")
			_ = unix.Close(dirFD)
			if wErr != nil {
				return ArchivePackResult{}, wErr
			}
		default:
			return ArchivePackResult{}, ErrUnsafePath
		}
	}

	if err := tw.Close(); err != nil {
		return ArchivePackResult{}, err
	}
	return ArchivePackResult{
		FilesPacked: filesPacked,
		BytesPacked: bytesPacked,
	}, nil
}

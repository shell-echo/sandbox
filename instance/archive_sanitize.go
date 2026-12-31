package instance

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"strings"
)

// ArchiveSanitizeOptions overrides default archive sanitizer limits when positive.
type ArchiveSanitizeOptions struct {
	MaxUploadBytes   int64
	MaxExpandedBytes int64
	MaxFiles         int
	MaxPathBytes     int
}

// SanitizedArchive holds a host-validated canonical POSIX tar spool file (0600)
// containing only regular files and directories with safe relative paths,
// stripped special mode bits, and zeroed ownership metadata.
type SanitizedArchive struct {
	File           *os.File
	FilesCount     int
	DirsCount      int
	BytesExtracted int64
}

// Close closes and removes the temporary canonical tar spool file.
func (a *SanitizedArchive) Close() {
	if a == nil || a.File == nil {
		return
	}
	name := a.File.Name()
	_ = a.File.Close()
	_ = os.Remove(name)
	a.File = nil
}

type strictByteLimitReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (l *strictByteLimitReader) Read(p []byte) (int, error) {
	if l.n > l.max {
		return 0, fmt.Errorf("%w: stream exceeds %d bytes", ErrFileTooLarge, l.max)
	}
	rem := l.max - l.n + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return 0, fmt.Errorf("%w: stream exceeds %d bytes", ErrFileTooLarge, l.max)
	}
	return n, err
}

func sanitizeArchiveEntryPath(rawName string, isDir bool, maxPathBytes int) (string, bool, error) {
	if rawName == "" {
		return "", false, fmt.Errorf("%w: empty archive entry path", ErrArchiveInvalid)
	}
	if len(rawName) > maxPathBytes {
		return "", false, fmt.Errorf("%w: archive entry path exceeds %d bytes", ErrArchiveInvalid, maxPathBytes)
	}
	if strings.ContainsAny(rawName, "\x00\r\n") {
		return "", false, fmt.Errorf("%w: archive entry path contains forbidden control character", ErrArchiveInvalid)
	}
	if strings.HasPrefix(rawName, "/") || strings.HasPrefix(rawName, "\\") {
		return "", false, fmt.Errorf("%w: absolute path %q is forbidden", ErrArchiveInvalid, rawName)
	}
	trimmed := rawName
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	if trimmed == "" || trimmed == "." {
		if isDir {
			return "", true, nil // skip benign root directory entry ("." or "./")
		}
		return "", false, fmt.Errorf("%w: invalid regular file entry %q", ErrArchiveInvalid, rawName)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", false, fmt.Errorf("%w: path traversal segment '..' in %q", ErrArchiveInvalid, rawName)
		}
		if strings.HasPrefix(seg, ".sbxstage.") || strings.HasPrefix(seg, ".sbxold.") || strings.HasPrefix(seg, ".sbxtmp.") {
			return "", false, fmt.Errorf("%w: reserved internal prefix in %q", ErrArchiveInvalid, rawName)
		}
	}
	cleaned := pathpkg.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false, fmt.Errorf("%w: unsafe archive entry path %q", ErrArchiveInvalid, rawName)
	}
	if len(cleaned) > maxPathBytes {
		return "", false, fmt.Errorf("%w: archive entry path exceeds %d bytes", ErrArchiveInvalid, maxPathBytes)
	}
	return cleaned, false, nil
}

// SanitizeTarArchive parses an untrusted tar (or gzip-compressed tar) stream,
// enforces strict upload/expansion/file-count/path limits, allows ONLY regular
// files and directories (rejecting symlinks, hardlinks, device nodes, FIFOs,
// global PAX headers, absolute paths, "..", duplicate entries, and path-type
// conflicts), strips setuid/setgid/sticky mode bits, zeroes Uid/Gid/Uname/Gname,
// and re-serializes a canonical POSIX tar into a private 0600 temp file.
func SanitizeTarArchive(src io.Reader, gzipped bool, opts ArchiveSanitizeOptions) (*SanitizedArchive, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: archive payload is required", ErrArchiveInvalid)
	}
	maxUpload := opts.MaxUploadBytes
	if maxUpload <= 0 {
		maxUpload = MaxArchiveUploadBytes
	}
	maxExpanded := opts.MaxExpandedBytes
	if maxExpanded <= 0 {
		maxExpanded = MaxArchiveExpandedBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = MaxArchiveFiles
	}
	maxPathBytes := opts.MaxPathBytes
	if maxPathBytes <= 0 {
		maxPathBytes = MaxArchivePathBytes
	}
	maxTotalEntries := maxFiles * 2
	// Bound total raw decompressed tar stream (file payload + tar headers/padding)
	// so gzip zero-block bombs cannot exhaust CPU/memory even with 0 files.
	maxDecompressedStream := maxExpanded + int64(maxTotalEntries+16)*2048

	uploadLimited := &strictByteLimitReader{r: src, max: maxUpload}
	var tarInput io.Reader = uploadLimited
	var gz *gzip.Reader
	if gzipped {
		var err error
		gz, err = gzip.NewReader(uploadLimited)
		if err != nil {
			if errors.Is(err, ErrFileTooLarge) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: invalid gzip header: %w", ErrArchiveInvalid, err)
		}
		defer func() { _ = gz.Close() }()
		tarInput = &strictByteLimitReader{r: gz, max: maxDecompressedStream}
	} else {
		tarInput = &strictByteLimitReader{r: uploadLimited, max: maxDecompressedStream}
	}

	tmpFile, err := CreatePrivateTempFile("sbx-tar-*")
	if err != nil {
		return nil, fmt.Errorf("create tar spool: %w", err)
	}
	cleanup := func() {
		name := tmpFile.Name()
		_ = tmpFile.Close()
		_ = os.Remove(name)
	}

	tr := tar.NewReader(tarInput)
	tw := tar.NewWriter(tmpFile)

	seen := make(map[string]bool) // path -> true if dir, false if regular file
	var (
		filesCount     int
		dirsCount      int
		totalEntries   int
		bytesExtracted int64
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanup()
			if errors.Is(err, ErrFileTooLarge) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: read tar header: %w", ErrArchiveInvalid, err)
		}

		isDir := false
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			isDir = false
		case tar.TypeDir:
			isDir = true
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader:
			cleanup()
			return nil, fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrArchiveInvalid, hdr.Typeflag, hdr.Name)
		default:
			cleanup()
			return nil, fmt.Errorf("%w: disallowed tar entry type %d for %q", ErrArchiveInvalid, hdr.Typeflag, hdr.Name)
		}

		cleaned, skip, pathErr := sanitizeArchiveEntryPath(hdr.Name, isDir, maxPathBytes)
		if pathErr != nil {
			cleanup()
			return nil, pathErr
		}
		if skip {
			continue
		}

		if _, dup := seen[cleaned]; dup {
			cleanup()
			return nil, fmt.Errorf("%w: duplicate archive entry %q", ErrArchiveInvalid, cleaned)
		}
		// Reject parent/child type conflicts (e.g., regular file "a" followed by "a/b").
		parent := pathpkg.Dir(cleaned)
		for parent != "." && parent != "/" {
			if prevIsDir, exists := seen[parent]; exists && !prevIsDir {
				cleanup()
				return nil, fmt.Errorf("%w: path conflict with regular file ancestor %q", ErrArchiveInvalid, parent)
			}
			parent = pathpkg.Dir(parent)
		}
		if !isDir {
			// Also check if a prior entry already implicitly created cleaned as a directory.
			prefix := cleaned + "/"
			for existing := range seen {
				if strings.HasPrefix(existing, prefix) {
					cleanup()
					return nil, fmt.Errorf("%w: regular file %q conflicts with existing child entry", ErrArchiveInvalid, cleaned)
				}
			}
		}
		seen[cleaned] = isDir

		totalEntries++
		if totalEntries > maxTotalEntries {
			cleanup()
			return nil, fmt.Errorf("%w: archive exceeds maximum %d entries", ErrFileTooLarge, maxTotalEntries)
		}

		sanitizedMode := hdr.Mode & 0o777
		if isDir {
			dirsCount++
			if sanitizedMode == 0 {
				sanitizedMode = 0o755
			}
			// Keep owner rwx during extraction so non-root extraction can populate
			// files inside directory entries; read_only=true applies 0555 after extract.
			sanitizedMode |= 0o700
			outHdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     cleaned + "/",
				Mode:     sanitizedMode,
				Size:     0,
				ModTime:  hdr.ModTime,
				Uid:      0,
				Gid:      0,
				Uname:    "",
				Gname:    "",
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(outHdr); err != nil {
				cleanup()
				return nil, fmt.Errorf("write sanitized tar dir header: %w", err)
			}
			continue
		}

		filesCount++
		if filesCount > maxFiles {
			cleanup()
			return nil, fmt.Errorf("%w: archive exceeds maximum %d files", ErrFileTooLarge, maxFiles)
		}
		if hdr.Size < 0 {
			cleanup()
			return nil, fmt.Errorf("%w: negative size for %q", ErrArchiveInvalid, cleaned)
		}
		if hdr.Size > maxExpanded-bytesExtracted {
			cleanup()
			return nil, fmt.Errorf("%w: archive expanded bytes exceed %d", ErrFileTooLarge, maxExpanded)
		}
		if sanitizedMode == 0 {
			sanitizedMode = int64(DefaultFileMode)
		}
		outHdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     cleaned,
			Mode:     sanitizedMode,
			Size:     hdr.Size,
			ModTime:  hdr.ModTime,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(outHdr); err != nil {
			cleanup()
			return nil, fmt.Errorf("write sanitized tar file header: %w", err)
		}
		if hdr.Size > 0 {
			copied, copyErr := io.Copy(tw, io.LimitReader(tr, hdr.Size))
			if copyErr != nil {
				cleanup()
				if errors.Is(copyErr, ErrFileTooLarge) {
					return nil, copyErr
				}
				return nil, fmt.Errorf("%w: read tar file body %q: %w", ErrArchiveInvalid, cleaned, copyErr)
			}
			if copied != hdr.Size {
				cleanup()
				return nil, fmt.Errorf("%w: truncated tar file body %q", ErrArchiveInvalid, cleaned)
			}
			bytesExtracted += copied
		}
	}

	if gz != nil {
		// Drain trailing gzip footer/checksum strictly within upload cap.
		if _, err := io.Copy(io.Discard, &strictByteLimitReader{r: gz, max: 4096}); err != nil {
			cleanup()
			if errors.Is(err, ErrFileTooLarge) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: invalid gzip trailer: %w", ErrArchiveInvalid, err)
		}
		if err := gz.Close(); err != nil {
			cleanup()
			return nil, fmt.Errorf("%w: corrupt gzip stream: %w", ErrArchiveInvalid, err)
		}
	}

	if err := tw.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("finalize sanitized tar: %w", err)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, fmt.Errorf("rewind sanitized tar: %w", err)
	}
	return &SanitizedArchive{
		File:           tmpFile,
		FilesCount:     filesCount,
		DirsCount:      dirsCount,
		BytesExtracted: bytesExtracted,
	}, nil
}

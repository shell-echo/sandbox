package instance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"strconv"
	"strings"
)

const (
	// DefaultProjectedTargetPath is the default container mount target for
	// optional bounded projected/read-only auxiliary bundles. Operators may
	// configure an alternative single-segment /mnt/<name> target via
	// ValidateProjectedMountPath (e.g. /mnt/plugins or /mnt/assets).
	DefaultProjectedTargetPath = "/mnt/projected"

	DefaultFileReadMaxBytes int64  = 50 << 20 // 50 MiB
	MaxFileTransferBytes    int64  = 64 << 20 // 64 MiB
	MaxArchiveUploadBytes   int64  = 64 << 20 // 64 MiB
	MaxArchiveExpandedBytes int64  = 64 << 20 // 64 MiB
	MaxArchiveFiles                = 2048
	MaxArchivePathBytes            = 4096
	MaxArchiveReplaceDirs          = 16
	DefaultFileMode         uint32 = 0o644
)

var (
	ErrFileTransferUnsupported = errors.New("instance file transfer is not supported by the active driver")
	ErrFilePathInvalid         = errors.New("invalid file transfer path")
	ErrArchiveInvalid          = errors.New("invalid tar archive")
	ErrFileNotFound            = errors.New("file not found")
	ErrFileIsDirectory         = errors.New("path is a directory")
	ErrFilePermissionDenied    = errors.New("file permission denied")
	ErrFileSymlinkBlocked      = errors.New("symlink traversal blocked")
	ErrFileTooLarge            = errors.New("file or archive exceeds size limit")
)

// ValidateProjectedMountPath validates an optional single-segment mount target
// under /mnt/<name> (excluding /mnt/user-data). Empty input returns
// DefaultProjectedTargetPath ("/mnt/projected").
func ValidateProjectedMountPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultProjectedTargetPath, nil
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") || !strings.HasPrefix(trimmed, "/mnt/") || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("%w: projected mount path must be a clean /mnt/<name> path", ErrFilePathInvalid)
	}
	seg := strings.TrimPrefix(trimmed, "/mnt/")
	if seg == "" || strings.Contains(seg, "/") || seg == "user-data" || len(seg) > 32 {
		return "", fmt.Errorf("%w: projected mount path %q must be a single segment under /mnt/ distinct from /mnt/user-data", ErrFilePathInvalid, trimmed)
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		isLowerNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isLowerNum {
				return "", fmt.Errorf("%w: projected mount path %q segment must start with lowercase letter or digit", ErrFilePathInvalid, trimmed)
			}
			continue
		}
		if !isLowerNum && c != '.' && c != '_' && c != '-' {
			return "", fmt.Errorf("%w: projected mount path %q segment contains invalid character", ErrFilePathInvalid, trimmed)
		}
	}
	return "/mnt/" + seg, nil
}

// EffectiveProjectedMountPath returns the normalized projected mount root or
// DefaultProjectedTargetPath when raw is empty or invalid.
func EffectiveProjectedMountPath(raw string) string {
	if p, err := ValidateProjectedMountPath(raw); err == nil {
		return p
	}
	return DefaultProjectedTargetPath
}

// IsProjectedTargetPath reports whether cleanedPath targets projectedRoot or a
// descendant of it.
func IsProjectedTargetPath(cleanedPath, projectedRoot string) bool {
	root := EffectiveProjectedMountPath(projectedRoot)
	return cleanedPath == root || strings.HasPrefix(cleanedPath, root+"/")
}

// ValidateFileTransferPath strictly confines paths to /mnt/user-data and
// DefaultProjectedTargetPath (/mnt/projected).
func ValidateFileTransferPath(rawPath string, allowRoot bool) (string, error) {
	return ValidateFileTransferPathForRoot(rawPath, DefaultProjectedTargetPath, allowRoot)
}

// ValidateFileTransferPathForRoot strictly confines paths to /mnt/user-data and
// projectedRoot (defaulting to DefaultProjectedTargetPath when empty), rejecting
// NUL, CR, LF, non-absolute paths, and raw ".." segments before path.Clean. When
// allowRoot is false, the path must target a strict descendant of an allowed root
// and must not end with '/'.
func ValidateFileTransferPathForRoot(rawPath, projectedRoot string, allowRoot bool) (string, error) {
	normProjected, err := ValidateProjectedMountPath(projectedRoot)
	if err != nil {
		return "", err
	}
	if rawPath == "" {
		return "", fmt.Errorf("%w: path is required", ErrFilePathInvalid)
	}
	if len(rawPath) > MaxArchivePathBytes {
		return "", fmt.Errorf("%w: path exceeds %d bytes", ErrFilePathInvalid, MaxArchivePathBytes)
	}
	if strings.ContainsAny(rawPath, "\x00\r\n") {
		return "", fmt.Errorf("%w: path contains forbidden control character", ErrFilePathInvalid)
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", fmt.Errorf("%w: path must be absolute", ErrFilePathInvalid)
	}
	if !allowRoot && strings.HasSuffix(rawPath, "/") {
		return "", fmt.Errorf("%w: file path must not end with '/'", ErrFilePathInvalid)
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path must not contain '..' segments", ErrFilePathInvalid)
		}
	}
	cleaned := pathpkg.Clean(rawPath)
	if allowRoot {
		if cleaned == WorkspaceTargetPath || strings.HasPrefix(cleaned, WorkspaceTargetPath+"/") ||
			cleaned == normProjected || strings.HasPrefix(cleaned, normProjected+"/") {
			return cleaned, nil
		}
		return "", fmt.Errorf("%w: path must be under %s or %s", ErrFilePathInvalid, WorkspaceTargetPath, normProjected)
	}
	if strings.HasPrefix(cleaned, WorkspaceTargetPath+"/") || strings.HasPrefix(cleaned, normProjected+"/") {
		return cleaned, nil
	}
	return "", fmt.Errorf("%w: file path must be a strict descendant of %s or %s", ErrFilePathInvalid, WorkspaceTargetPath, normProjected)
}

// IsValidReplaceSubdir reports whether name matches ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.
func IsValidReplaceSubdir(name string) bool {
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

// ValidateReplaceSubdirs validates up to MaxArchiveReplaceDirs single-component
// directory names for atomic archive subtree replacement, deduplicating while
// preserving order.
func ValidateReplaceSubdirs(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return nil, nil
	}
	if len(dirs) > MaxArchiveReplaceDirs {
		return nil, fmt.Errorf("%w: replace exceeds maximum %d directories", ErrFilePathInvalid, MaxArchiveReplaceDirs)
	}
	seen := make(map[string]struct{}, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if !IsValidReplaceSubdir(d) {
			return nil, fmt.Errorf("%w: invalid replace directory name %q", ErrFilePathInvalid, d)
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out, nil
}

// ParseReplaceCSV parses a comma-separated replace query parameter strictly.
func ParseReplaceCSV(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	return ValidateReplaceSubdirs(parts)
}

// ParseFileMode parses an optional octal file mode string in [0001, 0777].
func ParseFileMode(raw string) (uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultFileMode, nil
	}
	v, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil || v == 0 || v > 0o777 {
		return 0, fmt.Errorf("%w: mode must be an octal permission between 0001 and 0777", ErrFilePathInvalid)
	}
	return uint32(v), nil
}

// EffectiveFileMode returns mode clamped to 0777 or DefaultFileMode when zero.
func EffectiveFileMode(mode uint32) uint32 {
	if mode == 0 {
		return DefaultFileMode
	}
	return mode & 0o777
}

// ClampReadMaxBytes validates an optional max_bytes parameter (0 -> default,
// < 0 -> error, > MaxFileTransferBytes -> clamped to MaxFileTransferBytes).
func ClampReadMaxBytes(maxBytes int64) (int64, error) {
	if maxBytes < 0 {
		return 0, fmt.Errorf("%w: max_bytes must be positive", ErrFilePathInvalid)
	}
	if maxBytes == 0 {
		return DefaultFileReadMaxBytes, nil
	}
	if maxBytes > MaxFileTransferBytes {
		return MaxFileTransferBytes, nil
	}
	return maxBytes, nil
}

// ClampArchiveMaxFiles validates an optional max_files parameter (0 -> default,
// < 0 -> error, > MaxArchiveFiles -> clamped to MaxArchiveFiles).
func ClampArchiveMaxFiles(maxFiles int) (int, error) {
	if maxFiles < 0 {
		return 0, fmt.Errorf("%w: max_files must be positive", ErrFilePathInvalid)
	}
	if maxFiles == 0 {
		return MaxArchiveFiles, nil
	}
	if maxFiles > MaxArchiveFiles {
		return MaxArchiveFiles, nil
	}
	return maxFiles, nil
}

// FileReadRequest specifies a single regular-file download from a sandbox.
type FileReadRequest struct {
	Path          string
	MaxBytes      int64
	ProjectedRoot string
}

// Validate normalizes and checks Path, ProjectedRoot, and MaxBytes.
func (r FileReadRequest) Validate() (FileReadRequest, error) {
	normRoot, err := ValidateProjectedMountPath(r.ProjectedRoot)
	if err != nil {
		return FileReadRequest{}, err
	}
	cleaned, err := ValidateFileTransferPathForRoot(r.Path, normRoot, false)
	if err != nil {
		return FileReadRequest{}, err
	}
	maxBytes, err := ClampReadMaxBytes(r.MaxBytes)
	if err != nil {
		return FileReadRequest{}, err
	}
	return FileReadRequest{Path: cleaned, MaxBytes: maxBytes, ProjectedRoot: normRoot}, nil
}

// FileReadResult describes bytes transferred from a regular file.
type FileReadResult struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// FileWriteRequest specifies a single regular-file upload into a sandbox.
type FileWriteRequest struct {
	Path          string
	Append        bool
	Mode          uint32
	ProjectedRoot string
	// Size is the exact byte length of src when known (>= 0), or -1 if unknown.
	Size int64
}

// Validate normalizes and checks Path, ProjectedRoot, Mode, and Size.
func (r FileWriteRequest) Validate() (FileWriteRequest, error) {
	normRoot, err := ValidateProjectedMountPath(r.ProjectedRoot)
	if err != nil {
		return FileWriteRequest{}, err
	}
	cleaned, err := ValidateFileTransferPathForRoot(r.Path, normRoot, false)
	if err != nil {
		return FileWriteRequest{}, err
	}
	if r.Mode > 0o777 {
		return FileWriteRequest{}, fmt.Errorf("%w: mode must not include special permission bits", ErrFilePathInvalid)
	}
	if r.Size > MaxFileTransferBytes {
		return FileWriteRequest{}, fmt.Errorf("%w: file exceeds %d bytes", ErrFileTooLarge, MaxFileTransferBytes)
	}
	out := r
	out.Path = cleaned
	out.ProjectedRoot = normRoot
	out.Mode = EffectiveFileMode(r.Mode)
	return out, nil
}

// FileWriteResult describes a completed file upload.
type FileWriteResult struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	Appended  bool   `json:"appended"`
}

// FileDeleteRequest specifies a regular-file deletion inside a sandbox.
type FileDeleteRequest struct {
	Path          string
	IgnoreMissing bool
	ProjectedRoot string
}

// Validate normalizes and checks Path and ProjectedRoot.
func (r FileDeleteRequest) Validate() (FileDeleteRequest, error) {
	normRoot, err := ValidateProjectedMountPath(r.ProjectedRoot)
	if err != nil {
		return FileDeleteRequest{}, err
	}
	cleaned, err := ValidateFileTransferPathForRoot(r.Path, normRoot, false)
	if err != nil {
		return FileDeleteRequest{}, err
	}
	return FileDeleteRequest{Path: cleaned, IgnoreMissing: r.IgnoreMissing, ProjectedRoot: normRoot}, nil
}

// FileDeleteResult describes a completed regular-file deletion.
type FileDeleteResult struct {
	Path    string `json:"path"`
	Deleted bool   `json:"deleted"`
}

// ArchiveExtractRequest specifies extracting a sanitized tar/tar.gz archive
// into a directory inside a sandbox.
type ArchiveExtractRequest struct {
	Dest          string
	Replace       []string
	ReadOnly      bool
	Gzipped       bool
	PreSanitized  bool
	ProjectedRoot string
}

// Validate normalizes and checks Dest, ProjectedRoot, and Replace.
func (r ArchiveExtractRequest) Validate() (ArchiveExtractRequest, error) {
	normRoot, err := ValidateProjectedMountPath(r.ProjectedRoot)
	if err != nil {
		return ArchiveExtractRequest{}, err
	}
	cleaned, err := ValidateFileTransferPathForRoot(r.Dest, normRoot, true)
	if err != nil {
		return ArchiveExtractRequest{}, err
	}
	replace, err := ValidateReplaceSubdirs(r.Replace)
	if err != nil {
		return ArchiveExtractRequest{}, err
	}
	out := r
	out.Dest = cleaned
	out.ProjectedRoot = normRoot
	out.Replace = replace
	return out, nil
}

// ArchiveExtractResult reports archive extraction counts and replaced subdirs.
type ArchiveExtractResult struct {
	Dest           string   `json:"dest"`
	FilesExtracted int      `json:"files_extracted"`
	BytesExtracted int64    `json:"bytes_extracted"`
	Replaced       []string `json:"replaced"`
}

// ArchivePackRequest specifies packing a directory or regular file into a tar stream.
type ArchivePackRequest struct {
	Path          string
	MaxBytes      int64
	MaxFiles      int
	ProjectedRoot string
}

// Validate normalizes and checks Path, ProjectedRoot, MaxBytes, and MaxFiles.
func (r ArchivePackRequest) Validate() (ArchivePackRequest, error) {
	normRoot, err := ValidateProjectedMountPath(r.ProjectedRoot)
	if err != nil {
		return ArchivePackRequest{}, err
	}
	cleaned, err := ValidateFileTransferPathForRoot(r.Path, normRoot, true)
	if err != nil {
		return ArchivePackRequest{}, err
	}
	maxBytes, err := ClampReadMaxBytes(r.MaxBytes)
	if err != nil {
		return ArchivePackRequest{}, err
	}
	maxFiles, err := ClampArchiveMaxFiles(r.MaxFiles)
	if err != nil {
		return ArchivePackRequest{}, err
	}
	return ArchivePackRequest{Path: cleaned, MaxBytes: maxBytes, MaxFiles: maxFiles, ProjectedRoot: normRoot}, nil
}

// ArchivePackResult reports packed tar archive counts.
type ArchivePackResult struct {
	Path        string `json:"path"`
	FilesPacked int    `json:"files_packed"`
	BytesPacked int64  `json:"bytes_packed"`
}

// FileTransferDriver is a focused optional capability interface implemented by
// runtime drivers that support native binary file and tar-archive transfer
// inside a running instance's live mount namespace.
type FileTransferDriver interface {
	ReadFile(ctx context.Context, id string, req FileReadRequest, dst io.Writer) (FileReadResult, error)
	WriteFile(ctx context.Context, id string, req FileWriteRequest, src io.Reader) (FileWriteResult, error)
	DeleteFile(ctx context.Context, id string, req FileDeleteRequest) (FileDeleteResult, error)
	ExtractArchive(ctx context.Context, id string, req ArchiveExtractRequest, tarStream io.Reader) (ArchiveExtractResult, error)
	PackArchive(ctx context.Context, id string, req ArchivePackRequest, dst io.Writer) (ArchivePackResult, error)
}

// FileTransferService is a focused optional capability interface exposed by
// Service for native binary file and tar-archive transfer.
type FileTransferService interface {
	ReadFile(ctx context.Context, id string, req FileReadRequest, dst io.Writer) (FileReadResult, error)
	WriteFile(ctx context.Context, id string, req FileWriteRequest, src io.Reader) (FileWriteResult, error)
	DeleteFile(ctx context.Context, id string, req FileDeleteRequest) (FileDeleteResult, error)
	ExtractArchive(ctx context.Context, id string, req ArchiveExtractRequest, tarStream io.Reader) (ArchiveExtractResult, error)
	PackArchive(ctx context.Context, id string, req ArchivePackRequest, dst io.Writer) (ArchivePackResult, error)
}

// SpooledPayload holds a private 0600 temporary file containing bounded bytes
// read from an untrusted stream before mutating any container.
type SpooledPayload struct {
	File   *os.File
	Size   int64
	SHA256 string
}

// Close closes and removes the temporary spool file.
func (p *SpooledPayload) Close() {
	if p == nil || p.File == nil {
		return
	}
	name := p.File.Name()
	_ = p.File.Close()
	_ = os.Remove(name)
	p.File = nil
}

// CreatePrivateTempFile creates a mode-0600 temporary file for host-side spooling.
func CreatePrivateTempFile(pattern string) (*os.File, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return f, nil
}

// SpoolBoundedPayload reads src up to maxBytes into a private 0600 temp file,
// computing exact byte size and SHA-256 digest. If src exceeds maxBytes, it
// returns ErrFileTooLarge and removes the temp file immediately.
func SpoolBoundedPayload(src io.Reader, maxBytes int64) (*SpooledPayload, error) {
	if maxBytes <= 0 {
		maxBytes = MaxFileTransferBytes
	}
	f, err := CreatePrivateTempFile("sbx-file-*")
	if err != nil {
		return nil, fmt.Errorf("create file spool: %w", err)
	}
	cleanup := func() {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
	}
	hasher := sha256.New()
	var n int64
	if src != nil {
		limited := io.LimitReader(src, maxBytes+1)
		n, err = io.Copy(io.MultiWriter(f, hasher), limited)
		if err != nil {
			cleanup()
			return nil, err
		}
		if n > maxBytes {
			cleanup()
			return nil, fmt.Errorf("%w: payload exceeds %d bytes", ErrFileTooLarge, maxBytes)
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, fmt.Errorf("rewind file spool: %w", err)
	}
	return &SpooledPayload{
		File:   f,
		Size:   n,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

func (s *service) ensureRunningFileTransfer(ctx context.Context, id string) (FileTransferDriver, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	ftDriver, ok := s.driver.(FileTransferDriver)
	if !ok {
		return nil, ErrFileTransferUnsupported
	}
	inst, err := s.Inspect(ctx, id)
	if err != nil {
		return nil, err
	}
	if inst.State != StateRunning {
		return nil, fmt.Errorf("%w: instance %q must be running for file transfer (current state %q)", ErrInvalidTransition, id, inst.State)
	}
	return ftDriver, nil
}

func (s *service) ReadFile(ctx context.Context, id string, req FileReadRequest, dst io.Writer) (FileReadResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = s.projectedMountPath
	}
	normReq, err := req.Validate()
	if err != nil {
		s.recordFileError(id, err)
		return FileReadResult{}, err
	}
	ftDriver, err := s.ensureRunningFileTransfer(ctx, id)
	if err != nil {
		return FileReadResult{}, err
	}
	s.recordFileOp(id, func(c *FileTransferCounters) {
		c.ReadOps.Add(1)
	})
	res, err := ftDriver.ReadFile(ctx, id, normReq, dst)
	if err != nil {
		s.recordFileError(id, err)
		return FileReadResult{}, err
	}
	if res.SizeBytes > 0 {
		s.recordFileOp(id, func(c *FileTransferCounters) {
			c.BytesTx.Add(res.SizeBytes)
		})
	}
	return res, nil
}

func (s *service) WriteFile(ctx context.Context, id string, req FileWriteRequest, src io.Reader) (FileWriteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = s.projectedMountPath
	}
	normReq, err := req.Validate()
	if err != nil {
		s.recordFileError(id, err)
		return FileWriteResult{}, err
	}
	ftDriver, err := s.ensureRunningFileTransfer(ctx, id)
	if err != nil {
		return FileWriteResult{}, err
	}
	projected := IsProjectedTargetPath(normReq.Path, normReq.ProjectedRoot)
	s.recordFileOp(id, func(c *FileTransferCounters) {
		c.WriteOps.Add(1)
		if projected {
			c.ProjectedSyncOps.Add(1)
		}
	})
	// Spool untrusted payload completely BEFORE touching the container so
	// truncated or oversized streams never cause partial writes.
	spooled, err := SpoolBoundedPayload(src, MaxFileTransferBytes)
	if err != nil {
		s.recordFileError(id, err)
		if projected {
			s.recordProjectedError(id)
		}
		return FileWriteResult{}, err
	}
	defer spooled.Close()
	normReq.Size = spooled.Size
	res, err := ftDriver.WriteFile(ctx, id, normReq, spooled.File)
	if err != nil {
		s.recordFileError(id, err)
		if projected {
			s.recordProjectedError(id)
		}
		return FileWriteResult{}, err
	}
	if res.Path == "" {
		res.Path = normReq.Path
	}
	if res.SHA256 == "" {
		res.SHA256 = spooled.SHA256
	}
	res.SizeBytes = spooled.Size
	res.Appended = normReq.Append
	if res.SizeBytes > 0 {
		s.recordFileOp(id, func(c *FileTransferCounters) {
			c.BytesRx.Add(res.SizeBytes)
		})
	}
	return res, nil
}

func (s *service) DeleteFile(ctx context.Context, id string, req FileDeleteRequest) (FileDeleteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = s.projectedMountPath
	}
	normReq, err := req.Validate()
	if err != nil {
		s.recordFileError(id, err)
		return FileDeleteResult{}, err
	}
	ftDriver, err := s.ensureRunningFileTransfer(ctx, id)
	if err != nil {
		return FileDeleteResult{}, err
	}
	projected := IsProjectedTargetPath(normReq.Path, normReq.ProjectedRoot)
	s.recordFileOp(id, func(c *FileTransferCounters) {
		c.DeleteOps.Add(1)
		if projected {
			c.ProjectedSyncOps.Add(1)
		}
	})
	res, err := ftDriver.DeleteFile(ctx, id, normReq)
	if err != nil {
		s.recordFileError(id, err)
		if projected {
			s.recordProjectedError(id)
		}
		return FileDeleteResult{}, err
	}
	return res, nil
}

func (s *service) ExtractArchive(ctx context.Context, id string, req ArchiveExtractRequest, tarStream io.Reader) (ArchiveExtractResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = s.projectedMountPath
	}
	normReq, err := req.Validate()
	if err != nil {
		s.recordFileError(id, err)
		return ArchiveExtractResult{}, err
	}
	ftDriver, err := s.ensureRunningFileTransfer(ctx, id)
	if err != nil {
		return ArchiveExtractResult{}, err
	}
	projected := IsProjectedTargetPath(normReq.Dest, normReq.ProjectedRoot)
	s.recordFileOp(id, func(c *FileTransferCounters) {
		c.ArchiveExtractOps.Add(1)
		if projected {
			c.ProjectedSyncOps.Add(1)
		}
	})
	// Always sanitize and spool untrusted archives on the host BEFORE touching
	// the container so invalid/oversized streams never wipe replace= subtrees.
	sanitized, err := SanitizeTarArchive(tarStream, normReq.Gzipped, ArchiveSanitizeOptions{})
	if err != nil {
		s.recordFileError(id, err)
		if projected {
			s.recordProjectedError(id)
		}
		return ArchiveExtractResult{}, err
	}
	defer sanitized.Close()

	driverReq := normReq
	driverReq.Gzipped = false
	driverReq.PreSanitized = true
	res, err := ftDriver.ExtractArchive(ctx, id, driverReq, sanitized.File)
	if err != nil {
		s.recordFileError(id, err)
		if projected {
			s.recordProjectedError(id)
		}
		return ArchiveExtractResult{}, err
	}
	res.Dest = normReq.Dest
	res.FilesExtracted = sanitized.FilesCount
	res.BytesExtracted = sanitized.BytesExtracted
	if res.BytesExtracted > 0 {
		s.recordFileOp(id, func(c *FileTransferCounters) {
			c.BytesRx.Add(res.BytesExtracted)
		})
	}
	if res.Replaced == nil {
		if len(normReq.Replace) > 0 {
			res.Replaced = append([]string(nil), normReq.Replace...)
		} else {
			res.Replaced = []string{}
		}
	}
	return res, nil
}

func (s *service) PackArchive(ctx context.Context, id string, req ArchivePackRequest, dst io.Writer) (ArchivePackResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = s.projectedMountPath
	}
	normReq, err := req.Validate()
	if err != nil {
		s.recordFileError(id, err)
		return ArchivePackResult{}, err
	}
	ftDriver, err := s.ensureRunningFileTransfer(ctx, id)
	if err != nil {
		return ArchivePackResult{}, err
	}
	s.recordFileOp(id, func(c *FileTransferCounters) {
		c.ArchivePackOps.Add(1)
	})
	res, err := ftDriver.PackArchive(ctx, id, normReq, dst)
	if err != nil {
		s.recordFileError(id, err)
		return ArchivePackResult{}, err
	}
	if res.BytesPacked > 0 {
		s.recordFileOp(id, func(c *FileTransferCounters) {
			c.BytesTx.Add(res.BytesPacked)
		})
	}
	return res, nil
}

var _ FileTransferService = (*service)(nil)

package k8sruntime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"weak"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
)

var (
	runtimeCountersMu sync.Mutex
	runtimeCounters   = make(map[weak.Pointer[Runtime]]*instance.FileTransferCounters)
)

// SetFileCounters attaches an atomic FileTransferCounters observer to r so
// callers (such as Fleet/composable observability) can inspect live K8s file,
// archive, projected mount sync, and security-block counters.
func (r *Runtime) SetFileCounters(counters *instance.FileTransferCounters) {
	if r == nil {
		return
	}
	wp := weak.Make(r)
	runtimeCountersMu.Lock()
	defer runtimeCountersMu.Unlock()
	if counters == nil {
		delete(runtimeCounters, wp)
		return
	}
	if _, exists := runtimeCounters[wp]; !exists {
		runtime.AddCleanup(r, func(key weak.Pointer[Runtime]) {
			runtimeCountersMu.Lock()
			delete(runtimeCounters, key)
			runtimeCountersMu.Unlock()
		}, wp)
	}
	runtimeCounters[wp] = counters
}

// FileCounters returns the atomic FileTransferCounters bound to r, lazily
// initializing one if SetFileCounters was not called.
func (r *Runtime) FileCounters() *instance.FileTransferCounters {
	if r == nil {
		return nil
	}
	wp := weak.Make(r)
	runtimeCountersMu.Lock()
	defer runtimeCountersMu.Unlock()
	if existing, ok := runtimeCounters[wp]; ok && existing != nil {
		return existing
	}
	ctr := &instance.FileTransferCounters{}
	runtime.AddCleanup(r, func(key weak.Pointer[Runtime]) {
		runtimeCountersMu.Lock()
		delete(runtimeCounters, key)
		runtimeCountersMu.Unlock()
	}, wp)
	runtimeCounters[wp] = ctr
	return ctr
}

func mapSlotPathToPodRoot(cleanedPath, projectedRoot string, allowRoot bool) (root, relPath string, isProjected bool, err error) {
	normProjected, err := instance.ValidateProjectedMountPath(projectedRoot)
	if err != nil {
		return "", "", false, err
	}
	cleaned, err := instance.ValidateFileTransferPathForRoot(cleanedPath, normProjected, allowRoot)
	if err != nil {
		return "", "", false, err
	}
	switch {
	case cleaned == instance.WorkspaceTargetPath:
		return podclient.FileRootWorkspace, "", false, nil
	case strings.HasPrefix(cleaned, instance.WorkspaceTargetPath+"/"):
		return podclient.FileRootWorkspace, strings.TrimPrefix(cleaned, instance.WorkspaceTargetPath+"/"), false, nil
	case cleaned == normProjected:
		return podclient.FileRootProjected, "", true, nil
	case strings.HasPrefix(cleaned, normProjected+"/"):
		return podclient.FileRootProjected, strings.TrimPrefix(cleaned, normProjected+"/"), true, nil
	default:
		return "", "", false, fmt.Errorf("%w: unsupported file transfer root", instance.ErrFilePathInvalid)
	}
}

func mapPodFileTransferError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *podclient.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.Code {
	case "not_found":
		return instance.ErrFileNotFound
	case "is_directory":
		return instance.ErrFileIsDirectory
	case "symlink_blocked":
		return instance.ErrFileSymlinkBlocked
	case "unsafe_path", "invalid_mode", "invalid_root", "invalid_request":
		return instance.ErrFilePathInvalid
	case "permission_denied", "writes_disabled", "projected_disabled":
		return instance.ErrFilePermissionDenied
	case "file_too_large", "chunk_too_large", "bounds_exceeded":
		return instance.ErrFileTooLarge
	case "invalid_archive":
		return instance.ErrArchiveInvalid
	default:
		return err
	}
}

// ReadSlotFile implements composable.SlotFileTransferDriver, mapping
// /mnt/user-data/... -> root=workspace and the configured projected mount
// (default /mnt/projected/...) -> root=projected and streaming verified signed
// Range chunks into dst.
func (r *Runtime) ReadSlotFile(ctx context.Context, slotID, _ string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	counters := r.FileCounters()
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = r.effectiveProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	root, relPath, _, err := mapSlotPathToPodRoot(normReq.Path, normReq.ProjectedRoot, false)
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	cli, _, err := r.resolveClientForSlot(ctx, slotID, true)
	if err != nil {
		return instance.FileReadResult{}, err
	}
	if counters != nil {
		counters.ReadOps.Add(1)
	}
	n, shaHex, err := cli.DownloadFileFromRoot(ctx, root, relPath, normReq.MaxBytes, dst)
	if err != nil {
		mapped := mapPodFileTransferError(err)
		counters.RecordFileError(mapped)
		return instance.FileReadResult{}, mapped
	}
	if counters != nil && n > 0 {
		counters.BytesTx.Add(n)
	}
	return instance.FileReadResult{
		Path:      normReq.Path,
		SizeBytes: n,
		SHA256:    shaHex,
	}, nil
}

// WriteSlotFile implements composable.SlotFileTransferDriver, spooling unknown
// streams on the host and using single-shot (<= 4 MiB) or chunked signed
// staging (> 4 MiB) up to 64 MiB.
func (r *Runtime) WriteSlotFile(ctx context.Context, slotID, _ string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	counters := r.FileCounters()
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = r.effectiveProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	root, relPath, isProjected, err := mapSlotPathToPodRoot(normReq.Path, normReq.ProjectedRoot, false)
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	recordErr := func(opErr error) {
		counters.RecordFileError(opErr)
		if isProjected && counters != nil {
			counters.ProjectedSyncErrors.Add(1)
		}
	}
	if counters != nil {
		counters.WriteOps.Add(1)
		if isProjected {
			counters.ProjectedSyncOps.Add(1)
		}
	}

	cli, _, err := r.resolveClientForSlot(ctx, slotID, false)
	if err != nil {
		recordErr(err)
		return instance.FileWriteResult{}, err
	}

	input := src
	sizeBytes := normReq.Size
	if sizeBytes < 0 || src == nil {
		spooled, spoolErr := instance.SpoolBoundedPayload(src, instance.MaxFileTransferBytes)
		if spoolErr != nil {
			recordErr(spoolErr)
			return instance.FileWriteResult{}, spoolErr
		}
		defer spooled.Close()
		input = spooled.File
		sizeBytes = spooled.Size
	}

	written, shaHex, err := cli.WriteFileFromReader(ctx, root, relPath, normReq.Mode, normReq.Append, sizeBytes, input)
	if err != nil {
		mapped := mapPodFileTransferError(err)
		recordErr(mapped)
		return instance.FileWriteResult{}, mapped
	}
	if counters != nil && written > 0 {
		counters.BytesRx.Add(written)
	}
	return instance.FileWriteResult{
		Path:      normReq.Path,
		SizeBytes: written,
		SHA256:    shaHex,
		Appended:  normReq.Append,
	}, nil
}

// DeleteSlotFile implements composable.SlotFileTransferDriver with strict
// regular-only (EISDIR) and ignore-missing parity.
func (r *Runtime) DeleteSlotFile(ctx context.Context, slotID, _ string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	counters := r.FileCounters()
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = r.effectiveProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	root, relPath, isProjected, err := mapSlotPathToPodRoot(normReq.Path, normReq.ProjectedRoot, false)
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	recordErr := func(opErr error) {
		counters.RecordFileError(opErr)
		if isProjected && counters != nil {
			counters.ProjectedSyncErrors.Add(1)
		}
	}
	if counters != nil {
		counters.DeleteOps.Add(1)
		if isProjected {
			counters.ProjectedSyncOps.Add(1)
		}
	}

	cli, _, err := r.resolveClientForSlot(ctx, slotID, false)
	if err != nil {
		recordErr(err)
		return instance.FileDeleteResult{}, err
	}
	deleted, err := cli.DeleteFileWithOptions(ctx, root, relPath, true, normReq.IgnoreMissing)
	if err != nil {
		mapped := mapPodFileTransferError(err)
		recordErr(mapped)
		return instance.FileDeleteResult{}, mapped
	}
	return instance.FileDeleteResult{
		Path:    normReq.Path,
		Deleted: deleted,
	}, nil
}

// ExtractSlotArchive implements composable.SlotFileTransferDriver, validating
// and sanitizing untrusted tar/tar.gz streams on the host via
// instance.SanitizeTarArchive before uploading over signed single-shot or
// chunked staging RPCs.
func (r *Runtime) ExtractSlotArchive(ctx context.Context, slotID, _ string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	counters := r.FileCounters()
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = r.effectiveProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	root, destRel, isProjected, err := mapSlotPathToPodRoot(normReq.Dest, normReq.ProjectedRoot, true)
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	recordErr := func(opErr error) {
		counters.RecordFileError(opErr)
		if isProjected && counters != nil {
			counters.ProjectedSyncErrors.Add(1)
		}
	}
	if counters != nil {
		counters.ArchiveExtractOps.Add(1)
		if isProjected {
			counters.ProjectedSyncOps.Add(1)
		}
	}

	var (
		uploadReader   io.Reader = tarStream
		uploadSize     int64     = -1
		filesExtracted int
		bytesExtracted int64
	)
	if !normReq.PreSanitized || normReq.Gzipped {
		sanitized, sanErr := instance.SanitizeTarArchive(tarStream, normReq.Gzipped, instance.ArchiveSanitizeOptions{})
		if sanErr != nil {
			recordErr(sanErr)
			return instance.ArchiveExtractResult{}, sanErr
		}
		defer sanitized.Close()
		uploadReader = sanitized.File
		filesExtracted = sanitized.FilesCount
		bytesExtracted = sanitized.BytesExtracted
		if st, sErr := sanitized.File.Stat(); sErr == nil {
			uploadSize = st.Size()
		}
	} else if f, ok := tarStream.(*os.File); ok {
		if st, sErr := f.Stat(); sErr == nil {
			uploadSize = st.Size()
		}
	}

	cli, _, err := r.resolveClientForSlot(ctx, slotID, false)
	if err != nil {
		recordErr(err)
		return instance.ArchiveExtractResult{}, err
	}
	podRes, err := cli.ExtractArchive(ctx, root, destRel, normReq.Replace, normReq.ReadOnly, uploadSize, uploadReader)
	if err != nil {
		mapped := mapPodFileTransferError(err)
		recordErr(mapped)
		return instance.ArchiveExtractResult{}, mapped
	}
	if filesExtracted == 0 && bytesExtracted == 0 {
		filesExtracted = podRes.FilesExtracted
		bytesExtracted = podRes.BytesExtracted
	}
	if counters != nil && bytesExtracted > 0 {
		counters.BytesRx.Add(bytesExtracted)
	}
	replaced := podRes.Replaced
	if replaced == nil {
		replaced = make([]string, 0, len(normReq.Replace))
		replaced = append(replaced, normReq.Replace...)
	}
	return instance.ArchiveExtractResult{
		Dest:           normReq.Dest,
		FilesExtracted: filesExtracted,
		BytesExtracted: bytesExtracted,
		Replaced:       replaced,
	}, nil
}

// PackSlotArchive implements composable.SlotFileTransferDriver, downloading the
// packed tar from the Pod (single-shot or staged chunks) and host-sanitizing it
// via instance.SanitizeTarArchive before writing to dst.
func (r *Runtime) PackSlotArchive(ctx context.Context, slotID, _ string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	counters := r.FileCounters()
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = r.effectiveProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	root, pathRel, _, err := mapSlotPathToPodRoot(normReq.Path, normReq.ProjectedRoot, true)
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	cli, _, err := r.resolveClientForSlot(ctx, slotID, true)
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	if counters != nil {
		counters.ArchivePackOps.Add(1)
	}

	rawSpool, err := instance.CreatePrivateTempFile("sbx-k8s-pack-*")
	if err != nil {
		return instance.ArchivePackResult{}, fmt.Errorf("create k8s pack spool: %w", err)
	}
	defer func() {
		name := rawSpool.Name()
		_ = rawSpool.Close()
		_ = os.Remove(name)
	}()

	if _, err := cli.PackArchive(ctx, root, pathRel, normReq.MaxBytes, normReq.MaxFiles, rawSpool); err != nil {
		mapped := mapPodFileTransferError(err)
		counters.RecordFileError(mapped)
		return instance.ArchivePackResult{}, mapped
	}
	if _, err := rawSpool.Seek(0, io.SeekStart); err != nil {
		return instance.ArchivePackResult{}, fmt.Errorf("rewind packed archive: %w", err)
	}
	maxRawTar := normReq.MaxBytes + int64(normReq.MaxFiles+16)*2048
	sanitized, err := instance.SanitizeTarArchive(rawSpool, false, instance.ArchiveSanitizeOptions{
		MaxUploadBytes:   maxRawTar,
		MaxExpandedBytes: normReq.MaxBytes,
		MaxFiles:         normReq.MaxFiles,
		MaxPathBytes:     instance.MaxArchivePathBytes,
	})
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	defer sanitized.Close()
	if dst != nil {
		if _, err := io.Copy(dst, sanitized.File); err != nil {
			return instance.ArchivePackResult{}, err
		}
	}
	if counters != nil && sanitized.BytesExtracted > 0 {
		counters.BytesTx.Add(sanitized.BytesExtracted)
	}
	return instance.ArchivePackResult{
		Path:        normReq.Path,
		FilesPacked: sanitized.FilesCount,
		BytesPacked: sanitized.BytesExtracted,
	}, nil
}

var _ composable.SlotFileTransferDriver = (*Runtime)(nil)

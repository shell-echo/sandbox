package posixio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/instance"
)

const fileTransferStderrCap = 16 << 10

// BinaryIORunner executes a non-TTY, binary-safe command inside a target
// runtime container/VM with directly attached stdin/stdout/stderr streams.
type BinaryIORunner interface {
	ExecBinaryIO(
		ctx context.Context,
		targetID, user string,
		argv, env []string,
		stdin io.Reader,
		stdout, stderr io.Writer,
	) (exitCode int, err error)
}

type strictFileWriter struct {
	dst    io.Writer
	hasher io.Writer
	max    int64
	n      int64
}

func (w *strictFileWriter) Write(p []byte) (int, error) {
	if w.n+int64(len(p)) > w.max {
		return 0, fmt.Errorf("%w: file exceeds %d bytes", instance.ErrFileTooLarge, w.max)
	}
	if w.dst != nil {
		written, err := w.dst.Write(p)
		if err != nil {
			return written, err
		}
		if written != len(p) {
			return written, io.ErrShortWrite
		}
	}
	if w.hasher != nil {
		_, _ = w.hasher.Write(p)
	}
	w.n += int64(len(p))
	return len(p), nil
}

func isProjectedPath(cleanedPath, projectedRoot string) bool {
	return instance.IsProjectedTargetPath(cleanedPath, projectedRoot)
}

// ReadFile streams a single regular file out of targetID via runner, enforcing
// path confinement, symlink rejection, and byte bounds. counters is optional
// and nil-safe.
func ReadFile(
	ctx context.Context,
	runner BinaryIORunner,
	targetID, user string,
	req instance.FileReadRequest,
	dst io.Writer,
	counters *instance.FileTransferCounters,
) (instance.FileReadResult, error) {
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	if runner == nil {
		return instance.FileReadResult{}, instance.ErrFileTransferUnsupported
	}
	if counters != nil {
		counters.ReadOps.Add(1)
	}

	hasher := sha256.New()
	writer := &strictFileWriter{
		dst:    dst,
		hasher: hasher,
		max:    normReq.MaxBytes,
	}
	stderr := NewBoundedBuffer(fileTransferStderrCap)
	argv := []string{
		"/bin/sh", "-c", FileTransferDispatch, "--",
		PyReadFileScript, ShReadFileScript,
		normReq.Path, strconv.FormatInt(normReq.MaxBytes, 10),
	}
	exitCode, err := runner.ExecBinaryIO(ctx, targetID, user, argv, nil, nil, writer, stderr)
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	if exitCode != 0 {
		mapped := MapHelperError(exitCode, stderr.String())
		counters.RecordFileError(mapped)
		return instance.FileReadResult{}, mapped
	}
	if counters != nil && writer.n > 0 {
		counters.BytesTx.Add(writer.n)
	}
	return instance.FileReadResult{
		Path:      normReq.Path,
		SizeBytes: writer.n,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// WriteFile streams a single regular file into targetID via runner using atomic
// temp-file replacement (or O_APPEND when req.Append is true). counters is
// optional and nil-safe.
func WriteFile(
	ctx context.Context,
	runner BinaryIORunner,
	targetID, user string,
	req instance.FileWriteRequest,
	src io.Reader,
	counters *instance.FileTransferCounters,
) (instance.FileWriteResult, error) {
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	if runner == nil {
		return instance.FileWriteResult{}, instance.ErrFileTransferUnsupported
	}
	projected := isProjectedPath(normReq.Path, normReq.ProjectedRoot)
	if counters != nil {
		counters.WriteOps.Add(1)
		if projected {
			counters.ProjectedSyncOps.Add(1)
		}
	}
	recordErr := func(opErr error) {
		counters.RecordFileError(opErr)
		if projected && counters != nil {
			counters.ProjectedSyncErrors.Add(1)
		}
	}

	var (
		input       io.Reader = src
		sizeBytes             = normReq.Size
		shaHex      string
		spooledFile *instance.SpooledPayload
	)
	if sizeBytes < 0 || src == nil {
		spooled, spoolErr := instance.SpoolBoundedPayload(src, instance.MaxFileTransferBytes)
		if spoolErr != nil {
			recordErr(spoolErr)
			return instance.FileWriteResult{}, spoolErr
		}
		defer spooled.Close()
		spooledFile = spooled
		input = spooled.File
		sizeBytes = spooled.Size
		shaHex = spooled.SHA256
	}
	hasher := sha256.New()
	var counted int64
	if spooledFile == nil {
		input = io.TeeReader(io.LimitReader(input, sizeBytes), hasher)
	}

	appendFlag := "0"
	if normReq.Append {
		appendFlag = "1"
	}
	modeOctal := fmt.Sprintf("%04o", instance.EffectiveFileMode(normReq.Mode))
	stderr := NewBoundedBuffer(fileTransferStderrCap)
	argv := []string{
		"/bin/sh", "-c", FileTransferDispatch, "--",
		PyWriteFileScript, ShWriteFileScript,
		normReq.Path, appendFlag, modeOctal, strconv.FormatInt(sizeBytes, 10),
	}
	exitCode, err := runner.ExecBinaryIO(ctx, targetID, user, argv, nil, input, io.Discard, stderr)
	if err != nil {
		recordErr(err)
		return instance.FileWriteResult{}, err
	}
	if exitCode != 0 {
		mapped := MapHelperError(exitCode, stderr.String())
		recordErr(mapped)
		return instance.FileWriteResult{}, mapped
	}
	if spooledFile == nil {
		shaHex = hex.EncodeToString(hasher.Sum(nil))
		counted = sizeBytes
	} else {
		counted = spooledFile.Size
	}
	if counters != nil && counted > 0 {
		counters.BytesRx.Add(counted)
	}
	return instance.FileWriteResult{
		Path:      normReq.Path,
		SizeBytes: counted,
		SHA256:    shaHex,
		Appended:  normReq.Append,
	}, nil
}

// DeleteFile removes a single regular file inside targetID via runner without
// following symlinks or deleting directories. counters is optional and nil-safe.
func DeleteFile(
	ctx context.Context,
	runner BinaryIORunner,
	targetID, user string,
	req instance.FileDeleteRequest,
	counters *instance.FileTransferCounters,
) (instance.FileDeleteResult, error) {
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	if runner == nil {
		return instance.FileDeleteResult{}, instance.ErrFileTransferUnsupported
	}
	projected := isProjectedPath(normReq.Path, normReq.ProjectedRoot)
	if counters != nil {
		counters.DeleteOps.Add(1)
		if projected {
			counters.ProjectedSyncOps.Add(1)
		}
	}
	recordErr := func(opErr error) {
		counters.RecordFileError(opErr)
		if projected && counters != nil {
			counters.ProjectedSyncErrors.Add(1)
		}
	}

	ignoreFlag := "0"
	if normReq.IgnoreMissing {
		ignoreFlag = "1"
	}
	stdout := NewBoundedBuffer(1024)
	stderr := NewBoundedBuffer(fileTransferStderrCap)
	argv := []string{
		"/bin/sh", "-c", FileTransferDispatch, "--",
		PyDeleteFileScript, ShDeleteFileScript,
		normReq.Path, ignoreFlag,
	}
	exitCode, err := runner.ExecBinaryIO(ctx, targetID, user, argv, nil, nil, stdout, stderr)
	if err != nil {
		recordErr(err)
		return instance.FileDeleteResult{}, err
	}
	if exitCode != 0 {
		mapped := MapHelperError(exitCode, stderr.String())
		recordErr(mapped)
		return instance.FileDeleteResult{}, mapped
	}
	deleted := strings.TrimSpace(stdout.String()) == "DELETED:1"
	return instance.FileDeleteResult{
		Path:    normReq.Path,
		Deleted: deleted,
	}, nil
}

// ExtractArchive sanitizes (unless req.PreSanitized && !req.Gzipped) and
// extracts a tar archive into targetID via runner with staging, symlink checks,
// optional atomic replace= swaps, and optional read-only chmod. counters is
// optional and nil-safe.
func ExtractArchive(
	ctx context.Context,
	runner BinaryIORunner,
	targetID, user string,
	req instance.ArchiveExtractRequest,
	tarStream io.Reader,
	counters *instance.FileTransferCounters,
) (instance.ArchiveExtractResult, error) {
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	if runner == nil {
		return instance.ArchiveExtractResult{}, instance.ErrFileTransferUnsupported
	}
	projected := isProjectedPath(normReq.Dest, normReq.ProjectedRoot)
	if counters != nil {
		counters.ArchiveExtractOps.Add(1)
		if projected {
			counters.ProjectedSyncOps.Add(1)
		}
	}
	recordErr := func(opErr error) {
		counters.RecordFileError(opErr)
		if projected && counters != nil {
			counters.ProjectedSyncErrors.Add(1)
		}
	}

	var (
		input          io.Reader = tarStream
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
		input = sanitized.File
		filesExtracted = sanitized.FilesCount
		bytesExtracted = sanitized.BytesExtracted
	}

	readOnlyFlag := "0"
	if normReq.ReadOnly {
		readOnlyFlag = "1"
	}
	replaceCSV := strings.Join(normReq.Replace, ",")
	stdout := NewBoundedBuffer(1024)
	stderr := NewBoundedBuffer(fileTransferStderrCap)
	argv := []string{
		"/bin/sh", "-c", FileTransferDispatch, "--",
		PyExtractArchiveScript, ShExtractArchiveScript,
		normReq.Dest, replaceCSV, readOnlyFlag,
	}
	exitCode, err := runner.ExecBinaryIO(ctx, targetID, user, argv, nil, input, stdout, stderr)
	if err != nil {
		recordErr(err)
		return instance.ArchiveExtractResult{}, err
	}
	if exitCode != 0 {
		mapped := MapHelperError(exitCode, stderr.String())
		recordErr(mapped)
		return instance.ArchiveExtractResult{}, mapped
	}
	if filesExtracted == 0 && bytesExtracted == 0 {
		for _, line := range strings.Split(stdout.String(), "\n") {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "EXTRACTED:"); ok {
				parts := strings.Split(rest, ":")
				if len(parts) == 2 {
					filesExtracted, _ = strconv.Atoi(parts[0])
					bytesExtracted, _ = strconv.ParseInt(parts[1], 10, 64)
				}
			}
		}
	}
	if counters != nil && bytesExtracted > 0 {
		counters.BytesRx.Add(bytesExtracted)
	}
	replaced := make([]string, 0, len(normReq.Replace))
	replaced = append(replaced, normReq.Replace...)
	return instance.ArchiveExtractResult{
		Dest:           normReq.Dest,
		FilesExtracted: filesExtracted,
		BytesExtracted: bytesExtracted,
		Replaced:       replaced,
	}, nil
}

// PackArchive packs a file or directory inside targetID into a host-sanitized
// tar stream written to dst, skipping symlinks and internal staging temp dirs.
// counters is optional and nil-safe.
func PackArchive(
	ctx context.Context,
	runner BinaryIORunner,
	targetID, user string,
	req instance.ArchivePackRequest,
	dst io.Writer,
	counters *instance.FileTransferCounters,
) (instance.ArchivePackResult, error) {
	normReq, err := req.Validate()
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	if runner == nil {
		return instance.ArchivePackResult{}, instance.ErrFileTransferUnsupported
	}
	if counters != nil {
		counters.ArchivePackOps.Add(1)
	}

	// Spool raw tar output into a bounded private temp file first, then run
	// host-side SanitizeTarArchive before writing to dst so untrusted container
	// tar streams can never slip symlinks/traversal/oversized payloads to host.
	rawSpool, err := instance.CreatePrivateTempFile("sbx-pack-raw-*")
	if err != nil {
		return instance.ArchivePackResult{}, fmt.Errorf("create archive pack spool: %w", err)
	}
	defer func() {
		name := rawSpool.Name()
		_ = rawSpool.Close()
		_ = os.Remove(name)
	}()

	maxRawTar := normReq.MaxBytes + int64(normReq.MaxFiles+16)*2048
	writer := &strictFileWriter{
		dst: rawSpool,
		max: maxRawTar,
	}
	stderr := NewBoundedBuffer(fileTransferStderrCap)
	argv := []string{
		"/bin/sh", "-c", FileTransferDispatch, "--",
		PyPackArchiveScript, ShPackArchiveScript,
		normReq.Path, strconv.FormatInt(normReq.MaxBytes, 10), strconv.Itoa(normReq.MaxFiles),
	}
	exitCode, err := runner.ExecBinaryIO(ctx, targetID, user, argv, nil, nil, writer, stderr)
	if err != nil {
		counters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	if exitCode != 0 {
		mapped := MapHelperError(exitCode, stderr.String())
		counters.RecordFileError(mapped)
		return instance.ArchivePackResult{}, mapped
	}
	if _, err := rawSpool.Seek(0, io.SeekStart); err != nil {
		return instance.ArchivePackResult{}, fmt.Errorf("rewind packed archive: %w", err)
	}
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

// MapHelperError maps a non-zero container helper exit status and SBXERR
// sentinel line to the corresponding instance file-transfer sentinel error.
func MapHelperError(exitCode int, stderr string) error {
	code := ""
	for _, line := range strings.Split(stderr, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "SBXERR:"); ok {
			code = strings.TrimSpace(rest)
			break
		}
	}
	switch code {
	case "ENOENT":
		return instance.ErrFileNotFound
	case "EISDIR":
		return instance.ErrFileIsDirectory
	case "ELOOP":
		return instance.ErrFileSymlinkBlocked
	case "EACCES", "EPERM", "EROFS":
		return instance.ErrFilePermissionDenied
	case "EFBIG", "ENOSPC":
		return instance.ErrFileTooLarge
	case "EINVAL", "ENOTDIR":
		return instance.ErrFilePathInvalid
	case "EARC":
		return instance.ErrArchiveInvalid
	default:
		return fmt.Errorf("container file transfer helper failed (exit %d)", exitCode)
	}
}

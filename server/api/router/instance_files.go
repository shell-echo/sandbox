package router

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/server/api/gonic"
)

const fileTransferHTTPDeadline = 2 * time.Minute

func extendFileTransferDeadlines(w http.ResponseWriter) func() {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(fileTransferHTTPDeadline)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	return func() {
		// http.Server.WriteTimeout is 0 (for long-lived SSE streams), so
		// net/http never resets write deadlines between keep-alive requests;
		// clear the write deadline on exit to avoid poisoning reused conns.
		_ = rc.SetWriteDeadline(time.Time{})
	}
}

func parseOptionalBoolQuery(raw, name string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("%w: invalid boolean query parameter %q", instance.ErrFilePathInvalid, name)
	}
	return v, nil
}

func parseOptionalPositiveInt64Query(raw, name string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("%w: query parameter %q must be a positive integer", instance.ErrFilePathInvalid, name)
	}
	return v, nil
}

func parseOptionalPositiveIntQuery(raw, name string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("%w: query parameter %q must be a positive integer", instance.ErrFilePathInvalid, name)
	}
	return v, nil
}

func validateFilePutContentType(rawCT string) error {
	trimmed := strings.TrimSpace(rawCT)
	if trimmed == "" {
		return nil
	}
	mt, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return internal.ErrInstanceInvalidSpec.Wrap(errors.New("invalid Content-Type header"))
	}
	if strings.HasPrefix(mt, "multipart/") {
		return internal.ErrInstanceInvalidSpec.Wrap(errors.New("multipart uploads are not supported; send raw bytes with application/octet-stream"))
	}
	if mt != "application/octet-stream" {
		return internal.ErrUnsupportedMediaType.Wrap(fmt.Errorf("unsupported Content-Type %q; expected application/octet-stream", mt))
	}
	return nil
}

func parseArchivePutContentType(rawCT string) (bool, error) {
	trimmed := strings.TrimSpace(rawCT)
	if trimmed == "" {
		return false, internal.ErrUnsupportedMediaType.Wrap(errors.New("Content-Type application/x-tar or application/gzip is required"))
	}
	mt, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return false, internal.ErrInstanceInvalidSpec.Wrap(errors.New("invalid Content-Type header"))
	}
	switch mt {
	case "application/x-tar":
		return false, nil
	case "application/gzip", "application/x-gzip":
		return true, nil
	default:
		return false, internal.ErrUnsupportedMediaType.Wrap(fmt.Errorf("unsupported Content-Type %q; expected application/x-tar or application/gzip", mt))
	}
}

type lazyTempSpool struct {
	pattern string
	file    *os.File
}

func (s *lazyTempSpool) Write(p []byte) (int, error) {
	if s.file == nil {
		f, err := instance.CreatePrivateTempFile(s.pattern)
		if err != nil {
			return 0, err
		}
		s.file = f
	}
	return s.file.Write(p)
}

func (s *lazyTempSpool) Close() {
	if s.file == nil {
		return
	}
	name := s.file.Name()
	_ = s.file.Close()
	_ = os.Remove(name)
	s.file = nil
}

func (h instanceHandler) readFile(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	ftSvc, ok := h.service.(instance.FileTransferService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrFileTransferUnsupported))
		return
	}
	maxBytes, err := parseOptionalPositiveInt64Query(c.Query("max_bytes"), "max_bytes")
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	req := instance.FileReadRequest{
		Path:     c.Query("path"),
		MaxBytes: maxBytes,
	}

	spool := &lazyTempSpool{pattern: "sbx-get-*"}
	defer spool.Close()

	res, err := ftSvc.ReadFile(c.Request.Context(), c.Param("id"), req, spool)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	if spool.file != nil {
		if _, err := spool.file.Seek(0, io.SeekStart); err != nil {
			c.Resp(internal.ErrSystem.Wrap(err))
			return
		}
	}

	hdr := c.Writer.Header()
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(res.SizeBytes, 10))
	hdr.Set("X-Sandbox-File-Size", strconv.FormatInt(res.SizeBytes, 10))
	hdr.Set("X-Sandbox-File-Sha256", res.SHA256)
	c.Status(http.StatusOK)
	if spool.file != nil {
		_, _ = io.Copy(c.Writer, spool.file)
	}
}

func (h instanceHandler) writeFile(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	ftSvc, ok := h.service.(instance.FileTransferService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrFileTransferUnsupported))
		return
	}
	if ctErr := validateFilePutContentType(c.GetHeader("Content-Type")); ctErr != nil {
		c.Resp(ctErr)
		return
	}
	appendMode, err := parseOptionalBoolQuery(c.Query("append"), "append")
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	mode, err := instance.ParseFileMode(c.Query("mode"))
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	req := instance.FileWriteRequest{
		Path:   c.Query("path"),
		Append: appendMode,
		Mode:   mode,
		Size:   c.Request.ContentLength,
	}
	res, err := ftSvc.WriteFile(c.Request.Context(), c.Param("id"), req, c.Request.Body)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(res)
}

func (h instanceHandler) deleteFile(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	ftSvc, ok := h.service.(instance.FileTransferService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrFileTransferUnsupported))
		return
	}
	ignoreMissing, err := parseOptionalBoolQuery(c.Query("ignore_missing"), "ignore_missing")
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	req := instance.FileDeleteRequest{
		Path:          c.Query("path"),
		IgnoreMissing: ignoreMissing,
	}
	res, err := ftSvc.DeleteFile(c.Request.Context(), c.Param("id"), req)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(res)
}

func (h instanceHandler) extractArchive(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	ftSvc, ok := h.service.(instance.FileTransferService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrFileTransferUnsupported))
		return
	}
	gzipped, ctErr := parseArchivePutContentType(c.GetHeader("Content-Type"))
	if ctErr != nil {
		c.Resp(ctErr)
		return
	}
	replaceDirs, err := instance.ParseReplaceCSV(c.Query("replace"))
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	readOnly, err := parseOptionalBoolQuery(c.Query("read_only"), "read_only")
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	req := instance.ArchiveExtractRequest{
		Dest:     c.Query("dest"),
		Replace:  replaceDirs,
		ReadOnly: readOnly,
		Gzipped:  gzipped,
	}
	res, err := ftSvc.ExtractArchive(c.Request.Context(), c.Param("id"), req, c.Request.Body)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(res)
}

func (h instanceHandler) packArchive(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	ftSvc, ok := h.service.(instance.FileTransferService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrFileTransferUnsupported))
		return
	}
	maxBytes, err := parseOptionalPositiveInt64Query(c.Query("max_bytes"), "max_bytes")
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	maxFiles, err := parseOptionalPositiveIntQuery(c.Query("max_files"), "max_files")
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	req := instance.ArchivePackRequest{
		Path:     c.Query("path"),
		MaxBytes: maxBytes,
		MaxFiles: maxFiles,
	}

	spool := &lazyTempSpool{pattern: "sbx-get-tar-*"}
	defer spool.Close()

	if _, err := ftSvc.PackArchive(c.Request.Context(), c.Param("id"), req, spool); err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	var tarSize int64
	if spool.file != nil {
		var err error
		tarSize, err = spool.file.Seek(0, io.SeekCurrent)
		if err != nil {
			c.Resp(internal.ErrSystem.Wrap(err))
			return
		}
		if _, err := spool.file.Seek(0, io.SeekStart); err != nil {
			c.Resp(internal.ErrSystem.Wrap(err))
			return
		}
	}

	hdr := c.Writer.Header()
	hdr.Set("Content-Type", "application/x-tar")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(tarSize, 10))
	c.Status(http.StatusOK)
	if spool.file != nil {
		_, _ = io.Copy(c.Writer, spool.file)
	}
}

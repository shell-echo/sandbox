package router

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

func (h composableHandler) readWorkspaceFile(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	maxBytes, err := parseOptionalPositiveInt64Query(c.Query("max_bytes"), "max_bytes")
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	req := instance.FileReadRequest{
		Path:          c.Query("path"),
		MaxBytes:      maxBytes,
		ProjectedRoot: h.manager.ProjectedMountPath(),
	}
	if _, err := req.Validate(); err != nil {
		c.Resp(mapComposableError(err))
		return
	}

	spool, err := instance.CreatePrivateTempFile("sbx-ws-get-*")
	if err != nil {
		c.Resp(internal.ErrSystem.Wrap(err))
		return
	}
	defer func() {
		name := spool.Name()
		_ = spool.Close()
		_ = os.Remove(name)
	}()

	res, err := h.manager.ReadWorkspaceFileForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(c.Query("capability"))),
		req,
		spool,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		c.Resp(internal.ErrSystem.Wrap(err))
		return
	}

	hdr := c.Writer.Header()
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(res.SizeBytes, 10))
	hdr.Set("X-Sandbox-File-Size", strconv.FormatInt(res.SizeBytes, 10))
	hdr.Set("X-Sandbox-File-Sha256", res.SHA256)
	hdr.Set("X-Sandbox-Workspace-Generation", strconv.FormatUint(res.WorkspaceGeneration, 10))
	hdr.Set("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, spool)
}

func (h composableHandler) writeWorkspaceFile(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if ctErr := validateFilePutContentType(c.GetHeader("Content-Type")); ctErr != nil {
		c.Resp(ctErr)
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	appendMode, err := parseOptionalBoolQuery(c.Query("append"), "append")
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	mode, err := instance.ParseFileMode(c.Query("mode"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	req := instance.FileWriteRequest{
		Path:   c.Query("path"),
		Append: appendMode,
		Mode:   mode,
		Size:   c.Request.ContentLength,
	}
	res, err := h.manager.WriteWorkspaceFileForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(c.Query("capability"))),
		req,
		c.Request.Body,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Resp(res)
}

func (h composableHandler) deleteWorkspaceFile(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	ignoreMissing, err := parseOptionalBoolQuery(c.Query("ignore_missing"), "ignore_missing")
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	req := instance.FileDeleteRequest{
		Path:          c.Query("path"),
		IgnoreMissing: ignoreMissing,
	}
	res, err := h.manager.DeleteWorkspaceFileForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(c.Query("capability"))),
		req,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Resp(res)
}

func (h composableHandler) extractWorkspaceArchive(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	gzipped, ctErr := parseArchivePutContentType(c.GetHeader("Content-Type"))
	if ctErr != nil {
		c.Resp(ctErr)
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	replaceDirs, err := instance.ParseReplaceCSV(c.Query("replace"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	readOnly, err := parseOptionalBoolQuery(c.Query("read_only"), "read_only")
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	req := instance.ArchiveExtractRequest{
		Dest:     c.Query("dest"),
		Replace:  replaceDirs,
		ReadOnly: readOnly,
		Gzipped:  gzipped,
	}
	res, err := h.manager.ExtractWorkspaceArchiveForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(c.Query("capability"))),
		req,
		c.Request.Body,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Resp(res)
}

func (h composableHandler) packWorkspaceArchive(c *gonic.Context) {
	defer extendFileTransferDeadlines(c.Writer)()
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	maxBytes, err := parseOptionalPositiveInt64Query(c.Query("max_bytes"), "max_bytes")
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	maxFiles, err := parseOptionalPositiveIntQuery(c.Query("max_files"), "max_files")
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	req := instance.ArchivePackRequest{
		Path:          c.Query("path"),
		MaxBytes:      maxBytes,
		MaxFiles:      maxFiles,
		ProjectedRoot: h.manager.ProjectedMountPath(),
	}
	if _, err := req.Validate(); err != nil {
		c.Resp(mapComposableError(err))
		return
	}

	spool, err := instance.CreatePrivateTempFile("sbx-ws-get-tar-*")
	if err != nil {
		c.Resp(internal.ErrSystem.Wrap(err))
		return
	}
	defer func() {
		name := spool.Name()
		_ = spool.Close()
		_ = os.Remove(name)
	}()

	res, err := h.manager.PackWorkspaceArchiveForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(c.Query("capability"))),
		req,
		spool,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	tarSize, err := spool.Seek(0, io.SeekCurrent)
	if err != nil {
		c.Resp(internal.ErrSystem.Wrap(err))
		return
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		c.Resp(internal.ErrSystem.Wrap(err))
		return
	}

	hdr := c.Writer.Header()
	hdr.Set("Content-Type", "application/x-tar")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(tarSize, 10))
	hdr.Set("X-Sandbox-Workspace-Generation", strconv.FormatUint(res.WorkspaceGeneration, 10))
	hdr.Set("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, spool)
}

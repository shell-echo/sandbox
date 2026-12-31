package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

type workspaceExecJobRequestDTO struct {
	Capability         string            `json:"capability,omitempty"`
	Command            string            `json:"command"`
	Cwd                string            `json:"cwd,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	TimeoutSeconds     int               `json:"timeout_seconds,omitempty"`
	IdleTimeoutSeconds int               `json:"idle_timeout_seconds,omitempty"`
	ClientCallID       string            `json:"client_call_id,omitempty"`
	ExpectedGeneration *uint64           `json:"expected_generation,omitempty"`
}

func (h composableHandler) startWorkspaceExecJob(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req workspaceExecJobRequestDTO
	if err := decodeStrictComposableJSON(c, &req, false); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, req.ExpectedGeneration)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	callID := strings.TrimSpace(req.ClientCallID)
	if callID == "" {
		if hdr := strings.TrimSpace(c.GetHeader("Idempotency-Key")); hdr != "" {
			callID = hdr
		}
	}
	snap, err := h.manager.StartWorkspaceExecJobForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(req.Capability)),
		instance.ExecJobRequest{
			Command:            req.Command,
			Cwd:                req.Cwd,
			Env:                req.Env,
			TimeoutSeconds:     req.TimeoutSeconds,
			IdleTimeoutSeconds: req.IdleTimeoutSeconds,
			ClientCallID:       callID,
		},
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	if snap.WorkspaceGeneration > 0 {
		c.Header("ETag", fmt.Sprintf("\"%d\"", snap.WorkspaceGeneration))
	}
	c.Resp(snap)
}

func (h composableHandler) lookupWorkspaceExecJobByCallID(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	afterSeq, err := parseAfterSeq(c)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	callID := strings.TrimSpace(c.Query("client_call_id"))
	snap, err := h.manager.LookupWorkspaceExecJobByCallIDForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		callID,
		afterSeq,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(snap)
}

func (h composableHandler) pollWorkspaceExecJob(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	afterSeq, err := parseAfterSeq(c)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	snap, err := h.manager.PollWorkspaceExecJobForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		c.Param("job_id"),
		afterSeq,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(snap)
}

func (h composableHandler) cancelWorkspaceExecJob(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	snap, err := h.manager.CancelWorkspaceExecJobForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		c.Param("job_id"),
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(snap)
}

func (h composableHandler) streamWorkspaceExecJob(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	afterSeq, err := parseAfterSeq(c)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	wsID := c.Param("id")
	jobID := c.Param("job_id")

	// Validate workspace ownership and job existence BEFORE switching to
	// text/event-stream so 404/400 still return standard JSON envelopes.
	snap, err := h.manager.PollWorkspaceExecJobForTenant(
		c.Request.Context(),
		principal.TenantID,
		wsID,
		jobID,
		afterSeq,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}

	hdr := c.Writer.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache, no-store")
	hdr.Set("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	rc := http.NewResponseController(c.Writer)
	writeSSE := func(eventName string, eventID uint64, payload any) bool {
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			return false
		}
		if eventID > 0 {
			if _, wErr := fmt.Fprintf(c.Writer, "id: %d\n", eventID); wErr != nil {
				return false
			}
		}
		if _, wErr := fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", eventName, raw); wErr != nil {
			return false
		}
		_ = rc.Flush()
		return true
	}

	cursor := afterSeq
	emitSnapshot := func(cur composable.WorkspaceExecJobSnapshot) (done bool, ok bool) {
		for _, ch := range cur.Chunks {
			if !writeSSE("chunk", ch.Seq, ch) {
				return false, false
			}
			cursor = ch.Seq
		}
		if cur.State.IsTerminal() {
			terminal := cur
			terminal.Chunks = nil
			return true, writeSSE("done", cursor, terminal)
		}
		return false, true
	}

	if done, ok := emitSnapshot(snap); done || !ok {
		return
	}

	const keepaliveInterval = 15 * time.Second
	for {
		waitCtx, cancel := context.WithTimeout(c.Request.Context(), keepaliveInterval)
		nextSnap, waitErr := h.manager.WaitWorkspaceExecJobUpdateForTenant(waitCtx, principal.TenantID, wsID, jobID, cursor)
		cancel()
		if waitErr != nil {
			if c.Request.Context().Err() != nil {
				return
			}
			if errors.Is(waitErr, context.DeadlineExceeded) {
				if _, wErr := io.WriteString(c.Writer, ": keepalive\n\n"); wErr != nil {
					return
				}
				_ = rc.Flush()
				continue
			}
			return
		}
		if done, ok := emitSnapshot(nextSnap); done || !ok {
			return
		}
	}
}

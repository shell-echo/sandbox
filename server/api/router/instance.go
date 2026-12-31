package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/server/api/gonic"
)

type instanceHandler struct {
	service instance.Service
}

type createInstanceRequest struct {
	Name            string                `json:"name"`
	Workload        instance.WorkloadType `json:"workload"`
	WorkspaceVolume string                `json:"workspace_volume,omitempty"`
}

func (h instanceHandler) create(c *gonic.Context) {
	var request createInstanceRequest
	if err := decodeJSON(c, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	if strings.HasPrefix(strings.ToLower(request.WorkspaceVolume), "sbx-ws-") {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("workspace_volume prefix \"sbx-ws-\" is reserved for composable workspaces")))
		return
	}
	spec := instance.Spec{
		Name:            request.Name,
		Workload:        request.Workload,
		WorkspaceVolume: request.WorkspaceVolume,
	}
	inst, err := h.service.Create(c.Request.Context(), spec)
	c.Resp(instanceResult(inst, err))
}

func (h instanceHandler) list(c *gonic.Context) {
	instances, err := h.service.List(c.Request.Context())
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(instances)
}

func (h instanceHandler) inspect(c *gonic.Context) {
	inst, err := h.service.Inspect(c.Request.Context(), c.Param("id"))
	c.Resp(instanceResult(inst, err))
}

func (h instanceHandler) start(c *gonic.Context) {
	inst, err := h.service.Start(c.Request.Context(), c.Param("id"))
	c.Resp(instanceResult(inst, err))
}

func (h instanceHandler) stop(c *gonic.Context) {
	inst, err := h.service.Stop(c.Request.Context(), c.Param("id"))
	c.Resp(instanceResult(inst, err))
}

func (h instanceHandler) exec(c *gonic.Context) {
	execSvc, ok := h.service.(instance.ExecService)
	if !ok {
		c.Resp(internal.ErrSystem.Wrap(instance.ErrExecUnsupported))
		return
	}
	var request instance.ExecRequest
	if err := decodeJSON(c, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	result, err := execSvc.Exec(c.Request.Context(), c.Param("id"), request)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(result)
}

func (h instanceHandler) startExecJob(c *gonic.Context) {
	jobSvc, ok := h.service.(instance.ExecJobService)
	if !ok {
		c.Resp(internal.ErrSystem.Wrap(instance.ErrExecUnsupported))
		return
	}
	var request instance.ExecJobRequest
	if err := decodeJSON(c, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	if strings.TrimSpace(request.ClientCallID) == "" {
		if hdr := strings.TrimSpace(c.GetHeader("Idempotency-Key")); hdr != "" {
			request.ClientCallID = hdr
		}
	}
	snap, err := jobSvc.StartExecJob(c.Request.Context(), c.Param("id"), request)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(snap)
}

func parseAfterSeq(c *gonic.Context) (uint64, error) {
	raw := strings.TrimSpace(c.Query("after_seq"))
	if raw == "" {
		raw = strings.TrimSpace(c.GetHeader("Last-Event-ID"))
	}
	if raw == "" {
		return 0, nil
	}
	seq, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid after_seq / Last-Event-ID", instance.ErrInvalidSpec)
	}
	return seq, nil
}

func (h instanceHandler) lookupExecJobByCallID(c *gonic.Context) {
	lookupSvc, ok := h.service.(instance.ExecJobLookupService)
	if !ok {
		c.Resp(internal.ErrSystem.Wrap(instance.ErrExecUnsupported))
		return
	}
	afterSeq, err := parseAfterSeq(c)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	callID := strings.TrimSpace(c.Query("client_call_id"))
	snap, err := lookupSvc.LookupExecJobByCallID(c.Request.Context(), c.Param("id"), callID, afterSeq)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(snap)
}

func (h instanceHandler) pollExecJob(c *gonic.Context) {
	jobSvc, ok := h.service.(instance.ExecJobService)
	if !ok {
		c.Resp(internal.ErrSystem.Wrap(instance.ErrExecUnsupported))
		return
	}
	afterSeq, err := parseAfterSeq(c)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	snap, err := jobSvc.PollExecJob(c.Request.Context(), c.Param("id"), c.Param("job_id"), afterSeq)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(snap)
}

func (h instanceHandler) cancelExecJob(c *gonic.Context) {
	jobSvc, ok := h.service.(instance.ExecJobService)
	if !ok {
		c.Resp(internal.ErrSystem.Wrap(instance.ErrExecUnsupported))
		return
	}
	snap, err := jobSvc.CancelExecJob(c.Request.Context(), c.Param("id"), c.Param("job_id"))
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(snap)
}

func (h instanceHandler) streamExecJob(c *gonic.Context) {
	jobSvc, ok := h.service.(instance.ExecJobService)
	if !ok {
		c.Resp(internal.ErrSystem.Wrap(instance.ErrExecUnsupported))
		return
	}
	afterSeq, err := parseAfterSeq(c)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	id := c.Param("id")
	jobID := c.Param("job_id")

	// Validate job existence before switching to text/event-stream so 404/400
	// still return standard JSON error envelopes.
	snap, err := jobSvc.PollExecJob(c.Request.Context(), id, jobID, afterSeq)
	if err != nil {
		c.Resp(mapInstanceError(err))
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
	emitSnapshot := func(cur instance.ExecJobSnapshot) (done bool, ok bool) {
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
		nextSnap, waitErr := jobSvc.WaitExecJobUpdate(waitCtx, id, jobID, cursor)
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

func (h instanceHandler) createCodeContext(c *gonic.Context) {
	codeSvc, ok := h.service.(instance.CodeInterpreterService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrCodeInterpreterUnsupported))
		return
	}
	var spec instance.CodeContextSpec
	if c.Request.Body != nil {
		if err := decodeJSON(c, &spec); err != nil && !errors.Is(err, io.EOF) {
			c.Resp(internal.ErrBadRequest.Wrap(err))
			return
		}
	}
	info, err := codeSvc.CreateCodeContext(c.Request.Context(), c.Param("id"), spec)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(info)
}

func (h instanceHandler) listCodeContexts(c *gonic.Context) {
	codeSvc, ok := h.service.(instance.CodeInterpreterService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrCodeInterpreterUnsupported))
		return
	}
	list, err := codeSvc.ListCodeContexts(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(list)
}

func (h instanceHandler) executeCode(c *gonic.Context) {
	codeSvc, ok := h.service.(instance.CodeInterpreterService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrCodeInterpreterUnsupported))
		return
	}
	var req instance.CodeExecuteRequest
	if err := decodeJSON(c, &req); err != nil {
		c.Resp(internal.ErrBadRequest.Wrap(err))
		return
	}
	res, err := codeSvc.ExecuteCode(c.Request.Context(), c.Param("id"), c.Param("context_id"), req)
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(res)
}

func (h instanceHandler) resetCodeContext(c *gonic.Context) {
	codeSvc, ok := h.service.(instance.CodeInterpreterService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrCodeInterpreterUnsupported))
		return
	}
	info, err := codeSvc.ResetCodeContext(c.Request.Context(), c.Param("id"), c.Param("context_id"))
	if err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(info)
}

func (h instanceHandler) deleteCodeContext(c *gonic.Context) {
	codeSvc, ok := h.service.(instance.CodeInterpreterService)
	if !ok {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(instance.ErrCodeInterpreterUnsupported))
		return
	}
	contextID := c.Param("context_id")
	if err := codeSvc.DeleteCodeContext(c.Request.Context(), c.Param("id"), contextID); err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(map[string]any{"context_id": contextID, "deleted": true})
}

func (h instanceHandler) remove(c *gonic.Context) {
	id := c.Param("id")
	if err := h.service.Remove(c.Request.Context(), id); err != nil {
		c.Resp(mapInstanceError(err))
		return
	}
	c.Resp(map[string]string{"id": id})
}

func instanceResult(inst *instance.Instance, err error) any {
	if err != nil {
		return mapInstanceError(err)
	}
	return inst
}

func mapInstanceError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return internal.ErrPayloadTooLarge.Wrap(err)
	}
	switch {
	case errors.Is(err, instance.ErrInvalidSpec),
		errors.Is(err, instance.ErrFilePathInvalid),
		errors.Is(err, instance.ErrArchiveInvalid):
		return internal.ErrInstanceInvalidSpec.Wrap(err)
	case errors.Is(err, instance.ErrFileNotFound):
		return internal.ErrFileNotFound.Wrap(err)
	case errors.Is(err, instance.ErrFileIsDirectory):
		return internal.ErrFileIsDirectory.Wrap(err)
	case errors.Is(err, instance.ErrFilePermissionDenied):
		return internal.ErrFilePermissionDenied.Wrap(err)
	case errors.Is(err, instance.ErrFileSymlinkBlocked):
		return internal.ErrFileSymlinkBlocked.Wrap(err)
	case errors.Is(err, instance.ErrFileTooLarge):
		return internal.ErrPayloadTooLarge.Wrap(err)
	case errors.Is(err, instance.ErrNotFound):
		return internal.ErrInstanceNotFound.Wrap(err)
	case errors.Is(err, instance.ErrAlreadyExists):
		return internal.ErrInstanceAlreadyExists.Wrap(err)
	case errors.Is(err, instance.ErrInvalidTransition):
		return internal.ErrInstanceInvalidState.Wrap(err)
	case errors.Is(err, instance.ErrLimitExceeded):
		return internal.ErrInstanceLimitExceeded.Wrap(err)
	case errors.Is(err, instance.ErrWorkspaceBusy):
		return internal.ErrInstanceWorkspaceBusy.Wrap(err)
	case errors.Is(err, instance.ErrWorkspaceProtected):
		return internal.ErrInstanceWorkspaceProtected.Wrap(err)
	case errors.Is(err, instance.ErrCodeInterpreterUnsupported),
		errors.Is(err, instance.ErrFileTransferUnsupported),
		errors.Is(err, instance.ErrExecUnsupported):
		return internal.ErrInstanceUnsupported.Wrap(err)
	default:
		return internal.ErrSystem.Wrap(err)
	}
}

func decodeJSON(c *gonic.Context, dst any) error {
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("request body must contain a single JSON value")
		}
		return err
	}
	return nil
}

package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

const maxActionBodyBytes = 12 << 10 // 12 KiB strict ceiling for Fleet JSON actions (accommodates signed Break-Glass tickets)

// verifyBreakGlass enforces either cryptographic dual-approval verification
// (when s.breakglass is wired in Enterprise mode, ADR 0064) or basic Solo
// ticket syntax validation. Always records denied cryptographic attempts in
// the AuditLedger.
func (s *Server) verifyBreakGlass(
	w http.ResponseWriter,
	r *http.Request,
	sess SessionRecord,
	required bool,
	capability, action, wsRef, slotRef, recRef, reason, rawTicket string,
) (fleetcore.VerifiedBreakGlassTicket, bool) {
	if s.breakglass != nil && (required || strings.TrimSpace(rawTicket) != "") {
		verified, err := s.breakglass.VerifyAndConsume(r.Context(), fleetcore.BreakGlassVerificationRequest{
			TicketRaw:    rawTicket,
			ActorSubject: sess.Principal.Subject,
			Capability:   capability,
			Action:       action,
			ResourceRef:  wsRef,
			SlotRef:      slotRef,
			RecordingRef: recRef,
			Reason:       reason,
		})
		if err != nil {
			s.audit.Record(fleetcore.AuditEntry{
				ActorSubject: sess.Principal.Subject,
				Capability:   capability,
				Action:       action,
				ResourceRef:  wsRef,
				SlotRef:      slotRef,
				RecordingRef: recRef,
				Reason:       reason,
				Outcome:      "denied",
			})
			if errors.Is(err, fleetcore.ErrBreakGlassInvalid) {
				s.observeOutcome("bad_request")
				writeJSONError(w, http.StatusBadRequest, "FLEET_BREAKGLASS_INVALID", "invalid cryptographic break-glass ticket")
				return fleetcore.VerifiedBreakGlassTicket{}, false
			}
			s.observeOutcome("forbidden")
			writeJSONError(w, http.StatusForbidden, "FLEET_BREAKGLASS_DENIED", "break-glass ticket verification denied")
			return fleetcore.VerifiedBreakGlassTicket{}, false
		}
		return verified, true
	}
	ticket, err := fleetcore.ValidateTicketID(rawTicket, required)
	if err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_TICKET_REQUIRED", err.Error())
		return fleetcore.VerifiedBreakGlassTicket{}, false
	}
	return fleetcore.VerifiedBreakGlassTicket{TicketID: ticket}, true
}

func isLiveWSPath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/live-sessions/") && strings.HasSuffix(path, "/ws")
}

func isRecordingVideoPath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/recordings/") && strings.HasSuffix(path, "/video")
}

// capabilitiesFor computes the honest intersection of server config, runtime
// port availability, and admin scopes (R1).
func (s *Server) capabilitiesFor(p fleetcore.AdminPrincipal) fleetcore.CapabilitiesSummary {
	opsAuth := p.HasScope(fleetcore.ScopeFleetOps)
	frameAuth := p.HasScope(fleetcore.ScopeFleetFrame) && (!s.caps.FrameRequireBreakGlass || p.HasScope(fleetcore.ScopeFleetBreakGlass))
	liveAuth := p.HasScope(fleetcore.ScopeFleetLive) && (!s.caps.LiveRequireBreakGlass || p.HasScope(fleetcore.ScopeFleetBreakGlass))
	takeoverAuth := liveAuth && p.HasScope(fleetcore.ScopeFleetTakeover)
	playbackAuth := p.HasScope(fleetcore.ScopeFleetPlayback) && (!s.caps.PlaybackRequireBreakGlass || p.HasScope(fleetcore.ScopeFleetBreakGlass))
	playbackCtrlAuth := playbackAuth && p.HasScope(fleetcore.ScopeFleetOps)

	var liveProtos []string
	if s.caps.LiveEnabled && s.live != nil {
		liveProtos = s.live.SupportedProtocols()
	}

	return fleetcore.CapabilitiesSummary{
		AuditLedger:  s.audit != nil,
		AuditHealthy: s.audit == nil || s.audit.Healthy(),
		Ops: fleetcore.CapabilityDescriptor{
			Enabled:    s.caps.OpsEnabled,
			Authorized: opsAuth,
			Available:  s.caps.OpsEnabled && s.ops != nil && opsAuth,
		},
		FramePreview: fleetcore.CapabilityDescriptor{
			Enabled:                 s.caps.FramePreviewEnabled,
			Authorized:              frameAuth,
			Available:               s.caps.FramePreviewEnabled && s.frames != nil && frameAuth,
			RequireBreakGlassTicket: s.caps.FrameRequireBreakGlass,
		},
		Live: fleetcore.LiveCapabilityDescriptor{
			Enabled:                 s.caps.LiveEnabled,
			Authorized:              liveAuth,
			Available:               s.caps.LiveEnabled && s.live != nil && len(liveProtos) > 0 && liveAuth,
			AllowTakeover:           s.caps.LiveAllowTakeover,
			TakeoverAuthorized:      s.caps.LiveEnabled && s.live != nil && len(liveProtos) > 0 && s.caps.LiveAllowTakeover && takeoverAuth,
			RequireBreakGlassTicket: s.caps.LiveRequireBreakGlass,
			SupportedProtocols:      liveProtos,
		},
		Playback: fleetcore.PlaybackCapabilityDescriptor{
			Enabled:                 s.caps.PlaybackEnabled,
			Authorized:              playbackAuth,
			Available:               s.caps.PlaybackEnabled && s.recordings != nil && playbackAuth,
			AllowControl:            s.caps.PlaybackAllowControl,
			ControlAuthorized:       s.caps.PlaybackEnabled && s.recordings != nil && s.caps.PlaybackAllowControl && playbackCtrlAuth,
			RequireBreakGlassTicket: s.caps.PlaybackRequireBreakGlass,
		},
	}
}

// dispatchCapabilityAPI handles Phase 2 optional capability sub-routes and
// returns true if the request path matched a capability route.
func (s *Server) dispatchCapabilityAPI(w http.ResponseWriter, r *http.Request, sess SessionRecord) bool {
	path := r.URL.Path

	if strings.HasPrefix(path, "/api/v1/live-sessions/") {
		if !s.tryBeginSensitive() {
			writeJSONErrorForMethod(w, r.Method, http.StatusServiceUnavailable, "FLEET_SHUTTING_DOWN", "fleet console is shutting down")
			return true
		}
		defer s.sensitiveWG.Done()
		s.handleLiveSessionRoute(w, r, sess)
		return true
	}

	if strings.HasPrefix(path, "/api/v1/recordings/") {
		if !s.tryBeginSensitive() {
			writeJSONErrorForMethod(w, r.Method, http.StatusServiceUnavailable, "FLEET_SHUTTING_DOWN", "fleet console is shutting down")
			return true
		}
		defer s.sensitiveWG.Done()
		s.handleRecordingItemRoute(w, r, sess)
		return true
	}

	if !strings.HasPrefix(path, "/api/v1/workspaces/") {
		return false
	}
	rest := strings.TrimPrefix(path, "/api/v1/workspaces/")
	parts := strings.Split(rest, "/")
	if len(parts) < 3 {
		return false
	}
	if !s.tryBeginSensitive() {
		writeJSONErrorForMethod(w, r.Method, http.StatusServiceUnavailable, "FLEET_SHUTTING_DOWN", "fleet console is shutting down")
		return true
	}
	defer s.sensitiveWG.Done()
	wsRef := parts[0]
	if !fleetcore.IsValidWorkspaceRef(wsRef) {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid opaque workspace resource_ref")
		return true
	}

	switch parts[1] {
	case "actions":
		if len(parts) != 3 {
			s.observeOutcome("not_found")
			writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
			return true
		}
		s.handleWorkspaceAction(w, r, sess, wsRef, parts[2])
		return true

	case "slots":
		if len(parts) < 4 {
			s.observeOutcome("not_found")
			writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
			return true
		}
		slotRef := parts[2]
		if !fleetcore.IsValidSlotRef(slotRef) {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid opaque slot_ref")
			return true
		}
		switch {
		case len(parts) == 5 && parts[3] == "actions":
			s.handleSlotAction(w, r, sess, wsRef, slotRef, parts[4])
			return true
		case len(parts) == 4 && parts[3] == "frame-preview":
			s.handleFramePreview(w, r, sess, wsRef, slotRef)
			return true
		case len(parts) == 4 && parts[3] == "live-sessions":
			s.handleLiveSessionCreate(w, r, sess, wsRef, slotRef)
			return true
		case len(parts) == 4 && parts[3] == "recordings":
			s.handleSlotRecordingsList(w, r, sess, wsRef, slotRef)
			return true
		case len(parts) == 5 && parts[3] == "recordings" && parts[4] == "start":
			s.handleSlotRecordingStart(w, r, sess, wsRef, slotRef)
			return true
		default:
			s.observeOutcome("not_found")
			writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
			return true
		}
	default:
		return false
	}
}

func (s *Server) requireOriginAndCSRF(w http.ResponseWriter, r *http.Request, sess SessionRecord) bool {
	if !s.hasExactOrigin(r) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_ORIGIN_REJECTED", "exact Origin header is required")
		return false
	}
	if !verifyCSRF(r, sess) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CSRF_REJECTED", "valid X-CSRF-Token header is required")
		return false
	}
	return true
}

func (s *Server) requireMutatingHeaders(w http.ResponseWriter, r *http.Request, sess SessionRecord) bool {
	if !s.requireOriginAndCSRF(w, r, sess) {
		return false
	}
	// H-01: Refuse mutating or sensitive operations fail-closed when the durable
	// audit ledger has faulted so unaudited actions can never proceed!
	if s.audit != nil && !s.audit.Healthy() {
		s.observeOutcome("error")
		writeJSONError(w, http.StatusServiceUnavailable, "FLEET_AUDIT_UNAVAILABLE", "durable audit ledger is unavailable")
		return false
	}
	return true
}

func (s *Server) requireNoQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "endpoint accepts no query parameters")
		return false
	}
	return true
}

// recordAuditStrict persists an audit record durably when s.audit is configured.
// On persistence failure (e.g. disk full, fsync/checkpoint error, faulted ledger),
// it writes HTTP 503 FLEET_AUDIT_UNAVAILABLE and returns false so callers NEVER
// return HTTP 200 or sensitive tenant media without a committed audit record (C-02).
func (s *Server) recordAuditStrict(w http.ResponseWriter, entry fleetcore.AuditEntry) (fleetcore.AuditEntry, bool) {
	if s.audit == nil {
		return entry, true
	}
	rec, err := s.audit.RecordStrict(entry)
	if err != nil {
		s.observeOutcome("error")
		writeJSONError(w, http.StatusServiceUnavailable, "FLEET_AUDIT_UNAVAILABLE", "durable audit ledger write failed")
		return fleetcore.AuditEntry{}, false
	}
	return rec, true
}

// recordDurableCapabilityIntent persists a pre-execution durable audit record
// BEFORE a sensitive or mutating capability executes when the ledger is
// sync-durable (Enterprise mode), preventing unaudited side effects (C-02).
func (s *Server) recordDurableCapabilityIntent(w http.ResponseWriter, entry fleetcore.AuditEntry) bool {
	if s.audit == nil || !s.audit.IsSyncDurable() {
		return true
	}
	entry.Action = entry.Action + ".requested"
	entry.Outcome = "requested"
	_, ok := s.recordAuditStrict(w, entry)
	return ok
}

// recordDurableIntent writes a pre-execution durable audit record BEFORE a
// destructive/fenced infrastructure mutation runs when the ledger is sync-durable
// (Enterprise mode), preventing unaudited execution when audit storage fails (C-02).
func (s *Server) recordDurableIntent(w http.ResponseWriter, actor, action, wsRef, slotRef string, wsGen, slotGen uint64, reason string) bool {
	return s.recordDurableCapabilityIntent(w, fleetcore.AuditEntry{
		ActorSubject:        actor,
		Capability:          "ops",
		Action:              action,
		ResourceRef:         wsRef,
		SlotRef:             slotRef,
		WorkspaceGeneration: wsGen,
		SlotGeneration:      slotGen,
		Reason:              reason,
	})
}

// decodeStrictActionJSON enforces application/json, 12 KiB ceiling, flat JSON
// object, duplicate/case-folded key rejection, and DisallowUnknownFields (L3).
func decodeStrictActionJSON(r *http.Request, allowedKeys map[string]bool, dst any) error {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != "application/json" {
		return errors.New("Content-Type must be application/json")
	}
	limited := io.LimitReader(r.Body, maxActionBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return errors.New("failed to read request body")
	}
	if len(raw) == 0 || len(raw) > maxActionBodyBytes {
		return errors.New("request body missing or exceeds 12 KiB limit")
	}
	if err := validateStrictFlatJSONObject(raw, allowedKeys); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON payload or unknown field")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func validateStrictFlatJSONObject(raw []byte, allowed map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return errors.New("invalid JSON syntax")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("request body must be a JSON object")
	}
	seen := make(map[string]struct{}, len(allowed))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return errors.New("invalid JSON key")
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return errors.New("unknown or non-canonical JSON field")
		}
		lower := strings.ToLower(key)
		if _, dup := seen[lower]; dup {
			return errors.New("duplicate JSON field")
		}
		seen[lower] = struct{}{}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return errors.New("invalid JSON field value")
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("malformed JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// --- Phase 2A: Fenced Emergency Operations ---

func (s *Server) handleWorkspaceAction(w http.ResponseWriter, r *http.Request, sess SessionRecord, wsRef, action string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
		return
	}
	if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
		return
	}
	if !s.caps.OpsEnabled || s.ops == nil {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.ops is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetOps) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required fleet:ops scope")
		return
	}

	switch action {
	case "revoke-access":
		var body struct {
			ExpectedWorkspaceGeneration uint64 `json:"expected_workspace_generation"`
			Reason                      string `json:"reason"`
		}
		if err := decodeStrictActionJSON(r, map[string]bool{"expected_workspace_generation": true, "reason": true}, &body); err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
			return
		}
		reason, err := fleetcore.ValidateAuditReason(body.Reason)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
			return
		}
		if body.ExpectedWorkspaceGeneration == 0 {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_FENCE_REQUIRED", "expected_workspace_generation must be positive")
			return
		}
		if !s.recordDurableIntent(w, sess.Principal.Subject, "workspace.revoke_access", wsRef, "", body.ExpectedWorkspaceGeneration, 0, reason) {
			return
		}
		execErr := s.ops.RevokeWorkspaceAccess(r.Context(), wsRef, body.ExpectedWorkspaceGeneration)
		s.finishFencedAction(w, sess.Principal.Subject, "workspace.revoke_access", wsRef, "", body.ExpectedWorkspaceGeneration, 0, reason, execErr)

	case "destroy":
		var body struct {
			ExpectedWorkspaceGeneration uint64 `json:"expected_workspace_generation"`
			ConfirmResourceRef          string `json:"confirm_resource_ref"`
			Reason                      string `json:"reason"`
		}
		if err := decodeStrictActionJSON(r, map[string]bool{
			"expected_workspace_generation": true,
			"confirm_resource_ref":          true,
			"reason":                        true,
		}, &body); err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
			return
		}
		reason, err := fleetcore.ValidateAuditReason(body.Reason)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
			return
		}
		if body.ExpectedWorkspaceGeneration == 0 || body.ConfirmResourceRef != wsRef {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_CONFIRMATION_REQUIRED", "expected_workspace_generation and exact confirm_resource_ref are required")
			return
		}
		if !s.recordDurableIntent(w, sess.Principal.Subject, "workspace.destroy", wsRef, "", body.ExpectedWorkspaceGeneration, 0, reason) {
			return
		}
		execErr := s.ops.DestroyWorkspace(r.Context(), wsRef, body.ExpectedWorkspaceGeneration)
		s.finishFencedAction(w, sess.Principal.Subject, "workspace.destroy", wsRef, "", body.ExpectedWorkspaceGeneration, 0, reason, execErr)

	default:
		s.observeOutcome("not_found")
		writeJSONError(w, http.StatusNotFound, "FLEET_NOT_FOUND", "unknown workspace action")
	}
}

func (s *Server) handleSlotAction(w http.ResponseWriter, r *http.Request, sess SessionRecord, wsRef, slotRef, action string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
		return
	}
	if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
		return
	}
	if !s.caps.OpsEnabled || s.ops == nil {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.ops is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetOps) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required fleet:ops scope")
		return
	}

	var body struct {
		ExpectedWorkspaceGeneration uint64 `json:"expected_workspace_generation"`
		ExpectedSlotGeneration      uint64 `json:"expected_slot_generation"`
		Reason                      string `json:"reason"`
	}
	if err := decodeStrictActionJSON(r, map[string]bool{
		"expected_workspace_generation": true,
		"expected_slot_generation":      true,
		"reason":                        true,
	}, &body); err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
		return
	}
	reason, err := fleetcore.ValidateAuditReason(body.Reason)
	if err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
		return
	}
	if body.ExpectedWorkspaceGeneration == 0 || body.ExpectedSlotGeneration == 0 {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_FENCE_REQUIRED", "expected_workspace_generation and expected_slot_generation must be positive")
		return
	}

	switch action {
	case "revoke-access":
		if !s.recordDurableIntent(w, sess.Principal.Subject, "slot.revoke_access", wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration, reason) {
			return
		}
		execErr := s.ops.RevokeSlotAccess(r.Context(), wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration)
		s.finishFencedAction(w, sess.Principal.Subject, "slot.revoke_access", wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration, reason, execErr)
	case "detach":
		if !s.recordDurableIntent(w, sess.Principal.Subject, "slot.detach", wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration, reason) {
			return
		}
		execErr := s.ops.DetachSlot(r.Context(), wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration)
		s.finishFencedAction(w, sess.Principal.Subject, "slot.detach", wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration, reason, execErr)
	default:
		s.observeOutcome("not_found")
		writeJSONError(w, http.StatusNotFound, "FLEET_NOT_FOUND", "unknown slot action")
	}
}

func (s *Server) finishFencedAction(w http.ResponseWriter, actor, action, wsRef, slotRef string, wsGen, slotGen uint64, reason string, execErr error) {
	outcome := "succeeded"
	errCat := fleetcore.ErrorNone
	status := http.StatusOK
	code := ""
	msg := ""

	if execErr != nil {
		switch {
		case errors.Is(execErr, fleetcore.ErrNotFound):
			outcome = "failed"
			status = http.StatusNotFound
			code = "FLEET_NOT_FOUND"
			msg = "target workspace or slot not found"
		case errors.Is(execErr, fleetcore.ErrGenerationConflict):
			outcome = "conflict"
			status = http.StatusConflict
			code = "FLEET_GENERATION_CONFLICT"
			msg = "workspace or slot generation changed; refresh projection and retry"
		default:
			outcome = "failed"
			errCat = fleetcore.NormalizeErrorCategory(execErr.Error())
			status = http.StatusInternalServerError
			code = "FLEET_ACTION_FAILED"
			msg = "emergency operation failed"
		}
	}

	rec, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
		ActorSubject:        actor,
		Capability:          "ops",
		Action:              action,
		ResourceRef:         wsRef,
		SlotRef:             slotRef,
		WorkspaceGeneration: wsGen,
		SlotGeneration:      slotGen,
		Reason:              reason,
		Outcome:             outcome,
		ErrorCategory:       errCat,
	})
	if !auditOK {
		return
	}

	if execErr != nil {
		s.observeOutcome("error")
		writeJSONError(w, status, code, msg)
		return
	}
	s.observeOutcome("ok")
	writeJSON(w, http.StatusOK, fleetcore.FencedActionResult{
		OpID:                rec.OpID,
		Action:              action,
		ResourceRef:         wsRef,
		SlotRef:             slotRef,
		WorkspaceGeneration: wsGen,
		SlotGeneration:      slotGen,
		Outcome:             outcome,
		CompletedAt:         rec.Timestamp,
	})
}

// --- Phase 2B: On-Demand Frame Preview ---

func (s *Server) handleFramePreview(w http.ResponseWriter, r *http.Request, sess SessionRecord, wsRef, slotRef string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
		return
	}
	if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
		return
	}
	if !s.caps.FramePreviewEnabled || s.frames == nil {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.frame_preview is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetFrame) || (s.caps.FrameRequireBreakGlass && !sess.Principal.HasScope(fleetcore.ScopeFleetBreakGlass)) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required frame preview or break-glass scope")
		return
	}

	var body struct {
		Format   string `json:"format"`
		MaxWidth int    `json:"max_width"`
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if err := decodeStrictActionJSON(r, map[string]bool{
		"format":    true,
		"max_width": true,
		"reason":    true,
		"ticket_id": true,
	}, &body); err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
		return
	}
	reason, err := fleetcore.ValidateAuditReason(body.Reason)
	if err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
		return
	}
	bg, ok := s.verifyBreakGlass(w, r, sess, s.caps.FrameRequireBreakGlass, "frame_preview", "slot.frame_preview", wsRef, slotRef, "", reason, body.TicketID)
	if !ok {
		return
	}

	frame, capErr := s.frames.CaptureSlotFrame(r.Context(), fleetcore.FramePreviewRequest{
		WorkspaceRef: wsRef,
		SlotRef:      slotRef,
		Format:       body.Format,
		MaxWidth:     body.MaxWidth,
	})
	if capErr != nil {
		s.audit.Record(fleetcore.AuditEntry{
			ActorSubject:    sess.Principal.Subject,
			ApproverSubject: bg.ApproverID,
			ApprovalDigest:  bg.ApprovalDigest,
			Capability:      "frame_preview",
			Action:          "slot.frame_preview",
			ResourceRef:     wsRef,
			SlotRef:         slotRef,
			Reason:          reason,
			TicketID:        bg.TicketID,
			Outcome:         "failed",
			ErrorCategory:   fleetcore.NormalizeErrorCategory(capErr.Error()),
		})
		s.writeCapabilityError(w, capErr)
		return
	}
	// C-02: Commit durable audit record strictly BEFORE writing any sensitive frame bytes!
	rec, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
		ActorSubject:    sess.Principal.Subject,
		ApproverSubject: bg.ApproverID,
		ApprovalDigest:  bg.ApprovalDigest,
		Capability:      "frame_preview",
		Action:          "slot.frame_preview",
		ResourceRef:     wsRef,
		SlotRef:         slotRef,
		Reason:          reason,
		TicketID:        bg.TicketID,
		Outcome:         "succeeded",
	})
	if !auditOK {
		return
	}
	ct := frame.ContentType
	if ct == "" {
		ct = "image/png"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Fleet-Op-Id", rec.OpID)
	if frame.Width > 0 {
		w.Header().Set("X-Fleet-Frame-Width", strconv.Itoa(frame.Width))
	}
	if frame.Height > 0 {
		w.Header().Set("X-Fleet-Frame-Height", strconv.Itoa(frame.Height))
	}
	if frame.Surface != "" {
		w.Header().Set("X-Fleet-Frame-Surface", frame.Surface)
	}
	s.observeOutcome("ok")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame.Data)
}

// --- Phase 2B: On-Demand Live View & Fenced Human Takeover ---

func (s *Server) handleLiveSessionCreate(w http.ResponseWriter, r *http.Request, sess SessionRecord, wsRef, slotRef string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
		return
	}
	if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
		return
	}
	if !s.caps.LiveEnabled || s.live == nil {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.live is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetLive) || (s.caps.LiveRequireBreakGlass && !sess.Principal.HasScope(fleetcore.ScopeFleetBreakGlass)) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required live or break-glass scope")
		return
	}

	var body struct {
		ProtocolProfile             string `json:"protocol_profile"`
		AccessMode                  string `json:"access_mode"`
		ExpectedWorkspaceGeneration uint64 `json:"expected_workspace_generation"`
		ExpectedSlotGeneration      uint64 `json:"expected_slot_generation"`
		Reason                      string `json:"reason"`
		TicketID                    string `json:"ticket_id"`
	}
	if err := decodeStrictActionJSON(r, map[string]bool{
		"protocol_profile":              true,
		"access_mode":                   true,
		"expected_workspace_generation": true,
		"expected_slot_generation":      true,
		"reason":                        true,
		"ticket_id":                     true,
	}, &body); err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
		return
	}
	reason, err := fleetcore.ValidateAuditReason(body.Reason)
	if err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
		return
	}
	mode := fleetcore.AccessModeView
	allowControl := false
	capName := "live"
	if body.AccessMode != "" && body.AccessMode != string(fleetcore.AccessModeView) {
		if body.AccessMode != string(fleetcore.AccessModeControl) {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_MODE", "access_mode must be view or control")
			return
		}
		if !s.caps.LiveAllowTakeover || !sess.Principal.HasScope(fleetcore.ScopeFleetTakeover) {
			s.observeOutcome("forbidden")
			writeJSONError(w, http.StatusForbidden, "FLEET_TAKEOVER_FORBIDDEN", "human takeover is disabled or caller lacks fleet:takeover scope")
			return
		}
		mode = fleetcore.AccessModeControl
		allowControl = true
		capName = "takeover"
	}

	bg, ok := s.verifyBreakGlass(w, r, sess, s.caps.LiveRequireBreakGlass, capName, "slot.live_session.open", wsRef, slotRef, "", reason, body.TicketID)
	if !ok {
		return
	}
	if !s.recordDurableCapabilityIntent(w, fleetcore.AuditEntry{
		ActorSubject:        sess.Principal.Subject,
		ApproverSubject:     bg.ApproverID,
		ApprovalDigest:      bg.ApprovalDigest,
		Capability:          capName,
		Action:              "slot.live_session.open",
		ResourceRef:         wsRef,
		SlotRef:             slotRef,
		WorkspaceGeneration: body.ExpectedWorkspaceGeneration,
		SlotGeneration:      body.ExpectedSlotGeneration,
		Reason:              reason,
		TicketID:            bg.TicketID,
	}) {
		return
	}

	summary, err := s.live.IssueLiveSession(r.Context(), fleetcore.LiveSessionRequest{
		FleetSessionID:       sess.SessionKey,
		WorkspaceRef:         wsRef,
		SlotRef:              slotRef,
		ActorSubject:         sess.Principal.Subject,
		TicketID:             bg.TicketID,
		ProtocolProfile:      body.ProtocolProfile,
		AccessMode:           mode,
		AllowControl:         allowControl,
		ExpectedWorkspaceGen: body.ExpectedWorkspaceGeneration,
		ExpectedSlotGen:      body.ExpectedSlotGeneration,
	})
	if err != nil {
		s.audit.Record(fleetcore.AuditEntry{
			ActorSubject:        sess.Principal.Subject,
			ApproverSubject:     bg.ApproverID,
			ApprovalDigest:      bg.ApprovalDigest,
			Capability:          capName,
			Action:              "slot.live_session.open",
			ResourceRef:         wsRef,
			SlotRef:             slotRef,
			WorkspaceGeneration: body.ExpectedWorkspaceGeneration,
			SlotGeneration:      body.ExpectedSlotGeneration,
			Reason:              reason,
			TicketID:            bg.TicketID,
			Outcome:             "failed",
			ErrorCategory:       fleetcore.NormalizeErrorCategory(err.Error()),
		})
		s.writeCapabilityError(w, err)
		return
	}

	if !s.isSessionKeyActive(sess.SessionKey) {
		_ = s.live.RevokeLiveSession(context.WithoutCancel(r.Context()), sess.SessionKey, sess.Principal.Subject, summary.SessionID)
		s.observeOutcome("unauthenticated")
		writeJSONError(w, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "fleet session expired or revoked during live session creation")
		return
	}

	// C-02: Commit durable audit record strictly BEFORE returning live session credentials;
	// if durable audit persistence fails, immediately revoke the just-minted live session!
	if _, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
		ActorSubject:        sess.Principal.Subject,
		ApproverSubject:     bg.ApproverID,
		ApprovalDigest:      bg.ApprovalDigest,
		Capability:          capName,
		Action:              "slot.live_session.open",
		ResourceRef:         wsRef,
		SlotRef:             slotRef,
		SessionID:           summary.SessionID,
		WorkspaceGeneration: body.ExpectedWorkspaceGeneration,
		SlotGeneration:      body.ExpectedSlotGeneration,
		Reason:              reason,
		TicketID:            bg.TicketID,
		Outcome:             "succeeded",
	}); !auditOK {
		_ = s.live.RevokeLiveSession(r.Context(), sess.SessionKey, sess.Principal.Subject, summary.SessionID)
		return
	}
	s.observeOutcome("ok")
	writeJSON(w, http.StatusCreated, summary)
}

func (s *Server) handleLiveSessionRoute(w http.ResponseWriter, r *http.Request, sess SessionRecord) {
	if !s.caps.LiveEnabled || s.live == nil {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.live is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetLive) || (s.caps.LiveRequireBreakGlass && !sess.Principal.HasScope(fleetcore.ScopeFleetBreakGlass)) {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required live scope")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/live-sessions/")
	parts := strings.Split(rest, "/")
	sessionID := parts[0]
	if !fleetcore.IsValidLiveSessionID(sessionID) {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid live session id")
		return
	}

	switch {
	case len(parts) == 2 && parts[1] == "ws":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			s.observeOutcome("method_not_allowed")
			writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "GET WebSocket upgrade is required")
			return
		}
		if !s.requireNoQuery(w, r) {
			return
		}
		if !s.hasExactOrigin(r) {
			s.observeOutcome("forbidden")
			writeJSONError(w, http.StatusForbidden, "FLEET_ORIGIN_REJECTED", "exact Origin header is required for live WebSocket")
			return
		}
		if err := s.live.ServeLiveWebSocket(w, r, sess.SessionKey, sess.Principal.Subject, sessionID); err != nil {
			s.writeCapabilityError(w, err)
		}

	case len(parts) == 2 && parts[1] == "mode":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			s.observeOutcome("method_not_allowed")
			writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
			return
		}
		if !s.requireNoQuery(w, r) || !s.requireOriginAndCSRF(w, r, sess) {
			return
		}
		var body struct {
			AccessMode string `json:"access_mode"`
			Reason     string `json:"reason"`
			TicketID   string `json:"ticket_id"`
		}
		if err := decodeStrictActionJSON(r, map[string]bool{
			"access_mode": true,
			"reason":      true,
			"ticket_id":   true,
		}, &body); err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
			return
		}
		reason, err := fleetcore.ValidateAuditReason(body.Reason)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
			return
		}
		targetMode := fleetcore.AccessMode(body.AccessMode)
		if targetMode != fleetcore.AccessModeView && targetMode != fleetcore.AccessModeControl {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_MODE", "access_mode must be view or control")
			return
		}
		// H-18: Only takeover elevation (control) requires healthy audit ledger;
		// emergency downgrade back to view must never be blocked by an audit fault!
		if targetMode == fleetcore.AccessModeControl && s.audit != nil && !s.audit.Healthy() {
			s.observeOutcome("error")
			writeJSONError(w, http.StatusServiceUnavailable, "FLEET_AUDIT_UNAVAILABLE", "durable audit ledger is unavailable")
			return
		}
		// C-01: Resolve the exact target (wsRef, slotRef) bound to this live
		// session BEFORE checking Break-Glass so a ticket for another resource
		// can never elevate this session!
		wsRef, slotRef, found := s.live.ResolveLiveSessionTarget(sess.SessionKey, sess.Principal.Subject, sessionID)
		if !found {
			s.observeOutcome("not_found")
			writeJSONError(w, http.StatusNotFound, "FLEET_NOT_FOUND", "target resource not found")
			return
		}
		allowControl := false
		var bg fleetcore.VerifiedBreakGlassTicket
		if targetMode == fleetcore.AccessModeControl {
			if !s.caps.LiveAllowTakeover || !sess.Principal.HasScope(fleetcore.ScopeFleetTakeover) {
				s.observeOutcome("forbidden")
				writeJSONError(w, http.StatusForbidden, "FLEET_TAKEOVER_FORBIDDEN", "human takeover is disabled or caller lacks fleet:takeover scope")
				return
			}
			allowControl = true
			// M1 + ADR 0064 + C-01: Validate Break-Glass ticket bound strictly to
			// (wsRef, slotRef) on takeover elevation only (M-08: downgrading back
			// to view does not consume or re-verify a single-use ticket).
			var ok bool
			bg, ok = s.verifyBreakGlass(w, r, sess, s.caps.LiveRequireBreakGlass, "takeover", "slot.live_session.mode_"+string(targetMode), wsRef, slotRef, "", reason, body.TicketID)
			if !ok {
				return
			}
			if !s.recordDurableCapabilityIntent(w, fleetcore.AuditEntry{
				ActorSubject:    sess.Principal.Subject,
				ApproverSubject: bg.ApproverID,
				ApprovalDigest:  bg.ApprovalDigest,
				Capability:      "takeover",
				Action:          "slot.live_session.mode_" + string(targetMode),
				ResourceRef:     wsRef,
				SlotRef:         slotRef,
				SessionID:       sessionID,
				Reason:          reason,
				TicketID:        bg.TicketID,
			}) {
				return
			}
		} else if s.audit != nil && s.audit.Healthy() {
			s.audit.Record(fleetcore.AuditEntry{
				ActorSubject: sess.Principal.Subject,
				Capability:   "takeover",
				Action:       "slot.live_session.mode_view",
				ResourceRef:  wsRef,
				SlotRef:      slotRef,
				SessionID:    sessionID,
				Reason:       reason,
				Outcome:      "attempted",
			})
		}
		res, err := s.live.UpdateLiveSessionMode(r.Context(), sess.SessionKey, sess.Principal.Subject, sessionID, targetMode, allowControl, bg.TicketID)
		if err != nil {
			if s.audit != nil {
				s.audit.Record(fleetcore.AuditEntry{
					ActorSubject:    sess.Principal.Subject,
					ApproverSubject: bg.ApproverID,
					ApprovalDigest:  bg.ApprovalDigest,
					Capability:      "takeover",
					Action:          "slot.live_session.mode_" + string(targetMode),
					ResourceRef:     wsRef,
					SlotRef:         slotRef,
					SessionID:       sessionID,
					Reason:          reason,
					TicketID:        bg.TicketID,
					Outcome:         "failed",
					ErrorCategory:   fleetcore.NormalizeErrorCategory(err.Error()),
				})
			}
			s.writeCapabilityError(w, err)
			return
		}
		auditTicket := res.TicketID
		if auditTicket == "" {
			auditTicket = bg.TicketID
		}
		if targetMode == fleetcore.AccessModeControl {
			if _, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
				ActorSubject:    sess.Principal.Subject,
				ApproverSubject: bg.ApproverID,
				ApprovalDigest:  bg.ApprovalDigest,
				Capability:      "takeover",
				Action:          "slot.live_session.mode_" + string(targetMode),
				ResourceRef:     wsRef,
				SlotRef:         slotRef,
				SessionID:       sessionID,
				Reason:          reason,
				TicketID:        auditTicket,
				Outcome:         "succeeded",
			}); !auditOK {
				if _, downErr := s.live.UpdateLiveSessionMode(r.Context(), sess.SessionKey, sess.Principal.Subject, sessionID, fleetcore.AccessModeView, false, ""); downErr != nil {
					_ = s.live.RevokeLiveSession(r.Context(), sess.SessionKey, sess.Principal.Subject, sessionID)
				}
				return
			}
		} else if s.audit != nil {
			if _, err := s.audit.RecordStrict(fleetcore.AuditEntry{
				ActorSubject: sess.Principal.Subject,
				Capability:   "takeover",
				Action:       "slot.live_session.mode_view",
				ResourceRef:  wsRef,
				SlotRef:      slotRef,
				SessionID:    sessionID,
				Reason:       reason,
				TicketID:     auditTicket,
				Outcome:      "succeeded",
			}); err != nil && s.onError != nil {
				s.onError("fleet_audit_downgrade_failed")
			}
		}
		s.observeOutcome("ok")
		writeJSON(w, http.StatusOK, res)

	case len(parts) == 1:
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			s.observeOutcome("method_not_allowed")
			writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "DELETE is required")
			return
		}
		// H-18: Emergency Live revocation must succeed even if audit ledger faulted.
		if !s.requireNoQuery(w, r) || !s.requireOriginAndCSRF(w, r, sess) {
			return
		}
		if err := validateEmptyOrEmptyJSONBody(w, r); err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", "DELETE live session body must be empty or {}")
			return
		}
		if err := s.live.RevokeLiveSession(r.Context(), sess.SessionKey, sess.Principal.Subject, sessionID); err != nil {
			s.writeCapabilityError(w, err)
			return
		}
		if s.audit != nil {
			if _, err := s.audit.RecordStrict(fleetcore.AuditEntry{
				ActorSubject: sess.Principal.Subject,
				Capability:   "live",
				Action:       "slot.live_session.revoke",
				SessionID:    sessionID,
				Outcome:      "succeeded",
			}); err != nil && s.onError != nil {
				s.onError("fleet_audit_revoke_failed")
			}
		}
		s.observeOutcome("ok")
		w.WriteHeader(http.StatusNoContent)

	default:
		s.observeOutcome("not_found")
		writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
	}
}

// --- Phase 2B: Seekable WebM Recording Control & Audited Playback ---

func (s *Server) handleSlotRecordingsList(w http.ResponseWriter, r *http.Request, sess SessionRecord, wsRef, slotRef string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "GET/HEAD is required")
		return
	}
	if !s.caps.PlaybackEnabled || s.recordings == nil {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.playback is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetPlayback) || (s.caps.PlaybackRequireBreakGlass && !sess.Principal.HasScope(fleetcore.ScopeFleetBreakGlass)) {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required playback or break-glass scope")
		return
	}
	q, err := parseStrictRawQuery(r.URL.RawQuery)
	if err != nil || !onlyQueryParams(q, "limit") {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid recordings query")
		return
	}
	limit := 50
	if q.Has("limit") {
		n, convErr := strconv.Atoi(q.Get("limit"))
		if q.Get("limit") == "" || convErr != nil || n < 1 || n > 100 {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid limit")
			return
		}
		limit = n
	}
	resp, err := s.recordings.ListSlotRecordings(r.Context(), wsRef, slotRef, limit)
	if err != nil {
		s.writeCapabilityError(w, err)
		return
	}
	s.observeOutcome("ok")
	writeJSONOrHead(w, r.Method, http.StatusOK, resp)
}

func (s *Server) handleSlotRecordingStart(w http.ResponseWriter, r *http.Request, sess SessionRecord, wsRef, slotRef string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
		return
	}
	if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
		return
	}
	if !s.caps.PlaybackEnabled || !s.caps.PlaybackAllowControl || s.recordings == nil {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.playback.allow_control is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetPlayback) || !sess.Principal.HasScope(fleetcore.ScopeFleetOps) || (s.caps.PlaybackRequireBreakGlass && !sess.Principal.HasScope(fleetcore.ScopeFleetBreakGlass)) {
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required playback and ops scopes")
		return
	}
	var body struct {
		ExpectedWorkspaceGeneration uint64 `json:"expected_workspace_generation"`
		ExpectedSlotGeneration      uint64 `json:"expected_slot_generation"`
		Reason                      string `json:"reason"`
		TicketID                    string `json:"ticket_id"`
	}
	if err := decodeStrictActionJSON(r, map[string]bool{
		"expected_workspace_generation": true,
		"expected_slot_generation":      true,
		"reason":                        true,
		"ticket_id":                     true,
	}, &body); err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
		return
	}
	reason, err := fleetcore.ValidateAuditReason(body.Reason)
	if err != nil {
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
		return
	}
	bg, ok := s.verifyBreakGlass(w, r, sess, s.caps.PlaybackRequireBreakGlass, "playback", "slot.recording.start", wsRef, slotRef, "", reason, body.TicketID)
	if !ok {
		return
	}
	if !s.recordDurableCapabilityIntent(w, fleetcore.AuditEntry{
		ActorSubject:        sess.Principal.Subject,
		ApproverSubject:     bg.ApproverID,
		ApprovalDigest:      bg.ApprovalDigest,
		Capability:          "playback",
		Action:              "slot.recording.start",
		ResourceRef:         wsRef,
		SlotRef:             slotRef,
		WorkspaceGeneration: body.ExpectedWorkspaceGeneration,
		SlotGeneration:      body.ExpectedSlotGeneration,
		Reason:              reason,
		TicketID:            bg.TicketID,
	}) {
		return
	}
	summary, err := s.recordings.StartSlotRecording(r.Context(), wsRef, slotRef, body.ExpectedWorkspaceGeneration, body.ExpectedSlotGeneration)
	if err != nil {
		s.audit.Record(fleetcore.AuditEntry{
			ActorSubject:    sess.Principal.Subject,
			ApproverSubject: bg.ApproverID,
			ApprovalDigest:  bg.ApprovalDigest,
			Capability:      "playback",
			Action:          "slot.recording.start",
			ResourceRef:     wsRef,
			SlotRef:         slotRef,
			Reason:          reason,
			TicketID:        bg.TicketID,
			Outcome:         "failed",
			ErrorCategory:   fleetcore.NormalizeErrorCategory(err.Error()),
		})
		s.writeCapabilityError(w, err)
		return
	}
	if _, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
		ActorSubject:    sess.Principal.Subject,
		ApproverSubject: bg.ApproverID,
		ApprovalDigest:  bg.ApprovalDigest,
		Capability:      "playback",
		Action:          "slot.recording.start",
		ResourceRef:     wsRef,
		SlotRef:         slotRef,
		RecordingRef:    summary.RecordingRef,
		Reason:          reason,
		TicketID:        bg.TicketID,
		Outcome:         "succeeded",
	}); !auditOK {
		return
	}
	s.observeOutcome("ok")
	writeJSON(w, http.StatusCreated, summary)
}

func (s *Server) handleRecordingItemRoute(w http.ResponseWriter, r *http.Request, sess SessionRecord) {
	if !s.caps.PlaybackEnabled || s.recordings == nil {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "fleet.capabilities.playback is disabled")
		return
	}
	if !sess.Principal.HasScope(fleetcore.ScopeFleetPlayback) || (s.caps.PlaybackRequireBreakGlass && !sess.Principal.HasScope(fleetcore.ScopeFleetBreakGlass)) {
		s.observeOutcome("forbidden")
		writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_FORBIDDEN", "caller lacks required playback or break-glass scope")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/recordings/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || !fleetcore.IsValidRecordingRef(parts[0]) {
		s.observeOutcome("bad_request")
		writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid opaque recording_ref")
		return
	}
	recRef, sub := parts[0], parts[1]

	switch sub {
	case "playback-grants":
		// H4: Explicit audited Break-Glass/reason authorization POST before GET/Range video streaming.
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			s.observeOutcome("method_not_allowed")
			writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
			return
		}
		if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
			return
		}
		var body struct {
			Reason   string `json:"reason"`
			TicketID string `json:"ticket_id"`
		}
		if err := decodeStrictActionJSON(r, map[string]bool{"reason": true, "ticket_id": true}, &body); err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
			return
		}
		reason, err := fleetcore.ValidateAuditReason(body.Reason)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
			return
		}
		bg, ok := s.verifyBreakGlass(w, r, sess, s.caps.PlaybackRequireBreakGlass, "playback", "slot.recording.playback_grant", "", "", recRef, reason, body.TicketID)
		if !ok {
			return
		}
		grantID, err := randomToken(s.random)
		if err != nil {
			s.observeOutcome("error")
			writeJSONError(w, http.StatusInternalServerError, "FLEET_INTERNAL_ERROR", "failed to mint playback grant")
			return
		}
		// C-02: Persist durable audit record BEFORE publishing the playback grant!
		if _, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
			ActorSubject:    sess.Principal.Subject,
			ApproverSubject: bg.ApproverID,
			ApprovalDigest:  bg.ApprovalDigest,
			Capability:      "playback",
			Action:          "slot.recording.playback_grant",
			RecordingRef:    recRef,
			Reason:          reason,
			TicketID:        bg.TicketID,
			Outcome:         "succeeded",
		}); !auditOK {
			return
		}
		now := s.clock().UTC()
		exp := now.Add(defaultPlaybackGrantTTL)
		key := playbackGrantKey{sessionKey: sess.SessionKey, actorSubject: sess.Principal.Subject, recordingRef: recRef}

		s.playbackMu.Lock()
		for k, g := range s.playbackGrants {
			if !now.Before(g.expiresAt) {
				delete(s.playbackGrants, k)
			}
		}
		if _, exists := s.playbackGrants[key]; !exists && len(s.playbackGrants) >= maxStoredPlaybackGrants {
			s.playbackMu.Unlock()
			s.observeOutcome("overloaded")
			writeJSONError(w, http.StatusTooManyRequests, "FLEET_RATE_LIMITED", "playback grant capacity exceeded")
			return
		}
		if !s.isSessionKeyActive(sess.SessionKey) {
			s.playbackMu.Unlock()
			s.observeOutcome("unauthenticated")
			writeJSONError(w, http.StatusUnauthorized, "FLEET_UNAUTHENTICATED", "fleet session expired or revoked during playback grant")
			return
		}
		if old := s.playbackGrants[key]; old != nil {
			old.revoke()
		}
		gCtx, gCancel := context.WithCancel(context.Background())
		ttl := exp.Sub(now)
		if ttl < time.Millisecond {
			ttl = time.Millisecond
		}
		gTimer := time.AfterFunc(ttl, gCancel)
		s.playbackGrants[key] = &playbackGrant{
			grantID:   "pbg_" + grantID[:24],
			reason:    reason,
			ticketID:  bg.TicketID,
			expiresAt: exp,
			ctx:       gCtx,
			cancel:    gCancel,
			timer:     gTimer,
		}
		storedID := s.playbackGrants[key].grantID
		s.playbackMu.Unlock()

		s.observeOutcome("ok")
		writeJSON(w, http.StatusCreated, fleetcore.PlaybackGrantSummary{
			GrantID:      storedID,
			RecordingRef: recRef,
			VideoPath:    "/api/v1/recordings/" + recRef + "/video",
			ExpiresAt:    exp,
		})

	case "finalize":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			s.observeOutcome("method_not_allowed")
			writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "POST is required")
			return
		}
		if !s.requireNoQuery(w, r) || !s.requireMutatingHeaders(w, r, sess) {
			return
		}
		if !s.caps.PlaybackAllowControl || !sess.Principal.HasScope(fleetcore.ScopeFleetOps) {
			s.observeOutcome("forbidden")
			writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "recording control is disabled or caller lacks fleet:ops scope")
			return
		}
		var body struct {
			Reason   string `json:"reason"`
			TicketID string `json:"ticket_id"`
		}
		if err := decodeStrictActionJSON(r, map[string]bool{"reason": true, "ticket_id": true}, &body); err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_BODY", err.Error())
			return
		}
		reason, err := fleetcore.ValidateAuditReason(body.Reason)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONError(w, http.StatusBadRequest, "FLEET_REASON_REQUIRED", err.Error())
			return
		}
		bg, ok := s.verifyBreakGlass(w, r, sess, s.caps.PlaybackRequireBreakGlass, "playback", "slot.recording.finalize", "", "", recRef, reason, body.TicketID)
		if !ok {
			return
		}
		if !s.recordDurableCapabilityIntent(w, fleetcore.AuditEntry{
			ActorSubject:    sess.Principal.Subject,
			ApproverSubject: bg.ApproverID,
			ApprovalDigest:  bg.ApprovalDigest,
			Capability:      "playback",
			Action:          "slot.recording.finalize",
			RecordingRef:    recRef,
			Reason:          reason,
			TicketID:        bg.TicketID,
		}) {
			return
		}
		summary, acceptedAsync, err := s.recordings.FinalizeRecording(r.Context(), recRef)
		if err != nil {
			s.audit.Record(fleetcore.AuditEntry{
				ActorSubject:    sess.Principal.Subject,
				ApproverSubject: bg.ApproverID,
				ApprovalDigest:  bg.ApprovalDigest,
				Capability:      "playback",
				Action:          "slot.recording.finalize",
				RecordingRef:    recRef,
				Reason:          reason,
				TicketID:        bg.TicketID,
				Outcome:         "failed",
				ErrorCategory:   fleetcore.NormalizeErrorCategory(err.Error()),
			})
			s.writeCapabilityError(w, err)
			return
		}
		if _, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
			ActorSubject:    sess.Principal.Subject,
			ApproverSubject: bg.ApproverID,
			ApprovalDigest:  bg.ApprovalDigest,
			Capability:      "playback",
			Action:          "slot.recording.finalize",
			ResourceRef:     summary.ResourceRef,
			SlotRef:         summary.SlotRef,
			RecordingRef:    recRef,
			Reason:          reason,
			TicketID:        bg.TicketID,
			Outcome:         "succeeded",
		}); !auditOK {
			return
		}
		status := http.StatusOK
		if acceptedAsync {
			status = http.StatusAccepted
		}
		s.observeOutcome("ok")
		writeJSON(w, status, fleetcore.RecordingFinalizeResponse{
			Recording:     summary,
			AcceptedAsync: acceptedAsync,
		})

	case "video":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			s.observeOutcome("method_not_allowed")
			writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "GET/HEAD is required")
			return
		}
		if !s.requireNoQuery(w, r) {
			return
		}
		// H4: Require an active session-bound playback grant minted via POST /playback-grants.
		key := playbackGrantKey{sessionKey: sess.SessionKey, actorSubject: sess.Principal.Subject, recordingRef: recRef}
		now := s.clock().UTC()
		s.playbackMu.Lock()
		grant, ok := s.playbackGrants[key]
		if !ok || !now.Before(grant.expiresAt) || (grant.ctx != nil && grant.ctx.Err() != nil) {
			if ok {
				grant.revoke()
				delete(s.playbackGrants, key)
			}
			s.playbackMu.Unlock()
			s.observeOutcome("forbidden")
			writeJSONErrorForMethod(w, r.Method, http.StatusForbidden, "FLEET_PLAYBACK_GRANT_REQUIRED", "authorize playback via POST /api/v1/recordings/{ref}/playback-grants first")
			return
		}
		grantReason := grant.reason
		grantTicket := grant.ticketID
		grantCtx := grant.ctx
		s.playbackMu.Unlock()

		streamCtx, streamCancel := context.WithCancel(r.Context())
		defer streamCancel()
		if grantCtx != nil {
			stopCancel := context.AfterFunc(grantCtx, streamCancel)
			defer stopCancel()
		}

		stream, err := s.recordings.OpenRecordingVideo(streamCtx, recRef)
		if err != nil {
			s.audit.Record(fleetcore.AuditEntry{
				ActorSubject:  sess.Principal.Subject,
				Capability:    "playback",
				Action:        "slot.recording.playback_stream",
				RecordingRef:  recRef,
				Reason:        grantReason,
				TicketID:      grantTicket,
				Outcome:       "failed",
				ErrorCategory: fleetcore.NormalizeErrorCategory(err.Error()),
			})
			s.writeCapabilityError(w, err)
			return
		}
		defer func() {
			if stream.Close != nil {
				_ = stream.Close()
			}
		}()

		// Extend write deadline cleanly for bounded Range streaming.
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(60 * time.Second))

		// C-02 + H4: Serialize first-delivery audit commit under the grant's
		// own mutex BEFORE serving ANY video bytes so concurrent Range GETs
		// cannot race past an uncommitted or failed durable audit write!
		if r.Method == http.MethodGet {
			grant.auditMu.Lock()
			if !grant.streamAudited {
				if _, auditOK := s.recordAuditStrict(w, fleetcore.AuditEntry{
					ActorSubject: sess.Principal.Subject,
					Capability:   "playback",
					Action:       "slot.recording.playback_stream",
					RecordingRef: recRef,
					Reason:       grantReason,
					TicketID:     grantTicket,
					Outcome:      "succeeded",
				}); !auditOK {
					grant.auditMu.Unlock()
					return
				}
				grant.streamAudited = true
			}
			grant.auditMu.Unlock()
		}

		ct := stream.ContentType
		if ct == "" {
			ct = "video/webm"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Accept-Ranges", "bytes")
		s.observeOutcome("ok")
		http.ServeContent(w, r, recRef+".webm", stream.ModTime, &ctxReadSeeker{ctx: streamCtx, rs: stream.Reader})

	default:
		s.observeOutcome("not_found")
		writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
	}
}

func (s *Server) writeCapabilityError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fleetcore.ErrCapabilityDisabled):
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_CAPABILITY_DISABLED", "capability is disabled")
	case errors.Is(err, fleetcore.ErrForbiddenAction), errors.Is(err, fleetcore.ErrPlaybackUnauthorized):
		s.observeOutcome("forbidden")
		writeJSONError(w, http.StatusForbidden, "FLEET_FORBIDDEN", "action is forbidden")
	case errors.Is(err, fleetcore.ErrTicketInvalid):
		s.observeOutcome("unauthenticated")
		writeJSONError(w, http.StatusUnauthorized, "FLEET_TICKET_INVALID", "live connection ticket is invalid, expired, or consumed")
	case errors.Is(err, fleetcore.ErrNotFound), errors.Is(err, fleetcore.ErrLiveSessionNotFound):
		s.observeOutcome("not_found")
		writeJSONError(w, http.StatusNotFound, "FLEET_NOT_FOUND", "target resource not found")
	case errors.Is(err, fleetcore.ErrGenerationConflict):
		s.observeOutcome("conflict")
		writeJSONError(w, http.StatusConflict, "FLEET_GENERATION_CONFLICT", "resource generation mismatch; refresh and retry")
	case errors.Is(err, fleetcore.ErrUnsupportedSlot):
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusUnprocessableEntity, "FLEET_SLOT_UNSUPPORTED", "target slot does not support this capability")
	case errors.Is(err, fleetcore.ErrRateLimited):
		s.observeOutcome("overloaded")
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "FLEET_RATE_LIMITED", "capability rate or concurrency limit exceeded")
	case errors.Is(err, fleetcore.ErrInvalidFilter):
		s.observeOutcome("bad_request")
		writeJSONError(w, http.StatusBadRequest, "FLEET_INVALID_INPUT", "invalid capability parameter")
	default:
		s.observeOutcome("error")
		writeJSONError(w, http.StatusInternalServerError, "FLEET_CAPABILITY_ERROR", "capability operation failed")
	}
}

type ctxReadSeeker struct {
	ctx context.Context
	rs  io.ReadSeeker
}

func (c *ctxReadSeeker) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.rs.Read(p)
}

func (c *ctxReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.rs.Seek(offset, whence)
}

package solocontrol

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/fleet"
)

const fleetTicketSubprotocolPrefix = "fleet-ticket."

// CaptureSlotFrame captures a single on-demand sanitized frame for one slot
// (zero background thumbnail walls).
func (c *Controller) CaptureSlotFrame(ctx context.Context, req fleet.FramePreviewRequest) (fleet.FramePreviewResult, error) {
	ws, sl, ok, err := c.resolveSlot(ctx, req.WorkspaceRef, req.SlotRef)
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	if !ok {
		return fleet.FramePreviewResult{}, fleet.ErrNotFound
	}
	// H11: Enforce caller-supplied generation fences end-to-end when non-zero.
	if req.ExpectedWorkspaceGen > 0 && ws.Generation != req.ExpectedWorkspaceGen {
		return fleet.FramePreviewResult{}, fleet.ErrGenerationConflict
	}
	if req.ExpectedSlotGen > 0 && sl.SlotGeneration != req.ExpectedSlotGen {
		return fleet.FramePreviewResult{}, fleet.ErrGenerationConflict
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = composable.FrameFormatPNG
	}
	if format != composable.FrameFormatPNG && format != composable.FrameFormatWebP {
		return fleet.FramePreviewResult{}, fleet.ErrInvalidFilter
	}
	expWSGen := ws.Generation
	if req.ExpectedWorkspaceGen > 0 {
		expWSGen = req.ExpectedWorkspaceGen
	}
	expSlotGen := sl.SlotGeneration
	if req.ExpectedSlotGen > 0 {
		expSlotGen = req.ExpectedSlotGen
	}
	captured, err := c.manager.CaptureSlotFrameForTenant(ctx, ws.TenantID, ws.ID, composable.Capability(sl.CapabilityID), composable.CaptureFrameOptions{
		ExpectedWorkspaceGeneration: expWSGen,
		ExpectedSlotGeneration:      expSlotGen,
		Format:                      format,
		MaxWidth:                    req.MaxWidth,
	})
	if err != nil {
		return fleet.FramePreviewResult{}, mapComposableError(err)
	}
	return fleet.FramePreviewResult{
		ContentType: captured.ContentType,
		Data:        captured.Data,
		Width:       captured.Width,
		Height:      captured.Height,
		Surface:     captured.Surface,
		CapturedAt:  captured.CapturedAt,
	}, nil
}

// IssueLiveSession mints a short-lived, single-use live observation (or fenced
// takeover) session strictly bound to (FleetSessionID, ActorSubject) while
// verifying per-slot ObservationFeatures (H1, H2, H3, H7, M2).
func (c *Controller) IssueLiveSession(ctx context.Context, req fleet.LiveSessionRequest) (fleet.LiveSessionSummary, error) {
	if c.liveSrv == nil {
		return fleet.LiveSessionSummary{}, fleet.ErrCapabilityDisabled
	}
	if req.FleetSessionID == "" || req.ActorSubject == "" {
		return fleet.LiveSessionSummary{}, fleet.ErrForbiddenAction
	}
	ws, sl, ok, err := c.resolveSlot(ctx, req.WorkspaceRef, req.SlotRef)
	if err != nil {
		return fleet.LiveSessionSummary{}, err
	}
	if !ok {
		return fleet.LiveSessionSummary{}, fleet.ErrNotFound
	}
	if req.ExpectedWorkspaceGen > 0 && ws.Generation != req.ExpectedWorkspaceGen {
		return fleet.LiveSessionSummary{}, fleet.ErrGenerationConflict
	}
	if req.ExpectedSlotGen > 0 && sl.SlotGeneration != req.ExpectedSlotGen {
		return fleet.LiveSessionSummary{}, fleet.ErrGenerationConflict
	}
	if sl.State != composable.SlotReady {
		return fleet.LiveSessionSummary{}, fleet.ErrUnsupportedSlot
	}

	// H7: Enforce per-slot ObservationFeatures rather than server-global flags.
	capID := composable.Capability(sl.CapabilityID)
	features, specOK := c.manager.ObservationFeaturesForCapability(capID)
	if !specOK {
		return fleet.LiveSessionSummary{}, fleet.ErrUnsupportedSlot
	}
	proto, livePath, err := c.selectLiveProtocol(req.ProtocolProfile, features)
	if err != nil {
		return fleet.LiveSessionSummary{}, err
	}

	accessMode := composable.AccessModeView
	allowControl := false
	takeover := false
	if req.AccessMode == fleet.AccessModeControl && req.AllowControl {
		if !features.HumanControl {
			return fleet.LiveSessionSummary{}, fleet.ErrUnsupportedSlot
		}
		accessMode = composable.AccessModeControl
		allowControl = true
		takeover = true
	}

	ticketTTL := req.TicketTTLSeconds
	if ticketTTL <= 0 || ticketTTL > 60 {
		ticketTTL = c.defaultTicketTTL
	}
	leaseTTL := req.ControlLeaseTTLSeconds
	if leaseTTL <= 0 {
		leaseTTL = c.defaultLeaseTTL
	}

	connectToken, err := newConnectToken()
	if err != nil {
		return fleet.LiveSessionSummary{}, err
	}
	sessionID := newLiveSessionID()

	// M2: Reserve Fleet session capacity BEFORE calling liveSrv.IssueConnection
	// so capacity rejection never preempts an existing controller's lease.
	now := c.clock()
	c.liveMu.Lock()
	c.pruneInactiveSessionsLocked(now)
	if len(c.liveSessions) >= maxTrackedLiveSessions {
		c.liveMu.Unlock()
		return fleet.LiveSessionSummary{}, fleet.ErrRateLimited
	}
	placeholder := &trackedLiveSession{
		sessionID:      sessionID,
		fleetSessionID: req.FleetSessionID,
		actorSubject:   req.ActorSubject,
	}
	c.liveSessions[sessionID] = placeholder
	if c.sessionsByFleet[req.FleetSessionID] == nil {
		c.sessionsByFleet[req.FleetSessionID] = make(map[string]struct{})
	}
	c.sessionsByFleet[req.FleetSessionID][sessionID] = struct{}{}
	c.liveMu.Unlock()

	issued, err := c.liveSrv.IssueConnection(live.IssueConnectionRequest{
		TenantID:               ws.TenantID,
		Subject:                "fleet:" + req.ActorSubject,
		WorkspaceID:            ws.ID,
		WorkspaceGeneration:    ws.Generation,
		Capability:             capID,
		SlotID:                 sl.SlotID,
		SlotGeneration:         sl.SlotGeneration,
		ProtocolProfile:        proto,
		AccessMode:             accessMode,
		AllowControl:           allowControl,
		ExpiresInSeconds:       ticketTTL,
		ControlLeaseTTLSeconds: leaseTTL,
		Takeover:               takeover,
	})
	if err != nil {
		c.liveMu.Lock()
		c.deleteTrackedSessionLocked(sessionID)
		c.liveMu.Unlock()
		return fleet.LiveSessionSummary{}, mapLiveError(err)
	}

	c.liveMu.Lock()
	if cur, exists := c.liveSessions[sessionID]; exists {
		cur.connectionID = issued.ConnectionID
		cur.controlLeaseID = issued.ControlLeaseID
		cur.tenantID = ws.TenantID
		cur.ticketID = req.TicketID
		cur.wsRef = req.WorkspaceRef
		cur.slotRef = req.SlotRef
		cur.slotID = sl.SlotID
		cur.slotGen = sl.SlotGeneration
		cur.protocol = issued.ProtocolProfile
		cur.livePath = livePath
		cur.connectToken = connectToken
		cur.rawTicket = issued.ConnectionTicket
		cur.ticketExpiresAt = issued.ExpiresAt
	} else {
		// Fleet session was revoked concurrently while IssueConnection was in flight!
		c.liveMu.Unlock()
		if issued.ControlLeaseID != "" {
			_ = c.liveSrv.ReleaseControlLease(issued.ControlLeaseID, ws.TenantID, "fleet:"+req.ActorSubject)
		}
		_ = c.liveSrv.RevokeConnection(issued.ConnectionID, ws.TenantID, false)
		return fleet.LiveSessionSummary{}, fleet.ErrLiveSessionNotFound
	}
	c.liveMu.Unlock()

	return fleet.LiveSessionSummary{
		SessionID:           sessionID,
		ResourceRef:         req.WorkspaceRef,
		SlotRef:             req.SlotRef,
		ProtocolProfile:     issued.ProtocolProfile,
		AccessMode:          fleet.NormalizeAccessMode(string(issued.AccessMode)),
		SupportsDynamicMode: issued.ProtocolProfile == live.ProtocolRFB,
		ControlFence:        issued.ControlFence,
		WebSocketPath:       "/api/v1/live-sessions/" + sessionID + "/ws",
		ConnectSubprotocol:  fleetTicketSubprotocolPrefix + connectToken,
		ExpiresAt:           issued.ExpiresAt,
		IdleReclaimPaused:   true,
	}, nil
}

// pruneInactiveSessionsLocked removes only expired-unconsumed tickets and
// disconnected consumed sessions; NEVER drops active live streams (H3).
func (c *Controller) pruneInactiveSessionsLocked(now time.Time) {
	auth := c.liveSrv.Authority()
	for id, sess := range c.liveSessions {
		if sess.connectionID == "" || sess.connecting {
			continue // in-flight issuance or WS upgrade handshake
		}
		if !sess.consumed {
			if !sess.ticketExpiresAt.IsZero() && now.After(sess.ticketExpiresAt) {
				c.deleteTrackedSessionLocked(id)
			}
			continue
		}
		if auth != nil && !auth.IsConnectionActive(sess.connectionID) {
			c.deleteTrackedSessionLocked(id)
		}
	}
}

func (c *Controller) selectLiveProtocol(requested string, features composable.ObservationFeatures) (string, string, error) {
	req := strings.TrimSpace(requested)
	switch req {
	case "", "auto":
		if features.RFB && c.liveSrv.SupportsRFB() {
			return live.ProtocolRFB, "/live/rfb", nil
		}
		if features.TerminalStream && c.liveSrv.SupportsTerminal() {
			return live.ProtocolTerminal, "/live/terminal", nil
		}
		return "", "", fleet.ErrUnsupportedSlot
	case live.ProtocolTerminal:
		if !features.TerminalStream || !c.liveSrv.SupportsTerminal() {
			return "", "", fleet.ErrUnsupportedSlot
		}
		return live.ProtocolTerminal, "/live/terminal", nil
	case live.ProtocolRFB:
		if !features.RFB || !c.liveSrv.SupportsRFB() {
			return "", "", fleet.ErrUnsupportedSlot
		}
		return live.ProtocolRFB, "/live/rfb", nil
	default:
		return "", "", fleet.ErrUnsupportedSlot
	}
}

// ResolveLiveSessionTarget returns the exact opaque workspace and slot refs
// bound to an active live session owned by (fleetSessionID, actorSubject) so
// takeover Break-Glass verification binds strictly to the session's target (C-01).
func (c *Controller) ResolveLiveSessionTarget(fleetSessionID, actorSubject, sessionID string) (string, string, bool) {
	if c == nil || c.liveSrv == nil {
		return "", "", false
	}
	c.liveMu.Lock()
	defer c.liveMu.Unlock()
	sess, ok := c.liveSessions[sessionID]
	if !ok || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject || sess.wsRef == "" || sess.slotRef == "" {
		return "", "", false
	}
	return sess.wsRef, sess.slotRef, true
}

// UpdateLiveSessionMode switches an active Fleet RFB live session between
// read-only view and fenced human control, serializing per-session mode
// transitions, verifying strict ownership, and compensating if revoked
// concurrently (H1, H8, M1, M2).
func (c *Controller) UpdateLiveSessionMode(ctx context.Context, fleetSessionID, actorSubject, sessionID string, mode fleet.AccessMode, allowControl bool, ticketID string) (fleet.LiveModeResult, error) {
	if c.liveSrv == nil {
		return fleet.LiveModeResult{}, fleet.ErrCapabilityDisabled
	}
	c.liveMu.Lock()
	sess, ok := c.liveSessions[sessionID]
	if !ok || sess.connectionID == "" || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		c.liveMu.Unlock()
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	c.liveMu.Unlock()

	// H1: Serialize concurrent mode transitions per live session so stale
	// responses cannot overwrite newer lease IDs or race with downgrade.
	sess.modeMu.Lock()
	defer sess.modeMu.Unlock()

	c.liveMu.Lock()
	cur, stillExists := c.liveSessions[sessionID]
	if !stillExists || cur != sess || cur.connectionID == "" || cur.fleetSessionID != fleetSessionID || cur.actorSubject != actorSubject {
		c.liveMu.Unlock()
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	connID := cur.connectionID
	tenantID := cur.tenantID
	proto := cur.protocol
	origTicket := cur.ticketID
	c.liveMu.Unlock()

	// H8: Local Live Authority only supports dynamic /mode on product-rfb.v1.
	if proto != live.ProtocolRFB {
		return fleet.LiveModeResult{}, fleet.ErrUnsupportedSlot
	}
	if mode != fleet.AccessModeView && mode != fleet.AccessModeControl {
		return fleet.LiveModeResult{}, fleet.ErrInvalidFilter
	}
	targetMode := composable.AccessModeView
	takeover := false
	releaseLease := true
	if mode == fleet.AccessModeControl {
		if !allowControl {
			return fleet.LiveModeResult{}, fleet.ErrCapabilityDisabled
		}
		targetMode = composable.AccessModeControl
		takeover = true
		releaseLease = false
	}

	status, err := c.liveSrv.UpdateConnectionMode(ctx, live.UpdateConnectionModeRequest{
		ConnectionID:           connID,
		TenantID:               tenantID,
		Subject:                "fleet:" + actorSubject,
		AccessMode:             targetMode,
		AllowControl:           allowControl,
		ControlLeaseTTLSeconds: c.defaultLeaseTTL,
		Takeover:               takeover,
		ReleaseLease:           releaseLease,
	})
	if err != nil {
		return fleet.LiveModeResult{}, mapLiveError(err)
	}

	effectiveTicket := ticketID
	if effectiveTicket == "" {
		effectiveTicket = origTicket
	}
	c.liveMu.Lock()
	after, exists := c.liveSessions[sessionID]
	if !exists || after != sess {
		c.liveMu.Unlock()
		// H1: Session was revoked while mode transition was in flight —
		// immediately release any acquired lease and fail closed!
		if status.ControlLeaseID != "" {
			_ = c.liveSrv.ReleaseControlLease(status.ControlLeaseID, tenantID, "fleet:"+actorSubject)
		}
		_ = c.liveSrv.RevokeConnection(connID, tenantID, false)
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	after.controlLeaseID = status.ControlLeaseID
	if effectiveTicket != "" {
		after.ticketID = effectiveTicket
	}
	c.liveMu.Unlock()

	return fleet.LiveModeResult{
		SessionID:    sessionID,
		AccessMode:   fleet.NormalizeAccessMode(string(status.AccessMode)),
		ControlFence: status.ControlFence,
		TicketID:     effectiveTicket,
	}, nil
}

// RevokeLiveSession immediately terminates an active Fleet live connection and
// releases any held ControlLease after verifying strict ownership (H1, M2).
func (c *Controller) RevokeLiveSession(_ context.Context, fleetSessionID, actorSubject, sessionID string) error {
	if c.liveSrv == nil {
		return fleet.ErrCapabilityDisabled
	}
	c.liveMu.Lock()
	sess, ok := c.liveSessions[sessionID]
	if !ok || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		c.liveMu.Unlock()
		return fleet.ErrLiveSessionNotFound
	}
	target := snapshotRevokeTarget(sess)
	c.deleteTrackedSessionLocked(sessionID)
	c.liveMu.Unlock()

	if target.controlLeaseID != "" {
		_ = c.liveSrv.ReleaseControlLease(target.controlLeaseID, target.tenantID, "fleet:"+target.actorSubject)
	}
	err := c.liveSrv.RevokeConnection(target.connectionID, target.tenantID, false)
	if err != nil && !errors.Is(err, live.ErrNotFound) {
		return mapLiveError(err)
	}
	c.notifyMutated()
	return nil
}

// RevokeFleetSession revokes every live session and control lease bound to a
// Fleet browser session on logout, expiry, or credential revocation (H3, M2).
func (c *Controller) RevokeFleetSession(fleetSessionID string) {
	if c == nil || fleetSessionID == "" {
		return
	}
	c.liveMu.Lock()
	ids := c.sessionsByFleet[fleetSessionID]
	var toRevoke []liveRevokeTarget
	for id := range ids {
		if sess, ok := c.liveSessions[id]; ok {
			toRevoke = append(toRevoke, snapshotRevokeTarget(sess))
		}
		delete(c.liveSessions, id)
	}
	delete(c.sessionsByFleet, fleetSessionID)
	c.liveMu.Unlock()
	c.releaseTrackedLeases(toRevoke)
}

// RevokeAllSessions terminates every tracked Fleet live session and control
// lease on server shutdown (H3).
func (c *Controller) RevokeAllSessions() {
	if c == nil {
		return
	}
	c.liveMu.Lock()
	toRevoke := make([]liveRevokeTarget, 0, len(c.liveSessions))
	for _, sess := range c.liveSessions {
		toRevoke = append(toRevoke, snapshotRevokeTarget(sess))
	}
	c.liveSessions = make(map[string]*trackedLiveSession)
	c.sessionsByFleet = make(map[string]map[string]struct{})
	c.liveMu.Unlock()
	c.releaseTrackedLeases(toRevoke)
}

// ServeLiveWebSocket atomically verifies (fleetSessionID, actorSubject,
// sessionID, protocol, single-use Fleet connect token), injects the server-held
// Local Live ticket via Authorization: Ticket (never exposing it to browsers),
// and delegates the upgrade to live.Server (H2, H8).
func (c *Controller) ServeLiveWebSocket(w http.ResponseWriter, r *http.Request, fleetSessionID, actorSubject, sessionID string) error {
	if c.liveSrv == nil {
		return fleet.ErrCapabilityDisabled
	}
	clientProto, clientToken, okProto := extractFleetWSSubprotocols(r.Header.Values("Sec-WebSocket-Protocol"))
	if !okProto {
		return fleet.ErrTicketInvalid
	}

	now := c.clock()
	c.liveMu.Lock()
	sess, ok := c.liveSessions[sessionID]
	if !ok || sess.connectionID == "" || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		c.liveMu.Unlock()
		return fleet.ErrLiveSessionNotFound
	}
	if sess.consumed || (!sess.ticketExpiresAt.IsZero() && now.After(sess.ticketExpiresAt)) {
		c.liveMu.Unlock()
		return fleet.ErrTicketInvalid
	}
	if clientProto != sess.protocol || subtle.ConstantTimeCompare([]byte(clientToken), []byte(sess.connectToken)) != 1 {
		c.liveMu.Unlock()
		return fleet.ErrTicketInvalid
	}
	sess.consumed = true
	sess.connecting = true
	rawTicket := sess.rawTicket
	livePath := sess.livePath
	proto := sess.protocol
	// Wipe single-use secrets from memory immediately upon atomic consumption.
	sess.connectToken = ""
	sess.rawTicket = ""
	c.liveMu.Unlock()

	defer func() {
		c.liveMu.Lock()
		if cur, stillTracked := c.liveSessions[sessionID]; stillTracked && cur == sess {
			cur.connecting = false
		}
		c.liveMu.Unlock()
	}()

	r2 := r.Clone(r.Context())
	r2.URL.Path = livePath
	r2.URL.RawQuery = ""
	r2.Header = r.Header.Clone()
	r2.Header.Set("Sec-WebSocket-Protocol", proto)
	r2.Header.Set("Authorization", "Ticket "+rawTicket)
	r2.Header.Set("Origin", "http://"+c.liveSrv.Addr())
	c.liveSrv.ServeHTTP(w, r2)
	return nil
}

func extractFleetWSSubprotocols(headers []string) (proto, token string, ok bool) {
	if len(headers) != 1 {
		return "", "", false
	}
	parts := strings.Split(headers[0], ",")
	if len(parts) != 2 {
		return "", "", false
	}
	p0 := strings.TrimSpace(parts[0])
	p1 := strings.TrimSpace(parts[1])
	if !strings.HasPrefix(p1, fleetTicketSubprotocolPrefix) {
		return "", "", false
	}
	tok := strings.TrimPrefix(p1, fleetTicketSubprotocolPrefix)
	if p0 == "" || len(tok) < 32 || len(tok) > 128 || strings.ContainsAny(tok, " \t\r\n,") {
		return "", "", false
	}
	return p0, tok, true
}

func mapLiveError(err error) error {
	switch {
	case errors.Is(err, live.ErrNotFound):
		return fleet.ErrLiveSessionNotFound
	case errors.Is(err, live.ErrForbidden), errors.Is(err, live.ErrUnauthorized), errors.Is(err, live.ErrViewOnly):
		return fleet.ErrForbiddenAction
	case errors.Is(err, live.ErrTicketInvalid), errors.Is(err, live.ErrTicketExpired),
		errors.Is(err, live.ErrTicketConsumed), errors.Is(err, live.ErrTicketRevoked):
		return fleet.ErrTicketInvalid
	case errors.Is(err, live.ErrUnsupportedProtocol), errors.Is(err, live.ErrSlotUnavailable):
		return fleet.ErrUnsupportedSlot
	case errors.Is(err, live.ErrCapacityExceeded):
		return fleet.ErrRateLimited
	case errors.Is(err, live.ErrControlConflict), errors.Is(err, live.ErrControlStale):
		return fleet.ErrGenerationConflict
	case errors.Is(err, live.ErrInvalidRequest):
		return fleet.ErrInvalidFilter
	default:
		return err
	}
}

// ListSlotRecordings returns sanitized recording summaries matching exact
// sl.SlotID across bounded workspace pages (M5, M6).
func (c *Controller) ListSlotRecordings(ctx context.Context, wsRef, slotRef string, limit int) (fleet.RecordingListResponse, error) {
	if c.recordings == nil || !c.recordings.Policy().Enabled {
		return fleet.RecordingListResponse{}, fleet.ErrCapabilityDisabled
	}
	ws, sl, ok, err := c.resolveSlot(ctx, wsRef, slotRef)
	if err != nil {
		return fleet.RecordingListResponse{}, err
	}
	if !ok {
		return fleet.RecordingListResponse{}, fleet.ErrNotFound
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	items := make([]fleet.RecordingSummary, 0, min(limit, 32))
	cursor := ""
	for page := 0; page < 10 && len(items) < limit; page++ {
		res, err := c.recordings.ListWorkspaceRecordings(ctx, ws.TenantID, ws.ID, 100, cursor)
		if err != nil {
			return fleet.RecordingListResponse{}, mapRecordingError(err)
		}
		for _, rec := range res.Recordings {
			// M6: Strictly match exact SlotID; never leak unassigned/other-slot records.
			if rec.SlotID == "" || rec.SlotID != sl.SlotID {
				continue
			}
			summary := c.toRecordingSummary(rec, wsRef, slotRef)
			c.cacheRecordingRef(summary.RecordingRef, recordingIdentity{
				recRef:      summary.RecordingRef,
				tenantID:    rec.TenantID,
				recordingID: rec.RecordingID,
				wsRef:       wsRef,
				slotRef:     slotRef,
			})
			items = append(items, summary)
			if len(items) >= limit {
				break
			}
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return fleet.RecordingListResponse{
		ResourceRef: wsRef,
		SlotRef:     slotRef,
		Items:       items,
	}, nil
}

// StartSlotRecording starts a bypass desktop recording for one verified slot.
func (c *Controller) StartSlotRecording(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) (fleet.RecordingSummary, error) {
	if c.recordings == nil || !c.recordings.Policy().Enabled {
		return fleet.RecordingSummary{}, fleet.ErrCapabilityDisabled
	}
	ws, sl, ok, err := c.resolveSlot(ctx, wsRef, slotRef)
	if err != nil {
		return fleet.RecordingSummary{}, err
	}
	if !ok {
		return fleet.RecordingSummary{}, fleet.ErrNotFound
	}
	if expectedWSGen > 0 && ws.Generation != expectedWSGen {
		return fleet.RecordingSummary{}, fleet.ErrGenerationConflict
	}
	if expectedSlotGen > 0 && sl.SlotGeneration != expectedSlotGen {
		return fleet.RecordingSummary{}, fleet.ErrGenerationConflict
	}
	rec, _, err := c.recordings.StartRecording(ctx, ws.TenantID, ws.ID, composable.Capability(sl.CapabilityID), "", recording.CreateRequest{
		ExpectedWorkspaceGen: ws.Generation,
		ExpectedSlotGen:      sl.SlotGeneration,
	})
	if err != nil {
		return fleet.RecordingSummary{}, mapRecordingError(err)
	}
	summary := c.toRecordingSummary(rec, wsRef, slotRef)
	c.cacheRecordingRef(summary.RecordingRef, recordingIdentity{
		recRef:      summary.RecordingRef,
		tenantID:    rec.TenantID,
		recordingID: rec.RecordingID,
		wsRef:       wsRef,
		slotRef:     slotRef,
	})
	c.notifyMutated()
	return summary, nil
}

// FinalizeRecording seals an active recording into a seekable VP8 WebM artifact
// and honestly returns acceptedAsync (M10).
func (c *Controller) FinalizeRecording(ctx context.Context, recordingRef string) (fleet.RecordingSummary, bool, error) {
	return c.finalizeRecording(ctx, recordingRef, "")
}

// FinalizeRecordingIfVersion atomically verifies the recording's canonical
// version before finalizing (ADR 0065 H04).
func (c *Controller) FinalizeRecordingIfVersion(ctx context.Context, recordingRef, expectedVersion string) (fleet.RecordingSummary, bool, error) {
	if strings.TrimSpace(expectedVersion) == "" {
		return fleet.RecordingSummary{}, false, fleet.ErrGenerationConflict
	}
	return c.finalizeRecording(ctx, recordingRef, expectedVersion)
}

func (c *Controller) finalizeRecording(ctx context.Context, recordingRef, expectedVersion string) (fleet.RecordingSummary, bool, error) {
	if c.recordings == nil || !c.recordings.Policy().Enabled {
		return fleet.RecordingSummary{}, false, fleet.ErrCapabilityDisabled
	}
	if !fleet.IsValidRecordingRef(recordingRef) {
		return fleet.RecordingSummary{}, false, fleet.ErrNotFound
	}
	id, _, ok, err := c.lookupAndPinRecordingRef(ctx, recordingRef, false)
	if err != nil {
		return fleet.RecordingSummary{}, false, err
	}
	if !ok {
		return fleet.RecordingSummary{}, false, fleet.ErrNotFound
	}
	var (
		rec           recording.Record
		acceptedAsync bool
	)
	if expectedVersion != "" {
		// H04: Delegate version verification atomically into recording.Service's
		// authoritative state lock so concurrent capture/progress mutations cannot
		// race between version comparison and finalization reservation!
		rec, acceptedAsync, err = c.recordings.FinalizeRecordingIfMatch(ctx, id.tenantID, id.recordingID, func(cur recording.Record) bool {
			return fleet.SummaryRecordingVersion(c.toRecordingSummary(cur, id.wsRef, id.slotRef)) == expectedVersion
		})
	} else {
		rec, acceptedAsync, err = c.recordings.FinalizeRecording(ctx, id.tenantID, id.recordingID)
	}
	if err != nil {
		return fleet.RecordingSummary{}, false, mapRecordingError(err)
	}
	c.notifyMutated()
	return c.toRecordingSummary(rec, id.wsRef, id.slotRef), acceptedAsync, nil
}

// OpenRecordingVideo opens a context-cancelable, bounded, seekable VP8 WebM
// stream so DeleteRecording immediately aborts active HTTP 206 downloads (H5, M5).
func (c *Controller) OpenRecordingVideo(ctx context.Context, recordingRef string) (fleet.RecordingVideoStream, error) {
	if c.recordings == nil || !c.recordings.Policy().Enabled {
		return fleet.RecordingVideoStream{}, fleet.ErrCapabilityDisabled
	}
	if !fleet.IsValidRecordingRef(recordingRef) {
		return fleet.RecordingVideoStream{}, fleet.ErrNotFound
	}
	id, unpin, ok, err := c.lookupAndPinRecordingRef(ctx, recordingRef, true)
	if err != nil {
		return fleet.RecordingVideoStream{}, err
	}
	if !ok {
		return fleet.RecordingVideoStream{}, fleet.ErrNotFound
	}
	dlCtx, releaseSlot, admitted := c.recordings.AcquireDownloadSlot(ctx, id.tenantID, id.recordingID)
	if !admitted {
		unpin()
		return fleet.RecordingVideoStream{}, fleet.ErrRateLimited
	}
	vid, rec, err := c.recordings.OpenVideo(dlCtx, id.tenantID, id.recordingID)
	if err != nil {
		releaseSlot()
		unpin()
		return fleet.RecordingVideoStream{}, mapRecordingError(err)
	}

	wrapped := newCancelableReadSeeker(dlCtx, vid, func() {
		releaseSlot()
		unpin()
	})

	modTime := fleet.CanonicalRecordingModTime(rec.CreatedAt, rec.FinalizedAt)
	size := canonicalRecordingSizeBytes(rec)
	return fleet.RecordingVideoStream{
		Reader:      wrapped,
		ContentType: "video/webm",
		ModTime:     modTime,
		SizeBytes:   size,
		Close:       wrapped.Close,
	}, nil
}

// cancelableReadSeeker aborts in-flight Read/Seek calls and closes the
// underlying file immediately when dlCtx is cancelled by DeleteRecording (H5).
type cancelableReadSeeker struct {
	ctx       context.Context
	inner     recording.VideoReadSeekCloser
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
	onClose   func()
}

func newCancelableReadSeeker(ctx context.Context, inner recording.VideoReadSeekCloser, onClose func()) *cancelableReadSeeker {
	w := &cancelableReadSeeker{
		ctx:     ctx,
		inner:   inner,
		done:    make(chan struct{}),
		onClose: onClose,
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = w.Close()
		case <-w.done:
		}
	}()
	return w
}

func (w *cancelableReadSeeker) Read(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		_ = w.Close()
		return 0, err
	}
	return w.inner.Read(p)
}

func (w *cancelableReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if err := w.ctx.Err(); err != nil {
		_ = w.Close()
		return 0, err
	}
	return w.inner.Seek(offset, whence)
}

func (w *cancelableReadSeeker) Close() error {
	w.closeOnce.Do(func() {
		close(w.done)
		w.closeErr = w.inner.Close()
		if w.onClose != nil {
			w.onClose()
		}
	})
	return w.closeErr
}

var _ io.ReadSeeker = (*cancelableReadSeeker)(nil)

func canonicalRecordingSizeBytes(rec recording.Record) int64 {
	if rec.Media != nil && rec.Media.SizeBytes > 0 {
		return rec.Media.SizeBytes
	}
	if rec.VideoBytes > 0 {
		return rec.VideoBytes
	}
	return rec.Progress.BytesWritten
}

func (c *Controller) toRecordingSummary(rec recording.Record, wsRef, slotRef string) fleet.RecordingSummary {
	dur := rec.Progress.MediaTimeMS
	if rec.Media != nil && rec.Media.DurationMS > 0 {
		dur = rec.Media.DurationMS
	}
	bytesTotal := canonicalRecordingSizeBytes(rec)
	if slotRef == "" && rec.SlotID != "" {
		slotRef = c.redactor.SlotRef(rec.SlotID)
	}
	if wsRef == "" {
		wsRef = c.redactor.WorkspaceRef(rec.TenantID, rec.WorkspaceID)
	}
	return fleet.RecordingSummary{
		RecordingRef: c.redactor.RecordingRef(rec.RecordingID),
		ResourceRef:  wsRef,
		SlotRef:      slotRef,
		State:        string(rec.State),
		Width:        rec.Width,
		Height:       rec.Height,
		FPS:          rec.FPS,
		DurationMS:   dur,
		BytesTotal:   bytesTotal,
		Playable:     rec.Playable && rec.State == recording.StateReady,
		CreatedAt:    rec.CreatedAt,
		FinalizedAt:  rec.FinalizedAt,
	}
}

func mapRecordingError(err error) error {
	switch {
	case errors.Is(err, recording.ErrRecordingNotFound), errors.Is(err, recording.ErrRecordingDeleted):
		return fleet.ErrNotFound
	case errors.Is(err, recording.ErrStaleGeneration), errors.Is(err, recording.ErrLeaseLost):
		return fleet.ErrGenerationConflict
	case errors.Is(err, recording.ErrRecordingUnsupported), errors.Is(err, recording.ErrRecordingNotReady), errors.Is(err, recording.ErrSlotUnavailable):
		return fleet.ErrUnsupportedSlot
	case errors.Is(err, recording.ErrQuotaExceeded), errors.Is(err, recording.ErrDiskQuotaExceeded):
		return fleet.ErrRateLimited
	case errors.Is(err, recording.ErrInvalidRequest):
		return fleet.ErrInvalidFilter
	default:
		return fmt.Errorf("recording operation failed: %w", err)
	}
}

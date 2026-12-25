// Package solocontrol implements the thin, strictly optional Solo capability
// adapter bridging internal/fleet Phase 2 ports (OpsController, FramePreviewer,
// LiveController, RecordingController) to Local Composable services (ADR 0060).
//
// This package is ONLY instantiated in Solo development mode when at least one
// [fleet.capabilities.*] toggle is explicitly enabled. It is never instantiated
// when all optional capabilities remain disabled, never allowed in production
// mode, and completely excluded when compiled with -tags nofleet.
package solocontrol

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/gateway"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/fleet"
)

const (
	maxTrackedLiveSessions = 256
	maxCachedRecordingRefs = 2048
)

// Options wires the optional Solo runtime services into Controller.
type Options struct {
	Manager          *composable.Manager
	Redactor         *fleet.Redactor
	Gateway          *gateway.Server
	Live             *live.Server
	Recordings       *recording.Service
	OnStateMutated   func()
	Clock            func() time.Time
	DefaultTicketTTL int
	DefaultLeaseTTL  int
}

type trackedLiveSession struct {
	modeMu          sync.Mutex // serializes per-session mode transitions (H1)
	sessionID       string
	fleetSessionID  string
	connectionID    string
	controlLeaseID  string
	tenantID        string
	actorSubject    string
	ticketID        string
	wsRef           string
	slotRef         string
	slotID          string
	slotGen         uint64
	protocol        string
	livePath        string
	connectToken    string // single-use Fleet-only WS token; wiped on consume (H2)
	rawTicket       string // server-held Local Live ticket; NEVER sent to browser (H2)
	consumed        bool
	connecting      bool // true while ServeLiveWebSocket upgrade is in progress so pruner never drops it
	ticketExpiresAt time.Time
}

type recordingIdentity struct {
	recRef      string
	tenantID    string
	recordingID string
	wsRef       string
	slotRef     string
	pinCount    int
	elem        *list.Element
}

// Controller implements fleet.OpsController, fleet.FramePreviewer,
// fleet.LiveController, and fleet.RecordingController for Solo development.
type Controller struct {
	manager          *composable.Manager
	redactor         *fleet.Redactor
	gateway          *gateway.Server
	liveSrv          *live.Server
	recordings       *recording.Service
	onStateMutated   func()
	clock            func() time.Time
	defaultTicketTTL int
	defaultLeaseTTL  int

	// Independent locks for Live registry and Recording LRU cache (R2).
	liveMu          sync.Mutex
	liveSessions    map[string]*trackedLiveSession
	sessionsByFleet map[string]map[string]struct{}

	recMu         sync.Mutex
	recordingRefs map[string]*recordingIdentity
	recordingLRU  *list.List
}

// New constructs a validated Solo capability controller.
func New(opts Options) (*Controller, error) {
	if opts.Manager == nil {
		return nil, errors.New("solocontrol: composable manager is required")
	}
	if opts.Redactor == nil {
		return nil, errors.New("solocontrol: fleet redactor is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	ticketTTL := opts.DefaultTicketTTL
	if ticketTTL <= 0 || ticketTTL > 60 {
		ticketTTL = 60
	}
	leaseTTL := opts.DefaultLeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 30
	}
	return &Controller{
		manager:          opts.Manager,
		redactor:         opts.Redactor,
		gateway:          opts.Gateway,
		liveSrv:          opts.Live,
		recordings:       opts.Recordings,
		onStateMutated:   opts.OnStateMutated,
		clock:            clock,
		defaultTicketTTL: ticketTTL,
		defaultLeaseTTL:  leaseTTL,
		liveSessions:     make(map[string]*trackedLiveSession),
		sessionsByFleet:  make(map[string]map[string]struct{}),
		recordingRefs:    make(map[string]*recordingIdentity),
		recordingLRU:     list.New(),
	}, nil
}

// SupportedProtocols returns the exact protocols genuinely bridged by Fleet
// Console (H7, H8). WebRTC HTTP POST signaling is omitted until implemented.
func (c *Controller) SupportedProtocols() []string {
	if c == nil || c.liveSrv == nil {
		return nil
	}
	var out []string
	if c.liveSrv.SupportsTerminal() {
		out = append(out, live.ProtocolTerminal)
	}
	if c.liveSrv.SupportsRFB() {
		out = append(out, live.ProtocolRFB)
	}
	return out
}

// SupportsLive reports whether at least one bridged Live protocol is active.
func (c *Controller) SupportsLive() bool {
	return len(c.SupportedProtocols()) > 0
}

// SupportsRecordings reports whether the Composable Recording Service is wired.
func (c *Controller) SupportsRecordings() bool {
	return c != nil && c.recordings != nil && c.recordings.Policy().Enabled
}

func (c *Controller) notifyMutated() {
	if c.onStateMutated != nil {
		c.onStateMutated()
	}
}

func (c *Controller) resolveWorkspace(ctx context.Context, wsRef string) (composable.ObservedWorkspace, bool, error) {
	if !fleet.IsValidWorkspaceRef(wsRef) {
		return composable.ObservedWorkspace{}, false, nil
	}
	inv, err := c.manager.ObserveInventoryContext(ctx)
	if err != nil {
		return composable.ObservedWorkspace{}, false, err
	}
	for _, ws := range inv.Workspaces {
		if c.redactor.WorkspaceRef(ws.TenantID, ws.ID) == wsRef {
			return ws, true, nil
		}
	}
	return composable.ObservedWorkspace{}, false, nil
}

func (c *Controller) resolveSlot(ctx context.Context, wsRef, slotRef string) (composable.ObservedWorkspace, composable.ObservedSlot, bool, error) {
	if !fleet.IsValidSlotRef(slotRef) {
		return composable.ObservedWorkspace{}, composable.ObservedSlot{}, false, nil
	}
	ws, ok, err := c.resolveWorkspace(ctx, wsRef)
	if err != nil || !ok {
		return composable.ObservedWorkspace{}, composable.ObservedSlot{}, false, err
	}
	for _, sl := range ws.Slots {
		if c.redactor.SlotRef(sl.SlotID) == slotRef {
			return ws, sl, true, nil
		}
	}
	return composable.ObservedWorkspace{}, composable.ObservedSlot{}, false, nil
}

type liveRevokeTarget struct {
	connectionID   string
	controlLeaseID string
	tenantID       string
	actorSubject   string
}

func snapshotRevokeTarget(sess *trackedLiveSession) liveRevokeTarget {
	return liveRevokeTarget{
		connectionID:   sess.connectionID,
		controlLeaseID: sess.controlLeaseID,
		tenantID:       sess.tenantID,
		actorSubject:   sess.actorSubject,
	}
}

func (c *Controller) pruneLiveSessionsForSlot(slotID string, slotGen uint64) {
	c.liveMu.Lock()
	var toRelease []liveRevokeTarget
	for id, sess := range c.liveSessions {
		if sess.slotID == slotID && (slotGen == 0 || sess.slotGen == slotGen) {
			toRelease = append(toRelease, snapshotRevokeTarget(sess))
			c.deleteTrackedSessionLocked(id)
		}
	}
	c.liveMu.Unlock()
	c.releaseTrackedLeases(toRelease)
}

func (c *Controller) revokeSlotStreams(workspaceID, slotID string, slotGen uint64) {
	if c.gateway != nil {
		c.gateway.RevokeSlot(slotID, slotGen)
	}
	if c.liveSrv != nil {
		c.liveSrv.RevokeSlot(workspaceID, slotID, slotGen)
	}
	if c.recordings != nil {
		c.recordings.RevokeSlot(workspaceID, slotID, slotGen)
	}
	c.pruneLiveSessionsForSlot(slotID, slotGen)
}

func (c *Controller) deleteTrackedSessionLocked(sessionID string) {
	sess, ok := c.liveSessions[sessionID]
	if !ok {
		return
	}
	delete(c.liveSessions, sessionID)
	if set, exists := c.sessionsByFleet[sess.fleetSessionID]; exists {
		delete(set, sessionID)
		if len(set) == 0 {
			delete(c.sessionsByFleet, sess.fleetSessionID)
		}
	}
}

func (c *Controller) releaseTrackedLeases(targets []liveRevokeTarget) {
	if c.liveSrv == nil {
		return
	}
	for _, t := range targets {
		if t.controlLeaseID != "" {
			_ = c.liveSrv.ReleaseControlLease(t.controlLeaseID, t.tenantID, "fleet:"+t.actorSubject)
		}
		if t.connectionID != "" {
			_ = c.liveSrv.RevokeConnection(t.connectionID, t.tenantID, false)
		}
	}
}

// cacheRecordingRef inserts or refreshes an entry in the bounded LRU cache
// without evicting pinned (actively streaming) recordings (M5).
func (c *Controller) cacheRecordingRef(recRef string, id recordingIdentity) {
	c.recMu.Lock()
	defer c.recMu.Unlock()
	if existing, ok := c.recordingRefs[recRef]; ok {
		existing.tenantID = id.tenantID
		existing.recordingID = id.recordingID
		existing.wsRef = id.wsRef
		existing.slotRef = id.slotRef
		c.recordingLRU.MoveToFront(existing.elem)
		return
	}
	for len(c.recordingRefs) >= maxCachedRecordingRefs {
		evicted := false
		for el := c.recordingLRU.Back(); el != nil; el = el.Prev() {
			cand := el.Value.(*recordingIdentity)
			if cand.pinCount > 0 {
				continue
			}
			c.recordingLRU.Remove(el)
			delete(c.recordingRefs, cand.recRef)
			evicted = true
			break
		}
		if !evicted {
			break // all cached entries are actively pinned
		}
	}
	entry := &recordingIdentity{
		recRef:      recRef,
		tenantID:    id.tenantID,
		recordingID: id.recordingID,
		wsRef:       id.wsRef,
		slotRef:     id.slotRef,
	}
	entry.elem = c.recordingLRU.PushFront(entry)
	c.recordingRefs[recRef] = entry
}

func (c *Controller) lookupAndPinRecordingRef(ctx context.Context, recRef string, pin bool) (recordingIdentity, func(), bool, error) {
	c.recMu.Lock()
	if entry, ok := c.recordingRefs[recRef]; ok {
		c.recordingLRU.MoveToFront(entry.elem)
		if pin {
			entry.pinCount++
		}
		copied := *entry
		c.recMu.Unlock()
		unpin := func() {}
		if pin {
			var once sync.Once
			unpin = func() {
				once.Do(func() {
					c.recMu.Lock()
					if e, ok := c.recordingRefs[recRef]; ok && e.pinCount > 0 {
						e.pinCount--
					}
					c.recMu.Unlock()
				})
			}
		}
		return copied, unpin, true, nil
	}
	c.recMu.Unlock()

	// Fallback re-resolution across active observed workspaces on cache miss (M5).
	if c.recordings == nil || !c.recordings.Policy().Enabled {
		return recordingIdentity{}, func() {}, false, nil
	}
	inv, err := c.manager.ObserveInventoryContext(ctx)
	if err != nil {
		return recordingIdentity{}, func() {}, false, err
	}
	for _, ws := range inv.Workspaces {
		wsRef := c.redactor.WorkspaceRef(ws.TenantID, ws.ID)
		cursor := ""
		for page := 0; page < 5; page++ {
			res, lErr := c.recordings.ListWorkspaceRecordings(ctx, ws.TenantID, ws.ID, 100, cursor)
			if lErr != nil {
				break
			}
			for _, rec := range res.Recordings {
				ref := c.redactor.RecordingRef(rec.RecordingID)
				slotRef := ""
				if rec.SlotID != "" {
					slotRef = c.redactor.SlotRef(rec.SlotID)
				}
				if ref == recRef {
					id := recordingIdentity{
						recRef:      ref,
						tenantID:    rec.TenantID,
						recordingID: rec.RecordingID,
						wsRef:       wsRef,
						slotRef:     slotRef,
					}
					c.cacheRecordingRef(ref, id)
					return c.lookupAndPinRecordingRef(ctx, recRef, pin)
				}
			}
			if res.NextCursor == "" {
				break
			}
			cursor = res.NextCursor
		}
	}
	return recordingIdentity{}, func() {}, false, nil
}

func newLiveSessionID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("fsess_%024x", time.Now().UTC().UnixNano())
	}
	return "fsess_" + hex.EncodeToString(b[:])
}

func newConnectToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// Compile-time interface assertions.
var (
	_ fleet.OpsController       = (*Controller)(nil)
	_ fleet.FramePreviewer      = (*Controller)(nil)
	_ fleet.LiveController      = (*Controller)(nil)
	_ fleet.RecordingController = (*Controller)(nil)
	_ interface {
		ServeLiveWebSocket(w http.ResponseWriter, r *http.Request, fleetSessionID, actorSubject, sessionID string) error
	} = (*Controller)(nil)
)

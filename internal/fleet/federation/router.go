package federation

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
)

const (
	maxRouterLiveSessions      = 256
	maxRouterRecordingBindings = 2048
	fleetTicketSubprotoPrefix  = "fleet-ticket."
	defaultPeerRevokeTimeout   = 3 * time.Second
)

// RecordingBinding immutably binds a Hub-scoped recording_ref to the exact
// originating Peer, SourceEpoch, RecordingHandle, and RecordingVersion so
// workspace migration or deletion can never cross-bind recordings (ADR 0065 H1).
// Pure value snapshot — never contains synchronization or atomic fields (R7-01).
type RecordingBinding struct {
	HubRecordingRef  string
	SourceID         string
	SourceEpoch      string
	WorkspaceHandle  string
	SlotHandle       string
	RecordingHandle  string
	RecordingVersion string
	WorkspaceRef     string
	SlotRef          string
	WorkspaceGen     uint64
	SlotGen          uint64
	ContentType      string
	SizeBytes        int64
}

// recordingEntry stores a RecordingBinding alongside its non-copyable LRU, pin,
// and lock-free atomic invalidation state (R7-01 / M13).
type recordingEntry struct {
	binding     RecordingBinding
	pinCount    int
	invalidated atomic.Bool
	elem        *list.Element
}

type routedLiveSession struct {
	modeMu             sync.Mutex
	cancelMu           sync.Mutex // H08: lightweight lock ONLY for cancel funcs (never held across network I/O)
	hubSessionID       string
	fleetSessionID     string
	actorSubject       string
	sourceID           string
	sourceEpoch        string
	wsRef              string
	slotRef            string
	wsHandle           string
	slotHandle         string
	wsGen              uint64
	slotGen            uint64
	peerSessionID      string
	peerConnectToken   string // held strictly server-side on Hub; NEVER sent to browser
	hubConnectToken    string // single-use browser token; wiped on consume
	protocol           string
	accessMode         fleet.AccessMode
	supportsDynMode    bool
	controlFence       uint64
	consumed           bool
	connecting         bool
	revoked            atomic.Bool // H08: atomic lock-free revocation barrier set under liveMu
	ticketExpiresAt    time.Time
	activeStreamCancel context.CancelFunc
	activeModeCancel   context.CancelFunc
}

func (s *routedLiveSession) cancelActive() {
	s.cancelMu.Lock()
	modeCancel := s.activeModeCancel
	streamCancel := s.activeStreamCancel
	s.cancelMu.Unlock()
	if modeCancel != nil {
		modeCancel()
	}
	if streamCancel != nil {
		streamCancel()
	}
}

// RouterOptions configures the Hub Federation Router.
type RouterOptions struct {
	Resolver         fleet.TargetResolver
	Redactor         *fleet.Redactor
	Signer           *DelegationSigner
	Peers            []PeerClient
	SessionLiveness  func(ctx context.Context, fleetSessionID string) bool
	OnStateMutated   func()
	Clock            func() time.Time
	DefaultTicketTTL int
	DefaultLeaseTTL  int
}

// Router implements all four optional Fleet capability ports (OpsController,
// FramePreviewer, LiveController, RecordingController) by routing each request
// strictly via the atomically published Projection TargetResolver and minting
// target-bound Ed25519 delegations for the owning Peer (ADR 0065).
type Router struct {
	resolver         fleet.TargetResolver
	redactor         *fleet.Redactor
	signer           *DelegationSigner
	sessionLiveness  func(ctx context.Context, fleetSessionID string) bool
	onStateMutated   func()
	clock            func() time.Time
	defaultTicketTTL int
	defaultLeaseTTL  int

	peersMu sync.RWMutex
	peers   map[string]PeerClient

	liveMu          sync.Mutex
	liveSessions    map[string]*routedLiveSession
	sessionsByFleet map[string]map[string]struct{}

	recMu             sync.Mutex
	recordingRefs     map[string]*recordingEntry
	recordingLRU      *list.List
	activeRecCancel   map[string]map[uint64]context.CancelFunc // peerID -> streamID -> cancel (M13)
	nextRecStreamID   uint64
	recInvalidSubs    map[uint64]func(recordingRef string) // M13: push grant revocation to Server on peer removal
	nextRecInvalidSub uint64
}

// Compile-time interface checks.
var (
	_ fleet.OpsController                 = (*Router)(nil)
	_ fleet.FramePreviewer                = (*Router)(nil)
	_ fleet.LiveController                = (*Router)(nil)
	_ fleet.RecordingController           = (*Router)(nil)
	_ fleet.RecordingInvalidationNotifier = (*Router)(nil)
	_ fleet.RecordingRefValidator         = (*Router)(nil)
)

// NewRouter constructs a validated Hub Federation Router.
func NewRouter(opts RouterOptions) (*Router, error) {
	if opts.Resolver == nil {
		return nil, errors.New("federation router requires a TargetResolver")
	}
	if opts.Redactor == nil {
		return nil, errors.New("federation router requires a Redactor")
	}
	if opts.Signer == nil {
		return nil, errors.New("federation router requires a DelegationSigner")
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
	if leaseTTL <= 0 || leaseTTL > MaxPeerControlLeaseSec {
		leaseTTL = 30
	}
	peerMap := make(map[string]PeerClient, len(opts.Peers))
	for _, p := range opts.Peers {
		if p == nil {
			continue
		}
		id := strings.TrimSpace(p.PeerID())
		if !fleet.IsValidClusterAlias(id) {
			return nil, fmt.Errorf("invalid federation peer id %q", id)
		}
		if _, dup := peerMap[id]; dup {
			return nil, fmt.Errorf("duplicate federation peer id %q", id)
		}
		peerMap[id] = p
	}
	return &Router{
		resolver:         opts.Resolver,
		redactor:         opts.Redactor,
		signer:           opts.Signer,
		sessionLiveness:  opts.SessionLiveness,
		onStateMutated:   opts.OnStateMutated,
		clock:            clock,
		defaultTicketTTL: ticketTTL,
		defaultLeaseTTL:  leaseTTL,
		peers:            peerMap,
		liveSessions:     make(map[string]*routedLiveSession),
		sessionsByFleet:  make(map[string]map[string]struct{}),
		recordingRefs:    make(map[string]*recordingEntry),
		recordingLRU:     list.New(),
		activeRecCancel:  make(map[string]map[uint64]context.CancelFunc),
	}, nil
}

// HasOpsCapability reports whether at least one registered peer supports Ops.
func (r *Router) HasOpsCapability() bool {
	r.peersMu.RLock()
	defer r.peersMu.RUnlock()
	for _, p := range r.peers {
		if _, ok := p.(PeerOpsClient); ok {
			if capCheck, has := p.(interface{ SupportsOps() bool }); has && !capCheck.SupportsOps() {
				continue
			}
			return true
		}
	}
	return false
}

// HasFrameCapability reports whether at least one registered peer supports FramePreview.
func (r *Router) HasFrameCapability() bool {
	r.peersMu.RLock()
	defer r.peersMu.RUnlock()
	for _, p := range r.peers {
		if _, ok := p.(PeerFrameClient); ok {
			if capCheck, has := p.(interface{ SupportsFramePreview() bool }); has && !capCheck.SupportsFramePreview() {
				continue
			}
			return true
		}
	}
	return false
}

// HasRecordingCapability reports whether at least one registered peer supports Recordings.
func (r *Router) HasRecordingCapability() bool {
	r.peersMu.RLock()
	defer r.peersMu.RUnlock()
	for _, p := range r.peers {
		if _, ok := p.(PeerRecordingClient); ok {
			if capCheck, has := p.(interface{ SupportsRecording() bool }); has && !capCheck.SupportsRecording() {
				continue
			}
			return true
		}
	}
	return false
}

// OnRecordingInvalidated registers a callback invoked whenever one or more
// Hub-scoped recording references are invalidated (e.g., on RemovePeer) so
// Server can revoke cached playback grants immediately (M13).
func (r *Router) OnRecordingInvalidated(fn func(recordingRef string)) func() {
	if fn == nil {
		return func() {}
	}
	r.recMu.Lock()
	if r.recInvalidSubs == nil {
		r.recInvalidSubs = make(map[uint64]func(recordingRef string))
	}
	r.nextRecInvalidSub++
	id := r.nextRecInvalidSub
	r.recInvalidSubs[id] = fn
	r.recMu.Unlock()
	return func() {
		r.recMu.Lock()
		delete(r.recInvalidSubs, id)
		r.recMu.Unlock()
	}
}

// HasRecordingRef reports whether recordingRef is still active in the Router's
// bounded recording catalog and its owning peer is still configured (M13).
func (r *Router) HasRecordingRef(recordingRef string) bool {
	if r == nil || recordingRef == "" {
		return false
	}
	r.peersMu.RLock()
	defer r.peersMu.RUnlock()
	r.recMu.Lock()
	defer r.recMu.Unlock()
	b, ok := r.recordingRefs[recordingRef]
	if !ok || b.invalidated.Load() {
		return false
	}
	_, peerOK := r.peers[b.binding.SourceID]
	return peerOK
}

// PinRecordingRef pins recordingRef against LRU eviction while a caller (such as
// Server POST /playback-grants) completes durable audit and grant activation.
// The returned isValid closure performs a lock-free atomic load so Server can
// check peer removal / invalidation right inside playbackMu without acquiring
// any Router lock (ADR 0065 M13).
func (r *Router) PinRecordingRef(recordingRef string) (isValid func() bool, unpin func(), ok bool) {
	if r == nil || recordingRef == "" {
		return nil, nil, false
	}
	r.peersMu.RLock()
	r.recMu.Lock()
	b, exists := r.recordingRefs[recordingRef]
	if !exists || b.invalidated.Load() {
		r.recMu.Unlock()
		r.peersMu.RUnlock()
		return nil, nil, false
	}
	if _, peerOK := r.peers[b.binding.SourceID]; !peerOK {
		r.recMu.Unlock()
		r.peersMu.RUnlock()
		return nil, nil, false
	}
	b.pinCount++
	if b.elem != nil {
		r.recordingLRU.MoveToFront(b.elem)
	}
	r.recMu.Unlock()
	r.peersMu.RUnlock()

	var once sync.Once
	return func() bool {
			return !b.invalidated.Load()
		}, func() {
			once.Do(func() {
				r.recMu.Lock()
				if b.pinCount > 0 {
					b.pinCount--
				}
				r.recMu.Unlock()
			})
		}, true
}

// RemovePeer removes a peer from routing and immediately cancels all active
// Live sessions and cached recordings bound to that peer (ADR 0065 C6 / H1 / M13).
func (r *Router) RemovePeer(peerID string) {
	r.peersMu.Lock()
	delete(r.peers, peerID)
	r.peersMu.Unlock()

	var toCancel []*routedLiveSession
	r.liveMu.Lock()
	for id, sess := range r.liveSessions {
		if sess.sourceID == peerID {
			sess.revoked.Store(true)
			delete(r.liveSessions, id)
			if set, ok := r.sessionsByFleet[sess.fleetSessionID]; ok {
				delete(set, id)
				if len(set) == 0 {
					delete(r.sessionsByFleet, sess.fleetSessionID)
				}
			}
			toCancel = append(toCancel, sess)
		}
	}
	r.liveMu.Unlock()
	for _, sess := range toCancel {
		sess.cancelActive()
	}

	var recCancels []context.CancelFunc
	var removedRefs []string
	var invalidSubs []func(string)
	r.recMu.Lock()
	for ref, b := range r.recordingRefs {
		if b.binding.SourceID == peerID {
			b.invalidated.Store(true)
			if b.elem != nil {
				r.recordingLRU.Remove(b.elem)
			}
			delete(r.recordingRefs, ref)
			removedRefs = append(removedRefs, ref)
		}
	}
	if streams, ok := r.activeRecCancel[peerID]; ok {
		for _, cancelFn := range streams {
			recCancels = append(recCancels, cancelFn)
		}
		delete(r.activeRecCancel, peerID)
	}
	for _, fn := range r.recInvalidSubs {
		invalidSubs = append(invalidSubs, fn)
	}
	r.recMu.Unlock()
	for _, cancelFn := range recCancels {
		cancelFn()
	}
	for _, ref := range removedRefs {
		for _, fn := range invalidSubs {
			fn(ref)
		}
	}
}

func (r *Router) getPeer(sourceID string) (PeerClient, bool) {
	r.peersMu.RLock()
	defer r.peersMu.RUnlock()
	p, ok := r.peers[sourceID]
	return p, ok
}

func (r *Router) resolveTarget(ctx context.Context, wsRef, slotRef string) (fleet.ResourceBinding, error) {
	if ec, ok := fleet.ExecutionContextFromContext(ctx); ok && ec.Target.SourceID != "" {
		if ec.Target.WorkspaceRef == wsRef && (slotRef == "" || ec.Target.SlotRef == slotRef) {
			return ec.Target, nil
		}
	}
	if slotRef != "" {
		return r.resolver.ResolveSlotTarget(wsRef, slotRef)
	}
	return r.resolver.ResolveWorkspaceTarget(wsRef)
}

func (r *Router) signDelegation(ctx context.Context, action string, claims DelegationClaims) (string, string, error) {
	if ec, ok := fleet.ExecutionContextFromContext(ctx); ok {
		if claims.OperationID == "" {
			claims.OperationID = ec.OperationID
		}
		if claims.ActorSubject == "" {
			claims.ActorSubject = ec.ActorSubject
		}
		if claims.ApprovalDigest == "" {
			claims.ApprovalDigest = ec.ApprovalDigest
		}
	}
	if claims.OperationID == "" {
		claims.OperationID = newRandomHex("fop_", 12)
	}
	if claims.ActorSubject == "" {
		claims.ActorSubject = "fleet_hub"
	}
	claims.Action = action
	tok, err := r.signer.Sign(claims)
	return tok, claims.OperationID, err
}

// --- OpsController ---

func (r *Router) RevokeWorkspaceAccess(ctx context.Context, wsRef string, expectedWSGen uint64) error {
	return r.executeWorkspaceOrSlotOp(ctx, ActionOpsRevokeWorkspace, wsRef, "", expectedWSGen, 0)
}

func (r *Router) DestroyWorkspace(ctx context.Context, wsRef string, expectedWSGen uint64) error {
	return r.executeWorkspaceOrSlotOp(ctx, ActionOpsDestroyWS, wsRef, "", expectedWSGen, 0)
}

func (r *Router) RevokeSlotAccess(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error {
	return r.executeWorkspaceOrSlotOp(ctx, ActionOpsRevokeSlot, wsRef, slotRef, expectedWSGen, expectedSlotGen)
}

func (r *Router) DetachSlot(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error {
	return r.executeWorkspaceOrSlotOp(ctx, ActionOpsDetachSlot, wsRef, slotRef, expectedWSGen, expectedSlotGen)
}

func (r *Router) executeWorkspaceOrSlotOp(ctx context.Context, action, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error {
	if expectedWSGen == 0 {
		return fleet.ErrGenerationConflict
	}
	if slotRef != "" && expectedSlotGen == 0 {
		return fleet.ErrGenerationConflict
	}
	bind, err := r.resolveTarget(ctx, wsRef, slotRef)
	if err != nil {
		return err
	}
	if bind.WorkspaceGen != expectedWSGen {
		return fleet.ErrGenerationConflict
	}
	if slotRef != "" && bind.SlotGen != expectedSlotGen {
		return fleet.ErrGenerationConflict
	}
	peer, ok := r.getPeer(bind.SourceID)
	if !ok {
		return fleet.ErrUnsupportedSlot
	}
	opsPeer, ok := peer.(PeerOpsClient)
	if !ok {
		return fleet.ErrCapabilityDisabled
	}
	delegation, opID, err := r.signDelegation(ctx, action, DelegationClaims{
		Audience:        bind.SourceID,
		SourceEpoch:     bind.SourceEpoch,
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   expectedWSGen,
		ExpectedSlotGen: expectedSlotGen,
	})
	if err != nil {
		return err
	}
	resp, err := opsPeer.ExecuteOp(ctx, delegation, OpsActionRequest{
		Action:          action,
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   expectedWSGen,
		ExpectedSlotGen: expectedSlotGen,
	})
	if err != nil {
		return err
	}
	// M24: Require peer to explicitly echo our exact OperationID and "succeeded" outcome.
	if resp.Outcome != "succeeded" || resp.OperationID != opID {
		return ErrPeerProtocol
	}
	if r.onStateMutated != nil {
		r.onStateMutated()
	}
	return nil
}

// --- FramePreviewer ---

func (r *Router) CaptureSlotFrame(ctx context.Context, req fleet.FramePreviewRequest) (fleet.FramePreviewResult, error) {
	bind, err := r.resolveTarget(ctx, req.WorkspaceRef, req.SlotRef)
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	if bind.WorkspaceGen == 0 || bind.SlotGen == 0 {
		return fleet.FramePreviewResult{}, fleet.ErrGenerationConflict
	}
	// H11: Preserve caller-supplied non-zero generation fences consistently with local controllers.
	if req.ExpectedWorkspaceGen > 0 && bind.WorkspaceGen != req.ExpectedWorkspaceGen {
		return fleet.FramePreviewResult{}, fleet.ErrGenerationConflict
	}
	if req.ExpectedSlotGen > 0 && bind.SlotGen != req.ExpectedSlotGen {
		return fleet.FramePreviewResult{}, fleet.ErrGenerationConflict
	}
	peer, ok := r.getPeer(bind.SourceID)
	if !ok {
		return fleet.FramePreviewResult{}, fleet.ErrUnsupportedSlot
	}
	framePeer, ok := peer.(PeerFrameClient)
	if !ok {
		return fleet.FramePreviewResult{}, fleet.ErrCapabilityDisabled
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "png"
	}
	if format != "png" && format != "webp" {
		return fleet.FramePreviewResult{}, fleet.ErrInvalidFilter
	}
	delegation, _, err := r.signDelegation(ctx, ActionFramePreview, DelegationClaims{
		Audience:        bind.SourceID,
		SourceEpoch:     bind.SourceEpoch,
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   bind.WorkspaceGen,
		ExpectedSlotGen: bind.SlotGen,
	})
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	res, err := framePeer.CaptureFrame(ctx, delegation, FramePreviewRequest{
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   bind.WorkspaceGen,
		ExpectedSlotGen: bind.SlotGen,
		Format:          format,
		MaxWidth:        req.MaxWidth,
	})
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	w, h, err := ValidateFrameImage(res.ContentType, res.Data)
	if err != nil {
		return fleet.FramePreviewResult{}, fleet.ErrUnavailable
	}
	res.Width = w
	res.Height = h
	// M07: Enforce closed enum on peer-reported surface metadata.
	res.Surface = SanitizeFrameSurface(res.Surface)
	return res, nil
}

// --- LiveController ---

func (r *Router) SupportedProtocols() []string {
	r.peersMu.RLock()
	defer r.peersMu.RUnlock()
	set := make(map[string]struct{})
	for _, p := range r.peers {
		if lp, ok := p.(PeerLiveClient); ok {
			if capCheck, has := p.(interface{ SupportsLive() bool }); has && !capCheck.SupportsLive() {
				continue
			}
			for _, proto := range lp.SupportedProtocols() {
				if proto == "product-terminal.v1" || proto == "product-rfb.v1" {
					set[proto] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for proto := range set {
		out = append(out, proto)
	}
	slices.Sort(out)
	return out
}

func (r *Router) IssueLiveSession(ctx context.Context, req fleet.LiveSessionRequest) (fleet.LiveSessionSummary, error) {
	if req.FleetSessionID == "" || req.ActorSubject == "" {
		return fleet.LiveSessionSummary{}, fleet.ErrForbiddenAction
	}
	bind, err := r.resolveTarget(ctx, req.WorkspaceRef, req.SlotRef)
	if err != nil {
		return fleet.LiveSessionSummary{}, err
	}
	// ADR 0065 H2: Enterprise remote live sessions enforce non-zero generation binding.
	wsGen := req.ExpectedWorkspaceGen
	if wsGen == 0 {
		wsGen = bind.WorkspaceGen
	}
	slotGen := req.ExpectedSlotGen
	if slotGen == 0 {
		slotGen = bind.SlotGen
	}
	if wsGen == 0 || slotGen == 0 || wsGen != bind.WorkspaceGen || slotGen != bind.SlotGen {
		return fleet.LiveSessionSummary{}, fleet.ErrGenerationConflict
	}
	peer, ok := r.getPeer(bind.SourceID)
	if !ok {
		return fleet.LiveSessionSummary{}, fleet.ErrUnsupportedSlot
	}
	livePeer, ok := peer.(PeerLiveClient)
	if !ok {
		return fleet.LiveSessionSummary{}, fleet.ErrCapabilityDisabled
	}

	r.liveMu.Lock()
	r.pruneExpiredLiveLocked(r.clock().UTC())
	if len(r.liveSessions) >= maxRouterLiveSessions {
		r.liveMu.Unlock()
		return fleet.LiveSessionSummary{}, fleet.ErrRateLimited
	}
	r.liveMu.Unlock()

	accessMode := fleet.AccessModeView
	allowControl := false
	if req.AccessMode == fleet.AccessModeControl && req.AllowControl {
		accessMode = fleet.AccessModeControl
		allowControl = true
	}
	ticketTTL := req.TicketTTLSeconds
	if ticketTTL <= 0 || ticketTTL > 60 {
		ticketTTL = r.defaultTicketTTL
	}
	leaseTTL := req.ControlLeaseTTLSeconds
	if leaseTTL <= 0 || leaseTTL > MaxPeerControlLeaseSec {
		leaseTTL = r.defaultLeaseTTL
	}
	delegation, _, err := r.signDelegation(ctx, ActionLiveIssue, DelegationClaims{
		Audience:        bind.SourceID,
		ActorSubject:    req.ActorSubject,
		SourceEpoch:     bind.SourceEpoch,
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   wsGen,
		ExpectedSlotGen: slotGen,
		AccessMode:      accessMode,
	})
	if err != nil {
		return fleet.LiveSessionSummary{}, err
	}
	peerResp, err := livePeer.IssueLiveSession(ctx, delegation, LiveSessionCreateRequest{
		WorkspaceHandle:        bind.WorkspaceHandle,
		SlotHandle:             bind.SlotHandle,
		ProtocolProfile:        req.ProtocolProfile,
		AccessMode:             accessMode,
		AllowControl:           allowControl,
		ExpectedWSGen:          wsGen,
		ExpectedSlotGen:        slotGen,
		TicketTTLSeconds:       ticketTTL,
		ControlLeaseTTLSeconds: leaseTTL,
	})
	if err != nil {
		return fleet.LiveSessionSummary{}, err
	}
	if peerResp.PeerSessionID == "" || peerResp.PeerConnectToken == "" || (peerResp.ProtocolProfile != "product-terminal.v1" && peerResp.ProtocolProfile != "product-rfb.v1") {
		return fleet.LiveSessionSummary{}, fleet.ErrUnavailable
	}
	// M07: Enforce closed AccessMode enum and never grant control if unauthorized.
	if peerResp.AccessMode != fleet.AccessModeView && peerResp.AccessMode != fleet.AccessModeControl {
		return fleet.LiveSessionSummary{}, ErrPeerProtocol
	}
	if peerResp.AccessMode == fleet.AccessModeControl && !allowControl {
		return fleet.LiveSessionSummary{}, fleet.ErrForbiddenAction
	}

	hubSessID := newRandomHex("fsess_", 12)
	hubToken := newBase64Token(24)
	expAt := peerResp.ExpiresAt.UTC()
	maxExp := r.clock().UTC().Add(time.Duration(ticketTTL) * time.Second)
	if expAt.IsZero() || expAt.After(maxExp) {
		expAt = maxExp
	}

	tracked := &routedLiveSession{
		hubSessionID:     hubSessID,
		fleetSessionID:   req.FleetSessionID,
		actorSubject:     req.ActorSubject,
		sourceID:         bind.SourceID,
		sourceEpoch:      bind.SourceEpoch,
		wsRef:            req.WorkspaceRef,
		slotRef:          req.SlotRef,
		wsHandle:         bind.WorkspaceHandle,
		slotHandle:       bind.SlotHandle,
		wsGen:            wsGen,
		slotGen:          slotGen,
		peerSessionID:    peerResp.PeerSessionID,
		peerConnectToken: peerResp.PeerConnectToken,
		hubConnectToken:  hubToken,
		protocol:         peerResp.ProtocolProfile,
		accessMode:       peerResp.AccessMode,
		supportsDynMode:  peerResp.SupportsDynamicMode && peerResp.ProtocolProfile == "product-rfb.v1",
		controlFence:     peerResp.ControlFence,
		ticketExpiresAt:  expAt,
	}

	// Re-check Fleet session liveness and peer membership (C6 / M13) before registration.
	if r.sessionLiveness != nil && !r.sessionLiveness(ctx, req.FleetSessionID) {
		go r.revokePeerSessionBestEffort(bind.SourceID, bind.SourceEpoch, req.ActorSubject, peerResp.PeerSessionID, bind.WorkspaceHandle, bind.SlotHandle, wsGen, slotGen)
		return fleet.LiveSessionSummary{}, fleet.ErrForbiddenAction
	}

	r.peersMu.RLock()
	_, peerStillPresent := r.peers[bind.SourceID]
	r.liveMu.Lock()
	r.pruneExpiredLiveLocked(r.clock().UTC())
	if !peerStillPresent {
		r.liveMu.Unlock()
		r.peersMu.RUnlock()
		return fleet.LiveSessionSummary{}, fleet.ErrUnavailable
	}
	if len(r.liveSessions) >= maxRouterLiveSessions {
		r.liveMu.Unlock()
		r.peersMu.RUnlock()
		go r.revokePeerSessionBestEffort(bind.SourceID, bind.SourceEpoch, req.ActorSubject, peerResp.PeerSessionID, bind.WorkspaceHandle, bind.SlotHandle, wsGen, slotGen)
		return fleet.LiveSessionSummary{}, fleet.ErrRateLimited
	}
	r.liveSessions[hubSessID] = tracked
	if r.sessionsByFleet[req.FleetSessionID] == nil {
		r.sessionsByFleet[req.FleetSessionID] = make(map[string]struct{})
	}
	r.sessionsByFleet[req.FleetSessionID][hubSessID] = struct{}{}
	r.liveMu.Unlock()
	r.peersMu.RUnlock()

	return fleet.LiveSessionSummary{
		SessionID:           hubSessID,
		ResourceRef:         req.WorkspaceRef,
		SlotRef:             req.SlotRef,
		ProtocolProfile:     tracked.protocol,
		AccessMode:          tracked.accessMode,
		SupportsDynamicMode: tracked.supportsDynMode,
		ControlFence:        tracked.controlFence,
		WebSocketPath:       "/api/v1/live-sessions/" + hubSessID + "/ws",
		ConnectSubprotocol:  fleetTicketSubprotoPrefix + hubToken,
		ExpiresAt:           expAt,
		IdleReclaimPaused:   peerResp.IdleReclaimPaused,
	}, nil
}

func (r *Router) ResolveLiveSessionTarget(fleetSessionID, actorSubject, sessionID string) (string, string, bool) {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	sess, ok := r.liveSessions[sessionID]
	if !ok || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		return "", "", false
	}
	return sess.wsRef, sess.slotRef, true
}

func (r *Router) UpdateLiveSessionMode(ctx context.Context, fleetSessionID, actorSubject, sessionID string, mode fleet.AccessMode, allowControl bool, ticketID string) (fleet.LiveModeResult, error) {
	r.liveMu.Lock()
	sess, ok := r.liveSessions[sessionID]
	r.liveMu.Unlock()
	if !ok || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	sess.modeMu.Lock()
	defer sess.modeMu.Unlock()

	// H08: Refuse mode transition if session was concurrently revoked.
	if sess.revoked.Load() {
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	if !sess.supportsDynMode {
		return fleet.LiveModeResult{}, fleet.ErrUnsupportedSlot
	}
	if mode == fleet.AccessModeControl && !allowControl {
		return fleet.LiveModeResult{}, fleet.ErrForbiddenAction
	}
	peer, ok := r.getPeer(sess.sourceID)
	if !ok {
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	livePeer, ok := peer.(PeerLiveClient)
	if !ok {
		return fleet.LiveModeResult{}, fleet.ErrCapabilityDisabled
	}
	modeCtx, modeCancel := context.WithCancel(ctx)
	sess.cancelMu.Lock()
	sess.activeModeCancel = modeCancel
	revokedNow := sess.revoked.Load()
	sess.cancelMu.Unlock()
	defer func() {
		sess.cancelMu.Lock()
		sess.activeModeCancel = nil
		sess.cancelMu.Unlock()
		modeCancel()
	}()
	if revokedNow {
		return fleet.LiveModeResult{}, fleet.ErrLiveSessionNotFound
	}
	// H01: Bind delegation strictly to exact PeerSessionID + target handles + generations.
	delegation, _, err := r.signDelegation(modeCtx, ActionLiveMode, DelegationClaims{
		Audience:        sess.sourceID,
		ActorSubject:    actorSubject,
		SourceEpoch:     sess.sourceEpoch,
		WorkspaceHandle: sess.wsHandle,
		SlotHandle:      sess.slotHandle,
		PeerSessionID:   sess.peerSessionID,
		ExpectedWSGen:   sess.wsGen,
		ExpectedSlotGen: sess.slotGen,
		AccessMode:      mode,
	})
	if err != nil {
		return fleet.LiveModeResult{}, err
	}
	res, err := livePeer.UpdateLiveSessionMode(modeCtx, delegation, sess.peerSessionID, LiveModeUpdateRequest{
		AccessMode:             mode,
		AllowControl:           allowControl,
		ControlLeaseTTLSeconds: r.defaultLeaseTTL,
	})
	if err != nil {
		return fleet.LiveModeResult{}, err
	}
	if res.AccessMode != fleet.AccessModeView && res.AccessMode != fleet.AccessModeControl {
		return fleet.LiveModeResult{}, ErrPeerProtocol
	}
	if res.AccessMode == fleet.AccessModeControl && !allowControl {
		return fleet.LiveModeResult{}, fleet.ErrForbiddenAction
	}
	sess.accessMode = res.AccessMode
	sess.controlFence = res.ControlFence
	return fleet.LiveModeResult{
		SessionID:    sessionID,
		AccessMode:   res.AccessMode,
		ControlFence: res.ControlFence,
		TicketID:     ticketID,
	}, nil
}

func (r *Router) RevokeLiveSession(ctx context.Context, fleetSessionID, actorSubject, sessionID string) error {
	r.liveMu.Lock()
	sess, ok := r.liveSessions[sessionID]
	if !ok || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		r.liveMu.Unlock()
		return fleet.ErrLiveSessionNotFound
	}
	sess.revoked.Store(true)
	delete(r.liveSessions, sessionID)
	if set, exists := r.sessionsByFleet[fleetSessionID]; exists {
		delete(set, sessionID)
		if len(set) == 0 {
			delete(r.sessionsByFleet, fleetSessionID)
		}
	}
	r.liveMu.Unlock()

	sess.cancelActive()

	peer, ok := r.getPeer(sess.sourceID)
	if !ok {
		return nil
	}
	livePeer, ok := peer.(PeerLiveClient)
	if !ok {
		return nil
	}
	delegation, _, err := r.signDelegation(ctx, ActionLiveRevoke, DelegationClaims{
		Audience:        sess.sourceID,
		ActorSubject:    actorSubject,
		SourceEpoch:     sess.sourceEpoch,
		WorkspaceHandle: sess.wsHandle,
		SlotHandle:      sess.slotHandle,
		PeerSessionID:   sess.peerSessionID,
		ExpectedWSGen:   sess.wsGen,
		ExpectedSlotGen: sess.slotGen,
	})
	if err != nil {
		return err
	}
	return livePeer.RevokeLiveSession(ctx, delegation, sess.peerSessionID)
}

// ActiveFleetSessions returns the distinct Fleet session keys currently owning
// active or pending Live sessions so Server.ReverifyActiveSessions can verify
// live-only sessions after Redis Pub/Sub reconnects (H13).
func (r *Router) ActiveFleetSessions() []string {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	out := make([]string, 0, len(r.sessionsByFleet))
	for fk := range r.sessionsByFleet {
		out = append(out, fk)
	}
	return out
}

func (r *Router) RevokeFleetSession(fleetSessionID string) {
	if fleetSessionID == "" {
		return
	}
	var sessions []*routedLiveSession
	r.liveMu.Lock()
	if ids, ok := r.sessionsByFleet[fleetSessionID]; ok {
		for id := range ids {
			if sess, exists := r.liveSessions[id]; exists {
				sess.revoked.Store(true)
				sessions = append(sessions, sess)
				delete(r.liveSessions, id)
			}
		}
		delete(r.sessionsByFleet, fleetSessionID)
	}
	r.liveMu.Unlock()

	for _, sess := range sessions {
		sess.cancelActive()
		go r.revokePeerSessionBestEffort(sess.sourceID, sess.sourceEpoch, sess.actorSubject, sess.peerSessionID, sess.wsHandle, sess.slotHandle, sess.wsGen, sess.slotGen)
	}
}

func (r *Router) RevokeAllSessions() {
	var sessions []*routedLiveSession
	r.liveMu.Lock()
	for id, sess := range r.liveSessions {
		sess.revoked.Store(true)
		sessions = append(sessions, sess)
		delete(r.liveSessions, id)
	}
	r.sessionsByFleet = make(map[string]map[string]struct{})
	r.liveMu.Unlock()

	for _, sess := range sessions {
		sess.cancelActive()
		go r.revokePeerSessionBestEffort(sess.sourceID, sess.sourceEpoch, sess.actorSubject, sess.peerSessionID, sess.wsHandle, sess.slotHandle, sess.wsGen, sess.slotGen)
	}
}

func (r *Router) ServeLiveWebSocket(w http.ResponseWriter, req *http.Request, fleetSessionID, actorSubject, sessionID string) error {
	reqProto, presentedToken := extractSubprotocols(req.Header.Values("Sec-WebSocket-Protocol"))

	r.liveMu.Lock()
	sess, ok := r.liveSessions[sessionID]
	if !ok || sess.fleetSessionID != fleetSessionID || sess.actorSubject != actorSubject {
		r.liveMu.Unlock()
		return fleet.ErrLiveSessionNotFound
	}
	if sess.consumed || sess.connecting || sess.hubConnectToken == "" || !r.clock().UTC().Before(sess.ticketExpiresAt) {
		r.liveMu.Unlock()
		return fleet.ErrTicketInvalid
	}
	if reqProto != sess.protocol || subtle.ConstantTimeCompare([]byte(presentedToken), []byte(sess.hubConnectToken)) != 1 {
		r.liveMu.Unlock()
		return fleet.ErrTicketInvalid
	}
	// Consume single-use browser token atomically before network dial.
	sess.consumed = true
	sess.connecting = true
	sess.hubConnectToken = ""
	peerToken := sess.peerConnectToken
	sess.peerConnectToken = ""
	r.liveMu.Unlock()

	// H08 + H15: Mark revoked and remove consumed session on WS exit so capacity
	// never leaks and late mode calls cannot slip through after disconnect.
	cleanupSession := func() {
		sess.revoked.Store(true)
		r.liveMu.Lock()
		sess.connecting = false
		if current, exists := r.liveSessions[sessionID]; exists && current == sess {
			delete(r.liveSessions, sessionID)
		}
		if set, exists := r.sessionsByFleet[fleetSessionID]; exists {
			delete(set, sessionID)
			if len(set) == 0 {
				delete(r.sessionsByFleet, fleetSessionID)
			}
		}
		r.liveMu.Unlock()
	}
	defer cleanupSession()

	peer, ok := r.getPeer(sess.sourceID)
	if !ok {
		return fleet.ErrLiveSessionNotFound
	}
	livePeer, ok := peer.(PeerLiveClient)
	if !ok {
		return fleet.ErrCapabilityDisabled
	}

	streamCtx, cancel := context.WithCancel(req.Context())
	// H07 + H08: Read sess.accessMode under modeMu and register cancel under cancelMu
	// so revocation can cancel an active stream immediately without blocking on modeMu.
	sess.modeMu.Lock()
	currentAccessMode := sess.accessMode
	sess.modeMu.Unlock()

	sess.cancelMu.Lock()
	if sess.revoked.Load() {
		sess.cancelMu.Unlock()
		cancel()
		return fleet.ErrLiveSessionNotFound
	}
	sess.activeStreamCancel = cancel
	sess.cancelMu.Unlock()
	defer func() {
		sess.cancelMu.Lock()
		sess.activeStreamCancel = nil
		sess.cancelMu.Unlock()
		cancel()
	}()

	delegation, _, err := r.signDelegation(streamCtx, ActionLiveConnect, DelegationClaims{
		Audience:        sess.sourceID,
		ActorSubject:    actorSubject,
		SourceEpoch:     sess.sourceEpoch,
		WorkspaceHandle: sess.wsHandle,
		SlotHandle:      sess.slotHandle,
		PeerSessionID:   sess.peerSessionID,
		ExpectedWSGen:   sess.wsGen,
		ExpectedSlotGen: sess.slotGen,
		AccessMode:      currentAccessMode,
	})
	if err != nil {
		return err
	}

	liveness := func(checkCtx context.Context) bool {
		if _, exists := r.getPeer(sess.sourceID); !exists {
			return false
		}
		if r.sessionLiveness != nil {
			return r.sessionLiveness(checkCtx, fleetSessionID)
		}
		return true
	}
	return livePeer.BridgeLiveWebSocket(w, req.WithContext(streamCtx), delegation, sess.peerSessionID, peerToken, sess.protocol, liveness)
}

func (r *Router) revokePeerSessionBestEffort(sourceID, sourceEpoch, actorSubject, peerSessionID, wsHandle, slotHandle string, wsGen, slotGen uint64) {
	peer, ok := r.getPeer(sourceID)
	if !ok {
		return
	}
	livePeer, ok := peer.(PeerLiveClient)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultPeerRevokeTimeout)
	defer cancel()
	delegation, _, err := r.signDelegation(ctx, ActionLiveRevoke, DelegationClaims{
		Audience:        sourceID,
		ActorSubject:    actorSubject,
		SourceEpoch:     sourceEpoch,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		PeerSessionID:   peerSessionID,
		ExpectedWSGen:   wsGen,
		ExpectedSlotGen: slotGen,
	})
	if err != nil {
		return
	}
	_ = livePeer.RevokeLiveSession(ctx, delegation, peerSessionID)
}

func (r *Router) pruneExpiredLiveLocked(now time.Time) {
	for id, sess := range r.liveSessions {
		if (!sess.connecting && sess.consumed) || (!sess.consumed && !sess.connecting && !now.Before(sess.ticketExpiresAt)) {
			delete(r.liveSessions, id)
			if set, ok := r.sessionsByFleet[sess.fleetSessionID]; ok {
				delete(set, id)
				if len(set) == 0 {
					delete(r.sessionsByFleet, sess.fleetSessionID)
				}
			}
		}
	}
}

// --- RecordingController ---

func (r *Router) ListSlotRecordings(ctx context.Context, wsRef, slotRef string, limit int) (fleet.RecordingListResponse, error) {
	bind, err := r.resolveTarget(ctx, wsRef, slotRef)
	if err != nil {
		return fleet.RecordingListResponse{}, err
	}
	peer, ok := r.getPeer(bind.SourceID)
	if !ok {
		return fleet.RecordingListResponse{}, fleet.ErrUnsupportedSlot
	}
	recPeer, ok := peer.(PeerRecordingClient)
	if !ok {
		return fleet.RecordingListResponse{}, fleet.ErrCapabilityDisabled
	}
	delegation, _, err := r.signDelegation(ctx, ActionRecordingList, DelegationClaims{
		Audience:        bind.SourceID,
		SourceEpoch:     bind.SourceEpoch,
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
	})
	if err != nil {
		return fleet.RecordingListResponse{}, err
	}
	res, err := recPeer.ListRecordings(ctx, delegation, bind.WorkspaceHandle, bind.SlotHandle, limit)
	if err != nil {
		return fleet.RecordingListResponse{}, err
	}
	items := make([]fleet.RecordingSummary, 0, len(res.Items))
	for _, item := range res.Items {
		if strings.TrimSpace(item.RecordingHandle) == "" {
			continue
		}
		summary, ok := r.registerAndSummarizeRecording(bind, item)
		if !ok {
			continue
		}
		items = append(items, summary)
	}
	return fleet.RecordingListResponse{
		ResourceRef: wsRef,
		SlotRef:     slotRef,
		Items:       items,
	}, nil
}

func (r *Router) StartSlotRecording(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) (fleet.RecordingSummary, error) {
	bind, err := r.resolveTarget(ctx, wsRef, slotRef)
	if err != nil {
		return fleet.RecordingSummary{}, err
	}
	wsGen := expectedWSGen
	if wsGen == 0 {
		wsGen = bind.WorkspaceGen
	}
	slotGen := expectedSlotGen
	if slotGen == 0 {
		slotGen = bind.SlotGen
	}
	if wsGen == 0 || slotGen == 0 || wsGen != bind.WorkspaceGen || slotGen != bind.SlotGen {
		return fleet.RecordingSummary{}, fleet.ErrGenerationConflict
	}
	peer, ok := r.getPeer(bind.SourceID)
	if !ok {
		return fleet.RecordingSummary{}, fleet.ErrUnsupportedSlot
	}
	recPeer, ok := peer.(PeerRecordingClient)
	if !ok {
		return fleet.RecordingSummary{}, fleet.ErrCapabilityDisabled
	}
	delegation, _, err := r.signDelegation(ctx, ActionRecordingStart, DelegationClaims{
		Audience:        bind.SourceID,
		SourceEpoch:     bind.SourceEpoch,
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   wsGen,
		ExpectedSlotGen: slotGen,
	})
	if err != nil {
		return fleet.RecordingSummary{}, err
	}
	item, err := recPeer.StartRecording(ctx, delegation, RecordingStartRequest{
		WorkspaceHandle: bind.WorkspaceHandle,
		SlotHandle:      bind.SlotHandle,
		ExpectedWSGen:   wsGen,
		ExpectedSlotGen: slotGen,
	})
	if err != nil {
		return fleet.RecordingSummary{}, err
	}
	if strings.TrimSpace(item.RecordingHandle) == "" || strings.TrimSpace(item.RecordingVersion) == "" {
		return fleet.RecordingSummary{}, ErrPeerProtocol
	}
	summary, ok := r.registerAndSummarizeRecording(bind, item)
	if !ok {
		return fleet.RecordingSummary{}, fleet.ErrRateLimited
	}
	return summary, nil
}

func (r *Router) FinalizeRecording(ctx context.Context, recordingRef string) (fleet.RecordingSummary, bool, error) {
	rb, ok := r.lookupRecordingBinding(recordingRef)
	if !ok {
		return fleet.RecordingSummary{}, false, fleet.ErrNotFound
	}
	peer, ok := r.getPeer(rb.SourceID)
	if !ok {
		return fleet.RecordingSummary{}, false, fleet.ErrNotFound
	}
	recPeer, ok := peer.(PeerRecordingClient)
	if !ok {
		return fleet.RecordingSummary{}, false, fleet.ErrCapabilityDisabled
	}
	delegation, _, err := r.signDelegation(ctx, ActionRecordingFinalize, DelegationClaims{
		Audience:         rb.SourceID,
		SourceEpoch:      rb.SourceEpoch,
		WorkspaceHandle:  rb.WorkspaceHandle,
		SlotHandle:       rb.SlotHandle,
		RecordingHandle:  rb.RecordingHandle,
		RecordingVersion: rb.RecordingVersion,
	})
	if err != nil {
		return fleet.RecordingSummary{}, false, err
	}
	resp, err := recPeer.FinalizeRecording(ctx, delegation, rb.WorkspaceHandle, rb.SlotHandle, rb.RecordingHandle, rb.RecordingVersion)
	if err != nil {
		return fleet.RecordingSummary{}, false, err
	}
	// M24: Reject empty recording metadata from Peer rather than fabricating fallback bindings.
	if strings.TrimSpace(resp.Recording.RecordingHandle) == "" || strings.TrimSpace(resp.Recording.RecordingVersion) == "" {
		return fleet.RecordingSummary{}, false, ErrPeerProtocol
	}
	updatedBind := fleet.ResourceBinding{
		SourceID:        rb.SourceID,
		SourceEpoch:     rb.SourceEpoch,
		WorkspaceRef:    rb.WorkspaceRef,
		SlotRef:         rb.SlotRef,
		WorkspaceHandle: rb.WorkspaceHandle,
		SlotHandle:      rb.SlotHandle,
		WorkspaceGen:    rb.WorkspaceGen,
		SlotGen:         rb.SlotGen,
	}
	summary, registered := r.registerAndSummarizeRecording(updatedBind, resp.Recording)
	if !registered {
		return fleet.RecordingSummary{}, false, fleet.ErrRateLimited
	}
	return summary, resp.AcceptedAsync, nil
}

func (r *Router) OpenRecordingVideo(ctx context.Context, recordingRef string) (fleet.RecordingVideoStream, error) {
	rb, ok := r.pinRecordingBinding(recordingRef)
	if !ok {
		return fleet.RecordingVideoStream{}, fleet.ErrNotFound
	}
	peer, ok := r.getPeer(rb.SourceID)
	if !ok {
		r.unpinRecordingBinding(recordingRef)
		return fleet.RecordingVideoStream{}, fleet.ErrNotFound
	}
	recPeer, ok := peer.(PeerRecordingClient)
	if !ok {
		r.unpinRecordingBinding(recordingRef)
		return fleet.RecordingVideoStream{}, fleet.ErrCapabilityDisabled
	}

	// M13: Register active stream cancellation so RemovePeer aborts open playback immediately.
	streamCtx, streamCancel := context.WithCancel(ctx)
	r.peersMu.RLock()
	_, peerStillPresent := r.peers[rb.SourceID]
	r.recMu.Lock()
	if !peerStillPresent {
		r.recMu.Unlock()
		r.peersMu.RUnlock()
		streamCancel()
		r.unpinRecordingBinding(recordingRef)
		return fleet.RecordingVideoStream{}, fleet.ErrNotFound
	}
	r.nextRecStreamID++
	streamID := r.nextRecStreamID
	if r.activeRecCancel[rb.SourceID] == nil {
		r.activeRecCancel[rb.SourceID] = make(map[uint64]context.CancelFunc)
	}
	r.activeRecCancel[rb.SourceID][streamID] = streamCancel
	r.recMu.Unlock()
	r.peersMu.RUnlock()

	unregisterStream := func() {
		streamCancel()
		r.recMu.Lock()
		if set, ok := r.activeRecCancel[rb.SourceID]; ok {
			delete(set, streamID)
			if len(set) == 0 {
				delete(r.activeRecCancel, rb.SourceID)
			}
		}
		r.recMu.Unlock()
		r.unpinRecordingBinding(recordingRef)
	}

	var fleetSessID, actorSub, apprDigest string
	if ec, ok := fleet.ExecutionContextFromContext(ctx); ok {
		fleetSessID = ec.FleetSessionID
		actorSub = ec.ActorSubject
		apprDigest = ec.ApprovalDigest
	}
	// M10: Mint a fresh short-lived Ed25519 delegation per upstream Range chunk
	// so multi-minute Seekable WebM playback never fails on 30s token expiry!
	signChunkDelegation := func(chunkCtx context.Context) (string, error) {
		tok, _, err := r.signDelegation(chunkCtx, ActionRecordingPlay, DelegationClaims{
			Audience:         rb.SourceID,
			OperationID:      newRandomHex("fop_", 12),
			ActorSubject:     actorSub,
			ApprovalDigest:   apprDigest,
			SourceEpoch:      rb.SourceEpoch,
			RecordingHandle:  rb.RecordingHandle,
			RecordingVersion: rb.RecordingVersion,
		})
		return tok, err
	}
	liveness := func(checkCtx context.Context) bool {
		if streamCtx.Err() != nil {
			return false
		}
		if _, exists := r.getPeer(rb.SourceID); !exists {
			return false
		}
		if fleetSessID != "" && r.sessionLiveness != nil {
			return r.sessionLiveness(checkCtx, fleetSessID)
		}
		return true
	}
	stream, err := recPeer.OpenRecordingVideo(streamCtx, signChunkDelegation, rb.RecordingHandle, rb.RecordingVersion, rb.SizeBytes, liveness)
	if err != nil {
		unregisterStream()
		return fleet.RecordingVideoStream{}, err
	}
	// M08: Strictly reject any peer returning a non-video/webm ContentType rather than mutating it.
	if stream.ContentType != "video/webm" {
		if stream.Close != nil {
			_ = stream.Close()
		}
		unregisterStream()
		return fleet.RecordingVideoStream{}, ErrPeerProtocol
	}
	origClose := stream.Close
	var once sync.Once
	stream.Close = func() error {
		var closeErr error
		once.Do(func() {
			unregisterStream()
			if origClose != nil {
				closeErr = origClose()
			}
		})
		return closeErr
	}
	return stream, nil
}

func (r *Router) registerAndSummarizeRecording(bind fleet.ResourceBinding, item PeerRecordingItem) (fleet.RecordingSummary, bool) {
	handle := strings.TrimSpace(item.RecordingHandle)
	ver := strings.TrimSpace(item.RecordingVersion)
	// M24: Reject missing recording handle or version rather than inventing fallback values.
	if handle == "" || ver == "" {
		return fleet.RecordingSummary{}, false
	}
	// H03: Bind Hub recording_ref immutably to (SourceID, SourceEpoch, WorkspaceRef, SlotRef, RecordingHandle, RecordingVersion)
	// so cross-epoch, cross-workspace, or replaced-version recordings NEVER inherit an older playback grant!
	scopedKey := fmt.Sprintf("%d:%s;%d:%s;%d:%s;%d:%s;%d:%s",
		len(bind.SourceEpoch), bind.SourceEpoch,
		len(bind.WorkspaceRef), bind.WorkspaceRef,
		len(bind.SlotRef), bind.SlotRef,
		len(handle), handle,
		len(ver), ver,
	)
	hubRecRef := r.redactor.RecordingRefScoped(bind.SourceID, scopedKey)

	var evictedRefs []string
	var invalidSubs []func(string)

	r.peersMu.RLock()
	_, peerPresent := r.peers[bind.SourceID]
	r.recMu.Lock()
	if !peerPresent {
		r.recMu.Unlock()
		r.peersMu.RUnlock()
		return fleet.RecordingSummary{}, false
	}
	if existing, ok := r.recordingRefs[hubRecRef]; ok {
		if existing.elem != nil {
			r.recordingLRU.MoveToFront(existing.elem)
		}
	} else {
		// M12 + M13: Enforce strict hard ceiling maxRouterRecordingBindings and
		// collect evicted refs so Server revokes any lingering playback grants!
		for len(r.recordingRefs) >= maxRouterRecordingBindings {
			evicted := false
			for e := r.recordingLRU.Back(); e != nil; e = e.Prev() {
				cand := e.Value.(*recordingEntry)
				if cand.pinCount == 0 {
					cand.invalidated.Store(true)
					r.recordingLRU.Remove(e)
					delete(r.recordingRefs, cand.binding.HubRecordingRef)
					evictedRefs = append(evictedRefs, cand.binding.HubRecordingRef)
					evicted = true
					break
				}
			}
			if !evicted {
				r.recMu.Unlock()
				r.peersMu.RUnlock()
				return fleet.RecordingSummary{}, false
			}
		}
		entry := &recordingEntry{
			binding: RecordingBinding{
				HubRecordingRef:  hubRecRef,
				SourceID:         bind.SourceID,
				SourceEpoch:      bind.SourceEpoch,
				WorkspaceHandle:  bind.WorkspaceHandle,
				SlotHandle:       bind.SlotHandle,
				RecordingHandle:  handle,
				RecordingVersion: ver,
				WorkspaceRef:     bind.WorkspaceRef,
				SlotRef:          bind.SlotRef,
				WorkspaceGen:     bind.WorkspaceGen,
				SlotGen:          bind.SlotGen,
				ContentType:      "video/webm",
				SizeBytes:        item.BytesTotal,
			},
		}
		entry.elem = r.recordingLRU.PushFront(entry)
		r.recordingRefs[hubRecRef] = entry
		if len(evictedRefs) > 0 {
			for _, fn := range r.recInvalidSubs {
				invalidSubs = append(invalidSubs, fn)
			}
		}
	}
	r.recMu.Unlock()
	r.peersMu.RUnlock()
	for _, ref := range evictedRefs {
		for _, fn := range invalidSubs {
			fn(ref)
		}
	}

	return fleet.RecordingSummary{
		RecordingRef: hubRecRef,
		ResourceRef:  bind.WorkspaceRef,
		SlotRef:      bind.SlotRef,
		State:        SanitizeRecordingState(item.State),
		Width:        item.Width,
		Height:       item.Height,
		FPS:          item.FPS,
		DurationMS:   item.DurationMS,
		BytesTotal:   item.BytesTotal,
		Playable:     item.Playable,
		CreatedAt:    item.CreatedAt,
		FinalizedAt:  item.FinalizedAt,
	}, true
}

func (r *Router) lookupRecordingBinding(hubRecRef string) (RecordingBinding, bool) {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	b, ok := r.recordingRefs[hubRecRef]
	if !ok {
		return RecordingBinding{}, false
	}
	if b.elem != nil {
		r.recordingLRU.MoveToFront(b.elem)
	}
	return b.binding, true
}

func (r *Router) pinRecordingBinding(hubRecRef string) (RecordingBinding, bool) {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	b, ok := r.recordingRefs[hubRecRef]
	if !ok {
		return RecordingBinding{}, false
	}
	b.pinCount++
	if b.elem != nil {
		r.recordingLRU.MoveToFront(b.elem)
	}
	return b.binding, true
}

func (r *Router) unpinRecordingBinding(hubRecRef string) {
	r.recMu.Lock()
	defer r.recMu.Unlock()
	if b, ok := r.recordingRefs[hubRecRef]; ok && b.pinCount > 0 {
		b.pinCount--
	}
}

func extractSubprotocols(headers []string) (proto, token string) {
	for _, h := range headers {
		for _, part := range strings.Split(h, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, fleetTicketSubprotoPrefix) && token == "" {
				token = strings.TrimPrefix(p, fleetTicketSubprotoPrefix)
			} else if (p == "product-terminal.v1" || p == "product-rfb.v1") && proto == "" {
				proto = p
			}
		}
	}
	return proto, token
}

func newRandomHex(prefix string, numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}

func newBase64Token(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

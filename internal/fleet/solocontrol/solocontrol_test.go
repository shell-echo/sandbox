package solocontrol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/fleet"
)

type stubDirectDriver struct {
	mu    sync.Mutex
	slots map[string]composable.DirectSlotObservation
}

func (d *stubDirectDriver) CreateSlot(_ context.Context, req composable.DirectSlotCreateRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.slots == nil {
		d.slots = make(map[string]composable.DirectSlotObservation)
	}
	d.slots[req.SlotID] = composable.DirectSlotObservation{
		SlotID:           req.SlotID,
		ResourceKind:     composable.ResourceKindComposableSlot,
		Present:          true,
		Running:          true,
		WorkspaceKeyHash: req.WorkspaceKeyHash,
		SessionID:        req.SessionID,
		SlotGeneration:   req.SlotGeneration,
		CapabilityID:     req.CapabilityID,
		SpecDigest:       req.SpecDigest,
	}
	return nil
}

func (d *stubDirectDriver) InspectSlot(_ context.Context, slotID string) (composable.DirectSlotObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if obs, ok := d.slots[slotID]; ok {
		return obs, nil
	}
	return composable.DirectSlotObservation{SlotID: slotID, Present: false}, nil
}

func (d *stubDirectDriver) StopAndRemoveSlot(_ context.Context, slotID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.slots, slotID)
	return nil
}

func (d *stubDirectDriver) ListSlots(_ context.Context) ([]composable.RuntimeSlotInfo, error) {
	return nil, nil
}

type stubPTYOpener struct{}

func (stubPTYOpener) OpenSlotPTY(_ context.Context, _, _ string, _ composable.SlotPTYOptions) (composable.SlotPTYProcess, error) {
	return nil, errors.New("not invoked in handshake test")
}

type stubRFBOpener struct{}

func (stubRFBOpener) OpenSlotRFB(_ context.Context, _, _ string, _ composable.SlotRFBOptions) (composable.SlotRFBStream, error) {
	return nil, errors.New("not invoked in handshake test")
}

type testLiveSlotVerifier struct {
	mgr *composable.Manager
}

func (v testLiveSlotVerifier) VerifyLiveSlot(
	_ context.Context,
	tenantID, workspaceID string,
	workspaceGen uint64,
	capID composable.Capability,
	slotID string,
	slotGen uint64,
) (live.SlotBinding, error) {
	inv := v.mgr.ObserveInventory()
	for _, ws := range inv.Workspaces {
		if ws.TenantID != tenantID || ws.ID != workspaceID {
			continue
		}
		if ws.Generation != workspaceGen {
			return live.SlotBinding{}, live.ErrSlotUnavailable
		}
		for _, sl := range ws.Slots {
			if sl.CapabilityID == string(capID) && sl.SlotID == slotID && sl.SlotGeneration == slotGen {
				return live.SlotBinding{
					SlotID:         sl.SlotID,
					SlotGeneration: sl.SlotGeneration,
					ResourceKind:   composable.ResourceKindComposableSlot,
					Capability:     capID,
				}, nil
			}
		}
	}
	return live.SlotBinding{}, live.ErrSlotUnavailable
}

func (v testLiveSlotVerifier) TouchSlotActivity(tenantID, workspaceID string, capID composable.Capability) {
	v.mgr.TouchSlotActivity(tenantID, workspaceID, capID)
}

func newTestSoloManager(t *testing.T, liveFlags composable.LiveFeatureFlags) *composable.Manager {
	t.Helper()
	presets := composable.DefaultPresets("1000:1000")
	codingSpec := presets[composable.PresetCoding]
	codingSpec.WorkspaceMountMode = composable.MountNone
	presets[composable.PresetCoding] = codingSpec
	browserSpec := presets[composable.PresetBrowser]
	browserSpec.Enabled = true
	browserSpec.WorkspaceMountMode = composable.MountNone
	presets[composable.PresetBrowser] = browserSpec
	desktopSpec := presets[composable.PresetDesktop]
	desktopSpec.Enabled = true
	desktopSpec.WorkspaceMountMode = composable.MountNone
	presets[composable.PresetDesktop] = desktopSpec

	reg, err := composable.Compile(composable.CompileInput{Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	store, err := composable.OpenStore("")
	if err != nil {
		t.Fatal(err)
	}
	alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: &stubDirectDriver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrOpts := []composable.ManagerOption{
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithRichAllocator(alloc),
		composable.WithLiveFeatureFlags(liveFlags),
	}
	if liveFlags.TerminalStream {
		mgrOpts = append(mgrOpts, composable.WithSlotPTYOpener(stubPTYOpener{}))
	}
	if liveFlags.RFB {
		mgrOpts = append(mgrOpts, composable.WithSlotRFBOpener(stubRFBOpener{}))
	}
	mgr, err := composable.NewManager(nil, mgrOpts...)
	if err != nil {
		t.Fatal(err)
	}
	return mgr
}

func TestSoloControlFencedOpsAndExactSlotDetachC1(t *testing.T) {
	ctx := context.Background()
	mgr := newTestSoloManager(t, composable.LiveFeatureFlags{})

	wsState, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-secret-raw",
		OwnerSubject: "ops@example.internal",
		TenantID:     "tenant-secret-raw",
		Capabilities: []composable.Capability{composable.CapabilityCoding, composable.CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	redactor, err := fleet.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	mutated := 0
	ctrl, err := New(Options{
		Manager:        mgr,
		Redactor:       redactor,
		OnStateMutated: func() { mutated++ },
	})
	if err != nil {
		t.Fatal(err)
	}

	wsRef := redactor.WorkspaceRef("tenant-secret-raw", "ws-secret-raw")
	findBrowserSlot := func() composable.ObservedSlot {
		for _, sl := range mgr.ObserveInventory().Workspaces[0].Slots {
			if sl.CapabilityID == string(composable.CapabilityBrowser) {
				return sl
			}
		}
		return composable.ObservedSlot{}
	}
	browserSlot := findBrowserSlot()
	if browserSlot.SlotID == "" {
		t.Fatal("expected browser slot to be attached")
	}
	browserRef := redactor.SlotRef(browserSlot.SlotID)

	// Stale generation fence must fail with ErrGenerationConflict.
	if err := ctrl.RevokeWorkspaceAccess(ctx, wsRef, wsState.Generation+99); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("stale workspace revoke got %v want ErrGenerationConflict", err)
	}
	if err := ctrl.RevokeSlotAccess(ctx, wsRef, browserRef, wsState.Generation, browserSlot.SlotGeneration+1); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("stale slot revoke got %v want ErrGenerationConflict", err)
	}
	// Valid generation revokes cleanly.
	if err := ctrl.RevokeSlotAccess(ctx, wsRef, browserRef, wsState.Generation, browserSlot.SlotGeneration); err != nil {
		t.Fatalf("valid slot revoke: %v", err)
	}
	if err := ctrl.RevokeWorkspaceAccess(ctx, wsRef, wsState.Generation); err != nil {
		t.Fatalf("valid workspace revoke: %v", err)
	}

	// C1: Replace the browser slot inside the SAME workspace (detach + re-attach),
	// keeping the SAME workspace generation while producing a NEW slotID & slotGen.
	// Attempting to detach using the OLD (browserRef, oldSlotGen) MUST fail and
	// leave the NEW replacement slot completely intact!
	if err := mgr.DetachSlotForTenant(ctx, "tenant-secret-raw", "ws-secret-raw", wsState.Generation, composable.CapabilityBrowser); err != nil {
		t.Fatalf("DetachSlotForTenant: %v", err)
	}
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-secret-raw", "ws-secret-raw", wsState.Generation, composable.CapabilityBrowser); err != nil {
		t.Fatalf("AttachSlotForTenant: %v", err)
	}
	newBrowser := findBrowserSlot()
	if newBrowser.SlotID == "" || newBrowser.SlotID == browserSlot.SlotID {
		t.Fatalf("expected replaced browser slot with distinct SlotID, old=%s new=%s", browserSlot.SlotID, newBrowser.SlotID)
	}
	wsGenNow := mgr.ObserveInventory().Workspaces[0].Generation
	// Attempt stale DetachSlot with old ref + old slot gen: must fail!
	if err := ctrl.DetachSlot(ctx, wsRef, browserRef, wsGenNow, browserSlot.SlotGeneration); !errors.Is(err, fleet.ErrNotFound) && !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("stale replaced-slot detach got %v want ErrNotFound/ErrGenerationConflict (C1)", err)
	}
	// Attempt DetachSlot with NEW ref but OLD slot generation: must fail with ErrGenerationConflict!
	newBrowserRef := redactor.SlotRef(newBrowser.SlotID)
	if err := ctrl.DetachSlot(ctx, wsRef, newBrowserRef, wsGenNow, browserSlot.SlotGeneration); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("stale slot generation detach got %v want ErrGenerationConflict (C1)", err)
	}
	// Verify replacement browser slot is STILL attached and untouched!
	stillThere := findBrowserSlot()
	if stillThere.SlotID != newBrowser.SlotID {
		t.Fatalf("C1 regression: failed stale detach affected replacement slot! got=%s want=%s", stillThere.SlotID, newBrowser.SlotID)
	}

	// Valid DetachSlot with exact new (newBrowserRef, newBrowser.SlotGeneration) succeeds.
	if err := ctrl.DetachSlot(ctx, wsRef, newBrowserRef, wsGenNow, newBrowser.SlotGeneration); err != nil {
		t.Fatalf("valid detach: %v", err)
	}

	// Stale generation fence must fail on destroy; matching generation succeeds.
	if err := ctrl.DestroyWorkspace(ctx, wsRef, wsGenNow+1); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("stale destroy got %v want ErrGenerationConflict", err)
	}
	latestGen := mgr.ObserveInventory().Workspaces[0].Generation
	if err := ctrl.DestroyWorkspace(ctx, wsRef, latestGen); err != nil {
		t.Fatalf("valid destroy: %v", err)
	}
	if err := ctrl.RevokeWorkspaceAccess(ctx, wsRef, latestGen); !errors.Is(err, fleet.ErrNotFound) {
		t.Fatalf("destroyed workspace revoke got %v want ErrNotFound", err)
	}
	if mutated < 4 {
		t.Fatalf("expected OnStateMutated notifications, got %d", mutated)
	}
}

func TestSoloControlRealLiveAuthorityOwnershipProtocolAndRevocation(t *testing.T) {
	ctx := context.Background()
	mgr := newTestSoloManager(t, composable.LiveFeatureFlags{
		TerminalStream: true,
		RFB:            true,
	})
	liveSrv, err := live.NewServer(live.ServerConfig{
		Host:            "127.0.0.1",
		Port:            18099,
		RFBEnabled:      true,
		AllowedOrigins:  []string{"http://127.0.0.1:18099"},
		TicketTTL:       30 * time.Second,
		ControlLeaseTTL: 60 * time.Second,
		MaxConnsPerSlot: 4,
		MaxTotalConns:   16,
		Verifier:        testLiveSlotVerifier{mgr: mgr},
		PTYOpener:       stubPTYOpener{},
		RFBOpener:       stubRFBOpener{},
	})
	if err != nil {
		t.Fatalf("live.NewServer: %v", err)
	}

	wsState, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-live-real",
		OwnerSubject: "dev@example.internal",
		TenantID:     "tenant-live",
		Capabilities: []composable.Capability{composable.CapabilityCoding, composable.CapabilityDesktop},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	redactor, err := fleet.NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := New(Options{
		Manager:          mgr,
		Redactor:         redactor,
		Live:             liveSrv,
		DefaultTicketTTL: 30,
		DefaultLeaseTTL:  60,
	})
	if err != nil {
		t.Fatal(err)
	}

	wsRef := redactor.WorkspaceRef("tenant-live", "ws-live-real")
	var codingSlot, desktopSlot composable.ObservedSlot
	for _, sl := range mgr.ObserveInventory().Workspaces[0].Slots {
		switch sl.CapabilityID {
		case string(composable.CapabilityCoding):
			codingSlot = sl
		case string(composable.CapabilityDesktop):
			desktopSlot = sl
		}
	}
	codingRef := redactor.SlotRef(codingSlot.SlotID)
	desktopRef := redactor.SlotRef(desktopSlot.SlotID)

	// H7: Requesting product-rfb.v1 on coding slot (no RFB support) MUST fail with ErrUnsupportedSlot.
	if _, err := ctrl.IssueLiveSession(ctx, fleet.LiveSessionRequest{
		FleetSessionID:  "fsesskey-a",
		WorkspaceRef:    wsRef,
		SlotRef:         codingRef,
		ActorSubject:    "admin-a",
		ProtocolProfile: live.ProtocolRFB,
		AccessMode:      fleet.AccessModeView,
	}); !errors.Is(err, fleet.ErrUnsupportedSlot) {
		t.Fatalf("RFB on coding slot got %v want ErrUnsupportedSlot (H7)", err)
	}

	// Issue terminal session on coding slot: must use fleet-ticket.* (H2) and SupportsDynamicMode=false (H8).
	termSess, err := ctrl.IssueLiveSession(ctx, fleet.LiveSessionRequest{
		FleetSessionID:       "fsesskey-a",
		WorkspaceRef:         wsRef,
		SlotRef:              codingRef,
		ActorSubject:         "admin-a",
		ProtocolProfile:      live.ProtocolTerminal,
		AccessMode:           fleet.AccessModeView,
		ExpectedWorkspaceGen: wsState.Generation,
		ExpectedSlotGen:      codingSlot.SlotGeneration,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession terminal: %v", err)
	}
	if !strings.HasPrefix(termSess.ConnectSubprotocol, "fleet-ticket.") || strings.Contains(termSess.ConnectSubprotocol, "product-ticket.") {
		t.Fatalf("H2: ConnectSubprotocol must use fleet-ticket.* and never leak product-ticket.*: %q", termSess.ConnectSubprotocol)
	}
	if termSess.SupportsDynamicMode {
		t.Fatal("H8: product-terminal.v1 must report SupportsDynamicMode=false")
	}

	// H8: Dynamic /mode on terminal session MUST fail with ErrUnsupportedSlot.
	if _, err := ctrl.UpdateLiveSessionMode(ctx, "fsesskey-a", "admin-a", termSess.SessionID, fleet.AccessModeControl, true, "INC-1"); !errors.Is(err, fleet.ErrUnsupportedSlot) {
		t.Fatalf("dynamic mode on terminal got %v want ErrUnsupportedSlot (H8)", err)
	}

	// H1: Cross-admin / cross-session revoke MUST fail with ErrLiveSessionNotFound.
	if err := ctrl.RevokeLiveSession(ctx, "fsesskey-b", "admin-b", termSess.SessionID); !errors.Is(err, fleet.ErrLiveSessionNotFound) {
		t.Fatalf("wrong owner revoke got %v want ErrLiveSessionNotFound (H1)", err)
	}

	// H2: ServeLiveWebSocket rejects wrong owner, wrong subprotocol, and replay!
	reqWrongOwner := httptest.NewRequest(http.MethodGet, termSess.WebSocketPath, nil)
	reqWrongOwner.Header.Set("Sec-WebSocket-Protocol", termSess.ProtocolProfile+", "+termSess.ConnectSubprotocol)
	if err := ctrl.ServeLiveWebSocket(httptest.NewRecorder(), reqWrongOwner, "fsesskey-b", "admin-b", termSess.SessionID); !errors.Is(err, fleet.ErrLiveSessionNotFound) {
		t.Fatalf("wrong owner WS got %v want ErrLiveSessionNotFound (H1/H2)", err)
	}

	reqBadToken := httptest.NewRequest(http.MethodGet, termSess.WebSocketPath, nil)
	reqBadToken.Header.Set("Sec-WebSocket-Protocol", termSess.ProtocolProfile+", fleet-ticket.000000000000000000000000000000000000000000000000")
	if err := ctrl.ServeLiveWebSocket(httptest.NewRecorder(), reqBadToken, "fsesskey-a", "admin-a", termSess.SessionID); !errors.Is(err, fleet.ErrTicketInvalid) {
		t.Fatalf("bad connect token WS got %v want ErrTicketInvalid (H2)", err)
	}

	// Valid first WS call atomically consumes the single-use connect token (non-WS HTTP recorder returns 400 from upgrader, which is expected; token is still consumed!).
	reqValidOnce := httptest.NewRequest(http.MethodGet, termSess.WebSocketPath, nil)
	reqValidOnce.Header.Set("Sec-WebSocket-Protocol", termSess.ProtocolProfile+", "+termSess.ConnectSubprotocol)
	_ = ctrl.ServeLiveWebSocket(httptest.NewRecorder(), reqValidOnce, "fsesskey-a", "admin-a", termSess.SessionID)
	// Second replay with the same ConnectSubprotocol MUST be rejected with ErrTicketInvalid!
	reqReplay := httptest.NewRequest(http.MethodGet, termSess.WebSocketPath, nil)
	reqReplay.Header.Set("Sec-WebSocket-Protocol", termSess.ProtocolProfile+", "+termSess.ConnectSubprotocol)
	if err := ctrl.ServeLiveWebSocket(httptest.NewRecorder(), reqReplay, "fsesskey-a", "admin-a", termSess.SessionID); !errors.Is(err, fleet.ErrTicketInvalid) {
		t.Fatalf("replayed connect token WS got %v want ErrTicketInvalid (H2)", err)
	}

	// Issue RFB control session on desktop slot, then verify RevokeFleetSession revokes both connection and ControlLease (H3/M2)!
	rfbSess, err := ctrl.IssueLiveSession(ctx, fleet.LiveSessionRequest{
		FleetSessionID:  "fsesskey-a",
		WorkspaceRef:    wsRef,
		SlotRef:         desktopRef,
		ActorSubject:    "admin-a",
		ProtocolProfile: live.ProtocolRFB,
		AccessMode:      fleet.AccessModeControl,
		AllowControl:    true,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession RFB control: %v", err)
	}
	if !rfbSess.SupportsDynamicMode || rfbSess.ControlFence == 0 {
		t.Fatalf("expected RFB control session with SupportsDynamicMode=true and fence>0, got %+v", rfbSess)
	}
	ctrl.RevokeFleetSession("fsesskey-a")
	// Verify session is gone from controller.
	if err := ctrl.RevokeLiveSession(ctx, "fsesskey-a", "admin-a", rfbSess.SessionID); !errors.Is(err, fleet.ErrLiveSessionNotFound) {
		t.Fatalf("expected RFB session to be revoked by RevokeFleetSession, got %v", err)
	}
	// Another admin can immediately take control cleanly without stale lease conflict!
	rfbSess2, err := ctrl.IssueLiveSession(ctx, fleet.LiveSessionRequest{
		FleetSessionID:  "fsesskey-c",
		WorkspaceRef:    wsRef,
		SlotRef:         desktopRef,
		ActorSubject:    "admin-c",
		ProtocolProfile: live.ProtocolRFB,
		AccessMode:      fleet.AccessModeControl,
		AllowControl:    true,
	})
	if err != nil {
		t.Fatalf("expected clean control acquisition after RevokeFleetSession released lease, got %v", err)
	}
	ctrl.RevokeAllSessions()
	if err := ctrl.RevokeLiveSession(ctx, "fsesskey-c", "admin-c", rfbSess2.SessionID); !errors.Is(err, fleet.ErrLiveSessionNotFound) {
		t.Fatalf("expected RevokeAllSessions to clear remaining sessions, got %v", err)
	}
}

type fakeVideoReadSeekCloser struct {
	*bytes.Reader
	closed atomic.Int32
}

func (f *fakeVideoReadSeekCloser) Close() error {
	f.closed.Add(1)
	return nil
}

func (f *fakeVideoReadSeekCloser) Size() int64        { return f.Reader.Size() }
func (f *fakeVideoReadSeekCloser) ETag() string       { return `"etag-test"` }
func (f *fakeVideoReadSeekCloser) MimeType() string   { return "video/webm" }
func (f *fakeVideoReadSeekCloser) ModTime() time.Time { return time.Unix(0, 0).UTC() }

func TestCancelableReadSeekerAbortsOnContextCancelH5(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	inner := &fakeVideoReadSeekCloser{Reader: bytes.NewReader([]byte("0123456789abcdef"))}
	var onCloseCalls atomic.Int32
	w := newCancelableReadSeeker(ctx, inner, func() { onCloseCalls.Add(1) })

	buf := make([]byte, 4)
	n, err := w.Read(buf)
	if err != nil || n != 4 || string(buf) != "0123" {
		t.Fatalf("initial Read got n=%d buf=%q err=%v", n, string(buf), err)
	}

	// Simulate DeleteRecording cancelling dlCtx mid-download!
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for onCloseCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if onCloseCalls.Load() != 1 || inner.closed.Load() != 1 {
		t.Fatalf("expected cancel to invoke Close and onClose once, got onClose=%d closed=%d", onCloseCalls.Load(), inner.closed.Load())
	}
	if _, err := w.Read(buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read after cancel got %v want context.Canceled (H5)", err)
	}
	if _, err := w.Seek(0, io.SeekStart); !errors.Is(err, context.Canceled) {
		t.Fatalf("Seek after cancel got %v want context.Canceled (H5)", err)
	}
	// Repeated explicit Close() must remain idempotent (never double-release slot!).
	_ = w.Close()
	if onCloseCalls.Load() != 1 {
		t.Fatalf("expected idempotent onClose=1, got %d", onCloseCalls.Load())
	}
}

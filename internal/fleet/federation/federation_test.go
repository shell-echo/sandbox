package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
)

func TestDelegationSignVerifyAndKeyFiles(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	// Test PEM file loading.
	dir := t.TempDir()
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	privPath := filepath.Join(dir, "delegation.key")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatalf("write priv: %v", err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	pubPath := filepath.Join(dir, "delegation.pub")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}), 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}

	loadedPriv, err := LoadEd25519PrivateKeyFile(privPath)
	if err != nil {
		t.Fatalf("LoadEd25519PrivateKeyFile: %v", err)
	}
	loadedPub, err := LoadEd25519PublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadEd25519PublicKeyFile: %v", err)
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	signer, err := NewDelegationSigner("hub-main", loadedPriv, 30*time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewDelegationSigner: %v", err)
	}
	verifier, err := NewDelegationVerifier("hub-main", "peer-us", loadedPub, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewDelegationVerifier: %v", err)
	}

	tok, err := signer.Sign(DelegationClaims{
		Audience:        "peer-us",
		OperationID:     "op-1",
		Action:          ActionOpsDestroyWS,
		ActorSubject:    "alice@example.com",
		SourceEpoch:     "ep-1",
		WorkspaceHandle: "ws_abc",
		ExpectedWSGen:   4,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	claims, err := verifier.Verify(tok, ActionOpsDestroyWS, "ep-1")
	if err != nil {
		t.Fatalf("Verify valid: %v", err)
	}
	if claims.OperationID != "op-1" || claims.ExpectedWSGen != 4 {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Wrong action rejected.
	if _, err := verifier.Verify(tok, ActionOpsRevokeWorkspace, "ep-1"); !errors.Is(err, ErrDelegationInvalid) {
		t.Fatalf("expected ErrDelegationInvalid for wrong action, got %v", err)
	}
	// Wrong epoch rejected with ErrEpochMismatch.
	if _, err := verifier.Verify(tok, ActionOpsDestroyWS, "ep-2"); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch, got %v", err)
	}
	// Wrong audience rejected.
	wrongAud, _ := NewDelegationVerifier("hub-main", "peer-eu", loadedPub, func() time.Time { return now })
	if _, err := wrongAud.Verify(tok, ActionOpsDestroyWS, "ep-1"); !errors.Is(err, ErrDelegationInvalid) {
		t.Fatalf("expected ErrDelegationInvalid for wrong audience, got %v", err)
	}
	// Expired rejected.
	now = now.Add(31 * time.Second)
	if _, err := verifier.Verify(tok, ActionOpsDestroyWS, "ep-1"); !errors.Is(err, ErrDelegationInvalid) {
		t.Fatalf("expected ErrDelegationInvalid after expiry, got %v", err)
	}
}

func TestOperationDeduplicatorAtomicAndBounded(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	dedup := NewOperationDeduplicator(2, 60*time.Second, func() time.Time { return now })

	var succeeded atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := dedup.Claim("hub", "op-race"); err == nil {
				succeeded.Add(1)
			}
		}()
	}
	wg.Wait()
	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 atomic claim winner, got %d", succeeded.Load())
	}
	dedup.Finish("hub", "op-race")

	// Replay after Finish still rejected within TTL.
	if err := dedup.Claim("hub", "op-race"); !errors.Is(err, ErrDuplicateOperation) {
		t.Fatalf("expected ErrDuplicateOperation on replay, got %v", err)
	}

	// Capacity enforcement.
	if err := dedup.Claim("hub", "op-2"); err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if err := dedup.Claim("hub", "op-3"); !errors.Is(err, fleet.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited at capacity, got %v", err)
	}

	// R3-06 / M15: TTL is clamped to ADR 0065's 120s minimum.
	// Before 120s expiry, finished op-race is still protected against replay.
	now = now.Add(119 * time.Second)
	if err := dedup.Claim("hub", "op-race"); !errors.Is(err, ErrDuplicateOperation) {
		t.Fatalf("expected op-race still deduplicated at 119s (< 120s), got %v", err)
	}
	// At exact 120s boundary (now >= expiresAt), finished entry expires cleanly.
	now = now.Add(time.Second)
	if err := dedup.Claim("hub", "op-race"); err != nil {
		t.Fatalf("expected claim at 120s expiry boundary to succeed, got %v", err)
	}
	// In-flight entry is NEVER evicted even after 240s elapses (M15).
	now = now.Add(240 * time.Second)
	if err := dedup.Claim("hub", "op-race"); !errors.Is(err, ErrDuplicateOperation) {
		t.Fatalf("expected in-flight entry to remain protected against eviction, got %v", err)
	}
	dedup.Finish("hub", "op-race")
}

func TestValidateFrameImage(t *testing.T) {
	var pngBuf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 64, 48))
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	w, h, err := ValidateFrameImage("image/png", pngBuf.Bytes())
	if err != nil || w != 64 || h != 48 {
		t.Fatalf("ValidateFrameImage png failed: %dx%d err=%v", w, h, err)
	}

	// Valid minimal VP8X WebP container with a trailing VP8L image chunk (128x72).
	webp := make([]byte, 43)
	copy(webp[0:4], "RIFF")
	binary.LittleEndian.PutUint32(webp[4:8], 35) // 43 - 8
	copy(webp[8:12], "WEBP")
	copy(webp[12:16], "VP8X")
	binary.LittleEndian.PutUint32(webp[16:20], 10)
	// width-1 = 127 (0x7f,0,0), height-1 = 71 (0x47,0,0)
	webp[24] = 127
	webp[27] = 71
	// Trailing VP8L bitstream chunk (8-byte header + 5-byte payload encoding 128x72 matching canvas!).
	copy(webp[30:34], "VP8L")
	binary.LittleEndian.PutUint32(webp[34:38], 5)
	webp[38] = 0x2f
	// VP8L bits: (width-1)=127 in bits 0..13, (height-1)=71 in bits 14..27
	vp8lBits := uint32(127) | (uint32(71) << 14)
	binary.LittleEndian.PutUint32(webp[39:43], vp8lBits)
	w, h, err = ValidateFrameImage("image/webp", webp)
	if err != nil || w != 128 || h != 72 {
		t.Fatalf("ValidateFrameImage webp failed: %dx%d err=%v", w, h, err)
	}

	// L03: Header-only VP8X without trailing image chunk MUST be rejected.
	bareVP8X := make([]byte, 30)
	copy(bareVP8X[0:4], "RIFF")
	binary.LittleEndian.PutUint32(bareVP8X[4:8], 22)
	copy(bareVP8X[8:12], "WEBP")
	copy(bareVP8X[12:16], "VP8X")
	binary.LittleEndian.PutUint32(bareVP8X[16:20], 10)
	bareVP8X[24] = 127
	bareVP8X[27] = 71
	if _, _, err := ValidateFrameImage("image/webp", bareVP8X); err == nil {
		t.Fatalf("expected bare VP8X without image chunk to be rejected")
	}

	// L03: ANMF with only 16-byte header (no embedded VP8/VP8L bitstream) MUST be rejected.
	emptyANMF := make([]byte, 54)
	copy(emptyANMF[0:4], "RIFF")
	binary.LittleEndian.PutUint32(emptyANMF[4:8], 46)
	copy(emptyANMF[8:12], "WEBP")
	copy(emptyANMF[12:16], "VP8X")
	binary.LittleEndian.PutUint32(emptyANMF[16:20], 10)
	emptyANMF[24] = 127
	emptyANMF[27] = 71
	copy(emptyANMF[30:34], "ANMF")
	binary.LittleEndian.PutUint32(emptyANMF[34:38], 16)
	emptyANMF[38+6] = 127
	emptyANMF[38+9] = 71
	if _, _, err := ValidateFrameImage("image/webp", emptyANMF); err == nil {
		t.Fatalf("expected header-only ANMF without embedded VP8/VP8L bitstream to be rejected")
	}

	// L03: ANMF containing a valid VP8L bitstream chunk MUST succeed.
	validANMF := make([]byte, 67)
	copy(validANMF[0:4], "RIFF")
	binary.LittleEndian.PutUint32(validANMF[4:8], 59)
	copy(validANMF[8:12], "WEBP")
	copy(validANMF[12:16], "VP8X")
	binary.LittleEndian.PutUint32(validANMF[16:20], 10)
	validANMF[24] = 127
	validANMF[27] = 71
	copy(validANMF[30:34], "ANMF")
	binary.LittleEndian.PutUint32(validANMF[34:38], 29) // 16-byte ANMF header + 13-byte VP8L chunk
	validANMF[38+6] = 127
	validANMF[38+9] = 71
	copy(validANMF[54:58], "VP8L")
	binary.LittleEndian.PutUint32(validANMF[58:62], 5)
	validANMF[62] = 0x2f
	binary.LittleEndian.PutUint32(validANMF[63:67], vp8lBits)
	if w, h, err := ValidateFrameImage("image/webp", validANMF); err != nil || w != 128 || h != 72 {
		t.Fatalf("expected valid ANMF with embedded VP8L to pass, got %dx%d err=%v", w, h, err)
	}
	if _, _, err := ValidateFrameImage("image/webp", bareVP8X); err == nil {
		t.Fatalf("expected header-only VP8X without image chunk to fail")
	}

	// Reject disallowed MIME and spoofed content.
	if _, _, err := ValidateFrameImage("image/svg+xml", []byte("<svg/>")); err == nil {
		t.Fatalf("expected svg rejection")
	}
	if _, _, err := ValidateFrameImage("image/png", []byte("<html>not png</html>")); err == nil {
		t.Fatalf("expected spoofed png rejection")
	}
}

type fakeResolver struct {
	ws  map[string]fleet.ResourceBinding
	slt map[string]fleet.ResourceBinding
}

func (f *fakeResolver) ResolveWorkspaceTarget(wsRef string) (fleet.ResourceBinding, error) {
	b, ok := f.ws[wsRef]
	if !ok {
		return fleet.ResourceBinding{}, fleet.ErrNotFound
	}
	return b, nil
}

func (f *fakeResolver) ResolveSlotTarget(wsRef, slotRef string) (fleet.ResourceBinding, error) {
	b, ok := f.slt[wsRef+":"+slotRef]
	if !ok {
		return fleet.ResourceBinding{}, fleet.ErrNotFound
	}
	return b, nil
}

type fakeFullPeer struct {
	id         string
	epoch      string
	verifier   *DelegationVerifier
	lastOp     OpsActionRequest
	revokedIDs []string
	mu         sync.Mutex
	wsBridged  atomic.Bool
}

func (p *fakeFullPeer) PeerID() string       { return p.id }
func (p *fakeFullPeer) ClusterAlias() string { return p.id }
func (p *fakeFullPeer) FetchInventory(_ context.Context) (InventoryPayload, error) {
	return InventoryPayload{
		ProtocolVersion: ProtocolVersion,
		SourceEpoch:     p.epoch,
		ObservedAt:      time.Now().UTC(),
	}, nil
}
func (p *fakeFullPeer) ExecuteOp(_ context.Context, delegation string, req OpsActionRequest) (OpsActionResponse, error) {
	claims, err := p.verifier.Verify(delegation, req.Action, p.epoch)
	if err != nil {
		return OpsActionResponse{}, err
	}
	p.mu.Lock()
	p.lastOp = req
	p.mu.Unlock()
	return OpsActionResponse{OperationID: claims.OperationID, Outcome: "succeeded", CompletedAt: time.Now().UTC()}, nil
}
func (p *fakeFullPeer) CaptureFrame(_ context.Context, delegation string, _ FramePreviewRequest) (fleet.FramePreviewResult, error) {
	if _, err := p.verifier.Verify(delegation, ActionFramePreview, p.epoch); err != nil {
		return fleet.FramePreviewResult{}, err
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 32, 24)))
	return fleet.FramePreviewResult{ContentType: "image/png", Data: buf.Bytes(), CapturedAt: time.Now().UTC()}, nil
}
func (p *fakeFullPeer) SupportedProtocols() []string {
	return []string{"product-rfb.v1", "product-terminal.v1"}
}
func (p *fakeFullPeer) IssueLiveSession(_ context.Context, delegation string, req LiveSessionCreateRequest) (LiveSessionCreateResponse, error) {
	if _, err := p.verifier.Verify(delegation, ActionLiveIssue, p.epoch); err != nil {
		return LiveSessionCreateResponse{}, err
	}
	return LiveSessionCreateResponse{
		PeerSessionID:       "psess_1",
		PeerConnectToken:    "peer_secret_tok",
		ProtocolProfile:     req.ProtocolProfile,
		AccessMode:          req.AccessMode,
		SupportsDynamicMode: req.ProtocolProfile == "product-rfb.v1",
		ControlFence:        1,
		ExpiresAt:           time.Now().UTC().Add(30 * time.Second),
	}, nil
}
func (p *fakeFullPeer) UpdateLiveSessionMode(_ context.Context, delegation, _ string, req LiveModeUpdateRequest) (LiveModeUpdateResponse, error) {
	if _, err := p.verifier.Verify(delegation, ActionLiveMode, p.epoch); err != nil {
		return LiveModeUpdateResponse{}, err
	}
	return LiveModeUpdateResponse{AccessMode: req.AccessMode, ControlFence: 2}, nil
}
func (p *fakeFullPeer) RevokeLiveSession(_ context.Context, delegation, peerSessionID string) error {
	if _, err := p.verifier.Verify(delegation, ActionLiveRevoke, p.epoch); err != nil {
		return err
	}
	p.mu.Lock()
	p.revokedIDs = append(p.revokedIDs, peerSessionID)
	p.mu.Unlock()
	return nil
}
func (p *fakeFullPeer) BridgeLiveWebSocket(_ http.ResponseWriter, req *http.Request, delegation, _, peerToken, _ string, liveness func(context.Context) bool) error {
	if _, err := p.verifier.Verify(delegation, ActionLiveConnect, p.epoch); err != nil {
		return err
	}
	if peerToken != "peer_secret_tok" || !liveness(req.Context()) {
		return fleet.ErrTicketInvalid
	}
	p.wsBridged.Store(true)
	return nil
}
func (p *fakeFullPeer) ListRecordings(_ context.Context, delegation, _, _ string, _ int) (RecordingListResponse, error) {
	if _, err := p.verifier.Verify(delegation, ActionRecordingList, p.epoch); err != nil {
		return RecordingListResponse{}, err
	}
	return RecordingListResponse{Items: []PeerRecordingItem{{
		RecordingHandle:  "rec_handle_1",
		RecordingVersion: "v1",
		State:            "finalized",
		BytesTotal:       1024,
		Playable:         true,
	}}}, nil
}
func (p *fakeFullPeer) StartRecording(_ context.Context, delegation string, _ RecordingStartRequest) (PeerRecordingItem, error) {
	if _, err := p.verifier.Verify(delegation, ActionRecordingStart, p.epoch); err != nil {
		return PeerRecordingItem{}, err
	}
	return PeerRecordingItem{RecordingHandle: "rec_handle_2", RecordingVersion: "v1", State: "recording"}, nil
}
func (p *fakeFullPeer) FinalizeRecording(_ context.Context, delegation, _, _, handle, ver string) (RecordingFinalizeResponse, error) {
	if _, err := p.verifier.Verify(delegation, ActionRecordingFinalize, p.epoch); err != nil {
		return RecordingFinalizeResponse{}, err
	}
	return RecordingFinalizeResponse{Recording: PeerRecordingItem{RecordingHandle: handle, RecordingVersion: ver, State: "finalized", Playable: true}}, nil
}
func (p *fakeFullPeer) OpenRecordingVideo(ctx context.Context, signDelegation func(context.Context) (string, error), _, _ string, size int64, liveness func(context.Context) bool) (fleet.RecordingVideoStream, error) {
	delegation, err := signDelegation(ctx)
	if err != nil {
		return fleet.RecordingVideoStream{}, err
	}
	if _, err := p.verifier.Verify(delegation, ActionRecordingPlay, p.epoch); err != nil {
		return fleet.RecordingVideoStream{}, err
	}
	if !liveness(ctx) {
		return fleet.RecordingVideoStream{}, fleet.ErrForbiddenAction
	}
	return fleet.RecordingVideoStream{
		ContentType: "video/webm",
		SizeBytes:   size,
		Reader:      bytes.NewReader(make([]byte, 16)),
		Close:       func() error { return nil },
	}, nil
}

func TestRouterEndToEndCapabilitiesAndRevocation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	redactor, _ := fleet.NewRedactorWithKey(make([]byte, 32))
	signer, _ := NewDelegationSigner("hub-a", priv, 30*time.Second, nil)
	verifier, _ := NewDelegationVerifier("hub-a", "us-east", pub, nil)

	peer := &fakeFullPeer{id: "us-east", epoch: "ep-1", verifier: verifier}
	wsRef := redactor.WorkspaceRefScoped("us-east", "t1", "ws1")
	slotRef := redactor.SlotRefScoped("us-east", "ws1", "slot1")
	bind := fleet.ResourceBinding{
		SourceID:        "us-east",
		SourceEpoch:     "ep-1",
		ClusterAlias:    "us-east",
		WorkspaceRef:    wsRef,
		SlotRef:         slotRef,
		WorkspaceHandle: "ws_h1",
		SlotHandle:      "slot_h1",
		WorkspaceGen:    2,
		SlotGen:         5,
		ObservedAt:      time.Now().UTC(),
	}
	resolver := &fakeResolver{
		ws:  map[string]fleet.ResourceBinding{wsRef: bind},
		slt: map[string]fleet.ResourceBinding{wsRef + ":" + slotRef: bind},
	}

	var sessionAlive atomic.Bool
	sessionAlive.Store(true)
	router, err := NewRouter(RouterOptions{
		Resolver:        resolver,
		Redactor:        redactor,
		Signer:          signer,
		Peers:           []PeerClient{peer},
		SessionLiveness: func(_ context.Context, _ string) bool { return sessionAlive.Load() },
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	ctx := fleet.WithExecutionContext(context.Background(), fleet.ExecutionContext{
		OperationID:    "op-test-1",
		FleetSessionID: "fs-1",
		ActorSubject:   "alice",
		Target:         bind,
	})

	// 1. Ops generation mismatch rejected before calling peer.
	if err := router.DestroyWorkspace(ctx, wsRef, 999); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("expected ErrGenerationConflict, got %v", err)
	}
	if err := router.DestroyWorkspace(ctx, wsRef, 2); err != nil {
		t.Fatalf("DestroyWorkspace: %v", err)
	}

	// 2. Frame preview validates PNG dimensions.
	frame, err := router.CaptureSlotFrame(ctx, fleet.FramePreviewRequest{WorkspaceRef: wsRef, SlotRef: slotRef, Format: "png"})
	if err != nil || frame.Width != 32 || frame.Height != 24 {
		t.Fatalf("CaptureSlotFrame: %+v err=%v", frame, err)
	}

	// 3. Live session issue, mode toggle, single-use WS connect, and replay rejection.
	live, err := router.IssueLiveSession(ctx, fleet.LiveSessionRequest{
		FleetSessionID:  "fs-1",
		ActorSubject:    "alice",
		WorkspaceRef:    wsRef,
		SlotRef:         slotRef,
		ProtocolProfile: "product-rfb.v1",
		AccessMode:      fleet.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession: %v", err)
	}
	if live.ConnectSubprotocol == fleetTicketSubprotoPrefix+"peer_secret_tok" {
		t.Fatalf("peer connect token must NEVER be exposed to browser")
	}

	modeRes, err := router.UpdateLiveSessionMode(ctx, "fs-1", "alice", live.SessionID, fleet.AccessModeControl, true, "tkt-1")
	if err != nil || modeRes.AccessMode != fleet.AccessModeControl || modeRes.ControlFence != 2 {
		t.Fatalf("UpdateLiveSessionMode: %+v err=%v", modeRes, err)
	}

	req := httptest.NewRequest(http.MethodGet, live.WebSocketPath, nil)
	req.Header.Set("Sec-WebSocket-Protocol", "product-rfb.v1, "+live.ConnectSubprotocol)
	if err := router.ServeLiveWebSocket(httptest.NewRecorder(), req, "fs-1", "alice", live.SessionID); err != nil {
		t.Fatalf("ServeLiveWebSocket: %v", err)
	}
	if !peer.wsBridged.Load() {
		t.Fatalf("expected BridgeLiveWebSocket to run")
	}
	// Replay of consumed single-use ticket must fail (session cleaned up on exit -> ErrLiveSessionNotFound).
	if err := router.ServeLiveWebSocket(httptest.NewRecorder(), req, "fs-1", "alice", live.SessionID); !errors.Is(err, fleet.ErrLiveSessionNotFound) && !errors.Is(err, fleet.ErrTicketInvalid) {
		t.Fatalf("expected ticket/session rejection on replay, got %v", err)
	}

	// H15: Verify 300 sequential live connections never exhaust maxRouterLiveSessions (256).
	for i := 0; i < maxRouterLiveSessions+20; i++ {
		s, err := router.IssueLiveSession(ctx, fleet.LiveSessionRequest{
			FleetSessionID:  "fs-1",
			ActorSubject:    "alice",
			WorkspaceRef:    wsRef,
			SlotRef:         slotRef,
			ProtocolProfile: "product-rfb.v1",
			AccessMode:      fleet.AccessModeView,
		})
		if err != nil {
			t.Fatalf("sequential live session %d failed (capacity leak): %v", i, err)
		}
		r2 := httptest.NewRequest(http.MethodGet, s.WebSocketPath, nil)
		r2.Header.Set("Sec-WebSocket-Protocol", "product-rfb.v1, "+s.ConnectSubprotocol)
		if err := router.ServeLiveWebSocket(httptest.NewRecorder(), r2, "fs-1", "alice", s.SessionID); err != nil {
			t.Fatalf("sequential ws %d failed: %v", i, err)
		}
	}

	// 4. Recordings list, open (enforces video/webm MIME), and session revocation check.
	recs, err := router.ListSlotRecordings(ctx, wsRef, slotRef, 10)
	if err != nil || len(recs.Items) != 1 {
		t.Fatalf("ListSlotRecordings: %+v err=%v", recs, err)
	}
	stream, err := router.OpenRecordingVideo(ctx, recs.Items[0].RecordingRef)
	if err != nil {
		t.Fatalf("OpenRecordingVideo: %v", err)
	}
	if stream.ContentType != "video/webm" {
		t.Fatalf("expected video/webm allowlist enforcement, got %q", stream.ContentType)
	}
	_ = stream.Close()

	// Session revoked -> OpenRecordingVideo fails liveness check.
	sessionAlive.Store(false)
	if _, err := router.OpenRecordingVideo(ctx, recs.Items[0].RecordingRef); !errors.Is(err, fleet.ErrForbiddenAction) {
		t.Fatalf("expected liveness failure on revoked session, got %v", err)
	}

	// M13: RemovePeer fires OnRecordingInvalidated for removed peer's recordings.
	invalidated := make(chan string, 4)
	unsub := router.OnRecordingInvalidated(func(recRef string) {
		invalidated <- recRef
	})
	defer unsub()
	router.RemovePeer("us-east")
	select {
	case gotRef := <-invalidated:
		if gotRef != recs.Items[0].RecordingRef {
			t.Fatalf("unexpected invalidated recRef %q vs %q", gotRef, recs.Items[0].RecordingRef)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected RemovePeer to notify OnRecordingInvalidated")
	}
}

type blockingModePeer struct {
	*fakeFullPeer
	modeEntered chan struct{}
	modeCtxDone chan struct{}
}

func (b *blockingModePeer) UpdateLiveSessionMode(ctx context.Context, _ string, _ string, _ LiveModeUpdateRequest) (LiveModeUpdateResponse, error) {
	close(b.modeEntered)
	<-ctx.Done()
	close(b.modeCtxDone)
	return LiveModeUpdateResponse{}, ctx.Err()
}

func TestRouterRevokeCancelsInFlightModeTransitionImmediately(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	signer, err := NewDelegationSigner("hub-main", priv, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("NewDelegationSigner: %v", err)
	}
	verifier, err := NewDelegationVerifier("hub-main", "peer-east", pub, nil)
	if err != nil {
		t.Fatalf("NewDelegationVerifier: %v", err)
	}
	redactor, _ := fleet.NewRedactor(nil)
	wsRef := redactor.WorkspaceRefScoped("peer-east", "tenant-a", "ws-1")
	slotRef := redactor.SlotRefScoped("peer-east", "tenant-a", "slot-1")
	resolver := &fakeResolver{
		slt: map[string]fleet.ResourceBinding{
			wsRef + ":" + slotRef: {
				SourceID:        "peer-east",
				SourceEpoch:     "pe_1",
				WorkspaceHandle: "ws_peer_1",
				SlotHandle:      "sl_peer_1",
				WorkspaceGen:    3,
				SlotGen:         5,
			},
		},
	}
	bp := &blockingModePeer{
		fakeFullPeer: &fakeFullPeer{id: "peer-east", epoch: "pe_1", verifier: verifier},
		modeEntered:  make(chan struct{}),
		modeCtxDone:  make(chan struct{}),
	}
	router, err := NewRouter(RouterOptions{
		Resolver: resolver,
		Redactor: redactor,
		Signer:   signer,
		Peers:    []PeerClient{bp},
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	ctx := context.Background()
	live, err := router.IssueLiveSession(ctx, fleet.LiveSessionRequest{
		FleetSessionID:  "fs-block",
		ActorSubject:    "alice",
		WorkspaceRef:    wsRef,
		SlotRef:         slotRef,
		ProtocolProfile: "product-rfb.v1",
		AccessMode:      fleet.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession: %v", err)
	}

	modeErrCh := make(chan error, 1)
	go func() {
		_, err := router.UpdateLiveSessionMode(ctx, "fs-block", "alice", live.SessionID, fleet.AccessModeControl, true, "tkt-1")
		modeErrCh <- err
	}()

	<-bp.modeEntered
	start := time.Now()
	if err := router.RevokeLiveSession(ctx, "fs-block", "alice", live.SessionID); err != nil {
		t.Fatalf("RevokeLiveSession: %v", err)
	}
	select {
	case <-bp.modeCtxDone:
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("expected immediate cancellation of in-flight mode RPC, took %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for RevokeLiveSession to cancel in-flight UpdateLiveSessionMode")
	}
	if err := <-modeErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from aborted mode transition, got %v", err)
	}
}

func TestRouterFrameGenerationFenceAndLRURecordingInvalidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	redactor, _ := fleet.NewRedactorWithKey(make([]byte, 32))
	signer, _ := NewDelegationSigner("hub-a", priv, 30*time.Second, nil)
	verifier, _ := NewDelegationVerifier("hub-a", "us-east", pub, nil)
	peer := &fakeFullPeer{id: "us-east", epoch: "epoch-1", verifier: verifier}

	wsRef := redactor.WorkspaceRefScoped("us-east", "tenant-1", "ws-1")
	slotRef := redactor.SlotRefScoped("us-east", "tenant-1", "slot-1")
	bind := fleet.ResourceBinding{
		SourceID:        "us-east",
		SourceEpoch:     "epoch-1",
		WorkspaceRef:    wsRef,
		SlotRef:         slotRef,
		WorkspaceHandle: "ws_peer_1",
		SlotHandle:      "slot_peer_1",
		WorkspaceGen:    4,
		SlotGen:         9,
	}
	resolver := &fakeResolver{
		ws:  map[string]fleet.ResourceBinding{wsRef: bind},
		slt: map[string]fleet.ResourceBinding{wsRef + ":" + slotRef: bind},
	}
	router, err := NewRouter(RouterOptions{
		Resolver: resolver,
		Redactor: redactor,
		Signer:   signer,
		Peers:    []PeerClient{peer},
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	ctx := context.Background()
	// H11: Mismatched ExpectedWorkspaceGen MUST fail with ErrGenerationConflict.
	if _, err := router.CaptureSlotFrame(ctx, fleet.FramePreviewRequest{
		WorkspaceRef:         wsRef,
		SlotRef:              slotRef,
		ExpectedWorkspaceGen: 3,
		ExpectedSlotGen:      9,
		Format:               "png",
	}); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("expected ErrGenerationConflict on workspace gen mismatch, got %v", err)
	}
	// H11: Mismatched ExpectedSlotGen MUST fail with ErrGenerationConflict.
	if _, err := router.CaptureSlotFrame(ctx, fleet.FramePreviewRequest{
		WorkspaceRef:         wsRef,
		SlotRef:              slotRef,
		ExpectedWorkspaceGen: 4,
		ExpectedSlotGen:      8,
		Format:               "png",
	}); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("expected ErrGenerationConflict on slot gen mismatch, got %v", err)
	}
	// Matching expected generations succeed cleanly.
	if _, err := router.CaptureSlotFrame(ctx, fleet.FramePreviewRequest{
		WorkspaceRef:         wsRef,
		SlotRef:              slotRef,
		ExpectedWorkspaceGen: 4,
		ExpectedSlotGen:      9,
		Format:               "png",
	}); err != nil {
		t.Fatalf("expected matching generation CaptureSlotFrame to succeed, got %v", err)
	}

	// M13: LRU eviction from recording catalog fires OnRecordingInvalidated so Server
	// immediately revokes any cached playback grant for the evicted recording ref!
	evictedCh := make(chan string, 4)
	unsub := router.OnRecordingInvalidated(func(ref string) {
		evictedCh <- ref
	})
	defer unsub()

	firstSummary, ok := router.registerAndSummarizeRecording(bind, PeerRecordingItem{
		RecordingHandle:  "rec_evict_0",
		RecordingVersion: "v1",
		State:            "ready",
		BytesTotal:       1024,
		Playable:         true,
	})
	if !ok {
		t.Fatalf("registerAndSummarizeRecording first failed")
	}
	for i := 1; i <= maxRouterRecordingBindings; i++ {
		if _, ok := router.registerAndSummarizeRecording(bind, PeerRecordingItem{
			RecordingHandle:  fmt.Sprintf("rec_evict_%d", i),
			RecordingVersion: "v1",
			State:            "ready",
			BytesTotal:       1024,
			Playable:         true,
		}); !ok {
			t.Fatalf("registerAndSummarizeRecording %d failed", i)
		}
	}
	select {
	case gotEvicted := <-evictedCh:
		if gotEvicted != firstSummary.RecordingRef {
			t.Fatalf("expected evicted ref %q, got %q", firstSummary.RecordingRef, gotEvicted)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected LRU eviction to fire OnRecordingInvalidated")
	}
	unsub()

	// M13: PinRecordingRef prevents LRU eviction while pinned AND flips isValid()
	// atomically to false on RemovePeer (lock-free linearizable check for Server)!
	pinnedSummary, ok := router.registerAndSummarizeRecording(bind, PeerRecordingItem{
		RecordingHandle:  "rec_pinned_m13",
		RecordingVersion: "v1",
		State:            "ready",
		BytesTotal:       2048,
		Playable:         true,
	})
	if !ok {
		t.Fatalf("registerAndSummarizeRecording pinned failed")
	}
	isValid, unpin, pinned := router.PinRecordingRef(pinnedSummary.RecordingRef)
	if !pinned || !isValid() {
		t.Fatalf("expected PinRecordingRef to succeed and report valid")
	}
	defer unpin()
	// Fill LRU again -> pinnedSummary MUST NOT be evicted while pinned!
	for i := 0; i < maxRouterRecordingBindings+5; i++ {
		_, _ = router.registerAndSummarizeRecording(bind, PeerRecordingItem{
			RecordingHandle:  fmt.Sprintf("rec_churn_%d", i),
			RecordingVersion: "v1",
			State:            "ready",
			BytesTotal:       512,
			Playable:         true,
		})
	}
	if !router.HasRecordingRef(pinnedSummary.RecordingRef) || !isValid() {
		t.Fatalf("M13: pinned recording must not be evicted by LRU while grant issuance holds pin")
	}
	// RemovePeer flips isValid() atomically to false immediately!
	router.RemovePeer("us-east")
	if isValid() || router.HasRecordingRef(pinnedSummary.RecordingRef) {
		t.Fatalf("M13: RemovePeer must immediately flip pinned recording isValid() to false")
	}
}

type mockInventoryPeerClient struct {
	id        string
	alias     string
	inventory InventoryPayload
}

func (m *mockInventoryPeerClient) PeerID() string       { return m.id }
func (m *mockInventoryPeerClient) ClusterAlias() string { return m.alias }
func (m *mockInventoryPeerClient) FetchInventory(_ context.Context) (InventoryPayload, error) {
	return m.inventory, nil
}

func TestPeerInventorySourceReSanitizesExtendedTelemetryAndCapsBounds(t *testing.T) {
	now := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)
	tooManyJobs := make([]PeerExecJobSummary, MaxRecentJobsPerWS+4)
	for i := range tooManyJobs {
		tooManyJobs[i] = PeerExecJobSummary{
			JobHandle:      fmt.Sprintf("peer_job_%02d", i),
			SlotHandle:     "slot_remote_1",
			CapabilityType: "coding-data",
			State:          "exited",
			StartedAt:      now.Add(-time.Duration(i) * time.Second),
		}
	}

	peer := &mockInventoryPeerClient{
		id:    "edge-west",
		alias: "edge-west",
		inventory: InventoryPayload{
			ProtocolVersion: ProtocolVersion,
			SourceEpoch:     "ep-edge-1",
			ObservedAt:      now,
			Runtimes: []PeerRuntimeSummary{
				{
					RuntimeKind:      "apple_container",
					IsolationProfile: fleet.IsolationMicroVM,
					Healthy:          true,
					Version:          "1.5.0-dirty-host-leak",
					Capabilities:     []string{"file_transfer", "evil_backdoor_flag"},
				},
			},
			Workspaces: []PeerWorkspace{
				{
					WorkspaceHandle:  "ws_peer_1",
					TenantHandle:     "tenant-peer-1",
					Generation:       2,
					State:            "ready",
					RuntimeKind:      "apple_container",
					IsolationProfile: fleet.IsolationMicroVM,
					Storage:          &fleet.StorageSummary{Backend: fleet.StorageBackendS3, SyncState: fleet.StorageSyncHydrated, ETagShort: "ghcr.io/evil/path"},
					Network:          &fleet.NetworkSummary{Mode: fleet.NetworkModeAllowlist, PolicyAlias: "dev-web", Denied: 4, LastBlockedReason: "10.99.88.77 secret.internal"},
					RecentExecJobs:   tooManyJobs,
					Slots: []PeerSlot{
						{
							SlotHandle:        "slot_remote_1",
							CapabilityID:      "coding-data",
							CapabilitySource:  "plugin",
							CapabilityVersion: "2.0.1-dirty",
							SpecDigestShort:   "sha256:0123456789abcdef9999",
							SlotGeneration:    1,
							AccessMode:        "control",
							State:             "ready",
							ControlLease:      &fleet.SlotControlLease{Active: true, HolderAlias: "holder-1111222233334444", ControlFence: 5, ExpiresInSeconds: 20},
						},
					},
				},
			},
			Instances: []PeerInstance{
				{
					InstanceHandle:   "inst_peer_1",
					RuntimeKind:      "apple_container",
					IsolationProfile: fleet.IsolationMicroVM,
					WorkloadType:     "coding-data",
					State:            "running",
					StorageBackend:   "posix",
					RecentExecJobs:   tooManyJobs[:2],
				},
			},
		},
	}

	invSrc, err := NewPeerInventorySource(peer)
	if err != nil {
		t.Fatal(err)
	}
	hubRedactor, err := fleet.NewRedactorWithKey(bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	hubProj, err := fleet.NewProjection(fleet.ProjectionConfig{
		StaleAfter: time.Minute,
		Clock:      func() time.Time { return now },
	}, []fleet.InventorySource{invSrc}, hubRedactor, fleet.NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	hubProj.SyncOnce(context.Background())

	rtResp := hubProj.Runtimes()
	if len(rtResp.Runtimes) != 1 || rtResp.Runtimes[0].Version != "unknown" || len(rtResp.Runtimes[0].Capabilities) != 1 {
		t.Fatalf("Hub failed to re-sanitize peer runtime: %+v", rtResp.Runtimes)
	}
	wsList, err := hubProj.ListWorkspaces(fleet.WorkspaceFilter{Limit: 10})
	if err != nil || len(wsList.Items) != 1 {
		t.Fatalf("Hub ListWorkspaces: %+v err=%v", wsList, err)
	}
	wsDet, err := hubProj.GetWorkspace(wsList.Items[0].ResourceRef)
	if err != nil {
		t.Fatal(err)
	}
	if wsDet.Workspace.Storage.ETagShort != "" {
		t.Fatalf("Hub failed to scrub malicious ETagShort: %q", wsDet.Workspace.Storage.ETagShort)
	}
	if wsDet.Workspace.Network.LastBlockedReason != "other" {
		t.Fatalf("Hub failed to scrub malicious LastBlockedReason: %q", wsDet.Workspace.Network.LastBlockedReason)
	}
	if len(wsDet.Workspace.RecentExecJobs) != MaxRecentJobsPerWS {
		t.Fatalf("Hub failed to cap peer RecentExecJobs: got %d want %d", len(wsDet.Workspace.RecentExecJobs), MaxRecentJobsPerWS)
	}
	if !fleet.IsValidExecJobRef(wsDet.Workspace.RecentExecJobs[0].JobRef) {
		t.Fatalf("Hub failed to derive scoped job ref: %q", wsDet.Workspace.RecentExecJobs[0].JobRef)
	}
	// Hub MUST re-HMAC peer's holder alias into Hub-scoped alias!
	gotHolder := wsDet.Workspace.Slots[0].ControlLease.HolderAlias
	if !fleet.IsValidHolderAlias(gotHolder) || gotHolder == "holder-1111222233334444" {
		t.Fatalf("Hub failed to derive Hub-scoped HolderAlias: %q", gotHolder)
	}

	instList, err := hubProj.ListInstances(fleet.InstanceFilter{Limit: 10})
	if err != nil || len(instList.Items) != 1 || !fleet.IsValidInstanceRef(instList.Items[0].InstanceRef) || instList.Items[0].InstanceRef == "inst_peer_1" {
		t.Fatalf("Hub failed to derive Hub-scoped InstanceRef: %+v err=%v", instList, err)
	}
}

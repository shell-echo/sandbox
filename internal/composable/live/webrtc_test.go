package live

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"

	"github.com/shell-echo/sandbox/internal/composable"
)

// makeSyntheticIVFStream returns an endless stream of minimal valid VP8 IVF
// frames (32-byte IVF file header + repeated 12-byte frame headers + valid VP8
// keyframe header bytes) until Close() is called.
type syntheticIVFStream struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	closed atomic.Bool
}

func newSyntheticIVFStream() *syntheticIVFStream {
	r, w := io.Pipe()
	st := &syntheticIVFStream{r: r, w: w}
	go func() {
		defer func() { _ = w.Close() }()
		var hdr [32]byte
		copy(hdr[0:4], "DKIF")
		binary.LittleEndian.PutUint16(hdr[4:6], 0)  // version
		binary.LittleEndian.PutUint16(hdr[6:8], 32) // header length
		copy(hdr[8:12], "VP80")                     // FourCC
		binary.LittleEndian.PutUint16(hdr[12:14], 640)
		binary.LittleEndian.PutUint16(hdr[14:16], 360)
		binary.LittleEndian.PutUint32(hdr[16:20], 15) // timebase den
		binary.LittleEndian.PutUint32(hdr[20:24], 1)  // timebase num
		binary.LittleEndian.PutUint32(hdr[24:28], 0)
		if _, err := w.Write(hdr[:]); err != nil {
			return
		}
		// Minimal VP8 keyframe payload (10 bytes: frame tag + start code 9d 01 2a + dims).
		vp8Payload := []byte{0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0x68, 0x01, 0x00, 0x00}
		ticker := time.NewTicker(30 * time.Millisecond)
		defer ticker.Stop()
		var pts uint64
		for !st.closed.Load() {
			var fhdr [12]byte
			binary.LittleEndian.PutUint32(fhdr[0:4], uint32(len(vp8Payload)))
			binary.LittleEndian.PutUint64(fhdr[4:12], pts)
			pts++
			if _, err := w.Write(append(fhdr[:], vp8Payload...)); err != nil {
				return
			}
			<-ticker.C
		}
	}()
	return st
}

func (s *syntheticIVFStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *syntheticIVFStream) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.w.Close()
		_ = s.r.Close()
	}
	return nil
}

type fakeLiveMediaDriver struct {
	mu      sync.Mutex
	streams []*syntheticIVFStream
	actions []composable.SlotLiveInputAction
}

func (d *fakeLiveMediaDriver) OpenSlotVideoStream(_ context.Context, _, _ string, _ composable.SlotVideoOptions) (composable.SlotVideoStream, error) {
	st := newSyntheticIVFStream()
	d.mu.Lock()
	d.streams = append(d.streams, st)
	d.mu.Unlock()
	return st, nil
}

func (d *fakeLiveMediaDriver) DispatchSlotDesktopInput(_ context.Context, _, _, _ string, action composable.SlotLiveInputAction) error {
	d.mu.Lock()
	d.actions = append(d.actions, action)
	d.mu.Unlock()
	return nil
}

func (d *fakeLiveMediaDriver) LastStream() *syntheticIVFStream {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.streams) == 0 {
		return nil
	}
	return d.streams[len(d.streams)-1]
}

func (d *fakeLiveMediaDriver) ActionCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.actions)
}

func TestLiveWebRTCDesktop_SignalingControlChannelFencingAndRevocation(t *testing.T) {
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-desk",
			WorkspaceGeneration: 3,
			Capability:          composable.CapabilityDesktop,
			SlotID:              "slot-desk-1",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      1,
			AdapterKind:         composable.AdapterDesktop,
			Display:             ":99",
			SupportsControl:     true,
		},
	}
	mediaDrv := &fakeLiveMediaDriver{}
	srv, err := NewServer(ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		WebRTCEnabled:   true,
		AllowedOrigins:  []string{"http://localhost:3000"},
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 30 * time.Second,
		Verifier:        verifier,
		MediaDriver:     mediaDrv,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.StartAsync(); err != nil {
		t.Fatalf("StartAsync: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	deskOK, browOK := srv.SupportsWebRTC()
	if !deskOK || browOK {
		t.Fatalf("SupportsWebRTC = (%v, %v), want (true, false)", deskOK, browOK)
	}

	// 1. Issue a control connection for product-desktop.v1.
	conn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-desk",
		WorkspaceGeneration: 3,
		Capability:          composable.CapabilityDesktop,
		SlotID:              "slot-desk-1",
		SlotGeneration:      1,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolDesktop,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
	})
	if err != nil {
		t.Fatalf("IssueConnection(desktop): %v", err)
	}

	// 2. Build a real pion/webrtc/v4 client PeerConnection matching SandboxViewer.
	me := &webrtc.MediaEngine{}
	if err := me.RegisterDefaultCodecs(); err != nil {
		t.Fatalf("RegisterDefaultCodecs: %v", err)
	}
	clientAPI := webrtc.NewAPI(webrtc.WithMediaEngine(me))
	clientPC, err := clientAPI.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatalf("client NewPeerConnection: %v", err)
	}
	defer func() { _ = clientPC.Close() }()

	if _, err := clientPC.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{
		Direction: webrtc.RTPTransceiverDirectionRecvonly,
	}); err != nil {
		t.Fatalf("AddTransceiver: %v", err)
	}
	dc, err := clientPC.CreateDataChannel(DesktopControlDataChannel, nil)
	if err != nil {
		t.Fatalf("CreateDataChannel: %v", err)
	}

	videoGotRTP := make(chan struct{}, 1)
	clientPC.OnTrack(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		buf := make([]byte, 1500)
		if _, _, rErr := track.Read(buf); rErr == nil {
			select {
			case videoGotRTP <- struct{}{}:
			default:
			}
		}
	})

	dcOpen := make(chan struct{}, 1)
	ackCh := make(chan webrtcControlAckDTO, 4)
	dc.OnOpen(func() {
		select {
		case dcOpen <- struct{}{}:
		default:
		}
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		var ack webrtcControlAckDTO
		if json.Unmarshal(msg.Data, &ack) == nil {
			ackCh <- ack
		}
	})

	offer, err := clientPC.CreateOffer(nil)
	if err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}
	gather := webrtc.GatheringCompletePromise(clientPC)
	if err := clientPC.SetLocalDescription(offer); err != nil {
		t.Fatalf("SetLocalDescription: %v", err)
	}
	<-gather

	sigBody, _ := json.Marshal(desktopSignalRequestDTO{
		Offer:              webrtcDescriptionDTO{Type: "offer", SDP: clientPC.LocalDescription().SDP},
		Media:              desktopMediaDTO{VideoCodec: "video/VP8", Width: 640, Height: 360, MaxFPS: 15, MaxVideoBitrateKbps: 800},
		ControlDataChannel: true,
	})

	// Unauthorized Origin MUST be rejected with 403 BEFORE consuming the ticket!
	badReq, _ := http.NewRequest(http.MethodPost, conn.GatewayURI, bytes.NewReader(sigBody))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Authorization", "Ticket "+conn.ConnectionTicket)
	badReq.Header.Set("Origin", "https://evil.example")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad origin request: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad origin status = %d, want 403", badResp.StatusCode)
	}

	// Authorized Origin succeeds and returns SDP Answer.
	req, _ := http.NewRequest(http.MethodPost, conn.GatewayURI, bytes.NewReader(sigBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Ticket "+conn.ConnectionTicket)
	req.Header.Set("Origin", "http://localhost:3000")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("signal request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("signal status = %d body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:3000" {
		t.Fatalf("missing exact CORS allow origin header: %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	var ans desktopSignalResponseDTO
	if err := json.NewDecoder(resp.Body).Decode(&ans); err != nil {
		t.Fatalf("decode answer: %v", err)
	}
	if ans.ConnectionID != conn.ConnectionID || ans.AccessMode != "control" || ans.Answer.Type != "answer" || ans.Answer.SDP == "" {
		t.Fatalf("unexpected signaling answer: %+v", ans)
	}

	if err := clientPC.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeAnswer,
		SDP:  ans.Answer.SDP,
	}); err != nil {
		t.Fatalf("SetRemoteDescription: %v", err)
	}

	// Wait for real VP8 RTP packets AND open control DataChannel.
	select {
	case <-videoGotRTP:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for VP8 RTP packets over WebRTC")
	}
	select {
	case <-dcOpen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for control DataChannel open")
	}

	// Send structured control action and verify server dispatches + acks.
	if err := dc.SendText(`{"type":"input","sequence":1,"action":{"kind":"pointer","event":"click","x":120,"y":240,"button":0}}`); err != nil {
		t.Fatalf("dc.SendText: %v", err)
	}
	select {
	case ack := <-ackCh:
		if ack.Sequence != 1 || !ack.OK {
			t.Fatalf("unexpected control ack: %+v", ack)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for control ack")
	}
	if mediaDrv.ActionCount() != 1 {
		t.Fatalf("expected 1 dispatched desktop action, got %d", mediaDrv.ActionCount())
	}

	// Revoke connection -> PeerConnection AND underlying container IVF stream MUST close promptly!
	if err := srv.RevokeConnection(conn.ConnectionID, "tenant-a", false); err != nil {
		t.Fatalf("RevokeConnection: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mediaDrv.LastStream().closed.Load() && !srv.HasActiveSlot("slot-desk-1", 1) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !mediaDrv.LastStream().closed.Load() {
		t.Fatal("expected underlying IVF video stream to close immediately on RevokeConnection")
	}
	if srv.HasActiveSlot("slot-desk-1", 1) {
		t.Fatal("expected slot active count to drop to 0 on RevokeConnection")
	}
}

func TestLiveWebRTCDesktop_ViewModeRejectsControlDataChannel(t *testing.T) {
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-desk",
			WorkspaceGeneration: 3,
			Capability:          composable.CapabilityDesktop,
			SlotID:              "slot-desk-1",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      1,
			AdapterKind:         composable.AdapterDesktop,
			Display:             ":99",
			SupportsControl:     true,
		},
	}
	srv, err := NewServer(ServerConfig{
		Host:          "127.0.0.1",
		Port:          0,
		WebRTCEnabled: true,
		Verifier:      verifier,
		MediaDriver:   &fakeLiveMediaDriver{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.StartAsync(); err != nil {
		t.Fatalf("StartAsync: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	viewConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "viewer",
		WorkspaceID:         "ws-desk",
		WorkspaceGeneration: 3,
		Capability:          composable.CapabilityDesktop,
		SlotID:              "slot-desk-1",
		SlotGeneration:      1,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolDesktop,
		AccessMode:          composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection(view): %v", err)
	}

	sigBody, _ := json.Marshal(desktopSignalRequestDTO{
		Offer:              webrtcDescriptionDTO{Type: "offer", SDP: "v=0\r\n"},
		Media:              desktopMediaDTO{VideoCodec: "video/VP8", Width: 640, Height: 360, MaxFPS: 15, MaxVideoBitrateKbps: 800},
		ControlDataChannel: true, // forbidden in view mode!
	})
	req, _ := http.NewRequest(http.MethodPost, viewConn.GatewayURI, bytes.NewReader(sigBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Ticket "+viewConn.ConnectionTicket)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("signal view request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("view mode requesting control_data_channel status = %d, want 403", resp.StatusCode)
	}
}

type hookableLiveMediaDriver struct {
	fakeLiveMediaDriver
	onOpen func()
}

func (d *hookableLiveMediaDriver) OpenSlotVideoStream(ctx context.Context, slotID, kind string, opts composable.SlotVideoOptions) (composable.SlotVideoStream, error) {
	if d.onOpen != nil {
		d.onOpen()
	}
	return d.fakeLiveMediaDriver.OpenSlotVideoStream(ctx, slotID, kind, opts)
}

func TestLiveWebRTC_RevokeRaceLoopbackICEFetchMetadataAndStartupCancel(t *testing.T) {
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-desk",
			WorkspaceGeneration: 3,
			Capability:          composable.CapabilityDesktop,
			SlotID:              "slot-desk-race",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      1,
			AdapterKind:         composable.AdapterDesktop,
			Display:             ":99",
			SupportsControl:     true,
		},
	}

	var srv *Server
	var currentConnID atomic.Value
	mediaDrv := &hookableLiveMediaDriver{
		onOpen: func() {
			// Trigger immediate concurrent revocation right after RegisterActiveConn
			// returns, exercising the teardown/unregister race path (A-01).
			if id, ok := currentConnID.Load().(string); ok && id != "" {
				_ = srv.RevokeConnection(id, "tenant-a", false)
			}
		},
	}

	var err error
	srv, err = NewServer(ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		WebRTCEnabled:   true,
		MaxConnsPerSlot: 2,
		MaxTotalConns:   2,
		Verifier:        verifier,
		MediaDriver:     mediaDrv,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Verify Startup(ctx) honors context cancellation cleanly (A-06).
	startupCtx, cancelStartup := context.WithCancel(context.Background())
	startupDone := make(chan error, 1)
	go func() {
		startupDone <- srv.Startup(startupCtx)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !strings.HasSuffix(srv.Addr(), ":0") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.HasSuffix(srv.Addr(), ":0") {
		t.Fatal("Startup did not bind ephemeral port")
	}

	// Build reusable valid client SDP offer.
	me := &webrtc.MediaEngine{}
	_ = me.RegisterDefaultCodecs()
	clientAPI := webrtc.NewAPI(webrtc.WithMediaEngine(me))
	makeOffer := func() (*webrtc.PeerConnection, string) {
		pc, pErr := clientAPI.NewPeerConnection(webrtc.Configuration{})
		if pErr != nil {
			t.Fatalf("NewPeerConnection: %v", pErr)
		}
		_, _ = pc.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{
			Direction: webrtc.RTPTransceiverDirectionRecvonly,
		})
		offer, oErr := pc.CreateOffer(nil)
		if oErr != nil {
			t.Fatalf("CreateOffer: %v", oErr)
		}
		gather := webrtc.GatheringCompletePromise(pc)
		_ = pc.SetLocalDescription(offer)
		<-gather
		return pc, pc.LocalDescription().SDP
	}

	// 1. Empty Origin with Sec-Fetch-Site must be rejected with 403 (A-05).
	conn0, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID: "tenant-a", Subject: "alice", WorkspaceID: "ws-desk", WorkspaceGeneration: 3,
		Capability: composable.CapabilityDesktop, SlotID: "slot-desk-race", SlotGeneration: 1,
		AdapterKind: composable.AdapterDesktop, ProtocolProfile: ProtocolDesktop, AccessMode: composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection #0: %v", err)
	}
	fetchReq, _ := http.NewRequest(http.MethodPost, conn0.GatewayURI, bytes.NewReader([]byte(`{}`)))
	fetchReq.Header.Set("Authorization", "Ticket "+conn0.ConnectionTicket)
	fetchReq.Header.Set("Sec-Fetch-Site", "cross-site")
	fetchResp, err := http.DefaultClient.Do(fetchReq)
	if err != nil {
		t.Fatalf("Sec-Fetch request: %v", err)
	}
	_ = fetchResp.Body.Close()
	if fetchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("empty Origin + Sec-Fetch-Site status = %d, want 403", fetchResp.StatusCode)
	}

	// 2. Repeated revoke-during-signaling must NEVER leak activeConns capacity (A-01).
	for i := 0; i < 4; i++ {
		conn, iErr := srv.IssueConnection(IssueConnectionRequest{
			TenantID: "tenant-a", Subject: "alice", WorkspaceID: "ws-desk", WorkspaceGeneration: 3,
			Capability: composable.CapabilityDesktop, SlotID: "slot-desk-race", SlotGeneration: 1,
			AdapterKind: composable.AdapterDesktop, ProtocolProfile: ProtocolDesktop, AccessMode: composable.AccessModeView,
		})
		if iErr != nil {
			t.Fatalf("IssueConnection #%d: %v", i, iErr)
		}
		currentConnID.Store(conn.ConnectionID)
		pc, sdp := makeOffer()
		sigBody, _ := json.Marshal(desktopSignalRequestDTO{
			Offer:              webrtcDescriptionDTO{Type: "offer", SDP: sdp},
			Media:              desktopMediaDTO{VideoCodec: "video/VP8", Width: 640, Height: 360, MaxFPS: 15, MaxVideoBitrateKbps: 800},
			ControlDataChannel: false,
		})
		req, _ := http.NewRequest(http.MethodPost, conn.GatewayURI, bytes.NewReader(sigBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Ticket "+conn.ConnectionTicket)
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			_ = pc.Close()
			t.Fatalf("signal #%d: %v", i, dErr)
		}
		_ = resp.Body.Close()
		_ = pc.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked-during-open signal #%d status = %d, want 403", i, resp.StatusCode)
		}
		if srv.HasActiveSlot("slot-desk-race", 1) {
			t.Fatalf("active connection leaked after concurrent revoke on iter %d", i)
		}
	}

	// 3. Normal signaling SDP answer must only expose loopback host candidates (X-09).
	currentConnID.Store("")
	connOK, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID: "tenant-a", Subject: "alice", WorkspaceID: "ws-desk", WorkspaceGeneration: 3,
		Capability: composable.CapabilityDesktop, SlotID: "slot-desk-race", SlotGeneration: 1,
		AdapterKind: composable.AdapterDesktop, ProtocolProfile: ProtocolDesktop, AccessMode: composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection OK: %v", err)
	}
	pcOK, sdpOK := makeOffer()
	defer pcOK.Close()
	sigBody, _ := json.Marshal(desktopSignalRequestDTO{
		Offer:              webrtcDescriptionDTO{Type: "offer", SDP: sdpOK},
		Media:              desktopMediaDTO{VideoCodec: "video/VP8", Width: 640, Height: 360, MaxFPS: 15, MaxVideoBitrateKbps: 800},
		ControlDataChannel: false,
	})
	reqOK, _ := http.NewRequest(http.MethodPost, connOK.GatewayURI, bytes.NewReader(sigBody))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Authorization", "Ticket "+connOK.ConnectionTicket)
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("signal OK: %v", err)
	}
	defer respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("signal OK status = %d", respOK.StatusCode)
	}
	var ans desktopSignalResponseDTO
	if err := json.NewDecoder(respOK.Body).Decode(&ans); err != nil {
		t.Fatalf("decode answer: %v", err)
	}
	for _, line := range strings.Split(ans.Answer.SDP, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "a=candidate:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			if ip := net.ParseIP(fields[4]); ip != nil && !ip.IsLoopback() {
				t.Fatalf("SDP answer leaked non-loopback host IP %s in candidate %q", ip, line)
			}
		}
	}

	// Cancel Startup context -> must exit promptly.
	cancelStartup()
	select {
	case sErr := <-startupDone:
		if sErr != nil {
			t.Fatalf("Startup returned error on cancel: %v", sErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Startup did not return after context cancellation")
	}
}

type fakePersistentDesktopSession struct {
	mu      sync.Mutex
	actions []composable.SlotLiveInputAction
	closed  atomic.Bool
}

func (s *fakePersistentDesktopSession) Dispatch(_ context.Context, action composable.SlotLiveInputAction) error {
	s.mu.Lock()
	s.actions = append(s.actions, action)
	s.mu.Unlock()
	return nil
}

func (s *fakePersistentDesktopSession) Close() error {
	s.closed.Store(true)
	return nil
}

func (s *fakePersistentDesktopSession) Actions() []composable.SlotLiveInputAction {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]composable.SlotLiveInputAction, len(s.actions))
	copy(out, s.actions)
	return out
}

type fakeBrowserLiveSession struct {
	stream  *syntheticIVFStream
	srcW    int
	srcH    int
	mu      sync.Mutex
	actions []composable.SlotLiveInputAction
	resyncs atomic.Int32
	closed  atomic.Bool
}

func (b *fakeBrowserLiveSession) VideoStream() composable.SlotVideoStream { return b.stream }
func (b *fakeBrowserLiveSession) SourceSize() (int, int)                  { return b.srcW, b.srcH }
func (b *fakeBrowserLiveSession) DispatchInput(_ context.Context, action composable.SlotLiveInputAction) error {
	b.mu.Lock()
	b.actions = append(b.actions, action)
	b.mu.Unlock()
	return nil
}
func (b *fakeBrowserLiveSession) RequestResync(_ context.Context) error {
	b.resyncs.Add(1)
	return nil
}
func (b *fakeBrowserLiveSession) Close() error {
	b.closed.Store(true)
	return b.stream.Close()
}
func (b *fakeBrowserLiveSession) Actions() []composable.SlotLiveInputAction {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]composable.SlotLiveInputAction, len(b.actions))
	copy(out, b.actions)
	return out
}

type fakeFullLiveMediaDriver struct {
	fakeLiveMediaDriver
	srcW        int
	srcH        int
	mu2         sync.Mutex
	deskSess    *fakePersistentDesktopSession
	browserSess *fakeBrowserLiveSession
}

func (d *fakeFullLiveMediaDriver) OpenSlotDesktopInputSession(_ context.Context, _, _, _ string) (composable.SlotDesktopInputSession, error) {
	sess := &fakePersistentDesktopSession{}
	d.mu2.Lock()
	d.deskSess = sess
	d.mu2.Unlock()
	return sess, nil
}

func (d *fakeFullLiveMediaDriver) QuerySlotDisplaySize(_ context.Context, _, _, _ string) (int, int, error) {
	return d.srcW, d.srcH, nil
}

func (d *fakeFullLiveMediaDriver) OpenSlotBrowserLiveSession(_ context.Context, _, _ string, _ composable.SlotBrowserLiveOptions) (composable.SlotBrowserLiveSession, error) {
	sess := &fakeBrowserLiveSession{
		stream: newSyntheticIVFStream(),
		srcW:   d.srcW,
		srcH:   d.srcH,
	}
	d.mu2.Lock()
	d.browserSess = sess
	d.mu2.Unlock()
	return sess, nil
}

func TestLiveWebRTCBrowserAndPersistentDesktop_CoordinateScalingInputAndRevocation(t *testing.T) {
	mediaDrv := &fakeFullLiveMediaDriver{srcW: 1920, srcH: 1080}
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-full",
			WorkspaceGeneration: 1,
			Capability:          composable.CapabilityFull,
			SlotID:              "slot-full-1",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      1,
			AdapterKind:         composable.AdapterDesktop,
			Display:             ":99",
			CDPPort:             9222,
			SupportsControl:     true,
		},
	}
	srv, err := NewServer(ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		WebRTCEnabled:   true,
		AllowedOrigins:  []string{"http://localhost:3000"},
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 30 * time.Second,
		Verifier:        verifier,
		MediaDriver:     mediaDrv,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.StartAsync(); err != nil {
		t.Fatalf("StartAsync: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})

	deskOK, browOK := srv.SupportsWebRTC()
	if !deskOK || !browOK {
		t.Fatalf("SupportsWebRTC = (%v, %v), want (true, true)", deskOK, browOK)
	}

	// --- Part A: product-browser-live.v1 native CDP stream + 1920x1080 -> 1280x720 scaling + fencing ---
	bConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-full",
		WorkspaceGeneration: 1,
		Capability:          composable.CapabilityFull,
		SlotID:              "slot-full-1",
		ResourceKind:        composable.ResourceKindComposableSlot,
		SlotGeneration:      1,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolBrowserLive,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
	})
	if err != nil {
		t.Fatalf("IssueConnection browser: %v", err)
	}

	clientPC, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatalf("client NewPeerConnection: %v", err)
	}
	defer clientPC.Close()
	if _, err := clientPC.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{
		Direction: webrtc.RTPTransceiverDirectionRecvonly,
	}); err != nil {
		t.Fatalf("AddTransceiver: %v", err)
	}
	dc, err := clientPC.CreateDataChannel(BrowserControlDataChannel, nil)
	if err != nil {
		t.Fatalf("CreateDataChannel: %v", err)
	}
	ackCh := make(chan webrtcControlAckDTO, 16)
	dcOpen := make(chan struct{}, 1)
	dc.OnOpen(func() { dcOpen <- struct{}{} })
	dc.OnMessage(func(m webrtc.DataChannelMessage) {
		var ack webrtcControlAckDTO
		if json.Unmarshal(m.Data, &ack) == nil {
			ackCh <- ack
		}
	})

	offer, err := clientPC.CreateOffer(nil)
	if err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}
	gather := webrtc.GatheringCompletePromise(clientPC)
	if err := clientPC.SetLocalDescription(offer); err != nil {
		t.Fatalf("SetLocalDescription: %v", err)
	}
	<-gather

	sigBody, _ := json.Marshal(browserSignalRequestDTO{
		Offer:              webrtcDescriptionDTO{Type: "offer", SDP: clientPC.LocalDescription().SDP},
		Video:              browserVideoDTO{Codec: "video/VP8", Width: 1280, Height: 720, MaxFPS: 15, MaxBitrateKbps: 1200},
		ControlDataChannel: true,
	})
	req, _ := http.NewRequest(http.MethodPost, bConn.GatewayURI, bytes.NewReader(sigBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Ticket "+bConn.ConnectionTicket)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST browser signal: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("browser signal status = %d: %s", resp.StatusCode, string(body))
	}
	var bAns browserSignalResponseDTO
	if err := json.NewDecoder(resp.Body).Decode(&bAns); err != nil {
		t.Fatalf("decode browser answer: %v", err)
	}
	if bAns.SourceWidth != 1920 || bAns.SourceHeight != 1080 || bAns.CoordinateSpace != composable.CoordinateSpaceVideo || bAns.Video.Width != 1280 || bAns.Video.Height != 720 {
		t.Fatalf("unexpected browser resolution negotiation: %+v", bAns)
	}
	if err := clientPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: bAns.Answer.SDP}); err != nil {
		t.Fatalf("SetRemoteDescription: %v", err)
	}
	select {
	case <-dcOpen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for browser control DataChannel")
	}

	sendAndExpect := func(seq int64, raw string, wantOK bool) {
		t.Helper()
		if err := dc.SendText(raw); err != nil {
			t.Fatalf("SendText seq %d: %v", seq, err)
		}
		select {
		case ack := <-ackCh:
			if ack.Sequence != seq || ack.OK != wantOK {
				t.Fatalf("ack seq %d = %+v, want ok=%v", seq, ack, wantOK)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for ack seq %d", seq)
		}
	}

	// 1. Video center (640, 360) -> scaled to source (960, 540).
	sendAndExpect(1, `{"type":"input","sequence":1,"action":{"kind":"pointer","event":"click","x":640,"y":360,"button":0}}`, true)
	// 2. Explicit source coordinates (1800, 1000) -> preserved directly.
	sendAndExpect(2, `{"type":"input","sequence":2,"action":{"kind":"pointer","event":"move","x":1800,"y":1000,"coordinate_space":"source"}}`, true)
	// 3. Out-of-bounds video coordinate (1400 > 1280) -> rejected fail-closed!
	sendAndExpect(3, `{"type":"input","sequence":3,"action":{"kind":"pointer","event":"click","x":1400,"y":360}}`, false)
	// 4. Wheel with coords + Chinese UTF-8 text + stream.resync.
	sendAndExpect(4, `{"type":"input","sequence":4,"action":{"kind":"wheel","event":"wheel","x":640,"y":360,"delta_y":120}}`, true)
	sendAndExpect(5, `{"type":"input","sequence":5,"action":{"kind":"text","event":"insert_text","text":"你好世界"}}`, true)
	sendAndExpect(6, `{"type":"stream.resync","sequence":6}`, true)

	mediaDrv.mu2.Lock()
	bSess := mediaDrv.browserSess
	mediaDrv.mu2.Unlock()
	acts := bSess.Actions()
	if len(acts) != 4 {
		t.Fatalf("expected 4 valid browser actions (out-of-bounds blocked), got %d: %+v", len(acts), acts)
	}
	if acts[0].X != 960 || acts[0].Y != 540 {
		t.Fatalf("video->source scaled click = (%d,%d), want (960,540)", acts[0].X, acts[0].Y)
	}
	if acts[1].X != 1800 || acts[1].Y != 1000 {
		t.Fatalf("source-space move = (%d,%d), want (1800,1000)", acts[1].X, acts[1].Y)
	}
	if !acts[2].HasCoords || acts[2].X != 960 || acts[2].Y != 540 || acts[2].DeltaY != 120 {
		t.Fatalf("scaled wheel = %+v", acts[2])
	}
	if acts[3].Kind != "text" || acts[3].Text != "你好世界" {
		t.Fatalf("text action = %+v", acts[3])
	}
	if bSess.resyncs.Load() < 1 {
		t.Fatalf("expected RequestResync called at least once, got %d", bSess.resyncs.Load())
	}

	// Revoke ControlLease -> browser session MUST close immediately!
	if err := srv.ReleaseControlLease(bConn.ControlLeaseID, "tenant-a", "alice"); err != nil {
		t.Fatalf("ReleaseControlLease: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !bSess.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !bSess.closed.Load() {
		t.Fatal("browser live session was not closed after ControlLease release")
	}

	// --- Part B: product-desktop.v1 uses persistent DesktopInputSession (zero per-event fork) ---
	dConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "bob",
		WorkspaceID:         "ws-full",
		WorkspaceGeneration: 1,
		Capability:          composable.CapabilityFull,
		SlotID:              "slot-full-1",
		ResourceKind:        composable.ResourceKindComposableSlot,
		SlotGeneration:      1,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolDesktop,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
	})
	if err != nil {
		t.Fatalf("IssueConnection desktop: %v", err)
	}

	deskPC, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatalf("deskPC: %v", err)
	}
	defer deskPC.Close()
	_, _ = deskPC.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly})
	deskDC, err := deskPC.CreateDataChannel(DesktopControlDataChannel, nil)
	if err != nil {
		t.Fatalf("deskDC: %v", err)
	}
	deskAck := make(chan webrtcControlAckDTO, 8)
	deskOpen := make(chan struct{}, 1)
	deskDC.OnOpen(func() { deskOpen <- struct{}{} })
	deskDC.OnMessage(func(m webrtc.DataChannelMessage) {
		var ack webrtcControlAckDTO
		if json.Unmarshal(m.Data, &ack) == nil {
			deskAck <- ack
		}
	})
	dOffer, _ := deskPC.CreateOffer(nil)
	dGather := webrtc.GatheringCompletePromise(deskPC)
	_ = deskPC.SetLocalDescription(dOffer)
	<-dGather

	dSigBody, _ := json.Marshal(desktopSignalRequestDTO{
		Offer:              webrtcDescriptionDTO{Type: "offer", SDP: deskPC.LocalDescription().SDP},
		Media:              desktopMediaDTO{VideoCodec: "video/VP8", Width: 1280, Height: 720, MaxFPS: 15, MaxVideoBitrateKbps: 1200},
		ControlDataChannel: true,
	})
	dReq, _ := http.NewRequest(http.MethodPost, dConn.GatewayURI, bytes.NewReader(dSigBody))
	dReq.Header.Set("Content-Type", "application/json")
	dReq.Header.Set("Authorization", "Ticket "+dConn.ConnectionTicket)
	dResp, err := http.DefaultClient.Do(dReq)
	if err != nil {
		t.Fatalf("POST desktop signal: %v", err)
	}
	defer dResp.Body.Close()
	var dAns desktopSignalResponseDTO
	if err := json.NewDecoder(dResp.Body).Decode(&dAns); err != nil {
		t.Fatalf("decode desktop answer: %v", err)
	}
	if dAns.SourceWidth != 1920 || dAns.SourceHeight != 1080 || dAns.CoordinateSpace != composable.CoordinateSpaceVideo {
		t.Fatalf("unexpected desktop resolution negotiation: %+v", dAns)
	}
	_ = deskPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: dAns.Answer.SDP})
	select {
	case <-deskOpen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for desktop control DataChannel")
	}

	_ = deskDC.SendText(`{"type":"input","sequence":1,"action":{"kind":"pointer","event":"click","x":640,"y":360}}`)
	select {
	case ack := <-deskAck:
		if !ack.OK {
			t.Fatalf("desktop click ack failed: %+v", ack)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for desktop click ack")
	}

	mediaDrv.mu2.Lock()
	dSess := mediaDrv.deskSess
	mediaDrv.mu2.Unlock()
	if dSess == nil || len(dSess.Actions()) != 1 || dSess.Actions()[0].X != 960 || dSess.Actions()[0].Y != 540 {
		t.Fatalf("expected persistent DesktopInputSession to receive scaled (960,540), got %+v", dSess)
	}
	if mediaDrv.ActionCount() != 0 {
		t.Fatalf("expected zero single-shot DispatchSlotDesktopInput forks when persistent session is active, got %d", mediaDrv.ActionCount())
	}

	// Revoke connection -> persistent xdotool session MUST close immediately!
	_ = srv.RevokeConnection(dConn.ConnectionID, "tenant-a", false)
	deadline = time.Now().Add(3 * time.Second)
	for !dSess.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !dSess.closed.Load() {
		t.Fatal("persistent DesktopInputSession was not closed on connection revocation")
	}
}

func TestNegotiatedLiveFPS(t *testing.T) {
	for _, tc := range []struct{ limit, requested, want int }{
		{0, 0, 15}, {0, 60, 30}, {10, 0, 10}, {10, 30, 10}, {15, 8, 8}, {15, 1, 5},
	} {
		s := Server{cfg: ServerConfig{WebRTCMaxFPS: tc.limit}}
		if got := s.normalizeLiveVideoOpts(1280, 720, tc.requested, 1200).MaxFPS; got != tc.want {
			t.Errorf("limit %d requested %d got %d want %d", tc.limit, tc.requested, got, tc.want)
		}
	}
}

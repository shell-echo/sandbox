package live

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/internal/composable"
)

// --- Unit tests for RFB 3.8 client message boundary parser & bounds ---

func buildSetPixelFormat() []byte {
	b := make([]byte, 20)
	b[0] = rfbMsgSetPixelFormat
	b[4] = 32 // bpp
	return b
}

func buildSetEncodings(encodings ...int32) []byte {
	b := make([]byte, 4+4*len(encodings))
	b[0] = rfbMsgSetEncodings
	binary.BigEndian.PutUint16(b[2:4], uint16(len(encodings)))
	for i, enc := range encodings {
		binary.BigEndian.PutUint32(b[4+4*i:8+4*i], uint32(enc))
	}
	return b
}

func buildFBUReq(incremental byte, w, h uint16) []byte {
	b := make([]byte, 10)
	b[0] = rfbMsgFramebufferUpdateReq
	b[1] = incremental
	binary.BigEndian.PutUint16(b[6:8], w)
	binary.BigEndian.PutUint16(b[8:10], h)
	return b
}

func buildKeyEvent(down byte, keysym uint32) []byte {
	b := make([]byte, 8)
	b[0] = rfbMsgKeyEvent
	b[1] = down
	binary.BigEndian.PutUint32(b[4:8], keysym)
	return b
}

func buildPointerEvent(mask byte, x, y uint16) []byte {
	b := make([]byte, 6)
	b[0] = rfbMsgPointerEvent
	b[1] = mask
	binary.BigEndian.PutUint16(b[2:4], x)
	binary.BigEndian.PutUint16(b[4:6], y)
	return b
}

func buildCutText(text []byte) []byte {
	b := make([]byte, 8+len(text))
	b[0] = rfbMsgClientCutText
	binary.BigEndian.PutUint32(b[4:8], uint32(len(text)))
	copy(b[8:], text)
	return b
}

func buildExtendedCutText(payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = rfbMsgClientCutText
	neg := int32(-len(payload))
	binary.BigEndian.PutUint32(b[4:8], uint32(neg))
	copy(b[8:], payload)
	return b
}

func buildQEMUExtKey(down uint16, keysym, keycode uint32) []byte {
	b := make([]byte, 12)
	b[0] = rfbMsgQEMUClient
	b[1] = rfbQEMUSubExtendedKey
	binary.BigEndian.PutUint16(b[2:4], down)
	binary.BigEndian.PutUint32(b[4:8], keysym)
	binary.BigEndian.PutUint32(b[8:12], keycode)
	return b
}

func buildClientFence(flags uint32, payload []byte) []byte {
	b := make([]byte, 9+len(payload))
	b[0] = rfbMsgClientFence
	binary.BigEndian.PutUint32(b[4:8], flags)
	b[8] = byte(len(payload))
	copy(b[9:], payload)
	return b
}

func buildSetDesktopSize(w, h uint16, screens int) []byte {
	b := make([]byte, 8+16*screens)
	b[0] = rfbMsgSetDesktopSize
	binary.BigEndian.PutUint16(b[2:4], w)
	binary.BigEndian.PutUint16(b[4:6], h)
	b[6] = byte(screens)
	return b
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestReadRFBClientMessageFragmentedAndCoalesced(t *testing.T) {
	var stream bytes.Buffer
	msgs := [][]byte{
		buildSetPixelFormat(),
		buildSetEncodings(0, 1, -239),
		buildFBUReq(1, 1920, 1080),
		buildKeyEvent(1, 0xffe1),
		buildPointerEvent(1, 320, 240),
		buildCutText([]byte("hello")),
		buildExtendedCutText([]byte{0x00, 0x00, 0x00, 0x10, 0xde, 0xad}),
		{rfbMsgEnableContinuousUpdates, 1, 0, 0, 0, 0, 0x07, 0x80, 0x04, 0x38},
		buildClientFence(1, []byte("ping")),
		buildSetDesktopSize(1920, 1080, 1),
		{rfbMsgXVPClient, 0, 1, 2},
		buildQEMUExtKey(1, 0x0061, 0x1e),
	}
	wantClasses := []rfbMessageClass{
		rfbClassDisplay,
		rfbClassDisplay,
		rfbClassDisplay,
		rfbClassInput,
		rfbClassInput,
		rfbClassInput,
		rfbClassInput,
		rfbClassDisplay,
		rfbClassDisplay,
		rfbClassDrop,
		rfbClassDrop,
		rfbClassInput,
	}
	for _, m := range msgs {
		stream.Write(m)
	}

	// Read 1 byte at a time to stress arbitrary WebSocket fragmentation.
	r := &oneByteReader{data: stream.Bytes()}
	for i, want := range msgs {
		got, err := readRFBClientMessage(r)
		if err != nil {
			t.Fatalf("msg[%d]: unexpected error: %v", i, err)
		}
		if got.Class != wantClasses[i] {
			t.Fatalf("msg[%d] type=%d class=%v, want %v", i, got.Type, got.Class, wantClasses[i])
		}
		if !bytes.Equal(got.Raw, want) {
			t.Fatalf("msg[%d] raw mismatch: got %x, want %x", i, got.Raw, want)
		}
	}
	if _, err := readRFBClientMessage(r); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after all messages, got %v", err)
	}
}

func TestReadRFBClientMessageAdversarialBounds(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "ClientCutText MinInt32 0x80000000 overflow",
			raw:  []byte{rfbMsgClientCutText, 0, 0, 0, 0x80, 0x00, 0x00, 0x00},
		},
		{
			name: "ClientCutText oversized positive length",
			raw:  []byte{rfbMsgClientCutText, 0, 0, 0, 0x01, 0x00, 0x00, 0x00},
		},
		{
			name: "ClientCutText oversized negative extended length",
			raw:  []byte{rfbMsgClientCutText, 0, 0, 0, 0xff, 0xf0, 0x00, 0x00},
		},
		{
			name: "SetEncodings exceeds rfbMaxEncodings",
			raw:  []byte{rfbMsgSetEncodings, 0, 0x02, 0x00},
		},
		{
			name: "ClientFence payload > 64",
			raw:  []byte{rfbMsgClientFence, 0, 0, 0, 0, 0, 0, 1, 65},
		},
		{
			name: "SetDesktopSize numScreens > 16",
			raw:  []byte{rfbMsgSetDesktopSize, 0, 0x04, 0x00, 0x03, 0x00, 17, 0},
		},
		{
			name: "QEMU unknown submessage fail-closed",
			raw:  []byte{rfbMsgQEMUClient, 1, 0, 0},
		},
		{
			name: "Unknown RFB message type fail-closed",
			raw:  []byte{99, 0, 0, 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readRFBClientMessage(bytes.NewReader(tc.raw))
			if !errors.Is(err, errRFBProtocolViolation) {
				t.Fatalf("expected errRFBProtocolViolation for %s, got %v", tc.name, err)
			}
		})
	}
}

// --- End-to-end /live/rfb WebSocket tests with fake Xvnc server ---

type fakeXvncEvent struct {
	ConnSeq int
	Msg     rfbClientMessage
}

type fakeXvncHub struct {
	mu           sync.Mutex
	nextSeq      int
	events       []fakeXvncEvent
	clientInits  []byte
	openCount    atomic.Int32
	closedCount  atomic.Int32
	eventCh      chan fakeXvncEvent
	serverFrames [][]byte
	serverConns  []net.Conn
}

func newFakeXvncHub() *fakeXvncHub {
	return &fakeXvncHub{
		eventCh: make(chan fakeXvncEvent, 512),
	}
}

func (h *fakeXvncHub) OpenSlotRFB(_ context.Context, _, _ string, _ composable.SlotRFBOptions) (composable.SlotRFBStream, error) {
	clientSide, serverSide := net.Pipe()
	h.openCount.Add(1)

	h.mu.Lock()
	h.nextSeq++
	seq := h.nextSeq
	h.serverConns = append(h.serverConns, serverSide)
	h.mu.Unlock()

	go h.serveXvnc(seq, serverSide)
	return &trackedRFBStream{
		Conn: clientSide,
		onClose: func() {
			h.closedCount.Add(1)
			_ = serverSide.Close()
		},
	}, nil
}

func (h *fakeXvncHub) serveXvnc(seq int, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	// RFB 3.8 Handshake as Xvnc
	if _, err := conn.Write(rfbVersion38); err != nil {
		return
	}
	var cliVer [12]byte
	if _, err := io.ReadFull(conn, cliVer[:]); err != nil {
		return
	}
	if _, err := conn.Write([]byte{1, rfbSecurityNone}); err != nil {
		return
	}
	var chosen [1]byte
	if _, err := io.ReadFull(conn, chosen[:]); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return
	}
	var initFlag [1]byte
	if _, err := io.ReadFull(conn, initFlag[:]); err != nil {
		return
	}
	h.mu.Lock()
	h.clientInits = append(h.clientInits, initFlag[0])
	h.mu.Unlock()

	// ServerInit: 1920x1080 + desktop name "Sandbox"
	name := []byte("Sandbox")
	srvInit := make([]byte, 24+len(name))
	binary.BigEndian.PutUint16(srvInit[0:2], 1920)
	binary.BigEndian.PutUint16(srvInit[2:4], 1080)
	srvInit[4] = 32
	srvInit[5] = 24
	binary.BigEndian.PutUint32(srvInit[20:24], uint32(len(name)))
	copy(srvInit[24:], name)
	if _, err := conn.Write(srvInit); err != nil {
		return
	}

	// Normal phase: parse messages arriving from gateway and echo a tiny
	// FramebufferUpdate marker whenever FramebufferUpdateRequest arrives.
	for {
		msg, err := readRFBClientMessage(conn)
		if err != nil {
			return
		}
		ev := fakeXvncEvent{ConnSeq: seq, Msg: msg}
		h.mu.Lock()
		h.events = append(h.events, ev)
		h.mu.Unlock()
		select {
		case h.eventCh <- ev:
		default:
		}
		if msg.Type == rfbMsgFramebufferUpdateReq {
			// Synthetic 4-byte FramebufferUpdate(numRects=0) marker
			_, _ = conn.Write([]byte{0, 0, 0, 0})
		}
	}
}

type trackedRFBStream struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (s *trackedRFBStream) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.Conn.Close()
		if s.onClose != nil {
			s.onClose()
		}
	})
	return err
}

func dialRFB(t *testing.T, uri, ticket, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
	return websocket.Dial(ctx, uri, &websocket.DialOptions{
		Subprotocols: []string{ProtocolRFB, TicketSubprotocolPrefix + ticket},
		HTTPHeader:   hdr,
	})
}

func clientPerformRFBHandshake(t *testing.T, ws *websocket.Conn, sharedFlag byte) (uint16, uint16) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := &wsBinaryStreamReader{ws: ws, ctx: ctx}

	var ver [12]byte
	if _, err := io.ReadFull(r, ver[:]); err != nil {
		t.Fatalf("read server version: %v", err)
	}
	if string(ver[:]) != string(rfbVersion38) {
		t.Fatalf("server version = %q", string(ver[:]))
	}
	if err := ws.Write(ctx, websocket.MessageBinary, rfbVersion38); err != nil {
		t.Fatalf("write client version: %v", err)
	}

	var secHdr [2]byte
	if _, err := io.ReadFull(r, secHdr[:]); err != nil {
		t.Fatalf("read security types: %v", err)
	}
	if secHdr[0] != 1 || secHdr[1] != rfbSecurityNone {
		t.Fatalf("security types = %v, want [1 1]", secHdr)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, []byte{rfbSecurityNone}); err != nil {
		t.Fatalf("write chosen security type: %v", err)
	}

	var secRes [4]byte
	if _, err := io.ReadFull(r, secRes[:]); err != nil {
		t.Fatalf("read security result: %v", err)
	}
	if binary.BigEndian.Uint32(secRes[:]) != 0 {
		t.Fatalf("security result = %x", secRes)
	}

	if err := ws.Write(ctx, websocket.MessageBinary, []byte{sharedFlag}); err != nil {
		t.Fatalf("write ClientInit: %v", err)
	}

	var srvInit [24]byte
	if _, err := io.ReadFull(r, srvInit[:]); err != nil {
		t.Fatalf("read ServerInit: %v", err)
	}
	w := binary.BigEndian.Uint16(srvInit[0:2])
	h := binary.BigEndian.Uint16(srvInit[2:4])
	nameLen := binary.BigEndian.Uint32(srvInit[20:24])
	name := make([]byte, nameLen)
	if _, err := io.ReadFull(r, name); err != nil {
		t.Fatalf("read ServerInit name: %v", err)
	}
	return w, h
}

func waitForXvncEvent(t *testing.T, hub *fakeXvncHub) fakeXvncEvent {
	t.Helper()
	select {
	case ev := <-hub.eventCh:
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Xvnc event")
		return fakeXvncEvent{}
	}
}

type rfbTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *rfbTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *rfbTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestRFBViewFencingDynamicSwitchAndTakeoverOrdering(t *testing.T) {
	clk := &rfbTestClock{now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-rfb-1",
			WorkspaceGeneration: 3,
			Capability:          composable.CapabilityFull,
			SlotID:              "slot-rfb-1",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      2,
			WorkingDir:          "/mnt/user-data",
			AdapterKind:         composable.AdapterDesktop,
			Display:             ":99",
			RFBPort:             5900,
			SupportsControl:     true,
		},
	}
	xvnc := newFakeXvncHub()

	srv, err := NewServer(ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		RFBEnabled:      true,
		AllowedOrigins:  []string{"http://localhost:3000"},
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 10 * time.Second,
		Verifier:        verifier,
		RFBOpener:       xvnc,
		Clock:           clk.Now,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.StartAsync(); err != nil {
		t.Fatalf("StartAsync: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// 0. AllowControl=false must fail closed for control requests even at Authority layer.
	if _, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-rfb-1",
		WorkspaceGeneration: 3,
		Capability:          composable.CapabilityFull,
		SlotID:              "slot-rfb-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolRFB,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        false,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when AllowControl=false, got %v", err)
	}

	// 1. Alice connects in VIEW mode via product-rfb.v1.
	aliceView, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-rfb-1",
		WorkspaceGeneration: 3,
		Capability:          composable.CapabilityFull,
		SlotID:              "slot-rfb-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolRFB,
		AccessMode:          composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection(view): %v", err)
	}

	wsAlice, _, err := dialRFB(t, aliceView.GatewayURI, aliceView.ConnectionTicket, "http://localhost:3000")
	if err != nil {
		t.Fatalf("dialRFB alice: %v", err)
	}
	defer func() { _ = wsAlice.CloseNow() }()
	if wsAlice.Subprotocol() != ProtocolRFB {
		t.Fatalf("subprotocol = %q, want %q", wsAlice.Subprotocol(), ProtocolRFB)
	}

	// ClientInit requests shared=0, gateway MUST force shared=1!
	w, h := clientPerformRFBHandshake(t, wsAlice, 0)
	if w != 1920 || h != 1080 {
		t.Fatalf("handshake geometry = %dx%d, want 1920x1080", w, h)
	}
	xvnc.mu.Lock()
	sharedSent := xvnc.clientInits[0]
	xvnc.mu.Unlock()
	if sharedSent != 1 {
		t.Fatalf("ClientInit shared-flag = %d, want forced 1", sharedSent)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// In VIEW mode: send KeyEvent + PointerEvent + ClientCutText + SetDesktopSize + FBUReq.
	// ONLY FBUReq must reach Xvnc; all inputs & SetDesktopSize are dropped without disconnecting!
	var viewBatch bytes.Buffer
	viewBatch.Write(buildKeyEvent(1, 0x0041))
	viewBatch.Write(buildPointerEvent(1, 100, 100))
	viewBatch.Write(buildCutText([]byte("blocked-paste")))
	viewBatch.Write(buildSetDesktopSize(800, 600, 1))
	viewBatch.Write(buildFBUReq(1, 1920, 1080))
	if err := wsAlice.Write(ctx, websocket.MessageBinary, viewBatch.Bytes()); err != nil {
		t.Fatalf("write view batch: %v", err)
	}
	ev := waitForXvncEvent(t, xvnc)
	if ev.Msg.Type != rfbMsgFramebufferUpdateReq {
		t.Fatalf("VIEW mode leaked input message type=%d to Xvnc! want only FBUReq(3)", ev.Msg.Type)
	}
	// Verify server framebuffer update flows back cleanly.
	msgType, fbFrame, err := wsAlice.Read(ctx)
	if err != nil || msgType != websocket.MessageBinary || len(fbFrame) != 4 {
		t.Fatalf("expected FBU frame in view mode, got type=%v len=%d err=%v", msgType, len(fbFrame), err)
	}

	// 2. Seamless 0ms upgrade: Alice elevates the SAME active WS connection from view -> control!
	status, err := srv.UpdateConnectionMode(ctx, UpdateConnectionModeRequest{
		ConnectionID: aliceView.ConnectionID,
		TenantID:     "tenant-a",
		Subject:      "alice",
		AccessMode:   composable.AccessModeControl,
		AllowControl: true,
	})
	if err != nil {
		t.Fatalf("UpdateConnectionMode(view->control): %v", err)
	}
	if status.AccessMode != composable.AccessModeControl || status.ControlLeaseID == "" || status.ControlFence != 1 {
		t.Fatalf("unexpected upgrade status: %+v", status)
	}

	// Alice presses Shift (0xffe1) and left mouse button (mask=1) and holds them.
	var holdBatch bytes.Buffer
	holdBatch.Write(buildKeyEvent(1, 0xffe1))
	holdBatch.Write(buildPointerEvent(1, 500, 300))
	if err := wsAlice.Write(ctx, websocket.MessageBinary, holdBatch.Bytes()); err != nil {
		t.Fatalf("write alice hold batch: %v", err)
	}
	ev1 := waitForXvncEvent(t, xvnc)
	ev2 := waitForXvncEvent(t, xvnc)
	if ev1.Msg.Type != rfbMsgKeyEvent || ev2.Msg.Type != rfbMsgPointerEvent {
		t.Fatalf("expected KeyEvent then PointerEvent in control mode, got %d, %d", ev1.Msg.Type, ev2.Msg.Type)
	}

	// 3. Bob opens an RFB connection in VIEW mode, then forcefully TAKES OVER control!
	bobView, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "bob",
		WorkspaceID:         "ws-rfb-1",
		WorkspaceGeneration: 3,
		Capability:          composable.CapabilityFull,
		SlotID:              "slot-rfb-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolRFB,
		AccessMode:          composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection bob: %v", err)
	}
	wsBob, _, err := dialRFB(t, bobView.GatewayURI, bobView.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dialRFB bob: %v", err)
	}
	defer func() { _ = wsBob.CloseNow() }()
	clientPerformRFBHandshake(t, wsBob, 1)

	// Bob takes over control -> Alice's held Shift & Mouse button MUST be released
	// synchronously BEFORE Bob's new lease (fence=2) is published, AND Alice stays connected!
	bobStatus, err := srv.UpdateConnectionMode(ctx, UpdateConnectionModeRequest{
		ConnectionID: bobView.ConnectionID,
		TenantID:     "tenant-a",
		Subject:      "bob",
		AccessMode:   composable.AccessModeControl,
		AllowControl: true,
		Takeover:     true,
	})
	if err != nil {
		t.Fatalf("bob takeover UpdateConnectionMode: %v", err)
	}
	if bobStatus.ControlFence != 2 {
		t.Fatalf("expected bob takeover fence=2, got %d", bobStatus.ControlFence)
	}

	// Immediately send Bob's first key-down ('b' = 0x0062).
	if err := wsBob.Write(ctx, websocket.MessageBinary, buildKeyEvent(1, 0x0062)); err != nil {
		t.Fatalf("write bob key: %v", err)
	}

	// Verify exact ordering at Xvnc: Alice's synthetic key-up (0xffe1, down=0) and
	// pointer button-up (mask=0) BOTH arrived strictly BEFORE Bob's key-down (0x0062)!
	rel1 := waitForXvncEvent(t, xvnc)
	rel2 := waitForXvncEvent(t, xvnc)
	bobEv := waitForXvncEvent(t, xvnc)

	gotKeyUp := false
	gotBtnUp := false
	for _, rel := range []fakeXvncEvent{rel1, rel2} {
		if rel.ConnSeq != 1 {
			t.Fatalf("expected release event on Alice connSeq=1 before Bob's key, got connSeq=%d type=%d", rel.ConnSeq, rel.Msg.Type)
		}
		if rel.Msg.Type == rfbMsgKeyEvent && rel.Msg.Raw[1] == 0 && binary.BigEndian.Uint32(rel.Msg.Raw[4:8]) == 0xffe1 {
			gotKeyUp = true
		}
		if rel.Msg.Type == rfbMsgPointerEvent && rel.Msg.Raw[1] == 0 {
			gotBtnUp = true
		}
	}
	if !gotKeyUp || !gotBtnUp {
		t.Fatalf("expected Alice synthetic key-up and button-up before Bob's input, got (%+v, %+v)", rel1, rel2)
	}
	if bobEv.ConnSeq != 2 || bobEv.Msg.Type != rfbMsgKeyEvent || bobEv.Msg.Raw[1] != 1 || binary.BigEndian.Uint32(bobEv.Msg.Raw[4:8]) != 0x0062 {
		t.Fatalf("expected Bob key-down(0x62) strictly after Alice release, got %+v", bobEv)
	}

	// Verify Alice is STILL connected (zero black-screen disconnect!) and her inputs are now dropped!
	var aliceAfter bytes.Buffer
	aliceAfter.Write(buildKeyEvent(1, 0x0078)) // must be dropped
	aliceAfter.Write(buildFBUReq(1, 1920, 1080))
	if err := wsAlice.Write(ctx, websocket.MessageBinary, aliceAfter.Bytes()); err != nil {
		t.Fatalf("alice write after takeover: %v", err)
	}
	aliceEv := waitForXvncEvent(t, xvnc)
	if aliceEv.ConnSeq != 1 || aliceEv.Msg.Type != rfbMsgFramebufferUpdateReq {
		t.Fatalf("expected Alice input dropped and FBUReq allowed after downgrade, got %+v", aliceEv)
	}
	if _, fbAfter, err := wsAlice.Read(ctx); err != nil || len(fbAfter) != 4 {
		t.Fatalf("expected Alice video stream to remain alive after takeover, err=%v", err)
	}

	// 4. Advance clock past Bob's 10s ControlLease TTL -> watchdog automatically
	// flushes Bob's held 'b' key and downgrades Bob to view-only without dropping video!
	clk.Advance(15 * time.Second)
	bobRel := waitForXvncEvent(t, xvnc)
	if bobRel.ConnSeq != 2 || bobRel.Msg.Type != rfbMsgKeyEvent || bobRel.Msg.Raw[1] != 0 || binary.BigEndian.Uint32(bobRel.Msg.Raw[4:8]) != 0x0062 {
		t.Fatalf("expected watchdog to flush Bob held key-up on lease expiry, got %+v", bobRel)
	}

	// 5. Hard revocation via RevokeConnection closes Alice WS with 1008 AND closes her RFB stream.
	if err := srv.RevokeConnection(aliceView.ConnectionID, "tenant-a", false); err != nil {
		t.Fatalf("RevokeConnection: %v", err)
	}
	_, _, revErr := wsAlice.Read(ctx)
	if websocket.CloseStatus(revErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected 1008 PolicyViolation on explicit revocation, got %v (status=%v)", revErr, websocket.CloseStatus(revErr))
	}

	// 6. Hard slot revocation closes Bob's WS with 1008 and cleans up all RFB streams.
	srv.RevokeSlot("ws-rfb-1", "slot-rfb-1", 2)
	_, _, bobRevErr := wsBob.Read(ctx)
	if websocket.CloseStatus(bobRevErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected 1008 PolicyViolation on slot revocation, got %v (status=%v)", bobRevErr, websocket.CloseStatus(bobRevErr))
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if xvnc.closedCount.Load() == xvnc.openCount.Load() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if xvnc.closedCount.Load() != xvnc.openCount.Load() {
		t.Fatalf("RFB streams leaked: open=%d closed=%d", xvnc.openCount.Load(), xvnc.closedCount.Load())
	}
}

func TestAuthorityScopeIsolationAndBindingVerification(t *testing.T) {
	// Verifies Finding #5 (full 6-tuple scope isolation) and Finding #6
	// (ConsumeTicket rejects SlotBinding mismatch).
	mismatchVerifier := &fnVerifier{
		fn: func(_ context.Context, tenantID, workspaceID string, wsGen uint64, capID composable.Capability, slotID string, slotGen uint64) (SlotBinding, error) {
			return SlotBinding{
				TenantID:            "tenant-wrong", // tampered binding!
				WorkspaceID:         workspaceID,
				WorkspaceGeneration: wsGen,
				Capability:          capID,
				SlotID:              slotID,
				SlotGeneration:      slotGen,
				SupportsControl:     true,
			}, nil
		},
	}
	auth, err := NewAuthority(AuthorityConfig{
		Host:     "127.0.0.1",
		Port:     8086,
		Verifier: mismatchVerifier,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	// Two different tenants reusing the exact same slotID & slotGen MUST NOT collide!
	leaseA, err := auth.AcquireControlLease(AcquireControlLeaseRequest{
		TenantID: "tenant-a", Subject: "alice", WorkspaceID: "ws-1", WorkspaceGeneration: 1,
		Capability: composable.CapabilityDesktop, SlotID: "shared-slot", SlotGeneration: 1,
	})
	if err != nil {
		t.Fatalf("AcquireControlLease tenant-a: %v", err)
	}
	leaseB, err := auth.AcquireControlLease(AcquireControlLeaseRequest{
		TenantID: "tenant-b", Subject: "bob", WorkspaceID: "ws-1", WorkspaceGeneration: 1,
		Capability: composable.CapabilityDesktop, SlotID: "shared-slot", SlotGeneration: 1,
	})
	if err != nil {
		t.Fatalf("AcquireControlLease tenant-b should not conflict with tenant-a: %v", err)
	}
	if leaseA.Fence != 1 || leaseB.Fence != 1 {
		t.Fatalf("expected independent fences per tenant scope, got A=%d B=%d", leaseA.Fence, leaseB.Fence)
	}

	// ConsumeTicket MUST fail closed when SlotVerifier returns mismatched TenantID.
	issued, err := auth.IssueConnection(IssueConnectionRequest{
		TenantID: "tenant-a", Subject: "alice", WorkspaceID: "ws-1", WorkspaceGeneration: 1,
		Capability: composable.CapabilityDesktop, SlotID: "shared-slot", SlotGeneration: 1,
		ProtocolProfile: ProtocolRFB, AccessMode: composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection: %v", err)
	}
	if _, err := auth.ConsumeTicket(context.Background(), issued.ConnectionTicket, ProtocolRFB); !errors.Is(err, ErrSlotUnavailable) {
		t.Fatalf("expected ErrSlotUnavailable on verifier SlotBinding mismatch, got %v", err)
	}
}

type fnVerifier struct {
	fn func(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID composable.Capability, slotID string, slotGen uint64) (SlotBinding, error)
}

func (v *fnVerifier) VerifyLiveSlot(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID composable.Capability, slotID string, slotGen uint64) (SlotBinding, error) {
	return v.fn(ctx, tenantID, workspaceID, wsGen, capID, slotID, slotGen)
}

func (v *fnVerifier) TouchSlotActivity(_, _ string, _ composable.Capability) {}

func TestRFBExtendedMouseButtonsStrippedAndMarkerRejected(t *testing.T) {
	// SetEncodings containing -316 (ExtendedMouseButtons) must strip -316 and
	// update the encoding count cleanly.
	raw := buildSetEncodings(0, rfbEncodingExtendedMouseButtons, -239)
	msg, err := readRFBClientMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("readRFBClientMessage(SetEncodings): %v", err)
	}
	want := buildSetEncodings(0, -239)
	if !bytes.Equal(msg.Raw, want) {
		t.Fatalf("filtered SetEncodings = %x, want %x", msg.Raw, want)
	}

	// PointerEvent with ExtendedMouseButtons marker bit (0x80) must fail closed.
	badPtr := buildPointerEvent(0x81, 100, 100)
	if _, err := readRFBClientMessage(bytes.NewReader(badPtr)); !errors.Is(err, errRFBProtocolViolation) {
		t.Fatalf("expected errRFBProtocolViolation for 0x80 pointer mask, got %v", err)
	}
}

func TestRFBInitialControlSeamlessDowngradeUpstreamEOFAndLargeHandshakeFrame(t *testing.T) {
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-rfb-2",
			WorkspaceGeneration: 1,
			Capability:          composable.CapabilityDesktop,
			SlotID:              "slot-rfb-2",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      1,
			WorkingDir:          "/mnt/user-data",
			AdapterKind:         composable.AdapterDesktop,
			Display:             ":99",
			RFBPort:             5900,
			SupportsControl:     true,
		},
	}
	xvnc := newFakeXvncHub()
	srv, err := NewServer(ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		RFBEnabled:      true,
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 30 * time.Second,
		Verifier:        verifier,
		RFBOpener:       xvnc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.StartAsync(); err != nil {
		t.Fatalf("StartAsync: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// 1. Alice connects INITIALLY in control mode (regression test for Finding #4).
	aliceCtrl, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-rfb-2",
		WorkspaceGeneration: 1,
		Capability:          composable.CapabilityDesktop,
		SlotID:              "slot-rfb-2",
		SlotGeneration:      1,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolRFB,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
	})
	if err != nil {
		t.Fatalf("IssueConnection(initial control): %v", err)
	}
	wsAlice, _, err := dialRFB(t, aliceCtrl.GatewayURI, aliceCtrl.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dialRFB alice: %v", err)
	}
	defer func() { _ = wsAlice.CloseNow() }()

	// Coalesce ClientInit + >16 KiB of ClientFence + FBUReq in ONE WS binary frame
	// (regression test for Finding #2: zero dropped bytes after handshake).
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := &wsBinaryStreamReader{ws: wsAlice, ctx: ctx}
	var ver [12]byte
	_, _ = io.ReadFull(r, ver[:])
	_ = wsAlice.Write(ctx, websocket.MessageBinary, rfbVersion38)
	var secHdr [2]byte
	_, _ = io.ReadFull(r, secHdr[:])
	_ = wsAlice.Write(ctx, websocket.MessageBinary, []byte{rfbSecurityNone})
	var secRes [4]byte
	_, _ = io.ReadFull(r, secRes[:])

	var coalesced bytes.Buffer
	coalesced.WriteByte(1) // ClientInit
	// >20 KiB of ClientFence frames (exceeding 16 KiB bufio buffer)
	fencePayload := bytes.Repeat([]byte("A"), 64)
	const fenceCount = 300
	for i := 0; i < fenceCount; i++ {
		coalesced.Write(buildClientFence(1, fencePayload))
	}
	coalesced.Write(buildFBUReq(1, 1920, 1080))
	if err := wsAlice.Write(ctx, websocket.MessageBinary, coalesced.Bytes()); err != nil {
		t.Fatalf("write coalesced >20KiB handshake frame: %v", err)
	}
	// Read ServerInit response (24 + len("Sandbox") = 31 bytes) + FBU response (4 bytes).
	srvInit := make([]byte, 31)
	if _, err := io.ReadFull(r, srvInit); err != nil {
		t.Fatalf("read ServerInit: %v", err)
	}
	fbuResp := make([]byte, 4)
	if _, err := io.ReadFull(r, fbuResp); err != nil {
		t.Fatalf("read FBU response after >20KiB coalesced handshake frame: %v", err)
	}
	// Drain queued Xvnc events from the coalesced batch.
	for i := 0; i < fenceCount+1; i++ {
		_ = waitForXvncEvent(t, xvnc)
	}

	// 2. Release Alice's ControlLease: her initial-control RFB connection MUST stay
	// alive in read-only view mode (NO 1008 disconnect!) and drop inputs cleanly.
	if err := srv.ReleaseControlLease(aliceCtrl.ControlLeaseID, "tenant-a", "alice"); err != nil {
		t.Fatalf("ReleaseControlLease: %v", err)
	}
	var postRelease bytes.Buffer
	postRelease.Write(buildKeyEvent(1, 0x0061)) // must be silently dropped, NOT 1008!
	postRelease.Write(buildFBUReq(1, 1920, 1080))
	if err := wsAlice.Write(ctx, websocket.MessageBinary, postRelease.Bytes()); err != nil {
		t.Fatalf("write post-release batch: %v", err)
	}
	ev := waitForXvncEvent(t, xvnc)
	if ev.Msg.Type != rfbMsgFramebufferUpdateReq {
		t.Fatalf("expected KeyEvent dropped and FBUReq allowed on initial-control downgrade, got type=%d", ev.Msg.Type)
	}
	if _, err := io.ReadFull(r, fbuResp); err != nil {
		t.Fatalf("expected initial-control RFB video to stay alive after release, err=%v", err)
	}

	// 3. Re-upgrade Alice to control and send 65 distinct key-downs -> 65th MUST fail closed with 1008!
	if _, err := srv.UpdateConnectionMode(ctx, UpdateConnectionModeRequest{
		ConnectionID: aliceCtrl.ConnectionID,
		TenantID:     "tenant-a",
		Subject:      "alice",
		AccessMode:   composable.AccessModeControl,
		AllowControl: true,
	}); err != nil {
		t.Fatalf("re-upgrade to control: %v", err)
	}
	var keyFlood bytes.Buffer
	for i := uint32(0); i <= rfbMaxTrackedKeys; i++ {
		keyFlood.Write(buildKeyEvent(1, 0x0100+i))
	}
	_ = wsAlice.Write(ctx, websocket.MessageBinary, keyFlood.Bytes())
	_, _, floodErr := wsAlice.Read(ctx)
	if websocket.CloseStatus(floodErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected 1008 on exceeding held-key limit, got %v (status=%v)", floodErr, websocket.CloseStatus(floodErr))
	}

	// 4. Upstream Xvnc EOF while client is idle MUST unblock handler & close WS promptly (Finding #3).
	idleConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "bob",
		WorkspaceID:         "ws-rfb-2",
		WorkspaceGeneration: 1,
		Capability:          composable.CapabilityDesktop,
		SlotID:              "slot-rfb-2",
		SlotGeneration:      1,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolRFB,
		AccessMode:          composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection idle: %v", err)
	}
	wsIdle, _, err := dialRFB(t, idleConn.GatewayURI, idleConn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dialRFB idle: %v", err)
	}
	defer func() { _ = wsIdle.CloseNow() }()
	clientPerformRFBHandshake(t, wsIdle, 1)

	// Force-close server side of Xvnc pipe while client sends nothing.
	xvnc.mu.Lock()
	lastSrv := xvnc.serverConns[len(xvnc.serverConns)-1]
	xvnc.mu.Unlock()
	_ = lastSrv.Close()

	eofCtx, eofCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer eofCancel()
	if _, _, err := wsIdle.Read(eofCtx); err == nil {
		t.Fatal("expected idle WS to close promptly when upstream Xvnc closes")
	}

	// 5. RevokeSlot(workspaceID, slotID, slotGen) tombstone blocks IssueConnection
	// even when zero records exist for that slot yet (Finding #8).
	srv.RevokeSlot("ws-fresh", "slot-fresh", 9)
	if _, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-fresh",
		WorkspaceGeneration: 1,
		Capability:          composable.CapabilityDesktop,
		SlotID:              "slot-fresh",
		SlotGeneration:      9,
		AdapterKind:         composable.AdapterDesktop,
		ProtocolProfile:     ProtocolRFB,
		AccessMode:          composable.AccessModeView,
	}); !errors.Is(err, ErrSlotUnavailable) {
		t.Fatalf("expected ErrSlotUnavailable after workspace-scoped RevokeSlot tombstone, got %v", err)
	}
}

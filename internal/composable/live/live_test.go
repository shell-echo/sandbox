package live

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/internal/composable"
)

type fakeVerifier struct {
	mu      sync.Mutex
	binding SlotBinding
	err     error
	touched atomic.Int64
}

func (v *fakeVerifier) VerifyLiveSlot(_ context.Context, tenantID, workspaceID string, wsGen uint64, capID composable.Capability, slotID string, slotGen uint64) (SlotBinding, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.err != nil {
		return SlotBinding{}, v.err
	}
	b := v.binding
	if b.TenantID != tenantID || b.WorkspaceID != workspaceID || b.WorkspaceGeneration != wsGen ||
		b.Capability != capID || b.SlotID != slotID || b.SlotGeneration != slotGen {
		return SlotBinding{}, ErrSlotUnavailable
	}
	return b, nil
}

func (v *fakeVerifier) TouchSlotActivity(_, _ string, _ composable.Capability) {
	v.touched.Add(1)
}

type fakePTYProcess struct {
	outR       *io.PipeReader
	outW       *io.PipeWriter
	mu         sync.Mutex
	written    []byte
	lastCols   uint
	lastRows   uint
	closed     atomic.Bool
	echoInputs bool
}

func newFakePTYProcess(banner string, echoInputs bool) *fakePTYProcess {
	r, w := io.Pipe()
	p := &fakePTYProcess{
		outR:       r,
		outW:       w,
		echoInputs: echoInputs,
	}
	if banner != "" {
		go func() {
			_, _ = w.Write([]byte(banner))
		}()
	}
	return p
}

func (p *fakePTYProcess) Read(b []byte) (int, error) {
	return p.outR.Read(b)
}

func (p *fakePTYProcess) Write(b []byte) (int, error) {
	if p.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	p.mu.Lock()
	p.written = append(p.written, b...)
	echo := p.echoInputs
	p.mu.Unlock()
	if echo {
		_, _ = p.outW.Write(append([]byte("ECHO:"), b...))
	}
	return len(b), nil
}

func (p *fakePTYProcess) Resize(_ context.Context, cols, rows uint) error {
	p.mu.Lock()
	p.lastCols = cols
	p.lastRows = rows
	p.mu.Unlock()
	return nil
}

func (p *fakePTYProcess) Close() error {
	if p.closed.CompareAndSwap(false, true) {
		_ = p.outW.Close()
		_ = p.outR.Close()
	}
	return nil
}

func (p *fakePTYProcess) Written() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.written)
}

func (p *fakePTYProcess) Size() (uint, uint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastCols, p.lastRows
}

type fakePTYOpener struct {
	mu      sync.Mutex
	opened  []*fakePTYProcess
	banner  string
	echo    bool
	openErr error
}

func (o *fakePTYOpener) OpenSlotPTY(_ context.Context, _, _ string, _ composable.SlotPTYOptions) (composable.SlotPTYProcess, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.openErr != nil {
		return nil, o.openErr
	}
	proc := newFakePTYProcess(o.banner, o.echo)
	o.opened = append(o.opened, proc)
	return proc, nil
}

func (o *fakePTYOpener) Last() *fakePTYProcess {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.opened) == 0 {
		return nil
	}
	return o.opened[len(o.opened)-1]
}

func (o *fakePTYOpener) Count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.opened)
}

func newTestLiveServer(t *testing.T, clock func() time.Time) (*Server, *fakeVerifier, *fakePTYOpener) {
	t.Helper()
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-1",
			WorkspaceGeneration: 7,
			Capability:          composable.CapabilityCoding,
			SlotID:              "slot-1",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      2,
			WorkingDir:          "/mnt/user-data/workspace",
			AdapterKind:         composable.AdapterExec,
			SupportsControl:     true,
		},
	}
	opener := &fakePTYOpener{banner: "sandbox$ ", echo: true}
	srv, err := NewServer(ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		AllowedOrigins:  []string{"http://localhost:3000"},
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 30 * time.Second,
		MaxConnsPerSlot: 4,
		MaxTotalConns:   8,
		Verifier:        verifier,
		PTYOpener:       opener,
		Clock:           clock,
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
	return srv, verifier, opener
}

func dialTerminal(t *testing.T, uri, ticket, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
	return websocket.Dial(ctx, uri, &websocket.DialOptions{
		Subprotocols: []string{ProtocolTerminal, TicketSubprotocolPrefix + ticket},
		HTTPHeader:   hdr,
	})
}

func TestLiveTerminal_SharedPTYViewIsolationResizeAndZeroResidentClose(t *testing.T) {
	srv, _, opener := newTestLiveServer(t, nil)

	// Issue a control connection (automatically acquires ControlLease fence=1).
	ctrlConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 7,
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterExec,
		ProtocolProfile:     ProtocolTerminal,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
	})
	if err != nil {
		t.Fatalf("IssueConnection(control): %v", err)
	}
	if ctrlConn.ControlLeaseID == "" || ctrlConn.ControlFence != 1 {
		t.Fatalf("expected auto-acquired control lease fence=1, got %+v", ctrlConn)
	}

	// Unauthorized Origin MUST be rejected with 403 BEFORE ticket consumption.
	_, badResp, badErr := dialTerminal(t, ctrlConn.GatewayURI, ctrlConn.ConnectionTicket, "https://evil.example")
	if badErr == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, resp=%v err=%v", badResp, badErr)
	}

	// Authorized Origin succeeds with product-terminal.v1 subprotocol.
	wsCtrl, _, err := dialTerminal(t, ctrlConn.GatewayURI, ctrlConn.ConnectionTicket, "http://localhost:3000")
	if err != nil {
		t.Fatalf("dial control ws: %v", err)
	}
	defer func() { _ = wsCtrl.CloseNow() }()

	// Ticket replay MUST fail (single-use atomic consumption).
	_, replayResp, replayErr := dialTerminal(t, ctrlConn.GatewayURI, ctrlConn.ConnectionTicket, "")
	if replayErr == nil || replayResp == nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on single-use ticket replay, resp=%v err=%v", replayResp, replayErr)
	}

	// Initial banner arrives as binary frame.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mt, data, err := wsCtrl.Read(ctx)
	if err != nil || mt != websocket.MessageBinary || string(data) != "sandbox$ " {
		t.Fatalf("initial read = (%v, %q, %v), want binary 'sandbox$ '", mt, string(data), err)
	}

	// Issue a second viewer connection to the SAME slot — must share the single PTY
	// and receive the ring-buffer replay snapshot immediately!
	viewConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "bob",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 7,
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterExec,
		ProtocolProfile:     ProtocolTerminal,
		AccessMode:          composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueConnection(view): %v", err)
	}
	wsView, _, err := dialTerminal(t, viewConn.GatewayURI, viewConn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dial view ws: %v", err)
	}
	defer func() { _ = wsView.CloseNow() }()

	if opener.Count() != 1 {
		t.Fatalf("expected shared single PTY across control+view, got %d opens", opener.Count())
	}
	mt, snap, err := wsView.Read(ctx)
	if err != nil || mt != websocket.MessageBinary || string(snap) != "sandbox$ " {
		t.Fatalf("viewer replay read = (%v, %q, %v)", mt, string(snap), err)
	}

	// Control writes binary input + resize; BOTH control & viewer receive echoed output.
	if err := wsCtrl.Write(ctx, websocket.MessageBinary, []byte("uname -a\n")); err != nil {
		t.Fatalf("write ctrl input: %v", err)
	}
	_, ctrlOut, err := wsCtrl.Read(ctx)
	if err != nil || string(ctrlOut) != "ECHO:uname -a\n" {
		t.Fatalf("ctrl echo = %q err=%v", string(ctrlOut), err)
	}
	_, viewOut, err := wsView.Read(ctx)
	if err != nil || string(viewOut) != "ECHO:uname -a\n" {
		t.Fatalf("view echo = %q err=%v", string(viewOut), err)
	}
	if err := wsCtrl.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":132,"rows":42}`)); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c, r := opener.Last().Size()
		if c == 132 && r == 42 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c, r := opener.Last().Size(); c != 132 || r != 42 {
		t.Fatalf("expected PTY resized to 132x42, got %dx%d", c, r)
	}

	// Viewer attempting to send input MUST fail closed with WS close 1008 and ZERO bytes written!
	if err := wsView.Write(ctx, websocket.MessageBinary, []byte("rm -rf /\n")); err != nil {
		t.Fatalf("viewer write: %v", err)
	}
	_, _, viewErr := wsView.Read(ctx)
	if websocket.CloseStatus(viewErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected WS 1008 policy violation on viewer input, got %v (status=%v)", viewErr, websocket.CloseStatus(viewErr))
	}
	if strings.Contains(opener.Last().Written(), "rm -rf") {
		t.Fatalf("viewer input leaked into PTY: %q", opener.Last().Written())
	}

	// Closing the last subscriber tears down the PTY immediately (0/0 zero-resident).
	_ = wsCtrl.Close(websocket.StatusNormalClosure, "done")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if opener.Last().closed.Load() && !srv.HasActiveSlot("slot-1", 2) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !opener.Last().closed.Load() {
		t.Fatal("expected PTY process to close immediately when last subscriber disconnected")
	}
}

func TestLiveControlLease_ExclusivityTakeoverExpiryAndSlotRevocation(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	srv, _, opener := newTestLiveServer(t, clock)

	// 1. Alice acquires control connection (fence=1).
	aliceConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:               "tenant-a",
		Subject:                "alice",
		WorkspaceID:            "ws-1",
		WorkspaceGeneration:    7,
		Capability:             composable.CapabilityCoding,
		SlotID:                 "slot-1",
		SlotGeneration:         2,
		AdapterKind:            composable.AdapterExec,
		ProtocolProfile:        ProtocolTerminal,
		AccessMode:             composable.AccessModeControl,
		AllowControl:           true,
		ControlLeaseTTLSeconds: 10,
	})
	if err != nil {
		t.Fatalf("alice IssueConnection: %v", err)
	}
	wsAlice, _, err := dialTerminal(t, aliceConn.GatewayURI, aliceConn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = wsAlice.CloseNow() }()
	readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, _ = wsAlice.Read(readCtx) // consume banner

	// 2. Bob attempting to acquire control without takeover gets ErrControlConflict.
	if _, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "bob",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 7,
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterExec,
		ProtocolProfile:     ProtocolTerminal,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
	}); !errors.Is(err, ErrControlConflict) {
		t.Fatalf("expected ErrControlConflict for bob without takeover, got %v", err)
	}

	// 3. Bob takes over (Takeover: true) -> fence increments to 2 AND Alice's live WS closes with 1008!
	bobConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:               "tenant-a",
		Subject:                "bob",
		WorkspaceID:            "ws-1",
		WorkspaceGeneration:    7,
		Capability:             composable.CapabilityCoding,
		SlotID:                 "slot-1",
		SlotGeneration:         2,
		AdapterKind:            composable.AdapterExec,
		ProtocolProfile:        ProtocolTerminal,
		AccessMode:             composable.AccessModeControl,
		AllowControl:           true,
		ControlLeaseTTLSeconds: 10,
		Takeover:               true,
	})
	if err != nil {
		t.Fatalf("bob takeover: %v", err)
	}
	if bobConn.ControlFence != 2 {
		t.Fatalf("expected monotonic control fence=2 on takeover, got %d", bobConn.ControlFence)
	}
	_, _, aliceErr := wsAlice.Read(readCtx)
	if websocket.CloseStatus(aliceErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected alice WS closed with 1008 on takeover, got %v (status=%v)", aliceErr, websocket.CloseStatus(aliceErr))
	}

	// 4. Bob connects, then his lease expires -> watchdog disconnects Bob with 1008!
	wsBob, _, err := dialTerminal(t, bobConn.GatewayURI, bobConn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = wsBob.CloseNow() }()
	_, _, _ = wsBob.Read(readCtx) // consume banner

	advance(15 * time.Second)
	_, _, bobErr := wsBob.Read(readCtx)
	if websocket.CloseStatus(bobErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected bob WS closed with 1008 on lease expiry, got %v (status=%v)", bobErr, websocket.CloseStatus(bobErr))
	}

	// 5. Slot revocation immediately kills active viewers and closes the PTY.
	viewConn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "carol",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 7,
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterExec,
		ProtocolProfile:     ProtocolTerminal,
		AccessMode:          composable.AccessModeView,
	})
	if err != nil {
		t.Fatalf("carol view IssueConnection: %v", err)
	}
	wsCarol, _, err := dialTerminal(t, viewConn.GatewayURI, viewConn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dial carol: %v", err)
	}
	defer func() { _ = wsCarol.CloseNow() }()
	_, _, _ = wsCarol.Read(readCtx) // consume banner

	srv.RevokeSlot("ws-1", "slot-1", 2)
	_, _, carolErr := wsCarol.Read(readCtx)
	if websocket.CloseStatus(carolErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected carol WS closed with 1008 on slot revocation, got %v (status=%v)", carolErr, websocket.CloseStatus(carolErr))
	}
	if !opener.Last().closed.Load() {
		t.Fatal("expected PTY closed immediately upon slot revocation")
	}
}

func TestLiveControlLease_WorkspaceGenerationBindingAndOriginHardening(t *testing.T) {
	srv, verifier, _ := newTestLiveServer(t, nil)

	lease, err := srv.AcquireControlLease(AcquireControlLeaseRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 7,
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
	})
	if err != nil {
		t.Fatalf("AcquireControlLease: %v", err)
	}

	// Reusing the lease under a different workspace_generation MUST fail with ErrControlStale.
	if _, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 8, // superseded workspace generation!
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterExec,
		ProtocolProfile:     ProtocolTerminal,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
		ControlLeaseID:      lease.LeaseID,
	}); !errors.Is(err, ErrControlStale) {
		t.Fatalf("expected ErrControlStale when reusing lease across workspace generation, got %v", err)
	}

	// Connect with valid generation=7, then verify RevokeSlot with wrong workspaceID does NOT revoke it.
	conn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID:            "tenant-a",
		Subject:             "alice",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 7,
		Capability:          composable.CapabilityCoding,
		SlotID:              "slot-1",
		SlotGeneration:      2,
		AdapterKind:         composable.AdapterExec,
		ProtocolProfile:     ProtocolTerminal,
		AccessMode:          composable.AccessModeControl,
		AllowControl:        true,
		ControlLeaseID:      lease.LeaseID,
	})
	if err != nil {
		t.Fatalf("IssueConnection: %v", err)
	}

	// Origin: null or empty Origin with Sec-Fetch-Site MUST be rejected with 403.
	_, nullResp, nullErr := dialTerminal(t, conn.GatewayURI, conn.ConnectionTicket, "null")
	if nullErr == nil || nullResp == nil || nullResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin: null, resp=%v err=%v", nullResp, nullErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, secFetchResp, secFetchErr := websocket.Dial(ctx, conn.GatewayURI, &websocket.DialOptions{
		Subprotocols: []string{ProtocolTerminal, TicketSubprotocolPrefix + conn.ConnectionTicket},
		HTTPHeader:   http.Header{"Sec-Fetch-Site": []string{"cross-site"}},
	})
	if secFetchErr == nil || secFetchResp == nil || secFetchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for empty Origin with Sec-Fetch-Site, resp=%v err=%v", secFetchResp, secFetchErr)
	}

	ws, _, err := dialTerminal(t, conn.GatewayURI, conn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dial valid ws: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	_, _, _ = ws.Read(ctx) // banner

	// RevokeSlot for a DIFFERENT workspaceID must leave ws-1 active.
	srv.RevokeSlot("ws-other", "slot-1", 2)
	if !srv.HasActiveSlot("slot-1", 2) {
		t.Fatal("RevokeSlot for unrelated workspaceID should not revoke ws-1")
	}

	// Mutate workspace generation in verifier (simulating workspace generation bump)
	// -> watchdog MUST sever the active connection with 1008 promptly!
	verifier.mu.Lock()
	verifier.binding.WorkspaceGeneration = 8
	verifier.mu.Unlock()

	_, _, genErr := ws.Read(ctx)
	if websocket.CloseStatus(genErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected WS 1008 when workspace generation changed, got %v (status=%v)", genErr, websocket.CloseStatus(genErr))
	}
}

type blockingWritePTY struct {
	outR         *io.PipeReader
	outW         *io.PipeWriter
	writeEntered chan struct{}
	closedCh     chan struct{}
	closeOnce    sync.Once
}

func newBlockingWritePTY() *blockingWritePTY {
	r, w := io.Pipe()
	return &blockingWritePTY{
		outR:         r,
		outW:         w,
		writeEntered: make(chan struct{}, 1),
		closedCh:     make(chan struct{}),
	}
}

func (p *blockingWritePTY) Read(b []byte) (int, error) { return p.outR.Read(b) }
func (p *blockingWritePTY) Write(b []byte) (int, error) {
	select {
	case p.writeEntered <- struct{}{}:
	default:
	}
	<-p.closedCh
	return 0, io.ErrClosedPipe
}
func (p *blockingWritePTY) Resize(_ context.Context, _, _ uint) error { return nil }
func (p *blockingWritePTY) Close() error {
	p.closeOnce.Do(func() {
		close(p.closedCh)
		_ = p.outW.Close()
		_ = p.outR.Close()
	})
	return nil
}

type singlePTYOpener struct {
	proc composable.SlotPTYProcess
}

func (o *singlePTYOpener) OpenSlotPTY(_ context.Context, _, _ string, _ composable.SlotPTYOptions) (composable.SlotPTYProcess, error) {
	return o.proc, nil
}

func TestLiveTerminal_RevokeSlotUnblocksWedgedPTYWrite(t *testing.T) {
	verifier := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-wedge",
			WorkspaceGeneration: 1,
			Capability:          composable.CapabilityCoding,
			SlotID:              "slot-wedge-1",
			ResourceKind:        composable.ResourceKindComposableSlot,
			SlotGeneration:      1,
			AdapterKind:         composable.AdapterExec,
			SupportsControl:     true,
		},
	}
	ptyProc := newBlockingWritePTY()
	srv, err := NewServer(ServerConfig{
		Host:      "127.0.0.1",
		Port:      0,
		Verifier:  verifier,
		PTYOpener: &singlePTYOpener{proc: ptyProc},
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

	conn, err := srv.IssueConnection(IssueConnectionRequest{
		TenantID: "tenant-a", Subject: "alice", WorkspaceID: "ws-wedge", WorkspaceGeneration: 1,
		Capability: composable.CapabilityCoding, SlotID: "slot-wedge-1", SlotGeneration: 1,
		AdapterKind: composable.AdapterExec, ProtocolProfile: ProtocolTerminal, AccessMode: composable.AccessModeControl, AllowControl: true,
	})
	if err != nil {
		t.Fatalf("IssueConnection: %v", err)
	}

	ws, _, err := dialTerminal(t, conn.GatewayURI, conn.ConnectionTicket, "")
	if err != nil {
		t.Fatalf("dialTerminal: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("stuck-input")); err != nil {
		t.Fatalf("ws.Write: %v", err)
	}
	// Wait until the server's ExecuteFencedControl is actively blocked inside Write holding gate.mu.
	select {
	case <-ptyProc.writeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PTY Write to enter")
	}

	// RevokeSlot must close the underlying PTY first so the wedged Write unblocks
	// immediately and RevokeSlot never deadlocks on gate.mu (X-01).
	revokeDone := make(chan struct{})
	go func() {
		srv.RevokeSlot("ws-wedge", "slot-wedge-1", 1)
		close(revokeDone)
	}()
	select {
	case <-revokeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("RevokeSlot deadlocked while PTY Write was blocked under gate.mu")
	}
}

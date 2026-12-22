package live

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/internal/composable"
)

const (
	maxRFBWSFrameBytes       = int64(512 << 10) // 512 KiB per incoming WS frame
	rfbHandshakeTimeout      = 10 * time.Second
	rfbAuthorityPollPeriod   = 250 * time.Millisecond
	rfbUpstreamWriteTimeout  = 2 * time.Second
	rfbFlushReleaseTimeout   = 250 * time.Millisecond
	rfbServerChunkBufferSize = 32 << 10
)

// extractRFBTicket extracts a single-use connection ticket for product-rfb.v1
// from either:
//   - Browser / noVNC mode: Sec-WebSocket-Protocol: product-rfb.v1, product-ticket.<ticket>
//   - Non-browser mode:     Sec-WebSocket-Protocol: product-rfb.v1 + Authorization: Ticket <ticket>
func extractRFBTicket(authorizations, protocols []string) (ticket string, protocolOK bool) {
	if len(protocols) != 1 {
		return "", false
	}
	parts := strings.Split(protocols[0], ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) == 1 && parts[0] == ProtocolRFB {
		if len(authorizations) != 1 || !strings.HasPrefix(authorizations[0], "Ticket ") {
			return "", true
		}
		tok := strings.TrimPrefix(authorizations[0], "Ticket ")
		if len(tok) < 32 || len(tok) > 512 || strings.ContainsAny(tok, " \t\r\n,") {
			return "", true
		}
		return tok, true
	}
	if len(parts) != 2 || parts[0] != ProtocolRFB || !strings.HasPrefix(parts[1], TicketSubprotocolPrefix) || len(authorizations) != 0 {
		return "", false
	}
	tok := strings.TrimPrefix(parts[1], TicketSubprotocolPrefix)
	if len(tok) < 32 || len(tok) > 512 || strings.ContainsAny(tok, " \t\r\n,") {
		return "", false
	}
	return tok, true
}

// wsBinaryStreamReader adapts WebSocket binary frames into a continuous
// io.Reader so fragmented or coalesced WebSocket frames never break RFB 3.8
// message boundary parsing. Text frames fail closed with errRFBProtocolViolation.
// Its context is switchable so the exact same reader (and buffered frame tail)
// is reused seamlessly from handshake into the normal streaming phase.
type wsBinaryStreamReader struct {
	ws    *websocket.Conn
	ctxMu sync.Mutex
	ctx   context.Context
	buf   []byte
}

func (r *wsBinaryStreamReader) SetContext(ctx context.Context) {
	r.ctxMu.Lock()
	r.ctx = ctx
	r.ctxMu.Unlock()
}

func (r *wsBinaryStreamReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		r.ctxMu.Lock()
		ctx := r.ctx
		r.ctxMu.Unlock()
		msgType, payload, err := r.ws.Read(ctx)
		if err != nil {
			return 0, err
		}
		if msgType != websocket.MessageBinary {
			return 0, fmt.Errorf("%w: RFB requires binary WebSocket frames", errRFBProtocolViolation)
		}
		if len(payload) == 0 {
			continue
		}
		r.buf = payload
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

type wsBinaryWriter struct {
	ws      *websocket.Conn
	ctx     context.Context
	timeout time.Duration
	mu      sync.Mutex
}

func (w *wsBinaryWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	wCtx, cancel := context.WithTimeout(w.ctx, w.timeout)
	defer cancel()
	if err := w.ws.Write(wCtx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

type rfbWriteDeadliner interface {
	SetWriteDeadline(time.Time) error
}

// serializedRFBUpstream serializes writes to the container-local Xvnc stream
// with bounded write deadlines so display updates, fenced inputs, and
// synchronous stuck-key releases never interleave partial RFB frames.
type serializedRFBUpstream struct {
	stream composable.SlotRFBStream
	mu     sync.Mutex
}

func (u *serializedRFBUpstream) WriteBounded(p []byte, timeout time.Duration) error {
	if len(p) == 0 {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if dl, ok := u.stream.(rfbWriteDeadliner); ok && timeout > 0 {
		_ = dl.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = dl.SetWriteDeadline(time.Time{}) }()
	}
	for len(p) > 0 {
		n, err := u.stream.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (u *serializedRFBUpstream) Write(p []byte) (int, error) {
	if err := u.WriteBounded(p, rfbUpstreamWriteTimeout); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Server) handleRFBWS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !s.isOriginAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	if !s.SupportsRFB() {
		http.Error(w, "rfb live streaming is not enabled on this host", http.StatusNotImplemented)
		return
	}

	ticket, protocolOK := extractRFBTicket(r.Header.Values("Authorization"), r.Header.Values("Sec-WebSocket-Protocol"))
	r.Header.Del("Authorization")
	r.Header.Set("Sec-WebSocket-Protocol", ProtocolRFB)
	if !protocolOK || ticket == "" {
		w.Header().Set("WWW-Authenticate", "Ticket")
		status := http.StatusUnauthorized
		if !protocolOK {
			status = http.StatusBadRequest
		}
		http.Error(w, http.StatusText(status), status)
		return
	}

	consumed, err := s.authority.ConsumeTicket(r.Context(), ticket, ProtocolRFB)
	ticket = ""
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Ticket")
		status := http.StatusUnauthorized
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrControlStale) || errors.Is(err, ErrSlotUnavailable) {
			status = http.StatusForbidden
		}
		http.Error(w, http.StatusText(status), status)
		return
	}

	hjWriter := &hijackCapturingResponseWriter{ResponseWriter: w}
	wsConn, err := websocket.Accept(hjWriter, r, &websocket.AcceptOptions{
		Subprotocols:       []string{ProtocolRFB},
		InsecureSkipVerify: true, // Strict origin check already enforced by isOriginAllowed above.
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	if wsConn.Subprotocol() != ProtocolRFB {
		closeWSWithPolicyViolation(wsConn, hjWriter.conn, "required subprotocol")
		return
	}
	wsConn.SetReadLimit(maxRFBWSFrameBytes)

	connCtx, connCancel := context.WithCancel(r.Context())
	defer connCancel()

	var (
		revokedReason atomic.Value
		closeOnce     sync.Once
		upstreamRef   atomic.Pointer[serializedRFBUpstream]
	)
	stopReqWatch := context.AfterFunc(r.Context(), func() {
		closeOnce.Do(func() {
			_ = wsConn.CloseNow()
			if hjWriter.conn != nil {
				_ = hjWriter.conn.Close()
			}
		})
	})
	defer stopReqWatch()

	forceRevoke := func(reason string) {
		if reason == "" {
			reason = "authority revoked"
		}
		revokedReason.Store(reason)
		closeOnce.Do(func() {
			closeWSWithPolicyViolation(wsConn, hjWriter.conn, reason)
		})
		connCancel()
	}

	tracker := newRFBInputTracker()
	flushHeldInputs := func(_ string) {
		payload := tracker.DrainReleasePayload()
		if len(payload) == 0 {
			return
		}
		up := upstreamRef.Load()
		if up == nil {
			return
		}
		if err := up.WriteBounded(payload, rfbFlushReleaseTimeout); err != nil {
			// Fail closed asynchronously outside the slot input gate so slow
			// Docker exec teardown / tag sweep never stalls peer controllers.
			connCancel()
			go func(stream composable.SlotRFBStream) {
				_ = stream.Close()
			}(up.stream)
		}
	}

	unregister, err := s.authority.RegisterActiveConnWithHooks(consumed, ActiveConnHooks{
		Revoke:                  forceRevoke,
		OnControlLost:           flushHeldInputs,
		SupportsSeamlessControl: true,
	})
	if err != nil {
		forceRevoke(err.Error())
		return
	}
	defer unregister()

	rfbStream, err := s.rfbOpener.OpenSlotRFB(connCtx, consumed.Binding.SlotID, consumed.Binding.ResourceKind, composable.SlotRFBOptions{
		Display: consumed.Binding.Display,
		Port:    consumed.Binding.RFBPort,
		Socket:  consumed.Binding.RFBSocket,
	})
	if err != nil {
		closeOnce.Do(func() {
			closeWSBounded(wsConn, hjWriter.conn, websocket.StatusInternalError, "failed to attach slot rfb display")
		})
		return
	}
	upstream := &serializedRFBUpstream{stream: rfbStream}
	upstreamRef.Store(upstream)
	defer func() {
		_ = rfbStream.Close()
	}()

	// Re-check authority after opening container socat bridge in case slot was
	// revoked mid-attach.
	if !s.authority.IsConnectionActive(consumed.ConnectionID) {
		forceRevoke("connection revoked")
		return
	}

	scope := scopeFromBinding(consumed.Binding)
	defer s.authority.FlushConnectionControlOnDisconnect(consumed.ConnectionID, scope)

	// Handshake phase with strict bounded timeout. Reuse the exact same
	// wsBinaryStreamReader and bufio.Reader across handshake and normal phase so
	// trailing bytes in a large coalesced handshake WS frame are never dropped.
	hsCtx, hsCancel := context.WithTimeout(connCtx, rfbHandshakeTimeout)
	wsReader := &wsBinaryStreamReader{ws: wsConn, ctx: hsCtx}
	clientBufReader := bufio.NewReaderSize(wsReader, 16<<10)
	serverReader := bufio.NewReaderSize(rfbStream, rfbServerChunkBufferSize)
	clientWriter := &wsBinaryWriter{ws: wsConn, ctx: connCtx, timeout: 5 * time.Second}

	stopHSWatch := context.AfterFunc(hsCtx, func() {
		_ = rfbStream.Close()
	})
	_, hsErr := performRFB38Handshake(clientBufReader, clientWriter, serverReader, upstream)
	stopHSWatch()
	hsCancel()
	if hsErr != nil {
		if errors.Is(hsErr, errRFBProtocolViolation) {
			forceRevoke("rfb handshake protocol violation")
		} else {
			closeOnce.Do(func() {
				closeWSBounded(wsConn, hjWriter.conn, websocket.StatusInternalError, "rfb handshake failed")
			})
		}
		return
	}
	// Transition the continuous WebSocket reader from handshake timeout to live connCtx.
	wsReader.SetContext(connCtx)

	s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)

	// Periodic authority, slot-generation, and ControlLease expiry watchdog:
	// - Explicit connection revocation or slot generation change -> hard 1008 close.
	// - ControlLease expiry -> seamless downgrade to view-only + held input flush (zero black screen).
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		ticker := time.NewTicker(rfbAuthorityPollPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				if !s.authority.IsConnectionActive(consumed.ConnectionID) {
					forceRevoke("connection revoked")
					return
				}
				if _, vErr := s.authority.verifier.VerifyLiveSlot(
					connCtx,
					scope.TenantID,
					scope.WorkspaceID,
					scope.WorkspaceGeneration,
					scope.Capability,
					scope.SlotID,
					scope.SlotGeneration,
				); vErr != nil {
					forceRevoke("slot unavailable or generation changed")
					return
				}
				s.authority.CheckAndDowngradeExpiredControl(consumed.ConnectionID, scope)
			}
		}
	}()
	defer func() {
		connCancel()
		<-watchdogDone
	}()

	// Upstream -> Client pump: streams crisp TigerVNC framebuffer updates as
	// pure binary WebSocket frames (works continuously across view <-> control).
	// On upstream EOF/error, close the WebSocket and cancel connCtx so an idle
	// client read loop exits promptly without leaking goroutines or ExecAttach.
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		buf := make([]byte, rfbServerChunkBufferSize)
		for {
			n, rErr := serverReader.Read(buf)
			if n > 0 {
				if _, wErr := clientWriter.Write(buf[:n]); wErr != nil {
					closeOnce.Do(func() {
						closeWSBounded(wsConn, hjWriter.conn, websocket.StatusGoingAway, "client write failed")
					})
					connCancel()
					return
				}
			}
			if rErr != nil {
				closeOnce.Do(func() {
					closeWSBounded(wsConn, hjWriter.conn, websocket.StatusNormalClosure, "upstream rfb stream closed")
				})
				connCancel()
				return
			}
		}
	}()

	// Cancel upstream reader when connCtx is cancelled so both goroutines exit promptly.
	stopUpstreamOnCancel := context.AfterFunc(connCtx, func() {
		_ = rfbStream.Close()
	})
	defer stopUpstreamOnCancel()

	// Client -> Upstream pump: parses every RFB 3.8 client message to its exact
	// boundary, forwards display messages unconditionally, drops disallowed
	// mutations, and enforces synchronous ControlLease + ControlFence gating on
	// KeyEvent / PointerEvent / ClientCutText / QEMU Extended Key Event.
	for {
		msg, rErr := readRFBClientMessage(clientBufReader)
		if rErr != nil {
			if errors.Is(rErr, errRFBProtocolViolation) {
				forceRevoke("rfb protocol violation")
			}
			break
		}

		switch msg.Class {
		case rfbClassDisplay:
			if wErr := upstream.WriteBounded(msg.Raw, rfbUpstreamWriteTimeout); wErr != nil {
				connCancel()
				goto done
			}
			s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)

		case rfbClassDrop:
			// Parsed cleanly to exact boundary; discard without disturbing stream.
			continue

		case rfbClassInput:
			fErr := s.authority.ExecuteFencedConnectionControl(consumed.ConnectionID, scope, func() error {
				if cErr := tracker.CheckCanRecord(msg); cErr != nil {
					return cErr
				}
				if wErr := upstream.WriteBounded(msg.Raw, rfbUpstreamWriteTimeout); wErr != nil {
					return wErr
				}
				tracker.RecordSent(msg)
				return nil
			})
			switch {
			case fErr == nil:
				s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)
			case errors.Is(fErr, ErrViewOnly), errors.Is(fErr, ErrControlStale):
				// Server-enforced read-only fencing: drop input silently while
				// keeping the live RFB framebuffer stream connected (0ms handoff).
				continue
			case errors.Is(fErr, errRFBProtocolViolation):
				forceRevoke("rfb held key limit exceeded")
				goto done
			case errors.Is(fErr, ErrTicketRevoked):
				forceRevoke("connection revoked")
				goto done
			default:
				connCancel()
				goto done
			}
		}
	}

done:
	s.authority.FlushConnectionControlOnDisconnect(consumed.ConnectionID, scope)
	connCancel()
	_ = rfbStream.Close()
	<-pumpDone
	closeOnce.Do(func() {
		if reason, ok := revokedReason.Load().(string); ok && reason != "" {
			closeWSWithPolicyViolation(wsConn, hjWriter.conn, reason)
		} else {
			closeWSBounded(wsConn, hjWriter.conn, websocket.StatusNormalClosure, "closed")
		}
	})
}

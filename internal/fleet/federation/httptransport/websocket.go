package httptransport

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
)

const (
	maxTerminalWSMessageBytes = 256 << 10 // 256 KiB
	maxRFBWSMessageBytes      = 4 << 20   // 4 MiB
	wsDialTimeout             = 4 * time.Second
	wsCloseHandshakeTimeout   = 500 * time.Millisecond
)

type wsConnSlotKey struct{}

// wsConnSlot captures the underlying net.Conn dialed by wsTransport so a
// stalled WebSocket close handshake can be aborted at the OS socket layer
// within wsCloseHandshakeTimeout (R3-03 / H13).
type wsConnSlot struct {
	mu   sync.Mutex
	conn net.Conn
}

func (s *wsConnSlot) set(c net.Conn) {
	s.mu.Lock()
	s.conn = c
	s.mu.Unlock()
}

func (s *wsConnSlot) abort() {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c == nil {
		return
	}
	// H13 / R3-03: Unwrap *tls.Conn via NetConn() so we terminate the raw
	// underlying TCP socket directly without blocking inside tls.Conn.Close()'s
	// internal 5-second close_notify write deadline!
	if tc, ok := c.(interface{ NetConn() net.Conn }); ok {
		if raw := tc.NetConn(); raw != nil {
			_ = raw.SetDeadline(time.Now())
			_ = raw.Close()
			return
		}
	}
	_ = c.SetDeadline(time.Now())
	_ = c.Close()
}

// hijackCaptureResponseWriter transparently intercepts http.Hijacker during
// websocket.Accept so we retain a handle to the underlying net.Conn for hard
// close deadline enforcement without altering HTTP/WS behavior (R3-03 / H13).
type hijackCaptureResponseWriter struct {
	http.ResponseWriter
	slot *wsConnSlot
}

func (h *hijackCaptureResponseWriter) Unwrap() http.ResponseWriter {
	return h.ResponseWriter
}

func (h *hijackCaptureResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := h.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijack")
	}
	conn, rw, err := hj.Hijack()
	if err == nil && h.slot != nil {
		h.slot.set(conn)
	}
	return conn, rw, err
}

// BridgeLiveWebSocket dials the remote peer's authenticated WSS live endpoint
// first (so peer failures return clean HTTP errors), then accepts the browser
// WebSocket and bridges frames bidirectionally with periodic session liveness
// verification and zero redirects (ADR 0065 C6 / H4).
func (c *HTTPPeerClient) BridgeLiveWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	delegation string,
	peerSessionID string,
	peerConnectToken string,
	protocol string,
	livenessCheck func(ctx context.Context) bool,
) error {
	if !c.enableLive {
		return fleet.ErrCapabilityDisabled
	}
	if !isSafePathSegment(peerSessionID) || peerConnectToken == "" {
		return fleet.ErrTicketInvalid
	}
	if protocol != "product-terminal.v1" && protocol != "product-rfb.v1" {
		return fleet.ErrUnsupportedSlot
	}
	if livenessCheck != nil && !livenessCheck(r.Context()) {
		return fleet.ErrForbiddenAction
	}

	wsURL := c.buildWSURL("/federation/v1/live-sessions/" + url.PathEscape(peerSessionID) + "/ws")
	hdr := make(http.Header)
	if c.bearerToken != "" {
		hdr.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if delegation != "" {
		hdr.Set(HeaderDelegation, delegation)
	}

	peerRaw := &wsConnSlot{}
	dialCtx, dialCancel := context.WithTimeout(context.WithValue(r.Context(), wsConnSlotKey{}, peerRaw), wsDialTimeout)
	peerConn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient:   c.wsHTTPClient,
		HTTPHeader:   hdr,
		Subprotocols: []string{protocol, peerTicketSubprotoPrefix + peerConnectToken},
	})
	dialCancel()
	if err != nil {
		if resp != nil {
			defer resp.Body.Close()
			return mapHTTPStatusErr(resp)
		}
		return mapTransportErr(err)
	}
	if peerConn.Subprotocol() != protocol {
		closeWSBounded(peerConn, peerRaw, websocket.StatusProtocolError, "protocol mismatch", wsCloseHandshakeTimeout)
		return federation.ErrPeerProtocol
	}

	browserRaw := &wsConnSlot{}
	captureW := &hijackCaptureResponseWriter{ResponseWriter: w, slot: browserRaw}
	browserConn, err := websocket.Accept(captureW, r, &websocket.AcceptOptions{
		Subprotocols: []string{protocol},
	})
	if err != nil {
		closeWSBounded(peerConn, peerRaw, websocket.StatusInternalError, "browser accept failed", wsCloseHandshakeTimeout)
		return nil // response already written by websocket.Accept
	}

	readLimit := int64(maxTerminalWSMessageBytes)
	if protocol == "product-rfb.v1" {
		readLimit = maxRFBWSMessageBytes
	}
	peerConn.SetReadLimit(readLimit)
	browserConn.SetReadLimit(readLimit)

	bridgeCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// R3-03 / H13: Never call coder/websocket.Conn.CloseNow() synchronously in
	// defer after Close() has started (CloseNow waits on coder/websocket's
	// internal 15s waitGoroutines). Aborting the captured OS net.Conn directly
	// tears down both TCP/TLS streams instantaneously without stalling.
	defer func() {
		peerRaw.abort()
		browserRaw.abort()
	}()

	errCh := make(chan error, 3)

	// Browser -> Peer
	go func() {
		errCh <- pumpWS(bridgeCtx, browserConn, peerConn)
	}()
	// Peer -> Browser
	go func() {
		errCh <- pumpWS(bridgeCtx, peerConn, browserConn)
	}()
	// Periodic session + peer liveness enforcement (ADR 0065 C6 / H13).
	if livenessCheck != nil {
		go func() {
			ticker := time.NewTicker(c.livenessInterval)
			defer ticker.Stop()
			for {
				select {
				case <-bridgeCtx.Done():
					return
				case <-ticker.C:
					checkCtx, checkCancel := context.WithTimeout(bridgeCtx, 2*time.Second)
					alive := livenessCheck(checkCtx)
					checkCancel()
					if !alive {
						// Deliver StatusPolicyViolation deterministically via the main
						// shutdown path BEFORE canceling bridgeCtx (canceling first
						// aborts Read with abnormal EOF before the close frame flushes).
						select {
						case errCh <- fleet.ErrForbiddenAction:
						default:
						}
						return
					}
				}
			}
		}()
	}

	closeCode := websocket.StatusNormalClosure
	closeReason := "closed"
	select {
	case <-bridgeCtx.Done():
		closeCode = websocket.StatusGoingAway
		closeReason = "session terminated"
	case err := <-errCh:
		if errors.Is(err, fleet.ErrForbiddenAction) {
			closeCode = websocket.StatusPolicyViolation
			closeReason = "session revoked"
		}
	}
	// R3-03 / H13: Enforce a single shared absolute 500ms deadline across both
	// close handshakes. On timeout, abort the underlying OS sockets immediately
	// and return right at the deadline without any extra secondary wait.
	closeBothWSWithSharedDeadline(browserConn, browserRaw, peerConn, peerRaw, closeCode, closeReason, wsCloseHandshakeTimeout)
	cancel()
	return nil
}

func closeBothWSWithSharedDeadline(
	browserConn *websocket.Conn, browserRaw *wsConnSlot,
	peerConn *websocket.Conn, peerRaw *wsConnSlot,
	code websocket.StatusCode, reason string, timeout time.Duration,
) {
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, conn := range []*websocket.Conn{browserConn, peerConn} {
			if conn == nil {
				continue
			}
			wg.Add(1)
			go func(c *websocket.Conn) {
				defer wg.Done()
				_ = c.Close(code, reason)
			}(conn)
		}
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		// H13 / R3-03: Abort both underlying OS sockets concurrently so neither
		// side can delay the other past the shared 500ms hard deadline.
		var abortWG sync.WaitGroup
		if browserRaw != nil {
			abortWG.Add(1)
			go func() {
				defer abortWG.Done()
				browserRaw.abort()
			}()
		}
		if peerRaw != nil {
			abortWG.Add(1)
			go func() {
				defer abortWG.Done()
				peerRaw.abort()
			}()
		}
		abortWG.Wait()
	}
}

func closeWSBounded(conn *websocket.Conn, raw *wsConnSlot, code websocket.StatusCode, reason string, timeout time.Duration) {
	closeBothWSWithSharedDeadline(conn, raw, nil, nil, code, reason, timeout)
}

func (c *HTTPPeerClient) buildWSURL(relPath string) string {
	u := *c.baseURL
	u.Scheme = "wss"
	u.Path = joinCleanURLPath(c.baseURL.Path, relPath)
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func pumpWS(ctx context.Context, src, dst *websocket.Conn) error {
	for {
		msgType, data, err := src.Read(ctx)
		if err != nil {
			return err
		}
		if err := dst.Write(ctx, msgType, data); err != nil {
			return err
		}
	}
}

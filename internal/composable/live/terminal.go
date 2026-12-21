package live

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/internal/composable"
)

const (
	maxTerminalFrameBytes       = int64(64 << 10) // 64 KiB
	terminalRingBufferBytes     = 64 << 10        // 64 KiB late-joiner context
	terminalSubscriberQueueSize = 64
	terminalAuthorityPollPeriod = 250 * time.Millisecond
	revokedCloseGraceTimeout    = 250 * time.Millisecond
	minTerminalCols             = uint(20)
	maxTerminalCols             = uint(500)
	minTerminalRows             = uint(5)
	maxTerminalRows             = uint(200)
)

type terminalResizeMessage struct {
	Type string `json:"type"`
	Cols uint   `json:"cols"`
	Rows uint   `json:"rows"`
}

type terminalSubscriber struct {
	id     string
	ch     chan []byte
	closed atomic.Bool
}

type slotTerminalSession struct {
	key    slotKey
	proc   composable.SlotPTYProcess
	onExit func(key slotKey, sess *slotTerminalSession)

	mu        sync.Mutex
	subs      map[string]*terminalSubscriber
	ring      []byte
	closed    bool
	closeOnce sync.Once
	readDone  chan struct{}
}

func newSlotTerminalSession(key slotKey, proc composable.SlotPTYProcess, onExit func(slotKey, *slotTerminalSession)) *slotTerminalSession {
	s := &slotTerminalSession{
		key:      key,
		proc:     proc,
		onExit:   onExit,
		subs:     make(map[string]*terminalSubscriber),
		readDone: make(chan struct{}),
	}
	go s.readLoop()
	return s
}

func (s *slotTerminalSession) readLoop() {
	defer close(s.readDone)
	defer s.closeSession()

	buf := make([]byte, 16<<10)
	for {
		n, err := s.proc.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			s.broadcast(chunk)
		}
		if err != nil {
			return
		}
	}
}

func (s *slotTerminalSession) broadcast(chunk []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.appendRingLocked(chunk)
	var slow []*terminalSubscriber
	for id, sub := range s.subs {
		if sub.closed.Load() {
			continue
		}
		select {
		case sub.ch <- chunk:
		default:
			// Slow consumer: drop subscriber so it can never stall the PTY or
			// other viewers watching the same slot.
			sub.closed.Store(true)
			delete(s.subs, id)
			slow = append(slow, sub)
		}
	}
	s.mu.Unlock()

	for _, sub := range slow {
		close(sub.ch)
	}
}

func (s *slotTerminalSession) appendRingLocked(chunk []byte) {
	if len(chunk) >= terminalRingBufferBytes {
		s.ring = append(s.ring[:0], chunk[len(chunk)-terminalRingBufferBytes:]...)
		return
	}
	if len(s.ring)+len(chunk) > terminalRingBufferBytes {
		excess := len(s.ring) + len(chunk) - terminalRingBufferBytes
		s.ring = append(s.ring[:0], s.ring[excess:]...)
	}
	s.ring = append(s.ring, chunk...)
}

func (s *slotTerminalSession) subscribe(id string) (*terminalSubscriber, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, false
	}
	sub := &terminalSubscriber{
		id: id,
		ch: make(chan []byte, terminalSubscriberQueueSize),
	}
	s.subs[id] = sub
	var snapshot []byte
	if len(s.ring) > 0 {
		snapshot = append([]byte(nil), s.ring...)
	}
	return sub, snapshot, true
}

func (s *slotTerminalSession) unsubscribe(id string) (remaining int) {
	s.mu.Lock()
	if sub, ok := s.subs[id]; ok {
		delete(s.subs, id)
		if sub.closed.CompareAndSwap(false, true) {
			close(sub.ch)
		}
	}
	remaining = len(s.subs)
	s.mu.Unlock()
	return remaining
}

func (s *slotTerminalSession) writeInput(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	_, err := s.proc.Write(data)
	return err
}

func (s *slotTerminalSession) resize(ctx context.Context, cols, rows uint) error {
	return s.proc.Resize(ctx, cols, rows)
}

func (s *slotTerminalSession) closeSession() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		subs := make([]*terminalSubscriber, 0, len(s.subs))
		for id, sub := range s.subs {
			delete(s.subs, id)
			if sub.closed.CompareAndSwap(false, true) {
				subs = append(subs, sub)
			}
		}
		s.mu.Unlock()

		for _, sub := range subs {
			close(sub.ch)
		}
		_ = s.proc.Close()
		if s.onExit != nil {
			s.onExit(s.key, s)
		}
	})
}

type terminalHub struct {
	opener composable.SlotPTYOpener

	mu       sync.Mutex
	sessions map[slotKey]*slotTerminalSession
}

func newTerminalHub(opener composable.SlotPTYOpener) *terminalHub {
	return &terminalHub{
		opener:   opener,
		sessions: make(map[slotKey]*slotTerminalSession),
	}
}

func (h *terminalHub) acquire(ctx context.Context, binding SlotBinding, subID string) (*slotTerminalSession, *terminalSubscriber, []byte, error) {
	if h == nil || h.opener == nil {
		return nil, nil, nil, ErrUnsupportedProtocol
	}
	key := slotKey{slotID: binding.SlotID, slotGen: binding.SlotGeneration}

	for attempt := 0; attempt < 2; attempt++ {
		h.mu.Lock()
		existing := h.sessions[key]
		h.mu.Unlock()

		if existing != nil {
			if sub, snap, ok := existing.subscribe(subID); ok {
				return existing, sub, snap, nil
			}
		}

		// Open a new container PTY outside the hub lock so Docker API calls
		// never stall other slots.
		proc, err := h.opener.OpenSlotPTY(ctx, binding.SlotID, binding.ResourceKind, composable.SlotPTYOptions{
			Cwd:  binding.WorkingDir,
			Cols: 80,
			Rows: 24,
		})
		if err != nil {
			return nil, nil, nil, err
		}

		h.mu.Lock()
		if cur := h.sessions[key]; cur != nil {
			h.mu.Unlock()
			_ = proc.Close()
			if sub, snap, ok := cur.subscribe(subID); ok {
				return cur, sub, snap, nil
			}
			continue
		}
		sess := newSlotTerminalSession(key, proc, func(k slotKey, target *slotTerminalSession) {
			h.mu.Lock()
			if h.sessions[k] == target {
				delete(h.sessions, k)
			}
			h.mu.Unlock()
		})
		sub, snap, ok := sess.subscribe(subID)
		if !ok {
			h.mu.Unlock()
			sess.closeSession()
			continue
		}
		h.sessions[key] = sess
		h.mu.Unlock()
		return sess, sub, snap, nil
	}
	return nil, nil, nil, ErrSlotUnavailable
}

func (h *terminalHub) release(sess *slotTerminalSession, subID string) {
	if sess == nil {
		return
	}
	if sess.unsubscribe(subID) == 0 {
		// Preserve 0/0 zero-resident guarantee: tear down the PTY immediately
		// once no viewer/controller remains attached to this slot.
		h.mu.Lock()
		if h.sessions[sess.key] == sess {
			delete(h.sessions, sess.key)
		}
		h.mu.Unlock()
		sess.closeSession()
	}
}

func (h *terminalHub) revokeSlot(slotID string, slotGen uint64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	var targets []*slotTerminalSession
	for k, sess := range h.sessions {
		if k.slotID == slotID && (slotGen == 0 || k.slotGen == slotGen) {
			delete(h.sessions, k)
			targets = append(targets, sess)
		}
	}
	h.mu.Unlock()
	for _, sess := range targets {
		sess.closeSession()
	}
}

func (h *terminalHub) closeAll() {
	if h == nil {
		return
	}
	h.mu.Lock()
	targets := make([]*slotTerminalSession, 0, len(h.sessions))
	for k, sess := range h.sessions {
		delete(h.sessions, k)
		targets = append(targets, sess)
	}
	h.mu.Unlock()
	for _, sess := range targets {
		sess.closeSession()
	}
}

// --- WebSocket handler implementing product-terminal.v1 ---

type hijackCapturingResponseWriter struct {
	http.ResponseWriter
	conn net.Conn
}

func (w *hijackCapturingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *hijackCapturingResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *hijackCapturingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	conn, brw, err := hijacker.Hijack()
	if err == nil {
		w.conn = conn
	}
	return conn, brw, err
}

func extractTerminalTicket(authorizations, protocols []string) (ticket string, protocolOK bool) {
	if len(protocols) != 1 {
		return "", false
	}
	parts := strings.Split(protocols[0], ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) == 1 && parts[0] == ProtocolTerminal {
		if len(authorizations) != 1 || !strings.HasPrefix(authorizations[0], "Ticket ") {
			return "", true
		}
		tok := strings.TrimPrefix(authorizations[0], "Ticket ")
		if len(tok) < 32 || len(tok) > 512 || strings.ContainsAny(tok, " \t\r\n,") {
			return "", true
		}
		return tok, true
	}
	if len(parts) != 2 || parts[0] != ProtocolTerminal || !strings.HasPrefix(parts[1], TicketSubprotocolPrefix) || len(authorizations) != 0 {
		return "", false
	}
	tok := strings.TrimPrefix(parts[1], TicketSubprotocolPrefix)
	if len(tok) < 32 || len(tok) > 512 || strings.ContainsAny(tok, " \t\r\n,") {
		return "", false
	}
	return tok, true
}

func closeWSBounded(ws *websocket.Conn, rawConn net.Conn, code websocket.StatusCode, reason string) {
	if ws == nil {
		return
	}
	if len(reason) > 120 {
		reason = reason[:120]
	}
	var cutoff *time.Timer
	if rawConn != nil {
		_ = rawConn.SetDeadline(time.Now().Add(revokedCloseGraceTimeout))
		cutoff = time.AfterFunc(revokedCloseGraceTimeout, func() {
			_ = rawConn.Close()
		})
	}
	_ = ws.Close(code, reason)
	if cutoff != nil {
		cutoff.Stop()
	}
	if rawConn != nil {
		_ = rawConn.Close()
	}
}

func closeWSWithPolicyViolation(ws *websocket.Conn, rawConn net.Conn, reason string) {
	closeWSBounded(ws, rawConn, websocket.StatusPolicyViolation, reason)
}

func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !s.isOriginAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	if s.termHub == nil || s.termHub.opener == nil {
		http.Error(w, "terminal live streaming is not supported", http.StatusNotImplemented)
		return
	}

	ticket, protocolOK := extractTerminalTicket(r.Header.Values("Authorization"), r.Header.Values("Sec-WebSocket-Protocol"))
	r.Header.Del("Authorization")
	r.Header.Set("Sec-WebSocket-Protocol", ProtocolTerminal)
	if !protocolOK || ticket == "" {
		w.Header().Set("WWW-Authenticate", "Ticket")
		status := http.StatusUnauthorized
		if !protocolOK {
			status = http.StatusBadRequest
		}
		http.Error(w, http.StatusText(status), status)
		return
	}

	consumed, err := s.authority.ConsumeTicket(r.Context(), ticket, ProtocolTerminal)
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
		Subprotocols:       []string{ProtocolTerminal},
		InsecureSkipVerify: true, // Strict origin check already enforced by isOriginAllowed above.
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	if wsConn.Subprotocol() != ProtocolTerminal {
		closeWSWithPolicyViolation(wsConn, hjWriter.conn, "required subprotocol")
		return
	}
	wsConn.SetReadLimit(maxTerminalFrameBytes)

	connCtx, connCancel := context.WithCancel(r.Context())
	defer connCancel()

	var (
		revokedReason atomic.Value
		closeOnce     sync.Once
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
		// Send the 1008 Close frame BEFORE cancelling connCtx so coder/websocket
		// does not hard-abort the TCP socket on context cancellation before
		// transmitting the policy-violation close frame.
		closeOnce.Do(func() {
			closeWSWithPolicyViolation(wsConn, hjWriter.conn, reason)
		})
		connCancel()
	}

	unregister, err := s.authority.RegisterActiveConn(consumed, forceRevoke)
	if err != nil {
		forceRevoke(err.Error())
		return
	}
	defer unregister()

	sess, sub, replaySnap, err := s.termHub.acquire(connCtx, consumed.Binding, consumed.ConnectionID)
	if err != nil {
		closeOnce.Do(func() {
			_ = wsConn.Close(websocket.StatusInternalError, "failed to attach slot terminal")
		})
		return
	}
	defer s.termHub.release(sess, consumed.ConnectionID)

	// Re-check authority after PTY open in case slot was revoked mid-attach.
	if !s.authority.IsConnectionActive(consumed.ConnectionID) {
		forceRevoke("connection revoked")
		return
	}

	s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)

	scope := ControlScope{
		TenantID:            consumed.Binding.TenantID,
		WorkspaceID:         consumed.Binding.WorkspaceID,
		WorkspaceGeneration: consumed.Binding.WorkspaceGeneration,
		Capability:          consumed.Binding.Capability,
		SlotID:              consumed.Binding.SlotID,
		SlotGeneration:      consumed.Binding.SlotGeneration,
	}

	// Periodic authority, slot-generation, and control-lease watchdog so idle
	// connections are severed promptly upon lease expiry or workspace/slot
	// generation change even when no frames arrive.
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		ticker := time.NewTicker(terminalAuthorityPollPeriod)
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
				if consumed.AccessMode == composable.AccessModeControl &&
					!s.authority.VerifyControlActive(scope, consumed.ControlLeaseID, consumed.ControlFence) {
					forceRevoke("control lease expired or superseded")
					return
				}
			}
		}
	}()
	defer func() {
		connCancel()
		<-watchdogDone
	}()

	// Writer pump: forwards buffered late-joiner snapshot + live PTY stdout chunks
	// as binary WebSocket frames (exact product-terminal.v1 wire format).
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		if len(replaySnap) > 0 {
			wCtx, wCancel := context.WithTimeout(connCtx, 5*time.Second)
			err := wsConn.Write(wCtx, websocket.MessageBinary, replaySnap)
			wCancel()
			if err != nil {
				connCancel()
				return
			}
		}
		for {
			select {
			case <-connCtx.Done():
				return
			case chunk, ok := <-sub.ch:
				if !ok {
					// PTY closed or slow consumer evicted.
					closeOnce.Do(func() {
						closeWSBounded(wsConn, hjWriter.conn, websocket.StatusNormalClosure, "terminal stream closed")
					})
					connCancel()
					return
				}
				wCtx, wCancel := context.WithTimeout(connCtx, 5*time.Second)
				err := wsConn.Write(wCtx, websocket.MessageBinary, chunk)
				wCancel()
				if err != nil {
					connCancel()
					return
				}
			}
		}
	}()

	// Reader pump: enforces read-only view isolation and synchronous ControlLease
	// fencing before writing ANY byte or resize to the slot's PTY.
	// Note: pass context.Background() to wsConn.Read (matching productgateway)
	// so server-initiated forceRevoke cleanly transmits the 1008 Close frame
	// instead of coder/websocket aborting the TCP socket on context cancel.
	for {
		msgType, payload, rErr := wsConn.Read(context.Background())
		if rErr != nil {
			break
		}
		if int64(len(payload)) > maxTerminalFrameBytes {
			forceRevoke("frame too large")
			break
		}
		if consumed.AccessMode != composable.AccessModeControl {
			forceRevoke("view mode forbids terminal input")
			break
		}

		switch msgType {
		case websocket.MessageBinary:
			wErr := s.authority.ExecuteFencedControl(scope, consumed.ControlLeaseID, consumed.ControlFence, func() error {
				return sess.writeInput(payload)
			})
			if errors.Is(wErr, ErrControlStale) {
				forceRevoke("control lease expired or superseded")
				goto done
			}
			if wErr != nil {
				connCancel()
				goto done
			}
			s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)
		case websocket.MessageText:
			cols, rows, ok := parseTerminalResizeFrame(payload)
			if !ok {
				forceRevoke("invalid terminal control frame")
				goto done
			}
			rErr := s.authority.ExecuteFencedControl(scope, consumed.ControlLeaseID, consumed.ControlFence, func() error {
				rCtx, rCancel := context.WithTimeout(connCtx, 3*time.Second)
				defer rCancel()
				return sess.resize(rCtx, cols, rows)
			})
			if errors.Is(rErr, ErrControlStale) {
				forceRevoke("control lease expired or superseded")
				goto done
			}
			if rErr != nil {
				connCancel()
				goto done
			}
			s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)
		default:
			forceRevoke("unsupported websocket frame type")
			goto done
		}
	}

done:
	connCancel()
	<-writeDone
	closeOnce.Do(func() {
		if reason, ok := revokedReason.Load().(string); ok && reason != "" {
			closeWSWithPolicyViolation(wsConn, hjWriter.conn, reason)
		} else {
			closeWSBounded(wsConn, hjWriter.conn, websocket.StatusNormalClosure, "closed")
		}
	})
}

func parseTerminalResizeFrame(raw []byte) (cols, rows uint, ok bool) {
	if len(raw) == 0 || len(raw) > 256 {
		return 0, 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var msg terminalResizeMessage
	if err := dec.Decode(&msg); err != nil {
		return 0, 0, false
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return 0, 0, false
	}
	if msg.Type != "resize" {
		return 0, 0, false
	}
	if msg.Cols < minTerminalCols || msg.Cols > maxTerminalCols || msg.Rows < minTerminalRows || msg.Rows > maxTerminalRows {
		return 0, 0, false
	}
	return msg.Cols, msg.Rows, true
}

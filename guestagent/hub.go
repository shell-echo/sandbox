package guestagent

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

type Identity struct {
	TenantID, WorkspaceID, SlotKey, GuestID string
	SlotGeneration, BindingGeneration       int64
	ProtocolVersion                         string
	Capabilities                            []string
	ClientNonce                             string
	ExpiresAt                               time.Time
}

type Authenticator interface {
	Authenticate(context.Context, AuthRequest) (Identity, error)
	CheckAuthority(context.Context, Identity) error
	Disconnected(context.Context, Identity) error
}

type LocalOwnerAuthenticator interface {
	AuthenticateWithLocalOwner(context.Context, AuthRequest, Identity) (Identity, error)
}

type HubOptions struct {
	Authenticator       Authenticator
	Observation         ObservationSink
	Clock               func() time.Time
	HandshakeTimeout    time.Duration
	AuthorityPollPeriod time.Duration
	RetryTemporaryAuth  bool
	Retirement          *RetirementPolicy
}

type Hub struct {
	auth      Authenticator
	observe   ObservationSink
	observers *observationLifecycle
	clock     func() time.Time
	handshake time.Duration
	poll      time.Duration
	retryAuth bool
	retire    *retirementManager
	mu        sync.RWMutex
	peers     map[peerKey]*peer
}

type peerKey struct{ tenant, workspace, slot string }

func NewHub(options HubOptions) (*Hub, error) {
	if options.Authenticator == nil {
		return nil, ErrInvalid
	}
	clock := options.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	handshake := options.HandshakeTimeout
	if handshake == 0 {
		handshake = 10 * time.Second
	}
	poll := options.AuthorityPollPeriod
	if poll == 0 {
		poll = time.Second
	}
	if handshake < time.Second || handshake > 30*time.Second || poll < 10*time.Millisecond || poll > 30*time.Second {
		return nil, ErrInvalid
	}
	var observers *observationLifecycle
	if options.Observation != nil || options.Retirement != nil {
		observers = newObservationLifecycle()
	}
	var retirement *retirementManager
	if options.Retirement != nil {
		var err error
		retirement, err = newRetirementManager(*options.Retirement, options.Observation)
		if err != nil {
			return nil, err
		}
	}
	return &Hub{auth: options.Authenticator, observe: options.Observation, observers: observers,
		clock: clock, handshake: handshake, poll: poll, retryAuth: options.RetryTemporaryAuth, retire: retirement,
		peers: make(map[peerKey]*peer)}, nil
}

func (h *Hub) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if h != nil && !h.observers.enter() {
		http.Error(writer, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if h != nil {
		defer h.observers.leave()
	}
	writer.Header().Set("Cache-Control", "no-store")
	if h == nil || request.Method != http.MethodGet || request.Header.Get("Origin") != "" || !exactSubprotocol(request.Header.Values("Sec-WebSocket-Protocol")) {
		http.Error(writer, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	var reservation *retirementReservation
	if h.retire != nil {
		var err error
		reservation, err = h.retire.reserve()
		if err != nil {
			http.Error(writer, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
	}
	transport := &guestHijackTransport{ResponseWriter: writer}
	connection, err := websocket.Accept(transport, request, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		reservation.abandon()
		return
	}
	connection.SetReadLimit(MaxMessageBytes)
	ctx, cancel := context.WithCancel(request.Context())
	defer cancel()
	// The existing handshake budget includes a failed close. coder/websocket's
	// Close has two independent background five-second phases; the captured
	// transport interrupts them when the parent or handshake budget expires.
	handshakeCtx, finishHandshake := context.WithTimeout(ctx, h.handshake)
	stopHandshakeTransport := context.AfterFunc(handshakeCtx, func() { _ = transport.conn.Close() })
	identity, attemptDigest, err := h.handshakeGuest(handshakeCtx, connection, reservation)
	if err != nil {
		defer finishHandshake()
		defer stopHandshakeTransport()
		if errors.Is(err, ErrAuthOutcomeUnknown) {
			reservation.holdUnknown()
		}
		if reservation.state() == retirementActive {
			if reserveErr := reservation.pending(); reserveErr != nil {
				reservation.failClosed()
			} else {
				h.emit(Observation{Event: ObservationProductDisconnectPending,
					AttemptDigest: attemptDigest, BindingGeneration: reservation.item.identity.BindingGeneration})
			}
		}
		if h.retryAuth && (errors.Is(err, ErrAuthDependencyUnavailable) || errors.Is(err, ErrAuthConnectedBusy)) {
			reservation.abandon()
			reason := "dependency_unavailable"
			if errors.Is(err, ErrAuthConnectedBusy) {
				reason = "connected_busy"
			}
			h.emit(Observation{Event: ObservationProductAuthRetryable, AttemptDigest: attemptDigest,
				BindingGeneration: reservation.attemptGeneration(), Reason: reason})
			_ = connection.Close(websocket.StatusTryAgainLater, "")
			return
		}
		_ = connection.Close(websocket.StatusPolicyViolation, "guest authentication failed")
		if reservation.state() == retirementPending {
			// Close already ran the transport close. A second CloseNow returns
			// net.ErrClosed even when that first close succeeded; confirm the
			// actual hijacked connection instead of treating that as failure.
			closed := transport.conn.closed.Load()
			if closed {
				h.emit(Observation{Event: ObservationProductCloseCompleted, AttemptDigest: attemptDigest,
					BindingGeneration: reservation.item.identity.BindingGeneration, Reason: "handshake_failure"})
			}
			reservation.closeCompleted(closed)
		} else {
			reservation.abandon()
		}
		return
	}
	stopHandshakeTransport()
	finishHandshake()
	stopTransport := context.AfterFunc(ctx, func() { _ = transport.conn.Close() })
	defer stopTransport()
	p := newPeer(connection, identity)
	p.retirement = reservation
	p.attemptDigest = attemptDigest
	p.observe = h.observe
	key := peerKey{identity.TenantID, identity.WorkspaceID, identity.SlotKey}
	if !h.install(key, p) {
		p.close(ErrUnavailable, "already_connected")
		return
	}
	h.emit(Observation{Event: ObservationProductPeerInstalled, AttemptDigest: attemptDigest,
		BindingGeneration: identity.BindingGeneration})
	defer h.remove(key, p)
	if h.observers.enter() {
		go func() {
			defer h.observers.leave()
			h.monitorAuthority(ctx, p)
		}()
	}
	p.readLoop(ctx)
}

type guestHijackTransport struct {
	http.ResponseWriter
	conn *guestTrackedConn
}

type guestTrackedConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *guestTrackedConn) Close() error {
	err := c.Conn.Close()
	if err == nil {
		c.closed.Store(true)
	}
	return err
}

func (w *guestHijackTransport) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.conn = &guestTrackedConn{Conn: conn}
		conn = w.conn
	}
	return conn, buffered, err
}

func (h *Hub) Call(ctx context.Context, tenantID, workspaceID, slotKey, operation string, payload any) (json.RawMessage, error) {
	result, _, err := h.CallWithIdentity(ctx, tenantID, workspaceID, slotKey, operation, payload)
	return result, err
}

func (h *Hub) CallWithIdentity(ctx context.Context, tenantID, workspaceID, slotKey, operation string, payload any) (json.RawMessage, Identity, error) {
	if h == nil || ctx == nil || !validID(tenantID) || !validID(workspaceID) || !validID(slotKey) || !validID(operation) {
		return nil, Identity{}, ErrInvalid
	}
	h.mu.RLock()
	p := h.peers[peerKey{tenantID, workspaceID, slotKey}]
	h.mu.RUnlock()
	if p == nil {
		return nil, Identity{}, ErrUnavailable
	}
	if !p.hasCapability(operation) {
		return nil, Identity{}, ErrCapabilityMissing
	}
	result, err := p.call(ctx, operation, payload)
	return result, p.identity, err
}

// Disconnect terminates only the current transport. Product authority remains
// unchanged, so an authorized outbound Guest may reconnect with a fresh nonce.
func (h *Hub) Disconnect(tenantID, workspaceID, slotKey string) {
	if h == nil {
		return
	}
	if !h.observers.enter() {
		return
	}
	defer h.observers.leave()
	h.mu.RLock()
	p := h.peers[peerKey{tenantID, workspaceID, slotKey}]
	h.mu.RUnlock()
	if p != nil {
		p.close(ErrUnavailable, "operator_disconnect")
	}
}

// QuiesceObservation closes admission and joins handlers, authority monitors
// and disconnects for the production retirement graph even with receipts off.
// It must run after transport drain within the existing shutdown deadline.
func (h *Hub) QuiesceObservation(ctx context.Context) error {
	if h == nil {
		return ErrUnavailable
	}
	return h.observers.quiesce(ctx)
}

// RetirementReady is a local readiness/admission input, not Guest authority.
func (h *Hub) RetirementReady() bool {
	return h != nil && h.retire != nil && h.observers.admitting() && h.retire.ready()
}

// ShutdownRetirement joins the single cleanup worker after transports drain.
func (h *Hub) ShutdownRetirement(ctx context.Context) error {
	if h == nil || h.retire == nil {
		return ErrUnavailable
	}
	return h.retire.shutdown(ctx)
}

func (h *Hub) handshakeGuest(parent context.Context, connection *websocket.Conn, reservation *retirementReservation) (Identity, string, error) {
	ctx := parent
	nonce, err := randomNonce()
	if err != nil {
		return Identity{}, "", ErrUnavailable
	}
	challenge := Challenge{Type: "challenge", Nonce: nonce, ExpiresAt: h.clock().Add(h.handshake).UTC().Format(time.RFC3339Nano)}
	if err := writeJSON(ctx, connection, challenge); err != nil {
		return Identity{}, "", ErrUnavailable
	}
	var hello Hello
	if err := readJSON(ctx, connection, &hello); err != nil {
		return Identity{}, "", err
	}
	request := AuthRequest{Hello: hello, Challenge: challenge}
	if err := request.Validate(); err != nil {
		return Identity{}, "", err
	}
	if hello.ProtocolVersion != ProtocolVersion {
		return Identity{}, "", ErrIncompatible
	}
	attemptDigest, err := request.AttemptDigest()
	if err != nil {
		return Identity{}, "", err
	}
	reservation.bindAttempt(attemptDigest, hello.BindingGeneration)
	var identity Identity
	var owner *localOwnerPin
	if h.retire != nil {
		owner = h.retire.pinLocalOwner(hello.GuestID, hello.BindingGeneration)
	}
	if owner != nil {
		defer owner.release()
		if auth, ok := h.auth.(LocalOwnerAuthenticator); ok {
			identity, err = auth.AuthenticateWithLocalOwner(ctx, request, owner.identity)
		} else {
			identity, err = h.auth.Authenticate(ctx, request)
		}
	} else {
		identity, err = h.auth.Authenticate(ctx, request)
	}
	if err != nil {
		if errors.Is(err, ErrAuthDependencyUnavailable) || errors.Is(err, ErrAuthOutcomeUnknown) || errors.Is(err, ErrAuthConnectedBusy) {
			return Identity{}, attemptDigest, err
		}
		return Identity{}, attemptDigest, ErrUnauthorized
	}
	if reservation != nil {
		if err := reservation.activate(identity); err != nil {
			reservation.failClosed()
			return Identity{}, attemptDigest, ErrAuthOutcomeUnknown
		}
	}
	if identity.ProtocolVersion != ProtocolVersion || identity.GuestID != hello.GuestID ||
		identity.BindingGeneration != hello.BindingGeneration || identity.ClientNonce != hello.ClientNonce ||
		len(identity.Capabilities) == 0 || !uniqueCapabilities(identity.Capabilities) ||
		!subset(identity.Capabilities, hello.Capabilities) || !identity.ExpiresAt.After(h.clock()) {
		return Identity{}, attemptDigest, ErrUnauthorized
	}
	h.emit(Observation{Event: ObservationProductAuthAccepted, AttemptDigest: attemptDigest,
		BindingGeneration: identity.BindingGeneration})
	welcome := Welcome{Type: "welcome", ProtocolVersion: ProtocolVersion, Capabilities: append([]string(nil), identity.Capabilities...), BindingGeneration: identity.BindingGeneration}
	if err := writeJSON(ctx, connection, welcome); err != nil {
		return Identity{}, attemptDigest, ErrUnavailable
	}
	h.emit(Observation{Event: ObservationProductWelcomeWritten, AttemptDigest: attemptDigest,
		BindingGeneration: identity.BindingGeneration})
	if ctx.Err() != nil {
		return Identity{}, attemptDigest, ErrUnavailable
	}
	return identity, attemptDigest, nil
}

func (h *Hub) emit(value Observation) {
	if h.observe != nil {
		h.observe(value)
	}
}

func (h *Hub) install(key peerKey, candidate *peer) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if current := h.peers[key]; current != nil {
		return false
	}
	h.peers[key] = candidate
	return true
}

func (h *Hub) remove(key peerKey, candidate *peer) {
	h.mu.Lock()
	if h.peers[key] == candidate {
		delete(h.peers, key)
	}
	h.mu.Unlock()
	candidate.close(ErrUnavailable, "handler_shutdown")
	if candidate.retirement != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = h.auth.Disconnected(ctx, candidate.identity)
}

func (h *Hub) monitorAuthority(ctx context.Context, p *peer) {
	ticker := time.NewTicker(h.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, h.poll)
			err := h.auth.CheckAuthority(checkCtx, p.identity)
			cancel()
			if err != nil {
				reason := "authority_stale"
				if errors.Is(err, ErrAuthDependencyUnavailable) {
					reason = "dependency_lost"
				}
				if reason == "dependency_lost" {
					h.emit(Observation{Event: ObservationProductAuthorityDependencyLost,
						AttemptDigest: p.attemptDigest, BindingGeneration: p.identity.BindingGeneration})
				} else {
					h.emit(Observation{Event: ObservationProductAuthorityStale,
						AttemptDigest: p.attemptDigest, BindingGeneration: p.identity.BindingGeneration})
				}
				p.close(ErrUnauthorized, reason)
				return
			}
		}
	}
}

type peer struct {
	connection    *websocket.Conn
	identity      Identity
	attemptDigest string
	observe       ObservationSink
	writeMu       sync.Mutex
	mu            sync.Mutex
	pending       map[string]chan Response
	sem           chan struct{}
	done          chan struct{}
	closeOnce     sync.Once
	closeErr      error
	retirement    *retirementReservation
}

func newPeer(connection *websocket.Conn, identity Identity) *peer {
	return &peer{connection: connection, identity: identity, pending: make(map[string]chan Response), sem: make(chan struct{}, MaxInFlight), done: make(chan struct{})}
}

func (p *peer) call(ctx context.Context, operation string, payload any) (json.RawMessage, error) {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-p.done:
		return nil, ErrUnavailable
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(time.Now().Add(30*time.Second)) {
		return nil, ErrInvalid
	}
	document, err := encodeMessage(payload)
	if err != nil {
		return nil, err
	}
	requestID, err := randomID()
	if err != nil {
		return nil, ErrUnavailable
	}
	response := make(chan Response, 1)
	p.mu.Lock()
	p.pending[requestID] = response
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.pending, requestID); p.mu.Unlock() }()
	request := Request{Type: "request", RequestID: requestID, Operation: operation, DeadlineAt: deadline.UTC().Format(time.RFC3339Nano), Payload: document}
	if err := p.write(ctx, request); err != nil {
		return nil, ErrUnavailable
	}
	select {
	case result := <-response:
		if !result.OK {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.Join(ErrRemote, errors.New(result.ErrorCode))
		}
		return append(json.RawMessage(nil), result.Payload...), nil
	case <-p.done:
		return nil, ErrUnavailable
	case <-ctx.Done():
		cancelCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = p.write(cancelCtx, Cancel{Type: "cancel", RequestID: requestID})
		cancel()
		return nil, ctx.Err()
	}
}

func (p *peer) readLoop(ctx context.Context) {
	for {
		var response Response
		if err := readJSON(ctx, p.connection, &response); err != nil {
			p.close(err, "transport_terminated")
			return
		}
		if response.Type != "response" || !validID(response.RequestID) || response.OK == (response.ErrorCode != "") {
			p.close(ErrInvalid, "invalid_frame")
			return
		}
		p.mu.Lock()
		waiter := p.pending[response.RequestID]
		p.mu.Unlock()
		if waiter != nil {
			select {
			case waiter <- response:
			default:
			}
		}
	}
}

func (p *peer) write(ctx context.Context, value any) error {
	document, err := encodeMessage(value)
	if err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.connection.Write(ctx, websocket.MessageText, document)
}

func (p *peer) close(err error, reason string) {
	p.closeOnce.Do(func() {
		if p.retirement != nil {
			if reserveErr := p.retirement.pending(); reserveErr != nil {
				p.retirement.failClosed()
			} else if p.observe != nil {
				p.observe(Observation{Event: ObservationProductDisconnectPending,
					AttemptDigest: p.attemptDigest, BindingGeneration: p.identity.BindingGeneration})
			}
		}
		p.closeErr = err
		close(p.done)
		closeErr := p.connection.CloseNow()
		if closeErr == nil && p.observe != nil {
			p.observe(Observation{Event: ObservationProductCloseCompleted, AttemptDigest: p.attemptDigest,
				BindingGeneration: p.identity.BindingGeneration, Reason: reason})
		}
		if p.retirement != nil {
			p.retirement.closeCompleted(closeErr == nil)
		}
	})
}

func (p *peer) hasCapability(operation string) bool {
	for _, capability := range p.identity.Capabilities {
		if capability == operation {
			return true
		}
	}
	return false
}

func readJSON(ctx context.Context, connection *websocket.Conn, value any) error {
	messageType, document, err := connection.Read(ctx)
	if err != nil {
		return err
	}
	if messageType != websocket.MessageText {
		return ErrInvalid
	}
	return DecodeStrict(document, value)
}

func writeJSON(ctx context.Context, connection *websocket.Conn, value any) error {
	document, err := encodeMessage(value)
	if err != nil {
		return err
	}
	return connection.Write(ctx, websocket.MessageText, document)
}

func randomNonce() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return "greq-" + base64.RawURLEncoding.EncodeToString(value), nil
}

func exactSubprotocol(values []string) bool {
	return len(values) == 1 && strings.TrimSpace(values[0]) == Subprotocol && !strings.Contains(values[0], ",")
}

func subset(selected, offered []string) bool {
	set := make(map[string]struct{}, len(offered))
	for _, value := range offered {
		set[value] = struct{}{}
	}
	for _, value := range selected {
		if _, ok := set[value]; !ok {
			return false
		}
	}
	return true
}

var _ http.Handler = (*Hub)(nil)

package slottransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	muxMagic0 = 'S'
	muxMagic1 = 'M'
	muxVer    = 1

	muxHeaderLen = 12

	frameOpen    byte = 1
	frameOpenAck byte = 2
	frameOpenErr byte = 3
	frameData    byte = 4
	frameWindow  byte = 5
	frameFin     byte = 6
	frameRst     byte = 7
	framePing    byte = 8
	framePong    byte = 9

	defaultMaxFramePayload = 64 << 10  // 64 KiB max payload per frame
	defaultInitialWindow   = 256 << 10 // 256 KiB per-stream receive credit
	defaultMaxStreams      = 64
	defaultOpenTimeout     = 10 * time.Second
	maxTargetBytes         = 256
	maxOpenErrBytes        = 512
	ctrlQueueCapacity      = 256
)

// MuxConfig tunes bounds for a client or server MuxSession.
type MuxConfig struct {
	MaxStreams    int
	InitialWindow int
	OpenTimeout   time.Duration
}

func normalizeMuxConfig(cfg MuxConfig) MuxConfig {
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = defaultMaxStreams
	}
	if cfg.InitialWindow <= 0 {
		cfg.InitialWindow = defaultInitialWindow
	}
	if cfg.InitialWindow < defaultMaxFramePayload {
		cfg.InitialWindow = defaultMaxFramePayload
	}
	if cfg.OpenTimeout <= 0 {
		cfg.OpenTimeout = defaultOpenTimeout
	}
	return cfg
}

// MuxAcceptFunc validates an incoming stream open request on the server side.
// Returning a non-nil error sends frameOpenErr to the client without opening a
// stream. Returning nil accepts the stream and invokes the returned serve func
// in its own goroutine (or with a closed stream if the session aborts before
// OpenAck is written, guaranteeing deterministic resource cleanup).
type MuxAcceptFunc func(slotGen uint64, target string) (func(stream *MuxStream), error)

type ctrlFrame struct {
	frameType byte
	streamID  uint32
	payload   []byte
}

// MuxSession multiplexes bounded, flow-controlled bidirectional net.Conn
// streams over a single reliable byte stream (such as Docker ContainerExecAttach
// non-TTY stdcopy stdin/stdout or an authenticated mTLS/vsock stream).
type MuxSession struct {
	rw       io.ReadWriteCloser
	cfg      MuxConfig
	isServer bool
	onAccept MuxAcceptFunc

	writeMu sync.Mutex
	ctrlCh  chan ctrlFrame

	mu          sync.Mutex
	closed      bool
	closeErr    error
	nextStream  uint32
	streams     map[uint32]*MuxStream
	pendingOpen map[uint32]struct{} // server-side reserved stream IDs during async onAccept
	openWaiters map[uint32]chan openReply
	pingWaiters map[uint32]chan error
	nextPingID  uint32

	stopCtrl chan struct{}
	done     chan struct{}
}

type openReply struct {
	err error
}

// NewMuxClient creates a client-side multiplexed session over rw.
func NewMuxClient(rw io.ReadWriteCloser, cfg MuxConfig) (*MuxSession, error) {
	if rw == nil {
		return nil, errors.New("underlying stream is required")
	}
	s := &MuxSession{
		rw:          rw,
		cfg:         normalizeMuxConfig(cfg),
		isServer:    false,
		ctrlCh:      make(chan ctrlFrame, ctrlQueueCapacity),
		nextStream:  1,
		streams:     make(map[uint32]*MuxStream),
		pendingOpen: make(map[uint32]struct{}),
		openWaiters: make(map[uint32]chan openReply),
		pingWaiters: make(map[uint32]chan error),
		stopCtrl:    make(chan struct{}),
		done:        make(chan struct{}),
	}
	go s.ctrlWriteLoop()
	go s.readLoop()
	return s, nil
}

// NewMuxServer creates a server-side multiplexed session over rw.
func NewMuxServer(rw io.ReadWriteCloser, cfg MuxConfig, onAccept MuxAcceptFunc) (*MuxSession, error) {
	if rw == nil || onAccept == nil {
		return nil, errors.New("underlying stream and accept callback are required")
	}
	s := &MuxSession{
		rw:          rw,
		cfg:         normalizeMuxConfig(cfg),
		isServer:    true,
		onAccept:    onAccept,
		ctrlCh:      make(chan ctrlFrame, ctrlQueueCapacity),
		streams:     make(map[uint32]*MuxStream),
		pendingOpen: make(map[uint32]struct{}),
		openWaiters: make(map[uint32]chan openReply),
		pingWaiters: make(map[uint32]chan error),
		stopCtrl:    make(chan struct{}),
		done:        make(chan struct{}),
	}
	go s.ctrlWriteLoop()
	go s.readLoop()
	return s, nil
}

// Done returns a channel closed when the underlying transport terminates.
func (s *MuxSession) Done() <-chan struct{} {
	return s.done
}

// IsClosed reports whether the session has terminated.
func (s *MuxSession) IsClosed() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}

// Ping verifies end-to-end session liveness against the peer mux loop.
func (s *MuxSession) Ping(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrTransportClosed
	}
	s.nextPingID++
	id := s.nextPingID
	ch := make(chan error, 1)
	s.pingWaiters[id] = ch
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.pingWaiters, id)
		s.mu.Unlock()
	}()

	if err := s.writeFrame(framePing, id, nil); err != nil {
		return err
	}
	select {
	case err := <-ch:
		return err
	case <-s.done:
		return ErrTransportClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// OpenStream opens a new generation-tagged bidirectional stream targeting target.
func (s *MuxSession) OpenStream(ctx context.Context, slotGen uint64, target string) (*MuxStream, error) {
	if s.isServer {
		return nil, errors.New("server mux session cannot initiate OpenStream")
	}
	if len(target) > maxTargetBytes {
		return nil, fmt.Errorf("%w: target length %d exceeds %d", ErrTargetDenied, len(target), maxTargetBytes)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrTransportClosed
	}
	if len(s.streams) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	id := s.nextStream
	s.nextStream += 2 // odd IDs for client-initiated streams
	stream := newMuxStream(s, id, s.cfg.InitialWindow)
	waiter := make(chan openReply, 1)
	s.streams[id] = stream
	s.openWaiters[id] = waiter
	s.mu.Unlock()

	payload := make([]byte, 8+2+len(target))
	binary.BigEndian.PutUint64(payload[0:8], slotGen)
	binary.BigEndian.PutUint16(payload[8:10], uint16(len(target)))
	copy(payload[10:], target)

	if err := s.writeFrame(frameOpen, id, payload); err != nil {
		s.removeStreamAndWaiter(id)
		stream.forceClose(err)
		return nil, err
	}

	openCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		openCtx, cancel = context.WithTimeout(ctx, s.cfg.OpenTimeout)
		defer cancel()
	}

	select {
	case rep := <-waiter:
		if rep.err != nil {
			s.removeStreamAndWaiter(id)
			stream.forceClose(rep.err)
			return nil, rep.err
		}
		return stream, nil
	case <-s.done:
		s.removeStreamAndWaiter(id)
		stream.forceClose(ErrTransportClosed)
		return nil, ErrTransportClosed
	case <-openCtx.Done():
		s.removeStreamAndWaiter(id)
		s.enqueueCtrl(frameRst, id, nil)
		stream.forceClose(openCtx.Err())
		return nil, openCtx.Err()
	}
}

// Close immediately severs the underlying byte stream and wakes every active
// stream with ErrTransportClosed.
func (s *MuxSession) Close() error {
	return s.shutdown(ErrTransportClosed)
}

func (s *MuxSession) shutdown(reason error) error {
	if reason == nil {
		reason = ErrTransportClosed
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.closeErr = reason
	close(s.stopCtrl)
	streams := make([]*MuxStream, 0, len(s.streams))
	for id, st := range s.streams {
		streams = append(streams, st)
		delete(s.streams, id)
	}
	clear(s.pendingOpen)
	for id, ch := range s.openWaiters {
		select {
		case ch <- openReply{err: reason}:
		default:
		}
		delete(s.openWaiters, id)
	}
	for id, ch := range s.pingWaiters {
		select {
		case ch <- reason:
		default:
		}
		delete(s.pingWaiters, id)
	}
	s.mu.Unlock()

	err := s.rw.Close()
	for _, st := range streams {
		st.forceClose(reason)
	}
	return err
}

func (s *MuxSession) removeStreamAndWaiter(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	delete(s.openWaiters, id)
	s.mu.Unlock()
}

func (s *MuxSession) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

// enqueueCtrl sends a control frame asynchronously without ever blocking readLoop,
// preventing full-duplex pipe deadlocks. If the bounded control queue overflows,
// the session is cleanly shut down.
func (s *MuxSession) enqueueCtrl(frameType byte, streamID uint32, payload []byte) {
	f := ctrlFrame{frameType: frameType, streamID: streamID, payload: payload}
	select {
	case <-s.stopCtrl:
		return
	case s.ctrlCh <- f:
	default:
		go func() { _ = s.shutdown(errors.New("mux control frame queue overflow")) }()
	}
}

func (s *MuxSession) ctrlWriteLoop() {
	for {
		select {
		case <-s.stopCtrl:
			return
		case f := <-s.ctrlCh:
			if err := s.writeFrame(f.frameType, f.streamID, f.payload); err != nil {
				return
			}
		}
	}
}

// writeFrame writes a complete header+payload frame atomically under writeMu.
// Any write error or short write immediately shuts down the entire MuxSession
// so a partially transmitted frame can NEVER corrupt framing for other streams.
func (s *MuxSession) writeFrame(frameType byte, streamID uint32, payload []byte) error {
	if len(payload) > defaultMaxFramePayload {
		return ErrFrameTooLarge
	}
	frame := make([]byte, muxHeaderLen+len(payload))
	frame[0] = muxMagic0
	frame[1] = muxMagic1
	frame[2] = muxVer
	frame[3] = frameType
	binary.BigEndian.PutUint32(frame[4:8], streamID)
	binary.BigEndian.PutUint32(frame[8:12], uint32(len(payload)))
	if len(payload) > 0 {
		copy(frame[muxHeaderLen:], payload)
	}

	s.writeMu.Lock()
	n, err := s.rw.Write(frame)
	s.writeMu.Unlock()
	if err != nil {
		_ = s.shutdown(err)
		return err
	}
	if n != len(frame) {
		shortErr := io.ErrShortWrite
		_ = s.shutdown(shortErr)
		return shortErr
	}
	return nil
}

func (s *MuxSession) readLoop() {
	defer close(s.done)

	var hdr [muxHeaderLen]byte
	for {
		if _, err := io.ReadFull(s.rw, hdr[:]); err != nil {
			_ = s.shutdown(err)
			return
		}
		if hdr[0] != muxMagic0 || hdr[1] != muxMagic1 || hdr[2] != muxVer {
			_ = s.shutdown(fmt.Errorf("%w: bad mux header", ErrProtocolViolation))
			return
		}
		fType := hdr[3]
		streamID := binary.BigEndian.Uint32(hdr[4:8])
		length := binary.BigEndian.Uint32(hdr[8:12])
		if length > defaultMaxFramePayload {
			_ = s.shutdown(ErrFrameTooLarge)
			return
		}
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if _, err := io.ReadFull(s.rw, payload); err != nil {
				_ = s.shutdown(err)
				return
			}
		}

		switch fType {
		case framePing:
			s.enqueueCtrl(framePong, streamID, nil)

		case framePong:
			s.mu.Lock()
			ch := s.pingWaiters[streamID]
			if ch != nil {
				delete(s.pingWaiters, streamID)
				select {
				case ch <- nil:
				default:
				}
			}
			s.mu.Unlock()

		case frameOpen:
			s.handleOpen(streamID, payload)

		case frameOpenAck:
			s.mu.Lock()
			ch := s.openWaiters[streamID]
			delete(s.openWaiters, streamID)
			s.mu.Unlock()
			if ch != nil {
				ch <- openReply{err: nil}
			}

		case frameOpenErr:
			msg := string(payload)
			if len(msg) > maxOpenErrBytes {
				msg = msg[:maxOpenErrBytes]
			}
			err := fmt.Errorf("remote rejected stream: %s", msg)
			s.mu.Lock()
			ch := s.openWaiters[streamID]
			delete(s.openWaiters, streamID)
			delete(s.streams, streamID)
			s.mu.Unlock()
			if ch != nil {
				ch <- openReply{err: err}
			}

		case frameData:
			s.mu.Lock()
			st := s.streams[streamID]
			s.mu.Unlock()
			if st == nil {
				s.enqueueCtrl(frameRst, streamID, nil)
				continue
			}
			if err := st.deliverData(payload); err != nil {
				s.removeStream(streamID)
				st.forceClose(err)
				s.enqueueCtrl(frameRst, streamID, nil)
			}

		case frameWindow:
			if len(payload) != 4 {
				_ = s.shutdown(fmt.Errorf("%w: bad window frame", ErrProtocolViolation))
				return
			}
			delta := binary.BigEndian.Uint32(payload)
			s.mu.Lock()
			st := s.streams[streamID]
			s.mu.Unlock()
			if st != nil && delta > 0 {
				st.addSendCredit(int64(delta))
			}

		case frameFin:
			s.mu.Lock()
			st := s.streams[streamID]
			s.mu.Unlock()
			if st != nil {
				st.deliverFin()
			}

		case frameRst:
			s.mu.Lock()
			st := s.streams[streamID]
			delete(s.streams, streamID)
			delete(s.pendingOpen, streamID)
			ch := s.openWaiters[streamID]
			delete(s.openWaiters, streamID)
			s.mu.Unlock()
			if ch != nil {
				ch <- openReply{err: io.ErrClosedPipe}
			}
			if st != nil {
				st.forceClose(io.ErrClosedPipe)
			}

		default:
			_ = s.shutdown(fmt.Errorf("%w: unknown frame type %d", ErrProtocolViolation, fType))
			return
		}
	}
}

func (s *MuxSession) handleOpen(streamID uint32, payload []byte) {
	sendErr := func(msg string) {
		if len(msg) > maxOpenErrBytes {
			msg = msg[:maxOpenErrBytes]
		}
		s.enqueueCtrl(frameOpenErr, streamID, []byte(msg))
	}
	if !s.isServer || s.onAccept == nil {
		sendErr("server accept unavailable")
		return
	}
	if len(payload) < 10 {
		sendErr("malformed open frame")
		return
	}
	slotGen := binary.BigEndian.Uint64(payload[0:8])
	targetLen := int(binary.BigEndian.Uint16(payload[8:10]))
	if targetLen > maxTargetBytes || 10+targetLen != len(payload) {
		sendErr("invalid target length")
		return
	}
	target := string(payload[10 : 10+targetLen])

	// Atomically reserve the stream slot before dispatching onAccept asynchronously
	// so readLoop never blocks on slow upstream dials (e.g., 5s DialTimeout).
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if len(s.streams)+len(s.pendingOpen) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		sendErr(ErrTooManyStreams.Error())
		return
	}
	if _, dup := s.streams[streamID]; dup {
		s.mu.Unlock()
		sendErr("duplicate stream id")
		return
	}
	if _, dup := s.pendingOpen[streamID]; dup {
		s.mu.Unlock()
		sendErr("duplicate stream id")
		return
	}
	s.pendingOpen[streamID] = struct{}{}
	s.mu.Unlock()

	go func() {
		serveFn, err := s.onAccept(slotGen, target)
		if err != nil {
			s.mu.Lock()
			delete(s.pendingOpen, streamID)
			s.mu.Unlock()
			sendErr(err.Error())
			return
		}

		stream := newMuxStream(s, streamID, s.cfg.InitialWindow)
		s.mu.Lock()
		_, stillPending := s.pendingOpen[streamID]
		delete(s.pendingOpen, streamID)
		if s.closed || !stillPending {
			s.mu.Unlock()
			// Invoke serveFn with a force-closed stream so any upstream net.Conn
			// captured by serveFn is deterministically closed without leaking FDs.
			stream.forceClose(ErrTransportClosed)
			serveFn(stream)
			return
		}
		s.streams[streamID] = stream
		s.mu.Unlock()

		if err := s.writeFrame(frameOpenAck, streamID, nil); err != nil {
			s.removeStream(streamID)
			stream.forceClose(err)
			serveFn(stream)
			return
		}
		defer func() {
			_ = stream.Close()
		}()
		serveFn(stream)
	}()
}

// MuxStream implements net.Conn for one logical stream inside a MuxSession.
type MuxStream struct {
	session       *MuxSession
	id            uint32
	initialWindow int

	recvMu       sync.Mutex
	recvCond     *sync.Cond
	recvBuf      bytes.Buffer
	recvEOF      bool
	recvErr      error
	recvClosed   bool
	unackedBytes int
	readDeadline time.Time
	readTimer    *time.Timer

	sendMu        sync.Mutex
	sendCond      *sync.Cond
	sendCredit    int64
	sendClosed    bool
	sendErr       error
	writeDeadline time.Time
	writeTimer    *time.Timer

	closeOnce atomic.Bool
}

func newMuxStream(sess *MuxSession, id uint32, initialWindow int) *MuxStream {
	st := &MuxStream{
		session:       sess,
		id:            id,
		initialWindow: initialWindow,
		sendCredit:    int64(initialWindow),
	}
	st.recvCond = sync.NewCond(&st.recvMu)
	st.sendCond = sync.NewCond(&st.sendMu)
	return st
}

func (st *MuxStream) deliverData(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	st.recvMu.Lock()
	defer st.recvMu.Unlock()
	if st.recvClosed || st.recvEOF {
		return io.ErrClosedPipe
	}
	if st.recvBuf.Len()+len(p) > st.initialWindow+defaultMaxFramePayload {
		return fmt.Errorf("%w: stream %d exceeded receive window", ErrProtocolViolation, st.id)
	}
	_, _ = st.recvBuf.Write(p)
	st.recvCond.Broadcast()
	return nil
}

func (st *MuxStream) deliverFin() {
	st.recvMu.Lock()
	st.recvEOF = true
	st.recvCond.Broadcast()
	st.recvMu.Unlock()
}

func (st *MuxStream) addSendCredit(delta int64) {
	st.sendMu.Lock()
	st.sendCredit += delta
	st.sendCond.Broadcast()
	st.sendMu.Unlock()
}

func (st *MuxStream) forceClose(reason error) {
	if reason == nil {
		reason = io.ErrClosedPipe
	}
	st.recvMu.Lock()
	st.recvClosed = true
	if st.recvErr == nil {
		st.recvErr = reason
	}
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	st.recvCond.Broadcast()
	st.recvMu.Unlock()

	st.sendMu.Lock()
	st.sendClosed = true
	if st.sendErr == nil {
		st.sendErr = reason
	}
	if st.writeTimer != nil {
		st.writeTimer.Stop()
		st.writeTimer = nil
	}
	st.sendCond.Broadcast()
	st.sendMu.Unlock()
}

// Read reads buffered stream bytes, replenishing peer flow-control credits.
func (st *MuxStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.recvMu.Lock()
	if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
		st.recvMu.Unlock()
		return 0, timeoutError{}
	}
	for st.recvBuf.Len() == 0 {
		if st.recvEOF {
			st.recvMu.Unlock()
			return 0, io.EOF
		}
		if st.recvClosed {
			err := st.recvErr
			st.recvMu.Unlock()
			if err == nil {
				return 0, io.EOF
			}
			return 0, err
		}
		if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
			st.recvMu.Unlock()
			return 0, timeoutError{}
		}
		st.recvCond.Wait()
	}
	n, _ := st.recvBuf.Read(p)
	st.unackedBytes += n
	var ackDelta uint32
	if !st.recvEOF && !st.recvClosed && st.unackedBytes >= st.initialWindow/4 {
		ackDelta = uint32(st.unackedBytes)
		st.unackedBytes = 0
	}
	st.recvMu.Unlock()

	if ackDelta > 0 {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], ackDelta)
		st.session.enqueueCtrl(frameWindow, st.id, buf[:])
	}
	return n, nil
}

// Write splits p into bounded frames honoring peer credit flow control.
func (st *MuxStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		st.sendMu.Lock()
		if !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
			st.sendMu.Unlock()
			return total, timeoutError{}
		}
		for st.sendCredit <= 0 && !st.sendClosed {
			if !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
				st.sendMu.Unlock()
				return total, timeoutError{}
			}
			st.sendCond.Wait()
		}
		if st.sendClosed {
			err := st.sendErr
			st.sendMu.Unlock()
			if err == nil {
				err = io.ErrClosedPipe
			}
			return total, err
		}
		chunk := len(p)
		if chunk > defaultMaxFramePayload {
			chunk = defaultMaxFramePayload
		}
		if int64(chunk) > st.sendCredit {
			chunk = int(st.sendCredit)
		}
		st.sendCredit -= int64(chunk)
		st.sendMu.Unlock()

		if err := st.session.writeFrame(frameData, st.id, p[:chunk]); err != nil {
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

// CloseWrite half-closes the outgoing write side by emitting frameFin.
func (st *MuxStream) CloseWrite() error {
	st.sendMu.Lock()
	if st.sendClosed {
		st.sendMu.Unlock()
		return nil
	}
	st.sendClosed = true
	st.sendCond.Broadcast()
	st.sendMu.Unlock()
	st.session.enqueueCtrl(frameFin, st.id, nil)
	return nil
}

// Close terminates the stream and notifies the peer. When the read side is
// closed before receiving peer EOF, it emits frameRst so a peer blocked in
// sendCond.Wait() wakes up immediately instead of leaking stream slots/FDs.
func (st *MuxStream) Close() error {
	if !st.closeOnce.CompareAndSwap(false, true) {
		return nil
	}
	st.sendMu.Lock()
	alreadyFin := st.sendClosed
	st.sendClosed = true
	if st.writeTimer != nil {
		st.writeTimer.Stop()
		st.writeTimer = nil
	}
	st.sendCond.Broadcast()
	st.sendMu.Unlock()

	st.recvMu.Lock()
	wasRecvEOF := st.recvEOF
	wasRecvClosed := st.recvClosed
	st.recvClosed = true
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	st.recvCond.Broadcast()
	st.recvMu.Unlock()

	st.session.removeStream(st.id)
	if !wasRecvEOF && !wasRecvClosed {
		st.session.enqueueCtrl(frameRst, st.id, nil)
	} else if !alreadyFin {
		st.session.enqueueCtrl(frameFin, st.id, nil)
	}
	return nil
}

type muxAddr string

func (a muxAddr) Network() string { return "slotmux" }
func (a muxAddr) String() string  { return string(a) }

func (st *MuxStream) LocalAddr() net.Addr  { return muxAddr(fmt.Sprintf("stream-%d", st.id)) }
func (st *MuxStream) RemoteAddr() net.Addr { return muxAddr(fmt.Sprintf("peer-stream-%d", st.id)) }

func (st *MuxStream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *MuxStream) SetReadDeadline(t time.Time) error {
	st.recvMu.Lock()
	defer st.recvMu.Unlock()
	st.readDeadline = t
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			st.recvCond.Broadcast()
		} else {
			st.readTimer = time.AfterFunc(d, func() {
				st.recvMu.Lock()
				st.recvCond.Broadcast()
				st.recvMu.Unlock()
			})
		}
	}
	return nil
}

func (st *MuxStream) SetWriteDeadline(t time.Time) error {
	st.sendMu.Lock()
	defer st.sendMu.Unlock()
	st.writeDeadline = t
	if st.writeTimer != nil {
		st.writeTimer.Stop()
		st.writeTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			st.sendCond.Broadcast()
		} else {
			st.writeTimer = time.AfterFunc(d, func() {
				st.sendMu.Lock()
				st.sendCond.Broadcast()
				st.sendMu.Unlock()
			})
		}
	}
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

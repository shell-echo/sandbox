package productgateway

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/shell-echo/sandbox/gateway"
)

const revokedCloseGraceTimeout = 250 * time.Millisecond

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

type wsReadResult struct {
	frame gateway.Frame
	err   error
}

type webSocketStream struct {
	connection    *websocket.Conn
	rawConn       net.Conn
	maxFrameBytes int64
	revoked       atomic.Bool
	closing       chan struct{}
	incoming      chan wsReadResult
	readDone      chan struct{}
	closeOnce     sync.Once
	closeErr      error
}

func newWebSocketStream(connection *websocket.Conn, rawConn net.Conn, maxFrameBytes int64) *webSocketStream {
	stream := &webSocketStream{
		connection:    connection,
		rawConn:       rawConn,
		maxFrameBytes: maxFrameBytes,
		closing:       make(chan struct{}),
		incoming:      make(chan wsReadResult),
		readDone:      make(chan struct{}),
	}
	go stream.readLoop()
	return stream
}

func (s *webSocketStream) markRevoked() {
	s.revoked.Store(true)
}

func (s *webSocketStream) readLoop() {
	defer close(s.readDone)
	defer close(s.incoming)
	for {
		messageType, payload, err := s.connection.Read(context.Background())
		var result wsReadResult
		switch {
		case err != nil:
			result = wsReadResult{err: err}
		case int64(len(payload)) > s.maxFrameBytes:
			result = wsReadResult{err: websocket.ErrMessageTooBig}
		case messageType != websocket.MessageBinary:
			result = wsReadResult{err: errors.New("product terminal requires binary frames")}
		default:
			result = wsReadResult{frame: gateway.Frame{Type: gateway.BinaryFrame, Payload: append([]byte(nil), payload...)}}
		}
		select {
		case s.incoming <- result:
		case <-s.closing:
			return
		}
		if result.err != nil {
			return
		}
	}
}

func (s *webSocketStream) Receive(ctx context.Context) (gateway.Frame, error) {
	select {
	case result, ok := <-s.incoming:
		if !ok {
			return gateway.Frame{}, io.EOF
		}
		return result.frame, result.err
	case <-ctx.Done():
		return gateway.Frame{}, ctx.Err()
	}
}

func (s *webSocketStream) Send(ctx context.Context, frame gateway.Frame) error {
	if frame.Type != gateway.BinaryFrame || int64(len(frame.Payload)) > s.maxFrameBytes {
		return errors.New("invalid product terminal frame")
	}
	return s.connection.Write(ctx, websocket.MessageBinary, append([]byte(nil), frame.Payload...))
}

func (s *webSocketStream) Close(context.Context) error {
	s.closeOnce.Do(func() {
		close(s.closing)
		if s.revoked.Load() {
			// Enforce a real kernel-level deadline and hard socket close fallback on
			// rawConn so a slow/silent peer cannot extend teardown into coder/websocket's
			// internal 5s/15s close handshake timeouts.
			var cutoff *time.Timer
			if s.rawConn != nil {
				_ = s.rawConn.SetDeadline(time.Now().Add(revokedCloseGraceTimeout))
				cutoff = time.AfterFunc(revokedCloseGraceTimeout, func() {
					_ = s.rawConn.Close()
				})
			}
			s.closeErr = s.connection.Close(websocket.StatusPolicyViolation, "authority revoked")
			if cutoff != nil {
				cutoff.Stop()
			}
			if s.rawConn != nil {
				_ = s.rawConn.Close()
			}
			<-s.readDone
			return
		}
		s.closeErr = s.connection.CloseNow()
		if s.rawConn != nil {
			_ = s.rawConn.Close()
		}
		<-s.readDone
	})
	return s.closeErr
}

var _ gateway.Stream = (*webSocketStream)(nil)

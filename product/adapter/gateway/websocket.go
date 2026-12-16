package productgateway

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/shell-echo/sandbox/gateway"
)

const revokedCloseGraceTimeout = 250 * time.Millisecond

type webSocketStream struct {
	connection    *websocket.Conn
	maxFrameBytes int64
	revoked       atomic.Bool
	closeOnce     sync.Once
	closeErr      error
}

func (s *webSocketStream) closeRevoked() {
	s.revoked.Store(true)
	_ = s.Close(context.Background())
}

func (s *webSocketStream) Receive(ctx context.Context) (gateway.Frame, error) {
	messageType, payload, err := s.connection.Read(ctx)
	if err != nil {
		return gateway.Frame{}, err
	}
	if int64(len(payload)) > s.maxFrameBytes {
		return gateway.Frame{}, websocket.ErrMessageTooBig
	}
	if messageType != websocket.MessageBinary {
		return gateway.Frame{}, errors.New("product terminal requires binary frames")
	}
	return gateway.Frame{Type: gateway.BinaryFrame, Payload: append([]byte(nil), payload...)}, nil
}

func (s *webSocketStream) Send(ctx context.Context, frame gateway.Frame) error {
	if frame.Type != gateway.BinaryFrame || int64(len(frame.Payload)) > s.maxFrameBytes {
		return errors.New("invalid product terminal frame")
	}
	return s.connection.Write(ctx, websocket.MessageBinary, append([]byte(nil), frame.Payload...))
}

func (s *webSocketStream) Close(context.Context) error {
	s.closeOnce.Do(func() {
		if s.revoked.Load() {
			// Send RFC 6455 policy-violation close frame so browser/SDK clients can
			// distinguish authority revocation from a generic network drop, bounded
			// by a short force-close fallback so unresponsive peers cannot stall teardown.
			fallback := time.AfterFunc(revokedCloseGraceTimeout, func() {
				_ = s.connection.CloseNow()
			})
			s.closeErr = s.connection.Close(websocket.StatusPolicyViolation, "authority revoked")
			fallback.Stop()
			return
		}
		s.closeErr = s.connection.CloseNow()
	})
	return s.closeErr
}

var _ gateway.Stream = (*webSocketStream)(nil)

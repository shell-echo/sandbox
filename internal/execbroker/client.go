package execbroker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// cancelDrainTimeout bounds how long Client waits for the broker to confirm
	// process-group termination after sending FrameCancel before returning
	// ctx.Err() directly.
	cancelDrainTimeout = 500 * time.Millisecond

	// streamQueueDepth bounds buffered unread output frames per streaming RPC
	// so a slow consumer never stalls unrelated multiplexed RPCs indefinitely.
	streamQueueDepth = 64
)

type streamEvent struct {
	frameType FrameType
	payload   []byte
}

type pendingCall struct {
	streaming bool
	pongCh    chan struct{}
	resultCh  chan callOutcome
	streamCh  chan streamEvent
	stopCh    chan struct{}
	stopOnce  sync.Once
}

func (p *pendingCall) stop() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
}

type callOutcome struct {
	resp ExecResponse
	err  error
}

// Client multiplexes concurrent Ping, Exec, ExecStream, and Cancel RPCs over a
// single persistent io.ReadWriteCloser connected to an execbroker.Server.
type Client struct {
	rw io.ReadWriteCloser

	writeMu sync.Mutex
	nextID  atomic.Uint32

	mu      sync.Mutex
	pending map[uint32]*pendingCall

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  atomic.Pointer[error]

	lastActivity atomic.Int64
}

// NewClient wraps rw and starts the background demultiplexing reader loop.
func NewClient(rw io.ReadWriteCloser) *Client {
	c := &Client{
		rw:      rw,
		pending: make(map[uint32]*pendingCall),
		closed:  make(chan struct{}),
	}
	c.touch()
	go c.readLoop()
	return c
}

func (c *Client) touch() {
	c.lastActivity.Store(time.Now().UnixNano())
}

// LastUsed returns the timestamp of the most recent RPC activity.
func (c *Client) LastUsed() time.Time {
	return time.Unix(0, c.lastActivity.Load())
}

// Done returns a channel that is closed when the underlying transport closes.
func (c *Client) Done() <-chan struct{} {
	return c.closed
}

// Alive reports whether the underlying transport is still open.
func (c *Client) Alive() bool {
	select {
	case <-c.closed:
		return false
	default:
		return true
	}
}

// Close closes the underlying transport and wakes all pending RPC callers.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.setCloseErr(ErrClosed)
		err = c.rw.Close()
		close(c.closed)
		c.failAllPending()
	})
	return err
}

func (c *Client) setCloseErr(err error) {
	if err == nil {
		err = ErrClosed
	}
	c.closeErr.CompareAndSwap(nil, &err)
}

func (c *Client) transportErr() error {
	if p := c.closeErr.Load(); p != nil && *p != nil {
		return *p
	}
	return ErrClosed
}

func (c *Client) writeFrame(f Frame) error {
	if !c.Alive() {
		return c.transportErr()
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.Alive() {
		return c.transportErr()
	}
	err := WriteFrame(c.rw, f)
	if err != nil {
		c.abortTransport(fmt.Errorf("%w: %v", ErrClosed, err))
		return c.transportErr()
	}
	return nil
}

func (c *Client) abortTransport(err error) {
	c.closeOnce.Do(func() {
		c.setCloseErr(err)
		_ = c.rw.Close()
		close(c.closed)
		c.failAllPending()
	})
}

func (c *Client) failAllPending() {
	c.mu.Lock()
	calls := make([]*pendingCall, 0, len(c.pending))
	for id, call := range c.pending {
		calls = append(calls, call)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	for _, call := range calls {
		call.stop()
	}
}

func (c *Client) registerCall(call *pendingCall) (uint32, error) {
	reqID := c.nextID.Add(1)
	if reqID == 0 {
		reqID = c.nextID.Add(1)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.Alive() {
		return 0, c.transportErr()
	}
	c.pending[reqID] = call
	return reqID, nil
}

func (c *Client) removeCall(reqID uint32) {
	c.mu.Lock()
	call, ok := c.pending[reqID]
	delete(c.pending, reqID)
	c.mu.Unlock()
	if ok {
		call.stop()
	}
}

func (c *Client) lookupCall(reqID uint32) *pendingCall {
	c.mu.Lock()
	call := c.pending[reqID]
	c.mu.Unlock()
	return call
}

func (c *Client) readLoop() {
	reader := bufio.NewReaderSize(c.rw, 32<<10)
	for {
		frame, err := ReadFrame(reader)
		if err != nil {
			c.abortTransport(fmt.Errorf("%w: %v", ErrClosed, err))
			return
		}
		c.touch()
		call := c.lookupCall(frame.ReqID)
		if call == nil {
			continue
		}
		switch frame.Type {
		case FramePong:
			if call.pongCh != nil {
				select {
				case call.pongCh <- struct{}{}:
				default:
				}
			}
		case FrameStdout, FrameStderr:
			if call.streaming && call.streamCh != nil {
				ev := streamEvent{frameType: frame.Type, payload: frame.Payload}
				select {
				case call.streamCh <- ev:
				case <-call.stopCh:
				case <-c.closed:
					return
				}
			}
		case FrameExecResult:
			var resp ExecResponse
			if uErr := json.Unmarshal(frame.Payload, &resp); uErr != nil {
				c.deliverOutcome(call, callOutcome{err: fmt.Errorf("%w: decode exec result: %v", ErrProtocol, uErr)})
				continue
			}
			c.deliverOutcome(call, callOutcome{resp: resp})
		case FrameError:
			var ep ErrorPayload
			msg := "execbroker server error"
			if uErr := json.Unmarshal(frame.Payload, &ep); uErr == nil && ep.Message != "" {
				msg = ep.Message
			}
			var mapped error
			if ep.Code == "too_many_inflight" {
				mapped = fmt.Errorf("%w: %s", ErrTooManyInflight, msg)
			} else {
				mapped = errors.New(msg)
			}
			c.deliverOutcome(call, callOutcome{err: mapped})
		}
	}
}

func (c *Client) deliverOutcome(call *pendingCall, outcome callOutcome) {
	if call.streaming && call.streamCh != nil {
		// Enqueue final outcome into streamCh so all prior stdout/stderr chunks
		// are flushed in order before the caller observes completion.
		payload, _ := json.Marshal(outcome.resp)
		ev := streamEvent{frameType: FrameExecResult, payload: payload}
		if outcome.err != nil {
			select {
			case call.resultCh <- outcome:
			default:
			}
			call.stop()
			return
		}
		select {
		case call.streamCh <- ev:
		case <-call.stopCh:
		case <-c.closed:
		}
		return
	}
	select {
	case call.resultCh <- outcome:
	default:
	}
}

// Ping verifies broker liveness over the persistent stream.
func (c *Client) Ping(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c.touch()
	call := &pendingCall{
		pongCh: make(chan struct{}, 1),
		stopCh: make(chan struct{}),
	}
	reqID, err := c.registerCall(call)
	if err != nil {
		return err
	}
	defer c.removeCall(reqID)

	if err := c.writeFrame(Frame{Type: FramePing, ReqID: reqID}); err != nil {
		return err
	}
	select {
	case <-call.pongCh:
		c.touch()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closed:
		return c.transportErr()
	}
}

// Exec runs a non-interactive command and returns its bounded stdout, stderr,
// and exit code. Canceling ctx sends FrameCancel so the broker kills -pgid.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (ExecResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := req.Validate(); err != nil {
		return ExecResponse{}, err
	}
	c.touch()
	defer c.touch()

	call := &pendingCall{
		resultCh: make(chan callOutcome, 1),
		stopCh:   make(chan struct{}),
	}
	reqID, err := c.registerCall(call)
	if err != nil {
		return ExecResponse{}, err
	}
	defer c.removeCall(reqID)

	frame, err := marshalJSONFrame(FrameExec, reqID, req)
	if err != nil {
		return ExecResponse{}, err
	}
	if err := c.writeFrame(frame); err != nil {
		return ExecResponse{}, err
	}

	select {
	case outcome := <-call.resultCh:
		if outcome.err != nil {
			return ExecResponse{}, outcome.err
		}
		return outcome.resp, nil
	case <-c.closed:
		return ExecResponse{}, c.transportErr()
	case <-ctx.Done():
		_ = c.writeFrame(Frame{Type: FrameCancel, ReqID: reqID})
		// Wait briefly for the server to confirm process-group termination so
		// callers observe reaped subprocesses right after cancellation.
		timer := time.NewTimer(cancelDrainTimeout)
		defer timer.Stop()
		select {
		case <-call.resultCh:
		case <-c.closed:
		case <-timer.C:
		}
		return ExecResponse{}, ctx.Err()
	}
}

// ExecStream runs a non-interactive command and writes stdout and stderr chunks
// directly to the supplied writers in arrival order. Canceling ctx sends
// FrameCancel so the broker terminates the process group (-pgid).
func (c *Client) ExecStream(ctx context.Context, req ExecRequest, stdout, stderr io.Writer) (ExecResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := req.Validate(); err != nil {
		return ExecResponse{}, err
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	c.touch()
	defer c.touch()

	call := &pendingCall{
		streaming: true,
		resultCh:  make(chan callOutcome, 1),
		streamCh:  make(chan streamEvent, streamQueueDepth),
		stopCh:    make(chan struct{}),
	}
	reqID, err := c.registerCall(call)
	if err != nil {
		return ExecResponse{}, err
	}
	defer c.removeCall(reqID)

	frame, err := marshalJSONFrame(FrameExecStream, reqID, req)
	if err != nil {
		return ExecResponse{}, err
	}
	if err := c.writeFrame(frame); err != nil {
		return ExecResponse{}, err
	}

	for {
		select {
		case ev := <-call.streamCh:
			switch ev.frameType {
			case FrameStdout:
				if len(ev.payload) > 0 {
					if _, wErr := stdout.Write(ev.payload); wErr != nil {
						_ = c.writeFrame(Frame{Type: FrameCancel, ReqID: reqID})
						return ExecResponse{}, wErr
					}
				}
			case FrameStderr:
				if len(ev.payload) > 0 {
					if _, wErr := stderr.Write(ev.payload); wErr != nil {
						_ = c.writeFrame(Frame{Type: FrameCancel, ReqID: reqID})
						return ExecResponse{}, wErr
					}
				}
			case FrameExecResult:
				var resp ExecResponse
				if uErr := json.Unmarshal(ev.payload, &resp); uErr != nil {
					return ExecResponse{}, fmt.Errorf("%w: decode stream exec result: %v", ErrProtocol, uErr)
				}
				return resp, nil
			}
		case outcome := <-call.resultCh:
			if outcome.err != nil {
				return ExecResponse{}, outcome.err
			}
			return outcome.resp, nil
		case <-c.closed:
			return ExecResponse{}, c.transportErr()
		case <-ctx.Done():
			_ = c.writeFrame(Frame{Type: FrameCancel, ReqID: reqID})
			// Drain briefly until final FrameExecResult arrives or grace expires.
			timer := time.NewTimer(cancelDrainTimeout)
			defer timer.Stop()
		drain:
			for {
				select {
				case ev := <-call.streamCh:
					if ev.frameType == FrameExecResult {
						break drain
					}
				case <-call.resultCh:
					break drain
				case <-c.closed:
					break drain
				case <-timer.C:
					break drain
				}
			}
			return ExecResponse{}, ctx.Err()
		}
	}
}

// Package rpc implements bounded, context-aware framed JSON-RPC over a single
// one-time UDS connection between supervisor and worker.
//
// Design properties:
//   - Bounded asynchronous send queue with per-write deadline so a stalled peer
//     can never block cancel/lookup/status callers past their context deadline.
//   - Strict JSON decoding (DisallowUnknownFields) and bounded frame size.
//   - Connection-scoped lifecycle: EOF or write failure wakes all pending calls.
package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	podexec "github.com/shell-echo/sandbox/podruntime/exec"
)

const (
	MaxFrameBytes       = 4 << 20 // 4 MiB per JSON-RPC frame
	MaxStreamChunkBytes = 64 << 10
	DefaultSendQueue    = 64
	DefaultWriteWait    = 5 * time.Second
)

type WorkerStatus struct {
	BootGeneration string `json:"boot_generation"`
	CleanupPending bool   `json:"cleanup_pending"`
	Quarantined    bool   `json:"quarantined"`
	QuarantineWhy  string `json:"quarantine_why,omitempty"`
}

// StreamChunk carries one incremental stdout/stderr slice emitted by op="exec_stream".
type StreamChunk struct {
	Stream string `json:"stream"` // "stdout" | "stderr"
	Data   []byte `json:"data"`
}

type Request struct {
	ID          string           `json:"id"`
	Op          string           `json:"op"` // "exec" | "exec_stream" | "cancel" | "lookup" | "status"
	ExecReq     *podexec.Request `json:"exec_req,omitempty"`
	OperationID string           `json:"operation_id,omitempty"`
}

type Response struct {
	ID      string          `json:"id"`
	Chunk   *StreamChunk    `json:"chunk,omitempty"`
	Result  *podexec.Result `json:"result,omitempty"`
	Status  *WorkerStatus   `json:"status,omitempty"`
	ErrCode string          `json:"err_code,omitempty"`
	ErrMsg  string          `json:"err_msg,omitempty"`
}

func errorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, podexec.ErrInvalidRequest):
		return "invalid_request"
	case errors.Is(err, podexec.ErrPayloadMismatch):
		return "payload_mismatch"
	case errors.Is(err, podexec.ErrBusy):
		return "busy"
	case errors.Is(err, podexec.ErrQuarantined):
		return "quarantined"
	case errors.Is(err, podexec.ErrStatePersist):
		return "state_persist_failed"
	default:
		return "internal"
	}
}

func errorFromCode(code, msg string) error {
	switch code {
	case "":
		return nil
	case "invalid_request":
		return fmt.Errorf("%w: %s", podexec.ErrInvalidRequest, msg)
	case "payload_mismatch":
		return fmt.Errorf("%w: %s", podexec.ErrPayloadMismatch, msg)
	case "busy":
		return fmt.Errorf("%w: %s", podexec.ErrBusy, msg)
	case "quarantined":
		return fmt.Errorf("%w: %s", podexec.ErrQuarantined, msg)
	case "state_persist_failed":
		return fmt.Errorf("%w: %s", podexec.ErrStatePersist, msg)
	default:
		return errors.New(msg)
	}
}

func decodeStrictFrame(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// Client multiplexes concurrent supervisor -> worker RPC calls over a single
// UDS net.Conn using a bounded send queue with write deadlines.
type Client struct {
	conn      net.Conn
	writeWait time.Duration
	nextID    atomic.Uint64
	sendCh    chan []byte

	mu            sync.Mutex
	closed        bool
	pending       map[string]chan Response
	streamPending map[string]func(StreamChunk)
	done          chan struct{}
}

func NewClient(conn net.Conn) *Client {
	c := &Client{
		conn:          conn,
		writeWait:     DefaultWriteWait,
		sendCh:        make(chan []byte, DefaultSendQueue),
		pending:       make(map[string]chan Response),
		streamPending: make(map[string]func(StreamChunk)),
		done:          make(chan struct{}),
	}
	go c.writeLoop()
	go c.readLoop()
	return c
}

// Done returns a channel closed when the underlying worker connection closes.
func (c *Client) Done() <-chan struct{} { return c.done }

func (c *Client) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case frame := <-c.sendCh:
			_ = c.conn.SetWriteDeadline(time.Now().Add(c.writeWait))
			if _, err := c.conn.Write(frame); err != nil {
				_ = c.conn.Close()
				return
			}
			_ = c.conn.SetWriteDeadline(time.Time{})
		}
	}
}

func (c *Client) readLoop() {
	defer func() {
		c.mu.Lock()
		c.closed = true
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		clear(c.streamPending)
		c.mu.Unlock()
		close(c.done)
	}()

	scanner := bufio.NewScanner(c.conn)
	scanner.Buffer(make([]byte, 64<<10), MaxFrameBytes)
	for scanner.Scan() {
		var resp Response
		if err := decodeStrictFrame(scanner.Bytes(), &resp); err != nil {
			// Malformed protocol frame: close connection fail-closed so pending calls wake immediately.
			_ = c.conn.Close()
			return
		}
		if resp.Chunk != nil {
			c.mu.Lock()
			cb := c.streamPending[resp.ID]
			c.mu.Unlock()
			if cb != nil {
				cb(*resp.Chunk)
			}
			continue
		}
		c.mu.Lock()
		ch, ok := c.pending[resp.ID]
		if ok {
			delete(c.pending, resp.ID)
		}
		delete(c.streamPending, resp.ID)
		c.mu.Unlock()
		if ok {
			ch <- resp
		}
	}
}

func (c *Client) Call(ctx context.Context, req Request) (Response, error) {
	return c.callWithStream(ctx, req, nil)
}

// CallExecStream invokes op="exec_stream", delivering each incremental
// stdout/stderr frame to onChunk before returning the terminal Response.
func (c *Client) CallExecStream(ctx context.Context, execReq podexec.Request, onChunk func(StreamChunk)) (Response, error) {
	reqCopy := execReq
	return c.callWithStream(ctx, Request{Op: "exec_stream", ExecReq: &reqCopy}, onChunk)
}

func (c *Client) callWithStream(ctx context.Context, req Request, onChunk func(StreamChunk)) (Response, error) {
	id := fmt.Sprintf("rpc-%d", c.nextID.Add(1))
	req.ID = id

	raw, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if len(raw) >= MaxFrameBytes {
		return Response{}, fmt.Errorf("%w: rpc request exceeds %d bytes", podexec.ErrInvalidRequest, MaxFrameBytes)
	}
	raw = append(raw, '\n')

	ch := make(chan Response, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Response{}, errors.New("worker rpc connection closed")
	}
	c.pending[id] = ch
	if onChunk != nil {
		c.streamPending[id] = onChunk
	}
	c.mu.Unlock()

	// Context-aware bounded send queue: a stalled peer never blocks callers past ctx.Done().
	select {
	case c.sendCh <- raw:
	case <-c.done:
		c.removePending(id)
		return Response{}, errors.New("worker rpc connection closed")
	case <-ctx.Done():
		c.removePending(id)
		return Response{}, ctx.Err()
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return Response{}, errors.New("worker rpc connection closed during call")
		}
		return resp, errorFromCode(resp.ErrCode, resp.ErrMsg)
	case <-ctx.Done():
		c.removePending(id)
		return Response{}, ctx.Err()
	}
}

func (c *Client) removePending(id string) {
	c.mu.Lock()
	delete(c.pending, id)
	delete(c.streamPending, id)
	c.mu.Unlock()
}

func (c *Client) Close() error {
	return c.conn.Close()
}

// Serve reads strict JSON-RPC frames on conn and dispatches them concurrently
// against runner using a bounded worker semaphore so cancel/lookup/status stay
// responsive even while an exec is running.
func Serve(ctx context.Context, conn net.Conn, runner *podexec.Runner) error {
	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	go func() {
		<-connCtx.Done()
		_ = conn.Close()
	}()

	var writeMu sync.Mutex
	send := func(resp Response) {
		raw, err := json.Marshal(resp)
		if err != nil {
			return
		}
		raw = append(raw, '\n')
		writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(DefaultWriteWait))
		if _, wErr := conn.Write(raw); wErr != nil {
			cancelConn()
		}
		_ = conn.SetWriteDeadline(time.Time{})
		writeMu.Unlock()
	}

	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64<<10), MaxFrameBytes)

scanLoop:
	for scanner.Scan() {
		var req Request
		if err := decodeStrictFrame(scanner.Bytes(), &req); err != nil {
			send(Response{ErrCode: "invalid_request", ErrMsg: "malformed rpc frame"})
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-connCtx.Done():
			break scanLoop
		}
		wg.Add(1)
		go func(r Request) {
			defer func() {
				<-sem
				wg.Done()
			}()
			resp := Response{ID: r.ID}
			switch r.Op {
			case "exec":
				if r.ExecReq == nil {
					resp.ErrCode = "invalid_request"
					resp.ErrMsg = "exec_req is required"
				} else {
					res, err := runner.Execute(connCtx, *r.ExecReq)
					if err != nil {
						resp.ErrCode = errorCode(err)
						resp.ErrMsg = err.Error()
					} else {
						resp.Result = &res
					}
				}
			case "exec_stream":
				if r.ExecReq == nil {
					resp.ErrCode = "invalid_request"
					resp.ErrMsg = "exec_req is required"
				} else {
					res, err := runner.ExecuteStream(connCtx, *r.ExecReq, func(stream string, p []byte) {
						for len(p) > 0 {
							n := min(len(p), MaxStreamChunkBytes)
							chunkData := make([]byte, n)
							copy(chunkData, p[:n])
							send(Response{
								ID: r.ID,
								Chunk: &StreamChunk{
									Stream: stream,
									Data:   chunkData,
								},
							})
							p = p[n:]
						}
					})
					if err != nil {
						resp.ErrCode = errorCode(err)
						resp.ErrMsg = err.Error()
					} else {
						resp.Result = &res
					}
				}
			case "cancel":
				if err := runner.Cancel(r.OperationID); err != nil {
					resp.ErrCode = errorCode(err)
					resp.ErrMsg = err.Error()
				}
			case "lookup":
				res := runner.Lookup(r.OperationID)
				resp.Result = &res
			case "status":
				q, why := runner.IsQuarantined()
				resp.Status = &WorkerStatus{
					BootGeneration: runner.BootGeneration(),
					CleanupPending: runner.CleanupPending(),
					Quarantined:    q,
					QuarantineWhy:  why,
				}
			default:
				resp.ErrCode = "invalid_request"
				resp.ErrMsg = "unknown rpc op"
			}
			send(resp)
		}(req)
	}

	cancelConn()
	wg.Wait()
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

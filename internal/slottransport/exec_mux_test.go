package slottransport

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
)

func TestExecMuxTransportPoolingSingleFlightAndInstantRevocation(t *testing.T) {
	var openCount atomic.Int32
	var srvMu sync.Mutex
	var servers []*MuxSession

	tr, err := NewExecMuxTransport(ExecMuxConfig{
		Opener: func(_ context.Context, ep Target) (io.ReadWriteCloser, error) {
			openCount.Add(1)
			cRW, sRW := newBidirectionalPipe()
			srv, err := NewMuxServer(sRW, MuxConfig{}, func(slotGen uint64, _ string) (func(*MuxStream), error) {
				if slotGen != ep.SlotGeneration {
					return nil, ErrGenerationMismatch
				}
				return func(st *MuxStream) {
					_, _ = io.Copy(st, st)
					_ = st.CloseWrite()
				}, nil
			})
			if err != nil {
				return nil, err
			}
			srvMu.Lock()
			servers = append(servers, srv)
			srvMu.Unlock()
			return cRW, nil
		},
	})
	if err != nil {
		t.Fatalf("NewExecMuxTransport: %v", err)
	}
	defer func() {
		_ = tr.Close()
		srvMu.Lock()
		for _, s := range servers {
			_ = s.Close()
		}
		srvMu.Unlock()
	}()

	ep := Target{SlotID: "slot-vscode-1", SlotGeneration: 2, ServiceTarget: DefaultContainerWebSocketPath}

	// 1. 10 concurrent DialStream calls MUST coalesce onto 1 persistent exec attach!
	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, dErr := tr.DialStream(context.Background(), ep)
			if dErr != nil {
				errCh <- dErr
				return
			}
			defer conn.Close()
			if _, wErr := conn.Write([]byte("ping")); wErr != nil {
				errCh <- wErr
				return
			}
			buf := make([]byte, 4)
			if _, rErr := io.ReadFull(conn, buf); rErr != nil {
				errCh <- rErr
				return
			}
			if string(buf) != "ping" {
				errCh <- errors.New("echo mismatch")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
	if got := openCount.Load(); got != 1 {
		t.Fatalf("expected single-flight exec attach count=1, got %d", got)
	}

	// 2. Open a live stream, then RevokeSlot -> stream breaks immediately AND
	// subsequent dials for the revoked generation fail closed with ErrSlotRevoked.
	liveConn, err := tr.DialStream(context.Background(), ep)
	if err != nil {
		t.Fatalf("DialStream live: %v", err)
	}
	tr.RevokeSlot("slot-vscode-1", 2)

	var one [1]byte
	if _, err := liveConn.Read(one[:]); err == nil {
		t.Fatal("expected live mux stream to close immediately after RevokeSlot")
	}
	if _, err := tr.DialStream(context.Background(), ep); !errors.Is(err, ErrSlotRevoked) {
		t.Fatalf("expected ErrSlotRevoked after revocation, got %v", err)
	}

	// 3. Newer generation on the same slotID still works (generation-scoped revocation).
	epGen3 := Target{SlotID: "slot-vscode-1", SlotGeneration: 3, ServiceTarget: DefaultContainerWebSocketPath}
	if err := tr.ProbeReady(context.Background(), epGen3); err != nil {
		t.Fatalf("ProbeReady gen3 failed: %v", err)
	}
	if got := openCount.Load(); got != 2 {
		t.Fatalf("expected 2 total exec opens across gen2+gen3, got %d", got)
	}
}

func TestExecMuxTransportDecouplesSharedSessionFromTransientCallerCtx(t *testing.T) {
	var openCount atomic.Int32
	var srvMu sync.Mutex
	var servers []*MuxSession

	tr, err := NewExecMuxTransport(ExecMuxConfig{
		Opener: func(openCtx context.Context, ep Target) (io.ReadWriteCloser, error) {
			openCount.Add(1)
			cRW, sRW := newBidirectionalPipe()
			go func() {
				<-openCtx.Done()
				_ = cRW.Close()
				_ = sRW.Close()
			}()
			srv, err := NewMuxServer(sRW, MuxConfig{}, func(slotGen uint64, _ string) (func(*MuxStream), error) {
				if slotGen != ep.SlotGeneration {
					return nil, ErrGenerationMismatch
				}
				return func(st *MuxStream) {
					_, _ = io.Copy(st, st)
					_ = st.CloseWrite()
				}, nil
			})
			if err != nil {
				return nil, err
			}
			srvMu.Lock()
			servers = append(servers, srv)
			srvMu.Unlock()
			return cRW, nil
		},
	})
	if err != nil {
		t.Fatalf("NewExecMuxTransport: %v", err)
	}
	defer func() {
		_ = tr.Close()
		srvMu.Lock()
		for _, s := range servers {
			_ = s.Close()
		}
		srvMu.Unlock()
	}()

	ep := Target{SlotID: "slot-h06", SlotGeneration: 1, ServiceTarget: DefaultContainerWebSocketPath}

	// Caller 1 opens the shared session with a short-lived request ctx and immediately cancels it.
	caller1Ctx, cancel1 := context.WithCancel(context.Background())
	c1, err := tr.DialStream(caller1Ctx, ep)
	if err != nil {
		t.Fatalf("caller 1 DialStream: %v", err)
	}
	cancel1()
	_ = c1.Close()

	// Caller 2 MUST reuse the live shared MuxSession without reopening (H06)!
	c2, err := tr.DialStream(context.Background(), ep)
	if err != nil {
		t.Fatalf("caller 2 DialStream after caller 1 cancel: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write([]byte("alive")); err != nil {
		t.Fatalf("caller 2 Write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "alive" {
		t.Fatalf("caller 2 Read = %q err=%v", string(buf), err)
	}
	if got := openCount.Load(); got != 1 {
		t.Fatalf("shared session was unexpectedly killed & reopened: openCount=%d, want 1", got)
	}
}

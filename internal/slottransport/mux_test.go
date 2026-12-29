package slottransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type pipePair struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipePair) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipePair) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipePair) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func newBidirectionalPipe() (io.ReadWriteCloser, io.ReadWriteCloser) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	return &pipePair{r: s2cR, w: c2sW}, &pipePair{r: c2sR, w: s2cW}
}

func TestMuxConcurrentLargeStreamsFlowControlAndDeadlines(t *testing.T) {
	clientRW, serverRW := newBidirectionalPipe()

	srv, err := NewMuxServer(serverRW, MuxConfig{MaxStreams: 64, InitialWindow: 128 << 10}, func(slotGen uint64, target string) (func(*MuxStream), error) {
		if slotGen != 7 {
			return nil, fmt.Errorf("%w: got %d want 7", ErrGenerationMismatch, slotGen)
		}
		if target == "deny" {
			return nil, ErrTargetDenied
		}
		return func(st *MuxStream) {
			defer st.Close()
			if target == "stall" {
				<-st.session.Done()
				return
			}
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		}, nil
	})
	if err != nil {
		t.Fatalf("NewMuxServer: %v", err)
	}
	defer srv.Close()

	cli, err := NewMuxClient(clientRW, MuxConfig{MaxStreams: 64, InitialWindow: 128 << 10})
	if err != nil {
		t.Fatalf("NewMuxClient: %v", err)
	}
	defer cli.Close()

	ctx := context.Background()
	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// 1. Stale generation and denied target MUST fail closed.
	if _, err := cli.OpenStream(ctx, 6, "echo"); err == nil || !strings.Contains(err.Error(), "generation") {
		t.Fatalf("expected generation mismatch error, got %v", err)
	}
	if _, err := cli.OpenStream(ctx, 7, "deny"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected target denied error, got %v", err)
	}

	// 2. 16 concurrent streams each round-tripping 384 KiB (>3x initial window)
	// proves window credit replenishment and zero corruption under -race.
	const numStreams = 16
	const payloadSize = 384 << 10
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := make([]byte, payloadSize)
			_, _ = rand.Read(payload)
			wantSum := sha256.Sum256(payload)

			st, oErr := cli.OpenStream(ctx, 7, "echo")
			if oErr != nil {
				errCh <- fmt.Errorf("stream %d open: %w", idx, oErr)
				return
			}
			defer st.Close()

			writeDone := make(chan error, 1)
			go func() {
				if _, wErr := st.Write(payload); wErr != nil {
					writeDone <- wErr
					return
				}
				writeDone <- st.CloseWrite()
			}()

			got, rErr := io.ReadAll(st)
			if rErr != nil {
				errCh <- fmt.Errorf("stream %d read: %w", idx, rErr)
				return
			}
			if wErr := <-writeDone; wErr != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, wErr)
				return
			}
			if sha256.Sum256(got) != wantSum {
				errCh <- fmt.Errorf("stream %d sha256 mismatch (len=%d)", idx, len(got))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// 3. Read deadline wakes up blocked Read cleanly with net.Error Timeout()=true.
	stalled, err := cli.OpenStream(ctx, 7, "stall")
	if err != nil {
		t.Fatalf("OpenStream(stall): %v", err)
	}
	defer stalled.Close()
	_ = stalled.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	var one [1]byte
	_, err = stalled.Read(one[:])
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}
}

func TestMuxWorksWithStandardHTTPTransport(t *testing.T) {
	clientRW, serverRW := newBidirectionalPipe()

	listenerCh := make(chan net.Conn, 16)
	ln := &chanListener{ch: listenerCh, done: make(chan struct{})}
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Echo-Path", r.URL.Path)
			_, _ = w.Write(bytes.ToUpper(body))
		}),
	}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() {
		ln.Close()
		_ = httpSrv.Close()
	}()

	srv, err := NewMuxServer(serverRW, MuxConfig{}, func(slotGen uint64, _ string) (func(*MuxStream), error) {
		if slotGen != 3 {
			return nil, ErrGenerationMismatch
		}
		return func(st *MuxStream) {
			c1, c2 := net.Pipe()
			select {
			case listenerCh <- c1:
			case <-ln.done:
				_ = c1.Close()
				_ = c2.Close()
				return
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(c2, st); _ = c2.Close() }()
			go func() { defer wg.Done(); _, _ = io.Copy(st, c2); _ = st.CloseWrite() }()
			wg.Wait()
		}, nil
	})
	if err != nil {
		t.Fatalf("NewMuxServer: %v", err)
	}
	defer srv.Close()

	cli, err := NewMuxClient(clientRW, MuxConfig{})
	if err != nil {
		t.Fatalf("NewMuxClient: %v", err)
	}
	defer cli.Close()

	httpCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return cli.OpenStream(ctx, 3, DefaultContainerWebSocketPath)
			},
		},
	}
	resp, err := httpCli.Post("http://slot.local/hello", "text/plain", strings.NewReader("sandbox mux works"))
	if err != nil {
		t.Fatalf("HTTP over mux failed: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Echo-Path") != "/hello" || string(raw) != "SANDBOX MUX WORKS" {
		t.Fatalf("unexpected HTTP response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Echo-Path"), string(raw))
	}
}

func TestMuxPingFailsOnShutdownAndCloseWakesBlockedPeerWriter(t *testing.T) {
	clientRW, serverRW := newBidirectionalPipe()
	writerDone := make(chan error, 1)

	srv, err := NewMuxServer(serverRW, MuxConfig{InitialWindow: 64 << 10}, func(slotGen uint64, target string) (func(*MuxStream), error) {
		return func(st *MuxStream) {
			defer st.Close()
			// Write 256 KiB (4x 64 KiB window) while client never reads -> blocks in sendCond.Wait().
			_, wErr := st.Write(make([]byte, 256<<10))
			writerDone <- wErr
		}, nil
	})
	if err != nil {
		t.Fatalf("NewMuxServer: %v", err)
	}
	cli, err := NewMuxClient(clientRW, MuxConfig{InitialWindow: 64 << 10})
	if err != nil {
		t.Fatalf("NewMuxClient: %v", err)
	}
	defer cli.Close()

	st, err := cli.OpenStream(context.Background(), 1, "flood")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	// Give peer writer a brief moment to fill the 4 KiB window and park in Wait.
	time.Sleep(30 * time.Millisecond)
	// Closing unread client stream MUST send RST and immediately wake peer writer!
	_ = st.Close()
	select {
	case wErr := <-writerDone:
		if wErr == nil {
			t.Fatal("expected peer Write to fail after unread client Close sent RST")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer writer remained deadlocked in sendCond.Wait() after client stream Close")
	}

	// Closing server MUST make subsequent cli.Ping fail with non-nil error (never nil!).
	_ = srv.Close()
	pingCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := cli.Ping(pingCtx); err == nil {
		t.Fatal("expected Ping to return non-nil error after session shutdown, got nil")
	}
}

type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}
func (l *chanListener) Addr() net.Addr { return muxAddr("chan://listener") }

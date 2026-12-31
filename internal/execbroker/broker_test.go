package execbroker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func startPipeBroker(t *testing.T, cfg ServerConfig) (*Client, context.CancelFunc, <-chan error) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	srv := NewServer(serverConn, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx)
	}()
	cli := NewClient(clientConn)
	t.Cleanup(func() {
		_ = cli.Close()
		cancel()
		_ = serverConn.Close()
		select {
		case <-srvDone:
		case <-time.After(3 * time.Second):
			t.Errorf("broker server did not shut down within 3s")
		}
	})
	return cli, cancel, srvDone
}

func TestBrokerPingExecAndExitCode(t *testing.T) {
	cli, _, _ := startPipeBroker(t, ServerConfig{})
	ctx := context.Background()

	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	tmpDir := t.TempDir()
	res, err := cli.Exec(ctx, ExecRequest{
		Command: `printf 'out:%s:%s' "$FOO" "$(pwd -P)" && printf 'err-line' >&2 && exit 7`,
		Cwd:     tmpDir,
		Env:     []string{"FOO=bar-val"},
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	realTmp, _ := filepath.EvalSymlinks(tmpDir)
	wantOut := "out:bar-val:" + realTmp
	if res.ExitCode != 7 || string(res.Stdout) != wantOut || string(res.Stderr) != "err-line" {
		t.Fatalf("Exec = %+v (stdout=%q stderr=%q), want exit=7 stdout=%q stderr=%q",
			res, string(res.Stdout), string(res.Stderr), wantOut, "err-line")
	}
	if res.Canceled || res.TimedOut || res.StdoutTruncated || res.StderrTruncated {
		t.Fatalf("unexpected flags on ExecResponse: %+v", res)
	}
}

func TestBrokerExecBoundedOutputAndTimeout(t *testing.T) {
	cli, _, _ := startPipeBroker(t, ServerConfig{})
	ctx := context.Background()

	// Bounded output truncation without blocking subprocess pipe writes.
	res, err := cli.Exec(ctx, ExecRequest{
		Command:        `head -c 4096 /dev/zero | tr '\0' 'A'`,
		MaxOutputBytes: 128,
	})
	if err != nil {
		t.Fatalf("Exec bounded: %v", err)
	}
	if res.ExitCode != 0 || len(res.Stdout) != 128 || !res.StdoutTruncated {
		t.Fatalf("bounded Exec = exit:%d len:%d trunc:%v", res.ExitCode, len(res.Stdout), res.StdoutTruncated)
	}

	// Server-side timeout kills process group and sets TimedOut=true.
	tRes, err := cli.Exec(ctx, ExecRequest{
		Command:       "sleep 30",
		TimeoutMillis: 120,
	})
	if err != nil {
		t.Fatalf("Exec timeout: %v", err)
	}
	if !tRes.TimedOut || tRes.ExitCode == 0 {
		t.Fatalf("expected TimedOut=true and non-zero exit code, got %+v", tRes)
	}
}

func TestBrokerExecStreamMultiplexedConcurrent(t *testing.T) {
	cli, _, _ := startPipeBroker(t, ServerConfig{MaxConcurrent: 8})
	ctx := context.Background()

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var stdout, stderr bytes.Buffer
			res, err := cli.ExecStream(ctx, ExecRequest{
				Command: fmt.Sprintf(`printf 'chunk-1-%d\n'; sleep 0.02; printf 'chunk-2-%d\n'; printf 'e-%d' >&2; exit %d`, idx, idx, idx, idx),
			}, &stdout, &stderr)
			if err != nil {
				errs <- fmt.Errorf("worker %d ExecStream: %w", idx, err)
				return
			}
			wantOut := fmt.Sprintf("chunk-1-%d\nchunk-2-%d\n", idx, idx)
			wantErr := fmt.Sprintf("e-%d", idx)
			if res.ExitCode != idx || stdout.String() != wantOut || stderr.String() != wantErr {
				errs <- fmt.Errorf("worker %d got (exit=%d out=%q err=%q), want (%d %q %q)",
					idx, res.ExitCode, stdout.String(), stderr.String(), idx, wantOut, wantErr)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestBrokerCancelKillsEntireProcessGroup(t *testing.T) {
	cli, _, _ := startPipeBroker(t, ServerConfig{CancelGrace: 80 * time.Millisecond})

	// Spawn a shell that forks a grandchild sleep process and prints the
	// grandchild's PID before blocking. Canceling ctx must kill -pgid so BOTH
	// the shell and grandchild sleep process terminate immediately.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pidCh := make(chan int, 1)
	var lineBuf bytes.Buffer
	var once sync.Once
	outWriter := writerFunc(func(p []byte) (int, error) {
		lineBuf.Write(p)
		if idx := bytes.IndexByte(lineBuf.Bytes(), '\n'); idx >= 0 {
			once.Do(func() {
				pidStr := strings.TrimSpace(string(lineBuf.Bytes()[:idx]))
				if pid, err := strconv.Atoi(pidStr); err == nil {
					pidCh <- pid
				}
				cancel()
			})
		}
		return len(p), nil
	})

	_, err := cli.ExecStream(ctx, ExecRequest{
		Command: `sleep 60 & child=$!; echo "$child"; wait "$child"`,
	}, outWriter, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ExecStream cancel err = %v, want context.Canceled", err)
	}

	select {
	case childPID := <-pidCh:
		// Wait briefly for OS reaping, then assert grandchild PID is dead.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("grandchild PID %d survived broker cancel!", childPID)
	case <-time.After(2 * time.Second):
		t.Fatal("did not observe grandchild PID before cancel")
	}
}

func TestBrokerConcurrencyLimitAndBrokenPipe(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	srv := NewServer(serverConn, ServerConfig{MaxConcurrent: 1})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background())
	}()
	cli := NewClient(clientConn)
	defer func() {
		_ = cli.Close()
		_ = serverConn.Close()
		<-srvDone
	}()

	started := make(chan struct{})
	var startOnce sync.Once
	firstCtx, firstCancel := context.WithCancel(context.Background())
	defer firstCancel()
	firstDone := make(chan error, 1)
	go func() {
		_, err := cli.ExecStream(firstCtx, ExecRequest{
			Command: `echo ready; sleep 30`,
		}, writerFunc(func(p []byte) (int, error) {
			startOnce.Do(func() { close(started) })
			return len(p), nil
		}), io.Discard)
		firstDone <- err
	}()
	<-started

	// Second concurrent call exceeds MaxConcurrent=1.
	if _, err := cli.Exec(context.Background(), ExecRequest{Command: "echo hi"}); !errors.Is(err, ErrTooManyInflight) {
		t.Fatalf("expected ErrTooManyInflight, got %v", err)
	}

	// Simulate abrupt broken pipe from container crash: pending call unblocks
	// with ErrClosed and server exits cleanly.
	_ = serverConn.Close()
	select {
	case err := <-firstDone:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("expected ErrClosed on broken pipe, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending call hung after broken pipe")
	}
	if cli.Alive() {
		t.Fatal("expected Alive() == false after broken pipe")
	}
}

func TestFrameRoundTripAndBounds(t *testing.T) {
	var buf bytes.Buffer
	want := Frame{
		Type:    FrameStdout,
		Flags:   3,
		ReqID:   42,
		Payload: []byte{0x00, 0x01, 0xfe, 0xff, 'x'},
	}
	if err := WriteFrame(&buf, want); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Type != want.Type || got.Flags != want.Flags || got.ReqID != want.ReqID || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("ReadFrame = %+v, want %+v", got, want)
	}

	// Oversized write rejected.
	if err := WriteFrame(io.Discard, Frame{Type: FrameStdout, Payload: make([]byte, MaxFramePayloadBytes+1)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized WriteFrame = %v, want ErrFrameTooLarge", err)
	}

	// Bad version rejected.
	var badHdr [FrameHeaderSize]byte
	badHdr[0] = 99
	if _, err := ReadFrame(bytes.NewReader(badHdr[:])); !errors.Is(err, ErrProtocol) {
		t.Fatalf("bad version ReadFrame = %v, want ErrProtocol", err)
	}

	// Oversized incoming length rejected.
	var bigHdr [FrameHeaderSize]byte
	bigHdr[0] = ProtocolVersion
	bigHdr[1] = byte(FrameStdout)
	binary.BigEndian.PutUint32(bigHdr[8:12], MaxFramePayloadBytes+1)
	if _, err := ReadFrame(bytes.NewReader(bigHdr[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized ReadFrame = %v, want ErrFrameTooLarge", err)
	}
}

func makeMinimalELF64(osabi byte, typ uint16, machine uint16) []byte {
	// Minimal valid 64-byte ELF64 little-endian header accepted by debug/elf.
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1 // EV_CURRENT
	hdr[7] = osabi
	binary.LittleEndian.PutUint16(hdr[16:18], typ)
	binary.LittleEndian.PutUint16(hdr[18:20], machine)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[52:54], 64) // e_ehsize
	return hdr
}

func TestValidateBinaryELF(t *testing.T) {
	dir := t.TempDir()

	writeFile := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}

	amd64Path := writeFile("broker-amd64", makeMinimalELF64(0, 2, 62), 0o755)   // SysV ET_EXEC EM_X86_64
	arm64Path := writeFile("broker-arm64", makeMinimalELF64(3, 3, 183), 0o755)  // Linux ET_DYN EM_AARCH64
	freebsdPath := writeFile("broker-bsd", makeMinimalELF64(9, 2, 62), 0o755)   // FreeBSD
	noExecPath := writeFile("broker-noexec", makeMinimalELF64(0, 2, 62), 0o644) // not executable
	scriptPath := writeFile("broker-sh", []byte("#!/bin/sh\necho hi\n"), 0o755) // shell script
	linkPath := filepath.Join(dir, "broker-link")
	if err := os.Symlink(amd64Path, linkPath); err != nil {
		t.Fatal(err)
	}

	if err := ValidateBinaryELF(amd64Path); err != nil {
		t.Fatalf("ValidateBinaryELF(amd64) failed: %v", err)
	}
	if err := ValidateBinaryELF(arm64Path); err != nil {
		t.Fatalf("ValidateBinaryELF(arm64) failed: %v", err)
	}
	for _, tc := range []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"relative", "relative/path"},
		{"root", "/"},
		{"unclean", dir + "/../" + filepath.Base(dir) + "/broker-amd64"},
		{"freebsd", freebsdPath},
		{"noexec", noExecPath},
		{"script", scriptPath},
		{"symlink", linkPath},
		{"missing", filepath.Join(dir, "does-not-exist")},
	} {
		if err := ValidateBinaryELF(tc.path); err == nil {
			t.Errorf("ValidateBinaryELF(%s=%q) succeeded, want error", tc.name, tc.path)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestSignalProcessGroupGuardsInvalidAndOwnGroup(t *testing.T) {
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()

	for _, bad := range []int{-100, -1, 0, selfPID, selfPGID} {
		if isSafeProcessGroupTarget(bad, selfPID, selfPGID) {
			t.Fatalf("isSafeProcessGroupTarget(%d) = true, want false", bad)
		}
		// Must be a safe no-op that never kills the test process or process group!
		if err := signalProcessGroup(bad, syscall.SIGKILL); err != nil {
			t.Fatalf("signalProcessGroup(%d) returned unexpected error: %v", bad, err)
		}
	}
	if !isSafeProcessGroupTarget(selfPID+99999, selfPID, selfPGID) {
		t.Fatal("expected distinct positive pgid to be accepted")
	}
}

func TestExecNonStreamingClampsHugeMaxOutputBytesToWireCap(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	srv := NewServer(serverConn, ServerConfig{CancelGrace: 100 * time.Millisecond})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(context.Background()) }()
	cli := NewClient(clientConn)
	defer func() {
		_ = cli.Close()
		<-done
	}()

	// Request HardMaxOutputBytes (16 MiB) while generating 512 KiB of stdout.
	// Server MUST clamp buffered capture to maxNonStreamCaptureBytes (~190 KiB)
	// before allocation and succeed within MaxFramePayloadBytes with Truncated=true.
	resp, err := cli.Exec(context.Background(), ExecRequest{
		Command:        "dd if=/dev/zero bs=1024 count=512 2>/dev/null | tr '\\0' 'A'",
		MaxOutputBytes: HardMaxOutputBytes,
		TimeoutMillis:  5000,
	})
	if err != nil {
		t.Fatalf("Exec with HardMaxOutputBytes failed: %v", err)
	}
	if resp.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0", resp.ExitCode)
	}
	if !resp.StdoutTruncated {
		t.Fatal("expected StdoutTruncated = true")
	}
	if len(resp.Stdout) == 0 || len(resp.Stdout) > maxNonStreamCaptureBytes {
		t.Fatalf("len(Stdout) = %d, want in (0, %d]", len(resp.Stdout), maxNonStreamCaptureBytes)
	}
}

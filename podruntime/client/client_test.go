package client

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

func setupClientTestEnv(t *testing.T) (*Client, string, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	callerPub, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)

	dir := t.TempDir()
	wsDir := filepath.Join(dir, "workspace")
	projectedDir := filepath.Join(dir, "projected")

	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     "inst-cli",
		PodUID:         "uid-cli",
		BootGeneration: "boot-cli",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   wsDir,
		ProjectedDir:   projectedDir,
		StagingDir:     filepath.Join(dir, "staging"),
		StateDir:       filepath.Join(dir, "state"),
		InitialReady:   true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() {
		_ = filepath.Walk(projectedDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		_ = sup.Close()
	})

	runner, err := podexec.NewRunner(podexec.Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       filepath.Join(dir, "worker-state"),
		BootGeneration: "boot-cli",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	supConn, wrkConn := net.Pipe()
	t.Cleanup(func() {
		_ = supConn.Close()
		_ = wrkConn.Close()
	})
	sup.AttachWorker(supConn)
	go func() { _ = podrpc.Serve(ctx, wrkConn, runner) }()

	ts := httptest.NewServer(sup.Handler())
	t.Cleanup(ts.Close)

	cli, err := New(Config{
		BaseURL:        ts.URL,
		InstanceID:     "inst-cli",
		PodUID:         "uid-cli",
		BootGeneration: "boot-cli",
		CallerPrivKey:  callerPriv,
		ServerPubKey:   serverPub,
		ChunkSize:      2 << 20, // 2 MiB chunks
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return cli, wsDir, projectedDir
}

func makeClientTar(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(data)),
		}); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.Bytes()
}

func TestClientTransparentSingleShotAndChunkedFileArchiveTransfers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, _, _ := setupClientTestEnv(t)

	// 1. Small single-shot write + append + read on workspace & projected roots.
	if _, _, err := cli.WriteFileFromReader(ctx, FileRootWorkspace, "notes/hello.txt", 0o644, false, 5, strings.NewReader("hello")); err != nil {
		t.Fatalf("single-shot WriteFileFromReader: %v", err)
	}
	if _, _, err := cli.WriteFileFromReader(ctx, FileRootWorkspace, "notes/hello.txt", 0o644, true, 6, strings.NewReader(" world")); err != nil {
		t.Fatalf("single-shot append: %v", err)
	}
	var gotSmall bytes.Buffer
	if n, _, err := cli.DownloadFileFromRoot(ctx, FileRootWorkspace, "notes/hello.txt", 1<<20, &gotSmall); err != nil || n != 11 || gotSmall.String() != "hello world" {
		t.Fatalf("DownloadFileFromRoot(small) = (%d, %q, %v)", n, gotSmall.String(), err)
	}

	// 2. Large (> 4 MiB) write automatically uses chunked signed staging!
	bigData := bytes.Repeat([]byte("ABCDEFGH"), (5<<20)/8)
	if n, _, err := cli.WriteFileFromReader(ctx, FileRootWorkspace, "big/five_mb.bin", 0o640, false, int64(len(bigData)), bytes.NewReader(bigData)); err != nil || n != int64(len(bigData)) {
		t.Fatalf("chunked WriteFileFromReader(5MiB) = (%d, %v)", n, err)
	}
	var gotBig bytes.Buffer
	if n, _, err := cli.DownloadFileFromRoot(ctx, FileRootWorkspace, "big/five_mb.bin", 10<<20, &gotBig); err != nil || n != int64(len(bigData)) || !bytes.Equal(gotBig.Bytes(), bigData) {
		t.Fatalf("DownloadFileFromRoot(5MiB) = (%d, match=%v, err=%v)", n, bytes.Equal(gotBig.Bytes(), bigData), err)
	}

	// 3. Large (> 4 MiB) PackArchive (202 staged) + ExtractArchive (chunked staging)!
	var packedBig bytes.Buffer
	packRes, err := cli.PackArchive(ctx, FileRootWorkspace, "big", 16<<20, 100, &packedBig)
	if err != nil || packRes.FilesPacked != 1 || packRes.BytesPacked != int64(len(bigData)) {
		t.Fatalf("PackArchive(5MiB) = (%+v, %v)", packRes, err)
	}
	extRes, err := cli.ExtractArchive(ctx, FileRootWorkspace, "big-copy", nil, false, int64(packedBig.Len()), bytes.NewReader(packedBig.Bytes()))
	if err != nil || extRes.FilesExtracted != 1 {
		t.Fatalf("ExtractArchive(5MiB) = (%+v, %v)", extRes, err)
	}
	var copyBack bytes.Buffer
	if _, _, err := cli.DownloadFileFromRoot(ctx, FileRootWorkspace, "big-copy/five_mb.bin", 10<<20, &copyBack); err != nil || !bytes.Equal(copyBack.Bytes(), bigData) {
		t.Fatalf("verify 5MiB roundtrip failed: err=%v len=%d", err, copyBack.Len())
	}

	// 4. Projected archive extract (single-shot) with replace + read_only + delete flags.
	projectedTar := makeClientTar(t, map[string][]byte{"public/b1/BUNDLE.md": []byte("bundle-body")})
	if _, err := cli.ExtractArchive(ctx, FileRootProjected, "", []string{"public"}, true, int64(len(projectedTar)), bytes.NewReader(projectedTar)); err != nil {
		t.Fatalf("ExtractArchive(projected): %v", err)
	}
	var projBuf bytes.Buffer
	if _, _, err := cli.DownloadFileFromRoot(ctx, FileRootProjected, "public/b1/BUNDLE.md", 1<<20, &projBuf); err != nil || projBuf.String() != "bundle-body" {
		t.Fatalf("DownloadFileFromRoot(projected) = (%q, %v)", projBuf.String(), err)
	}

	// DeleteFileWithOptions enforces regular_only & ignore_missing.
	if _, err := cli.DeleteFileWithOptions(ctx, FileRootWorkspace, "notes", true, false); err == nil {
		t.Fatal("expected error deleting directory with regularOnly=true")
	}
	if removed, err := cli.DeleteFileWithOptions(ctx, FileRootWorkspace, "does-not-exist.txt", true, true); err != nil || removed {
		t.Fatalf("ignoreMissing delete = (%v, %v), want (false, nil)", removed, err)
	}
	if removed, err := cli.DeleteFileWithOptions(ctx, FileRootWorkspace, "notes/hello.txt", true, false); err != nil || !removed {
		t.Fatalf("delete notes/hello.txt = (%v, %v), want (true, nil)", removed, err)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestClientStreamExecAndCancelOnCtxDone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cli, _, _ := setupClientTestEnv(t)

	// 1. StreamExec delivers split stdout/stderr chunks and returns exit code.
	var outBuf, errBuf syncBuffer
	res, err := cli.StreamExec(ctx, podexec.Request{
		OperationID: "op-cli-stream-1",
		Command:     `printf "line1\n"; printf "err1\n" >&2; sleep 0.05; printf "line2\n"; exit 7`,
		Timeout:     5 * time.Second,
	}, &outBuf, &errBuf)
	if err != nil {
		t.Fatalf("StreamExec: %v", err)
	}
	if res.Status != podexec.StatusFailed || res.ExitCode == nil || *res.ExitCode != 7 {
		t.Fatalf("unexpected StreamExec result: %+v", res)
	}
	if outBuf.String() != "line1\nline2\n" || errBuf.String() != "err1\n" {
		t.Fatalf("streamed split output mismatch: out=%q err=%q", outBuf.String(), errBuf.String())
	}

	// 2. Cancelling ctx aborts StreamExec AND cancels the in-Pod operation.
	cancelCtx, cancelOp := context.WithCancel(ctx)
	var liveOut syncBuffer
	go func() {
		for time.Now().Before(time.Now().Add(5 * time.Second)) {
			if strings.Contains(liveOut.String(), "ready") {
				cancelOp()
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
	_, err = cli.StreamExec(cancelCtx, podexec.Request{
		OperationID: "op-cli-stream-cancel",
		Command:     `printf "ready\n"; sleep 10`,
		Timeout:     15 * time.Second,
	}, &liveOut, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from StreamExec, got %v", err)
	}

	// Confirm supervisor recorded cancellation cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		looked, lErr := cli.Lookup(ctx, "op-cli-stream-cancel")
		if lErr == nil && looked.Status == podexec.StatusCancelled {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	looked, _ := cli.Lookup(ctx, "op-cli-stream-cancel")
	t.Fatalf("expected supervisor op-cli-stream-cancel to reach StatusCancelled, got %+v", looked)
}

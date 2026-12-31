package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

func TestMobyEngineExecBinaryIOBidirectionalAndCancelReap(t *testing.T) {
	var (
		mu          sync.Mutex
		capturedReq struct {
			AttachStdin  bool     `json:"AttachStdin"`
			AttachStdout bool     `json:"AttachStdout"`
			AttachStderr bool     `json:"AttachStderr"`
			TTY          bool     `json:"Tty"`
			User         string   `json:"User"`
			Env          []string `json:"Env"`
			Cmd          []string `json:"Cmd"`
		}
		receivedStdin []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/containers/cid-io/exec":
			if err := json.NewDecoder(r.Body).Decode(&capturedReq); err != nil {
				t.Errorf("decode exec create: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"exec-io-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-io-1/start":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			hj := w.(http.Hijacker)
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_ = rw.Flush()
			inData, _ := io.ReadAll(rw)
			mu.Lock()
			receivedStdin = inData
			mu.Unlock()
			var out bytes.Buffer
			out.Write(encodeDockerStreamFrame(stdcopy.Stdout, append([]byte("ECHO:"), inData...)))
			out.Write(encodeDockerStreamFrame(stdcopy.Stderr, []byte("diag\n")))
			_, _ = rw.Write(out.Bytes())
			_ = rw.Flush()
			if tcpConn, ok := conn.(*net.TCPConn); ok {
				_ = tcpConn.CloseWrite()
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1.55/exec/exec-io-1/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ID":"exec-io-1","Running":false,"ExitCode":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tcpHost := strings.Replace(srv.URL, "http://", "tcp://", 1)
	apiClient, err := client.New(client.WithHost(tcpHost), client.WithAPIVersion("1.55"))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	eng := &mobyEngine{client: apiClient}
	payload := []byte{0x00, 0x01, 0xfe, 0xff, 'Z'}
	var stdout, stderr bytes.Buffer
	exitCode, err := eng.execBinaryIO(
		context.Background(),
		"cid-io",
		"1000:1000",
		[]string{"/bin/cat"},
		[]string{"K=V"},
		bytes.NewReader(payload),
		&stdout,
		&stderr,
	)
	if err != nil || exitCode != 0 {
		t.Fatalf("execBinaryIO = (%d, %v)", exitCode, err)
	}
	if !capturedReq.AttachStdin || !capturedReq.AttachStdout || !capturedReq.AttachStderr || capturedReq.TTY {
		t.Fatalf("unexpected exec create flags: %+v", capturedReq)
	}
	if capturedReq.User != "1000:1000" {
		t.Fatalf("User = %q, want 1000:1000", capturedReq.User)
	}
	hasTag := false
	for _, kv := range capturedReq.Env {
		if strings.HasPrefix(kv, "SANDBOX_EXEC_TAG=") {
			hasTag = true
		}
	}
	if !hasTag {
		t.Fatalf("expected SANDBOX_EXEC_TAG in Env: %v", capturedReq.Env)
	}
	mu.Lock()
	gotIn := receivedStdin
	mu.Unlock()
	if !bytes.Equal(gotIn, payload) {
		t.Fatalf("received stdin = %x, want %x", gotIn, payload)
	}
	if !bytes.Equal(stdout.Bytes(), append([]byte("ECHO:"), payload...)) || stderr.String() != "diag\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout.Bytes(), stderr.String())
	}
}

func TestMobyEngineExecBinaryIOCancelTriggersForceKillSweep(t *testing.T) {
	var (
		mu          sync.Mutex
		execCount   int
		injectedTag string
		killCmd     []string
		killStarted bool
		blockStream = make(chan struct{})
		ready       = make(chan struct{})
	)
	defer close(blockStream)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/containers/cid-io-cancel/exec":
			var req struct {
				Env []string `json:"Env"`
				Cmd []string `json:"Cmd"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			execCount++
			cur := execCount
			if cur == 1 {
				for _, kv := range req.Env {
					if v, ok := strings.CutPrefix(kv, "SANDBOX_EXEC_TAG="); ok {
						injectedTag = v
					}
				}
			} else {
				killCmd = append([]string(nil), req.Cmd...)
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if cur == 1 {
				_, _ = w.Write([]byte(`{"Id":"exec-main"}`))
			} else {
				_, _ = w.Write([]byte(`{"Id":"exec-kill"}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-main/start":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			hj := w.(http.Hijacker)
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_, _ = rw.Write(encodeDockerStreamFrame(stdcopy.Stdout, []byte("part")))
			_ = rw.Flush()
			<-blockStream
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-kill/start":
			mu.Lock()
			killStarted = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && (r.URL.Path == "/v1.55/exec/exec-main/json" || r.URL.Path == "/v1.55/exec/exec-kill/json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ID":"exec","Running":false,"ExitCode":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tcpHost := strings.Replace(srv.URL, "http://", "tcp://", 1)
	apiClient, err := client.New(client.WithHost(tcpHost), client.WithAPIVersion("1.55"))
	if err != nil {
		t.Fatal(err)
	}
	eng := &mobyEngine{client: apiClient}
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	out := writerFunc(func(p []byte) (int, error) {
		once.Do(func() {
			close(ready)
			cancel()
		})
		return len(p), nil
	})
	_, err = eng.execBinaryIO(ctx, "cid-io-cancel", "1000:1000", []string{"/bin/sh"}, nil, nil, out, io.Discard)
	<-ready
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !killStarted || injectedTag == "" || len(killCmd) < 5 || killCmd[len(killCmd)-1] != injectedTag {
		t.Fatalf("expected forceKillExecTag for %q, got started=%v cmd=%v", injectedTag, killStarted, killCmd)
	}
}

// localScriptEngine runs the real container helper scripts (either python3 or
// POSIX sh mode) against a real local filesystem directory by remapping the
// sandbox's /mnt/... path prefix to a temporary root directory.
type localScriptEngine struct {
	*fakeEngine
	rootDir  string
	forceSH  bool
	lastUser string
}

func (e *localScriptEngine) execBinaryIO(
	ctx context.Context,
	_, user string,
	argv, _ []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	e.lastUser = user
	// argv = ["/bin/sh", "-c", fileTransferDispatch, "--", pyScript, shScript, opArgs...]
	if len(argv) < 7 {
		return 1, errors.New("unexpected helper argv")
	}
	pyScript := argv[4]
	shScript := argv[5]
	opArgs := append([]string(nil), argv[6:]...)
	// Remap leading /mnt/user-data or projected mount argument into e.rootDir.
	if strings.HasPrefix(opArgs[0], "/mnt/") {
		opArgs[0] = filepath.Join(e.rootDir, strings.TrimPrefix(opArgs[0], "/"))
	}

	var cmd *exec.Cmd
	if e.forceSH {
		cmdArgs := append([]string{"-c", shScript, "--"}, opArgs...)
		cmd = exec.CommandContext(ctx, "/bin/sh", cmdArgs...)
	} else {
		cmdArgs := append([]string{"-c", pyScript}, opArgs...)
		cmd = exec.CommandContext(ctx, "python3", cmdArgs...)
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func makeDockerTestTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDockerFileHelperScriptsPython3AndPOSIXShell(t *testing.T) {
	modes := []struct {
		name    string
		forceSH bool
	}{
		{name: "python3", forceSH: false},
		{name: "posix_sh", forceSH: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			if !mode.forceSH {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed on test host")
				}
			}
			tmpRoot := t.TempDir()
			// Resolve symlinks on macOS (/var -> /private/var) so O_NOFOLLOW walks succeed.
			realRoot, err := filepath.EvalSymlinks(tmpRoot)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "user-data"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "projected"), 0o755); err != nil {
				t.Fatal(err)
			}
			defer func() {
				// Restore writable permissions so t.TempDir cleanup never fails on 0555/0444.
				// Never call os.Chmod on symlinks (which follows them to e.g. /etc/passwd).
				_ = filepath.Walk(realRoot, func(p string, info os.FileInfo, err error) error {
					if err == nil && info != nil {
						if info.Mode()&os.ModeSymlink != 0 {
							return nil
						}
						if info.IsDir() {
							_ = os.Chmod(p, 0o755)
						} else {
							_ = os.Chmod(p, 0o644)
						}
					}
					return nil
				})
			}()

			eng := &localScriptEngine{
				fakeEngine: newFakeEngine(),
				rootDir:    realRoot,
				forceSH:    mode.forceSH,
			}
			drv, err := newDriver(eng, testOptions())
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := drv.Create(ctx, "inst-ft", instance.Spec{Name: "ft", Workload: instance.WorkloadShell}); err != nil {
				t.Fatal(err)
			}
			if err := drv.Start(ctx, "inst-ft"); err != nil {
				t.Fatal(err)
			}

			// 1. Write binary + Read binary + Append + Mode.
			binData := []byte{0x00, 0x01, 0x80, 0xff, 'H', 'i', '\n'}
			wRes, err := drv.WriteFile(ctx, "inst-ft", instance.FileWriteRequest{
				Path: "/mnt/user-data/sub/data.bin",
				Mode: 0o600,
				Size: int64(len(binData)),
			}, bytes.NewReader(binData))
			if err != nil || wRes.SizeBytes != int64(len(binData)) || wRes.SHA256 == "" {
				t.Fatalf("WriteFile = (%+v, %v)", wRes, err)
			}
			if eng.lastUser != testOptions().User {
				t.Fatalf("expected non-root user %q, got %q", testOptions().User, eng.lastUser)
			}
			if _, err := drv.WriteFile(ctx, "inst-ft", instance.FileWriteRequest{
				Path:   "/mnt/user-data/sub/data.bin",
				Append: true,
				Size:   3,
			}, strings.NewReader("END")); err != nil {
				t.Fatalf("WriteFile append: %v", err)
			}
			var got bytes.Buffer
			rRes, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/mnt/user-data/sub/data.bin"}, &got)
			want := append(append([]byte(nil), binData...), []byte("END")...)
			if err != nil || !bytes.Equal(got.Bytes(), want) || rRes.SizeBytes != int64(len(want)) {
				t.Fatalf("ReadFile = (%+v, %x, %v)", rRes, got.Bytes(), err)
			}

			// 2. MaxBytes exceeded -> ErrFileTooLarge.
			if _, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/mnt/user-data/sub/data.bin", MaxBytes: 2}, io.Discard); !errors.Is(err, instance.ErrFileTooLarge) {
				t.Fatalf("ReadFile > max_bytes = %v, want ErrFileTooLarge", err)
			}

			// 3. Directory & Symlink checks.
			if _, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/mnt/user-data/sub"}, io.Discard); !errors.Is(err, instance.ErrFileIsDirectory) {
				t.Fatalf("ReadFile dir = %v, want ErrFileIsDirectory", err)
			}
			if err := os.Symlink("/etc/passwd", filepath.Join(realRoot, "mnt", "user-data", "escape")); err != nil {
				t.Fatal(err)
			}
			if _, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/mnt/user-data/escape"}, io.Discard); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ReadFile symlink = %v, want ErrFileSymlinkBlocked", err)
			}
			if _, err := drv.DeleteFile(ctx, "inst-ft", instance.FileDeleteRequest{Path: "/mnt/user-data/escape"}); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("DeleteFile symlink = %v, want ErrFileSymlinkBlocked", err)
			}

			// 4. Delete regular file + ignore_missing.
			dRes, err := drv.DeleteFile(ctx, "inst-ft", instance.FileDeleteRequest{Path: "/mnt/user-data/sub/data.bin"})
			if err != nil || !dRes.Deleted {
				t.Fatalf("DeleteFile = (%+v, %v)", dRes, err)
			}
			dMiss, err := drv.DeleteFile(ctx, "inst-ft", instance.FileDeleteRequest{Path: "/mnt/user-data/sub/data.bin", IgnoreMissing: true})
			if err != nil || dMiss.Deleted {
				t.Fatalf("DeleteFile ignore_missing = (%+v, %v)", dMiss, err)
			}
			if _, err := drv.DeleteFile(ctx, "inst-ft", instance.FileDeleteRequest{Path: "/mnt/user-data/sub/data.bin"}); !errors.Is(err, instance.ErrFileNotFound) {
				t.Fatalf("DeleteFile missing = %v, want ErrFileNotFound", err)
			}

			// 5. ExtractArchive with replace + read_only=true + .user + re-replace over prior RO tree.
			tar1 := makeDockerTestTar(t, map[string][]byte{
				"public/a.md":       []byte("alpha"),
				"custom/stale.md":   []byte("stale"),
				".user/legacy.json": []byte(`{"ok":true}`),
			})
			ex1, err := drv.ExtractArchive(ctx, "inst-ft", instance.ArchiveExtractRequest{
				Dest:     "/mnt/projected",
				Replace:  []string{"public", "custom", "legacy", "integrations"},
				ReadOnly: true,
			}, bytes.NewReader(tar1))
			if err != nil || ex1.FilesExtracted != 3 || len(ex1.Replaced) != 4 {
				t.Fatalf("ExtractArchive #1 = (%+v, %v)", ex1, err)
			}
			if fi, err := os.Stat(filepath.Join(realRoot, "mnt", "projected", "public", "a.md")); err != nil || fi.Mode().Perm() != 0o444 {
				t.Fatalf("read_only file perm = (%v, %v), want 0444", fi, err)
			}

			tar2 := makeDockerTestTar(t, map[string][]byte{
				"public/b.md": []byte("beta"),
			})
			ex2, err := drv.ExtractArchive(ctx, "inst-ft", instance.ArchiveExtractRequest{
				Dest:     "/mnt/projected",
				Replace:  []string{"public", "custom", "legacy", "integrations"},
				ReadOnly: true,
			}, bytes.NewReader(tar2))
			if err != nil || ex2.FilesExtracted != 1 {
				t.Fatalf("ExtractArchive #2 (over prior RO tree) = (%+v, %v)", ex2, err)
			}
			if _, err := os.Stat(filepath.Join(realRoot, "mnt", "projected", "custom", "stale.md")); !os.IsNotExist(err) {
				t.Fatalf("expected stale file wiped by replace, stat err=%v", err)
			}
			var gotBeta bytes.Buffer
			if _, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/mnt/projected/public/b.md"}, &gotBeta); err != nil || gotBeta.String() != "beta" {
				t.Fatalf("ReadFile after replace = (%q, %v)", gotBeta.String(), err)
			}

			// 6. PackArchive roundtrip (skips symlinks AND prunes .sbxstage.*/.sbxold.* dirs, enforces max_files).
			if _, err := drv.WriteFile(ctx, "inst-ft", instance.FileWriteRequest{Path: "/mnt/user-data/pack/one.txt", Size: 3}, strings.NewReader("111")); err != nil {
				t.Fatal(err)
			}
			if _, err := drv.WriteFile(ctx, "inst-ft", instance.FileWriteRequest{Path: "/mnt/user-data/pack/two.txt", Size: 3}, strings.NewReader("222")); err != nil {
				t.Fatal(err)
			}
			_ = os.Symlink("/etc/passwd", filepath.Join(realRoot, "mnt", "user-data", "pack", "skip-me"))
			stageNoise := filepath.Join(realRoot, "mnt", "user-data", "pack", ".sbxstage.9999")
			if err := os.MkdirAll(stageNoise, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageNoise, "inside.txt"), []byte("noise"), 0o644); err != nil {
				t.Fatal(err)
			}
			oldNoise := filepath.Join(realRoot, "mnt", "user-data", "pack", ".sbxold.1234")
			if err := os.MkdirAll(oldNoise, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(oldNoise, "stale.txt"), []byte("stale"), 0o644); err != nil {
				t.Fatal(err)
			}

			var tarOut bytes.Buffer
			pRes, err := drv.PackArchive(ctx, "inst-ft", instance.ArchivePackRequest{Path: "/mnt/user-data/pack"}, &tarOut)
			if err != nil || pRes.FilesPacked != 2 || pRes.BytesPacked != 6 {
				t.Fatalf("PackArchive = (%+v, %v)", pRes, err)
			}
			if _, err := drv.PackArchive(ctx, "inst-ft", instance.ArchivePackRequest{Path: "/mnt/user-data/pack", MaxFiles: 1}, io.Discard); !errors.Is(err, instance.ErrFileTooLarge) {
				t.Fatalf("PackArchive max_files = %v, want ErrFileTooLarge", err)
			}

			// 6b. Glob-metacharacter symlink bypass regression (e.g. symlink named "e*" with sibling "e1").
			if err := os.WriteFile(filepath.Join(realRoot, "mnt", "user-data", "e1"), []byte("benign"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/etc/passwd", filepath.Join(realRoot, "mnt", "user-data", "e*")); err != nil {
				t.Fatal(err)
			}
			// Also ensure an e* glob match exists in helper CWD (realRoot/mnt/user-data).
			origWD, _ := os.Getwd()
			if err := os.Chdir(filepath.Join(realRoot, "mnt", "user-data")); err == nil {
				defer func() { _ = os.Chdir(origWD) }()
			}
			if _, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/mnt/user-data/e*"}, io.Discard); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ReadFile glob symlink e* = %v, want ErrFileSymlinkBlocked", err)
			}

			// 6c. Nested symlink escape inside ExtractArchive MUST fail closed with ErrFileSymlinkBlocked without writing outside.
			outsideDir := t.TempDir()
			nestedSub := filepath.Join(realRoot, "mnt", "user-data", "nested", "sub")
			if err := os.MkdirAll(nestedSub, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideDir, filepath.Join(nestedSub, "link")); err != nil {
				t.Fatal(err)
			}
			escapeTar := makeDockerTestTar(t, map[string][]byte{
				"sub/link/pwned.txt": []byte("owned"),
			})
			if _, err := drv.ExtractArchive(ctx, "inst-ft", instance.ArchiveExtractRequest{
				Dest: "/mnt/user-data/nested",
			}, bytes.NewReader(escapeTar)); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ExtractArchive nested dir symlink = %v, want ErrFileSymlinkBlocked", err)
			}
			if _, err := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(err) {
				t.Fatalf("nested symlink escape created file outside sandbox! stat err=%v", err)
			}

			// 6d. Nested leaf symlink target inside ExtractArchive MUST fail closed with ErrFileSymlinkBlocked.
			victimFile := filepath.Join(outsideDir, "victim.txt")
			if err := os.WriteFile(victimFile, []byte("intact"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimFile, filepath.Join(nestedSub, "evil")); err != nil {
				t.Fatal(err)
			}
			leafEscapeTar := makeDockerTestTar(t, map[string][]byte{
				"sub/evil": []byte("corrupted"),
			})
			if _, err := drv.ExtractArchive(ctx, "inst-ft", instance.ArchiveExtractRequest{
				Dest: "/mnt/user-data/nested",
			}, bytes.NewReader(leafEscapeTar)); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ExtractArchive nested leaf symlink = %v, want ErrFileSymlinkBlocked", err)
			}
			if gotVictim, err := os.ReadFile(victimFile); err != nil || string(gotVictim) != "intact" {
				t.Fatalf("victim file mutated via nested symlink: (%q, %v)", gotVictim, err)
			}

			// 7. Read-only destination fails with ErrFilePermissionDenied before mutating.
			roDir := filepath.Join(realRoot, "mnt", "user-data", "rodest")
			if err := os.MkdirAll(roDir, 0o555); err != nil {
				t.Fatal(err)
			}
			if os.Geteuid() != 0 {
				if _, err := drv.ExtractArchive(ctx, "inst-ft", instance.ArchiveExtractRequest{Dest: "/mnt/user-data/rodest"}, bytes.NewReader(tar2)); !errors.Is(err, instance.ErrFilePermissionDenied) {
					t.Fatalf("ExtractArchive into 0555 dir = %v, want ErrFilePermissionDenied", err)
				}
			}

			// 8. Verify Driver.FileCounters() recorded ops, bytes, projected syncs, and security blocks.
			snap := drv.FileCounters().Snapshot()
			if snap.ReadOps == 0 || snap.WriteOps == 0 || snap.DeleteOps == 0 || snap.ArchiveExtractOps == 0 || snap.ArchivePackOps == 0 {
				t.Fatalf("expected non-zero file op counters, got %+v", snap)
			}
			if snap.BytesRx == 0 || snap.BytesTx == 0 {
				t.Fatalf("expected non-zero BytesRx/BytesTx counters, got %+v", snap)
			}
			if snap.SymlinkBlocked < 4 {
				t.Fatalf("expected >=4 SymlinkBlocked counter increments, got %+v", snap)
			}
			if snap.SizeLimitBlocked < 2 {
				t.Fatalf("expected >=2 SizeLimitBlocked counter increments, got %+v", snap)
			}
			if snap.ProjectedSyncOps < 2 {
				t.Fatalf("expected >=2 ProjectedSyncOps counter increments, got %+v", snap)
			}
			// Path traversal validation error also increments PathTraversalBlocked.
			if _, err := drv.ReadFile(ctx, "inst-ft", instance.FileReadRequest{Path: "/etc/passwd"}, io.Discard); !errors.Is(err, instance.ErrFilePathInvalid) {
				t.Fatalf("ReadFile /etc/passwd = %v, want ErrFilePathInvalid", err)
			}
			if afterSnap := drv.FileCounters().Snapshot(); afterSnap.PathTraversalBlocked != snap.PathTraversalBlocked+1 {
				t.Fatalf("PathTraversalBlocked = %d, want %d", afterSnap.PathTraversalBlocked, snap.PathTraversalBlocked+1)
			}
		})
	}
}

func TestDockerFileTransferCustomProjectedMountPath(t *testing.T) {
	tmpRoot := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(tmpRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.Walk(realRoot, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil && info.Mode()&os.ModeSymlink == 0 {
				if info.IsDir() {
					_ = os.Chmod(p, 0o755)
				} else {
					_ = os.Chmod(p, 0o644)
				}
			}
			return nil
		})
	})

	opts := testOptions()
	opts.ProjectedTmpfsBytes = 16 << 20
	opts.ProjectedMountPath = "/mnt/assets"
	eng := &localScriptEngine{
		fakeEngine: newFakeEngine(),
		rootDir:    realRoot,
		forceSH:    true,
	}
	drv, err := newDriver(eng, opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := drv.Create(ctx, "inst-assets", instance.Spec{Name: "assets", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if err := drv.Start(ctx, "inst-assets"); err != nil {
		t.Fatal(err)
	}

	tarPayload := makeDockerTestTar(t, map[string][]byte{
		"bundle/info.txt": []byte("custom-asset"),
	})
	if _, err := drv.ExtractArchive(ctx, "inst-assets", instance.ArchiveExtractRequest{
		Dest:     "/mnt/assets",
		Replace:  []string{"bundle"},
		ReadOnly: true,
	}, bytes.NewReader(tarPayload)); err != nil {
		t.Fatalf("ExtractArchive(/mnt/assets): %v", err)
	}
	var out bytes.Buffer
	if _, err := drv.ReadFile(ctx, "inst-assets", instance.FileReadRequest{Path: "/mnt/assets/bundle/info.txt"}, &out); err != nil || out.String() != "custom-asset" {
		t.Fatalf("ReadFile(/mnt/assets/bundle/info.txt) = (%q, %v)", out.String(), err)
	}
	if _, err := drv.ReadFile(ctx, "inst-assets", instance.FileReadRequest{Path: "/mnt/projected/bundle/info.txt"}, io.Discard); !errors.Is(err, instance.ErrFilePathInvalid) {
		t.Fatalf("expected /mnt/projected to be rejected when ProjectedMountPath=/mnt/assets, got %v", err)
	}
	if snap := drv.FileCounters().Snapshot(); snap.ProjectedSyncOps != 1 {
		t.Fatalf("ProjectedSyncOps = %d, want 1", snap.ProjectedSyncOps)
	}
}

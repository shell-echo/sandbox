package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podbrowser "github.com/shell-echo/sandbox/podruntime/browser"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podext "github.com/shell-echo/sandbox/podruntime/extensions"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

func httpGetStatus(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func spawnTestNode(t *testing.T, ctx context.Context, name string, initialReady bool) (*podsup.Server, *httptest.Server, *podclient.Client, string, string) {
	t.Helper()
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen caller key: %v", err)
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen server key: %v", err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "spr-"+name+"-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "b.sock")

	baseDir := t.TempDir()
	wsDir := filepath.Join(baseDir, "workspace")
	storeDir := filepath.Join(baseDir, "store")
	stageDir := filepath.Join(baseDir, "staging")
	supStateDir := filepath.Join(baseDir, "sup-state")
	extDir := filepath.Join(baseDir, "extensions")

	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     "inst-" + name,
		BootGeneration: "boot-" + name,
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   wsDir,
		StoreDir:       storeDir,
		StagingDir:     stageDir,
		StateDir:       supStateDir,
		ExtensionsDir:  extDir,
		InitialReady:   initialReady,
	})
	if err != nil {
		t.Fatalf("NewServer %s: %v", name, err)
	}
	t.Cleanup(func() { _ = sup.Close() })

	// Register a custom developer extension handler under /v1/ext/custom/
	if err := sup.RegisterExtensionHandler("custom", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"handler": "custom", "path": r.URL.Path})
	})); err != nil {
		t.Fatalf("RegisterExtensionHandler: %v", err)
	}

	ts := httptest.NewServer(sup.Handler())
	t.Cleanup(ts.Close)

	errCh := make(chan error, 1)
	go func() {
		conn, lErr := podboot.ListenOnce(ctx, sockPath, "boot-"+name, "tok-"+name)
		if lErr == nil {
			sup.AttachWorker(conn)
		}
		errCh <- lErr
	}()

	runner, err := podexec.NewRunner(podexec.Config{
		ScriptDir:      filepath.Join(baseDir, "scripts"),
		BootGeneration: "boot-" + name,
	})
	if err != nil {
		t.Fatalf("NewRunner %s: %v", name, err)
	}
	wConn, err := dialWithRetry(ctx, sockPath, "boot-"+name, "tok-"+name)
	if err != nil {
		t.Fatalf("dialWithRetry %s: %v", name, err)
	}
	t.Cleanup(func() { _ = wConn.Close() })
	go func() { _ = podrpc.Serve(ctx, wConn, runner) }()

	if err := <-errCh; err != nil {
		t.Fatalf("ListenOnce %s: %v", name, err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("bootstrap socket must be unlinked after handshake, err=%v", err)
	}

	cli, err := podclient.New(podclient.Config{
		BaseURL:        ts.URL,
		InstanceID:     "inst-" + name,
		BootGeneration: "boot-" + name,
		CallerPrivKey:  callerPriv,
		ServerPubKey:   serverPub,
		ChunkSize:      256 << 10,
	})
	if err != nil {
		t.Fatalf("podclient.New %s: %v", name, err)
	}
	return sup, ts, cli, wsDir, extDir
}

func TestSupervisorWorkerBootstrapExecCancelExtensionsAndSearch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_, ts, cli, wsDir, extDir := spawnTestNode(t, ctx, "main", false)

	// Probes before ready transition.
	if code := httpGetStatus(t, ts.URL+"/livez"); code != http.StatusOK {
		t.Fatalf("/livez = %d", code)
	}
	if code := httpGetStatus(t, ts.URL+"/restore-ready"); code != http.StatusOK {
		t.Fatalf("/restore-ready = %d", code)
	}
	if code := httpGetStatus(t, ts.URL+"/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before ready = %d", code)
	}

	// Unauthenticated request rejected with 401.
	unauthResp, err := http.Post(ts.URL+"/v1/exec", "application/json", strings.NewReader(`{"operation_id":"x","command":"echo hi"}`))
	if err != nil {
		t.Fatalf("unauth POST: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthResp.StatusCode)
	}

	if err := cli.SetState(ctx, podboot.StateReady); err != nil {
		t.Fatalf("SetState ready: %v", err)
	}
	if code := httpGetStatus(t, ts.URL+"/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz after ready = %d", code)
	}

	// Install dynamic read-only user extension bundle and invoke it via worker!
	info, err := cli.InstallExtension(ctx, podext.InstallRequest{
		Name:        "user-tools",
		Version:     "1.0.0",
		Entrypoints: map[string]string{"greet": "bin/greet.sh"},
		Files: []podext.BundleFile{
			{Path: "bin/greet.sh", Executable: true, Content: []byte("#!/bin/sh\necho EXT_HELLO\n")},
		},
	})
	if err != nil || info.BundleSHA256 == "" {
		t.Fatalf("InstallExtension = (%+v, %v)", info, err)
	}
	extList, err := cli.ListExtensions(ctx)
	if err != nil || len(extList) != 1 {
		t.Fatalf("ListExtensions = (%+v, %v)", extList, err)
	}

	// Execute script calling the installed read-only extension + creating a searchable file.
	execRes, err := cli.Exec(ctx, podexec.Request{
		OperationID: "op-ext-run",
		WorkDir:     wsDir,
		Timeout:     5 * time.Second,
		Command:     filepath.Join(extDir, "user-tools", "bin", "greet.sh") + " > out.txt && cat out.txt",
	})
	if err != nil || execRes.Status != podexec.StatusCompleted || strings.TrimSpace(execRes.Output) != "EXT_HELLO" {
		t.Fatalf("Exec with extension = (%+v, %v)", execRes, err)
	}

	// Call developer-registered custom Go extension route (/v1/ext/custom/ping).
	var customResp map[string]string
	if err := cli.CallCustomExtension(ctx, http.MethodGet, "custom", "ping", nil, &customResp); err != nil {
		t.Fatalf("CallCustomExtension: %v", err)
	}
	if customResp["handler"] != "custom" || customResp["path"] != "/ping" {
		t.Fatalf("unexpected custom extension response: %+v", customResp)
	}

	// Find & Search endpoints.
	paths, err := cli.FindFiles(ctx, "", "*.txt", false, 50)
	if err != nil || len(paths) != 1 || paths[0] != "out.txt" {
		t.Fatalf("FindFiles = (%v, %v)", paths, err)
	}
	hits, err := cli.SearchFiles(ctx, "", "EXT_[A-Z]+", false, 50)
	if err != nil || len(hits) != 1 || hits[0].Path != "out.txt" {
		t.Fatalf("SearchFiles = (%+v, %v)", hits, err)
	}

	// Deterministic concurrent cancel using a ready-marker file barrier (P2-07).
	startedMarker := filepath.Join(wsDir, ".started")
	longDone := make(chan podexec.Result, 1)
	longErr := make(chan error, 1)
	go func() {
		r, e := cli.Exec(ctx, podexec.Request{
			OperationID: "op-cancel-live",
			WorkDir:     wsDir,
			Timeout:     15 * time.Second,
			Command:     "touch " + startedMarker + " && sleep 10",
		})
		longDone <- r
		longErr <- e
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startedMarker); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := cli.Cancel(ctx, "op-cancel-live"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if e := <-longErr; e != nil {
		t.Fatalf("cancelled exec returned transport error: %v", e)
	}
	if r := <-longDone; r.Status != podexec.StatusCancelled {
		t.Fatalf("expected StatusCancelled, got %+v", r)
	}
}

func TestCrossNodeSyncEmptyDirToNonEmptyResumableChunksAndHTTPDisconnectMutex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_, _, srcCli, srcWS, _ := spawnTestNode(t, ctx, "src", true)
	_, _, dstCli, dstWS, _ := spawnTestNode(t, ctx, "dst", true)

	// Regression for P0-01: Destination starts with empty dir "reports" and file "swap_a".
	if err := os.MkdirAll(filepath.Join(dstWS, "reports"), 0o755); err != nil {
		t.Fatalf("mkdir reports on dst: %v", err)
	}
	if err := dstCli.WriteFileAtomic(ctx, "swap_a", 0o644, false, []byte("old-file")); err != nil {
		t.Fatalf("write swap_a on dst: %v", err)
	}

	// Source adds "reports/result.pdf", converts "swap_a" into directory "swap_a/nested.txt",
	// adds 0-byte "__init__.py", and writes a 600 KiB multi-chunk file "media/big.bin".
	bigData := bytes.Repeat([]byte("Z"), 600<<10)
	if err := srcCli.WriteFileAtomic(ctx, "reports/result.pdf", 0o644, false, []byte("%PDF-1.7")); err != nil {
		t.Fatalf("write pdf: %v", err)
	}
	if err := srcCli.WriteFileAtomic(ctx, "swap_a/nested.txt", 0o644, false, []byte("nested")); err != nil {
		t.Fatalf("write swap_a/nested.txt: %v", err)
	}
	if err := srcCli.WriteFileAtomic(ctx, "pkg/__init__.py", 0o644, false, nil); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if err := srcCli.WriteFileAtomic(ctx, "media/big.bin", 0o644, false, bigData); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}

	// Regression for P0-07: HTTP client disconnects while worker command is still running ->
	// workspace write lease MUST remain held so strict_quiescent seal is rejected with 409!
	marker := filepath.Join(srcWS, ".disconnect-started")
	shortCtx, shortCancel := context.WithTimeout(ctx, 180*time.Millisecond)
	defer shortCancel()
	_, _ = srcCli.Exec(shortCtx, podexec.Request{
		OperationID: "op-http-disconnect",
		WorkDir:     srcWS,
		Timeout:     5 * time.Second,
		Command:     "touch " + marker + " && sleep 0.6",
	})
	// Immediately after HTTP disconnect, worker is still sleeping -> strict seal MUST get 409 writers_active!
	_, sealErr := srcCli.ExportManifest(ctx, "strict_quiescent", "ws-mob", nil, true, false)
	var apiErr *podclient.APIError
	if !errors.As(sealErr, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.Code != "writers_active" {
		t.Fatalf("P0-07 regression: expected 409 writers_active after HTTP disconnect, got %v", sealErr)
	}
	// Wait for the disconnected exec to finish on worker.
	waitEnd := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitEnd) {
		st, err := srcCli.WorkspaceState(ctx)
		if err == nil && st.ActiveExecs == 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = srcCli.DeleteFile(ctx, ".disconnect-started")

	// Regression for P1-03: Pre-upload first 256 KiB chunk of media/big.bin to simulate
	// an interrupted upload, then SyncWorkspaceCrossNode MUST resume and skip chunk 0!
	if err := dstCli.UploadImportChunk(ctx, "sync-resume-1", "media/big.bin", 0, bigData[:256<<10]); err != nil {
		t.Fatalf("pre-upload chunk 0: %v", err)
	}

	stats, err := podclient.SyncWorkspaceCrossNode(ctx, srcCli, dstCli, podclient.SyncOptions{
		UploadID:           "sync-resume-1",
		WorkspaceID:        "ws-mob",
		Epoch:              2,
		WorkRev:            1,
		ObservedUploadsRev: 1,
		EnforceCaseFold:    true,
		MarkReady:          true,
	})
	if err != nil {
		t.Fatalf("SyncWorkspaceCrossNode: %v", err)
	}
	if stats.ChunksSkippedResumed < 1 {
		t.Fatalf("expected at least 1 resumed chunk skipped, got %+v", stats)
	}

	// Verify P0-01 fix: reports/result.pdf MUST exist and match!
	pdfBytes, err := os.ReadFile(filepath.Join(dstWS, "reports", "result.pdf"))
	if err != nil || string(pdfBytes) != "%PDF-1.7" {
		t.Fatalf("P0-01 regression: reports/result.pdf missing or corrupted: err=%v got=%q", err, string(pdfBytes))
	}
	nestedBytes, err := os.ReadFile(filepath.Join(dstWS, "swap_a", "nested.txt"))
	if err != nil || string(nestedBytes) != "nested" {
		t.Fatalf("file->dir swap failed: err=%v got=%q", err, string(nestedBytes))
	}
	if info, err := os.Stat(filepath.Join(dstWS, "pkg", "__init__.py")); err != nil || info.Size() != 0 {
		t.Fatalf("empty file sync failed: info=%v err=%v", info, err)
	}
	var dlBuf bytes.Buffer
	n, _, err := dstCli.DownloadFileToWriter(ctx, "media/big.bin", &dlBuf)
	if err != nil || n != int64(len(bigData)) || !bytes.Equal(dlBuf.Bytes(), bigData) {
		t.Fatalf("resumed big.bin mismatch: err=%v n=%d", err, n)
	}

	// Regression for P0-N03: re-committing same upload_id with a DIFFERENT payload MUST fail 409!
	diffErr := dstCli.CommitImport(ctx, podclient.ImportCommitRequest{
		UploadID:    "sync-resume-1",
		WorkspaceID: "ws-mob",
		Epoch:       2,
		WorkRev:     999,
	})
	var payloadErr *podclient.APIError
	if !errors.As(diffErr, &payloadErr) || payloadErr.StatusCode != http.StatusConflict || payloadErr.Code != "payload_mismatch" {
		t.Fatalf("P0-N03 regression: expected 409 payload_mismatch on altered commit for same upload_id, got %v", diffErr)
	}

	// Regression for P0-N02: stale epoch (epoch 1 < dst epoch 2) MUST be rejected BEFORE mutating dst!
	staleErr := dstCli.CommitImport(ctx, podclient.ImportCommitRequest{
		UploadID:    "sync-stale-epoch",
		WorkspaceID: "ws-mob",
		Epoch:       1,
		WorkRev:     1,
		Deletes:     []string{"reports/result.pdf"},
	})
	var staleAPIErr *podclient.APIError
	if !errors.As(staleErr, &staleAPIErr) || staleAPIErr.StatusCode != http.StatusConflict {
		t.Fatalf("P0-N02 regression: expected 409 epoch_regression on stale epoch import, got %v", staleErr)
	}
	if _, err := os.Stat(filepath.Join(dstWS, "reports", "result.pdf")); err != nil {
		t.Fatalf("P0-N02 regression: stale epoch import mutated destination file!")
	}

	// Epoch 0 dirty edits on srcCli MUST NOT be silently wiped by ConfigureEpoch!
	if _, err := srcCli.ConfigureEpoch(ctx, "ws-mob", 3, 1, 1, true); err == nil {
		t.Fatalf("expected ConfigureEpoch to reject wiping dirty Epoch 0 mutations")
	}

	// Verify signed CommitReceipt reconciliation against sealed checkpoint on clean dstCli (Epoch 2 -> 3).
	st, err := dstCli.ConfigureEpoch(ctx, "ws-mob", 3, 1, 1, true)
	if err != nil || st.Epoch != 3 {
		t.Fatalf("ConfigureEpoch 3 on clean dstCli: %+v err=%v", st, err)
	}
	if err := dstCli.WriteFileAtomic(ctx, "check.txt", 0o644, false, []byte("v1")); err != nil {
		t.Fatalf("write check.txt: %v", err)
	}
	exp, err := dstCli.ExportManifest(ctx, "strict_quiescent", "ws-mob", nil, true, false)
	if err != nil {
		t.Fatalf("ExportManifest: %v", err)
	}
	// Stale WorkRev paired with newer SealedSeq must be rejected!
	if _, err := dstCli.ApplyReceipt(ctx, podws.CommitReceipt{
		OperationID: "r-stale-rev", Epoch: 3, WorkRev: 0, CommitID: "c0", SealedSeq: exp.SealedSeq, ManifestSHA256: exp.Manifest.ManifestSHA256,
	}); err == nil {
		t.Fatalf("expected stale WorkRev receipt to be rejected")
	}
	if _, err := dstCli.ApplyReceipt(ctx, podws.CommitReceipt{
		OperationID: "r-ok", Epoch: 3, WorkRev: 2, CommitID: "c2", SealedSeq: exp.SealedSeq, ManifestSHA256: exp.Manifest.ManifestSHA256,
	}); err != nil {
		t.Fatalf("ApplyReceipt matching sealed checkpoint: %v", err)
	}
}

type staticCDPProcess struct {
	done chan struct{}
}

func (p *staticCDPProcess) Wait() error { <-p.done; return nil }
func (p *staticCDPProcess) Kill() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}

type staticCDPLauncher struct {
	endpoint string
}

func (l *staticCDPLauncher) Start(_ context.Context) (podbrowser.Process, string, error) {
	return &staticCDPProcess{done: make(chan struct{})}, l.endpoint, nil
}

func TestBrowserPrivateUDSListenerAndSupervisorAuthenticatedCDPProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Refuse overwriting non-socket paths fail-closed.
	regularFile := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(regularFile, []byte("keep"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := newBrowserCDPListener("127.0.0.1:0", regularFile); err == nil {
		t.Fatal("expected newBrowserCDPListener to reject overwriting regular file")
	}

	// 2. Start fake upstream Chromium CDP HTTP+WS server + browser CDPProxyHandler on private 0600 UDS.
	var (
		leakedMu      sync.Mutex
		leakedHeaders []string
	)
	upstreamCDP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedMu.Lock()
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-sandbox-") {
				leakedHeaders = append(leakedHeaders, k)
			}
		}
		leakedMu.Unlock()
		if r.URL.Path == "/json/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Browser":"Chrome/130","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/test-id"}`))
			return
		}
		if r.URL.Path == "/devtools/browser/test-id" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(sum[:])
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
			_ = rw.Flush()
			_, _ = io.Copy(conn, rw)
			return
		}
		http.NotFound(w, r)
	}))
	defer upstreamCDP.Close()

	bmgr, err := podbrowser.NewManager(&staticCDPLauncher{endpoint: upstreamCDP.URL})
	if err != nil {
		t.Fatalf("podbrowser.NewManager: %v", err)
	}
	defer bmgr.Close()

	udsDir, err := os.MkdirTemp("/tmp", "spr-cdp-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath := filepath.Join(udsDir, "cdp.sock")

	ln, cleanupLn, err := newBrowserCDPListener("127.0.0.1:0", sockPath)
	if err != nil {
		t.Fatalf("newBrowserCDPListener: %v", err)
	}
	t.Cleanup(cleanupLn)

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", sockPath, err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected socket mode %v, want 0600 socket", fi.Mode())
	}

	cdpSrv := &http.Server{
		Handler:           podbrowser.CDPProxyHandler(bmgr, "ws://127.0.0.1:8443/v1/ext/cdp"),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = cdpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = cdpSrv.Close() })

	// 3. Wire supervisor --browser-cdp-socket proxy handler onto an authenticated supervisor node.
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(caller): %v", err)
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(server): %v", err)
	}
	baseDir := t.TempDir()
	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     "inst-cdp-uds",
		BootGeneration: "boot-cdp-uds",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   filepath.Join(baseDir, "ws"),
		StoreDir:       filepath.Join(baseDir, "store"),
		StagingDir:     filepath.Join(baseDir, "staging"),
		StateDir:       filepath.Join(baseDir, "state"),
		ExtensionsDir:  filepath.Join(baseDir, "ext"),
		InitialReady:   true,
	})
	if err != nil {
		t.Fatalf("podsup.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = sup.Close() })
	cdpHandler, closeCDPTransport, err := newBrowserCDPProxyHandler(sockPath)
	if err != nil {
		t.Fatalf("newBrowserCDPProxyHandler: %v", err)
	}
	t.Cleanup(closeCDPTransport)
	if err := sup.RegisterExtensionHandler("cdp", cdpHandler); err != nil {
		t.Fatalf("RegisterExtensionHandler(cdp): %v", err)
	}
	ts := httptest.NewServer(sup.Handler())
	t.Cleanup(ts.Close)
	cli, err := podclient.New(podclient.Config{
		BaseURL:        ts.URL,
		InstanceID:     "inst-cdp-uds",
		BootGeneration: "boot-cdp-uds",
		CallerPrivKey:  callerPriv,
		ServerPubKey:   serverPub,
	})
	if err != nil {
		t.Fatalf("podclient.New: %v", err)
	}

	// 4. Unauthenticated request to /v1/ext/cdp/json/version MUST be rejected (401).
	if code := httpGetStatus(t, ts.URL+"/v1/ext/cdp/json/version"); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/ext/cdp/json/version = %d, want 401", code)
	}

	// 5. Authenticated Ed25519 request reaches the private UDS CDP proxy cleanly with X-Sandbox-* stripped.
	var versionResp map[string]string
	if err := cli.CallCustomExtension(ctx, http.MethodGet, "cdp", "json/version", nil, &versionResp); err != nil {
		t.Fatalf("CallCustomExtension(cdp/json/version): %v", err)
	}
	if versionResp["Browser"] != "Chrome/130" || versionResp["webSocketDebuggerUrl"] != "ws://127.0.0.1:8443/v1/ext/cdp/devtools/browser/test-id" {
		t.Fatalf("unexpected CDP version response: %+v", versionResp)
	}
	leakedMu.Lock()
	leaked := append([]string(nil), leakedHeaders...)
	leakedMu.Unlock()
	if len(leaked) > 0 {
		t.Fatalf("supervisor CDP proxy leaked X-Sandbox-* headers to browser container: %v", leaked)
	}

	// 6. Authenticated Ed25519 GET WebSocket upgrade over /v1/ext/cdp/* hijacks cleanly (C03).
	u, _ := url.Parse(ts.URL)
	wsReq, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/ext/cdp/devtools/browser/test-id", nil)
	if err != nil {
		t.Fatalf("NewRequest WS: %v", err)
	}
	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", wsKey)
	if _, err := podboot.SignRequest(wsReq, nil, "inst-cdp-uds", "boot-cdp-uds", callerPriv, time.Now().UTC()); err != nil {
		t.Fatalf("SignRequest WS: %v", err)
	}
	rawConn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial supervisor WS: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := wsReq.Write(rawConn); err != nil {
		t.Fatalf("write signed WS upgrade: %v", err)
	}
	br := bufio.NewReader(rawConn)
	wsResp, err := http.ReadResponse(br, wsReq)
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols over authenticated CDP WS, got resp=%v err=%v", wsResp, err)
	}
	if _, err := rawConn.Write([]byte("cdp-frame")); err != nil {
		t.Fatalf("write cdp ws frame: %v", err)
	}
	echoBuf := make([]byte, 9)
	if _, err := io.ReadFull(br, echoBuf); err != nil || string(echoBuf) != "cdp-frame" {
		t.Fatalf("cdp ws echo = %q err=%v", string(echoBuf), err)
	}
}

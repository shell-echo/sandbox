// Command pod-runtime-demo is a self-contained, zero-Docker runnable walkthrough
// of the podruntime infrastructure:
//  1. Bootstraps two isolated supervisor+worker nodes (Node A and Node B) over
//     one-time unlinked UDS sockets with mutual Ed25519 authentication.
//  2. Registers a custom authenticated Go extension handler (/v1/ext/metrics/).
//  3. Dynamically installs a read-only user script extension bundle without
//     rebuilding any image, and executes it inside Node A's worker.
//  4. Runs confined file search + cross-node incremental workspace sync from
//     Node A to Node B, skipping unchanged files on the second sync.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podext "github.com/shell-echo/sandbox/podruntime/extensions"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

type demoNode struct {
	name   string
	wsDir  string
	extDir string
	client *podclient.Client
	close  func()
}

func startDemoNode(ctx context.Context, name string) (*demoNode, error) {
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	sockDir, err := os.MkdirTemp("/tmp", "sbx-demo-"+name+"-*")
	if err != nil {
		return nil, err
	}
	baseDir, err := os.MkdirTemp("", "sbx-demo-data-"+name+"-*")
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return nil, err
	}

	sockPath := filepath.Join(sockDir, "b.sock")
	wsDir := filepath.Join(baseDir, "workspace")
	extDir := filepath.Join(baseDir, "extensions")

	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     "demo-" + name,
		BootGeneration: "boot-" + name,
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   wsDir,
		StagingDir:     filepath.Join(baseDir, "staging"),
		StateDir:       filepath.Join(baseDir, "state"),
		ExtensionsDir:  extDir,
		InitialReady:   true,
	})
	if err != nil {
		_ = os.RemoveAll(sockDir)
		_ = os.RemoveAll(baseDir)
		return nil, err
	}

	// Extension point #2: register a compile-time custom authenticated HTTP route.
	if err := sup.RegisterExtensionHandler("custom-info", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"node": name,
			"path": r.URL.Path,
			"note": "authenticated via Ed25519 automatically",
		})
	})); err != nil {
		_ = sup.Close()
		_ = os.RemoveAll(sockDir)
		_ = os.RemoveAll(baseDir)
		return nil, err
	}

	ts := httptest.NewServer(sup.Handler())

	listenErr := make(chan error, 1)
	go func() {
		conn, lErr := podboot.ListenOnce(ctx, sockPath, "boot-"+name, "tok-"+name)
		if lErr == nil {
			sup.AttachWorker(conn)
		}
		listenErr <- lErr
	}()

	runner, err := podexec.NewRunner(podexec.Config{
		ScriptDir:      filepath.Join(baseDir, "scripts"),
		BootGeneration: "boot-" + name,
	})
	if err != nil {
		ts.Close()
		_ = sup.Close()
		_ = os.RemoveAll(sockDir)
		_ = os.RemoveAll(baseDir)
		return nil, err
	}

	var wConn interface{ Close() error }
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, dErr := podboot.DialOnce(ctx, sockPath, "boot-"+name, "tok-"+name)
		if dErr == nil {
			wConn = conn
			go func() { _ = podrpc.Serve(ctx, conn, runner) }()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if wConn == nil {
		ts.Close()
		_ = sup.Close()
		return nil, fmt.Errorf("worker failed to dial supervisor on %s", name)
	}
	if err := <-listenErr; err != nil {
		_ = wConn.Close()
		ts.Close()
		_ = sup.Close()
		return nil, err
	}

	cli, err := podclient.New(podclient.Config{
		BaseURL:        ts.URL,
		InstanceID:     "demo-" + name,
		BootGeneration: "boot-" + name,
		CallerPrivKey:  callerPriv,
		ServerPubKey:   serverPub,
		ChunkSize:      256 << 10,
	})
	if err != nil {
		_ = wConn.Close()
		ts.Close()
		_ = sup.Close()
		return nil, err
	}

	return &demoNode{
		name:   name,
		wsDir:  wsDir,
		extDir: extDir,
		client: cli,
		close: func() {
			_ = wConn.Close()
			ts.Close()
			_ = sup.Close()
			_ = os.RemoveAll(sockDir)
			_ = os.RemoveAll(baseDir)
		},
	}, nil
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	nodeA, err := startDemoNode(ctx, "node-a")
	if err != nil {
		fmt.Fprintf(os.Stderr, "start node-a: %v\n", err)
		os.Exit(1)
	}
	defer nodeA.close()

	nodeB, err := startDemoNode(ctx, "node-b")
	if err != nil {
		fmt.Fprintf(os.Stderr, "start node-b: %v\n", err)
		os.Exit(1)
	}
	defer nodeB.close()

	// 1. Call custom authenticated extension endpoint on Node A.
	var customResp map[string]string
	if err := nodeA.client.CallCustomExtension(ctx, http.MethodGet, "custom-info", "ping", nil, &customResp); err != nil {
		fmt.Fprintf(os.Stderr, "CallCustomExtension: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[1/4] Custom authenticated extension handler: %v\n", customResp)

	// 2. Dynamically install a read-only user script bundle (no image rebuild!) and invoke it.
	bundle, err := nodeA.client.InstallExtension(ctx, podext.InstallRequest{
		Name:        "report-kit",
		Version:     "1.0.0",
		Description: "User-supplied report generator script",
		Entrypoints: map[string]string{"gen": "bin/generate.sh"},
		Files: []podext.BundleFile{
			{
				Path:       "bin/generate.sh",
				Executable: true,
				Content:    []byte("#!/bin/sh\nmkdir -p reports\nprintf 'Quarterly Revenue: 42M\\n' > reports/summary.txt\necho GENERATED_OK\n"),
			},
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "InstallExtension: %v\n", err)
		os.Exit(1)
	}
	res, err := nodeA.client.Exec(ctx, podexec.Request{
		OperationID: "demo-op-1",
		WorkDir:     nodeA.wsDir,
		Timeout:     5 * time.Second,
		Command:     filepath.Join(nodeA.extDir, "report-kit", "bin", "generate.sh"),
	})
	if err != nil || res.Status != podexec.StatusCompleted {
		fmt.Fprintf(os.Stderr, "Exec failed: res=%+v err=%v\n", res, err)
		os.Exit(1)
	}
	fmt.Printf("[2/4] Installed extension %s (%s) and executed: %s\n", bundle.Name, bundle.BundleSHA256[:20], strings.TrimSpace(res.Output))

	// 3. Write a 512 KiB data artifact and run confined regex search.
	bigArtifact := bytes.Repeat([]byte("A"), 512<<10)
	if err := nodeA.client.WriteFileAtomic(ctx, "artifacts/dataset.bin", 0o644, false, bigArtifact); err != nil {
		fmt.Fprintf(os.Stderr, "WriteFileAtomic: %v\n", err)
		os.Exit(1)
	}
	hits, err := nodeA.client.SearchFiles(ctx, "", "Revenue: [0-9]+M", false, 10)
	if err != nil || len(hits) != 1 {
		fmt.Fprintf(os.Stderr, "SearchFiles: hits=%+v err=%v\n", hits, err)
		os.Exit(1)
	}
	fmt.Printf("[3/4] Confined regex search hit: %s:%d -> %q\n", hits[0].Path, hits[0].LineNumber, hits[0].Line)

	// 4. Cross-node incremental workspace sync (Node A -> Node B):
	// First sync transfers both files; second sync after editing summary.txt skips the 512 KiB dataset!
	stats1, err := podclient.SyncWorkspaceCrossNode(ctx, nodeA.client, nodeB.client, podclient.SyncOptions{
		UploadID: "demo-sync-1", WorkspaceID: "ws-demo", Epoch: 1, WorkRev: 1, ObservedUploadsRev: 1, MarkReady: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Sync #1: %v\n", err)
		os.Exit(1)
	}
	if err := nodeA.client.WriteFileAtomic(ctx, "reports/summary.txt", 0o644, true, []byte("Status: Final\n")); err != nil {
		fmt.Fprintf(os.Stderr, "Append summary: %v\n", err)
		os.Exit(1)
	}
	stats2, err := podclient.SyncWorkspaceCrossNode(ctx, nodeA.client, nodeB.client, podclient.SyncOptions{
		UploadID: "demo-sync-2", WorkspaceID: "ws-demo", Epoch: 1, WorkRev: 2, ObservedUploadsRev: 1, MarkReady: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Sync #2: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[4/4] Cross-node sync verified: sync1=%dB (files=%d), sync2=%dB (files=%d, skipped_unchanged=%d)\n",
		stats1.BytesTransferred, stats1.FilesTransferred, stats2.BytesTransferred, stats2.FilesTransferred, stats2.FilesSkippedUnchanged)
}

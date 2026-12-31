package s3_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/chunkstore"
	ws3 "github.com/shell-echo/sandbox/storage/workspace/s3"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

type multiSlotS3Server struct {
	mu               sync.Mutex
	objects          map[string]s3Obj
	etagSeq          int
	totalReqs        atomic.Int64
	headGets         atomic.Int64
	chunkPuts        atomic.Int64
	chunkGets        atomic.Int64
	chunkHeads       atomic.Int64
	allPuts          atomic.Int64
	failAllPuts      bool
	failHeadGets     bool
	dropHeadPutReply bool
	tamperChunks     bool
	delayChunkGets   time.Duration
}

func startMultiSlotS3(t *testing.T) (*multiSlotS3Server, *s3client.Client) {
	t.Helper()
	ms := &multiSlotS3Server{objects: make(map[string]s3Obj)}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(ms.handle))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	client, err := s3client.New(s3client.Config{
		Endpoint:        srv.URL,
		Bucket:          "cloud-fs-test-bucket",
		Region:          "ap-guangzhou",
		AddressingStyle: s3client.AddressingPath,
		KeyPrefix:       "local-workspaces/v1",
		Credentials: s3client.Credentials{
			AccessKeyID: "AKID_MULTI",
			SecretKey:   "SECRET_MULTI",
		},
		TLSConfig: tlsCfg,
	})
	if err != nil {
		t.Fatalf("s3client.New: %v", err)
	}
	return ms, client
}

func (m *multiSlotS3Server) handle(w http.ResponseWriter, r *http.Request) {
	m.totalReqs.Add(1)
	key := strings.TrimPrefix(r.URL.Path, "/")
	isChunk := strings.Contains(key, "/chunks/sha256/")

	m.mu.Lock()
	delay := m.delayChunkGets
	m.mu.Unlock()
	if r.Method == http.MethodGet && isChunk && delay > 0 {
		time.Sleep(delay)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	switch r.Method {
	case http.MethodHead:
		if isChunk {
			m.chunkHeads.Add(1)
		}
		obj, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.Header().Set("ETag", obj.etag)
		w.WriteHeader(http.StatusOK)

	case http.MethodPut:
		if m.failAllPuts {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Header.Get("If-None-Match") == "*" {
			if _, exists := m.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		if im := r.Header.Get("If-Match"); im != "" {
			obj, exists := m.objects[key]
			if !exists || obj.etag != im {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if s3client.SHA256Hex(body) != r.Header.Get("X-Amz-Content-Sha256") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.etagSeq++
		// Emit realistic 32-hex strong ETags.
		etag := `"` + s3client.SHA256Hex(append([]byte(strconv.Itoa(m.etagSeq)+":"), body...))[:32] + `"`
		m.objects[key] = s3Obj{data: body, etag: etag}
		m.allPuts.Add(1)
		if isChunk {
			m.chunkPuts.Add(1)
		}
		if m.dropHeadPutReply && strings.HasSuffix(key, "/HEAD") {
			m.dropHeadPutReply = false
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		if strings.HasSuffix(key, "/HEAD") {
			m.headGets.Add(1)
			if m.failHeadGets {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
		}
		if isChunk {
			m.chunkGets.Add(1)
		}
		obj, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out := append([]byte(nil), obj.data...)
		if m.tamperChunks && isChunk && len(out) > 0 {
			out[0] ^= 0xff
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.Header().Set("ETag", obj.etag)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)

	case http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (m *multiSlotS3Server) findHead() (string, s3Obj, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.objects {
		if strings.HasSuffix(k, "/HEAD") {
			return k, v, true
		}
	}
	return "", s3Obj{}, false
}

func TestS3MultiSlotSingleFlightHydrationSiblingZeroS3CallsAndROMountEvidence(t *testing.T) {
	ctx := context.Background()
	ms, client := startMultiSlotS3(t)
	scratch1 := t.TempDir()

	b1, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch1,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("ws3.New: %v", err)
	}
	reg1, _ := workspace.OpenRegistry("")
	mgr1, err := workspace.NewManager("ns-sf", b1, reg1)
	if err != nil {
		t.Fatal(err)
	}
	if !mgr1.SupportsMultiSlotSessions() {
		t.Fatal("expected S3 backend to support multi-slot sessions")
	}

	// Seed initial V2 workspace via Session 1.
	seedSess, err := mgr1.OpenSession(ctx, "ws-sf", "alice", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession seed: %v", err)
	}
	seedPlan, err := mgr1.AttachSessionMember(ctx, seedSess.SessionID, "slot-seed", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember seed: %v", err)
	}
	payload := bytes.Repeat([]byte("multi-slot-s3-hydrate-content-"), 5000) // ~150 KiB = 3 chunks
	if err := os.WriteFile(filepath.Join(seedPlan.Source, "seed.dat"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.DetachSessionMember(ctx, seedSess.SessionID, "slot-seed"); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.CloseSession(ctx, seedSess.SessionID); err != nil {
		t.Fatalf("CloseSession seed: %v", err)
	}

	// Cold backend 2: verify single-flight across 6 concurrent direct HydrateSession calls!
	scratch2 := t.TempDir()
	b2, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch2,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	ms.mu.Lock()
	ms.delayChunkGets = 25 * time.Millisecond
	ms.mu.Unlock()
	headGetsBefore := ms.headGets.Load()
	chunkGetsBefore := ms.chunkGets.Load()

	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := workspace.WorkspaceSession{
				SessionID:        "sess-concurrent-sf",
				WorkspaceID:      seedSess.WorkspaceID,
				LogicalID:        "ws-sf",
				TenantID:         "tenant-1",
				Namespace:        "ns-sf",
				VolumeName:       seedSess.VolumeName,
				Backend:          workspace.BackendS3,
				StorageProfileID: b2.StorageProfileID(),
				FormatVersion:    workspace.FormatVersionV1,
				Generation:       2,
				Fence:            2,
			}
			rec := workspace.WorkspaceRecord{
				WorkspaceID:      seedSess.WorkspaceID,
				Namespace:        "ns-sf",
				VolumeName:       seedSess.VolumeName,
				Backend:          workspace.BackendS3,
				StorageProfileID: b2.StorageProfileID(),
			}
			if hErr := b2.HydrateSession(ctx, &s, &rec, workspace.HydrateHooks{}); hErr != nil {
				errCh <- hErr
				return
			}
			if s.BaseETag == "" || s.ChunkManifestID == "" {
				errCh <- errors.New("concurrent caller did not receive hydrated metadata")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent HydrateSession error: %v", e)
	}
	if got := ms.headGets.Load() - headGetsBefore; got != 1 {
		t.Fatalf("expected single-flight HEAD fetch == 1, got %d", got)
	}
	if got := ms.chunkGets.Load() - chunkGetsBefore; got != 3 {
		t.Fatalf("expected single-flight chunk fetch pass == 3, got %d", got)
	}
	_ = b2.CleanupSessionScratch(ctx, workspace.WorkspaceSession{SessionID: "sess-concurrent-sf"})

	// Now open via Manager and attach 3 sibling slots (1 RW + 2 RO) with ZERO extra S3 calls!
	ms.mu.Lock()
	ms.delayChunkGets = 0
	ms.mu.Unlock()

	reg2, _ := workspace.OpenRegistry("")
	mgr2, err := workspace.NewManager("ns-sf", b2, reg2)
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := mgr2.OpenSession(ctx, "ws-sf", "alice", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession 2: %v", err)
	}
	if sess2.State != workspace.SessionActive || !sess2.MaterializationComplete || sess2.SyncState != workspace.SyncStateHydrated || sess2.ChunkManifestID == "" {
		t.Fatalf("unexpected sess2 after OpenSession: %+v", sess2)
	}
	// Manifest must be pinned and immune to EvictChunkCache!
	evicted, _ := b2.EvictChunkCache()
	if evicted != 0 {
		t.Fatalf("pinned session manifest was evicted during active session: evicted=%d", evicted)
	}

	reqsBeforeAttach := ms.totalReqs.Load()
	planCoding, err := mgr2.AttachSessionMember(ctx, sess2.SessionID, "slot-coding", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember coding: %v", err)
	}
	planBrowser, err := mgr2.AttachSessionMember(ctx, sess2.SessionID, "slot-browser", "browser", 2, true)
	if err != nil {
		t.Fatalf("AttachSessionMember browser: %v", err)
	}
	planViewer, err := mgr2.AttachSessionMember(ctx, sess2.SessionID, "slot-viewer", "viewer", 3, true)
	if err != nil {
		t.Fatalf("AttachSessionMember viewer: %v", err)
	}
	if got := ms.totalReqs.Load() - reqsBeforeAttach; got != 0 {
		t.Fatalf("sibling hot-mounts triggered %d S3 calls, want 0", got)
	}
	if planCoding.Source != planBrowser.Source || planCoding.Source != planViewer.Source {
		t.Fatalf("sibling slots must share identical scratch mount: %q / %q / %q", planCoding.Source, planBrowser.Source, planViewer.Source)
	}
	if planCoding.ReadOnly || !planBrowser.ReadOnly || !planViewer.ReadOnly {
		t.Fatalf("unexpected ReadOnly flags: coding=%v browser=%v viewer=%v", planCoding.ReadOnly, planBrowser.ReadOnly, planViewer.ReadOnly)
	}
	gotSeed, err := os.ReadFile(filepath.Join(planCoding.Source, "seed.dat"))
	if err != nil || !bytes.Equal(gotSeed, payload) {
		t.Fatalf("hydrated seed.dat mismatch: len=%d err=%v", len(gotSeed), err)
	}

	// RO slot presenting ReadWrite=true MUST fail closed with ErrQuarantined + ErrOwnershipMismatch!
	if err := mgr2.ConfirmSessionMemberActive(ctx, sess2.SessionID, "slot-browser", instance.WorkspaceMountEvidence{
		Present: true, Kind: instance.WorkspaceMountBind, Source: planBrowser.Source,
		Target: instance.WorkspaceTargetPath, ReadWrite: true, Labels: planBrowser.Labels,
	}); !errors.Is(err, workspace.ErrQuarantined) || !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrQuarantined+ErrOwnershipMismatch for RO slot running RW, got %v", err)
	}
	// Wrong host path MUST fail closed with ErrQuarantined + ErrOwnershipMismatch!
	if err := mgr2.ConfirmSessionMemberActive(ctx, sess2.SessionID, "slot-viewer", instance.WorkspaceMountEvidence{
		Present: true, Kind: instance.WorkspaceMountBind, Source: "/wrong/mount/dir",
		Target: instance.WorkspaceTargetPath, ReadWrite: false, Labels: planViewer.Labels,
	}); !errors.Is(err, workspace.ErrQuarantined) || !errors.Is(err, instance.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrQuarantined+ErrOwnershipMismatch for wrong mount source, got %v", err)
	}
	// Valid RW mount evidence succeeds!
	if err := mgr2.ConfirmSessionMemberActive(ctx, sess2.SessionID, "slot-coding", instance.WorkspaceMountEvidence{
		Present: true, Kind: instance.WorkspaceMountBind, Source: planCoding.Source,
		Target: instance.WorkspaceTargetPath, ReadWrite: true, Labels: planCoding.Labels,
	}); err != nil {
		t.Fatalf("ConfirmSessionMemberActive coding: %v", err)
	}
}

func TestS3MultiSlotIncremental4MiBDeltaFlushAndMidSessionCheckpoint(t *testing.T) {
	ctx := context.Background()
	ms, client := startMultiSlotS3(t)
	scratch := t.TempDir()

	// Use REAL 4 MiB default chunk size!
	backend, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch,
		ChunkSize:          chunkstore.DefaultChunkBytes, // 4 MiB
		ChunkCacheMaxBytes: 32 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, err := workspace.NewManager("ns-delta", backend, reg)
	if err != nil {
		t.Fatal(err)
	}

	sess, err := mgr.OpenSession(ctx, "ws-delta", "alice", "tenant-delta")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	plan, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-rw", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember: %v", err)
	}

	// Build two 4 MiB deterministic files (a_part1.bin, b_part2.bin) plus a small
	// tail file (z_tail.txt). Sorted tar layout puts a_part1 + b_part2 in chunks
	// 0 and 1, and z_tail.txt in chunk 2!
	part1 := bytes.Repeat([]byte("A1B2C3D4"), (4<<20)/8)
	part2 := bytes.Repeat([]byte("E5F6G7H8"), (4<<20)/8)
	if err := os.WriteFile(filepath.Join(plan.Source, "a_part1.bin"), part1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "b_part2.bin"), part2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "z_tail.txt"), []byte("version-1"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Mid-session explicit FlushSession uploads all 3 initial 4 MiB chunks.
	if err := mgr.FlushSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("FlushSession 1: %v", err)
	}
	putsAfterFirst := ms.chunkPuts.Load()
	if putsAfterFirst != 3 {
		t.Fatalf("expected 3 initial 4 MiB chunk PUTs, got %d", putsAfterFirst)
	}
	// Verify V2 HEAD and ChunkedManifest on S3.
	_, headObj, ok := ms.findHead()
	if !ok {
		t.Fatal("missing HEAD after FlushSession")
	}
	var headPtr snapshot.HeadPointer
	if err := json.Unmarshal(headObj.data, &headPtr); err != nil {
		t.Fatal(err)
	}
	if headPtr.FormatVersion != ws3.FormatVersionV2 {
		t.Fatalf("HEAD format_version = %d, want %d", headPtr.FormatVersion, ws3.FormatVersionV2)
	}
	var v2Man ws3.ChunkedManifest
	ms.mu.Lock()
	manObj := ms.objects["cloud-fs-test-bucket/"+headPtr.ManifestKey]
	ms.mu.Unlock()
	if err := json.Unmarshal(manObj.data, &v2Man); err != nil {
		t.Fatalf("unmarshal v2 manifest: %v", err)
	}
	if v2Man.FormatVersion != ws3.FormatVersionV2 || len(v2Man.Chunks) != 3 || v2Man.EntryCount != 3 || v2Man.StreamSHA256 != headPtr.ArchiveSHA256 {
		t.Fatalf("unexpected v2 manifest: %+v", v2Man)
	}

	// 2. Modify ONLY z_tail.txt -> detach slot -> CloseSession MUST upload ONLY 1 changed chunk!
	if err := os.WriteFile(filepath.Join(plan.Source, "z_tail.txt"), []byte("version-2-delta-only"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DetachSessionMember(ctx, sess.SessionID, "slot-rw"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	deltaPuts := ms.chunkPuts.Load() - putsAfterFirst
	if deltaPuts != 1 {
		t.Fatalf("expected incremental 4 MiB delta flush to PUT ONLY 1 changed chunk, got %d", deltaPuts)
	}
	if ms.chunkHeads.Load() < 2 {
		t.Fatalf("expected unchanged chunks to verify presence via 0-byte HEAD, got chunkHeads=%d", ms.chunkHeads.Load())
	}
	// Scratch directory MUST be cleaned up and pins released after confirmed CloseSession.
	if _, err := os.Stat(plan.Source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session scratch mount still exists after CloseSession: %v", err)
	}
	telAfterClose := mgr.ObserveStorageTelemetry()
	if telAfterClose.PinnedArtifacts != 0 {
		t.Fatalf("expected 0 pinned artifacts after CloseSession, got %d", telAfterClose.PinnedArtifacts)
	}

	// 3. Reopen workspace in a brand-new cold backend and verify full integrity!
	coldBackend, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        t.TempDir(),
		ChunkSize:          chunkstore.DefaultChunkBytes,
		ChunkCacheMaxBytes: 32 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	regCold, _ := workspace.OpenRegistry("")
	mgrCold, err := workspace.NewManager("ns-delta", coldBackend, regCold)
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := mgrCold.OpenSession(ctx, "ws-delta", "alice", "tenant-delta")
	if err != nil {
		t.Fatalf("OpenSession cold: %v", err)
	}
	plan2, err := mgrCold.AttachSessionMember(ctx, sess2.SessionID, "slot-check", "coding", 1, true)
	if err != nil {
		t.Fatal(err)
	}
	got1, err := os.ReadFile(filepath.Join(plan2.Source, "a_part1.bin"))
	if err != nil || !bytes.Equal(got1, part1) {
		t.Fatalf("a_part1.bin mismatch: len=%d err=%v", len(got1), err)
	}
	got2, err := os.ReadFile(filepath.Join(plan2.Source, "b_part2.bin"))
	if err != nil || !bytes.Equal(got2, part2) {
		t.Fatalf("b_part2.bin mismatch: len=%d err=%v", len(got2), err)
	}
	gotTail, err := os.ReadFile(filepath.Join(plan2.Source, "z_tail.txt"))
	if err != nil || string(gotTail) != "version-2-delta-only" {
		t.Fatalf("z_tail.txt = (%q, %v), want version-2-delta-only", string(gotTail), err)
	}
}

func TestS3MultiSlotV1ToV2ReadWriteCompatibilityAndInteroperability(t *testing.T) {
	ctx := context.Background()
	ms, client := startMultiSlotS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 4 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Step 1: Write a legacy FormatVersionV1 monolithic .tar HEAD directly via
	// backend.Commit() for the exact physical volume a Composable session will open!
	ns := "ns-compat"
	physicalVol := workspace.DeriveComposableVolumeName(ns, "tenant-c", "ws-compat")
	wsID := workspace.DeriveWorkspaceID(ns, physicalVol)
	v1Binding := workspace.Binding{
		InstanceID:              "inst-legacy-v1",
		WorkspaceID:             wsID,
		Namespace:               ns,
		VolumeName:              physicalVol,
		Backend:                 workspace.BackendS3,
		StorageProfileID:        backend.StorageProfileID(),
		FormatVersion:           workspace.FormatVersionV1,
		AttachmentID:            "att-legacy-v1",
		Generation:              1,
		Fence:                   1,
		MaterializationComplete: true,
		WritePossible:           true,
	}
	v1Plan, err := backend.PrepareMount(ctx, v1Binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Plan.Source, "legacy.txt"), []byte("from-v1-tar"), 0o644); err != nil {
		t.Fatal(err)
	}
	v1Rec := workspace.WorkspaceRecord{
		WorkspaceID:      wsID,
		Namespace:        ns,
		VolumeName:       physicalVol,
		Backend:          workspace.BackendS3,
		StorageProfileID: backend.StorageProfileID(),
	}
	if err := backend.Commit(ctx, &v1Binding, &v1Rec, workspace.CommitHooks{}); err != nil {
		t.Fatalf("legacy V1 Commit: %v", err)
	}
	_ = backend.CleanupAfterRemove(ctx, v1Binding)

	_, headBefore, ok := ms.findHead()
	if !ok {
		t.Fatal("missing V1 HEAD")
	}
	var headPtr1 snapshot.HeadPointer
	if err := json.Unmarshal(headBefore.data, &headPtr1); err != nil {
		t.Fatal(err)
	}
	if headPtr1.FormatVersion != snapshot.FormatVersionV1 {
		t.Fatalf("expected legacy V1 HEAD format_version=1, got %d", headPtr1.FormatVersion)
	}

	// Step 2: Open in multi-slot Composable session -> hydrates V1 seamlessly!
	reg, _ := workspace.OpenRegistry("")
	mgr, err := workspace.NewManager(ns, backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.OpenSession(ctx, "ws-compat", "alice", "tenant-c")
	if err != nil {
		t.Fatalf("OpenSession over V1 HEAD: %v", err)
	}
	plan, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-1", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	gotLegacy, err := os.ReadFile(filepath.Join(plan.Source, "legacy.txt"))
	if err != nil || string(gotLegacy) != "from-v1-tar" {
		t.Fatalf("legacy.txt = (%q, %v), want from-v1-tar", string(gotLegacy), err)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "v2.txt"), []byte("added-in-v2-multislot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DetachSessionMember(ctx, sess.SessionID, "slot-1"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession upgrading V1->V2: %v", err)
	}

	// Verify HEAD upgraded cleanly to FormatVersionV2!
	_, headAfter, ok := ms.findHead()
	if !ok {
		t.Fatal("missing V2 HEAD")
	}
	var headPtr2 snapshot.HeadPointer
	if err := json.Unmarshal(headAfter.data, &headPtr2); err != nil {
		t.Fatal(err)
	}
	if headPtr2.FormatVersion != ws3.FormatVersionV2 {
		t.Fatalf("expected upgraded V2 HEAD format_version=2, got %d", headPtr2.FormatVersion)
	}

	// Step 3: Single-instance Hydrate can ALSO read the upgraded V2 HEAD cleanly!
	instBinding := workspace.Binding{
		InstanceID:       "inst-read-v2",
		WorkspaceID:      wsID,
		Namespace:        ns,
		VolumeName:       physicalVol,
		Backend:          workspace.BackendS3,
		StorageProfileID: backend.StorageProfileID(),
		FormatVersion:    workspace.FormatVersionV1,
		AttachmentID:     "att-read-v2",
		Generation:       3,
		Fence:            3,
	}
	instPlan, err := backend.PrepareMount(ctx, instBinding)
	if err != nil {
		t.Fatal(err)
	}
	instRec := workspace.WorkspaceRecord{
		WorkspaceID:      wsID,
		Namespace:        ns,
		VolumeName:       physicalVol,
		Backend:          workspace.BackendS3,
		StorageProfileID: backend.StorageProfileID(),
	}
	if err := backend.Hydrate(ctx, &instBinding, &instRec, workspace.HydrateHooks{}); err != nil {
		t.Fatalf("single-instance Hydrate over V2 HEAD: %v", err)
	}
	bLegacy, err := os.ReadFile(filepath.Join(instPlan.Source, "legacy.txt"))
	if err != nil || string(bLegacy) != "from-v1-tar" {
		t.Fatalf("single-instance read legacy.txt = (%q, %v)", string(bLegacy), err)
	}
	bV2, err := os.ReadFile(filepath.Join(instPlan.Source, "v2.txt"))
	if err != nil || string(bV2) != "added-in-v2-multislot" {
		t.Fatalf("single-instance read v2.txt = (%q, %v)", string(bV2), err)
	}
}

func TestS3MultiSlotPendingCommitRecoveryAndCASConflictQuarantine(t *testing.T) {
	ctx := context.Background()
	ms, client := startMultiSlotS3(t)
	dir := t.TempDir()
	scratch := filepath.Join(dir, "scratch")
	regPath := filepath.Join(dir, "bindings.json")

	backend1, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg1, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr1, err := workspace.NewManager("ns-recover", backend1, reg1)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Open session, write precious data, detach slot.
	sess, err := mgr1.OpenSession(ctx, "ws-rec", "alice", "tenant-r")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := mgr1.AttachSessionMember(ctx, sess.SessionID, "slot-1", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "survive.txt"), []byte("must-survive-dropped-head"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.DetachSessionMember(ctx, sess.SessionID, "slot-1"); err != nil {
		t.Fatal(err)
	}

	// Inject BOTH dropped HEAD PUT reply AND failed immediate HEAD GET!
	ms.mu.Lock()
	ms.dropHeadPutReply = true
	ms.failHeadGets = true
	ms.mu.Unlock()

	if err := mgr1.CloseSession(ctx, sess.SessionID); err == nil {
		t.Fatal("expected CloseSession to fail during double network fault")
	}
	// Scratch MUST still exist and session MUST be in commit_pending with PendingCommit persisted!
	if _, err := os.Stat(filepath.Join(plan.Source, "survive.txt")); err != nil {
		t.Fatalf("scratch lost during commit_pending: %v", err)
	}
	persisted, ok := reg1.GetSession(sess.SessionID)
	if !ok || persisted.SyncState != workspace.SyncStateCommitPending || persisted.PendingCommit == nil {
		t.Fatalf("expected commit_pending + PendingCommit persisted, got ok=%v sess=%+v", ok, persisted)
	}
	if err := reg1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate controller restart + network heal.
	ms.mu.Lock()
	ms.failHeadGets = false
	ms.mu.Unlock()

	backend2, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := workspace.OpenRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg2.Close() }()
	mgr2, err := workspace.NewManager("ns-recover", backend2, reg2)
	if err != nil {
		t.Fatal(err)
	}

	// Retry CloseSession MUST idempotently reconcile PendingCommit (NO Conflict!) and clean up scratch!
	if err := mgr2.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession after restart failed to reconcile PendingCommit: %v", err)
	}
	if _, err := os.Stat(plan.Source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scratch not removed after reconciled CloseSession: %v", err)
	}

	// 2. Now open Session 2 (hydrates V2 + pins manifest), write local edit,
	//    and simulate concurrent writer mutating remote HEAD ETag -> CAS conflict!
	sess2, err := mgr2.OpenSession(ctx, "ws-rec", "alice", "tenant-r")
	if err != nil {
		t.Fatalf("OpenSession 2: %v", err)
	}
	plan2, err := mgr2.AttachSessionMember(ctx, sess2.SessionID, "slot-2", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan2.Source, "survive.txt"), []byte("local-conflicted-copy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr2.DetachSessionMember(ctx, sess2.SessionID, "slot-2"); err != nil {
		t.Fatal(err)
	}

	// Tamper remote HEAD ETag to simulate concurrent writer.
	headKey, headObj, ok := ms.findHead()
	if !ok {
		t.Fatal("missing HEAD")
	}
	ms.mu.Lock()
	headObj.etag = `"ffffffffffffffffffffffffffffffff"`
	ms.objects[headKey] = headObj
	ms.mu.Unlock()

	err = mgr2.CloseSession(ctx, sess2.SessionID)
	if !errors.Is(err, instance.ErrWorkspaceProtected) || !errors.Is(err, workspace.ErrConflict) {
		t.Fatalf("CloseSession under CAS conflict = %v, want ErrWorkspaceProtected+ErrConflict", err)
	}
	conflicted, ok := reg2.GetSession(sess2.SessionID)
	if !ok || conflicted.State != workspace.SessionQuarantined || conflicted.SyncState != workspace.SyncStateConflict {
		t.Fatalf("expected quarantined/conflict session, got ok=%v sess=%+v", ok, conflicted)
	}
	// Scratch copy & manifest pin MUST be strictly retained!
	gotLocal, err := os.ReadFile(filepath.Join(plan2.Source, "survive.txt"))
	if err != nil || string(gotLocal) != "local-conflicted-copy" {
		t.Fatalf("conflicted local data lost: (%q, %v)", string(gotLocal), err)
	}
	evicted, _ := backend2.EvictChunkCache()
	if evicted != 0 {
		t.Fatalf("pinned manifest evicted after CAS conflict: evicted=%d", evicted)
	}
	tel := mgr2.ObserveStorageTelemetry()
	if tel.PinnedArtifacts != 1 || tel.ConflictCount < 1 {
		t.Fatalf("unexpected telemetry after CAS conflict: %+v", tel)
	}
	// Subsequent CloseSession MUST refuse!
	if err := mgr2.CloseSession(ctx, sess2.SessionID); !errors.Is(err, instance.ErrWorkspaceProtected) {
		t.Fatalf("second CloseSession on conflicted session = %v, want ErrWorkspaceProtected", err)
	}
}

func TestS3MultiSlotSnapshotsRoundTripSecurityAndReadOnlySession(t *testing.T) {
	ctx := context.Background()
	ms, client := startMultiSlotS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 4 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, err := workspace.NewManager("ns-snap", backend, reg)
	if err != nil {
		t.Fatal(err)
	}
	if !mgr.SupportsSnapshots() {
		t.Fatal("expected S3 backend to support SessionSnapshotBackend")
	}

	sess, err := mgr.OpenSession(ctx, "ws-snap", "alice", "tenant-s")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-1", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	roDir := filepath.Join(plan.Source, "locked")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "secret.txt"), []byte("snap-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		_ = os.Chmod(filepath.Join(roDir, "secret.txt"), 0o400)
		_ = os.Chmod(roDir, 0o500)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "root.txt"), []byte("root-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Archive snapshot via Manager.ArchiveSession.
	var snapBuf bytes.Buffer
	archStats, err := mgr.ArchiveSession(ctx, sess.SessionID, &snapBuf)
	if err != nil {
		t.Fatalf("ArchiveSession: %v", err)
	}
	if archStats.EntryCount != 3 || !strings.HasPrefix(archStats.ArchiveSHA256, "sha256:") {
		t.Fatalf("unexpected ArchiveStats: %+v", archStats)
	}

	// Malicious tar archive with path traversal MUST fail RestoreSession without touching workspace!
	var badTar bytes.Buffer
	tw := tar.NewWriter(&badTar)
	_ = tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	if _, err := mgr.RestoreSession(ctx, sess.SessionID, bytes.NewReader(badTar.Bytes())); err == nil {
		t.Fatal("expected RestoreSession to reject traversal tar")
	}

	// Record mount inode, mutate workspace, and verify symlink fails ArchiveSession.
	mountStatBefore, err := os.Stat(plan.Source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(plan.Source, "badlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ArchiveSession(ctx, sess.SessionID, io.Discard); !errors.Is(err, snapshot.ErrUnsupportedEntry) {
		t.Fatalf("ArchiveSession with symlink = %v, want ErrUnsupportedEntry", err)
	}
	_ = os.Remove(filepath.Join(plan.Source, "badlink"))
	if err := os.WriteFile(filepath.Join(plan.Source, "root.txt"), []byte("mutated-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "extra.txt"), []byte("should-disappear"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Flush mutated state first so WritePossible can be verified after RestoreSession on a clean session.
	if err := mgr.DetachSessionMember(ctx, sess.SessionID, "slot-1"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.FlushSession(ctx, sess.SessionID); err != nil {
		t.Fatal(err)
	}
	cleanSess, _ := reg.GetSession(sess.SessionID)
	if cleanSess.WritePossible {
		t.Fatal("expected WritePossible=false after FlushSession with 0 writable members")
	}

	// Restore snapshot v1 -> must preserve mount inode, restore files, and re-arm WritePossible=true!
	restStats, err := mgr.RestoreSession(ctx, sess.SessionID, bytes.NewReader(snapBuf.Bytes()))
	if err != nil {
		t.Fatalf("RestoreSession: %v", err)
	}
	if restStats.EntryCount != 3 {
		t.Fatalf("restStats.EntryCount = %d, want 3", restStats.EntryCount)
	}
	mountStatAfter, err := os.Stat(plan.Source)
	if err != nil || !os.SameFile(mountStatBefore, mountStatAfter) {
		t.Fatal("RestoreSession replaced mount directory inode instead of preserving it for live containers")
	}
	if got, err := os.ReadFile(filepath.Join(plan.Source, "root.txt")); err != nil || string(got) != "root-v1" {
		t.Fatalf("restored root.txt = (%q, %v), want root-v1", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(plan.Source, "extra.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("extra.txt should be gone after restore: %v", err)
	}
	dirtyAfterRestore, _ := reg.GetSession(sess.SessionID)
	if !dirtyAfterRestore.WritePossible {
		t.Fatal("RestoreSession must mark WritePossible=true on S3 session so restored state flushes")
	}

	// CloseSession flushes restored v1 snapshot to S3!
	if err := mgr.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession after restore: %v", err)
	}

	// Re-open with ONLY a read-only slot -> CloseSession MUST perform 0 S3 PUTs and clean up!
	sessRO, err := mgr.OpenSession(ctx, "ws-snap", "alice", "tenant-s")
	if err != nil {
		t.Fatalf("OpenSession RO: %v", err)
	}
	planRO, err := mgr.AttachSessionMember(ctx, sessRO.SessionID, "slot-ro", "viewer", 1, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(planRO.Source, "root.txt")); err != nil || string(got) != "root-v1" {
		t.Fatalf("rehydrated restored root.txt = (%q, %v), want root-v1", string(got), err)
	}
	if err := mgr.DetachSessionMember(ctx, sessRO.SessionID, "slot-ro"); err != nil {
		t.Fatal(err)
	}
	putsBeforeROClose := ms.allPuts.Load()
	if err := mgr.CloseSession(ctx, sessRO.SessionID); err != nil {
		t.Fatalf("CloseSession RO-only: %v", err)
	}
	if got := ms.allPuts.Load() - putsBeforeROClose; got != 0 {
		t.Fatalf("RO-only session performed %d S3 PUTs on CloseSession, want 0", got)
	}
	if _, err := os.Stat(planRO.Source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RO-only session scratch not cleaned: %v", err)
	}
}

func TestS3EndToEndObserveWorkspaceStorageAndTelemetry(t *testing.T) {
	ctx := context.Background()
	_, client := startMultiSlotS3(t)
	scratch := t.TempDir()

	backend, err := ws3.New(ws3.Config{
		Client:             client,
		ScratchRoot:        scratch,
		ChunkSize:          64 << 10,
		ChunkCacheMaxBytes: 8 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := workspace.OpenRegistry("")
	mgr, err := workspace.NewManager("ns-obs", backend, reg)
	if err != nil {
		t.Fatal(err)
	}

	sess, err := mgr.OpenSession(ctx, "ws-obs", "alice", "tenant-o")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := mgr.AttachSessionMember(ctx, sess.SessionID, "slot-rw", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan.Source, "hello.txt"), []byte("telemetry-test"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.FlushSession(ctx, sess.SessionID); err != nil {
		t.Fatal(err)
	}

	obs := mgr.ObserveWorkspaceStorage(ctx, "tenant-o", "ws-obs", sess.SessionID)
	if obs.BackendKind != workspace.BackendS3 ||
		obs.SyncState != workspace.SyncStateCommitted ||
		obs.Generation != 1 ||
		obs.MultiSlotActiveMembers != 1 ||
		obs.LastFlushedAt == nil ||
		len(obs.ETagShort) != 12 {
		t.Fatalf("unexpected ObservedWorkspaceStorage: %+v", obs)
	}
	// Verify zero sensitive leakage in serialized JSON of both observation structs!
	rawObs, _ := json.Marshal(obs)
	tel := mgr.ObserveStorageTelemetry()
	rawTel, _ := json.Marshal(tel)
	combined := string(rawObs) + string(rawTel)
	for _, forbidden := range []string{scratch, "cloud-fs-test-bucket", "AKID_MULTI", "SECRET_MULTI", "https://", "127.0.0.1"} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("observation output leaked sensitive value %q: %s", forbidden, combined)
		}
	}

	if tel.BackendKind != workspace.BackendS3 ||
		!tel.MultiSlotEnabled ||
		tel.ActiveSessions != 1 ||
		tel.ChunkCacheBytes <= 0 ||
		tel.ChunkCacheMaxBytes != 8<<20 ||
		tel.PinnedArtifacts != 1 ||
		tel.HydrateOps != 1 ||
		tel.FlushOps != 1 ||
		tel.FlushFailures != 0 ||
		tel.ConflictCount != 0 ||
		tel.QuarantinedCount != 0 {
		t.Fatalf("unexpected StorageTelemetrySnapshot: %+v", tel)
	}

	// Verify standalone /instances S3 telemetry also updates cleanly.
	drv := newLocalMountDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv, instance.WithWorkspaceCoordinator(mgr))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Create(ctx, instance.Spec{Name: "obs-inst", Workload: instance.WorkloadShell, WorkspaceVolume: "df-ws-obs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	tel2 := mgr.ObserveStorageTelemetry()
	if tel2.ActiveBindings != 1 || tel2.HydrateOps != 2 {
		t.Fatalf("expected ActiveBindings=1 HydrateOps=2 after instance start, got %+v", tel2)
	}
}

package composable

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
)

type stubSlotFileTransfer struct {
	mu           sync.Mutex
	files        map[string][]byte
	readStarted  chan struct{}
	releaseRead  chan struct{}
	lastSlotID   string
	writeCalls   int
	extractCalls int
}

func newStubSlotFileTransfer() *stubSlotFileTransfer {
	return &stubSlotFileTransfer{
		files: make(map[string][]byte),
	}
}

func (s *stubSlotFileTransfer) ReadSlotFile(_ context.Context, slotID, _ string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	if s.readStarted != nil {
		close(s.readStarted)
	}
	if s.releaseRead != nil {
		<-s.releaseRead
	}
	s.mu.Lock()
	s.lastSlotID = slotID
	data, ok := s.files[req.Path]
	s.mu.Unlock()
	if !ok {
		return instance.FileReadResult{}, instance.ErrFileNotFound
	}
	if dst != nil {
		_, _ = dst.Write(data)
	}
	return instance.FileReadResult{
		Path:      req.Path,
		SizeBytes: int64(len(data)),
		SHA256:    "stub-sha",
	}, nil
}

func (s *stubSlotFileTransfer) WriteSlotFile(_ context.Context, slotID, _ string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	s.mu.Lock()
	s.writeCalls++
	s.lastSlotID = slotID
	if req.Append {
		s.files[req.Path] = append(s.files[req.Path], data...)
	} else {
		s.files[req.Path] = data
	}
	s.mu.Unlock()
	return instance.FileWriteResult{
		Path:      req.Path,
		SizeBytes: int64(len(data)),
		Appended:  req.Append,
	}, nil
}

func (s *stubSlotFileTransfer) DeleteSlotFile(_ context.Context, slotID, _ string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSlotID = slotID
	if _, ok := s.files[req.Path]; !ok {
		if req.IgnoreMissing {
			return instance.FileDeleteResult{Path: req.Path, Deleted: false}, nil
		}
		return instance.FileDeleteResult{}, instance.ErrFileNotFound
	}
	delete(s.files, req.Path)
	return instance.FileDeleteResult{Path: req.Path, Deleted: true}, nil
}

func (s *stubSlotFileTransfer) ExtractSlotArchive(_ context.Context, slotID, _ string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	tr := tar.NewReader(tarStream)
	files := 0
	var total int64
	s.mu.Lock()
	s.extractCalls++
	s.lastSlotID = slotID
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.mu.Unlock()
			return instance.ArchiveExtractResult{}, err
		}
		if hdr.Typeflag == tar.TypeReg {
			body, _ := io.ReadAll(tr)
			s.files[req.Dest+"/"+hdr.Name] = body
			files++
			total += int64(len(body))
		}
	}
	s.mu.Unlock()
	replaced := append([]string{}, req.Replace...)
	return instance.ArchiveExtractResult{
		Dest:           req.Dest,
		FilesExtracted: files,
		BytesExtracted: total,
		Replaced:       replaced,
	}, nil
}

func (s *stubSlotFileTransfer) PackSlotArchive(_ context.Context, slotID, _ string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	s.mu.Lock()
	s.lastSlotID = slotID
	snapshot := make(map[string][]byte, len(s.files))
	for k, v := range s.files {
		snapshot[k] = append([]byte(nil), v...)
	}
	s.mu.Unlock()

	tw := tar.NewWriter(dst)
	prefix := req.Path + "/"
	files := 0
	var total int64
	for k, v := range snapshot {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rel := strings.TrimPrefix(k, prefix)
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     rel,
			Mode:     0o644,
			Size:     int64(len(v)),
		})
		_, _ = tw.Write(v)
		files++
		total += int64(len(v))
	}
	_ = tw.Close()
	return instance.ArchivePackResult{
		Path:        req.Path,
		FilesPacked: files,
		BytesPacked: total,
	}, nil
}

type noopRichAllocator struct {
	mu          sync.Mutex
	allocations int
}

func (a *noopRichAllocator) Allocate(_ context.Context, req AllocationRequest) (AllocationResult, error) {
	a.mu.Lock()
	a.allocations++
	a.mu.Unlock()
	return AllocationResult{SlotID: req.SlotID, ResourceKind: ResourceKindComposableSlot}, nil
}

func (a *noopRichAllocator) DestroySlot(_ context.Context, _ string, _ DestroySlotRequest) error {
	return nil
}

func TestWorkspaceFileTransferTenantIsolationGenerationAndPinning(t *testing.T) {
	ctx := context.Background()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetBrowser: {Enabled: boolPtr(true)},
			"coding-dev":  {Enabled: boolPtr(true), Image: "sandbox/coding-dev:local"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ft := newStubSlotFileTransfer()
	alloc := &noopRichAllocator{}
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	mgr, err := NewManager(
		nil,
		WithRegistry(reg),
		WithRichAllocator(alloc),
		WithSlotFileTransfer(ft),
		WithClock(clock),
	)
	if err != nil {
		t.Fatal(err)
	}

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-files",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write + Read + Append + Delete roundtrip.
	wRes, err := mgr.WriteWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileWriteRequest{
		Path: "/mnt/user-data/hello.bin",
	}, bytes.NewReader([]byte{0x00, 'o', 'k'}))
	if err != nil || wRes.WorkspaceGeneration != ws.Generation || wRes.SizeBytes != 3 || wRes.SHA256 == "" {
		t.Fatalf("WriteWorkspaceFileForTenant = (%+v, %v)", wRes, err)
	}
	var out bytes.Buffer
	rRes, err := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileReadRequest{
		Path: "/mnt/user-data/hello.bin",
	}, &out)
	if err != nil || !bytes.Equal(out.Bytes(), []byte{0x00, 'o', 'k'}) || rRes.WorkspaceGeneration != ws.Generation {
		t.Fatalf("ReadWorkspaceFileForTenant = (%+v, %x, %v)", rRes, out.Bytes(), err)
	}

	// Non-exec capability ("browser") MUST be rejected BEFORE spawning any slot!
	beforeAllocs := alloc.allocations
	if _, err := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityBrowser, instance.FileReadRequest{
		Path: "/mnt/user-data/hello.bin",
	}, io.Discard); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("non-exec capability = %v, want ErrInvalidWorkspace", err)
	}
	if alloc.allocations != beforeAllocs {
		t.Fatalf("expected zero slot allocations on non-exec capability, got delta %d", alloc.allocations-beforeAllocs)
	}

	// Cross-tenant isolation and stale generation.
	if _, err := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-b", ws.ID, 0, "", instance.FileReadRequest{
		Path: "/mnt/user-data/hello.bin",
	}, io.Discard); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("cross-tenant read = %v, want ErrWorkspaceMissing", err)
	}
	if _, err := mgr.DeleteWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation+99, "", instance.FileDeleteRequest{
		Path: "/mnt/user-data/hello.bin",
	}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale generation delete = %v, want ErrStaleGeneration", err)
	}

	// Invalid tar archive fails BEFORE touching slot driver.
	var badTar bytes.Buffer
	tw := tar.NewWriter(&badTar)
	_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: "bad", Linkname: "/etc/passwd"})
	_ = tw.Close()
	if _, err := mgr.ExtractWorkspaceArchiveForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ArchiveExtractRequest{
		Dest:    "/mnt/projected",
		Replace: []string{"public"},
	}, &badTar); !errors.Is(err, instance.ErrArchiveInvalid) {
		t.Fatalf("invalid archive = %v, want ErrArchiveInvalid", err)
	}
	if ft.extractCalls != 0 {
		t.Fatalf("expected zero driver extract calls on invalid tar, got %d", ft.extractCalls)
	}

	// Valid archive extract + pack roundtrip.
	var goodTar bytes.Buffer
	gtw := tar.NewWriter(&goodTar)
	_ = gtw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "public/b.md", Mode: 0o644, Size: 6})
	_, _ = gtw.Write([]byte("bundle"))
	_ = gtw.Close()
	exRes, err := mgr.ExtractWorkspaceArchiveForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ArchiveExtractRequest{
		Dest:     "/mnt/projected",
		Replace:  []string{"public"},
		ReadOnly: true,
	}, &goodTar)
	if err != nil || exRes.FilesExtracted != 1 || len(exRes.Replaced) != 1 {
		t.Fatalf("ExtractWorkspaceArchiveForTenant = (%+v, %v)", exRes, err)
	}
	var packed bytes.Buffer
	pRes, err := mgr.PackWorkspaceArchiveForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ArchivePackRequest{
		Path: "/mnt/projected",
	}, &packed)
	if err != nil || pRes.FilesPacked != 1 {
		t.Fatalf("PackWorkspaceArchiveForTenant = (%+v, %v)", pRes, err)
	}

	// Slot pinning: while ReadWorkspaceFileForTenant is blocked, ReapIdleSlots
	// MUST NOT reap the coding slot even past TTL.
	ft.readStarted = make(chan struct{})
	ft.releaseRead = make(chan struct{})
	readDone := make(chan error, 1)
	go func() {
		_, rErr := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileReadRequest{
			Path: "/mnt/user-data/hello.bin",
		}, io.Discard)
		readDone <- rErr
	}()
	<-ft.readStarted

	clockMu.Lock()
	now = now.Add(2 * time.Hour)
	clockMu.Unlock()
	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, nil)
	if err != nil {
		t.Fatalf("ReapIdleSlots: %v", err)
	}
	if len(reaped) != 0 {
		t.Fatalf("expected pinned slot not reaped during active file transfer, got %+v", reaped)
	}
	close(ft.releaseRead)
	if err := <-readDone; err != nil {
		t.Fatalf("blocked read failed: %v", err)
	}

	// Read-only file ops (Read/Pack) MUST NEVER cold-attach an unattached exec
	// capability (prevents composable:read privilege escalation).
	beforeROAllocs := alloc.allocations
	if _, err := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "coding-dev", instance.FileReadRequest{
		Path: "/mnt/user-data/hello.bin",
	}, io.Discard); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("ReadWorkspaceFileForTenant(unattached coding-dev) = %v, want ErrSlotMissing", err)
	}
	if _, err := mgr.PackWorkspaceArchiveForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "coding-dev", instance.ArchivePackRequest{
		Path: "/mnt/user-data",
	}, io.Discard); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("PackWorkspaceArchiveForTenant(unattached coding-dev) = %v, want ErrSlotMissing", err)
	}
	if alloc.allocations != beforeROAllocs {
		t.Fatalf("read-only file ops must never allocate slots, got delta %d", alloc.allocations-beforeROAllocs)
	}

	// Pre-spool validation: Write/Extract with wrong tenant or stale generation
	// MUST fail BEFORE reading from src (avoiding 64 MiB unauthenticated spooling).
	panicReader := &failOnReadReader{}
	if _, err := mgr.WriteWorkspaceFileForTenant(ctx, "tenant-b", ws.ID, 0, "", instance.FileWriteRequest{
		Path: "/mnt/user-data/denied.bin",
	}, panicReader); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("cross-tenant write = %v, want ErrWorkspaceMissing", err)
	}
	if panicReader.reads != 0 {
		t.Fatalf("expected 0 reads on cross-tenant write preflight failure, got %d", panicReader.reads)
	}
	if _, err := mgr.ExtractWorkspaceArchiveForTenant(ctx, "tenant-a", ws.ID, ws.Generation+99, "", instance.ArchiveExtractRequest{
		Dest: "/mnt/user-data",
	}, panicReader); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale generation extract = %v, want ErrStaleGeneration", err)
	}
	if panicReader.reads != 0 {
		t.Fatalf("expected 0 reads on stale generation extract preflight failure, got %d", panicReader.reads)
	}

	// Delete file.
	dRes, err := mgr.DeleteWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileDeleteRequest{
		Path: "/mnt/user-data/hello.bin",
	})
	if err != nil || !dRes.Deleted {
		t.Fatalf("DeleteWorkspaceFileForTenant = (%+v, %v)", dRes, err)
	}
}

func TestWorkspaceFileTransferCustomProjectedMountPath(t *testing.T) {
	ctx := context.Background()
	ft := newStubSlotFileTransfer()
	alloc := &noopRichAllocator{}
	sink := &spyFileSecuritySink{}
	mgr, err := NewManager(
		nil,
		WithRichAllocator(alloc),
		WithSlotFileTransfer(ft),
		WithProjectedMountPath("/mnt/assets"),
		WithFileSecurityMetricsSink(sink),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := mgr.ProjectedMountPath(); got != "/mnt/assets" {
		t.Fatalf("ProjectedMountPath() = %q, want /mnt/assets", got)
	}
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-assets",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Default /mnt/projected must be rejected when /mnt/assets is configured.
	if _, err := mgr.WriteWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileWriteRequest{
		Path: "/mnt/projected/nope.txt",
	}, strings.NewReader("nope")); !errors.Is(err, instance.ErrFilePathInvalid) {
		t.Fatalf("write to unconfigured /mnt/projected = %v, want ErrFilePathInvalid", err)
	}

	// Custom /mnt/assets write/read/delete works and records projected sync metrics.
	if _, err := mgr.WriteWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileWriteRequest{
		Path: "/mnt/assets/readme.txt",
	}, strings.NewReader("asset-body")); err != nil {
		t.Fatalf("write /mnt/assets/readme.txt: %v", err)
	}
	var out bytes.Buffer
	if _, err := mgr.ReadWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileReadRequest{
		Path: "/mnt/assets/readme.txt",
	}, &out); err != nil || out.String() != "asset-body" {
		t.Fatalf("read /mnt/assets/readme.txt = (%q, %v)", out.String(), err)
	}
	if _, err := mgr.DeleteWorkspaceFileForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.FileDeleteRequest{
		Path: "/mnt/assets/readme.txt",
	}); err != nil {
		t.Fatalf("delete /mnt/assets/readme.txt: %v", err)
	}

	inv, err := mgr.ObserveInventoryContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inv.FileSecurity.ProjectedSyncOps != 2 || inv.FileSecurity.ProjectedSyncErrors != 0 {
		t.Fatalf("unexpected projected sync counters: %+v", inv.FileSecurity)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.projectedSync) != 2 {
		t.Fatalf("expected 2 projectedSync sink calls, got %v", sink.projectedSync)
	}
}

type failOnReadReader struct {
	reads int
}

func (r *failOnReadReader) Read(_ []byte) (int, error) {
	r.reads++
	return 0, errors.New("reader should not have been touched before preflight")
}

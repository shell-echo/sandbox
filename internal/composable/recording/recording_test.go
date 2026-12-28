package recording

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/recordingwebm"
)

func makeTestVP8Keyframe(w, h, pad int) []byte {
	f := make([]byte, 10+pad)
	f[0] = 0x10
	f[3] = 0x9d
	f[4] = 0x01
	f[5] = 0x2a
	binary.LittleEndian.PutUint16(f[6:8], uint16(w&0x3fff))
	binary.LittleEndian.PutUint16(f[8:10], uint16(h&0x3fff))
	return f
}

func makeTestVP8Interframe(pad int) []byte {
	f := make([]byte, 4+pad)
	f[0] = 0x11
	return f
}

func makeIVFHeader(w, h, fps int) []byte {
	hdr := make([]byte, 32)
	copy(hdr[0:4], "DKIF")
	binary.LittleEndian.PutUint16(hdr[4:6], 0)
	binary.LittleEndian.PutUint16(hdr[6:8], 32)
	copy(hdr[8:12], "VP80")
	binary.LittleEndian.PutUint16(hdr[12:14], uint16(w))
	binary.LittleEndian.PutUint16(hdr[14:16], uint16(h))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(fps)) // denominator
	binary.LittleEndian.PutUint32(hdr[20:24], 1)           // numerator
	return hdr
}

func makeIVFFrame(ts uint64, payload []byte) []byte {
	out := make([]byte, 12+len(payload))
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint64(out[4:12], ts)
	copy(out[12:], payload)
	return out
}

type fakeIVFStream struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	closed atomic.Bool
}

func newFakeIVFStream(w, h, fps int, interval time.Duration, maxFrames int, pad int) *fakeIVFStream {
	pr, pw := io.Pipe()
	st := &fakeIVFStream{r: pr, w: pw}
	go func() {
		defer func() { _ = pw.Close() }()
		if _, err := pw.Write(makeIVFHeader(w, h, fps)); err != nil {
			return
		}
		kfEvery := max(1, fps*2)
		for i := 0; maxFrames == 0 || i < maxFrames; i++ {
			if st.closed.Load() {
				return
			}
			var frame []byte
			if i%kfEvery == 0 {
				frame = makeTestVP8Keyframe(w, h, pad)
			} else {
				frame = makeTestVP8Interframe(pad / 2)
			}
			if _, err := pw.Write(makeIVFFrame(uint64(i), frame)); err != nil {
				return
			}
			if interval > 0 {
				time.Sleep(interval)
			}
		}
	}()
	return st
}

func (s *fakeIVFStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *fakeIVFStream) Close() error {
	s.closed.Store(true)
	_ = s.w.Close()
	return s.r.Close()
}

type fakeSource struct {
	mu       sync.Mutex
	openFn   func(ctx context.Context, slotID, kind string, opts composable.SlotRecordingVideoOptions) (composable.SlotVideoStream, error)
	opened   int
	lastOpts composable.SlotRecordingVideoOptions
}

func (f *fakeSource) OpenRecordingVideoStream(ctx context.Context, slotID, kind string, opts composable.SlotRecordingVideoOptions) (composable.SlotVideoStream, error) {
	f.mu.Lock()
	f.opened++
	f.lastOpts = opts
	fn := f.openFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, slotID, kind, opts)
	}
	return newFakeIVFStream(opts.Width, opts.Height, opts.MaxFPS, 5*time.Millisecond, 0, 64), nil
}

type fakeVerifier struct {
	mu         sync.Mutex
	binding    SlotBinding
	err        error
	pinCount   atomic.Int32
	touchCount atomic.Int32
}

func (v *fakeVerifier) VerifyRecordingSlot(_ context.Context, tenantID, workspaceID string, expectedWSGen uint64, capID composable.Capability, expectedSlotGen uint64) (SlotBinding, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.err != nil {
		return SlotBinding{}, v.err
	}
	b := v.binding
	if b.TenantID != tenantID || b.WorkspaceID != workspaceID || b.Capability != capID {
		return SlotBinding{}, ErrSlotUnavailable
	}
	if expectedWSGen != 0 && b.WorkspaceGeneration != expectedWSGen {
		return SlotBinding{}, ErrStaleGeneration
	}
	if expectedSlotGen != 0 && b.SlotGeneration != expectedSlotGen {
		return SlotBinding{}, ErrStaleGeneration
	}
	return b, nil
}

func (v *fakeVerifier) PinSlot(string) func() {
	v.pinCount.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() { v.pinCount.Add(-1) })
	}
}

func (v *fakeVerifier) TouchSlotActivity(string, string, composable.Capability) {
	v.touchCount.Add(1)
}

func waitForState(t *testing.T, svc *Service, tenantID, recID string, target State, timeout time.Duration) Record {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rec, err := svc.GetRecording(context.Background(), tenantID, recID)
		if err == nil && rec.State == target {
			return rec
		}
		time.Sleep(15 * time.Millisecond)
	}
	rec, err := svc.GetRecording(context.Background(), tenantID, recID)
	t.Fatalf("timed out waiting for recording %s state=%s (last state=%s err=%v)", recID, target, rec.State, err)
	return Record{}
}

func TestRecordingLifecycleSeekableWebMAndMediaClock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recs")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}

	ver := &fakeVerifier{
		binding: SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-1",
			WorkspaceGeneration: 3,
			Capability:          composable.CapabilityFull,
			SlotID:              "slot-full-1",
			ResourceKind:        "composable-slot",
			SlotGeneration:      2,
			Display:             ":99",
			SupportsDesktop:     true,
		},
	}
	src := &fakeSource{
		openFn: func(_ context.Context, _, _ string, opts composable.SlotRecordingVideoOptions) (composable.SlotVideoStream, error) {
			return newFakeIVFStream(opts.Width, opts.Height, opts.MaxFPS, 5*time.Millisecond, 0, 128), nil
		},
	}

	pol := DefaultPolicy()
	pol.Enabled = true
	svc, err := NewService(ServiceConfig{
		Policy:   pol,
		Source:   src,
		Store:    store,
		Verifier: ver,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	// Start with Idempotency-Key
	rec, replay, err := svc.StartRecording(context.Background(), "tenant-a", "ws-1", composable.CapabilityFull, "idem-1", CreateRequest{
		ExpectedWorkspaceGen: 3,
		ExpectedSlotGen:      2,
	})
	if err != nil || replay {
		t.Fatalf("StartRecording: rec=%+v replay=%v err=%v", rec, replay, err)
	}

	// Idempotent replay with same key & params
	rec2, replay2, err := svc.StartRecording(context.Background(), "tenant-a", "ws-1", composable.CapabilityFull, "idem-1", CreateRequest{
		ExpectedWorkspaceGen: 3,
		ExpectedSlotGen:      2,
	})
	if err != nil || !replay2 || rec2.RecordingID != rec.RecordingID {
		t.Fatalf("expected idempotent replay, got id=%s replay=%v err=%v", rec2.RecordingID, replay2, err)
	}

	// Idempotency conflict with different params
	if _, _, err := svc.StartRecording(context.Background(), "tenant-a", "ws-1", composable.CapabilityFull, "idem-1", CreateRequest{
		FPS:                  20,
		ExpectedWorkspaceGen: 3,
		ExpectedSlotGen:      2,
	}); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	// Wait until recording is actively producing frames (at least 2 keyframes).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		clk, cErr := svc.SampleClock(context.Background(), "tenant-a", rec.RecordingID)
		if cErr == nil && clk.State == StateRecording && clk.MediaTimeMS >= 2200 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Cross-tenant isolation checks
	if _, err := svc.GetRecording(context.Background(), "tenant-b", rec.RecordingID); !errors.Is(err, ErrRecordingNotFound) {
		t.Fatalf("expected 404 for cross-tenant GetRecording, got %v", err)
	}
	if _, err := svc.SampleClock(context.Background(), "tenant-b", rec.RecordingID); !errors.Is(err, ErrRecordingNotFound) {
		t.Fatalf("expected 404 for cross-tenant SampleClock, got %v", err)
	}
	if _, _, err := svc.OpenVideo(context.Background(), "tenant-a", rec.RecordingID); !errors.Is(err, ErrRecordingNotReady) {
		t.Fatalf("expected ErrRecordingNotReady before finalize, got %v", err)
	}

	// Finalize idempotently
	fin, async, err := svc.FinalizeRecording(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil {
		t.Fatalf("FinalizeRecording: %v", err)
	}
	if !async && fin.State != StateReady {
		t.Fatalf("unexpected finalize response: state=%s async=%v", fin.State, async)
	}

	ready := waitForState(t, svc, "tenant-a", rec.RecordingID, StateReady, 5*time.Second)
	if !ready.Playable || !ready.Complete || ready.StopReason != StopReasonExplicitFinalize {
		t.Fatalf("unexpected ready state: %+v", ready)
	}
	if ready.Media == nil || !ready.Media.Seekable || ready.Media.DurationMS == 0 || ready.Media.Width != 1280 || ready.Media.Height != 720 {
		t.Fatalf("unexpected media metadata: %+v", ready.Media)
	}
	if ver.pinCount.Load() != 0 {
		t.Fatalf("expected slot pin count 0 after capture stop, got %d", ver.pinCount.Load())
	}

	// OpenVideo and independently verify Seekable WebM structure
	vr, _, err := svc.OpenVideo(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil {
		t.Fatalf("OpenVideo: %v", err)
	}
	defer func() { _ = vr.Close() }()
	verified, err := recordingwebm.VerifySeekableWebM(vr, vr.Size())
	if err != nil {
		t.Fatalf("VerifySeekableWebM: %v", err)
	}
	if verified.DurationMS != ready.Media.DurationMS {
		t.Fatalf("verified duration %d != metadata duration %d", verified.DurationMS, ready.Media.DurationMS)
	}

	// Clock sample after ready matches final media duration
	clkFinal, err := svc.SampleClock(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil || clkFinal.MediaTimeMS != ready.Media.DurationMS {
		t.Fatalf("expected final clock %d, got %+v err=%v", ready.Media.DurationMS, clkFinal, err)
	}

	// List pagination
	list, err := svc.ListWorkspaceRecordings(context.Background(), "tenant-a", "ws-1", 10, "")
	if err != nil || len(list.Recordings) != 1 {
		t.Fatalf("expected 1 listed recording, got %+v err=%v", list, err)
	}
	otherList, err := svc.ListWorkspaceRecordings(context.Background(), "tenant-b", "ws-1", 10, "")
	if err != nil || len(otherList.Recordings) != 0 {
		t.Fatalf("expected 0 recordings for tenant-b, got %+v err=%v", otherList, err)
	}

	// Delete & idempotent re-delete
	del, err := svc.DeleteRecording(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil || del.State != StateDeleted {
		t.Fatalf("DeleteRecording: %+v err=%v", del, err)
	}
	del2, err := svc.DeleteRecording(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil || del2.State != StateDeleted {
		t.Fatalf("second DeleteRecording should be idempotent: %+v err=%v", del2, err)
	}
	if _, _, err := svc.OpenVideo(context.Background(), "tenant-a", rec.RecordingID); !errors.Is(err, ErrRecordingNotFound) {
		t.Fatalf("expected 404 after delete, got %v", err)
	}
}

func TestRecordingCrashRecoveryAndSlotRevokePartialFinalize(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recs")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}

	// 1. Seed a simulated crashed recording with 2 committed segments.
	now := time.Now().UTC()
	crashed := Record{
		RecordingID:             "rec_crash_0001",
		TenantID:                "tenant-a",
		WorkspaceID:             "ws-crash",
		WorkspaceGeneration:     1,
		Capability:              composable.CapabilityDesktop,
		SlotID:                  "slot-gone",
		SlotGeneration:          1,
		Profile:                 composable.RecordingProfileWebMVP8,
		Surface:                 composable.FrameSurfaceDesktopDisplay,
		State:                   StateRecording,
		MediaStart:              MediaStart{ClockID: "clk_crash1", StartedAt: &now, FirstPTSMS: 0},
		Width:                   1280,
		Height:                  720,
		FPS:                     15,
		BitrateKbps:             1200,
		KeyframeIntervalSeconds: 2,
		MaxDurationSeconds:      600,
		MaxBytes:                64 << 20,
		RetentionSeconds:        3600,
		Version:                 1,
		FencingToken:            1,
		CreatedAt:               now,
		UpdatedAt:               now,
		ExpiresAt:               now.Add(time.Hour),
	}
	if _, _, err := store.CreateRecord(context.Background(), crashed, "", ""); err != nil {
		t.Fatalf("CreateRecord crashed: %v", err)
	}
	for seq := 1; seq <= 2; seq++ {
		b := NewSegmentBuilder()
		basePTS := uint64((seq - 1) * 2000)
		if err := b.Append(SegmentFrame{PTSMS: basePTS, DurationMS: 67, Keyframe: true, Payload: makeTestVP8Keyframe(1280, 720, 64)}); err != nil {
			t.Fatalf("Append kf: %v", err)
		}
		if err := b.Append(SegmentFrame{PTSMS: basePTS + 67, DurationMS: 67, Keyframe: false, Payload: makeTestVP8Interframe(32)}); err != nil {
			t.Fatalf("Append inter: %v", err)
		}
		blob, meta, err := b.Build(seq, "")
		if err != nil {
			t.Fatalf("Build seg: %v", err)
		}
		if _, err := store.CommitSegment(context.Background(), crashed.RecordingID, 1, meta, blob, Progress{MediaTimeMS: basePTS + 134}, crashed.MediaStart); err != nil {
			t.Fatalf("CommitSegment: %v", err)
		}
	}

	// 2. Seed a crashed recording with NO segments -> must fail, NEVER ready!
	emptyCrash := crashed
	emptyCrash.RecordingID = "rec_crash_empty"
	emptyCrash.State = StateStarting
	if _, _, err := store.CreateRecord(context.Background(), emptyCrash, "", ""); err != nil {
		t.Fatalf("CreateRecord empty: %v", err)
	}
	_ = store.Close()

	// Re-open store after simulated crash and run Recover.
	store2, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("reopen LocalStore: %v", err)
	}
	pol := DefaultPolicy()
	pol.Enabled = true
	ver := &fakeVerifier{
		binding: SlotBinding{
			TenantID: "tenant-a", WorkspaceID: "ws-live", WorkspaceGeneration: 1,
			Capability: composable.CapabilityFull, SlotID: "slot-live", ResourceKind: "composable-slot",
			SlotGeneration: 1, Display: ":99", SupportsDesktop: true,
		},
	}
	svc, err := NewService(ServiceConfig{Policy: pol, Source: &fakeSource{}, Store: store2, Verifier: ver})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	if err := svc.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	recovered, err := svc.GetRecording(context.Background(), "tenant-a", "rec_crash_0001")
	if err != nil {
		t.Fatalf("GetRecording recovered: %v", err)
	}
	if recovered.State != StateReady || !recovered.Playable || recovered.Complete || recovered.StopReason != StopReasonProcessCrashRecovered {
		t.Fatalf("unexpected recovered state: %+v", recovered)
	}
	if recovered.Media == nil || !recovered.Media.Seekable || recovered.Media.DurationMS != 2134 {
		t.Fatalf("unexpected recovered media: %+v", recovered.Media)
	}

	failedRec, err := svc.GetRecording(context.Background(), "tenant-a", "rec_crash_empty")
	if err != nil {
		t.Fatalf("GetRecording failedRec: %v", err)
	}
	if failedRec.State != StateFailed || failedRec.Playable {
		t.Fatalf("expected failed non-playable for 0-keyframe crash, got %+v", failedRec)
	}

	// 3. Test RevokeSlot while recording -> playable=true, complete=false, stop_reason=slot_destroyed.
	liveRec, _, err := svc.StartRecording(context.Background(), "tenant-a", "ws-live", composable.CapabilityFull, "", CreateRequest{})
	if err != nil {
		t.Fatalf("StartRecording live: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	svc.RevokeSlot("ws-live", "slot-live", 1)
	partial := waitForState(t, svc, "tenant-a", liveRec.RecordingID, StateReady, 5*time.Second)
	if !partial.Playable || partial.Complete || partial.StopReason != StopReasonSlotDestroyed {
		t.Fatalf("expected partial playable after RevokeSlot, got %+v", partial)
	}
}

func TestDeleteWinsRaceOverConcurrentFinalize(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recs")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	now := time.Now().UTC()
	rec := Record{
		RecordingID:             "rec_race_0001",
		TenantID:                "tenant-a",
		WorkspaceID:             "ws-race",
		WorkspaceGeneration:     1,
		Capability:              composable.CapabilityFull,
		SlotID:                  "slot-1",
		SlotGeneration:          1,
		Profile:                 composable.RecordingProfileWebMVP8,
		Surface:                 composable.FrameSurfaceDesktopDisplay,
		State:                   StateFinalizing,
		MediaStart:              MediaStart{ClockID: "clk_race", StartedAt: &now, FirstPTSMS: 0},
		Width:                   640,
		Height:                  480,
		FPS:                     15,
		KeyframeIntervalSeconds: 2,
		MaxDurationSeconds:      60,
		MaxBytes:                10 << 20,
		RetentionSeconds:        3600,
		Version:                 1,
		FencingToken:            1,
		CreatedAt:               now,
		UpdatedAt:               now,
		ExpiresAt:               now.Add(time.Hour),
	}
	if _, _, err := store.CreateRecord(context.Background(), rec, "", ""); err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}

	// Simulate an in-flight PublishVideo paused mid-assembly while Delete marks deleting & purges!
	enteredAssemble := make(chan struct{})
	releaseAssemble := make(chan struct{})
	var pubErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, pubErr = store.PublishVideo(context.Background(), rec.RecordingID, 1, func(w io.WriteSeeker) (recordingwebm.SeekableStats, bool, StopReason, error) {
			close(enteredAssemble)
			<-releaseAssemble
			mw, err := recordingwebm.NewSeekableWriter(w, recordingwebm.SeekableOptions{})
			if err != nil {
				return recordingwebm.SeekableStats{}, false, "", err
			}
			_ = mw.WriteFrame(0, 67, makeTestVP8Keyframe(640, 480, 32))
			st, err := mw.Close()
			return st, true, StopReasonExplicitFinalize, err
		})
	}()

	<-enteredAssemble
	if _, err := store.MarkDeleting(context.Background(), "tenant-a", rec.RecordingID); err != nil {
		t.Fatalf("MarkDeleting: %v", err)
	}
	if _, err := store.PurgeRecordingData(context.Background(), rec.RecordingID); err != nil {
		t.Fatalf("PurgeRecordingData: %v", err)
	}
	close(releaseAssemble)
	wg.Wait()

	if !errors.Is(pubErr, ErrRecordingDeleted) {
		t.Fatalf("expected ErrRecordingDeleted when DELETE raced PublishVideo, got %v", pubErr)
	}
	got, err := store.GetRecord(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil || got.State != StateDeleted || got.Playable {
		t.Fatalf("deleted recording must never resurrect: %+v err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", rec.RecordingID, videoFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no video.webm on disk after raced delete, stat err=%v", err)
	}
}

func TestP0CorruptMiddleFrameInSegment2TruncatesToSegment1(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recs")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}

	now := time.Now().UTC()
	rec := Record{
		RecordingID:             "rec_corrupt_seg2",
		TenantID:                "tenant-a",
		WorkspaceID:             "ws-corrupt",
		WorkspaceGeneration:     1,
		Capability:              composable.CapabilityFull,
		SlotID:                  "slot-1",
		SlotGeneration:          1,
		Profile:                 composable.RecordingProfileWebMVP8,
		Surface:                 composable.FrameSurfaceDesktopDisplay,
		State:                   StateRecording,
		MediaStart:              MediaStart{ClockID: "clk_corrupt", StartedAt: &now, FirstPTSMS: 0},
		Width:                   1280,
		Height:                  720,
		FPS:                     15,
		KeyframeIntervalSeconds: 2,
		MaxDurationSeconds:      600,
		MaxBytes:                64 << 20,
		RetentionSeconds:        3600,
		Version:                 1,
		FencingToken:            1,
		CreatedAt:               now,
		UpdatedAt:               now,
		ExpiresAt:               now.Add(time.Hour),
	}
	if _, _, err := store.CreateRecord(context.Background(), rec, "", ""); err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}
	for seq := 1; seq <= 2; seq++ {
		b := NewSegmentBuilder()
		basePTS := uint64((seq - 1) * 2000)
		if err := b.Append(SegmentFrame{PTSMS: basePTS, DurationMS: 67, Keyframe: true, Payload: makeTestVP8Keyframe(1280, 720, 64)}); err != nil {
			t.Fatalf("Append kf: %v", err)
		}
		if err := b.Append(SegmentFrame{PTSMS: basePTS + 67, DurationMS: 67, Keyframe: false, Payload: makeTestVP8Interframe(32)}); err != nil {
			t.Fatalf("Append inter: %v", err)
		}
		blob, meta, err := b.Build(seq, "")
		if err != nil {
			t.Fatalf("Build seg: %v", err)
		}
		if _, err := store.CommitSegment(context.Background(), rec.RecordingID, 1, meta, blob, Progress{MediaTimeMS: basePTS + 134}, rec.MediaStart); err != nil {
			t.Fatalf("CommitSegment %d: %v", seq, err)
		}
	}
	_ = store.Close()

	// Flip a byte inside segment 2's second frame payload so its CRC fails during two-pass verification.
	seg2Path := filepath.Join(dir, "data", rec.RecordingID, "seg-000002.sbxr")
	raw, err := os.ReadFile(seg2Path)
	if err != nil {
		t.Fatalf("read seg2: %v", err)
	}
	raw[len(raw)-5] ^= 0xff
	if err := os.WriteFile(seg2Path, raw, 0o600); err != nil {
		t.Fatalf("corrupt seg2: %v", err)
	}

	store2, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	pol := DefaultPolicy()
	pol.Enabled = true
	svc, err := NewService(ServiceConfig{Policy: pol, Source: &fakeSource{}, Store: store2, Verifier: &fakeVerifier{}})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	if err := svc.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	got, err := svc.GetRecording(context.Background(), "tenant-a", rec.RecordingID)
	if err != nil {
		t.Fatalf("GetRecording: %v", err)
	}
	if got.State != StateReady || !got.Playable || got.Complete || got.Media == nil || got.Media.DurationMS != 134 {
		t.Fatalf("expected clean truncation to segment 1 (duration 134ms, complete=false), got %+v media=%+v", got, got.Media)
	}
}

func TestP1MissingMiddleSegmentAndTombstoneRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recs")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}

	now := time.Now().UTC()
	mkRec := func(id string) Record {
		return Record{
			RecordingID:             id,
			TenantID:                "tenant-a",
			WorkspaceID:             "ws-gap",
			WorkspaceGeneration:     1,
			Capability:              composable.CapabilityFull,
			SlotID:                  "slot-1",
			SlotGeneration:          1,
			Profile:                 composable.RecordingProfileWebMVP8,
			Surface:                 composable.FrameSurfaceDesktopDisplay,
			State:                   StateRecording,
			MediaStart:              MediaStart{ClockID: "clk_" + id, StartedAt: &now, FirstPTSMS: 0},
			Width:                   1280,
			Height:                  720,
			FPS:                     15,
			KeyframeIntervalSeconds: 2,
			MaxDurationSeconds:      600,
			MaxBytes:                64 << 20,
			RetentionSeconds:        3600,
			Version:                 1,
			FencingToken:            1,
			CreatedAt:               now,
			UpdatedAt:               now,
			ExpiresAt:               now.Add(time.Hour),
		}
	}

	// 1. Gap test: segments 1, 2, 3 committed, then seg 2 removed from disk.
	gapRec := mkRec("rec_gap_0001")
	if _, _, err := store.CreateRecord(context.Background(), gapRec, "", ""); err != nil {
		t.Fatalf("CreateRecord gap: %v", err)
	}
	for seq := 1; seq <= 3; seq++ {
		b := NewSegmentBuilder()
		basePTS := uint64((seq - 1) * 2000)
		_ = b.Append(SegmentFrame{PTSMS: basePTS, DurationMS: 67, Keyframe: true, Payload: makeTestVP8Keyframe(1280, 720, 48)})
		blob, meta, err := b.Build(seq, "")
		if err != nil {
			t.Fatalf("Build seg %d: %v", seq, err)
		}
		if _, err := store.CommitSegment(context.Background(), gapRec.RecordingID, 1, meta, blob, Progress{MediaTimeMS: basePTS + 67}, gapRec.MediaStart); err != nil {
			t.Fatalf("CommitSegment %d: %v", seq, err)
		}
	}

	// 2. Tombstone test: recording deleted, then simulate stale index still claiming StateRecording.
	tombRec := mkRec("rec_tomb_0001")
	if _, _, err := store.CreateRecord(context.Background(), tombRec, "", ""); err != nil {
		t.Fatalf("CreateRecord tomb: %v", err)
	}
	if _, err := store.MarkDeleting(context.Background(), "tenant-a", tombRec.RecordingID); err != nil {
		t.Fatalf("MarkDeleting: %v", err)
	}
	_ = store.Close()

	// Remove segment 2 on disk to force a sequence gap.
	if err := os.Remove(filepath.Join(dir, "data", gapRec.RecordingID, "seg-000002.sbxr")); err != nil {
		t.Fatalf("remove seg2: %v", err)
	}

	store2, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	pol := DefaultPolicy()
	pol.Enabled = true
	svc, err := NewService(ServiceConfig{Policy: pol, Source: &fakeSource{}, Store: store2, Verifier: &fakeVerifier{}})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	if err := svc.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	gotGap, err := svc.GetRecording(context.Background(), "tenant-a", gapRec.RecordingID)
	if err != nil {
		t.Fatalf("GetRecording gap: %v", err)
	}
	if gotGap.State != StateReady || !gotGap.Playable || gotGap.Complete || gotGap.Media == nil || gotGap.Media.DurationMS != 67 {
		t.Fatalf("expected gap truncation to segment 1 only (duration 67ms, complete=false), got %+v media=%+v", gotGap, gotGap.Media)
	}

	gotTomb, err := svc.GetRecording(context.Background(), "tenant-a", tombRec.RecordingID)
	if err != nil {
		t.Fatalf("GetRecording tomb: %v", err)
	}
	if gotTomb.State != StateDeleted || gotTomb.Playable {
		t.Fatalf("expected tombstone recording to finish purge as deleted, got %+v", gotTomb)
	}
}

func TestP1DeleteCancelsActiveDownloadAndCloseWaits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recs")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	pol := DefaultPolicy()
	pol.Enabled = true
	ver := &fakeVerifier{
		binding: SlotBinding{
			TenantID: "tenant-a", WorkspaceID: "ws-dl", WorkspaceGeneration: 1,
			Capability: composable.CapabilityFull, SlotID: "slot-dl", ResourceKind: "composable-slot",
			SlotGeneration: 1, Display: ":99", SupportsDesktop: true,
		},
	}
	svc, err := NewService(ServiceConfig{Policy: pol, Source: &fakeSource{}, Store: store, Verifier: ver})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	rec, _, err := svc.StartRecording(context.Background(), "tenant-a", "ws-dl", composable.CapabilityFull, "", CreateRequest{})
	if err != nil {
		t.Fatalf("StartRecording: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if _, _, err := svc.FinalizeRecording(context.Background(), "tenant-a", rec.RecordingID); err != nil {
		t.Fatalf("FinalizeRecording: %v", err)
	}
	waitForState(t, svc, "tenant-a", rec.RecordingID, StateReady, 5*time.Second)

	dlCtx, release, ok := svc.AcquireDownloadSlot(context.Background(), "tenant-a", rec.RecordingID)
	if !ok {
		t.Fatal("AcquireDownloadSlot failed")
	}
	defer release()

	if _, err := svc.DeleteRecording(context.Background(), "tenant-a", rec.RecordingID); err != nil {
		t.Fatalf("DeleteRecording: %v", err)
	}
	select {
	case <-dlCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected DeleteRecording to immediately cancel active download context")
	}
}

func TestFinalizeRecordingIfMatchAtomicOnActiveCapture(t *testing.T) {
	// ADR 0065 H04: Verify BOTH:
	// (1) Conditional FinalizeRecordingIfMatch runs atomically under s.mu +
	//     sess.stateMu on an actively capturing recording with >=1 committed
	//     segment (BytesWritten > 0): mismatching predicate rejects without
	//     stopping capture, and matching predicate freezes BytesWritten so no
	//     extra segment commits after reservation;
	// (2) Normal unconditional FinalizeRecording preserves buffered tail frames
	//     so the final segment flushes cleanly into the completed WebM.
	dir := filepath.Join(t.TempDir(), "recs-h04")
	store, err := OpenLocalStore(dir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	pol := DefaultPolicy()
	pol.Enabled = true
	ver := &fakeVerifier{
		binding: SlotBinding{
			TenantID: "tenant-a", WorkspaceID: "ws-h04", WorkspaceGeneration: 1,
			Capability: composable.CapabilityFull, SlotID: "slot-h04", ResourceKind: "composable-slot",
			SlotGeneration: 1, Display: ":99", SupportsDesktop: true,
		},
	}
	fastSrc := &fakeSource{
		openFn: func(_ context.Context, _, _ string, _ composable.SlotRecordingVideoOptions) (composable.SlotVideoStream, error) {
			return newFakeIVFStream(640, 360, 30, 1*time.Millisecond, 0, 1024), nil
		},
	}
	svc, err := NewService(ServiceConfig{Policy: pol, Source: fastSrc, Store: store, Verifier: ver})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	waitForSegment := func(recID string) Record {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			cur, err := svc.GetRecording(context.Background(), "tenant-a", recID)
			if err == nil && cur.Progress.SegmentsCommitted >= 1 && cur.Progress.BytesWritten > 0 {
				return cur
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for first committed segment on %s", recID)
		return Record{}
	}

	// Part 1: Conditional FinalizeRecordingIfMatch freezes bytes once >= 1 segment committed.
	rec1, _, err := svc.StartRecording(context.Background(), "tenant-a", "ws-h04", composable.CapabilityFull, "", CreateRequest{})
	if err != nil {
		t.Fatalf("StartRecording 1: %v", err)
	}
	waitForSegment(rec1.RecordingID)
	time.Sleep(30 * time.Millisecond) // buffer trailing frames for segment 2

	// Stale predicate MUST reject with ErrStaleGeneration and keep recording capturing.
	if _, _, err := svc.FinalizeRecordingIfMatch(context.Background(), "tenant-a", rec1.RecordingID, func(Record) bool {
		return false
	}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration on mismatching predicate, got %v", err)
	}
	cur1, err := svc.GetRecording(context.Background(), "tenant-a", rec1.RecordingID)
	if err != nil || cur1.State != StateRecording {
		t.Fatalf("expected recording still active after rejected conditional finalize, state=%v err=%v", cur1.State, err)
	}

	// Matching predicate atomically reserves finalization and freezes committed segments.
	var checkedBytes int64
	var checkedSegs int
	finRec1, async1, err := svc.FinalizeRecordingIfMatch(context.Background(), "tenant-a", rec1.RecordingID, func(live Record) bool {
		checkedBytes = live.Progress.BytesWritten
		checkedSegs = live.Progress.SegmentsCommitted
		return checkedBytes > 0 && checkedSegs >= 1
	})
	if err != nil || !async1 || finRec1.State != StateFinalizing {
		t.Fatalf("expected async StateFinalizing from matching FinalizeRecordingIfMatch, rec=%+v async=%v err=%v", finRec1, async1, err)
	}
	if checkedBytes <= 0 || finRec1.Progress.BytesWritten != checkedBytes || finRec1.Progress.SegmentsCommitted != checkedSegs {
		t.Fatalf("expected non-zero frozen state: checked=(bytes:%d,segs:%d) returned=(bytes:%d,segs:%d)",
			checkedBytes, checkedSegs, finRec1.Progress.BytesWritten, finRec1.Progress.SegmentsCommitted)
	}
	ready1 := waitForState(t, svc, "tenant-a", rec1.RecordingID, StateReady, 5*time.Second)
	if ready1.Progress.SegmentsCommitted != checkedSegs {
		t.Fatalf("H04: expected conditional finalize to freeze committed segments at %d, final ready had %d", checkedSegs, ready1.Progress.SegmentsCommitted)
	}

	// Part 2: Normal unconditional FinalizeRecording MUST flush buffered tail frames intact!
	rec2, _, err := svc.StartRecording(context.Background(), "tenant-a", "ws-h04", composable.CapabilityFull, "", CreateRequest{})
	if err != nil {
		t.Fatalf("StartRecording 2: %v", err)
	}
	before2 := waitForSegment(rec2.RecordingID)
	// Wait until more frames buffer into the in-progress tail segment.
	time.Sleep(50 * time.Millisecond)
	beforeFinalize2, err := svc.GetRecording(context.Background(), "tenant-a", rec2.RecordingID)
	if err != nil {
		t.Fatalf("GetRecording 2: %v", err)
	}
	if _, _, err := svc.FinalizeRecording(context.Background(), "tenant-a", rec2.RecordingID); err != nil {
		t.Fatalf("normal FinalizeRecording 2: %v", err)
	}
	ready2 := waitForState(t, svc, "tenant-a", rec2.RecordingID, StateReady, 5*time.Second)
	if ready2.Progress.SegmentsCommitted <= beforeFinalize2.Progress.SegmentsCommitted && ready2.Progress.BytesWritten <= before2.Progress.BytesWritten {
		t.Fatalf("H04: normal FinalizeRecording dropped buffered tail segment: beforeSeg=%d afterSeg=%d beforeBytes=%d afterBytes=%d",
			beforeFinalize2.Progress.SegmentsCommitted, ready2.Progress.SegmentsCommitted, before2.Progress.BytesWritten, ready2.Progress.BytesWritten)
	}
}

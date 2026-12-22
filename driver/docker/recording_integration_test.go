//go:build integration

package docker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/recordingwebm"
	"github.com/shell-echo/sandbox/profiles"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

type dockerRecordingSourceAdapter struct {
	drv *Driver
}

func (a *dockerRecordingSourceAdapter) OpenRecordingVideoStream(
	ctx context.Context,
	slotID, resourceKind string,
	opts composable.SlotRecordingVideoOptions,
) (composable.SlotVideoStream, error) {
	return a.drv.OpenComposableSlotVideoStream(ctx, slotID, resourceKind, SlotVideoOptions{
		Display:                 opts.Display,
		Width:                   opts.Width,
		Height:                  opts.Height,
		MaxFPS:                  opts.MaxFPS,
		MaxBitrateKbps:          opts.MaxBitrateKbps,
		KeyframeIntervalSeconds: opts.KeyframeIntervalSeconds,
		EncoderThreads:          opts.EncoderThreads,
	})
}

type dockerStaticSlotVerifier struct {
	binding recording.SlotBinding
}

func (v *dockerStaticSlotVerifier) VerifyRecordingSlot(
	_ context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capID composable.Capability,
	expectedSlotGen uint64,
) (recording.SlotBinding, error) {
	if tenantID != v.binding.TenantID || workspaceID != v.binding.WorkspaceID || capID != v.binding.Capability {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	if expectedWSGen != 0 && expectedWSGen != v.binding.WorkspaceGeneration {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	if expectedSlotGen != 0 && expectedSlotGen != v.binding.SlotGeneration {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	return v.binding, nil
}

func (v *dockerStaticSlotVerifier) PinSlot(string) func()                                   { return func() {} }
func (v *dockerStaticSlotVerifier) TouchSlotActivity(string, string, composable.Capability) {}

type noopSlotAlloc struct{}

func (noopSlotAlloc) Allocate(context.Context, composable.AllocationRequest) (composable.AllocationResult, error) {
	return composable.AllocationResult{}, nil
}
func (noopSlotAlloc) DestroySlot(context.Context, string, composable.DestroySlotRequest) error {
	return nil
}

func TestDockerFullSlotBypassRecordingRFBSeekAndRecovery(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	img := os.Getenv("SANDBOX_FULL_TEST_IMAGE")
	if img == "" {
		img = "sandbox/full:local"
	}
	if !hasLocalDockerImage(t, img) {
		t.Skipf("local Docker image %s not present; skipping real full-slot recording test", img)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	drv, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   img,
		Namespace:               "it-rec-" + fmt.Sprint(time.Now().UnixNano()),
		ControllerID:            "it-rec-ctrl",
		PullPolicy:              PullNever,
		MemoryBytes:             2 << 30,
		NanoCPUs:                2_000_000_000,
		PidsLimit:               1024,
		User:                    "1000:1000",
		Command:                 []string{"/usr/local/bin/sandbox-full-entrypoint"},
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      60,
		StopTimeoutSeconds:      5,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	defer func() { _ = drv.Close() }()

	slotID := fmt.Sprintf("slot-rec-full-%d", time.Now().UnixNano()%1_000_000)
	t.Cleanup(func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cCancel()
		_ = drv.StopAndRemoveComposableSlot(cCtx, slotID)
	})

	seccompJSON, err := profiles.ChromiumSeccompProfileJSON()
	if err != nil {
		t.Fatalf("ChromiumSeccompProfileJSON: %v", err)
	}

	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           slotID,
		WorkspaceKeyHash: "itrecfull",
		SessionID:        "sess-it-rec-full",
		SlotGeneration:   1,
		CapabilityID:     "full",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000009",
		Image:            img,
		Command:          []string{"/usr/local/bin/sandbox-full-entrypoint"},
		Env: []string{
			"DISPLAY=:99",
			"FULL_ENABLE_X11=1",
			"FULL_SCREEN=1280x720x24",
			"FULL_ENABLE_CDP=0",
		},
		WorkingDirectory: "/tmp",
		User:             "1000:1000",
		MemoryBytes:      2 << 30,
		NanoCPUs:         2_000_000_000,
		PidsLimit:        1024,
		SeccompProfile:   seccompJSON,
		Tmpfs: map[string]string{
			"/tmp":           "rw,nosuid,nodev,size=256m,mode=1777",
			"/tmp/.X11-unix": "rw,nosuid,nodev,size=16m,mode=1777",
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// Wait for X11 desktop_display readiness.
	var probeErr error
	for i := 0; i < 40; i++ {
		probeErr = drv.ProbeComposableSlotFrameSurfaces(ctx, slotID, ResourceKindComposableSlot, SlotFrameProbeRequest{
			Surfaces: []FrameSurface{FrameSurfaceDesktopDisplay},
			Display:  ":99",
			Timeout:  3 * time.Second,
		})
		if probeErr == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if probeErr != nil {
		t.Fatalf("X11 desktop_display never became ready: %v", probeErr)
	}

	// Wire real RecordingService + HTTP Router (no live viewer attached).
	recDir := filepath.Join(t.TempDir(), "recordings")
	store, err := recording.OpenLocalStore(recDir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	pol := recording.DefaultPolicy()
	pol.Enabled = true
	verifier := &dockerStaticSlotVerifier{
		binding: recording.SlotBinding{
			TenantID:            "tenant-a",
			WorkspaceID:         "ws-full-1",
			WorkspaceGeneration: 1,
			Capability:          composable.CapabilityFull,
			SlotID:              slotID,
			ResourceKind:        ResourceKindComposableSlot,
			SlotGeneration:      1,
			Display:             ":99",
			SupportsDesktop:     true,
		},
	}
	recSvc, err := recording.NewService(recording.ServiceConfig{
		Policy:   pol,
		Source:   &dockerRecordingSourceAdapter{drv: drv},
		Store:    store,
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("recording.NewService: %v", err)
	}
	defer func() { _ = recSvc.Close(context.Background()) }()

	tTrue := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &tTrue},
			"desktop": {Enabled: &tTrue},
			"browser": {Enabled: &tTrue},
			"full":    {Enabled: &tTrue, Env: map[string]string{"FULL_ENABLE_X11": "1"}},
		},
	})
	if err != nil {
		t.Fatalf("Compile registry: %v", err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(noopSlotAlloc{}),
		composable.WithRecordingFeatures(recSvc.FeatureFlags()),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	tokA := "tok-real-tenant-a-0123456789abcdef"
	tokB := "tok-real-tenant-b-0123456789abcdef"
	shaHex := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	authPath := filepath.Join(t.TempDir(), "auth.json")
	authBytes, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{"subject": "alice", "tenant_id": "tenant-a", "token_sha256": shaHex(tokA), "scopes": []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW}},
			{"subject": "bob", "tenant_id": "tenant-b", "token_sha256": shaHex(tokB), "scopes": []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW}},
		},
	})
	if err := os.WriteFile(authPath, authBytes, 0o600); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	auth, err := middleware.LoadLocalAuthenticator(authPath)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}

	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(true))
	router.InitWithComposable(engine, nil, &router.ComposableDeps{
		Manager:    mgr,
		Recordings: recSvc,
	})
	srv := httptest.NewServer(engine.Handler())
	defer srv.Close()

	httpDo := func(method, path, token string, body []byte, hdrs map[string]string) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, r)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// 1. Start unattended recording (NO viewer connected!).
	resp, raw := httpDo(http.MethodPost, "/composable/workspaces/ws-full-1/slots/full/recordings", tokA,
		[]byte(`{"width":1280,"height":720,"fps":15,"keyframe_interval_seconds":2}`),
		map[string]string{"Idempotency-Key": "real-full-001"},
	)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start recording failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	var startEnv struct {
		Data struct {
			RecordingID string `json:"recording_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &startEnv)
	recID := startEnv.Data.RecordingID
	t.Logf("started real unattended full-slot recording %s", recID)

	// 2. While recording runs unattended, open & disconnect a parallel RFB stream to verify
	// low-latency RFB coexistence and zero impact on the active recording!
	time.Sleep(1500 * time.Millisecond)
	rfbStart := time.Now()
	rfbStream, err := drv.OpenComposableSlotRFB(ctx, slotID, ResourceKindComposableSlot, SlotRFBOptions{Display: ":99", Port: 5900})
	if err != nil {
		t.Fatalf("OpenComposableSlotRFB during recording: %v", err)
	}
	var verBuf [12]byte
	if _, err := io.ReadFull(rfbStream, verBuf[:]); err != nil {
		_ = rfbStream.Close()
		t.Fatalf("read RFB handshake during recording: %v", err)
	}
	rfbLatency := time.Since(rfbStart)
	_ = rfbStream.Close()
	if !strings.HasPrefix(string(verBuf[:]), "RFB 003.008") {
		t.Fatalf("unexpected RFB greeting: %q", string(verBuf[:]))
	}
	t.Logf("parallel RFB handshake succeeded in %v while recording continued", rfbLatency)

	// Let recording capture >= 5.5s across multiple keyframes/segments.
	time.Sleep(4500 * time.Millisecond)

	// Verify same-source media clock advanced strictly from VP8 PTS.
	clkResp, clkRaw := httpDo(http.MethodGet, "/composable/recordings/"+recID+"/clock", tokA, nil, nil)
	if clkResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /clock failed: %d %s", clkResp.StatusCode, string(clkRaw))
	}
	var clkEnv struct {
		Data recording.ClockSample `json:"data"`
	}
	_ = json.Unmarshal(clkRaw, &clkEnv)
	t.Logf("live media clock sample: clock_id=%s media_time_ms=%d state=%s", clkEnv.Data.ClockID, clkEnv.Data.MediaTimeMS, clkEnv.Data.State)
	if clkEnv.Data.MediaTimeMS < 3000 {
		t.Fatalf("expected live media_time_ms >= 3000ms, got %d", clkEnv.Data.MediaTimeMS)
	}

	// Cross-tenant isolation check (tenant-b must see 404 everywhere).
	crossResp, _ := httpDo(http.MethodGet, "/composable/recordings/"+recID, tokB, nil, nil)
	if crossResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant GET, got %d", crossResp.StatusCode)
	}

	// 3. Finalize & wait until ready.
	finResp, finRaw := httpDo(http.MethodPost, "/composable/recordings/"+recID+"/finalize", tokA, nil, nil)
	if finResp.StatusCode != http.StatusAccepted && finResp.StatusCode != http.StatusOK {
		t.Fatalf("finalize failed: %d %s", finResp.StatusCode, string(finRaw))
	}

	var readyMeta struct {
		State    string               `json:"state"`
		Playable bool                 `json:"playable"`
		Complete bool                 `json:"complete"`
		ETag     string               `json:"etag"`
		Media    *recording.MediaInfo `json:"media"`
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		gResp, gRaw := httpDo(http.MethodGet, "/composable/recordings/"+recID, tokA, nil, nil)
		if gResp.StatusCode == http.StatusOK {
			var env struct {
				Data struct {
					State    string               `json:"state"`
					Playable bool                 `json:"playable"`
					Complete bool                 `json:"complete"`
					ETag     string               `json:"etag"`
					Media    *recording.MediaInfo `json:"media"`
				} `json:"data"`
			}
			_ = json.Unmarshal(gRaw, &env)
			if env.Data.State == "ready" {
				readyMeta = env.Data
				break
			}
			if env.Data.State == "failed" {
				t.Fatalf("recording unexpectedly failed: %s", string(gRaw))
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if readyMeta.State != "ready" || !readyMeta.Playable || !readyMeta.Complete || readyMeta.Media == nil {
		t.Fatalf("recording did not finalize cleanly: %+v", readyMeta)
	}
	t.Logf("finalized real full-slot WebM: %dx%d duration=%dms size=%d bytes seekable=%v",
		readyMeta.Media.Width, readyMeta.Media.Height, readyMeta.Media.DurationMS, readyMeta.Media.SizeBytes, readyMeta.Media.Seekable)
	if readyMeta.Media.DurationMS < 4000 || readyMeta.Media.DurationMS > 9000 {
		t.Fatalf("expected accurate ~6s real duration in [4000..9000]ms, got %dms", readyMeta.Media.DurationMS)
	}

	// 4. Verify HTTP HEAD + Start / Middle / Tail 206 Partial Content Range reads!
	headResp, headBody := httpDo(http.MethodHead, "/composable/recordings/"+recID+"/video", tokA, nil, nil)
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 || headResp.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("HEAD /video unexpected: status=%d bodyLen=%d", headResp.StatusCode, len(headBody))
	}

	fullResp, fullVideo := httpDo(http.MethodGet, "/composable/recordings/"+recID+"/video", tokA, nil, nil)
	if fullResp.StatusCode != http.StatusOK || int64(len(fullVideo)) != readyMeta.Media.SizeBytes {
		t.Fatalf("GET /video full failed: status=%d len=%d expected=%d", fullResp.StatusCode, len(fullVideo), readyMeta.Media.SizeBytes)
	}
	if fullResp.Header.Get("Content-Encoding") != "" || fullResp.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected video headers: %+v", fullResp.Header)
	}

	// Start / Middle / Tail Range reads
	midOff := readyMeta.Media.SizeBytes / 2
	midEnd := min(readyMeta.Media.SizeBytes-1, midOff+4095)
	for _, tc := range []struct {
		name string
		rng  string
		want []byte
	}{
		{"start", "bytes=0-4095", fullVideo[:min(int64(len(fullVideo)), 4096)]},
		{"middle", fmt.Sprintf("bytes=%d-%d", midOff, midEnd), fullVideo[midOff : midEnd+1]},
		{"tail", "bytes=-4096", fullVideo[max(int64(0), int64(len(fullVideo))-4096):]},
	} {
		rResp, rBytes := httpDo(http.MethodGet, "/composable/recordings/"+recID+"/video", tokA, nil, map[string]string{
			"Range":    tc.rng,
			"If-Range": readyMeta.ETag,
		})
		if rResp.StatusCode != http.StatusPartialContent || !bytes.Equal(rBytes, tc.want) {
			t.Fatalf("Range %s (%s) failed: status=%d got=%d want=%d", tc.name, tc.rng, rResp.StatusCode, len(rBytes), len(tc.want))
		}
	}

	// Pure-Go Seekable WebM structural check (SeekHead, Info.Duration, Cues, keyframes)
	ver, err := recordingwebm.VerifySeekableWebM(bytes.NewReader(fullVideo), int64(len(fullVideo)))
	if err != nil {
		t.Fatalf("VerifySeekableWebM on real ffmpeg VP8 WebM failed: %v", err)
	}
	t.Logf("VerifySeekableWebM passed: %dx%d duration=%dms cues=%d", ver.Width, ver.Height, ver.DurationMS, ver.CuePoints)
	if ver.CuePoints < 2 {
		t.Fatalf("expected >= 2 CuePoints for seekability, got %d", ver.CuePoints)
	}

	// 5. Real ffprobe & ffmpeg start/mid/tail seek decode verification via Docker container!
	tmpWebm := filepath.Join(t.TempDir(), "verified.webm")
	if err := os.WriteFile(tmpWebm, fullVideo, 0o600); err != nil {
		t.Fatalf("write tmpWebm: %v", err)
	}
	probeCmd := exec.CommandContext(ctx, "docker", "run", "--rm", "-v", tmpWebm+":/in.webm:ro", "--entrypoint", "/usr/bin/ffprobe",
		img, "-v", "error", "-show_format", "-show_streams", "-of", "json", "/in.webm")
	probeOut, err := probeCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ffprobe failed on generated WebM: %v\n%s", err, string(probeOut))
	}
	t.Logf("ffprobe output: %s", strings.TrimSpace(string(probeOut)))
	if !strings.Contains(string(probeOut), `"codec_name": "vp8"`) {
		t.Fatalf("ffprobe did not detect vp8 codec: %s", string(probeOut))
	}

	// Decode 1 PNG frame at start (0s), middle (50%), and near tail (85%) using fast input seeking (-ss before -i)!
	durSec := float64(readyMeta.Media.DurationMS) / 1000.0
	for _, pct := range []float64{0.0, 0.5, 0.85} {
		seekSec := fmt.Sprintf("%.2f", durSec*pct)
		decCmd := exec.CommandContext(ctx, "docker", "run", "--rm", "-v", tmpWebm+":/in.webm:ro", "--entrypoint", "/usr/bin/ffmpeg",
			img, "-v", "error", "-ss", seekSec, "-i", "/in.webm", "-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "pipe:1")
		pngOut, err := decCmd.Output()
		if err != nil || len(pngOut) < 100 || !bytes.HasPrefix(pngOut, []byte{0x89, 'P', 'N', 'G'}) {
			t.Fatalf("ffmpeg seek decode at -ss %s failed: err=%v pngBytes=%d", seekSec, err, len(pngOut))
		}
		t.Logf("ffmpeg fast seek decode at t=%ss succeeded (%d PNG bytes)", seekSec, len(pngOut))
	}

	// 5b. Real Chromium <video> HTTP 206 Partial Content start/mid/tail Range Seek verification!
	verifyChromiumVideoRangeSeek(t, ctx, img, engine.Handler(), recID, tokA, readyMeta.Media.DurationMS, readyMeta.Media.Width, readyMeta.Media.Height)

	// 6. DELETE and verify complete cleanup + 404 revocation.
	delResp, _ := httpDo(http.MethodDelete, "/composable/recordings/"+recID, tokA, nil, nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE failed: %d", delResp.StatusCode)
	}
	afterDelResp, _ := httpDo(http.MethodGet, "/composable/recordings/"+recID+"/video", tokA, nil, nil)
	if afterDelResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE, got %d", afterDelResp.StatusCode)
	}

	// 7. Real Docker crash recovery: capture real VP8 segments, snapshot recDir mid-recording
	// (simulating an abrupt SIGKILL), then recover from a fresh store + service!
	resp2, raw2 := httpDo(http.MethodPost, "/composable/workspaces/ws-full-1/slots/full/recordings", tokA,
		[]byte(`{"width":1280,"height":720,"fps":15,"keyframe_interval_seconds":2}`),
		map[string]string{"Idempotency-Key": "real-full-crash-002"},
	)
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("start crash-test recording failed: status=%d body=%s", resp2.StatusCode, string(raw2))
	}
	var startEnv2 struct {
		Data struct {
			RecordingID string `json:"recording_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw2, &startEnv2)
	recID2 := startEnv2.Data.RecordingID

	// Wait until >= 2 real segments are committed on disk.
	crashDeadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(crashDeadline) {
		gResp, gRaw := httpDo(http.MethodGet, "/composable/recordings/"+recID2, tokA, nil, nil)
		if gResp.StatusCode == http.StatusOK {
			var env struct {
				Data struct {
					Progress recording.Progress `json:"progress"`
				} `json:"data"`
			}
			_ = json.Unmarshal(gRaw, &env)
			if env.Data.Progress.SegmentsCommitted >= 2 {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Snapshot the live on-disk recording store (excluding .lock) to simulate an abrupt process crash!
	crashCopyDir := filepath.Join(t.TempDir(), "crashed-recordings")
	if err := copyDirExcludingLocks(recDir, crashCopyDir); err != nil {
		t.Fatalf("snapshot recDir for crash recovery: %v", err)
	}

	// Cleanly stop recID2 on the live service.
	_, _ = httpDo(http.MethodDelete, "/composable/recordings/"+recID2, tokA, nil, nil)

	// Reopen the crashed directory in a brand-new LocalStore + Service and run Recover().
	crashStore, err := recording.OpenLocalStore(crashCopyDir)
	if err != nil {
		t.Fatalf("OpenLocalStore crashCopyDir: %v", err)
	}
	crashSvc, err := recording.NewService(recording.ServiceConfig{
		Policy:   pol,
		Source:   &dockerRecordingSourceAdapter{drv: drv},
		Store:    crashStore,
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("NewService crashSvc: %v", err)
	}
	defer func() { _ = crashSvc.Close(context.Background()) }()

	if err := crashSvc.Recover(ctx); err != nil {
		t.Fatalf("crashSvc.Recover: %v", err)
	}
	recovered, err := crashSvc.GetRecording(ctx, "tenant-a", recID2)
	if err != nil {
		t.Fatalf("GetRecording recovered: %v", err)
	}
	if recovered.State != recording.StateReady || !recovered.Playable || recovered.Complete || recovered.StopReason != recording.StopReasonProcessCrashRecovered {
		t.Fatalf("unexpected real crash-recovered state: %+v", recovered)
	}
	if recovered.Media == nil || !recovered.Media.Seekable || recovered.Media.DurationMS < 1500 {
		t.Fatalf("unexpected real crash-recovered media: %+v", recovered.Media)
	}
	rv, _, err := crashSvc.OpenVideo(ctx, "tenant-a", recID2)
	if err != nil {
		t.Fatalf("OpenVideo crash-recovered: %v", err)
	}
	defer func() { _ = rv.Close() }()
	rvBytes, err := io.ReadAll(rv)
	if err != nil {
		t.Fatalf("ReadAll crash-recovered: %v", err)
	}
	if _, err := recordingwebm.VerifySeekableWebM(bytes.NewReader(rvBytes), int64(len(rvBytes))); err != nil {
		t.Fatalf("VerifySeekableWebM on real crash-recovered WebM failed: %v", err)
	}
	t.Logf("real Docker crash recovery passed: id=%s state=%s playable=%v complete=%v stop_reason=%s duration=%dms size=%d",
		recovered.RecordingID, recovered.State, recovered.Playable, recovered.Complete, recovered.StopReason, recovered.Media.DurationMS, len(rvBytes))
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func verifyChromiumVideoRangeSeek(
	t *testing.T,
	ctx context.Context,
	img string,
	apiHandler http.Handler,
	recID, bearerToken string,
	expectedDurationMS uint64,
	expectedWidth, expectedHeight int,
) {
	t.Helper()

	type seekStep struct {
		Label      string  `json:"label"`
		Target     float64 `json:"target"`
		Actual     float64 `json:"actual"`
		ReadyState int     `json:"readyState"`
		CanvasSum  int64   `json:"canvasSum"`
	}
	type chromiumReport struct {
		OK            bool       `json:"ok"`
		Error         string     `json:"error,omitempty"`
		Duration      float64    `json:"duration"`
		VideoWidth    int        `json:"videoWidth"`
		VideoHeight   int        `json:"videoHeight"`
		SeekableStart float64    `json:"seekableStart"`
		SeekableEnd   float64    `json:"seekableEnd"`
		Steps         []seekStep `json:"steps"`
	}

	var range206Count atomic.Int64
	var nonZeroRange206Count atomic.Int64
	var rangeMu sync.Mutex
	var observedRanges []string
	reportCh := make(chan chromiumReport, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/video.webm", func(w http.ResponseWriter, r *http.Request) {
		cloned := r.Clone(r.Context())
		cloned.URL.Path = "/composable/recordings/" + recID + "/video"
		cloned.Header.Set("Authorization", "Bearer "+bearerToken)
		rng := r.Header.Get("Range")
		nonZeroStart := false
		if rng != "" {
			rangeMu.Lock()
			observedRanges = append(observedRanges, rng)
			rangeMu.Unlock()
			// Cap open-ended Range: bytes=start- to a 16 KiB window when forwarding to our
			// REAL serveRecordingVideo handler so Chromium MUST parse SeekHead & Cues and
			// issue genuine non-zero start-offset HTTP 206 Range requests on tail/middle seeks!
			if strings.HasPrefix(rng, "bytes=") && strings.HasSuffix(rng, "-") {
				startStr := strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-")
				if startVal, pErr := parseNonNegInt64(startStr); pErr == nil {
					if startVal > 0 {
						nonZeroStart = true
					}
					cloned.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", startVal, startVal+16383))
				}
			} else if strings.HasPrefix(rng, "bytes=") && !strings.HasPrefix(rng, "bytes=0-") {
				nonZeroStart = true
			}
		}
		sw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		apiHandler.ServeHTTP(sw, cloned)
		if sw.status == http.StatusPartialContent {
			range206Count.Add(1)
			if nonZeroStart {
				nonZeroRange206Count.Add(1)
			}
		}
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var rep chromiumReport
		if err := json.Unmarshal(body, &rep); err != nil {
			rep = chromiumReport{OK: false, Error: "invalid report JSON: " + err.Error()}
		}
		select {
		case reportCh <- rep:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/seek-test.html", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html>
<html><body>
<video id="v" preload="metadata" muted playsinline width="320" height="180"></video>
<canvas id="c" width="64" height="36"></canvas>
<script>
(async () => {
  const send = (payload) => fetch('/report', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  try {
    const v = document.getElementById('v');
    const c = document.getElementById('c');
    const ctx = c.getContext('2d');
    const waitEvent = (ev, timeoutMs = 10000) => new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timeout waiting for ' + ev)), timeoutMs);
      const onErr = () => {
        clearTimeout(timer);
        reject(new Error('video error code=' + (v.error ? v.error.code : 'unknown')));
      };
      const onEv = () => {
        clearTimeout(timer);
        v.removeEventListener('error', onErr);
        resolve();
      };
      v.addEventListener(ev, onEv, {once: true});
      v.addEventListener('error', onErr, {once: true});
    });

    const metaP = waitEvent('loadedmetadata');
    v.src = '/video.webm';
    v.load();
    await metaP;

    const dur = v.duration;
    if (!Number.isFinite(dur) || dur <= 0) {
      throw new Error('non-finite duration: ' + dur);
    }
    const seekableStart = v.seekable.length > 0 ? v.seekable.start(0) : -1;
    const seekableEnd = v.seekable.length > 0 ? v.seekable.end(0) : -1;

    const targets = [
      ['tail', dur * 0.85],
      ['middle', dur * 0.50],
      ['start', 0.0],
    ];
    const steps = [];
    for (const [label, target] of targets) {
      const seekP = waitEvent('seeked');
      v.currentTime = target;
      await seekP;
      if (v.readyState < 2) {
        await waitEvent('loadeddata');
      }
      ctx.drawImage(v, 0, 0, c.width, c.height);
      const pixels = ctx.getImageData(0, 0, c.width, c.height).data;
      let sum = 0;
      for (let i = 0; i < pixels.length; i += 4) {
        sum += pixels[i] + pixels[i+1] + pixels[i+2] + pixels[i+3];
      }
      steps.push({
        label,
        target,
        actual: v.currentTime,
        readyState: v.readyState,
        canvasSum: sum,
      });
    }
    await send({
      ok: true,
      duration: dur,
      videoWidth: v.videoWidth,
      videoHeight: v.videoHeight,
      seekableStart,
      seekableEnd,
      steps,
    });
  } catch (err) {
    await send({ok: false, error: String(err && err.stack ? err.stack : err)});
  }
})();
</script>
</body></html>`)
	})

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen Chromium seek proxy: %v", err)
	}
	proxySrv := &http.Server{Handler: mux}
	go func() { _ = proxySrv.Serve(ln) }()
	defer func() { _ = proxySrv.Close() }()

	port := ln.Addr().(*net.TCPAddr).Port
	chromeCtx, chromeCancel := context.WithTimeout(ctx, 30*time.Second)
	defer chromeCancel()

	containerName := fmt.Sprintf("sandbox-it-chromium-seek-%d", time.Now().UnixNano())
	defer func() {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer rmCancel()
		_ = exec.CommandContext(rmCtx, "docker", "rm", "-f", containerName).Run()
	}()

	cmd := exec.CommandContext(chromeCtx, "docker", "run", "--rm",
		"--name", containerName,
		"--add-host=host.docker.internal:host-gateway",
		"--entrypoint", "/usr/bin/chromium",
		img,
		"--headless=new",
		"--no-sandbox",
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--autoplay-policy=no-user-gesture-required",
		fmt.Sprintf("http://host.docker.internal:%d/seek-test.html", port),
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start headless Chromium: %v", err)
	}

	var rep chromiumReport
	select {
	case rep = <-reportCh:
		chromeCancel()
		_ = cmd.Wait()
	case <-chromeCtx.Done():
		_ = cmd.Wait()
		t.Fatalf("Chromium <video> Range Seek test timed out: output=%s", outBuf.String())
	}

	if !rep.OK {
		t.Fatalf("Chromium <video> Range Seek failed: %s (chromium output=%s)", rep.Error, outBuf.String())
	}
	expDurSec := float64(expectedDurationMS) / 1000.0
	if math.Abs(rep.Duration-expDurSec) > 0.2 {
		t.Fatalf("Chromium video.duration=%.3fs differs from API media.duration_ms=%dms", rep.Duration, expectedDurationMS)
	}
	if rep.VideoWidth != expectedWidth || rep.VideoHeight != expectedHeight {
		t.Fatalf("Chromium video dimensions %dx%d != expected %dx%d", rep.VideoWidth, rep.VideoHeight, expectedWidth, expectedHeight)
	}
	if rep.SeekableEnd <= 0 || math.Abs(rep.SeekableEnd-rep.Duration) > 0.25 {
		t.Fatalf("Chromium seekable range [%v..%v] invalid for duration %v", rep.SeekableStart, rep.SeekableEnd, rep.Duration)
	}
	if range206Count.Load() < 2 || nonZeroRange206Count.Load() < 1 {
		t.Fatalf("expected Chromium to issue >=2 HTTP 206 responses including >=1 non-zero offset Range, got total=%d nonZero=%d",
			range206Count.Load(), nonZeroRange206Count.Load())
	}
	for _, st := range rep.Steps {
		if st.ReadyState < 2 || st.CanvasSum == 0 || math.Abs(st.Actual-st.Target) > 0.5 {
			t.Fatalf("Chromium seek step %+v failed verification", st)
		}
	}
	rangeMu.Lock()
	rangesCopy := append([]string(nil), observedRanges...)
	rangeMu.Unlock()
	t.Logf("REAL Chromium <video> Range Seek PASSED: %dx%d duration=%.3fs seekable=[%.2f..%.2f] 206_total=%d 206_nonzero=%d ranges=%v steps=%+v",
		rep.VideoWidth, rep.VideoHeight, rep.Duration, rep.SeekableStart, rep.SeekableEnd, range206Count.Load(), nonZeroRange206Count.Load(), rangesCopy, rep.Steps)
}

func parseNonNegInt64(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty int")
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid digit")
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, nil
}

func copyDirExcludingLocks(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if info.Name() == ".lock" {
			return nil
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
}

package sandboxsdk_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	sandboxsdk "github.com/shell-echo/sandbox/sdk/go"
)

func TestGoSDKComposableRecordingFlow(t *testing.T) {
	videoPayload := []byte("0123456789abcdefWEBMTESTPAYLOAD")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/slots/full/recordings":
			if r.Header.Get("Idempotency-Key") != "idem-go-1" {
				t.Errorf("missing Idempotency-Key")
			}
			w.Header().Set("Location", "/composable/recordings/rec_12345678")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "ok", "success": true,
				"data": map[string]any{
					"recording_id": "rec_12345678",
					"workspace_id": "ws-1",
					"capability":   "full",
					"state":        "starting",
					"media_start":  map[string]any{"clock_id": "clk_1", "first_pts_ms": 0},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/composable/recordings/rec_12345678/clock":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "ok", "success": true,
				"data": map[string]any{"clock_id": "clk_1", "media_time_ms": 2400, "state": "recording", "sampled_at": "2026-12-22T10:00:00Z"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/composable/recordings/rec_12345678/finalize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "ok", "success": true,
				"data": map[string]any{
					"recording_id": "rec_12345678",
					"state":        "ready",
					"playable":     true,
					"complete":     true,
					"media": map[string]any{
						"mime_type": "video/webm", "codec": "vp8", "width": 1280, "height": 720,
						"duration_ms": 2400, "size_bytes": len(videoPayload), "seekable": true, "keyframe_interval_ms": 2000,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/composable/recordings/rec_12345678/video":
			if r.Header.Get("Range") == "bytes=0-9" {
				w.Header().Set("Content-Type", "video/webm")
				w.Header().Set("Accept-Ranges", "bytes")
				w.Header().Set("Content-Range", "bytes 0-9/31")
				w.Header().Set("Content-Length", "10")
				w.Header().Set("ETag", `"etag123"`)
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(videoPayload[:10])
				return
			}
			w.Header().Set("Content-Type", "video/webm")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(videoPayload)
		case r.Method == http.MethodDelete && r.URL.Path == "/composable/recordings/rec_12345678":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "ok", "success": true,
				"data": map[string]any{"recording_id": "rec_12345678", "state": "deleted", "deleted": true},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := sandboxsdk.NewClient(srv.URL, "tok-test")
	rec, err := client.StartSlotRecording(context.Background(), "ws-1", "full", sandboxsdk.StartRecordingOptions{
		IdempotencyKey: "idem-go-1",
		FPS:            15,
	})
	if err != nil || rec.RecordingID != "rec_12345678" {
		t.Fatalf("StartSlotRecording: %+v err=%v", rec, err)
	}
	clk, err := client.SampleRecordingClock(context.Background(), rec.RecordingID)
	if err != nil || clk.ClockID != "clk_1" || clk.MediaTimeMS != 2400 {
		t.Fatalf("SampleRecordingClock: %+v err=%v", clk, err)
	}
	fin, err := client.FinalizeRecording(context.Background(), rec.RecordingID)
	if err != nil || !fin.Playable || fin.Media == nil || !fin.Media.Seekable {
		t.Fatalf("FinalizeRecording: %+v err=%v", fin, err)
	}
	vs, err := client.OpenRecordingVideo(context.Background(), http.MethodGet, rec.RecordingID, "bytes=0-9", "")
	if err != nil {
		t.Fatalf("OpenRecordingVideo: %v", err)
	}
	defer func() { _ = vs.Close() }()
	chunk, _ := io.ReadAll(vs.Body)
	if vs.StatusCode != http.StatusPartialContent || string(chunk) != "0123456789" {
		t.Fatalf("unexpected range chunk: status=%d data=%q", vs.StatusCode, string(chunk))
	}
	del, err := client.DeleteRecording(context.Background(), rec.RecordingID)
	if err != nil || !del.Deleted {
		t.Fatalf("DeleteRecording: %+v err=%v", del, err)
	}
}

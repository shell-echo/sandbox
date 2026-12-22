import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sandbox import SandboxClient


class _RecordingMockHandler(BaseHTTPRequestHandler):
    video_bytes = b"0123456789ABCDEF_WEBM_DATA"

    def log_message(self, format, *args):
        return

    def _send_json(self, status, payload, headers=None):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or "0")
        if length > 0:
            self.rfile.read(length)
        if self.path == "/composable/workspaces/ws-1/slots/full/recordings":
            self._send_json(
                202,
                {
                    "code": "ok",
                    "success": True,
                    "data": {
                        "recording_id": "rec_py_0001",
                        "workspace_id": "ws-1",
                        "workspace_generation": 2,
                        "capability": "full",
                        "slot_id": "slot-1",
                        "slot_generation": 1,
                        "profile": "webm-vp8",
                        "surface": "desktop_display",
                        "state": "starting",
                        "playable": False,
                        "complete": False,
                        "media_start": {"clock_id": "clk_py1", "first_pts_ms": 0},
                        "progress": {"media_time_ms": 0, "bytes_written": 0, "dropped_frames": 0},
                    },
                },
                headers={"Location": "/composable/recordings/rec_py_0001"},
            )
            return
        if self.path == "/composable/recordings/rec_py_0001/finalize":
            self._send_json(
                200,
                {
                    "code": "ok",
                    "success": True,
                    "data": {
                        "recording_id": "rec_py_0001",
                        "workspace_id": "ws-1",
                        "workspace_generation": 2,
                        "capability": "full",
                        "slot_id": "slot-1",
                        "slot_generation": 1,
                        "profile": "webm-vp8",
                        "surface": "desktop_display",
                        "state": "ready",
                        "playable": True,
                        "complete": True,
                        "stop_reason": "explicit_finalize",
                        "media_start": {"clock_id": "clk_py1", "first_pts_ms": 0},
                        "progress": {"media_time_ms": 4000, "bytes_written": len(self.video_bytes), "dropped_frames": 0},
                        "media": {
                            "mime_type": "video/webm",
                            "codec": "vp8",
                            "width": 1280,
                            "height": 720,
                            "duration_ms": 4000,
                            "size_bytes": len(self.video_bytes),
                            "seekable": True,
                            "keyframe_interval_ms": 2000,
                        },
                        "etag": '"etag-py"',
                    },
                },
            )
            return
        self.send_error(404)

    def do_GET(self):
        if self.path == "/composable/capabilities":
            self._send_json(
                200,
                {
                    "code": "ok",
                    "success": True,
                    "data": [
                        {
                            "id": "full",
                            "adapter": "desktop",
                            "workspace_mount_mode": "rw",
                            "web_accessible": False,
                            "observation_features": {
                                "frame_capture": True,
                                "recording": True,
                                "recording_profiles": [
                                    {
                                        "id": "webm-vp8",
                                        "surfaces": ["desktop_display"],
                                        "mime_type": "video/webm",
                                        "codec": "vp8",
                                        "seekable": True,
                                        "range_requests": True,
                                        "max_width": 1920,
                                        "max_height": 1080,
                                        "max_fps": 30,
                                        "max_duration_seconds": 1800,
                                        "max_bytes": 536870912,
                                    }
                                ],
                            },
                        }
                    ],
                },
            )
            return
        if self.path == "/composable/recordings/rec_py_0001/clock":
            self._send_json(
                200,
                {
                    "code": "ok",
                    "success": True,
                    "data": {
                        "clock_id": "clk_py1",
                        "media_time_ms": 2000,
                        "state": "recording",
                        "sampled_at": "2026-12-22T10:00:02Z",
                    },
                },
            )
            return
        if self.path.startswith("/composable/workspaces/ws-1/recordings"):
            self._send_json(
                200,
                {
                    "code": "ok",
                    "success": True,
                    "data": {"recordings": [], "next_cursor": ""},
                },
            )
            return
        if self.path == "/composable/recordings/rec_py_trunc/video":
            self.send_response(206)
            self.send_header("Content-Type", "video/webm")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", "bytes 0-9/26")
            self.send_header("Content-Length", "10")
            self.end_headers()
            # Intentionally send only 3 bytes to test P1-10 truncation detection.
            self.wfile.write(b"012")
            return
        if self.path == "/composable/recordings/rec_py_0001/video":
            rng = self.headers.get("Range")
            if rng == "bytes=0-9":
                part = self.video_bytes[:10]
                self.send_response(206)
                self.send_header("Content-Type", "video/webm")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes 0-9/{len(self.video_bytes)}")
                self.send_header("Content-Length", str(len(part)))
                self.send_header("ETag", '"etag-py"')
                self.end_headers()
                self.wfile.write(part)
                return
            self.send_response(200)
            self.send_header("Content-Type", "video/webm")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(len(self.video_bytes)))
            self.send_header("ETag", '"etag-py"')
            self.end_headers()
            self.wfile.write(self.video_bytes)
            return
        self.send_error(404)

    def do_HEAD(self):
        if self.path == "/composable/recordings/rec_py_trunc/video":
            self.send_response(206)
            self.send_header("Content-Type", "video/webm")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", "bytes 0-9/26")
            self.send_header("Content-Length", "10")
            self.end_headers()
            # Intentionally send only 3 bytes to test P1-10 truncation detection.
            self.wfile.write(b"012")
            return
        if self.path == "/composable/recordings/rec_py_0001/video":
            self.send_response(200)
            self.send_header("Content-Type", "video/webm")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(len(self.video_bytes)))
            self.send_header("ETag", '"etag-py"')
            self.end_headers()
            return
        self.send_error(404)

    def do_DELETE(self):
        if self.path == "/composable/recordings/rec_py_bad_del":
            self._send_json(200, {"code": "ok", "success": True, "data": {}})
            return
        if self.path == "/composable/recordings/rec_py_0001":
            self._send_json(
                200,
                {
                    "code": "ok",
                    "success": True,
                    "data": {"recording_id": "rec_py_0001", "state": "deleted", "deleted": True},
                },
            )
            return
        self.send_error(404)


class TestComposableRecordingSDK(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _RecordingMockHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = SandboxClient(endpoint=f"http://127.0.0.1:{self.port}", api_token="tok-py")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_recording_lifecycle_and_range_streaming(self):
        caps = self.client.list_capabilities()
        self.assertTrue(caps[0].observation_features.recording)
        self.assertEqual(caps[0].observation_features.recording_profiles[0].id, "webm-vp8")

        rec = self.client.start_slot_recording("ws-1", "full", idempotency_key="idem-py", fps=15)
        self.assertEqual(rec.recording_id, "rec_py_0001")

        clk = self.client.sample_recording_clock(rec.recording_id)
        self.assertEqual(clk.clock_id, "clk_py1")
        self.assertEqual(clk.media_time_ms, 2000)

        fin = self.client.finalize_recording(rec.recording_id)
        self.assertTrue(fin.playable)
        self.assertTrue(fin.media.seekable)

        head = self.client.head_recording_video(rec.recording_id)
        self.assertEqual(head.status, 200)
        self.assertEqual(head.accept_ranges, "bytes")

        part = self.client.download_recording_video(rec.recording_id, byte_range="bytes=0-9")
        self.assertEqual(part.status, 206)
        self.assertEqual(part.data, b"0123456789")

        buf = io.BytesIO()
        streamed = self.client.download_recording_video(rec.recording_id, dest=buf)
        self.assertEqual(streamed.status, 200)
        self.assertEqual(buf.getvalue(), _RecordingMockHandler.video_bytes)

        deleted = self.client.delete_recording(rec.recording_id)
        self.assertTrue(deleted.deleted)

    def test_rejects_truncated_download_and_missing_delete_confirmation(self):
        with self.assertRaises(OSError):
            self.client.download_recording_video("rec_py_trunc", byte_range="bytes=0-9")
        buf = io.BytesIO()
        with self.assertRaises(OSError):
            self.client.download_recording_video("rec_py_trunc", byte_range="bytes=0-9", dest=buf)
        with self.assertRaises(RuntimeError):
            self.client.delete_recording("rec_py_bad_del")


if __name__ == "__main__":
    unittest.main()

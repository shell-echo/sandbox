# RFB / WebRTC Streaming Viewer & `.webm` Recording Demo

[简体中文](README.zh-CN.md)

Standalone live viewer for sandbox desktops, browsers, terminals, and zero-transcode `.webm` recordings.
Uses the checked-in `sdk/viewer/dist` and `sdk/typescript/dist` bundles directly—no `npm install`, build step, or external CDN required.

## Quick Run

```bash
python3 examples/streaming-viewer/serve.py --port 18088
# Optional: override management API port with --api-port 8080
# Open http://127.0.0.1:18088/
```

![Zero-Dependency WebRTC Live Control (SandboxViewer)](../../docs/assets/demos/webrtc-live-viewer.png)

---

## Native RFB Mode (Recommended for Production Concurrency)

Prefer **Native RFB** for concurrent desktop viewing:

1. Start `sandbox serve` with [the full example](../deerflow/sandbox-full.toml).
2. Open `http://127.0.0.1:18088/`, enter your workspace ID and local bearer token.
3. Click **Watch via RFB** → **Take control** → **Return to view**.

How the local relay works:

- Relays only two local API calls:
  - `POST /composable/workspaces/{id}/slots/full/connections` (`product-rfb.v1`, `view`)
  - `POST /composable/connections/{cid}/mode` (updates `access_mode`)
- Input starts only after server confirmation; returning to view releases the lease without reconnecting the WebSocket. Request control again after lease expiry.
- **Security**: Use this demo only on a trusted local machine. In deployment, keep management tokens on an authenticated backend and require TLS.

---

## WebRTC Video Mode

Enable `webrtc_enabled` when clients need a video track:

- Set `webrtc_max_fps` in `[composable.live]` between `5` and `30` (default `0` keeps the `30` fps ceiling).
- Omitted client FPS defaults to `15`, subject to that ceiling.
- Live VP8 encoding uses two threads; bypass recording keeps independent FPS and `encoder_threads` settings under `[composable.recording]`.

---

## What It Demonstrates

- **`SandboxViewer.fromGrant()` auto-dispatch**: Binds `desktop` (`product-desktop.v1`), `browser` (`product-browser-live.v1`) WebRTC streams, or `terminal` (`product-terminal.v1`) WebSockets from a single Product Gateway or Local Composable Live Authority grant payload.
- **Interactive control & coordinate mapping**: In `access_mode: "control"`, maps `<video>` (`object-fit: contain`) pointer moves/clicks/drags/right-clicks, `(x, y)` wheel events, modified keystrokes, and UTF-8 / CJK `sendTextInput(...)` over the WebRTC DataChannel.
  - Displays live `videoWidth×videoHeight`, `sourceWidth×sourceHeight`, `coordinateSpace`, and Control RTT.
- **Resync & terminal I/O**: Sends `requestResync()` keyframe requests on WebRTC data channels and interactive input on Terminal WebSockets.
- **Revocation & disconnect handling**: Maps handshake HTTP `403` and Terminal WebSocket `1008` revocations to `onRevoked` (`state="revoked"`), and mid-session WebRTC peer teardown to `state="disconnected"` (`reason="network"`).
- **Zero-transcode `.webm` playback**: Direct attachment via `SandboxViewer.attachRecording(videoEl, url)`.

---

## Gateway Origin Requirement

- **Local dev (`[composable.live]`)**: Add `http://127.0.0.1:18088` to `composable.live.allowed_origins` to reach loopback live endpoints (`http://127.0.0.1:8086/live/{desktop,browser}`, `ws://127.0.0.1:8086/live/terminal`).
- **Production Product/Gateway**: WebRTC endpoints (`browser_live` / `desktop_live`) enforce **HTTPS-only** `AllowedOrigins`. Serve both the viewer and Gateway behind a **same-origin HTTPS reverse proxy** matching `AllowedOrigins`.

See [`docs/streaming-and-recording.md`](../../docs/streaming-and-recording.md) for full signaling, coordinate scaling, and recording protocol details.

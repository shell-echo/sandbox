# RFB / WebRTC Streaming Viewer & Zero-Transcode `.webm` Recording Demo

[简体中文](README.zh-CN.md)

Prefer **Native RFB** for production desktop viewing at concurrency. This page uses the checked-in `sdk/viewer/dist` and `sdk/typescript/dist` modules with no install, build or CDN. Start the loopback server below, optionally setting `--api-port 8080`. With the [full example](../deerflow/sandbox-full.toml), enter a workspace ID and authorized local token. Select Watch via RFB, Take control, then Return to view.

The demo relays only two operations to the local API. POST `/composable/workspaces/{id}/slots/full/connections` requests `product-rfb.v1` in `view`. POST `/composable/connections/{cid}/mode` changes `access_mode`. Input starts only after server confirmation. Returning to view releases the lease without reconnecting the WebSocket. Request control again after lease expiry. Use this example only on a trusted local machine. In deployment keep the management token on an authenticated backend and require TLS.

For a video track enable `webrtc_enabled`. Set `webrtc_max_fps` in `[composable.live]` to 5–30. Default 0 keeps the 30 fps ceiling. Omitted client FPS defaults to 15, subject to that ceiling. VP8 live encoding uses two threads. Bypass recording retains independent FPS and `encoder_threads` settings under `[composable.recording]`.

![Zero-Dependency WebRTC Live Control (SandboxViewer)](../../docs/assets/demos/webrtc-live-viewer.png)

## What It Demonstrates

- **`SandboxViewer.fromGrant()` auto-dispatch**: Automatically binds `desktop` (`product-desktop.v1`), `browser` (`product-browser-live.v1`) live WebRTC streams, or `terminal` (`product-terminal.v1`) WebSocket sessions from one Product Gateway or Local Composable Live Authority connection grant payload.
- **Low-latency interactive control & coordinate mapping**: In `access_mode: "control"`, binds pointer move/click/drag/right-click, wheel scrolling with `(x, y)`, keyboard input with modifiers, and UTF-8 / CJK `sendTextInput(...)` over the WebRTC DataChannel, mapping `<video>` (`object-fit: contain`) coordinates onto the negotiated video stream while displaying `videoWidth×videoHeight`, `sourceWidth×sourceHeight`, `coordinateSpace`, and live Control RTT.
- **Control & resync wiring**: Sends `requestResync()` keyframe requests on WebRTC data channels and interactive input on Terminal WebSockets.
- **Revocation & disconnect callbacks**: Handles handshake HTTP `403` and Terminal WebSocket `1008` revocations via `onRevoked` (`state="revoked"`), while mid-session WebRTC peer teardown surfaces as `state="disconnected"` (`reason="network"`).
- **Zero-transcode `.webm` recording playback**: Direct attachment via `SandboxViewer.attachRecording(videoEl, url)`.

## Run Locally

```bash
python3 examples/streaming-viewer/serve.py --port 18088
# Open http://127.0.0.1:18088/
```

> **Gateway Origin Requirement**: In local development with `[composable.live]`, add `http://127.0.0.1:18088` to `composable.live.allowed_origins` to connect directly to loopback live endpoints (`http://127.0.0.1:8086/live/{desktop,browser}`, `ws://127.0.0.1:8086/live/terminal`). Production Product/Gateway WebRTC endpoints (`browser_live` / `desktop_live`) enforce **HTTPS-only** `AllowedOrigins`; serve the viewer and Gateway behind a **same-origin HTTPS reverse proxy** matching `AllowedOrigins`.

See [`docs/streaming-and-recording.md`](../../docs/streaming-and-recording.md) for the full WebRTC signaling, coordinate scaling, and recording protocol details.

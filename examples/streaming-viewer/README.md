# WebRTC Streaming Viewer & Zero-Transcode `.webm` Recording Demo

[简体中文](README.zh-CN.md)

Standalone zero-dependency browser demo wired directly to [`sdk/typescript/dist/index.js`](../../sdk/typescript/dist/index.js) (`SandboxViewer`) via a strict allowlist loopback server (`serve.py`, exposing only `index.html` and compiled `sdk/typescript/dist/*.js`).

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

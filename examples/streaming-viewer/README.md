# WebRTC Streaming Viewer & Zero-Transcode `.webm` Recording Demo

[简体中文](README.zh-CN.md)

Standalone zero-dependency browser demo wired directly to [`sdk/typescript/dist/index.js`](../../sdk/typescript/dist/index.js) (`SandboxViewer`) via a strict allowlist loopback server (`serve.py`, exposing only `index.html` and compiled `sdk/typescript/dist/*.js`).

## What It Demonstrates

- **`SandboxViewer.fromGrant()` auto-dispatch**: Automatically binds `desktop`, `browser` live WebRTC streams, or `terminal` WebSocket sessions from one Product/Gateway connection grant payload.
- **Control & resync wiring**: Sends `requestResync()` keyframe requests on WebRTC data channels and interactive input on Terminal WebSockets (pointer/keyboard capture can be wired to `viewer.sendControlAction(...)` in your host app).
- **Revocation & disconnect callbacks**: Handles handshake HTTP `403` and Terminal WebSocket `1008` revocations via `onRevoked` (`state="revoked"`), while mid-session WebRTC peer teardown surfaces as `state="disconnected"` (`reason="network"`).
- **Zero-transcode `.webm` recording playback**: Direct attachment via `SandboxViewer.attachRecording(videoEl, url)`.

## Run Locally

```bash
python3 examples/streaming-viewer/serve.py --port 18088
# Open http://127.0.0.1:18088/
```

> **Gateway Origin Requirement**: The local `http://127.0.0.1:18088` server is for local UI inspection and `.webm` recording playback. Production Product/Gateway WebRTC endpoints (`browser_live` / `desktop_live`) enforce **HTTPS-only** `AllowedOrigins`; to connect this page to a live Gateway, serve the viewer and Gateway behind a **same-origin HTTPS reverse proxy** matching `AllowedOrigins`.

See [`docs/streaming-and-recording.md`](../../docs/streaming-and-recording.md) for the full WebRTC signaling and recording protocol details.

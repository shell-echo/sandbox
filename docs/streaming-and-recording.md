# Live Video Streaming & Zero-Transcode Recording

[简体中文](streaming-and-recording.zh-CN.md)

`sandbox` provides production-grade live visual observation (`DesktopLive` and `BrowserLive` over WebRTC) and standard `.webm` recording export designed specifically for **minimal control-plane CPU and memory overhead**.

---

## Low-Overhead Architecture Principles

1. **Zero Server-Side Transcoding (Live & Export)**
   - **Live streaming**: The Gateway (`product/adapter/gateway/`) forwards already-encoded **VP8 RTP** video tracks directly over Pion WebRTC v4 to the viewer's browser `<video>` element (hardware/software decoded on the client). The Gateway performs zero pixel decoding or re-encoding.
   - **Recording export**: `GET /web/recordings/{id}/video.webm` uses a pure-Go streaming container remuxer (`internal/recordingwebm`) to reassemble recorded VP8 RTP packets (`video.rtp` / `media.rtp`) into standard EBML/Matroska `video/webm`. No `ffmpeg` subprocess, no decoding, and no re-encoding.
2. **O(1) Streaming Memory & Hard Backpressure**
   - WebM clusters and `SimpleBlock` frames stream directly to the HTTP response with only a single VP8 frame buffered at a time (`MaxFrameBytes = 4 MiB`), never loading an entire recording video into memory.
   - `productweb` enforces a hard concurrency semaphore (`Options.MaxConcurrentWebMExports`, default `4`, max `32`). Saturated bursts fail closed immediately with `503 Service Unavailable` + `Retry-After: 5` instead of starving live API or WebRTC sessions.
   - Export respects `context.Context` cancellation (closing the browser tab stops muxing immediately) and enforces `Options.MaxWebMExportBytes` (default `64 MiB`).
3. **Immutable Cache & Conditional `304 Not Modified`**
   - Finalized recordings emit deterministic `ETag` headers and `Cache-Control: private, max-age=3600, immutable`. Repeated playback in the UI hits browser/proxy cache or returns `304 Not Modified` with zero muxing work.
4. **Gateway-Side Bypass Recording**
   - Recording runs on the Gateway rather than inside the sandbox container, so it never competes for the agent's CPU/memory/PID quota and preserves frames up to the moment a container crashes or is revoked.

---

## 1. Unified Live Observation (`SandboxViewer.fromGrant`)

Use the zero-dependency `@shell-echo/sandbox-sdk` (`sdk/typescript/`) in any web frontend (such as DeerFlow's UI or your own Agent console). Your frontend **does not need to branch on Desktop vs. Browser vs. Coding**: `SandboxViewer.fromGrant(grant, options)` automatically selects the lightest optimal transport from `grant.protocol_profile`:

| `grant.protocol_profile` | Sandbox Type | Transport Selected | Server Overhead |
| :--- | :--- | :--- | :--- |
| `product-terminal.v1` | Coding / Shell | PTY WebSocket text stream (no video encoding!) | ~KB/s, ~0% CPU |
| `product-browser-live.v1` | Cloud Browser | On-demand WebRTC VP8 `<video>` | Zero transcoding |
| `product-desktop.v1` | Live Cloud Desktop | On-demand WebRTC VP8 `<video>` (+ optional Opus) | Zero transcoding |

1. Your backend calls the Product API to create a session (`POST /api/v1/workspaces/{id}/sessions`) and mint a single-use, short-lived `ConnectionGrant` (`POST /api/v1/workspaces/{id}/sessions/{sid}/connections`, with `access_mode: "view"` for read-only watching or `"control"` with a `ControlLease` for human takeover).
2. Expose the Gateway signaling/WebSocket endpoints behind the **same HTTPS origin** as your web app (via your reverse proxy/ingress, matching `productweb`'s own edge topology) and register that origin in the Gateway's `AllowedOrigins`, so browser signaling requires no CORS preflight.
3. Pass `grant` directly to `SandboxViewer.fromGrant` in the browser:

```ts
import { SandboxViewer } from "@shell-echo/sandbox-sdk";

const videoEl = document.querySelector<HTMLVideoElement>("#sandbox-screen")!;
const termEl = document.querySelector<HTMLPreElement>("#sandbox-terminal")!;

const viewer = SandboxViewer.fromGrant(grant, {
  videoElement: videoEl,      // used automatically for Desktop / Browser
  terminalElement: termEl,    // used automatically for Coding (or use onTerminalData for xterm.js)
  // onTerminalData: (text) => xterm.write(text),
  onStateChange: (state, detail) => {
    console.log("viewer state:", state, detail);
  },
  onRevoked: (reason) => {
    // Triggered immediately on 401/403 denial or mid-session revocation
    console.warn("session revoked:", reason);
  },
});

const session = await viewer.connect();
console.log("connected:", session.mode, session.connectionId, session.accessMode);

// Clean up when unmounting the UI component:
// viewer.disconnect();
```

When `viewer.mode` is `"desktop"` or `"browser"` and `accessMode` is `"control"`, `SandboxViewer` opens the ordered control DataChannel (`product-desktop-control.v1` or `product-browser-control.v1`) so your UI can send bounded pointer/keyboard actions via `viewer.sendControlAction(...)` or request a fresh keyframe via `viewer.requestResync()`. When `viewer.mode` is `"terminal"`, call `viewer.sendTerminalInput(...)` to send shell input.

---

## 2. Play or Save Task Recordings (`.webm`)

When a session runs with `recording_policy: "required"`, the Gateway automatically persists encrypted recording segments (KMS + S3 or local encrypted store).

Once finalized, any authenticated Web BFF client can play or download the recording directly as standard `video/webm`:

```html
<video id="task-replay" controls playsinline></video>
```

```ts
import { SandboxViewer } from "@shell-echo/sandbox-sdk";

const replayEl = document.querySelector<HTMLVideoElement>("#task-replay")!;
SandboxViewer.attachRecording(replayEl, `/web/recordings/${recordingId}/video.webm`);
```

### Web BFF Recording Endpoints (`productweb`)

| Method & Path | Purpose |
| :--- | :--- |
| `POST /web/recordings/workspaces/{id}/start` | Start a consent-backed recording for an active session. |
| `POST /web/recordings/{id}/finalize` | Seal a recording and compute its digest. |
| `GET /web/recordings/{id}/video.webm` | Stream zero-transcode VP8 WebM video (`video/webm`, `ETag`, `304`, concurrency-capped). |
| `GET /web/recordings/{id}/replay` | Retrieve raw base64 audit/event segments (protocol-level replay). |

---

## Verification

```bash
# Pure-Go VP8 RTP -> WebM muxer tests
go test -race -v -count=1 ./internal/recordingwebm

# Product Web BFF video.webm export, ETag 304, and concurrency backpressure tests
go test -race -v -count=1 ./productweb

# Zero-dependency TypeScript SDK & SandboxViewer tests (Node 22.6+ / 24)
node --test sdk/typescript/tests/sdk.test.mjs
```

# Live Video Streaming & Zero-Transcode Recording

[简体中文](streaming-and-recording.zh-CN.md)

`sandbox` provides live visual observation (`DesktopLive` and `BrowserLive` over WebRTC), lightweight Coding PTY streaming (`product-terminal.v1`), and zero-transcode `.webm` recording export designed for **minimal control-plane CPU and memory overhead**.

> [!IMPORTANT]
> **Production Wiring & Capability Matrix**:
> - **Implemented & verified in packages**: Gateway live handlers (`product/adapter/gateway`), encrypted `RecordingService` (`product`), pure-Go streaming muxer (`internal/recordingwebm`), Web BFF recording routes (`productweb` `GET /web/recordings/{id}/video.webm`), and `@shell-echo/sandbox-sdk` (`SandboxViewer`).
> - **Standalone CLI boundary**: `sandbox product serve` intentionally fails closed when `capabilities.recording = true` in production configuration until your host deployment explicitly composes the recording catalog, KMS/S3 content store, redactor, and Gateway recorder into `productweb.Options.Recordings`.
> - **Browser playback note**: `.webm` output uses streaming unknown-size EBML `Segment`/`Cluster` blocks (VP8 `V_VP8`, no pre-computed `Cues`/`Duration` seek index). Verify target browser/player seeking behavior (e.g., Chromium, Firefox, Safari, VLC) before relying on random seek bars.

---

## Low-Overhead Architecture Principles

1. **Zero Server-Side Transcoding (Live & Export)**
   - **Live streaming**: The Gateway (`product/adapter/gateway/`) forwards already-encoded **VP8 RTP** video tracks directly over Pion WebRTC v4 to the viewer's browser `<video>` element (hardware/software decoded on the client). The Gateway performs zero pixel decoding or re-encoding.
   - **Recording export**: `GET /web/recordings/{id}/video.webm` uses a pure-Go streaming container remuxer (`internal/recordingwebm`) to reassemble recorded VP8 RTP packets (`video.rtp` / `media.rtp`) into standard EBML/Matroska `video/webm`. No `ffmpeg` subprocess, no decoding, and no re-encoding. The muxer enforces per-frame RTP SSRC & sequence continuity, RFC 6386 keyframe sync validation, and late-frame dropping so corrupted frames never enter the container.
2. **End-to-End Bounded O(1) Streaming Memory, Hard Backpressure & Abort Semantics**
   - `productweb` streams segments incrementally via `RecordingService.StreamSegments` directly into `recordingwebm.StreamMuxer`. With `RecordingStreamingCatalogStore` (implemented by the PostgreSQL store), segment metadata is fetched in bounded pages (`128` rows/page) while only one segment (`<= 64 KiB`) and at most one VP8 frame (`MaxFrameBytes = 4 MiB`) are held in RAM at a time.
   - `productweb` enforces a hard concurrency semaphore (`Options.MaxConcurrentWebMExports`, default `4`, max `32`). Saturated bursts fail closed immediately with `503 Service Unavailable` + `Retry-After: 5` instead of starving live API or WebRTC sessions.
   - Export respects `context.Context` cancellation, enforces `Options.MaxWebMExportBytes` (default `64 MiB`), and explicitly aborts the HTTP stream (`http.ErrAbortHandler`, incrementing `WebMExportAbortedCount()`) if an error occurs after HTTP 200 headers are committed so clients never mistake a truncated stream for a valid completed file.
3. **Metadata-First `304 Not Modified` & Revocation-Safe Caching**
   - `handleRecordingWebM` authorizes the actor and inspects recording metadata (`InspectRecording` via `GetRecordingSummary` `SELECT` + `COUNT(*)`) *before* reading or decrypting any segments. Matching `If-None-Match` requests (including RFC 9110 comma lists and weak `W/` validators) return `304 Not Modified` with **zero KMS decryption, zero object-storage reads, and zero segment-row loads**.
   - Responses emit `Cache-Control: private, no-cache, must-revalidate` and `Vary: Cookie` (never `immutable`), ensuring browsers revalidate the active BFF session and recording owner on every playback while preserving `304` bandwidth savings. Note: upstream IdP credential revocation requires invalidating/expiring the corresponding BFF browser session (default 8h TTL) to take effect immediately on existing cookies.
4. **Gateway-Side Bypass Recording**
   - Recording runs on the Gateway rather than inside the sandbox container, so it never competes for the agent's CPU/memory/PID quota and preserves frames up to the moment a container crashes or is revoked.

---

## 1. Unified Live Observation (`SandboxViewer.fromGrant`)

Use the zero-dependency `@shell-echo/sandbox-sdk` (`sdk/typescript/`) in any web frontend (such as DeerFlow's UI or your own Agent console). Your frontend **does not need to branch on Desktop vs. Browser vs. Coding**: `SandboxViewer.fromGrant(grant, options)` automatically selects the lightest optimal transport from `grant.protocol_profile`:

| `grant.protocol_profile` | Sandbox Type | Transport Selected | Server Overhead |
| :--- | :--- | :--- | :--- |
| `product-terminal.v1` | Coding / Shell | PTY WebSocket binary frames decoded to UTF-8 text by SDK (no video encoding!) | ~KB/s, ~0% CPU |
| `product-browser-live.v1` | Cloud Browser | On-demand WebRTC VP8 `<video>` | Zero transcoding |
| `product-desktop.v1` | Live Cloud Desktop | On-demand WebRTC VP8 `<video>` (+ optional Opus) | Zero transcoding |

1. Your backend calls the Product API to create a session (`POST /api/v1/workspaces/{id}/sessions`) and mint a single-use, short-lived `ConnectionGrant` (`POST /api/v1/sessions/{sid}/connections`, with `access_mode: "view"` for read-only watching or `"control"` with a `ControlLease` for human takeover).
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
  onStateChange: (state, detail, reason) => {
    console.log("viewer state:", state, detail, reason);
  },
  onRevoked: (reason) => {
    // Triggered on signaling 401/403 denial or Terminal WebSocket 1008/4401/4403 revocation.
    // Note: mid-session WebRTC peer drops surface as state="disconnected" (reason="network");
    // request a fresh single-use ConnectionGrant to reconnect or check session authority.
    console.warn("session revoked:", reason);
  },
});

const session = await viewer.connect();
console.log("connected:", session.mode, session.connectionId, session.accessMode);

// Clean up when unmounting the UI component:
// viewer.disconnect();
```

When `viewer.mode` is `"desktop"` or `"browser"` and `accessMode` is `"control"`, `SandboxViewer` opens the ordered control DataChannel (`product-desktop-control.v1` or `product-browser-control.v1`) so your UI can send bounded pointer/wheel/keyboard actions via `viewer.sendControlAction(...)`, send UTF-8 / CJK text directly via `viewer.sendTextInput(...)`, or request a fresh keyframe via `viewer.requestResync()`. When `viewer.mode` is `"terminal"`, call `viewer.sendTerminalInput(...)` to send shell input.

### Live Control Protocol, Coordinate Mapping & Low-Latency Dispatch (Local Composable)

1. **Surface-Aligned Dual-Protocol Pipeline**
   - `product-desktop.v1` (`desktop` and `full` slots with `FULL_ENABLE_X11=1`): captures `Xvfb :99` via `ffmpeg -f x11grab` into VP8 IVF; when a `control` session starts, opens a single persistent `/usr/bin/xdotool -` stdin pipe (**zero per-event `docker exec` forks**) that terminates immediately via stdin EOF on disconnect, lease expiry, or `ControlFence` change.
   - `product-browser-live.v1` (`browser` and `full` slots with `FULL_ENABLE_CDP=1`): reuses a single container-local persistent CDP WebSocket (`/usr/bin/socat STDIO TCP:127.0.0.1:9222`, zero published ports), streams `Page.startScreencast` encoded to VP8 IVF, maps control events directly to native CDP `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, and `Input.insertText` (move, hover, click, double-click, drag, wheel, and CJK/Unicode text), and triggers an on-demand `Page.captureScreenshot` refresh on `stream.resync`.
2. **Unified Control Actions (`ViewerControlAction`)**
   - `pointer`: `event` supports `move`, `down`, `up`, `click`, `double_click`; `button` is `0` (left) / `1` (middle) / `2` (right).
   - `wheel`: supports `delta_x` / `delta_y` and optional `(x, y)` positioning before scrolling.
   - `keyboard`: supports canonical Web DOM `KeyboardEvent.key` values (auto-mapping `Enter -> Return`, `Backspace -> BackSpace`, `ArrowUp/Down/Left/Right`, `Escape`, `Tab`, `Space`, punctuation, and `Control+c` / `modifiers: ["Control", "Shift"]` chords) as well as raw X11 keysyms.
   - `text`: `{ kind: "text", event: "insert_text", text: "你好，世界" }` with strict UTF-8 validation, a `1..1024`-byte bound, and NUL/control-character rejection.
3. **Unified Coordinate System & HiDPI Resolution Negotiation (`1920x1080` → `1280x720` with Zero Drift)**
   - Signaling responses (`desktopSignalResponseDTO` / `browserSignalResponseDTO`) return the negotiated video dimensions (`media.width x height` / `video.width x height`, aspect-ratio aligned to the source), the true container screen/viewport dimensions (`source_width`, `source_height`), and the default `coordinate_space: "video"`.
   - Inbound `(x, y)` coordinates are validated against the negotiated video bounds and **automatically scaled proportionally** to the true source resolution (for example, when the source is `1920x1080` and the negotiated video is `1280x720`, `(640, 360)` maps cleanly to `(960, 540)`). Callers that want to send source-viewport pixel coordinates directly can pass `"coordinate_space": "source"` on individual actions; out-of-bounds coordinates always fail closed.
4. **Runnable Browser Reference Demo**
   - See [`examples/streaming-viewer/`](../examples/streaming-viewer/README.md) (`python3 examples/streaming-viewer/serve.py --port 18088`) for a zero-dependency browser reference wiring `SandboxViewer.fromGrant()`, `object-fit: contain` pointer/wheel/keyboard mapping, UTF-8 `sendTextInput()`, negotiated/source resolution pills, live Control RTT, and `.webm` playback.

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
| `DELETE /web/recordings/{id}` | Idempotently fence and permanently erase a recording (encrypted segments + segment metadata + catalog `deleted` state). |
| `GET /web/recordings/{id}/video.webm` | Stream zero-transcode VP8 WebM video (`video/webm`, `ETag`, `304`, concurrency-capped). |
| `GET /web/recordings/{id}/replay` | Retrieve raw base64 audit/event segments (protocol-level replay). |

---

## 3. Public Recording Erasure API (`DELETE /api/v1/recordings/{recording_id}`) & WebM Seek Boundaries

### Idempotent Fenced Erasure (Product API)

- **Endpoint**: `DELETE /api/v1/recordings/{recording_id}` (owner role required; viewers/controllers receive `403`, cross-tenant/non-owner receive `404`).
- **Two-Layer Late-Write Fencing & Idempotency**:
  1. Atomically fences the recording row in PostgreSQL (`BeginRecordingErasure`: transitions any non-deleted `recording` / `finalizing` / `available` / `failed` / `expired` state to `expired` with `retention_expires_at <= now` and records a `security_audit` entry). Any concurrent `Append`, `Finalize`, `Replay`, or `.webm` export is rejected immediately, and crash recovery is handled automatically by `CleanupExpired`.
  2. Writes a durable 0-byte mode-`0600` tombstone in the content store (`local` / `kms`, `FenceRecording` + per-recording lock) **before** sweeping all encrypted segment files and any unrecorded orphan segments, ensuring concurrent/late `PutSegment` calls fail closed even across restarts.
  3. Purges `recording_segments` rows and commits `state = "deleted"`, `size_bytes = 0`, `digest = NULL`, returning `200 OK` with the authoritative `Recording` (`state: "deleted"`). Repeated `DELETE` requests are 100% idempotent.
  4. Audit-type recordings (`recording_type = "audit"`) remain protected against user-initiated deletion (`403`).
- **Workspace Erasure Reconciliation (`ON DELETE RESTRICT`)**:
  - Product database foreign keys (`workspaces ← recordings ← recording_segments`) intentionally retain `ON DELETE RESTRICT` rather than `ON DELETE CASCADE` because SQL cascades cannot purge external encrypted object storage or KMS keys.
  - Upstream compliance pipelines should enumerate active workspace recordings via `GET /api/v1/workspaces/{workspace_id}/recordings` (or `RecordingService.EraseWorkspaceRecordings`), erase each via `DELETE /api/v1/recordings/{recording_id}`, and confirm zero remaining non-deleted recordings. Product Workspaces remain strictly separate from Local Composable Workspaces.

### `.webm` Random Seek Boundary (`Cues` vs. HTTP `Range`)

- `GET /web/recordings/{id}/video.webm` streams unknown-size EBML `Segment`/`Cluster` blocks (`V_VP8`) directly from encrypted RTP segments with **no pre-computed `Cues` seek table or `Duration`**, and does **not** serve `206 Partial Content` / HTTP `Range` byte ranges.
- **What is guaranteed**: reliable sequential playback, download, and `ETag`/`If-None-Match` (`304 Not Modified`) caching.
- **What is not guaranteed**: arbitrary timeline scrubbing (`currentTime` seeking) on dynamically remuxed streams. Note that HTTP `Range` support and Matroska/WebM `Cues` indexing are independent requirements—both a stable finalized byte representation (or indexed export) and range serving are needed for true random seek.
- **Recommended pattern for instant timeline scrubbing**: have the upstream caller capture live keyframes at event boundaries via `GET /composable/workspaces/:id/slots/:slot/frame` (`format=webp` + `ETag/304`, zero disk persistence in `sandbox`) and persist them alongside the caller's event timeline for event-aligned preview scrubbing, while using `.webm` export for continuous playback or compliance archive export.

---

## 4. Composable Slot-Level Bypass Continuous Recording & Seekable WebM (`[composable.recording]`)

Independent of Product session recordings, Local Composable (`sandbox serve`) offers opt-in slot-level bypass continuous recording that captures `desktop_display` (`desktop` and X11-enabled `full` slots) **without requiring an active viewer or RFB/WebRTC connection**, assembles a verified **Seekable VP8 WebM** (`SeekHead` + `Info.Duration` + trailing `Cues`, decodable leading RFC 6386 keyframe) via `internal/recordingwebm.SeekableWriter`, and serves bounded-memory streaming **`206 Partial Content`** single-range reads (`GET`/`HEAD /composable/recordings/{id}/video`) with `If-Range`, strong `ETag`, `416`, `Cache-Control: private, no-store`, and `X-Content-Type-Options: nosniff`.

- **Zero-dependency SDKs**:
  - **Go (`sdk/go`)**: `StartSlotRecording`, `GetRecording`, `ListWorkspaceRecordings`, `SampleRecordingClock`, `FinalizeRecording`, `OpenRecordingVideo` (streaming `io.ReadCloser` + Range), `DeleteRecording`.
  - **Python (`sdk/python`)**: `start_slot_recording`, `get_recording`, `list_workspace_recordings`, `sample_recording_clock`, `finalize_recording`, `head_recording_video`, `download_recording_video(..., dest=file_obj)` (O(1)-RAM streaming), `delete_recording`.
  - **TypeScript (`sdk/typescript`)**: `startSlotRecording`, `getRecording`, `listWorkspaceRecordings`, `sampleRecordingClock`, `finalizeRecording`, `fetchRecordingVideo` (streaming `Response` + Range), `deleteRecording`.
- See [Composable Capability Layer Guide](composable-capabilities.md#slot-level-bypass-continuous-recording--seekable-webm-export-composablerecording) for full endpoint and `[composable.recording]` configuration details.

---

## Verification

```bash
# Pure-Go VP8 RTP -> WebM muxer tests
go test -race -v -count=1 ./internal/recordingwebm

# Product Web BFF video.webm export, ETag 304, and concurrency backpressure tests
go test -race -v -count=1 ./productweb

# Zero-dependency TypeScript SDK strict typecheck & SandboxViewer tests (Node 22.6+ / 24)
npx -p typescript tsc -p sdk/typescript/tsconfig.json --noEmit
node --test sdk/typescript/tests/sdk.test.mjs
```

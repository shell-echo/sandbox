# Live Video Streaming & Zero-Transcode Recording

[简体中文](streaming-and-recording.zh-CN.md)

`sandbox` provides live visual observation (`DesktopLive` and `BrowserLive` over WebRTC), lightweight Coding PTY streaming (`product-terminal.v1`), and zero-transcode `.webm` recording export—designed for **minimal control-plane CPU and memory overhead**.

> [!IMPORTANT]
> **Production Wiring & Capability Matrix**
> - **Implemented & verified in packages**: Gateway live handlers (`product/adapter/gateway`), encrypted `RecordingService` (`product`), pure-Go streaming muxer (`internal/recordingwebm`), Web BFF recording routes (`productweb` `GET /web/recordings/{id}/video.webm`), and `@shell-echo/sandbox-sdk` (`SandboxViewer`).
> - **Standalone CLI boundary**: `sandbox product serve` intentionally fails closed when `capabilities.recording = true` in production configuration (`cmd/product_serve.go` / `cmd/product_composition.go`) until your host deployment explicitly composes the recording catalog, KMS/S3 content store, redactor, and Gateway recorder into `productweb.Options.Recordings`.
> - **Browser playback note**: Product streaming `.webm` output uses unknown-size EBML `Segment`/`Cluster` blocks (`V_VP8`, no pre-computed `Cues`/`Duration` seek index). Verify target browser/player seeking behavior (Chromium, Firefox, Safari, VLC) before relying on random seek bars—or use Seekable WebM via `[composable.recording]` (Section 4).

## TL;DR & Quick Navigation

| Goal | Start Here |
| :--- | :--- |
| Understand the zero-transcode & O(1)-memory pipeline | [Architecture Principles](#low-overhead-architecture-principles) |
| Embed unified live viewing & human control (`SandboxViewer`) | [1. Unified Live Observation](#1-unified-live-observation-sandboxviewerfromgrant) |
| Play or download Product session recordings (`.webm`) | [2. Play or Save Task Recordings](#2-play-or-save-task-recordings-webm) |
| Erase Product recordings & understand `.webm` seek limits | [3. Recording Erasure & Seek Boundaries](#3-public-recording-erasure-api-delete-apiv1recordingsrecording_id--webm-seek-boundaries) |
| Record Local Composable slots with Seekable WebM + HTTP `206` | [4. Composable Bypass Recording](#4-composable-slot-level-bypass-continuous-recording--seekable-webm-composablerecording) |
| Run unit tests for muxer, Web BFF, and TypeScript SDK | [5. Verification](#5-verification) |

---

## Low-Overhead Architecture Principles

```text
Live Observation (Zero Transcoding)
  Container (PTY / Xvfb :99 VP8 / CDP) ─► Gateway (Pion WebRTC v4 / WS) ─► Browser (<video> / Terminal)
                                             │
                                             └─► Bypass Capture (outside container quotas)
                                                       ▼
Zero-Transcode Export (O(1) RAM)            Encrypted RTP Segments (KMS/S3 or Local)
                                                       │
  HTTP 200 video/webm ◄─ recordingwebm.StreamMuxer ◄───┘ RecordingService.StreamSegments
  (or 304 Not Modified)  (1 frame <= 4 MiB, no ffmpeg)   (128-row pages, <= 64 KiB seg)
```

### 1. Zero Server-Side Transcoding (Live & Export)

- **Live streaming**: The Gateway (`product/adapter/gateway/`) forwards already-encoded **VP8 RTP** video tracks directly over Pion WebRTC v4 to the browser's native `<video>` decoder—performing zero pixel decoding, canvas rendering, or re-encoding.
- **Recording export**: `GET /web/recordings/{id}/video.webm` uses a pure-Go streaming container remuxer (`internal/recordingwebm`) to reassemble recorded VP8 RTP packets (`video.rtp` / `media.rtp`) into standard EBML/Matroska `video/webm` with **no `ffmpeg` subprocess and no re-encoding**.
- **Frame integrity**: The muxer enforces per-frame RTP SSRC & sequence continuity, RFC 6386 keyframe sync validation, and late-frame dropping so corrupted frames never enter the container.

### 2. Bounded O(1) Streaming Memory, Backpressure & Abort Semantics

- **Incremental streaming**: `productweb` streams segments via `RecordingService.StreamSegments` directly into `recordingwebm.StreamMuxer`. Under `RecordingStreamingCatalogStore` (implemented by the PostgreSQL store), metadata loads in `128`-row pages while RAM holds at most one segment (`<= 64 KiB`) and one VP8 frame (`MaxFrameBytes = 4 MiB`).
- **Concurrency semaphore**: `Options.MaxConcurrentWebMExports` (default `4`, max `32`) protects live API and WebRTC traffic. Saturated bursts fail closed immediately with `503 Service Unavailable` + `Retry-After: 5`.
- **Clean abort on mid-stream error**: Exports honor `context.Context` cancellation and `Options.MaxWebMExportBytes` (default `64 MiB`). Errors after HTTP `200` headers are sent increment `WebMExportAbortedCount()` and abort the stream via `http.ErrAbortHandler` so clients never mistake a truncated stream for a valid file.

### 3. Metadata-First `304 Not Modified` & Revocation-Safe Caching

- **Zero-read cache hits**: `handleRecordingWebM` authorizes the actor and calls `InspectRecording` (`GetRecordingSummary`: one `SELECT` + `COUNT(*)`) *before* touching storage.
  - Matching `If-None-Match` headers (including RFC 9110 comma lists and weak `W/` validators) return `304 Not Modified` with **zero KMS decryption, zero object-storage reads, and zero segment-row loads**.
- **Revalidation headers**: Responses emit `Cache-Control: private, no-cache, must-revalidate` and `Vary: Cookie` (never `immutable`) so browsers verify the active BFF session and owner on every playback while preserving `304` savings.
- **Session revocation note**: Upstream IdP credential revocation requires invalidating/expiring the corresponding BFF browser session (default `8h` TTL) to take effect immediately on existing cookies.

### 4. Gateway-Side Bypass Recording

- Capture runs on the Gateway rather than inside the sandbox container, avoiding contention with the agent's CPU, memory, and PID quotas and preserving frames up to the instant a container OOMs, crashes, or is revoked.

---

## 1. Unified Live Observation (`SandboxViewer.fromGrant`)

Use the zero-dependency `@shell-echo/sandbox-sdk` (`sdk/typescript/`) in any web frontend (such as DeerFlow or your own Agent console). Your frontend **never branches on Desktop vs. Browser vs. Coding**—`SandboxViewer.fromGrant(grant, options)` picks the lightest transport from `grant.protocol_profile`:

| `grant.protocol_profile` | Sandbox Type | Transport Selected | Server Overhead |
| :--- | :--- | :--- | :--- |
| `product-terminal.v1` | Coding / Shell | PTY WebSocket binary frames decoded to UTF-8 by SDK (no video) | ~KB/s, ~0% CPU |
| `product-browser-live.v1` | Cloud Browser | On-demand WebRTC VP8 `<video>` | Zero transcoding |
| `product-desktop.v1` | Live Cloud Desktop | On-demand WebRTC VP8 `<video>` (+ optional Opus) | Zero transcoding |

### Three-Step Integration Flow

1. **Mint a `ConnectionGrant` on your backend**: Create a session (`POST /api/v1/workspaces/{id}/sessions`) and mint a single-use, short-lived grant (`POST /api/v1/sessions/{sid}/connections`) with `access_mode: "view"` (read-only) or `"control"` + a `ControlLease` (human takeover).
2. **Co-locate Gateway behind your app's HTTPS origin**: Proxy Gateway signaling/WebSocket endpoints under the same HTTPS origin as your web app (matching `productweb`'s edge topology) and register it in Gateway `AllowedOrigins` to avoid CORS preflight.
3. **Connect via `SandboxViewer.fromGrant` in the browser**:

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

In `"control"` mode:
- **`viewer.mode` is `"desktop"` or `"browser"`**: `SandboxViewer` opens an ordered control DataChannel (`product-desktop-control.v1` or `product-browser-control.v1`). Call `viewer.sendControlAction(...)`, `viewer.sendTextInput(...)` (UTF-8 / CJK), or `viewer.requestResync()` (fresh keyframe).
- **`viewer.mode` is `"terminal"`**: Call `viewer.sendTerminalInput(...)` to write shell input.

### Live Control Protocol, Coordinate Mapping & Low-Latency Dispatch (Local Composable)

#### Surface-Aligned Dual-Protocol Pipeline

| Protocol Profile | Target Slots | Video Source | Control Execution Path |
| :--- | :--- | :--- | :--- |
| **`product-desktop.v1`** | `desktop`; `full` with `FULL_ENABLE_X11=1` | `Xvfb :99` via `ffmpeg -f x11grab` → VP8 IVF | Single persistent `/usr/bin/xdotool -` stdin pipe (**zero per-event `docker exec` forks**); terminates via stdin EOF on disconnect, lease expiry, or `ControlFence` change. |
| **`product-browser-live.v1`** | `browser`; `full` with `FULL_ENABLE_CDP=1` | Container-local CDP WS (`/usr/bin/socat STDIO TCP:127.0.0.1:9222`, zero published ports) → `Page.startScreencast` → VP8 IVF | Native CDP `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, `Input.insertText` over the same persistent WS; `stream.resync` triggers `Page.captureScreenshot`. |

#### Unified Control Actions (`ViewerControlAction`)

| Action `kind` | Supported Events & Rules |
| :--- | :--- |
| `pointer` | `move`, `down`, `up`, `click`, `double_click`; `button`: `0` (left), `1` (middle), `2` (right). |
| `wheel` | `delta_x`, `delta_y`, plus optional `(x, y)` positioning before scrolling. |
| `keyboard` | Canonical Web DOM `KeyboardEvent.key` (`Enter -> Return`, `Backspace -> BackSpace`, `ArrowUp/Down/Left/Right`, `Escape`, `Tab`, `Space`, punctuation, `Control+c` / `modifiers: ["Control", "Shift"]` chords) and raw X11 keysyms. |
| `text` | `{ kind: "text", event: "insert_text", text: "你好，世界" }` — strict UTF-8, `1..1024` bytes, rejects NUL and control characters. |

#### Unified Coordinate System & HiDPI Resolution Negotiation

- Signaling responses (`desktopSignalResponseDTO` / `browserSignalResponseDTO`) return negotiated video dimensions (`media.width x height` / `video.width x height`, aspect-ratio aligned), true source dimensions (`source_width`, `source_height`), and default `coordinate_space: "video"`.
- Inbound `(x, y)` coordinates are bounds-checked in video space and **scaled proportionally** to the source resolution (e.g., `1920x1080` source at `1280x720` video maps `(640, 360)` → `(960, 540)` with zero drift).
- Individual actions may pass `"coordinate_space": "source"` to send raw source pixels directly; out-of-bounds coordinates always fail closed.

#### Runnable Browser Reference Demo

See [`examples/streaming-viewer/`](../examples/streaming-viewer/README.md) (`python3 examples/streaming-viewer/serve.py --port 18088`) for a zero-dependency demo wiring `SandboxViewer.fromGrant()`, `object-fit: contain` pointer/wheel/keyboard mapping, UTF-8 `sendTextInput()`, resolution pills, live Control RTT, and `.webm` playback.

---

## 2. Play or Save Task Recordings (`.webm`)

When a Product session runs with `recording_policy: "required"`, the Gateway persists encrypted recording segments (KMS + S3 or local encrypted store). Once finalized, authenticated Web BFF clients can play or download it as standard `video/webm`:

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
| `DELETE /web/recordings/{id}` | Idempotently fence and permanently erase a recording (encrypted segments + metadata + catalog `deleted` state). |
| `GET /web/recordings/{id}/video.webm` | Stream zero-transcode VP8 WebM video (`video/webm`, `ETag`, `304`, concurrency-capped). |
| `GET /web/recordings/{id}/replay` | Retrieve raw base64 audit/event segments (protocol-level replay). |

---

## 3. Public Recording Erasure API (`DELETE /api/v1/recordings/{recording_id}`) & WebM Seek Boundaries

### Idempotent Fenced Erasure (Product API)

- **Endpoint & auth**: `DELETE /api/v1/recordings/{recording_id}` — owner role required (`view`/`control` principals receive `403`; cross-tenant or non-owner receives `404`). Audit recordings (`recording_type = "audit"`) are protected against user deletion (`403`).

```text
1. PG Fence (BeginRecordingErasure) ─► 2. Store Tombstone (0600 + Lock) ─► 3. Sweep Segments ─► 4. PG Commit (state="deleted")
```

1. **PostgreSQL late-write fence**: `BeginRecordingErasure` atomically transitions any non-deleted state (`recording`, `finalizing`, `available`, `failed`, `expired`) to `expired` with `retention_expires_at <= now` and logs a `security_audit` entry.
   - Concurrent `Append`, `Finalize`, `Replay`, and `.webm` exports are rejected immediately; crash recovery runs automatically via `CleanupExpired`.
2. **Content-store tombstone & sweep**: Writes a durable 0-byte mode-`0600` tombstone (`local` / `kms`, `FenceRecording` + per-recording lock) **before** sweeping all encrypted and orphan segments, so late `PutSegment` / `ReadSegment` calls fail closed even across restarts.
3. **Final catalog commit**: Once storage is clean, deletes `recording_segments` rows and commits `state = "deleted"`, `size_bytes = 0`, `digest = NULL`, returning `200 OK` with the authoritative `Recording`. Repeated `DELETE` calls are 100% idempotent; transient storage errors return retryable `503` while keeping the fence active.

### Workspace Erasure Reconciliation (`ON DELETE RESTRICT`)

- Product foreign keys (`workspaces ← recordings ← recording_segments`) intentionally keep `ON DELETE RESTRICT` instead of `ON DELETE CASCADE` because SQL cascades cannot purge external object storage or KMS keys.
- Upstream compliance pipelines should list recordings via `GET /api/v1/workspaces/{workspace_id}/recordings` (or `RecordingService.EraseWorkspaceRecordings`), erase each with `DELETE /api/v1/recordings/{recording_id}`, and verify zero non-deleted rows remain. Product Workspaces remain strictly separate from Local Composable Workspaces.

### `.webm` Random Seek Boundary (`Cues` vs. HTTP `Range`)

| Mode | Seek Index (`Cues` + `Duration`) | HTTP `206 Range` | Best Use Case |
| :--- | :---: | :---: | :--- |
| **Product Streaming Export** (`GET /web/recordings/{id}/video.webm`) | No (unknown-size EBML `Segment`/`Cluster`) | No (`200` / `304` only) | Sequential playback, archive download, `ETag`/`304` caching |
| **Local Composable Recording** (`GET /composable/recordings/{id}/video`) | **Yes** (`SeekHead` + `Info.Duration` + `Cues`) | **Yes** (single-range `206`) | Full scrubbing & continuous slot recording |
| **Event-Aligned Keyframes** (`GET /composable/workspaces/:id/slots/:slot/frame`) | N/A (`webp`/`png`, `ETag`/`304`, zero disk) | N/A | Instant event-timeline preview scrubbing in caller UI |

> **Why random seek is not guaranteed on Product streaming `.webm`**:
> - HTTP `Range` serving and Matroska/WebM `Cues` indexing are independent prerequisites—true random `currentTime` scrubbing requires both a finalized indexed byte stream and range serving.
> - For instant timeline scrubbing alongside Product streaming export, capture live keyframes at event boundaries via `/frame` (`format=webp` + `ETag/304`) and persist them next to your event timeline.

---

## 4. Composable Slot-Level Bypass Continuous Recording & Seekable WebM (`[composable.recording]`)

Separate from Product session recordings, Local Composable (`sandbox serve`) offers opt-in slot-level bypass continuous recording for `desktop_display` (`desktop` and X11-enabled `full` slots):

- **Viewer-independent capture**: Runs continuously with zero active viewers and survives RFB/WebRTC reconnects or `view`/`control` handoffs.
- **Verified Seekable VP8 WebM**: Assembled in pure Go via `internal/recordingwebm.SeekableWriter` with `SeekHead`, `Info.Duration`, trailing `Cues`, and a verified decodable leading RFC 6386 keyframe.
- **Bounded-memory HTTP `206` streaming**: `GET` / `HEAD /composable/recordings/{id}/video` serves single-range `206 Partial Content` with `Range`, `If-Range`, strong `ETag`, `416`, `Cache-Control: private, no-store`, and `X-Content-Type-Options: nosniff` (never gzipped, never buffered wholly in RAM).

### Zero-Dependency SDK Methods

| SDK | Recording Methods |
| :--- | :--- |
| **Go** (`sdk/go`) | `StartSlotRecording`, `GetRecording`, `ListWorkspaceRecordings`, `SampleRecordingClock`, `FinalizeRecording`, `OpenRecordingVideo` (streaming `io.ReadCloser` + Range), `DeleteRecording` |
| **Python** (`sdk/python`) | `start_slot_recording`, `get_recording`, `list_workspace_recordings`, `sample_recording_clock`, `finalize_recording`, `head_recording_video`, `download_recording_video(..., dest=file_obj)` (O(1) RAM), `delete_recording` |
| **TypeScript** (`sdk/typescript`) | `startSlotRecording`, `getRecording`, `listWorkspaceRecordings`, `sampleRecordingClock`, `finalizeRecording`, `fetchRecordingVideo` (streaming `Response` + Range), `deleteRecording` |

See the [Composable Capability Layer Guide](composable-capabilities.md#slot-level-bypass-continuous-recording--seekable-webm-export-composablerecording) for full endpoint contracts and `[composable.recording]` configuration.

---

## 5. Verification

```bash
# Pure-Go VP8 RTP -> WebM muxer tests
go test -race -v -count=1 ./internal/recordingwebm

# Product Web BFF video.webm export, ETag 304, and concurrency backpressure tests
go test -race -v -count=1 ./productweb

# Zero-dependency TypeScript SDK strict typecheck & SandboxViewer tests (Node 22.6+ / 24)
npx -p typescript tsc -p sdk/typescript/tsconfig.json --noEmit
node --test sdk/typescript/tests/sdk.test.mjs
```

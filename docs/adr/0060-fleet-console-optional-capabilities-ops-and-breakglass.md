# ADR 0060: Modular Optional Fleet Console Capabilities (Fenced Emergency Ops, Audit Ledger, On-Demand Frame Preview, Live View/Takeover & Seekable Recording Playback)

- Status: Accepted (Phase 2A: Fenced Emergency Ops + Operation Audit Ledger; Phase 2B: Solo Opt-in On-Demand Frame Preview, Live View/Takeover, and Seekable WebM Playback; Enterprise Multi-Tenant Break-Glass Adapters remain gated on ADR 0054 / Enterprise Phase)
- Date: 2026-12-25
- Extends: [ADR 0059](0059-sandbox-fleet-console-and-layered-core-boundaries.md)

## Context

[ADR 0059](0059-sandbox-fleet-console-and-layered-core-boundaries.md) established
the pure-infrastructure, default-off, read-only sanitized **Sandbox Fleet
Console** (`fleet.enabled = false` by default, compile-time strippable via
`-tags nofleet`). Operators and Solo developers running multiple Agent
sandboxes often need **optional**, progressively enabled capabilities inside
the same console:

1. **Emergency Infrastructure Operations (Zero Tenant Content)**: revoking
   active grants/streams on a misbehaving slot or workspace, detaching stuck
   capability slots, or destroying runaway workspaces with authoritative
   generation fencing and an operation audit trail.
2. **On-Demand Visual Inspection & Human Takeover (Opt-In)**: inspecting a
   single slot's current display frame on demand (without a background
   thumbnail wall), opening a short-lived view-only live session (RFB desktop,
   WebRTC, or interactive PTY terminal), escalating to a fenced `ControlLease`
   for human takeover, and revoking immediately.
3. **On-Demand Recording Control & Seekable WebM Playback (Opt-In)**: listing
   sanitized slot recordings, starting/finalizing bypass desktop recordings,
   and streaming verified Seekable VP8 `.webm` playback with HTTP `206 Partial
   Content` Range seeking inside the console.

Enabling these capabilities naively would break ADR 0059's security invariants
if they reused `fleet:read`, polluted the pure read-only `solosource`
projection adapter, leaked internal endpoints/paths, or weakened production
fail-closed boundaries.

## Decision

### 1. Progressive Opt-In Capability Matrix (All Default `false`)

Every Phase 2 capability is **independently gated** by both a dedicated
`[fleet.capabilities.<name>]` configuration flag (defaulting to `false`) **and**
an explicit administrator scope in `fleet-admins.json`. Holding `fleet:read`
**never** grants write, frame, live, takeover, or playback authority.

| Capability Toggle | Default | Required Admin Scope(s) | Runtime Prerequisite (Solo) | Tenant Content Exposure |
| :--- | :---: | :--- | :--- | :--- |
| Baseline Metadata (`[fleet]`) | `enabled = false` | `fleet:read` | `composable.enabled = true` | None (Tier 2 sanitized metadata only) |
| `[fleet.capabilities.ops]` | `enabled = false` | `fleet:ops` | `composable.enabled = true` | None (infrastructure lifecycle & revocation only) |
| `[fleet.capabilities.frame_preview]` | `enabled = false` | `fleet:frame` (+ `fleet:breakglass` if `require_breakglass_ticket = true`) | `composable.frame_capture.enabled = true` | Single on-demand frame (zero thumbnail wall) |
| `[fleet.capabilities.live]` | `enabled = false` | `fleet:live` (view); `fleet:takeover` additionally required for `control` (+ `fleet:breakglass` if ticket required) | `composable.live.enabled = true` | Active live stream (pauses slot idle TTL while connected) |
| `[fleet.capabilities.playback]` | `enabled = false` | `fleet:playback` (+ `fleet:breakglass` if ticket required) | `composable.recording.enabled = true` | Seekable VP8 `.webm` recording stream (zero raw paths) |

- **Default-Off Zero Footprint**: When `fleet.enabled = false`, zero Fleet
  components initialize. When `fleet.enabled = true` and all
  `[fleet.capabilities.*]` remain `false`, Fleet operates identically to Phase 1
  (pure read-only metadata, zero mutating/media routes enabled, zero `solocontrol`
  adapter instantiated).
- **Compile-Time Stripping (`-tags nofleet`)**: All Phase 2 packages
  (`internal/fleet/solocontrol/...`, `internal/fleet/...`, `server/fleet/...`)
  remain completely excluded under `-tags nofleet`.
- **Production Fail-Closed Unchanged**: `application.mode = "production"`
  continues rejecting any Local Solo `[fleet]` or `[fleet.capabilities.*]`
  configuration (even if `enabled = false`) and `SANDBOX_FLEET_*` overrides.
  Multi-tenant production Break-Glass must integrate with ADR 0054 controllers
  in the Enterprise phase and never bypass them.

---

### 2. Strict Package Separation & Focused Optional Capability Ports

Preserve ADR 0059's unidirectional boundaries and `AGENTS.md`'s focused
optional-interface rule:

1. **`internal/fleet/` (Pure Domain & Optional Ports)**:
   - Remains strictly isolated from `config`, `driver`, `instance`,
     `internal/composable`, `provider`, `product`, `gateway`, and `server`.
   - Defines narrow optional capability interfaces:
     - `OpsController`: generation-fenced `RevokeSlotAccess`,
       `RevokeWorkspaceAccess`, `DetachSlot`, `DestroyWorkspace`.
     - `FramePreviewer`: on-demand `CaptureSlotFrame` (bounded bytes, closed
       formats `png` / `webp`, zero thumbnail wall).
     - `LiveController`: `IssueLiveSession`, `UpdateLiveSessionMode`,
       `RevokeLiveSession`, `ServeLiveWebSocket` (same-origin WS handoff).
     - `RecordingController`: `ListWorkspaceRecordings`, `StartSlotRecording`,
       `FinalizeRecording`, `OpenRecordingVideo` (opaque `recording_ref` only).
     - `AuditLedger`: bounded in-memory ring buffer (default `512` entries, max
       `4096`) with optional mode-`0600` append-only JSONL persistence
       (`fleet.audit_log_file`).
2. **`internal/fleet/solosource/` (Unchanged Pure Read-Only Adapter)**:
   - Continues to observe inventory strictly read-only and MUST NEVER import
     `internal/composable/live`, `internal/composable/recording`,
     `internal/composable/gateway`, `internal/composable/egress`, or
     `internal/breakglass` (enforced by CI import-guard rule #7).
3. **`internal/fleet/solocontrol/` (Thin Optional Solo Capability Adapter)**:
   - Only constructed when `fleet.enabled = true` AND at least one
     `[fleet.capabilities.*]` toggle is enabled in Solo development mode.
   - Resolves opaque `ws_<32-hex>` / `slot_<32-hex>` / `rec_<32-hex>` references
     internally using the process-scoped `fleet.Redactor` without ever exposing
     raw internal workspace IDs, tenant IDs, slot IDs, container IDs, socket
     paths, storage paths, or internal live ports on the wire.
   - Forbidden (by CI import-guard) from importing `config`, `driver`,
     `instance`, `providerapi`, `product`, `productapi`, `productweb`,
     `gateway` (public streaming gateway), `server/api`, or `server/fleet`.
4. **`server/fleet/` (Capability-Aware Transport & `shadcn/ui` Console)**:
   - Receives optional capability ports via `Options` (`Ops`, `Frames`, `Live`,
     `Recordings`, `Audit`). Any `nil` port fails closed (`403` / `501`).
   - Exposes `GET /api/v1/capabilities` (and embeds the effective capability map
     in `GET /auth/session`) reporting the exact intersection of server-enabled
     config × runtime readiness × authenticated admin scopes.

---

### 3. Security Controls for Optional Capabilities

#### A. Phase 2A — Fenced Emergency Operations & Audit Ledger (`fleet:ops`)

- **CSRF, Origin & Strict JSON**: Every mutating endpoint (`POST`/`DELETE`)
  requires valid Fleet session cookie, exact `Origin`, `Sec-Fetch-Site:
  same-origin`, constant-time verified `X-CSRF-Token`, `Content-Type:
  application/json`, bounded body (`<= 4 KiB`), and `DisallowUnknownFields`.
- **Mandatory Generation Fencing**:
  - `POST /api/v1/workspaces/{ref}/actions/revoke-access` requires
    `expected_workspace_generation` and `reason` (`8..256` printable chars).
  - `POST /api/v1/workspaces/{ref}/slots/{slot_ref}/actions/revoke-access`
    requires `expected_workspace_generation`, `expected_slot_generation`, and
    `reason`.
  - `POST /api/v1/workspaces/{ref}/slots/{slot_ref}/actions/detach` requires
    `expected_workspace_generation`, `expected_slot_generation`, and `reason`.
  - `POST /api/v1/workspaces/{ref}/actions/destroy` requires
    `expected_workspace_generation`, `confirm_resource_ref == {ref}`, and
    `reason`.
  - Any generation mismatch returns `409 Conflict` (`FLEET_GENERATION_CONFLICT`)
    and records an audited `conflict` entry.
- **Operation Audit Ledger (`GET /api/v1/operations`)**:
  - Accessible to `fleet:read` or `fleet:ops` administrators; returns newest-first
    sanitized audit entries (`op_id`, `timestamp`, `actor_subject`, `action`,
    `capability`, `resource_ref`, `slot_ref`, `workspace_generation`,
    `slot_generation`, `reason`, `ticket_id`, `outcome`, `error_category`).
  - Never stores raw admin tokens, raw internal IDs, host paths, or tenant
    content. Optional `fleet.audit_log_file` enforces regular-file mode `0600`
    and absolute path validation.

#### B. Phase 2B — Audited On-Demand Frame Preview, Live View/Takeover & Playback

- **Zero Thumbnail Wall**: No background frame polling or list-level screenshot
  endpoint is ever exposed. Every sensitive-content action requires an explicit
  operator `POST` with `X-CSRF-Token`, exact `Origin`, and `reason` (`8..256`
  chars); when `require_breakglass_ticket = true`, also requires `fleet:breakglass`
  scope and a validated `ticket_id` (`^[A-Za-z0-9._:-]{3,64}$`).
- **On-Demand Single-Slot Frame Preview (`fleet:frame`)**:
  - `POST /api/v1/workspaces/{ref}/slots/{slot_ref}/frame-preview` captures a
    single bounded keyframe (`png` or `webp`, max width `<= 1920`, max `2 MiB`)
    via `Manager.CaptureSlotFrameForTenant` and returns the binary image
    directly on the same origin (`Cache-Control: no-store`,
    `X-Content-Type-Options: nosniff`).
  - Dynamic CSP adds `blob:` to `img-src` ONLY when `frame_preview` is
    enabled so the UI can render same-origin `Blob` previews safely without
    `data:` URIs or external origins.
- **On-Demand Live View & Human Takeover (`fleet:live`, `fleet:takeover`)**:
  - `POST /api/v1/workspaces/{ref}/slots/{slot_ref}/live-sessions` verifies
    per-slot `ObservationFeatures` before minting a short-TTL (`10..60s`),
    single-use live session strictly bound to `(fleet_session, actor_subject,
    protocol)`. Raw Local Live `ConnectionTicket` values remain strictly
    server-side; browsers receive only a single-use `fleet-ticket.<token>`
    subprotocol. Supported bridged protocols are `product-terminal.v1` and
    `product-rfb.v1` (WebRTC HTTP POST signaling is omitted until implemented).
    Dynamic `/mode` switching (`POST /api/v1/live-sessions/{id}/mode`) applies
    to `product-rfb.v1` (re-verifying ownership and Break-Glass tickets);
    `product-terminal.v1` selects `view` vs `control` at session open and
    transports PTY stdin over binary WebSocket frames.
  - **Session-Lifecycle Coupling & Dedicated Concurrency Pool**: Logging out,
    session expiry, credential/scope reload, or `Server.Shutdown` immediately
    revokes all bound Live sessions and releases their `ControlLease`. Long-lived
    WebSockets and video downloads use dedicated concurrency pools so they can
    never starve logout, revoke, or emergency operations.
  - **Same-Origin WebSocket Bridge (`GET /api/v1/live-sessions/{id}/ws`)**:
    Fleet never exposes raw internal `composable.live` host/port details.
    After verifying the Fleet session cookie, `fleet:live` scope, exact Fleet
    `Origin`, `Sec-Fetch-Site: same-origin`, session ownership, and single-use
    `fleet-ticket.<token>`, Fleet injects `Authorization: Ticket <raw>` and
    delegates directly to `live.Server`, preserving strict `connect-src 'self'`
    CSP.
  - `DELETE /api/v1/live-sessions/{id}` verifies session ownership and
    immediately revokes the connection and releases any held control lease.
- **On-Demand Seekable WebM Recording & Audited Playback (`fleet:playback`)**:
  - `GET /api/v1/workspaces/{ref}/slots/{slot_ref}/recordings` lists sanitized
    recording summaries matching exact `slot_id` (zero host paths).
  - `POST /api/v1/workspaces/{ref}/slots/{slot_ref}/recordings/start` and
    `POST /api/v1/recordings/{rec_ref}/finalize` (returning `202 Accepted` with
    `accepted_async: true` while finalizing) require `fleet:ops` +
    `fleet:playback` + `reason`.
  - **Explicit Audited Playback Grants**: Before streaming video, callers must
    call `POST /api/v1/recordings/{rec_ref}/playback-grants` with CSRF, exact
    `Origin`, `reason`, and (when required) Break-Glass `ticket_id` +
    `fleet:breakglass`. This mints a short-TTL server-side session-bound grant
    (revoked on logout/expiry/reload; zero ticket in URLs).
  - `GET /api/v1/recordings/{rec_ref}/video` requires an active session-bound
    playback grant, audits first `GET` delivery regardless of `Range` headers,
    and streams through a context-cancelable `ReadSeeker` so `DeleteRecording`
    aborts active HTTP `206 Partial Content` downloads immediately.

---

### 4. Unified `shadcn/ui` Modular Console UX

All Phase 2 UI additions strictly follow the repository-wide **shadcn/ui Zinc
Neutral** design system (`AGENTS.md`, `docs/development.md`):

- **Capability-Driven Progressive Disclosure**: Controls for Emergency Ops,
  Frame Preview, Live View / Takeover, Recording Playback, and the Operations
  Audit tab appear **only** when both enabled on the server and granted to the
  signed-in administrator. When disabled, the UI remains a clean read-only
  console.
- **Zero CDN, Zero `innerHTML`, Zero Browser Storage**: Embedded self-contained
  assets only; terminal live view uses a clean zero-CDN ANSI/plaintext
  interactive WebSocket terminal panel, RFB/WebRTC/Frame/Video use native browser
  primitives (`<canvas>` / `<img>` / `<video controls>`), and all dialogs use
  keyboard-accessible (`Esc`) `shadcn/ui` Sheets & Modals.

## Consequences

- Pure Sandbox Core (`fleet.enabled = false` or `-tags nofleet`) and pure
  read-only Fleet deployments (`fleet.enabled = true` with all
  `[fleet.capabilities.*]` off) experience zero new surface area or runtime
  overhead.
- Solo developers and operators gain fine-grained, independently toggleable
  capabilities—from fenced emergency actions with audit trails up to on-demand
  frame inspection, live view/takeover, and seekable WebM playback—without
  compromising domain isolation, strict CSP, or production fail-closed safety.

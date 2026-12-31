# Composable Capability Layer (`coding` + `browser` / `desktop` / `vscode` / `jupyter` / Custom)

[简体中文](composable-capabilities.zh-CN.md)

The Local Composable capability layer manages capabilities through a declarative **Capability Registry** (with atomic `SIGHUP` / `ReloadRegistry` hot reload for plugins and custom definitions).

Every workspace starts from a lightweight `coding` base and attaches `browser`, `desktop`, `vscode`, `jupyter`, or custom `exec` / `web-http` slots on demand around one persistent **Local Workspace Session**. Browser-facing IDEs and custom web tools are isolated behind an origin-separated **Linux UDS Web Gateway**.

> **Scope & Contract Boundary**
> Declarative `/composable/*` orchestration and the UDS Web Gateway belong exclusively to the Local `sandbox serve` surface. They do **not** modify the locked Provider Contract (`contract/`), Product Contract (`product-contract/`), or production Kubernetes overlays (`deploy/kubernetes/production/`). Enabling Local Composable / Web IDE — or starting in production mode while a persisted local composable state file is present or cannot be verified absent — remains fail-closed when `application.mode = "production"`.

---

## Zero Resident Resource Guarantees

| Capability State | Image Preparation | Idle Containers | Capability Processes | Background WarmPool Goroutines |
| :--- | :--- | :---: | :---: | :---: |
| **Disabled** (default for `vscode`, `jupyter`, `browser`, `desktop`, `full`) | Forbidden (including `doctor`, health checks, and startup) | `0` | `0` | `0` |
| **Enabled + On-demand** (`warm_min_ready = 0`, `warm_max_idle = 0`) | Only on first explicit create/attach | `0` | `0` until attached | `0` |
| **Enabled + Warm** (`workspace_mount_mode = "none"`, non-UDS only) | Bounded standby pool | Bounded | Bounded | Active only for warm-eligible capabilities |
| **Detached** | None | `0` | `0` (container & UDS dir removed) | `0` |

Adding a new command-based capability (`adapter = "exec"`) or custom UDS web capability (`adapter = "web-http"`) requires only a declarative `[capabilities.<id>]` block in `config.toml` (or an imported internal `blocks/` manifest) with no orchestration code changes.

---

## Storage Ownership Model (Local Workspace Session)

Multi-slot workspace sharing uses a durable **Workspace Session** persisted alongside Local workspace bindings:

| Workspace Storage Backend | Phase 1 Multi-Slot Composable Support | Semantics |
| :--- | :--- | :--- |
| `docker_volume` | Supported | Multiple slots inside one `WorkspaceSession` share one server-derived named volume (`sbx-ws-<hash>`). |
| `posix` | Supported | Multiple slots inside one `WorkspaceSession` share one controlled directory under `<posix.root>/v1/...`. |
| `s3` | Single-instance only | Multi-slot Composable sessions are rejected before container creation; existing `/instances` S3 commit/CAS behavior is unchanged. |
| `none` (`workspace_mount_mode = "none"`) | Supported | Independent slot without workspace storage lifecycle. |

Core invariants:

- A physical workspace has at most one active owner at a time: an `/instances` binding **or** a `WorkspaceSession` (strictly mutually exclusive).
- Read-only (`workspace_mount_mode = "ro"`) and read-write (`"rw"`) mounts are verified end-to-end against Docker's observed mount evidence before a slot transitions to `ready`.
- Session ownership cannot be released while any member slot is `reserved`, `active`, `removing`, or `outcome_unknown`.
- All slots sharing a workspace must run with a unified non-root numeric `uid:gid` (default `1000:1000`).

---

## Security & Platform Boundaries

1. **Closed Local Control-Plane Auth (`[server.api_auth]`)**:
   - Enabling `[composable]` requires `server.api_auth.mode = "bearer_file"` pointing to a private mode-`0600` JSON file containing SHA-256 token digests, subjects, tenants, and scopes (`instances:admin` for host-level `/instances` operators only, plus tenant-scoped `composable:read`, `composable:rw`, `composable:grant`, and view-only `composable:grant:view`).
   - Authentication applies uniformly to both `/instances/*` and `/composable/*`, closing unauthenticated bypass paths, and `/instances` rejects the reserved `sbx-ws-*` physical volume prefix.
2. **Resource Classification Isolation**:
   - Managed Docker containers carry `io.github.shell-echo.sandbox.resource-kind = instance | warm-idle | composable-slot`.
   - `/instances` listing, inspection, execution, and startup recovery strictly ignore `warm-idle` and `composable-slot` containers.
3. **Web IDE / `web-http` Transport Boundary (`linux_uds` vs `docker_exec_mux`)**:
   - `vscode` and `jupyter` run with `NetworkMode=none`, read-only rootfs, `--cap-drop ALL`, `no-new-privileges:true`, Docker's default seccomp profile, and a per-slot-generation Unix domain socket at `/run/sandbox-cap/cap.sock`.
   - The default `linux_uds` transport requires **native Linux with a local `unix://` Docker Engine** (macOS/Windows Docker Desktop, remote daemons, and unverified rootless/userns-remap engines fail closed when `linux_uds` is selected). Host dialing uses `openat(O_DIRECTORY|O_NOFOLLOW)` + `openat(O_PATH|O_NOFOLLOW)` + `fstat(S_IFSOCK, uid)` + `SO_PEERCRED` + container PID-namespace verification to defeat symlink swaps and TOCTOU races.
   - For **macOS Docker Desktop**, remote Docker daemons, gVisor, or Kata (cross-kernel environments), configure `[composable.gateway] transport = "docker_exec_mux"` with a static Linux `sandbox-slot-shim` binary (`slot_shim_binary`, ADR 0066; see [`docs/capability-plugin-standard.md`](capability-plugin-standard.md#92-web-transport-comparison)) to tunnel Web IDE HTTP/WebSocket traffic over Docker `ExecAttach` without publishing container TCP ports.
4. **Origin-Isolated Web Gateway & Real-Time WebSocket / HTTP Stream Revocation**:
   - Browser traffic is served on a dedicated listener (`[composable.gateway]`, default `127.0.0.1:8085`) using per-slot loopback origins (`http://<slot-alias>.localhost:8085`), isolating both Origin and host-only `HttpOnly` cookies from the management API and sibling slots.
   - Control plane `POST /composable/workspaces/:id/slots/:slot/grants` mints a short-lived one-time Grant (only its SHA-256 hash is stored); the browser redeems it once at `POST /_sandbox/redeem` (which rejects `Origin: null` and `Sec-Fetch-Site: cross-site`). Grant ID revocation mappings are retained for the full lifetime of any minted browser session.
   - WebSocket upgrades enforce strict RFC 6455 request/response validation (`GET`, 16-byte `Sec-WebSocket-Key`, `Connection: upgrade`, `Sec-WebSocket-Accept`, bounded handshake headers, and `Set-Cookie`/`Location` sanitization) plus exact `Origin` matching (CSWSH defense); state-mutating HTTP requests enforce CSRF checks; each `(slot_id, generation)` uses an isolated upstream `http.Transport` that re-resolves live container PIDs on every dial.
   - Calling `DELETE /composable/grants/:id`, `DELETE /composable/workspaces/:id/slots/:slot`, or `DELETE /composable/workspaces/:id` **immediately terminates all established WebSocket connections and aborts active streaming HTTP responses**, closing upstream pools with bounded shutdown draining.

---

## Quick Configuration Example (Linux Local Docker)

1. Build the optional images you need (neither is pulled or built unless enabled):

```bash
docker build -t sandbox/vscode:local profiles/vscode/image
docker build -t sandbox/jupyter:local profiles/jupyter/image
```

2. Create a private mode-`0600` Local API credentials file (`/run/sandbox/local-auth.json`):

```json
{
  "version": 1,
  "principals": [
    {
      "subject": "dev-alice",
      "tenant_id": "tenant-local",
      "token_sha256": "<lowercase-sha256-hex-of-bearer-token>",
      "scopes": ["instances:admin", "composable:read", "composable:rw", "composable:grant"]
    }
  ]
}
```

3. Enable only the capabilities you want in `config.toml` (a complete template and `curl` end-to-end walkthrough are also available under [`examples/composable/`](../examples/composable/)):

```toml
[server.api]
host = "127.0.0.1"
port = 8080

[server.api_auth]
mode = "bearer_file"
credentials_file = "/run/sandbox/local-auth.json"

[composable]
enabled = true
default_workload_user = "1000:1000"
slot_idle_ttl_seconds = 600   # optional: auto-reclaim idle plug-in slots (keeps coding/full hot)

[composable.uds]
socket_root = "/run/sandbox-uds"

[composable.gateway]
enabled = true
host = "127.0.0.1"
port = 8085
base_domain = "localhost"

[capabilities.vscode]
enabled = true
warm_min_ready = 0
warm_max_idle = 0

[capabilities.jupyter]
enabled = false
```

---

## Local API & MCP Surface

| Method | Route | Required Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/composable/capabilities` | `composable:read` | Discover enabled capabilities |
| `GET` | `/composable/network-policies` | `composable:read` | List operator-predefined outbound network policies (sanitized summary: transport, mode, rules, digest, effective limits; never leaks upstream proxy/secrets) |
| `POST` | `/composable/workspaces` | `composable:rw` | Create a Workspace with initial slots |
| `GET` | `/composable/workspaces` | `composable:read` | List caller-tenant Workspaces |
| `GET` | `/composable/workspaces/:id` | `composable:read` | Inspect Workspace & slots |
| `GET` | `/composable/workspaces/:id/egress/events` | `composable:read` | Inspect recent sanitized egress allow/deny/quota/revoke events for a Workspace (`?limit=1..64`, bounded ring buffer prioritizing denials) |
| `POST` | `/composable/workspaces/:id/slots` | `composable:rw` | On-demand attach a capability slot |
| `POST` | `/composable/workspaces/:id/capabilities/:capability/ensure` | `composable:rw` | Idempotent plug-and-play ensure (reuses direct or composite slot, or hot-attaches on demand) |
| `POST` | `/composable/workspaces/:id/exec` | `composable:rw` | Execute bounded command in Workspace (auto-attaching required capability slot if absent) |
| `POST` / `GET` | `/composable/workspaces/:id/exec/jobs` | `composable:rw` / `composable:read` | Start or look up async cancellable exec jobs in Workspace (pins slot until terminal state; supports `client_call_id`) |
| `GET` / `POST` | `/composable/workspaces/:id/exec/jobs/:job_id` (`/stream`, `/cancel`) | `composable:read` / `composable:rw` | Poll, SSE-stream, or actively cancel an async Workspace exec job (reaps tagged process tree per ADR 0058) |
| `GET` / `PUT` / `DELETE` | `/composable/workspaces/:id/files` | `composable:read` / `composable:rw` | Native binary single-file read, atomic `O_NOFOLLOW` write/append, or regular-file delete under `/mnt/user-data` or `/mnt/projected` (or configured `projected_mount_path`, up to `64 MiB`) |
| `PUT` / `GET` | `/composable/workspaces/:id/files/archive` | `composable:rw` / `composable:read` | Native host-sanitized tar/gzip upload (with atomic `replace=` & `read_only=true`) or sanitized tar export under `/mnt/user-data` or `/mnt/projected` (or configured `projected_mount_path`) |
| `POST` | `/composable/workspaces/:id/code/contexts` | `composable:rw` | Start persistent sub-5ms stateful Python kernel inside Workspace (auto-attaching slot if absent) |
| `GET` | `/composable/workspaces/:id/code/contexts` | `composable:read` | List active stateful Python contexts for a Workspace |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/execute` | `composable:rw` | Run Python code cell in persistent kernel (preserving variables/imports & rich display data) |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/reset` | `composable:rw` | Restart Workspace Python kernel and clear in-memory state |
| `DELETE` | `/composable/workspaces/:id/code/contexts/:context_id` | `composable:rw` | Terminate and delete a Workspace Python context |
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | Revoke access & destroy a single slot |
| `GET` | `/composable/workspaces/:id/slots/:slot/frame` | `composable:read` | Capture a single bounded PNG/WebP keyframe directly from a graphical slot's live display/CDP surface (zero disk persistence, supports `ETag` / `If-None-Match` → `304`) |
| `POST` | `/composable/workspaces/:id/slots/:slot/recordings` | `composable:rw` | Start an independent slot-level bypass continuous recording (`202 Accepted` + `Location`, `Idempotency-Key`, generation & quota checks) |
| `GET` | `/composable/recordings/:recording_id` | `composable:read` | Inspect recording state, media clock anchor, progress, and finalized Seekable WebM metadata (cross-tenant → `404`) |
| `GET` | `/composable/workspaces/:id/recordings` | `composable:read` | Cursor-paginated tenant-scoped list of workspace recordings (`?limit=&cursor=`) |
| `GET` | `/composable/recordings/:recording_id/clock` | `composable:read` | Sample the recording's same-source monotonic media clock (`clock_id`, `media_time_ms`, `state`, `sampled_at`) |
| `POST` | `/composable/recordings/:recording_id/finalize` | `composable:rw` | Idempotently stop capture and assemble a verified Seekable VP8 WebM (`SeekHead` + `Info.Duration` + `Cues`); works even after slot teardown |
| `GET` / `HEAD` | `/composable/recordings/:recording_id/video` | `composable:read` | Zero-copy streaming video & HTTP `206 Partial Content` single-range endpoint (`Range`, `If-Range`, `ETag`, `416`, `private, no-store`, never gzipped) |
| `DELETE` | `/composable/recordings/:recording_id` | `composable:rw` | Immediately revoke read access, fence/abort active capture, and purge segments & video idempotently |
| `POST` | `/composable/workspaces/:id/slots/:slot/grants` | `composable:grant` or `composable:grant:view` | Issue one-time browser Grant for a Web slot (supports opt-in `auto_attach: true` when caller also holds `composable:rw`; `composable:grant:view` restricted to `view`) |
| `DELETE` | `/composable/grants/:id` | `composable:grant` or `composable:grant:view` | Immediately revoke Grant & close active WebSockets / HTTP streams (`composable:grant:view` restricted to `view` grants) |
| `POST` | `/composable/workspaces/:id/snapshots` | `composable:rw` | Create an immutable SHA-256-verified checkpoint snapshot (POSIX workspace backend) |
| `GET` | `/composable/workspaces/:id/snapshots` | `composable:read` | List snapshots belonging to a specific Workspace |
| `GET` | `/composable/snapshots` | `composable:read` | List all snapshots owned by the caller tenant |
| `POST` | `/composable/workspaces/:id/snapshots/:snapshot_id/restore` | `composable:rw` | Re-verify SHA-256 and restore a same-tenant snapshot in-place (rollback or cross-workspace clone) |
| `DELETE` | `/composable/snapshots/:snapshot_id` | `composable:rw` | Permanently delete a tenant-owned snapshot |
| `DELETE` | `/composable/workspaces/:id` | `composable:rw` | Destroy Workspace & release storage Session |

Workspace creation and inspection return a monotonic `generation` field and matching `ETag: "<generation>"` header. Optimistic generation preconditions reject stale generations with `409 Conflict` and malformed or conflicting values with `400 Bad Request`:

| Write Operation | `If-Match: "<n>"` | `?expected_generation=<n>` | JSON Body `expected_generation` |
| :--- | :---: | :---: | :---: |
| `POST /composable/workspaces/:id/slots` | Supported | Supported | Supported |
| `POST /composable/workspaces/:id/capabilities/:capability/ensure` | Supported | Supported | Supported |
| `POST /composable/workspaces/:id/exec` | Supported | Supported | Supported |
| `POST /composable/workspaces/:id/code/contexts` | Supported | Supported | Supported |
| `POST /composable/workspaces/:id/snapshots` | Supported | Supported | Supported |
| `POST /composable/workspaces/:id/snapshots/:snapshot_id/restore` | Supported | Supported | Supported |
| `DELETE /composable/workspaces/:id/slots/:slot` | Supported | Supported | Not read (ignored) |
| `DELETE /composable/workspaces/:id` | Supported | Supported | Not read (ignored) |
| `GET /composable/workspaces/:id/slots/:slot/frame` | Supported | Supported (`expected_generation`, optional `expected_slot_generation`) | N/A |

> **Important**: `DELETE` handlers do **not** read a JSON request body. Always pass `If-Match` and/or `?expected_generation=<n>` on `DELETE` requests so generation preconditions are enforced.

The stdio MCP server (`cmd/mcp-server`) automatically discovers enabled capabilities via `GET /composable/capabilities` and exposes 21 parameterized composable tools (`sandbox_capabilities_list`, `sandbox_network_policies_list`, `sandbox_workspace_egress_events`, `sandbox_workspace_create`, `sandbox_workspace_inspect`, `sandbox_slot_attach`, `sandbox_capability_ensure`, `sandbox_workspace_exec`, `sandbox_workspace_code_context_create`, `sandbox_workspace_code_run`, `sandbox_workspace_code_context_reset`, `sandbox_workspace_code_context_delete`, `sandbox_slot_detach`, `sandbox_snapshot_create`, `sandbox_snapshot_list`, `sandbox_snapshot_restore`, `sandbox_snapshot_delete`, `sandbox_workspace_changes`, `sandbox_workspace_file_read`, `sandbox_workspace_file_grep`, `sandbox_workspace_file_write`) alongside the 16 core instance exec/lookup/streaming/stateful-code-interpreter tools (37 MCP tools total). If discovery fails or Composable is disabled, the composable tools are hidden and rejected at call time (fail closed), and backend errors are mapped through a strict allowlist. MCP never exposes long-lived credentials or browser grant issuance.

---

## Unified Access Permissions (`view` vs `control`) for VS Code, Jupyter & Custom Extensions

Every composable capability—both built-in (`vscode`, `jupyter`, `coding`, etc.) and any future custom extension (`adapter = "web-http"` or `"exec"`)—automatically inherits a unified two-tier access model matching the Product/Viewer surface (`view` = read-only observation, `control` = full interactive control):

| Layer | `view` (Read-Only) Enforcement | `control` (Interactive) |
| :--- | :--- | :--- |
| **Control-Plane Scope** | Principals with `composable:grant:view` can only issue and revoke `view` grants (`control` returns `403`). | Requires `composable:grant`. |
| **Origin & Cookie Isolation** | `view` grants derive a distinct per-`(slot_id, generation, view)` browser Origin (`SlotAliasForMode`), isolating cookies and storage from `control` sessions on the same slot. | Uses the slot's `(slot_id, generation)` Origin. |
| **Slot Attachment & Container** | `POST .../slots` with `{"capability":"vscode","access_mode":"view"}` forces `/mnt/user-data` to mount **`ro`** (verified on startup & recovery) and injects `SANDBOX_ACCESS_MODE=view`. | Mounts according to capability policy (`rw`) with `SANDBOX_ACCESS_MODE=control`. |
| **VS Code (`web-vscode`)** | Fail-closed: `view` grants require a `view` (`ro`) slot and block WebSockets at the Gateway. `entrypoint.sh` verifies `/mnt/user-data` is mounted `ro` via `/proc/self/mountinfo` and launches a dedicated GET/HEAD-only VS Code Dark Modern Read-Only Viewer (`readonly_viewer.mjs`) instead of `code-server` (zero terminal, zero task/extension host, zero shell surface). | Launches full `code-server` with interactive editing & terminal in `/mnt/user-data`. |
| **JupyterLab (`web-jupyter`)** | Gateway enforces protocol-level read-only (`GET/HEAD/OPTIONS` only, blocks `PUT/POST/DELETE`, `/api/kernels`, `/api/sessions`, `/api/terminals`, WebSockets) + injects a best-effort zero-script `READ-ONLY VIEW` badge; `view` slots additionally verify `ro` mount via `/proc/self/mountinfo` and disable terminals. | Full interactive notebook execution & terminals. |
| **Future Web Extensions (`web-http`)** | Fail-closed defaults: `default_access_mode = "view"`, `require_readonly_mount = true`, blocks mutating HTTP methods & WebSockets, strips forged client headers, injects trusted `X-Sandbox-Access-Mode: view`, and renders a best-effort zero-script `READ-ONLY VIEW` badge on inline `200 OK` HTML responses. | Passes `X-Sandbox-Access-Mode: control` with full HTTP/WS access. |

### Declaring a New Web Extension with Automatic Permissions

Add any custom browser-facing tool via TOML—no Go Gateway code changes required:

```toml
[capabilities.tensorboard]
enabled = true
adapter = "web-http"
image = "my-registry/tensorboard-uds:1.0"
command = ["/usr/local/bin/tensorboard-uds-entrypoint"]
workspace_mount_mode = "rw"
supported_access_modes = ["view", "control"]
default_access_mode = "view"

[capabilities.tensorboard.view_policy]
allow_methods = ["GET", "HEAD", "OPTIONS"]
allow_websocket = false
deny_path_prefixes = ["/admin", "/api/delete"]
require_readonly_mount = true
inject_readonly_banner = true
```

> **Fail-Closed Compiler & Upgrade Notes**:
> - For `adapter = "web-vscode"`, `view_policy.allow_websocket = false` and `view_policy.require_readonly_mount = true` are non-relaxable compiler invariants (TOML overrides attempting to weaken either fail closed at startup).
> - For any mounted Web capability (`workspace_mount_mode != "none"`), enabling `allow_websocket = true` inside `view_policy` automatically forces `require_readonly_mount = true` so multiplexed WebSocket protocols cannot bypass HTTP write checks against `/mnt/user-data`.
> - The injected `READ-ONLY VIEW` HTML badge is a best-effort UI cue (applied only to uncompressed `200 OK` inline `text/html` GET responses); actual security enforcement lives in Gateway HTTP/WebSocket filtering, per-mode Origin isolation, and kernel `ro` workspace mounts.
> - Because `supported_access_modes`, `default_access_mode`, and `view_policy` are included in each capability's `SpecDigest`, upgrading from a pre-access-mode binary causes startup recovery to tear down previously persisted running slots whose digest no longer matches and remove their slot records (or mark `outcome_unknown` if container teardown fails)—re-attach those slots after upgrading.

---

## Keyframe Observation (`GET /composable/workspaces/:id/slots/:slot/frame` & `observation_features`)

`GET /composable/capabilities` returns an `observation_features` object per enabled capability that honestly reflects the intersection of **profile/adapter support × active runtime driver × image configuration × server policy**:

```json
{
  "frame_capture": true,
  "frame_formats": ["png", "webp"],
  "frame_surfaces": ["desktop_display"],
  "terminal_stream": false,
  "webrtc": false,
  "human_control": false,
  "recording": false
}
```

- Fake/in-memory drivers, non-graphical capabilities (`coding`, `coding-dev`, `coding-data`, `vscode`, `jupyter`), and `full` slots with both `FULL_ENABLE_X11` and `FULL_ENABLE_CDP` disabled all report `frame_capture: false`.
- For the optional `full` composite capability, `observation_features.frame_capture` and `frame_surfaces` map strictly to the enabled services (`FULL_ENABLE_X11=1` enables `desktop_display`; `FULL_ENABLE_CDP=1` enables `browser_page`; enabling both exposes `["desktop_display", "browser_page"]`). Calling `/frame` against a disabled surface fails closed with `422 slot_not_observable`.
- Graphical slots with declared surfaces (`desktop`, `browser`, and X11/CDP-enabled `full`) run a bounded startup readiness probe before transitioning to `Ready`, preventing premature `503 frame_surface_unavailable` responses during container boot.
- Every slot in `GET /composable/workspaces/:id` also exposes its monotonic `slot_generation` so callers can guard reads against slot replacement (`?expected_slot_generation=<n>`).

### Endpoint Contract

- **Route**: `GET /composable/workspaces/:id/slots/:slot/frame` (scope `composable:read`)
- **Query parameters** (unknown or malformed parameters fail closed with `400`):
  - `expected_generation` (optional positive integer; also accepts `If-Match`; mismatch returns `409 Conflict`)
  - `expected_slot_generation` (optional positive integer; mismatch or mid-capture detach/replacement returns `409 Conflict`)
  - `max_width` (`64..1920`, default `1280`)
  - `format` (`png` or `webp`; defaults to `png`, or `webp` when `Accept: image/webp` without `image/png`)
  - `surface` (`auto`, `desktop_display`, or `browser_page`)
  - `target_id` (optional browser CDP page target ID for deterministic multi-tab selection)
- **Response**:
  - `200 OK` raw `image/png` or `image/webp` bytes (capped at `2 MiB` hard ceiling, zero files persisted in container or host), `Cache-Control: no-store, private`, `X-Content-Type-Options: nosniff`, `ETag`, `X-Sandbox-Generation`, `X-Sandbox-Slot-Generation`, `X-Sandbox-Frame-Seq`, `X-Sandbox-Captured-At` (RFC3339), `X-Sandbox-Frame-Surface`, `X-Sandbox-Frame-Width`, `X-Sandbox-Frame-Height`, and `X-Sandbox-Target-ID` (browser).
  - `304 Not Modified` with zero body bytes when `If-None-Match` matches the captured frame's SHA-256 `ETag`.
  - Non-graphical slots fail closed with `422 Unprocessable Entity` (`slot_not_observable`); per-slot/tenant/global rate and concurrency limits reject **before** launching Docker capture with `429 Too Many Requests` + `Retry-After`.
- **Same-Display-Surface & Zero Port Exposure**:
  - `desktop` / X11-enabled `full`: streams a single frame directly over Docker exec binary pipe (`ffmpeg -f x11grab -i :99 -frames:v 1 ... pipe:1`) from the slot's active `DISPLAY=:99` (never spawning a second container or writing temp files).
  - `browser` / Chromium in `full`: tunnels over container-local `/usr/bin/socat STDIO TCP:127.0.0.1:9222` to invoke CDP `Page.captureScreenshot` directly on the running Chromium instance (works on both native Linux Docker and macOS Docker Desktop without exposing any container or host port).

### Optional `[composable.frame_capture]` Configuration

```toml
[composable.frame_capture]
enabled = true
max_fps_per_slot = 2          # 1..5
max_concurrent_per_tenant = 4 # 1..16
max_concurrent_global = 8     # 1..32
default_max_width = 1280      # 64..1920
max_frame_bytes = 2097152     # 64 KiB..2 MiB
timeout_seconds = 10          # 1..15
```

---

## Slot-Level Bypass Continuous Recording & Seekable WebM Export (`[composable.recording]`)

To capture continuous visual execution from graphical slots **even when no viewer is attached** (and across RFB `view`/`control` handoffs, refreshes, or disconnects), opt in to `[composable.recording]` (disabled by default for `0/0` zero-resident overhead; rejected fail-closed in `application.mode = "production"`).

### Architectural Boundary & Honesty Guarantees

- **Short-TTL Staging Buffer (Infrastructure-Neutral)**: Sandbox owns on-demand capture, crash-safe keyframe-aligned segmented persistence, pure-Go Seekable VP8 WebM assembly (`SeekHead` + `Info.Duration` + trailing `Cues`), HTTP `206 Partial Content` streaming, and fenced erasure. Long-term archival, business timelines, and end-user playback ACLs remain with the calling platform — callers should fetch finalized video via `/video` and call `DELETE /composable/recordings/:recording_id` immediately after ingest (default `1h` TTL acts as a safety floor).
- **Independent Capture Lifecycle**: Recordings bind strictly to `(tenant_id, workspace_id, workspace_generation, capability, slot_id, slot_generation, recording_id)` and never depend on `connection_id` or active RFB/WebRTC sessions. A bounded non-blocking frame queue drops non-keyframes first under disk backpressure so real-time RFB control is never stalled.
- **Honest Capability Discovery**: `observation_features.recording: true` and `recording_profiles` (`id: "webm-vp8"`, `surfaces: ["desktop_display"]`, `seekable: true`, `range_requests: true`) are advertised **only** when `[composable.recording] enabled = true`, a real `RecordingSource` and `RecordingStore` are wired, and the capability exposes `desktop_display` (`desktop` and X11-enabled `full` slots). Pure `browser` (`browser_page`), `coding`, `vscode`, and `jupyter` slots honestly report `recording: false`.
- **Crash Recovery & Fenced Erasure**: State machine transitions deterministically (`starting -> recording -> finalizing -> ready`; any non-deleted state `-> deleting -> deleted`; unrecoverable failure `-> failed`). Segments flush atomically on keyframe boundaries; on process crash, slot teardown, or duration/byte ceiling hit, committed segments assemble into a verified Seekable WebM (`playable: true, complete: false, stop_reason: "<reason>"`) — recordings with zero valid keyframes or failed `SeekHead`/`Cues` verification are never published as `ready`. Every `DELETE` writes a durable `.deleted` tombstone and bumps the fencing token before purging so concurrent `finalize` workers can never resurrect deleted files.

### Optional `[composable.recording]` Configuration

```toml
[composable.recording]
enabled = false                   # opt-in; 0/0 zero-resident when false
# storage_dir = "/var/lib/sandbox/recordings"
default_width = 1280              # conservative default; max_width up to 1920
default_height = 720              # conservative default; max_height up to 1080
max_width = 1920
max_height = 1080
default_fps = 15                  # conservative default; max_fps up to 30
max_fps = 30
default_bitrate_kbps = 1200       # ~1.2 Mbps default; max_bitrate_kbps up to 4000
max_bitrate_kbps = 2500
keyframe_interval_seconds = 2     # 1..10
encoder_threads = 1               # 1..4 (preserves container CPU/RFB latency)
max_duration_seconds = 1800       # 30 min
max_bytes = 536870912             # 512 MiB
max_concurrent_per_slot = 1
max_concurrent_per_tenant = 2
max_concurrent_global = 4
retention_seconds = 3600          # 1h default staging TTL (up to 86400 = 24h)
max_tenant_disk_bytes = 1073741824  # 1 GiB
max_global_disk_bytes = 4294967296  # 4 GiB
```

---

## Same-Slot Live Connections & Exclusive `ControlLease` (`SandboxViewer` Compatible)

To enable real-time human observation and governed takeover on Local Composable workspaces without exposing raw container VNC/CDP/host ports, enable the dedicated loopback **Local Live Connection Authority** (`[composable.live]`). It is completely decoupled from the UDS Web IDE Gateway (`[composable.gateway]`), rejected fail-closed in `application.mode = "production"`, and issues connection grants that plug **directly** into unmodified `@shell-echo/sandbox-sdk` `SandboxViewer.fromGrant(conn)`.

### Endpoints & Scope Isolation

| Route | Scope | Purpose |
| --- | --- | --- |
| `POST /composable/workspaces/:id/slots/:slot/connections` | `composable:grant` or `composable:grant:view` (`control` strictly requires `composable:grant`) | Mint a short-lived, single-use connection ticket (`Cache-Control: no-store, private`) bound to exact `(tenant, workspace, workspace_generation, slot, slot_generation)`. Supports `expected_generation` / `expected_slot_generation` (`409 Conflict` on mismatch). |
| `DELETE /composable/connections/:connection_id` | `composable:grant` or `composable:grant:view` (`composable:grant:view` cannot revoke `control` connections -> `403`) | Immediately sever the active PTY WebSocket (close code `1008`) or WebRTC `PeerConnection` and invalidate any unconsumed ticket. |
| `POST /composable/workspaces/:id/slots/:slot/control-leases` | `composable:grant` | Acquire (or forcefully take over with `"force": true`) an exclusive short-TTL `ControlLease` (default `30s`, bounded `5..120s`) with a strictly monotonic `control_fence`. |
| `POST /composable/control-leases/:lease_id/renew` | `composable:grant` | Extend an active `ControlLease` held by the calling principal. |
| `DELETE /composable/control-leases/:lease_id` | `composable:grant` | Release the `ControlLease` and immediately disconnect all active control streams bound to it. |

### Transport Protocols & Honest Capability Matrix

- **`product-terminal.v1`** (`ws://<live.host>:<live.port>/live/terminal`):
  - Single-use ticket passed via `Sec-WebSocket-Protocol: product-terminal.v1, product-ticket.<ticket>` (never in URL query strings or cookies).
  - Attaches a real interactive Linux PTY directly inside the running slot container (same container, `/workspace`, and non-root UID:GID) shared across viewers with a bounded 64 KiB replay ring buffer.
  - `view` connections reject any client input with WS `1008`; `control` connections verify `ControlLease` + `control_fence` synchronously before every write/resize; closing the last subscriber or revoking the slot immediately terminates the PTY process (0/0 zero-resident guarantee).
- **`product-desktop.v1`** (`http://<live.host>:<live.port>/live/desktop`, opt-in via `composable.live.webrtc_enabled = true`):
  - Streams live VP8 video (`pion/webrtc/v4`) directly from the running `desktop` / X11-enabled `full` slot's `DISPLAY=:99` over Docker `ExecAttach` IVF pipe (zero container ports published, zero files written).
  - `view` mode strictly forbids opening `product-desktop-control.v1`; `control` mode opens a single persistent `xdotool -` stdin session bound to the peer lifecycle (eliminating per-event `docker exec` forks), verifies `ControlLease` + `control_fence` synchronously before every action, and supports `pointer` (move/click/double_click/drag), `wheel` with optional `(x, y)`, canonical Web DOM `KeyboardEvent.key` + modifier chords, and bounded UTF-8/CJK `text` (`insert_text`, <= 1024 bytes).
  - Signaling responses include `source_width`, `source_height`, and `coordinate_space: "video"`; incoming coordinates in negotiated video space are automatically scaled proportionally to the true source display resolution (e.g. `1280x720` video -> `1920x1080` Xvfb), with optional per-action `"coordinate_space": "source"`.
- **`product-browser-live.v1`** (`http://<live.host>:<live.port>/live/browser`, active when `composable.live.webrtc_enabled = true` on `browser` and `FULL_ENABLE_CDP=1` `full` slots):
  - Opens a single persistent container-local CDP WebSocket (`/usr/bin/socat STDIO TCP:127.0.0.1:9222`, zero ports exposed): encodes live `Page.startScreencast` frames into VP8 IVF for WebRTC (with an immediate initial screenshot) and dispatches `product-browser-control.v1` actions directly via native CDP `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, and `Input.insertText`, mapping coordinates dynamically against `Page.getLayoutMetrics`.
  - `profiles/full` preinstalls `xdotool` and `x11-xserver-utils` (`xsetroot`/`xrandr`), sets a standard arrow cursor + dark root background on X11 startup, and honors `FULL_BROWSER_WINDOW_SIZE` (default `1280,720`, e.g. `1920,1080`) with an initial `about:blank` page target.
- **Honest Capability Discovery**:
  - `composable.live.enabled = false` -> `terminal_stream: false, webrtc: false, human_control: false`.
  - `composable.live.enabled = true, webrtc_enabled = false` (default on macOS & local dev) -> `terminal_stream: true, webrtc: false, human_control: true` on exec/desktop/browser slots; requesting WebRTC returns `422 protocol_unsupported`.
  - Workspace destruction, slot detach, generation change, or lease expiry/takeover immediately severs every bound live connection and reaps the container PTY / VP8 encoder.

### Optional `[composable.live]` Configuration

```toml
[composable.live]
enabled = true
webrtc_enabled = false                # opt-in; keep false when only PTY + /frame are needed
host = "127.0.0.1"                    # loopback only
port = 8086                           # must differ from api / provider / gateway ports
allowed_origins = ["http://localhost:3000"] # explicit origins only (wildcards rejected)
ticket_ttl_seconds = 60               # 10..300
control_lease_ttl_seconds = 30        # 5..120
max_connections_per_slot = 8          # 1..64
max_total_connections = 64            # max_connections_per_slot..512
idle_timeout_seconds = 120            # 10..3600
```

---

## Optional Predefined Outbound Network Policy Reference (`network_policy_ref`)

By default, every Local Composable slot container runs with **`NetworkMode = "none"`** (zero-trust airgapped). When controlled outbound access is needed in development (for example, fetching approved documentation, installing packages, or general public-web research), operators can predefine named policies in `config.toml`:

```toml
[composable.uds]
egress_socket_root = "/run/sandbox-egress"
# Optional static Linux ELF loopback TCP -> UDS bridge (enables transparent
# HTTP_PROXY/HTTPS_PROXY/NO_PROXY for curl, pip, python urllib/requests, node, Chromium):
# Build via: GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/sandbox-egress-bridge ./cmd/sandbox-egress-bridge
egress_bridge_binary = "/usr/local/bin/sandbox-egress-bridge"
egress_bridge_port = 18080

# Mode 1: Strict allowlist mode (default; supports exact hosts, PSL-guarded
# '*.example.com' wildcards, and denied_hosts exclusions)
[composable.network_policies.dev-approved-web]
mode = "allowlist"
allowed_hosts = ["docs.python.org", "*.github.com", "pypi.org", "files.pythonhosted.org"]
denied_hosts = ["admin.github.com"]
allowed_ports = [443]
allow_redirects = false
max_response_bytes = 33554432
timeout_seconds = 30

# Mode 2: Public web research mode (hard SSRF / metadata / internal-suffix floor enforced)
[composable.network_policies.public-research]
mode = "public_web"
allowed_ports = [80, 443]
denied_hosts = ["internal.example.com", "*.restricted.example.org"]
allow_redirects = true
max_response_bytes = 33554432
timeout_seconds = 30
# Optional corporate upstream proxy (http://, https://, or socks5://); supported on
# both egress_gateway and uds_proxy, never exposed to containers or API responses.
# upstream_proxy = "https://proxy.corp.example:8443"
# upstream_proxy_credentials_file = "/run/sandbox/upstream-proxy.creds" # mode 0600
# upstream_proxy_ca_file = "/etc/sandbox/corp-proxy-ca.pem"             # requires https://
# upstream_resolve_dns = false
```

- Workspaces reference a policy strictly by name: `POST /composable/workspaces` with `{"id": "ws-1", "capabilities": ["coding-dev"], "network_policy_ref": "public-research"}` (discoverable via `GET /composable/network-policies`, which returns `ref`, `transport`, `mode`, `digest`, `allowed_hosts`, `denied_hosts`, `allowed_ports`, `allow_redirects`, and safe effective limits, and never leaks `upstream_proxy`, credentials, or file paths).
- Both transports (`[composable.egress_gateway]` and `[composable.uds].egress_socket_root`) compile policies through the same `internal/egresscore` compiler: wildcard `allowed_hosts` (`*.example.com`, guarded against public/multi-tenant suffixes via `golang.org/x/net/publicsuffix`), `denied_hosts` exclusions in **both** `allowlist` and `public_web` (bare entries deny both apex and subdomains), shared per-slot/per-tunnel quotas, and sanitized egress observability (`GET /composable/workspaces/:id/egress/events` and MCP `sandbox_workspace_egress_events`, retaining recent allow/deny/quota/revoke events with priority retention for denials and automatic wipe on workspace destroy).
- Hot-attached slots on the same workspace (such as `browser` or `full`) automatically inherit `network_policy_ref`, receive their own isolated per-slot gateway or UDS bridge, and tear down active tunnels immediately on detach or workspace destroy.
- **Transparent loopback bridge (`egress_bridge_binary`)**:
  - When configured, the host validates the binary as a regular executable Linux ELF file, bind-mounts it **read-only** at `/run/sandbox-egress-bridge`, binds `127.0.0.1:<egress_bridge_port>` before starting the slot workload, and injects `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` (`http://127.0.0.1:18080`) plus `NO_PROXY`/`no_proxy` (`localhost,127.0.0.1,::1`) alongside `SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock`.
  - In `profiles/full/entrypoint.sh` (when `FULL_ENABLE_CDP=1`), Chromium automatically receives `--proxy-server` and `--proxy-bypass-list="<-loopback>;localhost;127.0.0.1"` while keeping the locked Provider `profiles/browser/image/publication.go` untouched.
- **Cross-platform Transparent Restricted-Egress Gateway (`[composable.egress_gateway]`, ADR 0056 — recommended for macOS Docker Desktop, locked `browser` images, and non-proxy-aware CLIs)**:
  - Instead of host UDS + `HTTP_PROXY`, each slot with `network_policy_ref` receives a dedicated `/29` `internal=true` Docker bridge (`sandbox-egnet-*`) and an unprivileged `scratch` gateway container (`sandbox-egw-*`, `USER 65532`, `--cap-drop ALL`, read-only rootfs, `net.ipv4.ip_unprivileged_port_start=0`) serving synthetic DNS (`:53`), transparent HTTP (`:80`), and transparent TLS SNI (`:443`) backed by `internal/egresscore` and `internal/egressproxy` (for corporate upstream proxies with read-only mounted `upstream_proxy_credentials_file` and `upstream_proxy_ca_file`, zero direct fallback).
  - Works identically on **native Linux Docker and macOS Docker Desktop** (zero VirtioFS UDS issues, zero `HTTP_PROXY` env vars, zero `iptables` / `CAP_NET_ADMIN`), with graceful `SIGTERM` tunnel drain + `Absent` cleanup verification and per-tunnel/per-slot byte, rate, duration, and DNS quotas:
    ```bash
    docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
    docker network create --driver bridge sandbox-uplink
    ```
    ```toml
    [composable.egress_gateway]
    enabled = true
    image = "sandbox/egress-gateway:local"
    uplink_network = "sandbox-uplink"
    supernet = "10.200.0.0/16"
    drain_timeout_seconds = 3
    ```
  - Mutually exclusive with `composable.uds.egress_socket_root` (choose one explicit egress transport). `uplink_network` must be an explicit operator-owned `bridge` network (verified at startup).
  - **Per-policy quota controls & startup orphan sweeping**:
    - Any `[composable.network_policies.<ref>]` entry may set optional bounded quotas enforced identically across both transports via `internal/egresscore`: `max_tunnels_per_slot` (`1..256`), `max_tunnel_bytes_total` (up to `4 GiB`), `max_slot_bytes_total` (cumulative per slot, up to `64 GiB`), `max_tunnel_bytes_per_second` (`>= 1024`), `max_dns_qps` (`1..1000`, `egress_gateway`), `max_connect_qps` (`1..1000`), `idle_timeout_seconds` (`1..600`), `max_tunnel_duration_seconds` (`1..3600`), `max_response_bytes` (`1024..512 MiB`), and `timeout_seconds` (`5..60`).
    - On startup (immediately after workspace recovery), the controller sweeps any orphaned `sandbox-egw-*` gateway containers and `sandbox-egnet-*` `/29` internal networks owned by this `(namespace, controller_id)` that are not referenced by an active recovered slot, while leaving other controllers untouched and failing closed if an unmanaged container is attached to an internal network.
    - Structured audit events strip credentials/URLs/headers, stream into the bounded per-workspace `EgressEventStore` (`GET /composable/workspaces/:id/egress/events`), and emit low-cardinality Prometheus metrics (`internal/telemetry/egress.go` — `sandbox_egress_connections_total`, `sandbox_egress_active_tunnels`, `sandbox_egress_bytes_total`, `sandbox_egress_quota_exhaustions_total`, `sandbox_egress_audit_dropped_total`).
  - **Kubernetes Deployment Reference**: see `deploy/kubernetes/egress-gateway/` (2-Pod per-slot isolation) and `deploy/kubernetes/enterprise/egress-gateway.yaml` (shared-policy tier running unprivileged high ports `5353/8080/8443` with decoupled `listen_address` / `advertised_address`, requiring zero unsafe kubelet sysctls).
- **Fail-closed guarantees & platform boundary**:
  - Under UDS transport (`egress_socket_root`), containers **remain `NetworkMode = "none"`** (`ip route` empty); egress flows exclusively through the per-slot Unix Domain Socket backed by `internal/composable/egress` and `internal/egresscore` (never weakened with implicit TCP fallback).
  - **Native Linux same-kernel requirement (UDS transport only)**: bind-mounting a host Unix domain socket (`egress_socket_root`) into Linux containers requires the controller and Docker Engine to share the same Linux kernel. On macOS Docker Desktop (VirtioFS), `sandbox serve` and `sandbox doctor` fail fast for `egress_socket_root` and recommend `[composable.egress_gateway]`, which works natively on both Linux and macOS Docker Desktop.
  - Dynamic domains or IPs in workspace requests are rejected (`400`), unknown policy references fail closed (`400`), and workspaces referencing a policy never claim stateless WarmPool containers.
  - Both `allowlist` and `public_web` reject bare IP literals, single-label/reserved internal suffixes (`.localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.cluster.local`, `.svc`, `.onion`, etc.), resolve DNS once against all RFC1918 / loopback / link-local / cloud metadata (`169.254.169.254`) / IPv6 ULA / site-local (`fec0::/10`) / IPv4-compatible & IPv4-mapped (`::/96`, `::ffff:0:0:0/96`) / NAT64 (`64:ff9b::/96`) CIDRs, enforce TLS ClientHello SNI matching before dialing upstream, reject HTTP `Upgrade` / duplicate `Location` smuggling, enforce per-slot/global tunnel limits and idle/lifetime/byte caps, and re-check HTTP 3xx redirect targets.
  - Even when `upstream_proxy` is set, target policy + bare-IP/internal-suffix/SNI checks run first, direct fallback is strictly forbidden, and SOCKS5 refuses unauthenticated (`0x00`) downgrade when credentials are configured. On `egress_gateway`, loopback upstream addresses and inline URL credentials are rejected (use `upstream_proxy_credentials_file` and optional `upstream_proxy_ca_file` for `https://`).
  - Rejected fail-closed in `application.mode = "production"`.

---

## Python & TypeScript SDK Usage (Zero Dependencies)

Both zero-dependency SDKs (`sdk/python/` and `sdk/typescript/`) expose typed `/composable/*` methods with `ETag` / `If-Match` / `expected_generation` optimistic concurrency control, `access_mode` (`"view"` / `"control"`), and Grant issuance/revocation:

### Python SDK

```python
from sandbox import SandboxClient

client = SandboxClient(
    endpoint="http://127.0.0.1:8080",
    api_token="<bearer-token>",
)

# 1. Discover enabled capabilities (including supported_access_modes)
caps = client.list_capabilities()

# 2. Create a Workspace with the coding baseline and capture its generation/ETag
ws = client.create_workspace("ws-dev-1", ["coding"])

# 3. Hot-attach VS Code in read-only UI mode ("view") while coding remains rw
slot = client.attach_slot(
    ws.id,
    "vscode",
    access_mode="view",
    expected_generation=ws.generation,
    if_match=ws.etag,
)

# 4. Issue a one-time read-only browser Grant, then revoke it immediately when done
grant = client.issue_slot_grant(ws.id, "vscode", access_mode="view")
print(grant.access_mode, grant.origin, grant.redeem_url)
client.revoke_grant(grant.grant_id)

# 5. Detach slot and destroy workspace cleanly
client.detach_slot(ws.id, "vscode", if_match=ws.etag)
client.destroy_workspace(ws.id, expected_generation=ws.generation)
```

### TypeScript SDK

```ts
import { SandboxClient } from "@shell-echo/sandbox-sdk";

const client = new SandboxClient({
  endpoint: "http://127.0.0.1:8080",
  apiToken: "<bearer-token>",
});

const caps = await client.listCapabilities();
const ws = await client.createWorkspace({ id: "ws-dev-1", capabilities: ["coding"] });

await client.attachSlot(ws.id, {
  capability: "vscode",
  accessMode: "view",
  expectedGeneration: ws.generation,
  ifMatch: ws.etag,
});

const grant = await client.issueSlotGrant(ws.id, "vscode", { accessMode: "view" });
console.log(grant.access_mode, grant.origin, grant.redeem_url);

await client.revokeGrant(grant.grant_id);
await client.detachSlot(ws.id, "vscode", { ifMatch: ws.etag });
await client.destroyWorkspace(ws.id, { expectedGeneration: ws.generation });
```

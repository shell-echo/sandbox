# Composable Capability Layer (`coding` + `browser` / `desktop` / `vscode` / `jupyter` / Custom)

[简体中文](composable-capabilities.zh-CN.md)

The Local Composable capability layer manages capabilities through a declarative **Capability Registry** with atomic `SIGHUP` / `ReloadRegistry` hot reload.

Every workspace starts from a lightweight `coding` base and attaches `browser`, `desktop`, `vscode`, `jupyter`, or custom `exec` / `web-http` slots on demand around one persistent **Local Workspace Session**, isolating browser-facing tools behind an origin-separated **Linux UDS / Exec-Mux Web Gateway**.

> **Scope & Contract Boundary**
> - Declarative `/composable/*` orchestration and the Web Gateway belong exclusively to the Local `sandbox serve` surface.
> - They do **not** modify the locked Provider Contract (`contract/`), Product Contract (`product-contract/`), or production Kubernetes overlays (`deploy/kubernetes/production/`).
> - Enabling Local Composable / Web IDE—or starting in production mode while a persisted local composable state file is present (including symlinks) or cannot be verified absent—fails closed when `application.mode = "production"`.

## TL;DR & How to Read This Guide

```text
Caller / SDK / MCP ──► Local Control Plane (:8080, bearer_file auth)
                             │
          ┌──────────────────┼──────────────────┬──────────────────────┐
          ▼                  ▼                  ▼                      ▼
  Workspace Session    Slot Lifecycle      Observation          Web & Live Planes
  (docker_volume       (Registry +         (/frame PNG/WebP &   (:8085 UDS/Mux IDE
   or posix)            Hot Reload)         /recordings WebM)    :8086 Live PTY/RTC)
          └────────┬─────────┘
                   ▼
     ┌────────────────────────────────────────────────┐
     │ Shared /mnt/user-data (unified non-root UID)   │
     │  [coding]  [vscode]  [browser]  [custom ...]   │
     │  NetworkMode=none (or named Egress Policy)     │
     └────────────────────────────────────────────────┘
```

| Section | Jump To When You Want To… |
| :--- | :--- |
| [Zero Resident Resource Guarantees](#zero-resident-resource-guarantees) | Verify idle container/process footprint (`0/0` guarantees) |
| [Storage Ownership Model](#storage-ownership-model-local-workspace-session) | Check `docker_volume` vs `posix` vs `s3` sharing rules |
| [Security & Platform Boundaries](#security--platform-boundaries) | Review auth, UDS vs `docker_exec_mux`, and WebSocket revocation |
| [Quick Configuration Example](#quick-configuration-example-linux-local-docker) | Stand up a working local instance in 3 steps |
| [Local API & MCP Surface](#local-api--mcp-surface) | Look up `/composable/*` routes, `ETag` preconditions, and MCP tools |
| [Unified Access Permissions (`view` vs `control`)](#unified-access-permissions-view-vs-control-for-vs-code-jupyter--custom-extensions) | Configure read-only vs interactive slots and custom `web-http` policies |
| [Keyframe Observation (`/frame`)](#keyframe-observation-get-composableworkspacesidslotsslotframe--observation_features) | Capture zero-disk PNG/WebP screenshots from graphical slots |
| [Continuous Recording (`[composable.recording]`)](#slot-level-bypass-continuous-recording--seekable-webm-export-composablerecording) | Record `desktop_display` continuously into Seekable VP8 WebM (`206 Range`) |
| [Same-Slot Live Connections (`[composable.live]`)](#same-slot-live-connections--exclusive-controllease-sandboxviewer-compatible) | Stream PTY/WebRTC and manage exclusive `ControlLease` takeovers |
| [Predefined Outbound Network Policies](#optional-predefined-outbound-network-policy-reference-network_policy_ref) | Enable allowlist or public-web egress via Gateway or Linux UDS |
| [Python & TypeScript SDK Usage](#python--typescript-sdk-usage-zero-dependencies) | Copy-paste working zero-dependency client code |

---

## Zero Resident Resource Guarantees

| Capability State | Image Preparation | Idle Containers | Capability Processes | Background WarmPool Goroutines |
| :--- | :--- | :---: | :---: | :---: |
| **Disabled** (default for `vscode`, `jupyter`, `browser`, `desktop`, `full`) | Forbidden (including `doctor`, health checks, and startup) | `0` | `0` | `0` |
| **Enabled + On-demand** (`warm_min_ready = 0`, `warm_max_idle = 0`) | Only on first explicit create/attach | `0` | `0` until attached | `0` |
| **Enabled + Warm** (`workspace_mount_mode = "none"`, non-UDS only) | Bounded standby pool | Bounded | Bounded | Active only for warm-eligible capabilities |
| **Detached** | None | `0` | `0` (container & UDS dir removed) | `0` |

Adding a new command-based capability (`adapter = "exec"`) or custom UDS web capability (`adapter = "web-http"`) requires only a declarative `[capabilities.<id>]` block in `config.toml` (or an imported internal `blocks/` manifest) with zero orchestration code changes.

---

## Storage Ownership Model (Local Workspace Session)

Multi-slot workspace sharing uses a durable **Workspace Session** persisted alongside Local workspace bindings:

| Workspace Storage Backend | Multi-Slot Support | Semantics |
| :--- | :---: | :--- |
| `docker_volume` | Supported | Multiple slots in one `WorkspaceSession` share one server-derived named volume (`sbx-ws-<hash>`). |
| `posix` | Supported | Multiple slots in one `WorkspaceSession` share one controlled directory under `<posix.root>/v1/...`. |
| `s3` | Single-instance only | Multi-slot Composable sessions are rejected before container creation; existing `/instances` S3 commit/CAS behavior is unchanged. |
| `none` (`workspace_mount_mode = "none"`) | Supported | Independent slot without workspace storage lifecycle. |

### Core Storage Invariants

- **Exclusive ownership**: A physical workspace has at most one active owner at a time—an `/instances` binding **or** a `WorkspaceSession` (strictly mutually exclusive).
- **Verified mount mode**: Read-only (`workspace_mount_mode = "ro"`) and read-write (`"rw"`) mounts are verified end-to-end against Docker's observed mount evidence before a slot transitions to `ready`.
- **Safe release**: Session ownership cannot be released while any member slot is `reserved`, `active`, `removing`, or `outcome_unknown`.
- **Unified identity**: All slots sharing a workspace run with one non-root numeric `uid:gid` (default `1000:1000`).

---

## Security & Platform Boundaries

### 1. Closed Local Control-Plane Auth (`[server.api_auth]`)

- Enabling `[composable]` requires `server.api_auth.mode = "bearer_file"` pointing to a mode-`0600` JSON file containing SHA-256 token digests, subjects, tenants, and scopes:
  - Host-level `/instances` operators: `instances:admin`
  - Tenant-scoped Composable access: `composable:read`, `composable:rw`, `composable:grant`, and view-only `composable:grant:view`
- Authentication applies uniformly to both `/instances/*` and `/composable/*`, closing unauthenticated bypass paths; `/instances` rejects the reserved `sbx-ws-*` physical volume prefix.

### 2. Resource Classification Isolation

- Managed Docker containers carry `io.github.shell-echo.sandbox.resource-kind = instance | warm-idle | composable-slot`.
- `/instances` listing, inspection, execution, and startup recovery strictly ignore `warm-idle` and `composable-slot` containers.

### 3. Web IDE / `web-http` Transport Boundary (`linux_uds` vs `docker_exec_mux`)

- `vscode` and `jupyter` run with `NetworkMode=none`, read-only rootfs, `--cap-drop ALL`, `no-new-privileges:true`, Docker's default seccomp profile, and a per-slot-generation Unix domain socket at `/run/sandbox-cap/cap.sock`.
- **Default `linux_uds` transport (native Linux only)**:
  - Requires native Linux with a local `unix://` Docker Engine (macOS/Windows Docker Desktop, remote daemons, and unverified rootless/userns-remap engines fail closed).
  - Host dialing defeats symlink swaps and TOCTOU races via `openat(O_DIRECTORY|O_NOFOLLOW)` + `openat(O_PATH|O_NOFOLLOW)` + `fstat(S_IFSOCK, uid)` + `SO_PEERCRED` + container PID-namespace verification.
- **Cross-kernel `docker_exec_mux` transport**:
  - For **macOS Docker Desktop**, remote Docker daemons, gVisor, or Kata, set `[composable.gateway] transport = "docker_exec_mux"` with a static Linux `sandbox-slot-shim` binary (`slot_shim_binary`, ADR 0066).
  - Tunnels HTTP/WebSocket traffic over Docker `ExecAttach` with zero published container TCP ports (see [`docs/capability-plugin-standard.md`](capability-plugin-standard.md#92-web-transport-comparison)).

### 4. Origin-Isolated Web Gateway & Real-Time Revocation

- **Per-slot Origin isolation**: Browser traffic runs on a dedicated listener (`[composable.gateway]`, default `127.0.0.1:8085`) with per-slot loopback origins (`http://<slot-alias>.localhost:8085`), isolating Origins and host-only `HttpOnly` cookies from the management API and sibling slots.
- **One-time Grant redemption**: `POST /composable/workspaces/:id/slots/:slot/grants` mints a short-lived Grant (storing only its SHA-256 hash). The browser redeems it once at `POST /_sandbox/redeem` (rejecting `Origin: null` and `Sec-Fetch-Site: cross-site`); Grant ID revocation mappings persist for the full lifetime of any minted browser session.
- **Protocol & CSRF hardening**:
  - WebSocket upgrades enforce RFC 6455 validation (`GET`, 16-byte `Sec-WebSocket-Key`, `Connection: upgrade`, `Sec-WebSocket-Accept`, bounded handshake headers, `Set-Cookie`/`Location` sanitization) plus exact `Origin` matching (CSWSH defense).
  - Mutating HTTP requests enforce CSRF checks, and each `(slot_id, generation)` uses an isolated upstream `http.Transport` re-resolving live container PIDs on every dial.
- **Immediate stream termination**: Calling `DELETE /composable/grants/:id`, `DELETE /composable/workspaces/:id/slots/:slot`, or `DELETE /composable/workspaces/:id` **immediately kills established WebSockets and aborts active streaming HTTP responses**, closing upstream pools with bounded shutdown draining.

---

## Quick Configuration Example (Linux Local Docker)

1. Build only the optional images you need (nothing is pulled or built while disabled):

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

3. Enable only the capabilities you want in `config.toml` (see [`examples/composable/`](../examples/composable/) for a full template and `curl` walkthrough):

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

### Discovery & Workspaces

| Method | Route | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/composable/capabilities` | `composable:read` | Discover enabled capabilities and `observation_features` |
| `GET` | `/composable/network-policies` | `composable:read` | List sanitized outbound network policy summaries (never leaks proxy/secrets) |
| `POST` | `/composable/workspaces` | `composable:rw` | Create a Workspace with initial slots |
| `GET` | `/composable/workspaces` | `composable:read` | List caller-tenant Workspaces |
| `GET` | `/composable/workspaces/:id` | `composable:read` | Inspect Workspace, `generation`, and active slots |
| `GET` | `/composable/workspaces/:id/egress/events` | `composable:read` | Inspect recent sanitized egress allow/deny/quota/revoke events (`?limit=1..64`) |
| `DELETE` | `/composable/workspaces/:id` | `composable:rw` | Destroy Workspace and release storage Session |

### Slots, Execution, Files & Stateful Python Contexts

| Method | Route | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/composable/workspaces/:id/slots` | `composable:rw` | On-demand attach a capability slot |
| `POST` | `/composable/workspaces/:id/capabilities/:capability/ensure` | `composable:rw` | Idempotent ensure (reuses direct/composite slot or hot-attaches on demand) |
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | Revoke access and destroy a single slot |
| `POST` | `/composable/workspaces/:id/exec` | `composable:rw` | Run a bounded command (auto-attaching required capability slot if absent) |
| `POST` / `GET` | `/composable/workspaces/:id/exec/jobs` | `composable:rw` / `composable:read` | Start or look up async cancellable exec jobs (pins slot; supports `client_call_id`) |
| `GET` / `POST` | `/composable/workspaces/:id/exec/jobs/:job_id` (`/stream`, `/cancel`) | `composable:read` / `composable:rw` | Poll, SSE-stream, or cancel an async exec job (reaps process tree per ADR 0058) |
| `GET` / `PUT` / `DELETE` | `/composable/workspaces/:id/files` | `composable:read` / `composable:rw` | Native binary read, atomic `O_NOFOLLOW` write/append, or delete under `/mnt/user-data` or `/mnt/projected` (or `projected_mount_path`, up to `64 MiB`) |
| `PUT` / `GET` | `/composable/workspaces/:id/files/archive` | `composable:rw` / `composable:read` | Host-sanitized tar/gzip upload (`replace=`, `read_only=true`) or tar export under `/mnt/user-data` or `/mnt/projected` |
| `POST` / `GET` | `/composable/workspaces/:id/code/contexts` | `composable:rw` / `composable:read` | Start (sub-5ms persistent Python kernel, auto-attaching slot) or list contexts |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/execute` | `composable:rw` | Run Python code cell preserving variables, imports, and rich display data |
| `POST` / `DELETE` | `/composable/workspaces/:id/code/contexts/:context_id/reset` & `DELETE .../code/contexts/:context_id` | `composable:rw` | Reset kernel memory or terminate and delete a Python context |

### Observation & Continuous Recording

| Method | Route | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/composable/workspaces/:id/slots/:slot/frame` | `composable:read` | Capture single bounded PNG/WebP keyframe (zero disk; `ETag` / `If-None-Match` → `304`) |
| `POST` | `/composable/workspaces/:id/slots/:slot/recordings` | `composable:rw` | Start slot-level bypass recording (`202 Accepted` + `Location`, `Idempotency-Key`) |
| `GET` | `/composable/recordings/:recording_id` | `composable:read` | Inspect recording state, clock anchor, progress, and WebM metadata (cross-tenant → `404`) |
| `GET` | `/composable/workspaces/:id/recordings` | `composable:read` | Cursor-paginated tenant-scoped list of workspace recordings (`?limit=&cursor=`) |
| `GET` | `/composable/recordings/:recording_id/clock` | `composable:read` | Sample monotonic media clock (`clock_id`, `media_time_ms`, `state`, `sampled_at`) |
| `POST` | `/composable/recordings/:recording_id/finalize` | `composable:rw` | Idempotently stop capture & assemble verified Seekable VP8 WebM (works after slot teardown) |
| `GET` / `HEAD` | `/composable/recordings/:recording_id/video` | `composable:read` | Zero-copy streaming & HTTP `206` single-range video (`Range`, `If-Range`, `ETag`, `416`, `private, no-store`, never gzipped) |
| `DELETE` | `/composable/recordings/:recording_id` | `composable:rw` | Revoke access, fence/abort capture, and purge segments & video idempotently |

### Web IDE Grants & Snapshots

| Method | Route | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/composable/workspaces/:id/slots/:slot/grants` | `composable:grant` or `composable:grant:view` | Mint one-time browser Grant (`auto_attach: true` requires `composable:rw`; `:view` restricted to `view`) |
| `DELETE` | `/composable/grants/:id` | `composable:grant` or `composable:grant:view` | Revoke Grant & sever active WebSockets / HTTP streams (`:view` restricted to `view` grants) |
| `POST` / `GET` | `/composable/workspaces/:id/snapshots` | `composable:rw` / `composable:read` | Create immutable SHA-256 checkpoint snapshot (POSIX backend) or list Workspace snapshots |
| `GET` / `DELETE` | `/composable/snapshots` & `/composable/snapshots/:snapshot_id` | `composable:read` / `composable:rw` | List all tenant-owned snapshots or permanently delete a snapshot |
| `POST` | `/composable/workspaces/:id/snapshots/:snapshot_id/restore` | `composable:rw` | Re-verify SHA-256 and restore same-tenant snapshot in-place (rollback or clone) |

### Optimistic Concurrency (`ETag` / `If-Match` / `expected_generation`)

Workspace creation and inspection return a monotonic `generation` and matching `ETag: "<generation>"`. Stale generations fail with `409 Conflict`; malformed or conflicting preconditions fail with `400 Bad Request`:

| Operation | `If-Match: "<n>"` | `?expected_generation=<n>` | JSON Body `expected_generation` |
| :--- | :---: | :---: | :---: |
| `POST .../slots`, `.../ensure`, `.../exec`, `.../code/contexts`, `.../snapshots`, `.../restore` | Supported | Supported | Supported |
| `DELETE .../slots/:slot`, `DELETE /composable/workspaces/:id` | Supported | Supported | Ignored |
| `GET .../slots/:slot/frame` | Supported | Supported (+ optional `expected_slot_generation`) | N/A |

> **Important**: `DELETE` handlers do **not** read a JSON body. Always pass `If-Match` and/or `?expected_generation=<n>` on `DELETE` requests.

### MCP Server Surface (`cmd/mcp-server`)

The stdio MCP server discovers enabled capabilities via `GET /composable/capabilities` and exposes **21 composable tools** alongside **16 core instance tools** (**37 tools total**). If discovery fails or Composable is disabled, composable tools are hidden and rejected fail-closed at call time; errors pass through a strict allowlist, and MCP never exposes credentials or browser grants.

<details>
<summary>All 21 Composable MCP Tools by Category</summary>

- **Discovery & Network**: `sandbox_capabilities_list`, `sandbox_network_policies_list`, `sandbox_workspace_egress_events`
- **Workspaces & Slots**: `sandbox_workspace_create`, `sandbox_workspace_inspect`, `sandbox_slot_attach`, `sandbox_capability_ensure`, `sandbox_slot_detach`
- **Execution & Python Kernels**: `sandbox_workspace_exec`, `sandbox_workspace_code_context_create`, `sandbox_workspace_code_run`, `sandbox_workspace_code_context_reset`, `sandbox_workspace_code_context_delete`
- **Workspace Files & Diffs**: `sandbox_workspace_changes`, `sandbox_workspace_file_read`, `sandbox_workspace_file_grep`, `sandbox_workspace_file_write`
- **Snapshots**: `sandbox_snapshot_create`, `sandbox_snapshot_list`, `sandbox_snapshot_restore`, `sandbox_snapshot_delete`

</details>

---

## Unified Access Permissions (`view` vs `control`) for VS Code, Jupyter & Custom Extensions

Every composable capability—built-in (`vscode`, `jupyter`, `coding`, etc.) or custom (`adapter = "web-http"` / `"exec"`)—inherits a two-tier access model matching the Product/Viewer surface (`view` = read-only observation, `control` = full interactive control):

| Layer | `view` (Read-Only) Enforcement | `control` (Interactive) |
| :--- | :--- | :--- |
| **Control-Plane Scope** | `composable:grant:view` can issue/revoke `view` grants only (`control` → `403`). | Requires `composable:grant`. |
| **Origin & Cookie Isolation** | Distinct per-`(slot_id, generation, view)` Origin (`SlotAliasForMode`), isolating cookies/storage from `control`. | Uses slot's `(slot_id, generation)` Origin. |
| **Slot Attachment & Container** | `{"capability":"vscode","access_mode":"view"}` forces `/mnt/user-data` **`ro`** (verified on startup/recovery) + `SANDBOX_ACCESS_MODE=view` (sibling `coding` slot may remain `rw`). | Mounts per capability policy (`rw`) + `SANDBOX_ACCESS_MODE=control`. |
| **VS Code (`web-vscode`)** | Requires a `view` (`ro`) slot; blocks WebSockets at Gateway; `entrypoint.sh` verifies `ro` via `/proc/self/mountinfo` and runs GET/HEAD-only `readonly_viewer.mjs` (no `code-server`, zero terminal/shell/extension host). | Full `code-server` with editing & terminal in `/mnt/user-data`. |
| **JupyterLab (`web-jupyter`)** | Gateway allows `GET/HEAD/OPTIONS` only; blocks `PUT/POST/DELETE`, `/api/kernels`, `/api/sessions`, `/api/terminals`, and WebSockets; `view` slots verify `ro` via `/proc/self/mountinfo` and disable terminals. | Full interactive notebook execution & terminals. |
| **Custom Web (`web-http`)** | Fail-closed defaults: `default_access_mode = "view"`, `require_readonly_mount = true`; blocks mutating methods & WebSockets; strips forged headers; injects `X-Sandbox-Access-Mode: view` + zero-script `READ-ONLY VIEW` badge. | Passes `X-Sandbox-Access-Mode: control` with full HTTP/WS access. |

### Declaring a New Web Extension with Automatic Permissions

Add any custom browser tool via TOML with zero Go Gateway changes:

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

### Fail-Closed Compiler & Upgrade Notes

- **`web-vscode` invariants**: `view_policy.allow_websocket = false` and `view_policy.require_readonly_mount = true` cannot be weakened; TOML overrides attempting to relax either fail closed at startup.
- **Mounted WebSocket safety**: For any mounted Web capability (`workspace_mount_mode != "none"`), enabling `allow_websocket = true` in `view_policy` forces `require_readonly_mount = true` so multiplexed WebSocket protocols cannot bypass HTTP write filters against `/mnt/user-data`.
- **UI badge vs real enforcement**: The injected zero-script `READ-ONLY VIEW` badge applies only to uncompressed `200 OK` inline `text/html` GET responses as a visual cue. Actual enforcement lives in Gateway HTTP/WS filtering, per-mode Origin isolation, and kernel `ro` mounts.
- **In-place upgrade behavior**: Because `supported_access_modes`, `default_access_mode`, and `view_policy` are hashed into `SpecDigest`, upgrading from a pre-access-mode binary tears down stale persisted slots whose digest no longer matches during startup recovery (marking `outcome_unknown` if container teardown fails)—re-attach those slots after upgrading.

---

## Keyframe Observation (`GET /composable/workspaces/:id/slots/:slot/frame` & `observation_features`)

`GET /composable/capabilities` returns an `observation_features` object per enabled capability reflecting the exact intersection of **profile/adapter support × active runtime driver × image configuration × server policy**:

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

- **Honest reporting**: Fake/in-memory drivers, non-graphical capabilities (`coding`, `coding-dev`, `coding-data`, `vscode`, `jupyter`), and `full` slots with both `FULL_ENABLE_X11` and `FULL_ENABLE_CDP` disabled report `frame_capture: false`.
- **Composite `full` surfaces**: `observation_features.frame_capture` and `frame_surfaces` match active services (`FULL_ENABLE_X11=1` enables `desktop_display`; `FULL_ENABLE_CDP=1` enables `browser_page`; enabling both exposes `["desktop_display", "browser_page"]`). Requesting a disabled surface fails closed with `422 slot_not_observable`.
- **Readiness & generation fencing**: Graphical slots (`desktop`, `browser`, X11/CDP-enabled `full`) pass a bounded startup readiness probe before reaching `Ready` (preventing cold-boot `503 frame_surface_unavailable`), and `GET /composable/workspaces/:id` exposes monotonic `slot_generation` for `?expected_slot_generation=<n>`.

### Endpoint Contract (`GET /composable/workspaces/:id/slots/:slot/frame`)

- **Scope**: `composable:read`. Unknown or malformed query parameters fail closed with `400`.
- **Query parameters**:
  - `expected_generation` (optional positive int; also accepts `If-Match`; mismatch → `409 Conflict`)
  - `expected_slot_generation` (optional positive int; mismatch or mid-capture detach/replacement → `409 Conflict`)
  - `max_width`: `64..1920` (default `1280`)
  - `format`: `png` or `webp` (defaults to `png`, or `webp` when `Accept: image/webp` without `image/png`)
  - `surface`: `auto`, `desktop_display`, or `browser_page`
  - `target_id`: optional CDP page target ID for deterministic multi-tab selection
- **Responses & headers**:
  - `200 OK`: raw `image/png` or `image/webp` bytes (hard cap `2 MiB`, zero files written to container or host).
    - Headers: `Cache-Control: no-store, private`, `X-Content-Type-Options: nosniff`, `ETag`, `X-Sandbox-Generation`, `X-Sandbox-Slot-Generation`, `X-Sandbox-Frame-Seq`, `X-Sandbox-Captured-At` (RFC3339), `X-Sandbox-Frame-Surface`, `X-Sandbox-Frame-Width`, `X-Sandbox-Frame-Height`, and `X-Sandbox-Target-ID` (browser).
  - `304 Not Modified`: zero body bytes when `If-None-Match` matches the frame's SHA-256 `ETag`.
  - Error fencing: non-graphical slots return `422 Unprocessable Entity` (`slot_not_observable`); per-slot/tenant/global rate and concurrency limits reject **before** launching capture with `429 Too Many Requests` + `Retry-After`.
- **Same-Display-Surface capture (zero published ports)**:
  - `desktop` / X11-enabled `full`: streams one frame over Docker exec binary pipe (`ffmpeg -f x11grab -i :99 -frames:v 1 ... pipe:1`) from active `DISPLAY=:99`.
  - `browser` / Chromium in `full`: tunnels over container-local `/usr/bin/socat STDIO TCP:127.0.0.1:9222` to invoke CDP `Page.captureScreenshot` (works on native Linux Docker and macOS Docker Desktop under `NetworkMode=none`).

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

Opt in to `[composable.recording]` to capture continuous video from graphical slots **even with zero attached viewers** and across RFB `view`/`control` handoffs, refreshes, or disconnects (disabled by default for `0/0` zero-resident overhead; rejected fail-closed in `application.mode = "production"`).

```text
starting ──► recording ──► finalizing ──► ready  (SeekHead + Info.Duration + Cues)
   │             │             │            │
   └──► failed   └──► (any non-deleted) ──► deleting (.deleted tombstone + fence) ──► deleted
```

### Architectural Boundary & Honesty Guarantees

- **Short-TTL staging buffer**:
  - Sandbox owns capture, crash-safe keyframe-aligned segmentation, pure-Go Seekable VP8 WebM assembly (`SeekHead` + `Info.Duration` + trailing `Cues`), HTTP `206` streaming, and fenced erasure.
  - Long-term archival, business timelines, and end-user ACLs belong to the calling platform—fetch `/video` once `ready` and immediately call `DELETE /composable/recordings/:recording_id` (default `1h` TTL is a safety floor).
- **Viewer-independent lifecycle**: Recordings bind strictly to `(tenant_id, workspace_id, workspace_generation, capability, slot_id, slot_generation, recording_id)`—never `connection_id`. A bounded non-blocking frame queue drops non-keyframes first under disk backpressure so live RFB control never stalls.
- **Honest capability discovery**:
  - `observation_features.recording: true` and `recording_profiles` (`id: "webm-vp8"`, `surfaces: ["desktop_display"]`, `seekable: true`, `range_requests: true`) are advertised **only** when `[composable.recording] enabled = true`, real `RecordingSource`/`RecordingStore` are wired, and the capability exposes `desktop_display` (`desktop` and X11-enabled `full`).
  - Pure `browser`, `coding`, `vscode`, and `jupyter` report `recording: false`.
- **Crash recovery & fenced erasure**:
  - Segments flush atomically on keyframe boundaries. On crash, slot teardown, or duration/byte limits, committed segments assemble into a verified Seekable WebM (`playable: true, complete: false, stop_reason: "<reason>"`); recordings with zero valid keyframes or failed `SeekHead`/`Cues` verification never publish as `ready`.
  - Every `DELETE` writes a durable `.deleted` tombstone and bumps the fencing token before purging so stale `finalize` workers cannot resurrect deleted files.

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

Enable the loopback **Local Live Connection Authority** (`[composable.live]`) for real-time observation and governed human takeover with zero published VNC/CDP/host ports.

It is decoupled from the Web IDE Gateway (`[composable.gateway]`), rejected fail-closed in `application.mode = "production"`, and issues grants directly compatible with unmodified `@shell-echo/sandbox-sdk` `SandboxViewer.fromGrant(conn)`.

### Endpoints & Scope Isolation

| Route | Scope | Purpose |
| :--- | :--- | :--- |
| `POST /composable/workspaces/:id/slots/:slot/connections` | `composable:grant` or `:view` (`control` requires `:grant`) | Mint single-use ticket (`Cache-Control: no-store, private`) bound to `(tenant, workspace, workspace_generation, slot, slot_generation)`; supports `expected_generation` / `expected_slot_generation` (`409` on mismatch). |
| `DELETE /composable/connections/:connection_id` | `composable:grant` or `:view` (`:view` cannot revoke `control` → `403`) | Sever active PTY WebSocket (close `1008`) or WebRTC `PeerConnection` and invalidate unconsumed tickets. |
| `POST /composable/workspaces/:id/slots/:slot/control-leases` | `composable:grant` | Acquire (or preempt with `"force": true`) exclusive `ControlLease` (`30s` default, `5..120s`) with monotonic `control_fence`. |
| `POST /composable/control-leases/:lease_id/renew` | `composable:grant` | Extend an active `ControlLease` held by the caller. |
| `DELETE /composable/control-leases/:lease_id` | `composable:grant` | Release `ControlLease` and immediately sever all bound control streams. |

### Transport Protocols

- **`product-terminal.v1`** (`ws://<live.host>:<live.port>/live/terminal`):
  - Single-use ticket sent via `Sec-WebSocket-Protocol: product-terminal.v1, product-ticket.<ticket>` (never in URL query or cookies).
  - Attaches an interactive Linux PTY directly inside the slot container (same `/workspace` and non-root UID:GID), shared across viewers with a bounded `64 KiB` replay ring buffer.
  - `view` rejects client input with WS `1008`; `control` checks `ControlLease` + `control_fence` synchronously before every write/resize; closing the last subscriber or revoking the slot immediately reaps the PTY (`0/0` zero-resident).
- **`product-desktop.v1`** (`http://<live.host>:<live.port>/live/desktop`, opt-in via `webrtc_enabled = true`):
  - Streams live VP8 (`pion/webrtc/v4`) from `desktop` / X11-enabled `full` `DISPLAY=:99` over Docker `ExecAttach` IVF pipe (zero ports, zero temp files).
  - `view` forbids `product-desktop-control.v1`; `control` opens one persistent `xdotool -` stdin session (no per-event forks), verifies `ControlLease` + `control_fence` before every action, and supports `pointer` (move/click/double_click/drag), `wheel` with optional `(x, y)`, canonical DOM `KeyboardEvent.key` + chords, and UTF-8/CJK `insert_text` (`<= 1024` bytes).
  - Returns `source_width`, `source_height`, and `coordinate_space: "video"`; scales video-space coordinates proportionally to true display resolution (e.g. `1280x720` → `1920x1080`), with optional per-action `"coordinate_space": "source"`.
- **`product-browser-live.v1`** (`http://<live.host>:<live.port>/live/browser`, active when `webrtc_enabled = true` on `browser` and `FULL_ENABLE_CDP=1` `full`):
  - Uses one persistent container-local CDP WebSocket (`/usr/bin/socat STDIO TCP:127.0.0.1:9222`, zero ports): streams `Page.startScreencast` to VP8 IVF (with immediate initial screenshot) and dispatches `product-browser-control.v1` via native CDP `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, and `Input.insertText`, dynamically mapped against `Page.getLayoutMetrics`.
  - `profiles/full` preinstalls `xdotool` and `x11-xserver-utils` (`xsetroot`/`xrandr`), configures an arrow cursor + dark root background on X11 boot, and honors `FULL_BROWSER_WINDOW_SIZE` (default `1280,720`, e.g. `1920,1080`) with an initial `about:blank` page target.

### Honest Capability Discovery

| Configuration | `terminal_stream` | `webrtc` | `human_control` | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `composable.live.enabled = false` | `false` | `false` | `false` | Live listener disabled |
| `enabled = true`, `webrtc_enabled = false` (default on macOS/dev) | `true` | `false` | `true` | WebRTC requests return `422 protocol_unsupported` |
| `enabled = true`, `webrtc_enabled = true` | `true` | `true` | `true` | Workspace/slot teardown, generation change, or lease expiry/takeover immediately severs all streams |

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

By default, every Local Composable slot container runs with **`NetworkMode = "none"`** (zero-trust airgapped). When controlled outbound access is needed in development, operators predefine named policies in `config.toml` and choose **one** of two mutually exclusive transports:

```text
Option A (Recommended, Linux + macOS): [composable.egress_gateway] (ADR 0056)
  Slot Container ─► /29 internal=true bridge (sandbox-egnet-*) ─► Unprivileged scratch Gateway (sandbox-egw-*) ─► sandbox-uplink

Option B (Native Linux Only): [composable.uds].egress_socket_root
  Slot Container (NetworkMode=none) ─► [optional 127.0.0.1 bridge] ─► Host UDS (egress.sock) ─► Host Egress Core
```

### Configuration Example

```toml
[composable.uds]
egress_socket_root = "/run/sandbox-egress"
# Optional static Linux ELF loopback TCP -> UDS bridge (transparent HTTP_PROXY/HTTPS_PROXY/NO_PROXY):
# GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/sandbox-egress-bridge ./cmd/sandbox-egress-bridge
egress_bridge_binary = "/usr/local/bin/sandbox-egress-bridge"
egress_bridge_port = 18080

# Mode 1: Strict allowlist (default; exact hosts, PSL-guarded '*.example.com', denied_hosts)
[composable.network_policies.dev-approved-web]
mode = "allowlist"
allowed_hosts = ["docs.python.org", "*.github.com", "pypi.org", "files.pythonhosted.org"]
denied_hosts = ["admin.github.com"]
allowed_ports = [443]
allow_redirects = false
max_response_bytes = 33554432
timeout_seconds = 30

# Mode 2: Public web research (hard SSRF / metadata / internal-suffix floor enforced)
[composable.network_policies.public-research]
mode = "public_web"
allowed_ports = [80, 443]
denied_hosts = ["internal.example.com", "*.restricted.example.org"]
allow_redirects = true
max_response_bytes = 33554432
timeout_seconds = 30
# Optional corporate upstream proxy (http://, https://, or socks5://); never leaked to containers/APIs:
# upstream_proxy = "https://proxy.corp.example:8443"
# upstream_proxy_credentials_file = "/run/sandbox/upstream-proxy.creds" # mode 0600
# upstream_proxy_ca_file = "/etc/sandbox/corp-proxy-ca.pem"             # requires https://
# upstream_resolve_dns = false
```

### Policy Usage & Shared Compiler (`internal/egresscore`)

- **Reference by name only**: Pass `"network_policy_ref": "public-research"` to `POST /composable/workspaces`. Discover policies via `GET /composable/network-policies` (returns `ref`, `transport`, `mode`, `digest`, `allowed_hosts`, `denied_hosts`, `allowed_ports`, `allow_redirects`, and safe effective limits; never leaks `upstream_proxy`, credentials, or host paths).
- **Unified rules**:
  - Both transports compile policies through `internal/egresscore`, supporting PSL-guarded wildcards (`*.example.com` via `golang.org/x/net/publicsuffix`), `denied_hosts` exclusions in both `allowlist` and `public_web` (bare entries deny apex + subdomains), and shared quotas.
  - Sanitized event logs (`GET /composable/workspaces/:id/egress/events` and MCP `sandbox_workspace_egress_events`) preferentially retain denials and wipe automatically on workspace destroy.
- **Automatic slot inheritance**: Hot-attached slots (`browser`, `full`, etc.) inherit `network_policy_ref`, receive an isolated per-slot gateway or UDS bridge, and sever active tunnels immediately on detach or workspace destroy.

### Transport A: Cross-Platform Egress Gateway (`[composable.egress_gateway]`, ADR 0056)

Recommended for **macOS Docker Desktop**, locked `browser` images, and non-proxy-aware CLIs (works identically on Linux and macOS with zero VirtioFS UDS issues, zero `HTTP_PROXY` env vars, and zero `iptables` / `CAP_NET_ADMIN`):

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

- **Isolation mechanics**:
  - Allocates a per-slot `/29` `internal=true` bridge (`sandbox-egnet-*`) and an unprivileged `scratch` gateway (`sandbox-egw-*`, `USER 65532`, `--cap-drop ALL`, read-only rootfs, `net.ipv4.ip_unprivileged_port_start=0`).
  - Serves synthetic DNS (`:53`), transparent HTTP (`:80`), and transparent TLS SNI (`:443`) backed by `internal/egresscore` and `internal/egressproxy` (read-only mounted credentials/CA, zero direct fallback), with graceful `SIGTERM` drain and `Absent` cleanup verification.
- **Explicit exclusivity**: Mutually exclusive with `composable.uds.egress_socket_root`. `uplink_network` must be an explicit operator-owned `bridge` network (verified at startup).
- **Kubernetes reference**: See `deploy/kubernetes/egress-gateway/` (2-Pod per-slot isolation) and `deploy/kubernetes/enterprise/egress-gateway.yaml` (shared-policy tier on unprivileged high ports `5353/8080/8443` with decoupled `listen_address` / `advertised_address`, zero unsafe kubelet sysctls).

### Transport B: Native Linux UDS Egress & Loopback Bridge (`egress_bridge_binary`)

- **Linux same-kernel requirement**: Under `egress_socket_root`, containers remain `NetworkMode = "none"` (`ip route` empty) and egress flows strictly over per-slot UDS via `internal/composable/egress` + `internal/egresscore` (no implicit TCP fallback). On macOS Docker Desktop (VirtioFS), `sandbox serve` and `sandbox doctor` fail fast and recommend `[composable.egress_gateway]`.
- **Transparent loopback bridge**:
  - When `egress_bridge_binary` is set, the host verifies it is a regular executable Linux ELF, bind-mounts it read-only at `/run/sandbox-egress-bridge`, and binds `127.0.0.1:<egress_bridge_port>` before starting the workload.
  - Injects `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy` (`http://127.0.0.1:18080`), `NO_PROXY`/`no_proxy` (`localhost,127.0.0.1,::1`), and `SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock`.
- **Chromium integration**: `profiles/full/entrypoint.sh` (`FULL_ENABLE_CDP=1`) passes `--proxy-server` and `--proxy-bypass-list="<-loopback>;localhost;127.0.0.1"` while leaving locked Provider `profiles/browser/image/publication.go` untouched.

### Quotas, Orphan Sweeping & Fail-Closed Security Floor

<details>
<summary>Per-policy quota bounds, orphan sweeping, Prometheus metrics, and SSRF/proxy defenses</summary>

**Per-policy bounded quotas** (any `[composable.network_policies.<ref>]` entry, enforced identically across both transports via `internal/egresscore`):
- `max_tunnels_per_slot`: `1..256`
- `max_tunnel_bytes_total`: up to `4 GiB`
- `max_slot_bytes_total`: cumulative per slot, up to `64 GiB`
- `max_tunnel_bytes_per_second`: `>= 1024`
- `max_dns_qps`: `1..1000` (`egress_gateway`)
- `max_connect_qps`: `1..1000`
- `idle_timeout_seconds`: `1..600`
- `max_tunnel_duration_seconds`: `1..3600`
- `max_response_bytes`: `1024..512 MiB`
- `timeout_seconds`: `5..60`

**Startup orphan sweeping & telemetry**:
- After startup workspace recovery, the controller sweeps orphaned `sandbox-egw-*` containers and `sandbox-egnet-*` `/29` internal networks owned by this `(namespace, controller_id)` not bound to a recovered slot, leaving other controllers untouched and failing closed if an unmanaged container is attached.
- Audit events strip credentials/URLs/headers, feed per-workspace `EgressEventStore` (`GET /composable/workspaces/:id/egress/events`), and emit low-cardinality Prometheus metrics (`internal/telemetry/egress.go`): `sandbox_egress_connections_total`, `sandbox_egress_active_tunnels`, `sandbox_egress_bytes_total`, `sandbox_egress_quota_exhaustions_total`, `sandbox_egress_audit_dropped_total`.

**Fail-closed SSRF, smuggling & upstream-proxy guarantees**:
- Dynamic domains/IPs in workspace requests and unknown policy refs return `400`; workspaces with a policy never claim stateless WarmPool containers; rejected fail-closed in `application.mode = "production"`.
- Both `allowlist` and `public_web` reject bare IP literals and single-label/reserved internal suffixes (`.localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.cluster.local`, `.svc`, `.onion`, etc.).
- DNS resolves once against blocked CIDRs: RFC1918, loopback, link-local, cloud metadata (`169.254.169.254`), IPv6 ULA, site-local (`fec0::/10`), IPv4-compatible/mapped (`::/96`, `::ffff:0:0:0/96`), and NAT64 (`64:ff9b::/96`).
- Enforces TLS ClientHello SNI matching before dialing upstream, rejects HTTP `Upgrade` and duplicate `Location` smuggling, enforces per-slot/global tunnel limits and idle/lifetime/byte caps, and re-checks HTTP 3xx redirects.
- With `upstream_proxy`: target policy, bare-IP/suffix, and SNI checks still run first; direct fallback is forbidden; SOCKS5 rejects unauthenticated (`0x00`) downgrade when credentials exist; `egress_gateway` rejects loopback upstream addresses and inline URL credentials (requiring `upstream_proxy_credentials_file` and optional `upstream_proxy_ca_file` for `https://`).

</details>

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

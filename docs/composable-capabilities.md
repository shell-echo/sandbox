# Composable Capability Layer (`coding` + `browser` / `desktop` / `vscode` / `jupyter` / Custom)

[简体中文](composable-capabilities.zh-CN.md)

The Local Composable capability layer provides a startup-compiled, runtime-immutable declarative **Capability Registry** where `coding` serves as the lightweight baseline and peer capabilities (`browser`, `desktop`, `vscode`, `jupyter`, and user-declared `[capabilities.<id>]` `exec` or `web-http` capabilities) attach and detach on demand around one persistent **Local Workspace Session**. Browser-facing IDE and custom web capabilities (`vscode` / `code-server`, `jupyter` / `JupyterLab`, and `adapter = "web-http"`) are served through an origin-isolated **Unix Domain Socket (UDS) Web Gateway**.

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
3. **Native Linux Local Docker UDS Boundary**:
   - `vscode` and `jupyter` run with `NetworkMode=none`, read-only rootfs, `--cap-drop ALL`, `no-new-privileges:true`, Docker's default seccomp profile, and a per-slot-generation host UDS directory mounted at `/run/sandbox-cap`.
   - Phase 1 Web IDE UDS support is restricted to **native Linux with a local `unix://` Docker Engine** (macOS/Windows Docker Desktop, remote daemons, and unverified rootless/userns-remap engines fail closed at startup).
   - Host dialing uses `openat(O_DIRECTORY|O_NOFOLLOW)` + `openat(O_PATH|O_NOFOLLOW)` + `fstat(S_IFSOCK, uid)` + `SO_PEERCRED` + container PID-namespace verification to defeat symlink swaps and TOCTOU races.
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
| `POST` | `/composable/workspaces` | `composable:rw` | Create a Workspace with initial slots |
| `GET` | `/composable/workspaces` | `composable:read` | List caller-tenant Workspaces |
| `GET` | `/composable/workspaces/:id` | `composable:read` | Inspect Workspace & slots |
| `POST` | `/composable/workspaces/:id/slots` | `composable:rw` | On-demand attach a capability slot |
| `POST` | `/composable/workspaces/:id/capabilities/:capability/ensure` | `composable:rw` | Idempotent plug-and-play ensure (reuses direct or composite slot, or hot-attaches on demand) |
| `POST` | `/composable/workspaces/:id/exec` | `composable:rw` | Execute bounded command in Workspace (auto-attaching required capability slot if absent) |
| `POST` | `/composable/workspaces/:id/code/contexts` | `composable:rw` | Start persistent sub-5ms stateful Python kernel inside Workspace (auto-attaching slot if absent) |
| `GET` | `/composable/workspaces/:id/code/contexts` | `composable:read` | List active stateful Python contexts for a Workspace |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/execute` | `composable:rw` | Run Python code cell in persistent kernel (preserving variables/imports & rich display data) |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/reset` | `composable:rw` | Restart Workspace Python kernel and clear in-memory state |
| `DELETE` | `/composable/workspaces/:id/code/contexts/:context_id` | `composable:rw` | Terminate and delete a Workspace Python context |
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | Revoke access & destroy a single slot |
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

> **Important**: `DELETE` handlers do **not** read a JSON request body. Always pass `If-Match` and/or `?expected_generation=<n>` on `DELETE` requests so generation preconditions are enforced.

The stdio MCP server (`cmd/mcp-server`) automatically discovers enabled capabilities via `GET /composable/capabilities` and exposes 15 parameterized composable tools (`sandbox_capabilities_list`, `sandbox_workspace_create`, `sandbox_workspace_inspect`, `sandbox_slot_attach`, `sandbox_capability_ensure`, `sandbox_workspace_exec`, `sandbox_workspace_code_context_create`, `sandbox_workspace_code_run`, `sandbox_workspace_code_context_reset`, `sandbox_workspace_code_context_delete`, `sandbox_slot_detach`, `sandbox_snapshot_create`, `sandbox_snapshot_list`, `sandbox_snapshot_restore`, `sandbox_snapshot_delete`) alongside the core instance exec/streaming/stateful-code-interpreter tools. If discovery fails or Composable is disabled, the composable tools are hidden and rejected at call time (fail closed), and backend errors are mapped through a strict allowlist. MCP never exposes long-lived credentials or browser grant issuance.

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

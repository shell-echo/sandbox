# Composable Capability Layer (`coding` + `browser` / `desktop` / `vscode` / `jupyter` / Custom)

[简体中文](composable-capabilities.zh-CN.md)

The Local Composable capability layer provides a startup-compiled, runtime-immutable declarative **Capability Registry** where `coding` serves as the lightweight baseline and peer capabilities (`browser`, `desktop`, `vscode`, `jupyter`, and user-declared `[capabilities.<id>]` `exec` capabilities) attach and detach on demand around one persistent **Local Workspace Session**. Browser-facing IDE capabilities (`vscode` / `code-server` and `jupyter` / `JupyterLab`) are served through an origin-isolated **Unix Domain Socket (UDS) Web Gateway**.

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

Adding a new command-based capability (`adapter = "exec"`) requires only a declarative `[capabilities.<id>]` block in `config.toml` (or an imported internal `blocks/` manifest) with no orchestration code changes.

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
   - Enabling `[composable]` requires `server.api_auth.mode = "bearer_file"` pointing to a private mode-`0600` JSON file containing SHA-256 token digests, subjects, tenants, and scopes (`instances:admin` for host-level `/instances` operators only, plus tenant-scoped `composable:read`, `composable:rw`, `composable:grant`).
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
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | Revoke access & destroy a single slot |
| `POST` | `/composable/workspaces/:id/slots/:slot/grants` | `composable:grant` | Issue one-time browser Grant for a Web slot |
| `DELETE` | `/composable/grants/:id` | `composable:grant` | Immediately revoke Grant & close active WebSockets / HTTP streams |
| `DELETE` | `/composable/workspaces/:id` | `composable:rw` | Destroy Workspace & release storage Session |

Workspace creation and inspection return a monotonic `generation` field and matching `ETag: "<generation>"` header. Optimistic generation preconditions reject stale generations with `409 Conflict` and malformed or conflicting values with `400 Bad Request`:

| Write Operation | `If-Match: "<n>"` | `?expected_generation=<n>` | JSON Body `expected_generation` |
| :--- | :---: | :---: | :---: |
| `POST /composable/workspaces/:id/slots` | Supported | Supported | Supported |
| `DELETE /composable/workspaces/:id/slots/:slot` | Supported | Supported | Not read (ignored) |
| `DELETE /composable/workspaces/:id` | Supported | Supported | Not read (ignored) |

> **Important**: `DELETE` handlers do **not** read a JSON request body. Always pass `If-Match` and/or `?expected_generation=<n>` on `DELETE` requests so generation preconditions are enforced.

The stdio MCP server (`cmd/mcp-server`) automatically discovers enabled capabilities via `GET /composable/capabilities` and exposes 5 parameterized tools (`sandbox_capabilities_list`, `sandbox_workspace_create`, `sandbox_workspace_inspect`, `sandbox_slot_attach`, `sandbox_slot_detach`). If discovery fails or Composable is disabled, these tools are hidden and rejected at call time (fail closed), and backend errors are mapped through a strict allowlist. MCP never exposes long-lived credentials or browser grant issuance.

---

## Python & TypeScript SDK Usage (Zero Dependencies)

Both zero-dependency SDKs (`sdk/python/` and `sdk/typescript/`) expose typed `/composable/*` methods with `ETag` / `If-Match` / `expected_generation` optimistic concurrency control and Grant issuance/revocation:

### Python SDK

```python
from sandbox import SandboxClient

client = SandboxClient(
    endpoint="http://127.0.0.1:8080",
    api_token="<bearer-token>",
)

# 1. Discover enabled capabilities
caps = client.list_capabilities()

# 2. Create a Workspace with the coding baseline and capture its generation/ETag
ws = client.create_workspace("ws-dev-1", ["coding"])

# 3. Hot-attach an optional capability slot with optimistic generation guard
slot = client.attach_slot(
    ws.id,
    "vscode",
    expected_generation=ws.generation,
    if_match=ws.etag,
)

# 4. Issue a one-time browser Grant, then revoke it immediately when done
grant = client.issue_slot_grant(ws.id, "vscode")
print(grant.origin, grant.redeem_url)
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
  expectedGeneration: ws.generation,
  ifMatch: ws.etag,
});

const grant = await client.issueSlotGrant(ws.id, "vscode");
console.log(grant.origin, grant.redeem_url);

await client.revokeGrant(grant.grant_id);
await client.detachSlot(ws.id, "vscode", { ifMatch: ws.etag });
await client.destroyWorkspace(ws.id, { expectedGeneration: ws.generation });
```

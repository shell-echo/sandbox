# DeerFlow Sandbox Integration

[简体中文](deerflow-integration.zh-CN.md)

Use `sandbox` as an isolated container execution backend for **[DeerFlow](https://github.com/bytedance/deer-flow)** with zero DeerFlow source changes.
DeerFlow's `SandboxConfig` dynamically loads custom `SandboxProvider` classes via `sandbox.use`, and `sandbox-sdk` ships a drop-in adapter at `sandbox.deerflow:DeerFlowSandboxProvider`.

## Quick Run

Scaffold a local loopback setup, validate host prerequisites, start `sandbox serve`, and install the Python SDK into DeerFlow's environment:

```bash
go build -o sandbox .
./sandbox quickstart --profile coding-data --out ./local-sandbox
./sandbox doctor --config ./local-sandbox/config.toml
./sandbox serve --config ./local-sandbox/config.toml
```

In DeerFlow's Python virtual environment:

```bash
pip install -e ./sdk/python
```

Then source `./local-sandbox/.env` (`set -a && source ./local-sandbox/.env && set +a`) and merge a template from [`examples/deerflow/`](../examples/deerflow/) into DeerFlow's `config.yaml`.

---

## Choosing a Deployment Profile & Backend

| Scenario | Backend | Recommended Image | Config Template Pair |
| :--- | :--- | :--- | :--- |
| **Production hardened** (`application.mode = "production"`, TLS/mTLS proxy, full DeerFlow 2.x parity) | `instances` | `@sha256:`-pinned `coding-data` (~350–450 MiB) | [`sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) + [`deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml) |
| **Local dev — GUI browser & RFB/WebRTC viewing** (DeerFlow 2.3+) | `composable` | `sandbox/full:local` (~1.7–1.8 GiB) | [`sandbox-full.toml`](../examples/deerflow/sandbox-full.toml) + [`deerflow-full.yaml`](../examples/deerflow/deerflow-full.yaml) |
| **Local dev — headless coding, data, WarmPool & snapshots** | `composable` | `sandbox/coding-data:local` or `sandbox/coding-dev:local` | [`sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) + [`deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) |
| **Quick single-container local starter** | `instances` | `sandbox/full:local` or `sandbox/coding-data:local` | [`sandbox-config.toml`](../examples/deerflow/sandbox-config.toml) + [`deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) |

### Comparing Runtime Images

- **`coding-data`** ([`profiles/coding-data/image`](../profiles/coding-data/image/README.md), `python:3.12-slim-bookworm`, ~350–450 MiB): Debian `glibc` / `manylinux` wheel support with zero Chromium/XFCE/VNC overhead.
  - Preinstalls `bash`, `curl`, `git`, `jq`, `ripgrep`, `unzip`, `zip`, `sqlite3`, `nodejs`, `npm`, `uv`, `pandas`, `matplotlib`, `openpyxl`, `pillow`, `pypdf`, `python-docx`, `python-pptx`, `duckdb`, and `pdfplumber`.
- **`coding-dev`** ([`profiles/coding-dev/image`](../profiles/coding-dev/image/README.md), Alpine 3.24 `musl`, ~226 MiB): Lean CLI coding base when `manylinux` wheels and preinstalled data/document libraries are not needed.
- **`full`** ([`profiles/full`](../profiles/full/README.md), ~1.7–1.8 GiB): Adds visible GUI Chromium CDP + TigerVNC (`Xvnc`) + XFCE4 desktop, plus `ripgrep`, `jq`, `unzip`, `uv`, `512 MiB` `/tmp`, and `64 MiB` projected tmpfs.
- **`coding`** (`profiles/coding`, Alpine 3.24, ~13 MiB): Untouched ultra-minimal baseline.

---

## Recommended Local Dev Setup for DeerFlow 2.3 (Full Interactive Mode)

Merge [`examples/deerflow/deerflow-full.yaml`](../examples/deerflow/deerflow-full.yaml) into the top level of DeerFlow's `config.yaml`.
Use the canonical `sandbox.options:` structure (legacy top-level keys directly under `sandbox:` remain supported for backward compatibility).
Install `sandbox-sdk` in the harness environment and route each `(user_id, thread_id)` scope to a stable provider process.

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  options:
    backend: composable
    endpoint: http://127.0.0.1:8080
    api_token: $SANDBOX_TOKEN
    base_capability: full
    network_policy_ref: public-web
    idle_park_seconds: 120
    sync_thread_data: true
    use_workspace_volume: true
    volume_key_version: v2
    skills_container_path: /mnt/skills
    replicas: 4
    request_timeout: 150
    bash_command_timeout: 120

lead_prompt_overlay:
  append: |
    For browser tasks, use the existing visible Chromium via CDP at
    http://127.0.0.1:9222 inside the sandbox. Reuse the visible tab so
    the user can watch and take over. Do not launch a headless browser,
    close the browser, or expose the debugging port.
    Save deliverables under /mnt/user-data/outputs.
```

### Starting the Local Composable Server

Prepare [`examples/deerflow/sandbox-full.toml`](../examples/deerflow/sandbox-full.toml):

- Create a private mode-`0600` bearer token file following the [example format](../examples/deerflow/sandbox-composable-config.toml).
- Set the token file path and a writable repository state path.
- Provision a dedicated `sandbox-uplink` Docker network and check its subnet for conflicts.
- Keep the control API bound to loopback (`127.0.0.1`).
- Only run trusted code alongside a browser exposed via loopback CDP.

> [!NOTE]
> Local Composable refuses `application.mode = "production"` (ADR 0047/0066). For hardened production deployments, use [Production Deployment (`/instances` + TLS/mTLS)](#production-deployment-instances--tlsmtls).

Build the images, validate, and start:

```bash
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
docker build -t sandbox/coding-data:local profiles/coding-data/image
docker build -t sandbox/full:local profiles/full
docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
docker build -t sandbox/vscode:local profiles/vscode/image
docker build -t sandbox/jupyter:local profiles/jupyter/image
docker network inspect sandbox-uplink >/dev/null || docker network create sandbox-uplink
./sandbox doctor --config examples/deerflow/sandbox-full.toml
./sandbox serve --config examples/deerflow/sandbox-full.toml
```

### Turn Lifecycle & Idle Parking

- **Configuration**: `idle_park_seconds` defaults to `0` (disabled) and accepts any finite non-negative number. Start with `60–300` seconds for interactive threads.
- **On release**: A persistent thread mirrors outputs and workspace files back to the host (via native `/files/archive` when available), then stays running—preserving background processes, browser state, and egress. Parked workspaces still count against `replicas`.
- **On next acquire**: Re-acquiring the same `(user_id, thread_id)` probes the running workspace and copies only new or modified uploads.
- **Eviction & teardown**: Expiry, capacity pressure (oldest first), thread deletion, and provider shutdown destroy parked compute. Anonymous or non-persistent sessions skip parking.
- **Snapshots & uploads**: Auto-snapshots are best effort per release on supported storage; thread deletion skips both write-back and snapshots.
  - Keep the host upload tree authoritative, invoke the upload deletion hook on deletes, and note that mirroring keeps the SDK's size and time limits.

### Optional Web IDE Tools (`vscode` / `jupyter`)

The `full` image preinstalls Pillow, Matplotlib, pandas, openpyxl, pypdf, `uv`, `ripgrep`, `jq`, and `unzip`.
To attach on-demand VS Code or Jupyter Web IDE slots, pick the transport that matches your host:

- **Native Linux with local Docker**: Uses the default `linux_uds` transport (`[composable.uds]` + `[composable.gateway]`).
- **macOS Docker Desktop (or remote Docker / gVisor / Kata)**: Either omit the Web IDE config blocks and image builds, **or** enable cross-kernel tunneling via `[composable.gateway] transport = "docker_exec_mux"` with a static Linux `sandbox-slot-shim` binary.
  - See ADR 0066 and [`docs/capability-plugin-standard.md`](capability-plugin-standard.md#92-web-transport-comparison).

Merge these settings into the matching tables of `sandbox-full.toml`. Allocate at least `6 GiB` of workspace memory quota when running all three slots (`full`, `vscode`, `jupyter`) simultaneously:

```toml
[composable]
enabled = true
slot_idle_ttl_seconds = 600
slot_idle_protected_capabilities = ["full"]

[composable.uds]
socket_root = "/run/sandbox-uds"

[composable.gateway]
enabled = true
host = "127.0.0.1"
port = 8085
base_domain = "localhost"
grant_ttl_seconds = 60
session_ttl_seconds = 3600
# On macOS Docker Desktop / remote Docker / gVisor / Kata, omit [composable.uds] and set:
# transport = "docker_exec_mux"
# slot_shim_binary = "/usr/local/bin/sandbox-slot-shim"

[capabilities.vscode]
enabled = true
image = "sandbox/vscode:local"
workspace_mount_mode = "rw"
supported_access_modes = ["view", "control"]
default_access_mode = "control"
warm_min_ready = 0
warm_max_idle = 0

[capabilities.jupyter]
enabled = true
image = "sandbox/jupyter:local"
workspace_mount_mode = "rw"
supported_access_modes = ["view", "control"]
default_access_mode = "control"
warm_min_ready = 0
warm_max_idle = 0
```

#### Grant Redemption Flow (Trusted Console)

1. Verify user ownership of `sandbox_id` before acting on the active provider.
2. Discover capabilities with `list_capabilities()` and attached slots with `provider.get(sandbox_id).inspect_workspace().slots`.
3. Keep the `show_in_browser` callback open for the tool's lifetime.
4. Confirm `grant.redeem_url` belongs to `grant.origin`, then `POST` JSON `{"grant": token}` from that origin.
5. Keep the resulting `HttpOnly` cookie scoped to that host. Never log a grant token or place it in a URL.

```python
def open_tool(provider, sandbox_id, capability, show_in_browser):
    if capability not in {"vscode", "jupyter"}:
        raise ValueError("unsupported tool")
    provider.ensure_capability(sandbox_id, capability)
    try:
        grant = provider.create_slot_grant(sandbox_id, capability, access_mode="control")
        try:
            show_in_browser(grant.origin, grant.redeem_url, grant.grant_token)
        finally:
            provider.revoke_slot_grant(grant.grant_id)
    finally:
        provider.detach_capability(sandbox_id, capability)
```

Key grant and reclamation rules:

- Both sandbox and provider expose grant methods; `auto_attach=True` runs a generation-checked ensure before issuing a grant.
- `vscode`, `jupyter`, and `full` share the same mounted `/mnt/user-data`.
- Revoke active grants before releasing or parking a workspace.
- To test automatic idle reclamation, omit explicit `detach_capability`. Pinned or active gateway slots are skipped.
- A 120-second workspace park destroys the whole workspace before a 600-second tool TTL fires; keep the workspace active longer if you want to observe tool-only reclamation.

### Viewing Live Sessions

- Prefer [native RFB](../examples/streaming-viewer/README.md) for concurrent production viewers.
- Use WebRTC when clients specifically require a video track.
- Bypass VP8 WebM recording encodes independently and adds CPU overhead even when viewing via RFB.
- See [Docker measurements](deerflow-full-validation.zh-CN.md) for recorded CPU/memory numbers.

---

## Production Deployment (`/instances` + TLS/mTLS)

For production (`application.mode = "production"`), use the hardened **`backend: instances`** path with [`examples/deerflow/sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) and [`examples/deerflow/deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml).

### 1. Build, Push, and Digest-Pin `coding-data`

```bash
docker build -t registry.example.com/sandbox/coding-data:1.0.0 profiles/coding-data/image
docker push registry.example.com/sandbox/coding-data:1.0.0
docker inspect --format='{{index .RepoDigests 0}}' registry.example.com/sandbox/coding-data:1.0.0
```

### 2. Start Hardened `sandbox serve`

The production template configures:

- `application.mode = "production"` and `runtime.driver = "docker"` with a `@sha256:`-pinned `coding-data` image
- `projected_tmpfs_bytes = 67108864` and `projected_mount_path = "/mnt/skills"` (`64 MiB` bounded `nosuid,nodev` tmpfs)
- `repository.driver = "file"`, `server.api.host = "127.0.0.1"`, `server.api_auth.mode = "bearer_file"`, and `composable.enabled = false`

Terminate TLS/mTLS at an operator reverse proxy (Nginx, Envoy, or Caddy) forwarding to `http://127.0.0.1:8080`.
Validate host and UID settings before launching:

```bash
./sandbox doctor --config examples/deerflow/sandbox-production-config.toml
./sandbox serve --config examples/deerflow/sandbox-production-config.toml
```

### 3. Configure DeerFlow with TLS/mTLS (`sandbox.options:`)

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  options:
    backend: instances
    endpoint: https://sandbox-proxy.internal:8443
    api_token: $SANDBOX_TOKEN
    ca_file: /etc/deerflow/certs/sandbox-ca.pem
    client_cert_file: /etc/deerflow/certs/deerflow-client.pem
    client_key_file: /etc/deerflow/certs/deerflow-client.key
    request_timeout: 150
    bash_command_timeout: 120
    sync_thread_data: true
    use_workspace_volume: true
    volume_prefix: df-ws-
    volume_key_version: v2
    skills_container_path: /mnt/skills
    prefer_bash: true
    replicas: 16
    environment:
      PYTHONUNBUFFERED: "1"
```

The SDK builds a verified `ssl.SSLContext` (`TLSv1.2+`, `CERT_REQUIRED`, hostname check enabled) from `ca_file`, `client_cert_file`, and `client_key_file` (or env vars `SANDBOX_CA_FILE`, `SANDBOX_CLIENT_CERT_FILE`, `SANDBOX_CLIENT_KEY_FILE`).

> [!IMPORTANT]
> **Surface Boundaries (ADR 0047 & ADR 0066)**
> - **Production `/instances`**: Supported in `application.mode = "production"` with **full DeerFlow 2.x parity** and all fail-closed guards intact.
>   Includes `/files` & `/files/archive`, bounded `/mnt/skills` tmpfs + atomic skill isolation, async cancel + ADR 0058 process-tree reaping, strict UTF-8 `read_file`, and Debian/glibc `coding-data`.
> - **Local `/composable`**: **Development-only** (`application.mode = "production"` intentionally fails closed per ADR 0047/0066). Use it for local multi-slot development (WarmPool, snapshots, on-demand `browser`/`desktop`/`vscode`/`jupyter`).
> - **Provider `v1` (`providerapi`) & Product `v1alpha1` (`productapi`)**: Locked platform control-plane contracts where an upstream platform owns desired state and authorization (`AGENTS.md`).
>   Neither exposes synchronous inline DeerFlow shell exec or direct file-transfer routes, so they are **not** direct drop-in replacements for DeerFlow's `SandboxProvider`.

---

## Architecture Mapping

| DeerFlow Abstraction | `backend: instances` (Production & Default) | `backend: composable` (Local Multi-Slot Dev) |
| :--- | :--- | :--- |
| `acquire` / `release` | `POST /instances` + `start`/`stop` + `DELETE /instances/:id` | `POST /composable/workspaces` + `DELETE /composable/workspaces/:id?expected_generation=<n>` |
| Recommended image | `coding-data` (`@sha256:`-pinned in prod) or `full` | `coding-data`, `coding-dev` (Alpine 3.24, ~226 MiB), or `full` (GUI) |
| Workspace (`/mnt/user-data/{workspace,uploads,outputs}`) | Per-`(user_id, thread_id)` storage (`docker_volume`, `posix`, or `s3`) | Per-`(user_id, thread_id)` `WorkspaceSession` (`docker_volume` or `posix`), zero-copy shared across slots |
| Skill projection (`/mnt/skills`) | `projected_tmpfs_bytes = 67108864` + `projected_mount_path = "/mnt/skills"` + `PUT .../files/archive?dest=/mnt/skills&replace=...&read_only=true` (`ReadonlyRootfs=true` intact) | `projected_mount_path = "/mnt/skills"` + capability `tmpfs` (`size=64m`) on `coding-dev`/`coding-data`/`full` + `PUT /composable/workspaces/:id/files/archive` |
| `execute_command` & cancel (`supports_command_cancellation`) | `POST /instances/:id/exec` + async `/exec/jobs` with structured `env` and ADR 0058 `SANDBOX_EXEC_TAG` reaping | `POST /composable/workspaces/:id/exec` + async `/exec/jobs` (slot pinned until terminal state; cancel reaps tree) |
| File I/O & mirroring | Binary `GET`/`PUT`/`DELETE /instances/:id/files` & tar `/files/archive` (up to `64 MiB`, `O_NOFOLLOW`, strict UTF-8 `marks_read_failures = True`); exec fallback only on legacy servers or out-of-root paths | Identical native routes under `/composable/workspaces/:id/files` & `/files/archive` with `X-Sandbox-Workspace-Generation` |
| `list_dir` / `glob` / `grep` | Native DeerFlow `remote_list_dir_command` & `remote_search_command` contracts (with standalone fallbacks) | Identical |
| Isolation baseline | Non-root (`1000:1000`), `ReadonlyRootfs=true`, `--cap-drop ALL`, `no-new-privileges`, `NetworkMode=none` (`"isolated"`) | Same + mandatory `bearer_file` scoped auth + optional `[composable.egress_gateway]` (`"restricted"`) |

---

## Step-by-Step Local Setup

### 0. One-Command Local Scaffolding (Recommended)

`sandbox quickstart` detects your runtime (`docker` or `apple_container`), selects OS-compatible workspace storage (`docker_volume`), and generates a loopback `config.toml`, mode-`0600` SHA-256 hashed `secrets/api-tokens.json`, and mode-`0600` `.env`:

```bash
./sandbox quickstart --profile coding-data --out ./local-sandbox
./sandbox doctor --config ./local-sandbox/config.toml
./sandbox serve --config ./local-sandbox/config.toml
```

Useful flags:

- `--mode composable|instances`, `--runtime auto|docker|apple_container`, `--profile coding|coding-dev|coding-data|full`
- `--image <ref>`, `--port <port>`, `--force`
- `--fleet`: enables the optional Solo Fleet Console with a separate hashed admin token

To project DeerFlow skills at `/mnt/skills`, add `projected_mount_path = "/mnt/skills"` under `[runtime.docker]` (or `[runtime.apple_container]`) and configure the capability `tmpfs` entry as shown in [`examples/deerflow/`](../examples/deerflow/).
Source `./local-sandbox/.env` (`set -a && source ./local-sandbox/.env && set +a`), then merge the matching YAML template from [`examples/deerflow/`](../examples/deerflow/) into DeerFlow's `config.yaml`.

### 1. Build a Runtime Image

DeerFlow expects `bash`, `python3`, GNU `find`/`grep`, writable `/mnt/user-data/{workspace,uploads,outputs}`, and `/mnt/skills/{public,custom,legacy,integrations}` owned by the container's non-root user:

```bash
# Headless Debian/glibc data & document runtime (recommended default, ~350-450 MiB):
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Full composite image (visible Chromium CDP + XFCE + TigerVNC RFB, ~1.7-1.8 GiB):
docker build -t sandbox/full:local profiles/full

# Lean Alpine 3.24 CLI runtime (~226 MiB):
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
```

> [!IMPORTANT]
> The local Docker driver always mounts `workspace_volume` with `NoCopy=true`. On newly created named volumes, it prepares ownership (`1000:1000` or the configured container UID/GID) via an unstarted carrier container so non-root writes to `/mnt/user-data` succeed without relying on Docker copy-up.

### 2. Validate & Start `sandbox serve`

```bash
go build -o sandbox .
./sandbox doctor --config examples/deerflow/sandbox-config.toml
./sandbox serve --config examples/deerflow/sandbox-config.toml
```

On macOS with Docker Desktop, set `DOCKER_HOST` if `/var/run/docker.sock` is absent:

```bash
DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" \
  ./sandbox serve --config examples/deerflow/sandbox-config.toml
```

Verify health:

```bash
curl http://127.0.0.1:8080/health
```

### 3. Install `sandbox-sdk` into DeerFlow's Environment

Install the zero-dependency Python SDK into the virtual environment running DeerFlow:

```bash
pip install -e ./sdk/python
```

### 4. Configure DeerFlow (`config.yaml`)

Merge [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) (for `/instances`) or [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) (for `/composable`) into DeerFlow's `config.yaml`:

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  options:
    endpoint: http://127.0.0.1:8080
    request_timeout: 150
    bash_command_timeout: 120
    use_workspace_volume: true
    volume_prefix: df-ws-
    skills_container_path: /mnt/skills
    prefer_bash: true
    replicas: 8
    environment:
      PYTHONUNBUFFERED: "1"
```

---

## Key Capabilities & Contracts

### Native Binary & Tar File Transfer (`/files` & `/files/archive`)

Both `/instances` and `/composable` expose raw-binary single-file and tar/gzip archive HTTP routes backed by raw `ExecAttach` (`execBinaryIO`) running as the container's non-root `uid:gid` inside its live mount namespace.
This works uniformly across Docker volumes, POSIX binds, S3 scratch, and kernel `tmpfs` mounts like `/mnt/skills`—avoiding Docker `CopyToContainer` root and tmpfs limitations.

- **Routes & limits**: `GET`/`PUT`/`DELETE .../files` and `PUT`/`GET .../files/archive`, strictly confined to `/mnt/user-data` and `/mnt/skills`. Supports up to `64 MiB` per file or archive while keeping all JSON routes at `64 KiB`.
- **Tar sanitization & atomic writes**:
  - Host-side sanitization (`archive/tar`) allows only regular files and directories (rejecting symlinks, hardlinks, device nodes, FIFOs, path traversal, and decompression bombs), strips setuid/setgid/sticky bits, and spools uploads before touching the container.
  - Container-side operations walk paths with `O_NOFOLLOW` and use atomic sibling-rename or staging-swap replacement.
- **Strict UTF-8 `read_file`**: `DeerFlowSandbox.marks_read_failures = True`. `read_file()` decodes strictly as UTF-8 (no `errors="replace"` corruption) and re-raises `UnicodeDecodeError`, `FileNotFoundError`, `IsADirectoryError`, `PermissionError`, and `OSError` (`errno.EFBIG` on HTTP `413`).
- **Fallback**: The SDK automatically uses `/files` and `/files/archive` under `/mnt/user-data/...` and `/mnt/skills/...`, falling back to exec only for legacy servers (`404`/`405`/`501`) or paths outside those roots (such as `/tmp/...`).

### Controlled `/mnt/skills` Tmpfs & Skill Isolation (`supports_agent_skill_isolation = True`)

- **Read-only root intact**: `ReadonlyRootfs=true` stays enforced on every container (built-in profiles default to `/mnt/projected`).
  - For `/instances`: set `runtime.docker.projected_mount_path = "/mnt/skills"` and `runtime.docker.projected_tmpfs_bytes = 67108864`.
  - For `/composable`: also override capability `tmpfs` with `"/mnt/skills": "rw,nosuid,nodev,size=64m,mode=0755"` on `coding-dev`, `coding-data`, and `full` (see [`examples/deerflow/`](../examples/deerflow/)).
- **Thread-policy awareness on `acquire()`**: If `paths.thread_skills_view_dir(...)` exists on the host, the provider skips uploading unrestricted shared skills.
  - Otherwise it packs shared projections into one POSIX tar and uploads via `PUT .../files/archive?dest=/mnt/skills&replace=public,custom,legacy,integrations&read_only=true`.
- **Atomic `sync_agent_skills()`**: Runs serialized per sandbox, packs all four categories (`public`, `custom`, `legacy`, `integrations`, dereferencing only validated intra-category regular-file symlinks), and atomically replaces them in one request with `read_only=true`.
  - **Fails closed** with `RuntimeError` on any HTTP or archive error (including `403` when `/mnt/skills` is not mounted writable).

### Active Command Cancellation & ADR 0058 Process-Tree Reaping

- `DeerFlowSandbox.supports_command_cancellation = True` on both `backend: instances` (`/instances/:id/exec/jobs`) and `backend: composable` (`/composable/workspaces/:id/exec/jobs`).
- Implemented via `execute_command_in_scope`, `request_command_cancel` (non-blocking), `cancel_command_scope` (bounded synchronous), and `release_command_scope`.
- Composable async jobs pin their slot until terminal state so idle reclamation cannot reap an active slot mid-job.
- Every Docker exec injects a unique `SANDBOX_EXEC_TAG` (ADR 0058). On timeout or cancellation, the Docker driver sweeps and terminates the entire tagged process tree (`SIGTERM` → bounded grace → `SIGKILL`) before returning.

### Cold-Start `supports_isolated_bash` Preload Guidance

- `DeerFlowSandboxProvider.supports_isolated_bash = True` is set directly on the class `__dict__`, and `import sandbox.deerflow` performs zero I/O (<15 ms). The SDK never installs global `.pth` side-effect hooks.
- If your DeerFlow Gateway inspects provider capabilities before the first `acquire()`, preload `import sandbox.deerflow` at Gateway startup (or register `sandbox.deerflow:DeerFlowSandboxProvider` in upstream `deerflow/sandbox/catalog.py`).

### `sandbox doctor` POSIX UID Alignment Check

- When `workspace_storage.mode` is `"posix"` (or `"s3"`), `./sandbox doctor --config <file>` checks that `runtime.docker.user` matches writable host directory ownership / `sandbox serve` process UID and emits an actionable `fail` on mismatch.
- When `composable.enabled = true` with `workspace_storage.mode = "posix"`, it also checks `composable.default_workload_user == runtime.docker.user`.
- On **macOS Docker Desktop** (where host UIDs typically differ from container `1000:1000`), use `workspace_storage.mode = "docker_volume"`.

---

## Configuration Options

Resolution precedence: **explicit Python kwarg > `sandbox.options.<key>` > legacy top-level `sandbox.<key>` > environment variable > default**.
Canonical DeerFlow 2.x configs place provider options under `sandbox.options:`:

| Option | Default | Description |
| :--- | :--- | :--- |
| `use` (under `sandbox:`) | — | Must be `sandbox.deerflow:DeerFlowSandboxProvider` (or alias `sandbox.deerflow:ShellEchoSandboxProvider`). |
| `backend` | `instances` | `instances` (dev & `application.mode = "production"`) or `composable` (local dev `/composable/workspaces`). |
| `endpoint` | `$SANDBOX_URL` / `http://127.0.0.1:8080` | Base URL of `sandbox serve` or an HTTPS/mTLS reverse proxy. |
| `api_token` | `$SANDBOX_TOKEN` / unset | Bearer token (`Authorization: Bearer ...`) for `bearer_file` auth or an authenticating proxy. |
| `ca_file` | `$SANDBOX_CA_FILE` / unset | Optional PEM CA bundle for verifying HTTPS proxies (`TLSv1.2+`, `CERT_REQUIRED`, hostname check). |
| `client_cert_file` | `$SANDBOX_CLIENT_CERT_FILE` / unset | Optional PEM client certificate for mTLS to an HTTPS proxy. |
| `client_key_file` | `$SANDBOX_CLIENT_KEY_FILE` / unset | Optional PEM client private key paired with `client_cert_file`. |
| `skills_container_path` | `/mnt/skills` | Container mount path for projected skills (`public`, `custom`, `legacy`, `integrations`). |
| `base_capability` | `coding-dev` | `composable` only. Primary slot: `coding-data` (glibc data/doc), `coding-dev` (Alpine CLI), or `full` (GUI). |
| `initial_capabilities` | `[]` | `composable` only. Extra capabilities attached alongside `base_capability` on workspace creation. |
| `warm_capability` | unset | `composable` only. WarmPool-backed stateless capability ID (e.g. `coding-dev-warm`) for fast ephemeral checkouts. |
| `prefer_warm_for_ephemeral` | `true` | `composable` only. Routes ephemeral (`use_workspace_volume=false` or anonymous) acquires to `warm_capability`. |
| `auto_snapshot_on_release` | `false` | `composable` only. Best-effort checkpoint snapshot before parking or destroying a workspace (never blocks teardown). |
| `adopt_existing_workspace` | `false` | `composable` only. Fail-closed by default so multi-process providers never hijack another live workspace on `409 already_exists`. Enable only for single-owner post-crash adoption. |
| `network_policy_ref` | unset | `composable` only. Predefined outbound policy from `[composable.network_policies.<ref>]` (requires `[composable.egress_gateway]`). Sets `sandbox_network_mode()` to `"restricted"` instead of `"isolated"`. |
| `idle_park_seconds` | `0` | Idle park TTL in seconds for persistent threads (`60–300` recommended interactively; `0` disables). |
| `sync_thread_data` | `true` | Restores host thread uploads on acquire and mirrors outputs/workspace changes on release (prefers `/files/archive`). |
| `request_timeout` | `60` | Base HTTP timeout in seconds (keep `>= bash_command_timeout + 15`; `SandboxClient.exec_command` also raises per-exec timeout automatically). |
| `bash_command_timeout` | `120` | Per-command timeout in seconds (clamped to exec max `300`). |
| `environment` | `{}` | Default POSIX environment variables injected into every command execution. |
| `use_workspace_volume` | `true` | Mounts a deterministic per-`(user_id, thread_id)` persistent workspace at `/mnt/user-data`. |
| `volume_prefix` | `df-ws-` | Prefix for named workspace volumes (`[A-Za-z0-9._-]{1,32}`). |
| `volume_key_version` | `v1` | `v1` keeps legacy 64-bit `user_id:thread_id` names; `v2` uses length-prefixed encoding + 128-bit digest to avoid delimiter ambiguity (recommended for new installs; migrate before switching). Anonymous sessions always hash a full UUIDv4. |
| `workspace_busy_retries` | `3` | Bounded retries on HTTP `409 instance.workspace_busy` while a prior release finishes flushing. |
| `workspace_busy_backoff` | `0.5` | Base backoff in seconds between `workspace_busy` retries. |
| `prefer_bash` | `true` | Runs commands via `/bin/bash -c` when available, falling back to `/bin/sh -c`. |
| `replicas` | unset | Optional maximum concurrent active sandboxes tracked by this provider process. |

---

## Known Boundaries & Verification

- **Air-gapped by default**: Both `/instances` and `/composable` default to `NetworkMode=none` (`sandbox_network_mode() == "isolated"`).
  - In `composable` mode, enable `[composable.egress_gateway]` + `[composable.network_policies.<ref>]` (ADR 0056) and pass `network_policy_ref` for controlled outbound access (`"restricted"`).
- **Exec vs. file-route bounds**: Synchronous `exec` caps commands at `32 KiB`, captured stdout/stderr at `256 KiB`, env vars at `64` (`32 KiB` total), and timeout at `300s`. Large binary or multi-file transfers use `/files` and `/files/archive` (up to `64 MiB`).
- **Workspace retention & S3 storage**: With parking disabled, `release()` removes the container while keeping `/mnt/user-data` in the configured backend (`docker_volume`, `posix`, or `s3`).
  - For `s3` snapshot mode, raise `request_timeout` for hydrate/flush latency and see [Local Workspace Storage](workspace-storage.md) for symlink limits, CAS delete protection (`409 instance.workspace_protected`), and retention guidance.
- **Verification & benchmarks**: Run the zero-dependency Python SDK tests and the reproducible DeerFlow benchmark suite (see [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) and [`docs/deerflow-benchmark-report.zh-CN.md`](deerflow-benchmark-report.zh-CN.md)):

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests
./benchmarks/run-deerflow-benchmark.sh
```

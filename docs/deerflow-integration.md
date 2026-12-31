# DeerFlow Sandbox Integration

[简体中文](deerflow-integration.zh-CN.md)

`sandbox` can serve directly as an isolated execution backend for **[DeerFlow](https://github.com/bytedance/deer-flow)** without modifying DeerFlow's source code. DeerFlow's `SandboxConfig` dynamically loads custom `SandboxProvider` classes via `sandbox.use`, and the `sandbox-sdk` Python package ships a drop-in adapter at `sandbox.deerflow:DeerFlowSandboxProvider`.

## Choosing a Deployment Profile & Backend

| Scenario | Recommended Backend | Recommended Image | Template Pair |
| :--- | :--- | :--- | :--- |
| **Production hardened deployment** (`application.mode = "production"`, TLS/mTLS proxy, full DeerFlow 2.x parity) | `instances` | `@sha256:`-pinned `coding-data` (`profiles/coding-data/image`, Debian/glibc, ~350–450 MiB) | [`sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) + [`deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml) |
| **Local dev — GUI browser & live RFB/WebRTC viewing** (DeerFlow 2.3+) | `composable` | `sandbox/full:local` (`profiles/full`, ~1.7–1.8 GiB) | [`sandbox-full.toml`](../examples/deerflow/sandbox-full.toml) + [`deerflow-full.yaml`](../examples/deerflow/deerflow-full.yaml) |
| **Local dev — headless coding / data / WarmPool / snapshots** | `composable` | `sandbox/coding-data:local` (Debian/glibc data/doc stack) or `sandbox/coding-dev:local` (Alpine 3.24 CLI, ~226 MiB) | [`sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) + [`deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) |
| **Quick single-container local starter** | `instances` | `sandbox/full:local` or `sandbox/coding-data:local` | [`sandbox-config.toml`](../examples/deerflow/sandbox-config.toml) + [`deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) |

> [!NOTE]
> **`coding-data` vs. `coding-dev` vs. `full`**:
> - **`coding-data`** (`profiles/coding-data/image`, `python:3.12-slim-bookworm`, ~350–450 MiB) delivers native Debian `glibc` / `manylinux` Python wheel compatibility plus preinstalled `bash`, `curl`, `git`, `jq`, `ripgrep`, `unzip`, `zip`, `sqlite3`, `nodejs`, `npm`, `uv`, `pandas`, `matplotlib`, `openpyxl`, `pillow`, `pypdf`, `python-docx`, `python-pptx`, `duckdb`, and `pdfplumber` with zero Chromium/XFCE/VNC overhead.
> - **`coding-dev`** (`profiles/coding-dev/image`, Alpine 3.24 `musl`, ~226 MiB) is the leaner CLI coding base when `manylinux` wheels and preinstalled data/document libraries are not needed.
> - **`full`** (`profiles/full`, ~1.7–1.8 GiB) adds visible GUI Chromium CDP + TigerVNC (`Xvnc`) + XFCE4 desktop (plus `ripgrep`, `jq`, `unzip`, `uv`, `512 MiB` `/tmp`, and `64 MiB` projected tmpfs).
> - **`coding`** (`profiles/coding`, Alpine 3.24, ~13 MiB) remains the untouched ultra-minimal baseline.

---

## Recommended Local Dev Setup for DeerFlow 2.3 (Full Interactive Mode)

Merge [the full example](../examples/deerflow/deerflow-full.yaml) into the top level of DeerFlow's `config.yaml` using the canonical `sandbox.options:` structure (legacy top-level keys directly under `sandbox:` remain supported for backward compatibility). Install this repository's Python SDK in the harness environment and use a stable provider process for each scope. No DeerFlow core changes are needed.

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

Use [sandbox-full.toml](../examples/deerflow/sandbox-full.toml) with a private mode-0600 bearer file in the [example format](../examples/deerflow/sandbox-composable-config.toml). Set its path and the writable repository path, provision a dedicated uplink, and check the subnet for overlap. Keep the control API on loopback. Local Composable refuses `application.mode = "production"` (ADR 0047/0066); for hardened production deployments, see [Production Deployment (`/instances` + TLS/mTLS)](#production-deployment-instances--tlsmtls) below. Only trusted code should share a slot with a browser accessible via loopback CDP.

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

**Turn lifecycle.** `idle_park_seconds` defaults to 0 and accepts finite non-negative numbers. Start with 60–300 seconds. A persistent thread returns outputs and workspace files to the host on release (using native `/files/archive` when available), then keeps running, including background processes, browser state, and egress. It counts against `replicas`. The next acquire for the same user and thread probes the workspace and copies new or changed uploads. Expiry, capacity pressure (oldest first), thread deletion, and shutdown destroy parked compute. Anonymous or nonpersistent sessions skip parking. Snapshots are best effort per release on supported storage. Thread deletion skips write-back and snapshots. Keep the host upload tree authoritative and invoke the upload deletion hook when deleting a file. Host mirroring retains the SDK's existing size and time limits.

**Optional Web IDE tools (`vscode` / `jupyter`).** The `full` image includes Pillow, Matplotlib, pandas, openpyxl, pypdf, `uv`, `ripgrep`, `jq`, and `unzip`. For VS Code and Jupyter Web IDE slots:
- **Native Linux with local Docker**: uses the default `linux_uds` transport (`[composable.uds]` + `[composable.gateway]`).
- **macOS Docker Desktop (and remote Docker / gVisor / Kata)**: either omit the last four tables and web image builds, **or** enable cross-kernel Web IDE tunneling via `[composable.gateway] transport = "docker_exec_mux"` with a static Linux `sandbox-slot-shim` binary (ADR 0066; see [`docs/capability-plugin-standard.md`](capability-plugin-standard.md#92-web-transport-comparison)).

Merge these keys into the matching tables in the full config and allow at least 6 GiB of workspace memory quota when running all three slots simultaneously:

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

In a trusted console, use the active provider and sandbox ID after checking ownership. `list_capabilities()` lists enabled definitions. Use `provider.get(sandbox_id).inspect_workspace().slots` for attached slots. The callback below must stay open for the lifetime of the tool. Validate that the redemption URL belongs to the issued origin, then POST JSON `{"grant": token}` there from that origin. Keep the resulting HttpOnly cookie scoped to that host. Never log a token or place it in a URL.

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

Both sandbox and provider expose grant methods. `auto_attach=True` performs a generation-checked ensure before issuance. Both tools share the same mounted `/mnt/user-data`. Revoke grants before release, including when parking. To rely on automatic reclamation, omit explicit detach. The service skips pinned or active gateway slots. A 120-second park can destroy the entire workspace before the 600-second tool timer. Use a longer-lived active workspace to observe tool-only reclamation.

**Viewing.** Prefer [native RFB](../examples/streaming-viewer/README.md) for concurrent production viewers. WebRTC is useful for video clients. Independent VP8 WebM recording adds CPU even with RFB. See [Docker measurements](deerflow-full-validation.zh-CN.md).

---

## Production Deployment (`/instances` + TLS/mTLS)

For production deployments (`application.mode = "production"`), use the hardened **`backend: instances`** path paired with [`examples/deerflow/sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) and [`examples/deerflow/deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml):

1. **Build, push, and digest-pin `coding-data`**:
   ```bash
   docker build -t registry.example.com/sandbox/coding-data:1.0.0 profiles/coding-data/image
   docker push registry.example.com/sandbox/coding-data:1.0.0
   docker inspect --format='{{index .RepoDigests 0}}' registry.example.com/sandbox/coding-data:1.0.0
   ```
2. **Start hardened `sandbox serve`**:
   - Runs `application.mode = "production"`, `runtime.driver = "docker"`, `@sha256:`-pinned `coding-data`, `projected_tmpfs_bytes = 67108864` with `projected_mount_path = "/mnt/skills"` (64 MiB bounded `nosuid,nodev` projected tmpfs), `repository.driver = "file"`, `server.api.host = "127.0.0.1"`, `server.api_auth.mode = "bearer_file"`, and `composable.enabled = false`.
   - Terminate TLS/mTLS at an operator reverse proxy (Nginx/Envoy/Caddy) forwarding to `http://127.0.0.1:8080`.
   - Validate host/UID configuration before launch:
     ```bash
     ./sandbox doctor --config examples/deerflow/sandbox-production-config.toml
     ./sandbox serve --config examples/deerflow/sandbox-production-config.toml
     ```
3. **Configure DeerFlow with TLS/mTLS (`sandbox.options:`)**:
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
   The SDK constructs a verified `ssl.SSLContext` (`TLSv1.2+`, `CERT_REQUIRED`, hostname verification enabled) from `ca_file`, `client_cert_file`, and `client_key_file` (also configurable via `SANDBOX_CA_FILE`, `SANDBOX_CLIENT_CERT_FILE`, `SANDBOX_CLIENT_KEY_FILE`).

> [!IMPORTANT]
> **Honest Surface Boundaries (ADR 0047 & ADR 0066)**:
> - **Production `/instances`**: Supported in `application.mode = "production"` with **full DeerFlow 2.x parity** (native binary/tar `/files` & `/files/archive`, bounded `/mnt/skills` projected tmpfs + atomic skill isolation, async command cancellation + ADR 0058 process-tree reaping, strict UTF-8 `read_file`, and Debian/glibc `coding-data`) without weakening any production fail-closed guard.
> - **Local `/composable`**: Remains **development-only** (`application.mode = "production"` intentionally fails closed per ADR 0047/0066). Use `/composable` for local multi-slot development (WarmPool, snapshots, on-demand `browser`/`desktop`/`vscode`/`jupyter` slots).
> - **Provider `v1` (`providerapi`) & Product `v1alpha1` (`productapi`)**: Locked platform control-plane contracts where an upstream platform owns desired state and authorization (`AGENTS.md`). Neither exposes synchronous inline DeerFlow shell exec or direct file-transfer routes, so they are **not** direct drop-in replacements for DeerFlow's `SandboxProvider`.

---

## Architecture Mapping

| DeerFlow Abstraction | `backend: instances` (Production & Default) | `backend: composable` (Local Multi-Slot Dev) |
| :--- | :--- | :--- |
| `SandboxProvider.acquire` / `release` | `POST /instances` + `start` / `stop` + `DELETE /instances/:id` | `POST /composable/workspaces` + `DELETE /composable/workspaces/:id?expected_generation=<n>` |
| Recommended image | `sandbox/coding-data:local` (or `@sha256:`-pinned in prod) / `sandbox/full:local` | `sandbox/coding-data:local` (glibc data/doc), `sandbox/coding-dev:local` (Alpine 3.24, ~226 MiB), or `sandbox/full:local` (GUI) |
| Thread workspace (`/mnt/user-data/{workspace,uploads,outputs}`) | Per-`(user_id, thread_id)` workspace storage (`docker_volume`, `posix`, or `s3`) mounted at `/mnt/user-data` | Per-`(user_id, thread_id)` `WorkspaceSession` (`docker_volume` or `posix`), shared zero-copy across slots |
| Agent skill projection (`/mnt/skills`) | Opt-in `runtime.docker.projected_tmpfs_bytes = 67108864` + `runtime.docker.projected_mount_path = "/mnt/skills"` (`ReadonlyRootfs=true` intact) + `PUT /instances/:id/files/archive?dest=/mnt/skills&replace=public,custom,legacy,integrations&read_only=true` | `runtime.docker.projected_mount_path = "/mnt/skills"` + capability `tmpfs` override `"/mnt/skills": "rw,nosuid,nodev,size=64m,mode=0755"` on `coding-dev`, `coding-data`, `full` + `PUT /composable/workspaces/:id/files/archive` |
| `Sandbox.execute_command` & active cancellation (`supports_command_cancellation = True`) | `POST /instances/:id/exec` and async `/instances/:id/exec/jobs` (start/poll/stream/cancel) with structured `env` and ADR 0058 `SANDBOX_EXEC_TAG` process-tree reaping | `POST /composable/workspaces/:id/exec` and async `/composable/workspaces/:id/exec/jobs` (slot pinned until terminal state; cancel reaps tagged process tree) |
| `Sandbox.write_file` / `update_file` / `read_file` / `download_file` & thread mirroring | Native binary `GET`/`PUT`/`DELETE /instances/:id/files` and tar `PUT`/`GET /instances/:id/files/archive` (up to `64 MiB`, host-sanitized tar, container-side `O_NOFOLLOW` atomic ops); strict UTF-8 `read_file` (`marks_read_failures = True`); falls back to exec only on legacy servers or paths outside `/mnt/user-data` & `/mnt/skills` | Identical native binary/tar routes under `/composable/workspaces/:id/files` and `/files/archive` with generation fencing (`X-Sandbox-Workspace-Generation`) |
| `Sandbox.list_dir` / `glob` / `grep` | Native DeerFlow `remote_list_dir_command` & `remote_search_command` contracts (with compliant standalone fallbacks) | Identical |
| Isolation baseline | Non-root (`1000:1000`), `ReadonlyRootfs=true`, `--cap-drop ALL`, `no-new-privileges`, `NetworkMode=none` (`sandbox_network_mode() == "isolated"`) | Same + mandatory `bearer_file` scoped auth + optional `[composable.egress_gateway]` (`sandbox_network_mode() == "restricted"`) |

---

## Quick Start (Local Development)

### 0. One-Command Local Scaffolding (Recommended)

Generate a complete loopback-only `config.toml`, mode-`0600` SHA-256 hashed `secrets/api-tokens.json`, and mode-`0600` `.env` with automatic runtime detection (`docker` or `apple_container`) and OS-aware workspace storage (`docker_volume`):

```bash
./sandbox quickstart --profile coding-data --out ./local-sandbox
./sandbox doctor --config ./local-sandbox/config.toml
./sandbox serve --config ./local-sandbox/config.toml
```

Optional flags: `--mode composable|instances`, `--runtime auto|docker|apple_container`, `--profile coding|coding-dev|coding-data|full`, `--image <ref>`, `--port <port>`, `--fleet` (enables the optional Solo Fleet Console with a separate hashed admin token), and `--force`. To project DeerFlow skills at `/mnt/skills`, add `projected_mount_path = "/mnt/skills"` under `[runtime.docker]` (or `[runtime.apple_container]`) and configure the capability `tmpfs` entry as shown in [`examples/deerflow/`](../examples/deerflow/). Source `./local-sandbox/.env` (`set -a && source ./local-sandbox/.env && set +a`) and merge the matching DeerFlow YAML snippet from [`examples/deerflow/`](../examples/deerflow/) into DeerFlow's `config.yaml`.

### 1. Build a Runtime Image

DeerFlow agents expect `bash`, `python3`, GNU `find`/`grep`, writable `/mnt/user-data/{workspace,uploads,outputs}`, and `/mnt/skills/{public,custom,legacy,integrations}` owned by the container's non-root user. Build the image that fits your workload:

```bash
# Headless Debian/glibc data & document runtime (recommended default, ~350-450 MiB):
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Full composite image (adds visible Chromium CDP + XFCE + TigerVNC RFB, ~1.7-1.8 GiB):
docker build -t sandbox/full:local profiles/full

# Lean Alpine 3.24 CLI runtime (~226 MiB):
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
```

> [!IMPORTANT]
> The local Docker driver always mounts `workspace_volume` with `NoCopy=true` and automatically prepares ownership on freshly created named volumes (`1000:1000` or the configured container UID/GID) via an unstarted carrier container so non-root writes to `/mnt/user-data` succeed without relying on Docker copy-up.

### 2. Validate & Start `sandbox serve`

```bash
go build -o sandbox .
./sandbox doctor --config examples/deerflow/sandbox-config.toml
./sandbox serve --config examples/deerflow/sandbox-config.toml
```

On macOS with Docker Desktop, point `DOCKER_HOST` to your user Docker socket if `/var/run/docker.sock` is absent:

```bash
DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" \
  ./sandbox serve --config examples/deerflow/sandbox-config.toml
```

Verify health:

```bash
curl http://127.0.0.1:8080/health
```

### 3. Install `sandbox-sdk` into DeerFlow's Environment

Install the zero-dependency Python SDK into the same Python virtual environment that runs DeerFlow:

```bash
pip install -e ./sdk/python
```

### 4. Configure DeerFlow (`config.yaml`)

Merge [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) (for `/instances`) or [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) (for `/composable`) into your DeerFlow `config.yaml`:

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

### Native Binary & Tar Archive File Transfer (`/files` & `/files/archive`)

Both `/instances` and `/composable` expose native raw-binary single-file and tar/gzip archive HTTP routes backed by raw `ExecAttach` (`execBinaryIO`) running as the container's non-root `uid:gid` inside its live mount namespace (working identically across Docker volumes, POSIX binds, S3 scratch, and kernel `tmpfs` mounts like `/mnt/skills` without Docker `CopyToContainer` root/tmpfs limitations):

- **Routes**: `GET`/`PUT`/`DELETE .../files` and `PUT`/`GET .../files/archive` (confined strictly to `/mnt/user-data` and `/mnt/skills`, up to `64 MiB` per file/archive while keeping all JSON endpoints at `64 KiB`).
- **Safety & zero-mutation-on-error**: Host-side tar sanitization (`archive/tar`) allows only regular files and directories (rejecting symlinks, hardlinks, device nodes, FIFO, traversal, and decompression bombs), strips setuid/setgid/sticky bits, and spools uploads before touching the container; container-side writes/extracts walk paths with `O_NOFOLLOW` and perform atomic sibling-rename or staging-swap replacement.
- **Strict UTF-8 `read_file`**: `DeerFlowSandbox.marks_read_failures = True`. `read_file()` decodes bytes strictly as UTF-8 (no `errors="replace"` corruption) and re-raises `UnicodeDecodeError`, `FileNotFoundError`, `IsADirectoryError`, `PermissionError`, and `OSError` (`errno.EFBIG` on HTTP `413`).
- **Compatibility**: The Python SDK automatically uses `/files` and `/files/archive` for `/mnt/user-data/...` and `/mnt/skills/...` and falls back to exec only when talking to legacy servers (`404`/`405`/`501`) or targeting paths outside those roots (such as `/tmp/...`).

### Controlled `/mnt/skills` Tmpfs & Skill Isolation (`supports_agent_skill_isolation = True`)

- `ReadonlyRootfs=true` stays enforced on every container. Built-in profiles mount `/mnt/projected` by default; for DeerFlow, configure `runtime.docker.projected_mount_path = "/mnt/skills"` alongside `runtime.docker.projected_tmpfs_bytes = 67108864` on `/instances` (or override capability `tmpfs` with `"/mnt/skills": "rw,nosuid,nodev,size=64m,mode=0755"` on `coding-dev`, `coding-data`, and `full` as in [`examples/deerflow/`](../examples/deerflow/)).
- On `acquire()`, `DeerFlowSandboxProvider` checks whether a thread-scoped policy view directory (`paths.thread_skills_view_dir(...)`) exists on the host and skips uploading unrestricted shared skills when present; otherwise it packs shared projections into one POSIX tar and uploads via `PUT .../files/archive?dest=/mnt/skills&replace=public,custom,legacy,integrations&read_only=true`.
- `sync_agent_skills()` runs serialized per sandbox, packs all 4 categories (`public`, `custom`, `legacy`, `integrations`, dereferencing only validated intra-category regular-file symlinks), atomically replaces them in one HTTP request with `read_only=true`, and **fails closed** by raising `RuntimeError` on any HTTP or archive error (including `403` if `/mnt/skills` is not mounted writable).

### Active Command Cancellation & ADR 0058 Process-Tree Reaping

- `DeerFlowSandbox.supports_command_cancellation = True` on **both** `backend: instances` (`/instances/:id/exec/jobs`) and `backend: composable` (`/composable/workspaces/:id/exec/jobs`).
- Wired through `execute_command_in_scope`, `request_command_cancel` (non-blocking), `cancel_command_scope` (bounded synchronous cancellation), and `release_command_scope`. Composable async jobs keep their slot pinned until terminal state so idle reclamation cannot reap a slot mid-job.
- Every Docker exec is tagged with a unique `SANDBOX_EXEC_TAG` (ADR 0058). On timeout or explicit cancellation, the Docker driver actively sweeps and terminates the entire tagged process tree (`SIGTERM` → bounded grace → `SIGKILL`) before returning.

### Cold-Start `supports_isolated_bash` Preload Guidance

- `DeerFlowSandboxProvider.supports_isolated_bash = True` is declared on the class `__dict__`, and `import sandbox.deerflow` performs zero I/O (<15 ms). The SDK intentionally does **not** install global `.pth` side-effect hooks.
- If your DeerFlow Gateway checks provider capabilities before the first `acquire()`, preload `import sandbox.deerflow` during Gateway startup (or register `sandbox.deerflow:DeerFlowSandboxProvider` in upstream `deerflow/sandbox/catalog.py`) so cold-start discovery observes `supports_isolated_bash = True` immediately.

### `sandbox doctor` POSIX UID Alignment Check

- When `workspace_storage.mode` is `"posix"` (or `"s3"`), `./sandbox doctor --config <file>` verifies that `runtime.docker.user` matches writable host directory ownership / `sandbox serve` process UID and emits an actionable `fail` diagnostic on mismatch.
- When `composable.enabled = true` with `workspace_storage.mode = "posix"`, `sandbox doctor` additionally verifies that `composable.default_workload_user == runtime.docker.user`.
- On **macOS Docker Desktop** (where host UIDs typically differ from container `1000:1000`), use `workspace_storage.mode = "docker_volume"`.

---

## Configuration Options

Options are resolved in strict precedence order: **explicit Python kwarg > `sandbox.options.<key>` > legacy top-level `sandbox.<key>` > environment variable > default**. Canonical DeerFlow 2.x configs place provider options under `sandbox.options:`:

| Option | Default | Description |
| :--- | :--- | :--- |
| `use` (top-level under `sandbox:`) | — | Must be `sandbox.deerflow:DeerFlowSandboxProvider` (or alias `sandbox.deerflow:ShellEchoSandboxProvider`). |
| `backend` | `instances` | Execution backend: `instances` (`/instances` API; supported in both development and `application.mode = "production"`) or `composable` (local dev `/composable/workspaces` with `coding-dev`/`coding-data`/`full`, WarmPool, on-demand slots, and snapshots). |
| `endpoint` | `$SANDBOX_URL` or `http://127.0.0.1:8080` | Base URL of `sandbox serve` (or HTTPS/mTLS reverse proxy). |
| `api_token` | `$SANDBOX_TOKEN` or unset | Bearer token sent via `Authorization: Bearer ...` when `[server.api_auth] mode = "bearer_file"` (or an authenticating reverse proxy) is enabled. |
| `ca_file` | `$SANDBOX_CA_FILE` or unset | Optional PEM CA bundle path for verifying HTTPS proxy certificates (`TLSv1.2+`, `CERT_REQUIRED`, hostname check enabled). |
| `client_cert_file` | `$SANDBOX_CLIENT_CERT_FILE` or unset | Optional PEM client certificate path for mTLS authentication to an HTTPS reverse proxy. |
| `client_key_file` | `$SANDBOX_CLIENT_KEY_FILE` or unset | Optional PEM client private key path paired with `client_cert_file`. |
| `skills_container_path` | `/mnt/skills` | Container mount path for projected DeerFlow agent skills (`public`, `custom`, `legacy`, `integrations`). |
| `base_capability` | `coding-dev` | `composable` mode only; primary execution slot (`coding-data` for headless Debian/glibc data/doc tasks, `coding-dev` for lean Alpine CLI, `full` for visible browser/desktop). |
| `initial_capabilities` | `[]` | `composable` mode only; optional extra capabilities attached alongside `base_capability` on workspace creation. |
| `warm_capability` | unset | `composable` mode only; optional server-side WarmPool-backed stateless capability ID (e.g. `coding-dev-warm`) for fast ephemeral checkouts. |
| `prefer_warm_for_ephemeral` | `true` | `composable` mode only; routes ephemeral (`use_workspace_volume=false` or anonymous) acquires to `warm_capability` when configured. |
| `auto_snapshot_on_release` | `false` | `composable` mode only; best-effort checkpoint snapshot before parking or destroying a workspace (never blocks teardown). |
| `adopt_existing_workspace` | `false` | `composable` mode only; defaults to fail-closed (`false`) so multi-process providers sharing a tenant never hijack another live provider's workspace on `409 already_exists`. Opt in (`true`) only for single-owner deployments wanting post-crash adoption. |
| `network_policy_ref` | unset | `composable` mode only; optional operator-predefined outbound network policy name from `[composable.network_policies.<ref>]` (requires `[composable.egress_gateway]`). When set, `sandbox_network_mode()` returns `"restricted"`; otherwise `"isolated"` (`NetworkMode=none`). |
| `idle_park_seconds` | `0` | Optional idle park TTL in seconds for persistent threads (`60–300` recommended for interactive sessions; `0` disables parking). |
| `sync_thread_data` | `true` | Restores host thread uploads on acquire and mirrors outputs/workspace changes back to host on release (via native `/files/archive` when available). |
| `request_timeout` | `60` | Base HTTP request timeout in seconds (keep `>= bash_command_timeout + 15`; `SandboxClient.exec_command` also raises per-exec HTTP timeout automatically). |
| `bash_command_timeout` | `120` | Per-command timeout in seconds (clamped to exec max `300`). |
| `environment` | `{}` | Default POSIX environment variables injected into every command execution. |
| `use_workspace_volume` | `true` | Mounts a deterministic per-`(user_id, thread_id)` persistent workspace at `/mnt/user-data`, preserving files across release/re-acquire. |
| `volume_prefix` | `df-ws-` | Prefix for named workspace volumes (`[A-Za-z0-9._-]{1,32}`). |
| `volume_key_version` | `v1` | `v1` keeps legacy 64-bit `user_id:thread_id` volume names; `v2` uses length-prefixed encoding with a 128-bit truncated digest to eliminate delimiter ambiguity (recommended for new deployments; do not flip in-place without migrating existing workspaces). Anonymous sessions always feed a full UUIDv4 into the hash. |
| `workspace_busy_retries` | `3` | Bounded retries on HTTP `409 instance.workspace_busy` while a prior release finishes flushing. |
| `workspace_busy_backoff` | `0.5` | Base backoff in seconds between `workspace_busy` retries. |
| `prefer_bash` | `true` | Runs commands via `/bin/bash -c` when present in the image, falling back to `/bin/sh -c`. |
| `replicas` | unset | Optional maximum concurrent active sandboxes tracked by this provider process. |

---

## Known Boundaries & Verification

- **Air-gapped by default (`NetworkMode=none`) & optional restricted egress**: Both `/instances` and `/composable` default to `NetworkMode=none` (`sandbox_network_mode() == "isolated"`). In `backend: composable` mode, operators needing controlled outbound access can enable `[composable.egress_gateway]` + `[composable.network_policies.<ref>]` (ADR 0056) and pass `network_policy_ref` (`sandbox_network_mode() == "restricted"`).
- **Exec bounds**: Synchronous `exec` enforces `32 KiB` max command bytes, `256 KiB` max captured stdout/stderr bytes, `64` max env vars (`32 KiB` total), and `300s` max timeout. Large binary or multi-file payloads use native `/files` and `/files/archive` (up to `64 MiB`), bypassing `exec` stdout/command caps.
- **Named volume cleanup & pluggable storage backends**: With parking disabled, releasing a sandbox stops and removes its container while preserving `/mnt/user-data` in the configured backend (`docker_volume`, `posix`, or `s3`). For `s3` snapshot mode, raise `request_timeout` to accommodate hydrate/flush latency and review [Local Workspace Storage](workspace-storage.md) for symlink limits, CAS conflict protection (`409 instance.workspace_protected`), and retention guidance.
- **Verification & Benchmarks**: Run the Python SDK unit tests (zero external dependencies) and the reproducible DeerFlow compatibility/performance/security benchmark suite (see [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) and [`docs/deerflow-benchmark-report.zh-CN.md`](deerflow-benchmark-report.zh-CN.md)):

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests
./benchmarks/run-deerflow-benchmark.sh
```

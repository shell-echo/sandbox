# DeerFlow Sandbox Integration

[简体中文](deerflow-integration.zh-CN.md)

`sandbox` can serve directly as an isolated execution backend for **[DeerFlow](https://github.com/bytedance/deer-flow)** without modifying DeerFlow's source code. DeerFlow's `SandboxConfig` dynamically loads custom `SandboxProvider` classes via `sandbox.use`, and the `sandbox-sdk` Python package ships a drop-in adapter at `sandbox.deerflow:DeerFlowSandboxProvider`.

## Recommended setup for DeerFlow 2.3

Merge [the full example](../examples/deerflow/deerflow-full.yaml) into the top level of DeerFlow's config. Install this repository's Python SDK in the harness environment. Use a stable provider process for each scope. No DeerFlow core changes are needed.

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  backend: composable
  endpoint: http://127.0.0.1:8080
  api_token: $SANDBOX_TOKEN
  base_capability: full
  network_policy_ref: public-web
  idle_park_seconds: 120
  sync_thread_data: true
  use_workspace_volume: true
  volume_key_version: v2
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

Use [sandbox-full.toml](../examples/deerflow/sandbox-full.toml) with a private mode-0600 bearer file in the [example format](../examples/deerflow/sandbox-composable-config.toml). Set its path and the writable repository path, provision a dedicated uplink and check the subnet for overlap. Keep the control API on loopback. Local Composable refuses `application.mode = "production"`. For a deployed application, put authorization and TLS in front of it. The API token stays on the trusted backend. Only trusted code should share a slot with a browser accessible via loopback CDP.

```bash
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
docker build -t sandbox/full:local profiles/full
docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
docker build -t sandbox/vscode:local profiles/vscode/image
docker build -t sandbox/jupyter:local profiles/jupyter/image
docker network inspect sandbox-uplink >/dev/null || docker network create sandbox-uplink
./sandbox serve --config examples/deerflow/sandbox-full.toml
```

**Turn lifecycle.** `idle_park_seconds` defaults to 0 and accepts finite non-negative numbers. Start with 60–300 seconds. A persistent thread returns outputs and workspace files to the host on release, then keeps running, including background processes, browser state and egress. It counts against `replicas`. The next acquire for the same user and thread probes the workspace and copies new or changed uploads. Expiry, capacity pressure (oldest first), thread deletion and shutdown destroy parked compute. Anonymous or nonpersistent sessions skip parking. Snapshots are best effort per release on supported storage. Thread deletion skips write-back and snapshots. Keep the host upload tree authoritative and invoke the upload deletion hook when deleting a file. Host mirroring retains the SDK's existing size and time limits.

**Optional tools.** The full image includes Pillow, Matplotlib, pandas, openpyxl and pypdf. VS Code and Jupyter require native Linux with a local Docker daemon and shared-kernel UDS. On Docker Desktop omit the last four tables and the two web image builds. Merge these keys into the matching tables in the full config. Allow at least 6 GiB of workspace memory quota for all three slots.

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

## Architecture Mapping

| DeerFlow Abstraction | `sandbox` Implementation |
| :--- | :--- |
| `SandboxProvider.acquire` / `release` | `POST /instances` + `start` / `stop` + `DELETE /instances/:id` |
| Thread workspace (`/mnt/user-data/{workspace,uploads,outputs}`) | Per-scope Docker named volume (`workspace_volume`) mounted at `/mnt/user-data` |
| `Sandbox.execute_command(..., env=..., timeout=...)` | `POST /instances/:id/exec` with structured POSIX `env` pass-through (Docker `ExecCreateOptions.Env`, zero shell splicing) and `CommandOutput(exit_code=...)` |
| `Sandbox.write_file` / `update_file` / `read_file` / `download_file` | Chunked base64/`dd` I/O safely operating across `/instances/:id/exec` bounds (`32 KiB` command / `256 KiB` stdout), enforcing `FileNotFoundError`, `PermissionError`, and `errno.EFBIG` |
| `Sandbox.list_dir` / `glob` / `grep` | Native DeerFlow `remote_list_dir_command` & `remote_search_command` contracts |
| Isolation baseline | Non-root user (`1000:1000`), read-only rootfs, `--cap-drop ALL`, `no-new-privileges`, `NetworkMode=none` (`sandbox_network_mode() == "isolated"`) |

---

## Quick Start

### 1. Build the `sandbox-full:local` Runtime Image

DeerFlow agents expect `bash`, `python3`, GNU `find`/`grep`, and a writable `/mnt/user-data/{workspace,uploads,outputs}` directory owned by the container's non-root user. Build the composite profile image:

```bash
docker build -t sandbox-full:local profiles/full
```

> [!IMPORTANT]
> `profiles/full` bundles `bash`, `python3`, and GNU `find`/`grep` expected by DeerFlow agents. The local Docker driver always mounts `workspace_volume` with `NoCopy=true` and automatically prepares ownership on freshly created named volumes (`1000:1000` or the configured container UID/GID) via an unstarted carrier container so non-root writes to `/mnt/user-data` succeed without relying on Docker copy-up.

### 2. Start `sandbox serve` with the Docker Driver

```bash
go build -o sandbox .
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

Merge [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) into your DeerFlow `config.yaml`:

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  endpoint: http://127.0.0.1:8080
  request_timeout: 150
  bash_command_timeout: 120
  use_workspace_volume: true
  volume_prefix: df-ws-
  prefer_bash: true
  replicas: 8
  environment:
    PYTHONUNBUFFERED: "1"
```

---

## Configuration Options

All options are placed under `sandbox:` in DeerFlow's `config.yaml`:

| Option | Default | Description |
| :--- | :--- | :--- |
| `use` | — | Must be `sandbox.deerflow:DeerFlowSandboxProvider` (or alias `sandbox.deerflow:ShellEchoSandboxProvider`). |
| `backend` | `instances` | Execution backend: `instances` (legacy `/instances` API, 100% backward compatible) or `composable` (`/composable/workspaces` with `coding-dev`, WarmPool, on-demand slots, and snapshots). |
| `base_capability` | `coding-dev` | `composable` mode only; primary execution capability slot (use `full` for visible browser tasks). |
| `initial_capabilities` | `[]` | `composable` mode only; optional extra capabilities attached alongside `base_capability` on workspace creation. |
| `warm_capability` | unset | `composable` mode only; optional server-side WarmPool-backed stateless capability ID (e.g. `coding-dev-warm`) for fast ephemeral checkouts. |
| `prefer_warm_for_ephemeral` | `true` | `composable` mode only; routes ephemeral (`use_workspace_volume=false` or anonymous) acquires to `warm_capability` when configured. |
| `auto_snapshot_on_release` | `false` | `composable` mode only; best-effort checkpoint snapshot before parking or destroying a workspace (never blocks teardown). |
| `adopt_existing_workspace` | `false` | `composable` mode only; defaults to fail-closed (`false`) so multi-process providers sharing a tenant never hijack another live provider's workspace on `409 already_exists`. Opt in (`true`) only for single-owner deployments wanting post-crash workspace adoption. |
| `network_policy_ref` | unset | `composable` mode only; optional operator-predefined outbound network policy name from `[composable.network_policies.<ref>]` (requires `[composable.egress_gateway]`). When set, `sandbox_network_mode()` returns `"restricted"`; defaults to `"isolated"` (`NetworkMode=none`). |
| `endpoint` | `$SANDBOX_URL` or `http://127.0.0.1:8080` | Base URL of `sandbox serve`. |
| `api_token` | `$SANDBOX_TOKEN` or unset | Optional bearer token sent via `Authorization: Bearer ...` when `sandbox serve` enables `[server.api_auth] mode = "bearer_file"` (or sits behind an authenticating reverse proxy). |
| `request_timeout` | `60` | Base HTTP request timeout in seconds (keep `>= bash_command_timeout + 15`; `SandboxClient.exec_command` also raises per-exec HTTP timeout automatically). |
| `bash_command_timeout` | `120` | Per-command timeout in seconds (clamped to `/instances/:id/exec` max `300`). |
| `environment` | `{}` | Default POSIX environment variables injected into every command execution. |
| `use_workspace_volume` | `true` | Mounts a deterministic per-`(user_id, thread_id)` Docker named volume at `/mnt/user-data`, preserving files across container release/re-acquire. |
| `volume_prefix` | `df-ws-` | Prefix for named workspace volumes (`[A-Za-z0-9._-]{1,32}`). |
| `volume_key_version` | `v1` | `v1` keeps legacy 64-bit `user_id:thread_id` volume names (not recommended when IDs may contain `:`); `v2` uses length-prefixed encoding with a 128-bit truncated digest to eliminate delimiter ambiguity (opt-in for new deployments; do not flip in-place without migrating existing workspaces). Anonymous (`thread_id=None`) sessions always feed a full UUIDv4 (122 random bits) instead of the 6-char display suffix into the hash (`v1` outputs 64 bits; `v2` outputs 128 bits). |
| `workspace_busy_retries` | `3` | Bounded retries on HTTP `409 instance.workspace_busy` while a prior release finishes flushing. |
| `workspace_busy_backoff` | `0.5` | Base backoff in seconds between `workspace_busy` retries. |
| `prefer_bash` | `true` | Runs commands via `/bin/bash -c` when present in the image, falling back to `/bin/sh -c`. |
| `replicas` | unset | Optional maximum concurrent active sandboxes tracked by this provider process. |

---

## Known Boundaries & Notes

- **Air-gapped by default (`NetworkMode=none`) & optional restricted egress**: Both `/instances` and `/composable` default to `NetworkMode=none` (`sandbox_network_mode() == "isolated"`). In `backend: composable` mode, operators who need controlled outbound access (e.g. `public_web` or domain `allowlist` without leaking host metadata/RFC1918 networks) can enable `[composable.egress_gateway]` + `[composable.network_policies.<ref>]` (ADR 0056) and pass `network_policy_ref` in DeerFlow's `config.yaml` (`sandbox_network_mode() == "restricted"`). Graphical slots (`desktop`/`full`) can also optionally enable `[composable.recording]` for viewer-independent Seekable VP8 WebM export buffering.
- **Exec bounds & timeout semantics**: `/instances/:id/exec` enforces `32 KiB` max command bytes, `256 KiB` max captured stdout/stderr bytes, `64` max env vars (`32 KiB` total), and `300s` max timeout. File transfers (`write_file`, `update_file`, `read_file`, `download_file`) chunk payloads across those bounds: reads verify exact per-chunk and total lengths against the initial `wc -c` probe (assuming no concurrent external writer mutates the path), and non-append writes stage into a sibling temp file, reject existing directory targets (assuming no concurrent external path swap), verify non-empty byte counts, and atomically `mv -f` onto target (replacing the file inode with container default umask). When an exec request times out, the server cancels the caller wait and detaches the exec stream; any residual background child processes remain bounded by the container's `PidsLimit`/CPU/memory quotas and are terminated when the container is destroyed.
- **Local `/instances` trust boundary**: The local management API (`sandbox serve`) binds `127.0.0.1:8080` by default for trusted local callers; you can enable built-in scoped bearer authentication via `[server.api_auth] mode = "bearer_file"` (with `SIGHUP` hot-reload). If you expose it across hosts, combine it with TLS/mTLS reverse proxy termination or deploy the full authenticated Product/Provider control plane.
- **Named volume cleanup & pluggable storage backends**: With parking disabled, releasing a sandbox stops and removes its container while preserving `/mnt/user-data` in the configured backend (`docker_volume`, `posix`, or `s3`). For `s3` snapshot mode, raise `request_timeout` to accommodate hydrate/flush latency and review [Local Workspace Storage](workspace-storage.md) for symlink limits, CAS conflict protection (`409 instance.workspace_protected`), and retention guidance.
- **Verification & Benchmarks**: Run the Python SDK unit tests (zero external dependencies) and the reproducible DeerFlow compatibility/performance/security benchmark suite (see [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) and [`docs/deerflow-benchmark-report.zh-CN.md`](deerflow-benchmark-report.zh-CN.md)):

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests
./benchmarks/run-deerflow-benchmark.sh
```

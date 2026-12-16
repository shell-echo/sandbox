# DeerFlow Sandbox Integration

[简体中文](deerflow-integration.zh-CN.md)

`sandbox` can serve directly as an isolated execution backend for **[DeerFlow](https://github.com/bytedance/deer-flow)** without modifying DeerFlow's source code. DeerFlow's `SandboxConfig` dynamically loads custom `SandboxProvider` classes via `sandbox.use`, and the `sandbox-sdk` Python package ships a drop-in adapter at `sandbox.deerflow:DeerFlowSandboxProvider`.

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
> Do **not** pair `workspace_volume` with stock `alpine:3.23` + `user = "65532:65532"`. Because stock Alpine does not pre-create `/mnt/user-data` owned by `65532:65532`, Docker initializes the named volume as `root:root (0755)` and non-root writes fail with `Permission denied`. `profiles/full` pre-creates `/mnt/user-data/{workspace,uploads,outputs}` owned by `1000:1000`, so Docker copies that ownership onto every newly created thread volume automatically.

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
| `endpoint` | `$SANDBOX_URL` or `http://127.0.0.1:8080` | Base URL of `sandbox serve`. |
| `api_token` | `$SANDBOX_TOKEN` or unset | Optional bearer token sent via `Authorization: Bearer ...` when talking through an authenticating reverse proxy or auth-enabled endpoint (local `sandbox serve` binds `127.0.0.1` for trusted local callers without built-in bearer middleware). |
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

- **Air-gapped network (`NetworkMode=none`)**: The local Docker driver enforces `NetworkMode=none`, and `DeerFlowSandboxProvider.sandbox_network_mode()` advertises `"isolated"`. Commands inside the container cannot make outbound internet requests (such as `pip install` or `curl` to external hosts). For controlled outbound browser/agent access, deploy the full Product/Provider stack with the Egress Gateway.
- **Exec bounds & timeout semantics**: `/instances/:id/exec` enforces `32 KiB` max command bytes, `256 KiB` max captured stdout/stderr bytes, `64` max env vars (`32 KiB` total), and `300s` max timeout. File transfers (`write_file`, `update_file`, `read_file`, `download_file`) chunk payloads across those bounds: reads verify exact per-chunk and total lengths against the initial `wc -c` probe (assuming no concurrent external writer mutates the path), and non-append writes stage into a sibling temp file, reject existing directory targets (assuming no concurrent external path swap), verify non-empty byte counts, and atomically `mv -f` onto target (replacing the file inode with container default umask). When an exec request times out, the server cancels the caller wait and detaches the exec stream; any residual background child processes remain bounded by the container's `PidsLimit`/CPU/memory quotas and are terminated when the container is stopped or released.
- **Local `/instances` trust boundary**: The local management API (`sandbox serve`) binds `127.0.0.1:8080` by default for trusted local callers and does not enforce bearer token authentication on its own. If you expose it across hosts, place it behind an authenticating mTLS/Bearer reverse proxy (or use the authenticated Product/Provider control plane).
- **Named volume cleanup & pluggable storage backends**: Releasing a sandbox stops and removes its container while preserving `/mnt/user-data` in the configured backend (`docker_volume`, `posix`, or `s3`). For `s3` snapshot mode, raise `request_timeout` to accommodate hydrate/flush latency and review [Local Workspace Storage](workspace-storage.md) for symlink limits, CAS conflict protection (`409 instance.workspace_protected`), and retention guidance.
- **Verification**: Run the Python SDK unit tests (zero external dependencies required):

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests
```

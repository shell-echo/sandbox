# Open Capability Plugin Standard (`sandbox.capability/v1`)

[简体中文](capability-plugin-standard.zh-CN.md)

`sandbox` treats every composable capability as a **standardized, self-contained plugin**. All seven official built-in capabilities (`coding`, `coding-dev`, `browser`, `desktop`, `full`, `vscode`, `jupyter`) are authored directly as `profiles/<id>/capability.yaml` manifests and compiled through the **exact same parser, policy compiler, and runtime driver** as third-party plugins (such as `flutter`, `rust`, `storybook`, or `tensorboard`).

> **Scope & Contract Boundary**: The Capability Plugin Standard governs the Local Composable Capability Layer (`/composable/*` + `sandbox capability` CLI). It does **not** alter the independently locked Provider (`contract/`) or Product (`product-contract/`) wire contracts and remains fail-closed in `application.mode = "production"`.

---

## 1. Plugin Package Layout

A third-party plugin can be distributed either as:

1. **A plugin directory (recommended)** inside `composable.plugins_dir`:
   ```text
   <plugins_dir>/
     flutter/
       capability.yaml     # REQUIRED; metadata.id MUST equal directory name ("flutter")
       Dockerfile          # Recommended hardened non-root image build
       entrypoint.sh       # Optional (required for web-http UDS plugins)
       README.md
   ```
2. **A single flat manifest file** inside `composable.plugins_dir`:
   ```text
   <plugins_dir>/
     flutter.yaml          # .yaml, .yml, or .json
   ```

Symlinks at `plugins_dir` or anywhere inside it are strictly rejected (`os.OpenRoot` / `openat` + `O_NOFOLLOW`).

---

## 2. Canonical Manifest Schema (`sandbox.capability/v1`)

Parsers enforce strict UTF-8 decoding with **no unknown fields, no duplicate keys, no YAML anchors/aliases, and no multi-document streams** (max 256 KiB).

```yaml
apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: flutter                        # Required: ^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$
  version: 1.0.0                     # Required: SemVer (e.g. 1.0.0 or 1.0.0-rc.1)
  description: "Flutter & Dart SDK build, analyze, and widget-test toolchain"
  category: toolchain                # Optional: base | toolchain | ide | browser | desktop | notebook | web | custom
  tags: [flutter, dart, mobile]      # Optional: up to 16 lowercase discovery tags (exposed on GET /composable/capabilities)
  maintainer: "community"            # Optional
spec:
  adapter: exec                      # Required: exec | web-http | web-vscode | web-jupyter | cdp | desktop
  default_enabled: false             # Built-in default only; external plugins NEVER auto-enable
  provides: []                       # Optional composite capability IDs (no self-refs, duplicates, or cycles)
  runtime:
    image: "sandbox/flutter:local"   # Required valid OCI reference (sha256-pinned when require_pinned_images=true)
    command:                         # Required: 1..128 non-empty arguments
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data" # Optional clean absolute path under /mnt/user-data, /workspace, /home/sandbox, or /tmp
    user: "1000:1000"                # Optional numeric non-root uid:gid (must match default_workload_user when mounted)
    env:                             # Optional static safe env vars (max 64 entries, value <= 2048 bytes)
      PUB_CACHE: "/home/sandbox/.cache/pub-cache"
      GRADLE_USER_HOME: "/home/sandbox/.gradle"
      FLUTTER_SUPPRESS_ANALYTICS: "true"
    tmpfs:                           # Optional writable tmpfs mounts (max 16, non-overlapping, nosuid+nodev+size= required)
      "/tmp": "rw,nosuid,nodev,size=512m,mode=1777"
      "/home/sandbox/.gradle": "rw,nosuid,nodev,size=512m,mode=0700"
      "/home/sandbox/.cache": "rw,nosuid,nodev,size=1024m,mode=0700"
  resources:
    memory_bytes: 4294967296         # Defaults to 512 MiB; strictly bounded by RuntimePolicy ceilings
    nano_cpus: 4000000000            # Defaults to 1 vCPU
    pids_limit: 1024                 # Defaults to 256
  workspace:
    mount_mode: rw                   # rw | ro | none (defaults to rw)
  access:                            # Optional; derived safely from adapter & mount_mode if omitted
    supported_modes: [view, control]
    default_mode: control            # web-http defaults fail-closed to "view"
    view_policy:                     # Merged with adapter baseline (cannot relax web-vscode/web-jupyter invariants)
      allow_methods: [GET, HEAD, OPTIONS]
      allow_websocket: false
      deny_path_prefixes: []
      require_readonly_mount: true
      inject_readonly_banner: true
  lifecycle:
    warm_min_ready: 0
    warm_max_idle: 0
    warm_max_age_seconds: 0
    max_lifetime_seconds: 0
    idle_detach_ttl_seconds: 600
```

---

## 3. Container Runtime Contract

Every capability container runs under hardened sandbox isolation:

1. **Non-root numeric user**: Runs as numeric `uid:gid` matching `composable.default_workload_user` (default `1000:1000`) whenever sharing `/mnt/user-data`.
2. **Read-only root filesystem & zero Linux capabilities**: Containers launch with `ReadonlyRootfs=true`, `CapDrop=ALL`, `no-new-privileges`, and `NetworkMode=none`.
3. **Shared Workspace path**: The Workspace volume/directory is always mounted at `/mnt/user-data` (either `rw` or `ro` depending on slot `access_mode` and `view_policy`).
4. **Allowed `tmpfs` mount targets** (max 16 per capability, no parent/child overlaps, sum of `size=` must not exceed `memory_bytes`):
   - Fixed roots: `/tmp`, `/var/tmp`, `/run`, `/home/sandbox/.cache`, `/home/sandbox/.config`, `/home/sandbox/.local`, `/home/sandbox/.ipython`, `/home/sandbox/.jupyter`, `/home/sandbox/.vscode`, `/tmp/.X11-unix`
   - Single-level dot-directories under `/home/sandbox`: e.g. `/home/sandbox/.pub-cache`, `/home/sandbox/.gradle`, `/home/sandbox/.cargo`, `/home/sandbox/.rustup`, `/home/sandbox/.npm`
   - 1–2 segment subpaths under `/home/sandbox/.cache/`: e.g. `/home/sandbox/.cache/pub-cache`, `/home/sandbox/.cache/go/build`
5. **Static `env` security boundary**:
   - Keys must match `^[A-Z][A-Z0-9_]{0,63}$`.
   - Reserved / injection keys are **hard-blocked**: `SANDBOX_*`, `LD_*`, `DYLD_*`, `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `BASH_ENV`, `ENV`, `IFS`, `GCONV_PATH`, `NLSPATH`, `LOCPATH`, `HOSTALIASES`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `ZDOTDIR`.
   - Put binary `PATH` and `HOME` inside the image `Dockerfile`; use manifest `env` for safe toolchain settings (e.g. `PUB_CACHE`, `GRADLE_USER_HOME`, `CARGO_HOME`).
   - The runtime always injects `SANDBOX_ACCESS_MODE=view|control` authoritatively.
6. **Signal handling (`adapter = "exec"`)**: The container entrypoint must stay alive and exit cleanly on `SIGTERM` / `SIGINT`.
7. **UDS Web Contract (`adapter = "web-http"`)**:
   - Bind an HTTP server on the Unix Domain Socket `/run/sandbox-cap/cap.sock` (`chmod 0600`) owned by the workload UID/GID.
   - Read `SANDBOX_ACCESS_MODE` (`view` or `control`) and honor read-only semantics in `view` mode.
   - Do **not** publish TCP ports; the host Web Gateway dials `/run/sandbox-cap/cap.sock` with `SO_PEERCRED` PID/UID/GID verification and enforces isolated loopback Origins + one-time Grant redemption + real-time stream revocation automatically.

---

## 4. Official Built-in Reference Implementations

All built-in capabilities follow this exact standard and are embedded via [`profiles/builtin.go`](../profiles/builtin.go):

| Capability | Manifest | Adapter | Category | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `coding` | [`profiles/coding/capability.yaml`](../profiles/coding/capability.yaml) | `exec` | `base` | Enabled by default (`alpine:3.23`) |
| `coding-dev` | [`profiles/coding-dev/capability.yaml`](../profiles/coding-dev/capability.yaml) | `exec` | `toolchain` | Lean `bash`/`git`/`python3`/`node` base |
| `browser` | [`profiles/browser/capability.yaml`](../profiles/browser/capability.yaml) | `cdp` | `browser` | Hardened Chromium runtime |
| `desktop` | [`profiles/desktop/capability.yaml`](../profiles/desktop/capability.yaml) | `desktop` | `desktop` | Isolated Linux GUI desktop |
| `full` | [`profiles/full/capability.yaml`](../profiles/full/capability.yaml) | `desktop` | `desktop` | Composite (`provides: [coding, browser, desktop]`) |
| `vscode` | [`profiles/vscode/capability.yaml`](../profiles/vscode/capability.yaml) | `web-vscode` | `ide` | UDS `code-server` + dedicated read-only viewer |
| `jupyter` | [`profiles/jupyter/capability.yaml`](../profiles/jupyter/capability.yaml) | `web-jupyter` | `notebook` | UDS `JupyterLab` + protocol-level read-only fencing |

Community reference example: [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md).

---

## 5. Developer CLI Workflow

The `sandbox capability` CLI runs completely offline without requiring a `config.toml`:

```bash
# 1. Scaffold a new exec or web-http plugin directory
sandbox capability init my-tool --adapter exec --dir ./plugins
sandbox capability init my-ui --adapter web-http --dir ./plugins

# 2. Validate one manifest, one plugin directory, or an entire plugins_dir
sandbox capability validate ./plugins/my-tool
sandbox capability validate ./plugins --require-pinned-images

# 3. List all official built-ins + optional external plugins
sandbox capability list --plugins-dir ./plugins
sandbox capability list --plugins-dir ./plugins --json
```

---

## 6. Enabling & Atomic Hot Reload in `sandbox serve`

External plugins in `plugins_dir` **never auto-enable** and **cannot shadow built-in capability IDs** (override built-ins explicitly via `[capabilities.<id>]` in TOML instead). Enable approved plugins explicitly:

```toml
[composable]
enabled = true
plugins_dir = "/opt/sandbox/plugins"
enabled_plugins = ["flutter"]
slot_idle_ttl_seconds = 600
```

You can add or update plugins in `plugins_dir`, update `composable.enabled_plugins` (or `[capabilities.<id>]`) in your `--config` file, and reload **without restarting `sandbox serve`** via:
- `SIGHUP` (reloads bearer credentials, `enabled_plugins`/`[capabilities.*]`, and `plugins_dir` atomically), or
- `POST /composable/capabilities/reload` (requires `instances:admin` scope).

Hot reload is strictly **atomic and fail-closed**:
- If any manifest or config syntax fails validation, the previous Registry stays active untouched.
- Startup `RuntimePolicy` ceilings, `plugins_dir`, `blocks_dir`, Gateway/UDS startup state, and WarmPool topology/digests remain immutable (require restart).
- Enabling a Web/UDS plugin is rejected if Web Gateway / UDS transport were not enabled at startup.
- Disabling a live capability or tightening its `view_policy` / `SpecDigest` immediately revokes active Gateway streams and cached browser sessions for that slot.

---

## 7. Stronger OCI Isolation (`runsc` / Kata) & Native Linux E2E Verification

- **Optional Stronger Kernel Isolation (`runtime.docker.oci_runtime`)**: For untrusted CLI/exec workloads (e.g., `coding`, `coding-dev`, `flutter`, `rust`), set `runtime.docker.oci_runtime` to an allowlisted OCI runtime registered on your Docker Engine (`runc`, `runsc` for gVisor, `kata` / `kata-runtime` / `kata-qemu` / `kata-clh` / `kata-fc` for Kata microVMs, or `sysbox-runc`). Startup verifies the runtime is registered and fails closed if a non-`runc` runtime is paired with UDS Web slots (whose `SO_PEERCRED` peer checks require host-kernel PID namespace alignment).
- **One-Click Native Linux Host Smoke**: Run [`scripts/linux-composable-smoke.sh`](../scripts/linux-composable-smoke.sh) on any native Linux Docker host (also enforced automatically on every PR/push via [`.github/workflows/composable-e2e.yml`](../.github/workflows/composable-e2e.yml)) to verify plugin scaffolding, Docker builds, auto-routed exec, stateful Python contexts, SHA-256 snapshots, zero-restart hot reload, and UDS Web Gateway `view`-mode fencing + revocation with zero leftover containers.

- Updating cosmetic metadata (`version`, `category`, `tags`, `source`) does not change `SpecDigest` and will not tear down running slots; updating `env`, `image`, `command`, `tmpfs`, or `resources` updates `SpecDigest` cleanly.

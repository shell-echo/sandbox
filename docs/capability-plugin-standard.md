# Capability Development & Open Plugin Standard (`sandbox.capability/v1`)

[简体中文](capability-plugin-standard.zh-CN.md)

This document is the authoritative authoring, configuration, API integration, and verification guide for **built-in capability maintainers** and **external downstream projects**.

Every bound, default, API contract, and architectural boundary reflects the actual `main` implementation (`capabilities/`, `internal/composable/`, `config/`, `driver/`, `podruntime/`, `server/api/`, `cmd/`, `contract/`, `product-contract/`). **Capabilities that currently exist only as internal Go packages or unexposed integration primitives are labeled explicitly—never overpromised.**

> **Maturity Labels**
> - **Local Available**: Wired and exposed in `sandbox serve` (`/composable/*` + `sandbox capability` CLI).
> - **Internal Go API**: Implemented and tested in Go packages for explicit host-process integration; not auto-wired or exposed via HTTP routes in Local `sandbox serve`.
> - **Deployment-Specific**: Availability depends on host OS, Docker topology, storage backend, or Kubernetes cluster setup.

## TL;DR & How to Read This Standard

```text
Authoring & CI                       Local Control Plane (sandbox serve)
──────────────                       ───────────────────────────────────
capability.yaml + Dockerfile         config.toml (plugins_dir + enabled_plugins)
       │                                              │
       ▼                                              ▼
sandbox capability init              LoadDir (zero symlinks) ─► 9-Stage Compile
       │                                              │
       ▼                                              ▼
sandbox capability validate          Atomic Registry Swap (Reload / SIGHUP)
       │                                              │
       ▼                                              ▼
Stage A (Image) + Stage B (Live)     Workspace Attach ─► Ready ─► Idle Reap / Detach
```

| Reader Role | Recommended Path |
| :--- | :--- |
| **Plugin Author** (build & harden a plugin) | [§1 Scope](#1-scope--support-matrix) → [§2 Five-Minute Plugin](#2-five-minute-minimal-external-plugin) → [§3 Manifest Schema](#3-canonical-manifest-schema-sandboxcapabilityv1) → [§4 Security & Dockerfile](#4-container-security-baseline--dockerfile-engineering) |
| **Platform / Ops** (configure, reload & operate) | [§5 Storage & Trust Domains](#5-workspace-storage-trust-domains--controlled-egress) → [§6 Config, Reload & Runbooks](#6-configuration-precedence-hot-reload--version-lifecycle) |
| **App / SDK Integrator** (call `/composable/*`) | [§7 Downstream HTTP Contract](#7-downstream-http-integration-contract) → [Appendix B Troubleshooting](#appendix-b-common-errors--troubleshooting) |
| **QA / Cluster Architect** (CI, transport & HA) | [§8 CLI & CI Acceptance](#8-cli-workflow--end-to-end-acceptance-standards) → [§9 Advanced & Cluster Evolution](#9-advanced-capabilities-cross-kernel-transport--cluster-evolution) → [Appendix A](#appendix-a-built-in--community-reference-implementations) |

---

## 1. Scope & Support Matrix

### 1.1 Choosing the Right Extension Layer

| Extension Layer | Status | Best Fit | Deliverable | Key Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **A. Container Capability Plugin** (`sandbox.capability/v1`, Primary) | **Local Available** | Toolchains (Python/Go/Node/Flutter), Office suites, isolated MCP servers, custom web tools | `capability.yaml` + hardened OCI image (zero Go changes) | Hardened slot, on-demand attach, idle reap; supports `exec`, `web-http`, `cdp`, `desktop` |
| **B. Immutable Read-Only Extension Bundle** (`podruntime/extensions`) | **Deployment-Specific (Pod Runtime)** | Lightweight scripts, CLI helpers, libraries, skills (zero image rebuild) | Content-addressed bundle (`POST /v1/extensions/install`) | Kernel `ReadOnly: true` `/extensions` mount in `worker`/`browser` (bounds below) |
| **C. Supervisor Compile-Time Extensions** (Go) | **Internal Go API** | Custom authenticated RPC endpoints, exec audit/policy hooks | Embed `podruntime/supervisor` (`RegisterExtensionHandler` / `ExecHook`) | Inherits mutual Ed25519 auth & replay protection (trusted compile-time code only) |
| **D. Hardened Kubernetes Sidecars** | **Deployment-Specific (K8s Driver)** | Pod-coupled helper containers inside a `RuntimePod` | `driver/kubernetes.RuntimePodPlan.ExtraContainers` | Inherits non-root, RO rootfs, `CapDrop: ALL`, selective RO mounts; no Supervisor Ed25519 RPC handlers |

> **Layer B (`podruntime/extensions`) storage & size bounds**: Stored at `.versions/<name>/<64-hex-sha256>` with atomic symlink publication and optional `Provenance` allowlist. The bundle manager allows up to `1024` files / `64 MiB`, while `podruntime/supervisor` defaults to a **`4 MiB` HTTP JSON body limit** (`16 MiB` auth limit).

### 1.2 Surface & Contract Boundaries (Do Not Conflate)

| Surface | Entrypoint & Contract | External `sandbox.capability/v1` Support |
| :--- | :--- | :--- |
| **1. Local Composable Control Plane** | `sandbox serve` (`/composable/*` + `sandbox capability` CLI) | **Local Available**. Supports `plugins_dir`, `enabled_plugins`, hot reload, and attach/detach. Fails closed when `application.mode = "production"`. |
| **2. Provider Production Contract** | `sandbox provider serve` (`contract/`, Provider `v1`) | **Not supported**. Closed `CapabilityID` enum (`providerapi/v1`); `/v1/sandboxes/{id}/exec` is async `202` with no `capability`/`slot` field; `coding_shell` runs a SHA-256 digest-pinned image (attestation is governed separately). |
| **3. Product Control Plane Contract** | `sandbox product serve` (`product-contract/`, Product `v1alpha1`, `/api/v1/*`) | **Separate locked contract; does not load `plugins_dir`**. Uncomposed capabilities fail closed at startup. |
| **4. Multi-Replica HA Composable Path** | `cmd.NewProductionHAComposableRuntime` (ADR 0066 Phases 4–5) | **Internal Go API**. Callers inject compiled `Registry`, `pgstore.Store`, `k8sruntime.Runtime`, optional `valkeynotify`, and optional `PreviewBroker`. Leaves locked Provider `v1` / Product `v1alpha1` untouched; not a default `sandbox serve` subcommand. |

### 1.3 Parity & 5 Explicit Differences Between Built-In and External Plugins

Across `/composable/*`, external plugins share the exact same parser, compiler, and runtime drivers as the **8 built-ins** (`coding`, `coding-dev`, `coding-data`, `browser`, `desktop`, `full`, `vscode`, `jupyter`). The **5 explicit code-level differences** are:

1. **Never auto-enabled**: `default_enabled: true` is ignored for external plugins; enable explicitly via `composable.enabled_plugins` or `[capabilities.<id>]`.
2. **Built-in ID shadowing forbidden**: External plugins cannot reuse any of the 8 built-in IDs; override built-ins via TOML `[capabilities.<id>]`.
3. **Default fallback target**: Omitting `capability` on `POST .../exec` or `/code/contexts` defaults to `coding`; external capabilities must be named explicitly (or resolved via `provides`).
4. **Update workflow**: Built-in manifests are embedded via `//go:embed`; external plugins live in `plugins_dir` and update Registry definitions via hot reload.
5. **Built-in-specific hooks**: Adding a new host protocol adapter (`web-vscode`, `web-jupyter`) requires Go code in `sandbox`; custom Docker Chromium seccomp injection matches only specific built-in IDs and env flags (see §4.6).

---

## 2. Five-Minute Minimal External Plugin

Author external capabilities in a separate repository with one directory per plugin (flat single-file manifests `<plugins_dir>/<id>.yaml`, `.yml`, or `.json` are also accepted):

```text
your-sandbox-capabilities/
  office/
    capability.yaml        # REQUIRED; metadata.id MUST equal directory name ("office")
    Dockerfile             # Hardened non-root image build
    README.md
  doc-preview/
    capability.yaml
    Dockerfile
    entrypoint.sh          # Optional example name; any executable serving HTTP on /run/sandbox-cap/cap.sock works
    README.md
```

### Hard Directory-Loading Invariants (`capabilities.LoadDir`)

Enforced via `os.OpenRoot` (`openat` + `O_NOFOLLOW`) and `fstat`/`os.SameFile` (any violation fails closed):

- **Zero symlinks** in any path segment from `/` to `plugins_dir` (except canonical macOS root aliases `/var` and `/tmp`), in top-level entries, or inside plugin subdirectories.
- **Clean top-level `plugins_dir`**: Only plugin subdirectories, dot-prefixed hidden entries (skipped), or `.yaml`/`.yml`/`.json` manifests are permitted at the top level. **Never place top-level `README.md` or `.sh` files directly inside `plugins_dir`** (move them into `<plugins_dir>/<id>/`).
- **Bounds**: Max `256 KiB` per manifest, max `128` manifests per directory, unique `metadata.id`.

### Minimal End-to-End Workflow

```bash
# 1. Create parent directory and scaffold with a matching --image
mkdir -p ./plugins
sandbox capability init my-tool \
  --adapter exec \
  --dir ./plugins \
  --image registry.example.com/sandbox/my-tool:1.0.0

# 2. Customize Dockerfile & capability.yaml, then build
docker build -t registry.example.com/sandbox/my-tool:1.0.0 ./plugins/my-tool

# 3. Validate offline (directory layout, schema, arbitrary non-root UID)
sandbox capability validate ./plugins --workload-user 1001:1001

# 4. Initial setup: configure [server.api_auth], [composable] enabled=true, plugins_dir, and
#    enabled_plugins = ["my-tool"] before starting sandbox serve.
#    When hot-adding into a running server, append "my-tool" to enabled_plugins (preserving existing entries) and reload:
curl --fail-with-body -X POST http://127.0.0.1:8080/composable/capabilities/reload \
  -H "Authorization: Bearer <admin-token>"

# 5. Create a lightweight coding Workspace (verify success=true)
curl --fail-with-body -X POST http://127.0.0.1:8080/composable/workspaces \
  -H "Authorization: Bearer <rw-token>" -H "Content-Type: application/json" \
  -d '{"id":"ws-1","capabilities":["coding"]}'

# 6. Auto-attach my-tool on first exec
curl --fail-with-body -X POST http://127.0.0.1:8080/composable/workspaces/ws-1/exec \
  -H "Authorization: Bearer <rw-token>" -H "Content-Type: application/json" \
  -d '{"capability":"my-tool","cwd":"/mnt/user-data","command":"id"}'
```

---

## 3. Canonical Manifest Schema (`sandbox.capability/v1`)

Parsers run a strict two-pass decode (AST check + `KnownFields(true)`):
- Valid UTF-8 only; max nesting depth `32`.
- Rejects unknown fields, duplicate keys, YAML anchors/aliases, `!!merge`/`!!binary` tags, and multi-document streams.

### 3.1 Field Reference

| Field | Req | Key Constraints | Effective Default | In `SpecDigest` |
| :--- | :---: | :--- | :--- | :---: |
| `apiVersion` / `kind` | Yes | Exact `"sandbox.capability/v1"` / `"Capability"` | — | — |
| `metadata.id` | Yes | `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`; must match subdir; no built-in shadowing | — | Yes |
| `metadata.version` | Yes | Valid SemVer (e.g. `1.0.0`, `1.0.0-rc.1`) | — | No |
| `metadata.description` | No | `<= 512` bytes, no NUL/CR/LF | `""` | Yes |
| `metadata.category` | No | `base \| toolchain \| ide \| browser \| desktop \| notebook \| web \| custom` | `""` | No |
| `metadata.tags` | No | Up to `16` unique tags, `^[a-z0-9][a-z0-9._-]{0,31}$` (each `<= 32` bytes) | `[]` | No |
| `metadata.maintainer` | No | `<= 128` bytes, no NUL/CR/LF (not stored on `CapabilitySpec`) | `""` | No |
| `spec.adapter` | Yes | `exec \| web-http \| web-vscode \| web-jupyter \| cdp \| desktop` (third-party: `exec` / `web-http`) | — | Yes (incl. `RequiresUDS`) |
| `spec.default_enabled` | No | `bool` (honored for built-ins only; external plugins always compile `false`) | `false` | Effective `Enabled` |
| `spec.provides` | No | Up to `32` IDs; no self-ref, duplicates, cycles, or enabled→disabled refs | `[]` | Yes |
| `spec.runtime.image` | Yes | Valid OCI ref; `@sha256:` required when `require_pinned_images=true` | — | Yes |
| `spec.runtime.command` | Yes | `1..128` non-empty args, each `<= 4096` bytes, no NUL | — | Yes |
| `spec.runtime.working_directory` | No | Clean abs path under `/mnt/user-data`, `/workspace`, `/home/sandbox`, or `/tmp`; **recommend `"/mnt/user-data"`** | `""` | Yes |
| `spec.runtime.user` | No | `^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$` (`1..2147483647`); must match `default_workload_user` when mounted—**omit** | `default_workload_user` | Yes |
| `spec.runtime.env` | No | Max `64` entries, key `^[A-Z][A-Z0-9_]{0,63}$`, value `<= 2048` bytes, no NUL/CR/LF, passes denylist | `{}` | Yes |
| `spec.runtime.tmpfs` | No | Max `16` entries; allowlisted non-overlapping paths; requires `nosuid,nodev,size=`; details below | `{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"}` | Yes |
| `spec.resources.*` | No | `memory_bytes <= min(8 GiB, max_workspace_memory_bytes)`; `nano_cpus <= 16e9`; `pids_limit <= 4096` (`0` uses defaults) | `512 MiB` / `1 vCPU` / `256` | Yes |
| `spec.workspace.mount_mode` | No | `rw \| ro \| none` (`ro` forbids `control` mode) | `rw` | Yes |
| `spec.access` | No | `supported_modes`, `default_mode` (`web-http` defaults fail-closed to `view`), `view_policy`; details below | Derived | Yes |
| `spec.lifecycle` | No | WarmPool (`mount_mode: none`, non-UDS), `max_lifetime_seconds`, `idle_detach_ttl_seconds`; details below & §6.3 | All `0` | Yes |

<details>
<summary>Detailed validation rules: <code>tmpfs</code>, <code>access.view_policy</code>, and <code>lifecycle</code></summary>

- **`spec.runtime.tmpfs`**:
  - Path `<= 128` bytes; option string `<= 256` bytes; allowlist in §4.3; no parent/child path overlaps.
  - Must include `nosuid`, `nodev`, and `size=` (decimal bytes or case-insensitive `k`/`m`/`g`; each mount `<= 1 GiB`; manifest sum `<= memory_bytes`).
  - Optional octal `mode=` must be `<= 01777`; `suid`, `dev`, and explicit `exec` are forbidden.
- **`spec.access.view_policy`**:
  - `allow_methods`: `1..16` entries when set, restricted to `GET`/`HEAD`/`OPTIONS`.
  - `deny_path_prefixes`: max `64` entries, each `<= 256` bytes, starting with `/`.
  - `allow_websocket`: enabling on any mounted Web slot (`mount_mode != none`) forces `require_readonly_mount = true`.
  - `require_readonly_mount`, `inject_readonly_banner`: booleans.
- **`spec.lifecycle`**:
  - WarmPool: `0 <= warm_min_ready <= warm_max_idle <= 64` (only permitted when `mount_mode: none` and non-UDS).
  - `warm_max_age_seconds`: `0..31536000` at parse time, refined to `30..3600` at compile time when `warm_max_idle > 0`.
  - `max_lifetime_seconds`: `<= 86400`; `idle_detach_ttl_seconds`: `<= 86400` (see §6.3 for runtime enforcement limits).

</details>

### 3.2 Canonical Templates

#### A. Toolchain / Headless Processing Plugin (`adapter: exec`)

```yaml
apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: office
  version: 1.0.0
  description: "On-demand headless Office and document rendering toolchain"
  category: toolchain
  tags: [office, libreoffice, pdftoppm, docx, xlsx, pptx, pdf]
  maintainer: your-team
spec:
  adapter: exec
  default_enabled: false
  runtime:
    image: "registry.example.com/sandbox/office:1.0.0"
    command:
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data"
    env:
      LANG: "C.UTF-8"
      LC_ALL: "C.UTF-8"
      TMPDIR: "/tmp"
      XDG_CONFIG_HOME: "/home/sandbox/.config"
      XDG_CACHE_HOME: "/home/sandbox/.cache"
      MPLCONFIGDIR: "/home/sandbox/.cache/matplotlib"
      PIP_CACHE_DIR: "/home/sandbox/.cache/pip"
      SAL_USE_VCLPLUGIN: "svp"
      PYTHONDONTWRITEBYTECODE: "1"
      PYTHONUNBUFFERED: "1"
    tmpfs:
      "/tmp": "rw,noexec,nosuid,nodev,size=512m,mode=1777"
      "/home/sandbox/.config": "rw,noexec,nosuid,nodev,size=64m,mode=0700"
      "/home/sandbox/.cache": "rw,noexec,nosuid,nodev,size=256m,mode=0700"
  resources:
    memory_bytes: 2147483648
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  lifecycle:
    warm_min_ready: 0
    warm_max_idle: 0
    idle_detach_ttl_seconds: 600
```

#### B. Interactive Web Tool Plugin (`adapter: web-http`)

```yaml
apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: doc-preview
  version: 1.0.0
  description: "Read-only and interactive document web viewer over UDS"
  category: web
  tags: [office, viewer, web]
  maintainer: your-team
spec:
  adapter: web-http
  default_enabled: false
  runtime:
    image: "registry.example.com/sandbox/doc-preview:1.0.0"
    command: ["/usr/local/bin/entrypoint.sh"]
    working_directory: "/mnt/user-data"
    tmpfs:
      "/tmp": "rw,noexec,nosuid,nodev,size=128m,mode=1777"
      "/home/sandbox/.cache": "rw,noexec,nosuid,nodev,size=128m,mode=0700"
  resources:
    memory_bytes: 1073741824
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  access:
    supported_modes: [view, control]
    default_mode: view
    view_policy:
      allow_methods: [GET, HEAD, OPTIONS]
      allow_websocket: false
      deny_path_prefixes: [/admin, /api/write]
      require_readonly_mount: true
      inject_readonly_banner: true
  lifecycle:
    idle_detach_ttl_seconds: 600
```

---

## 4. Container Security Baseline & Dockerfile Engineering

### 4.1 Container Creation Behavior

Direct Docker slots enforce `ReadonlyRootfs = true`, `CapDrop = ["ALL"]`, `no-new-privileges:true`, `Init = true`, default `NetworkMode = "none"` (or a managed restricted network under egress gateway), and mount `/mnt/user-data` with `VolumeOptions{NoCopy: true}` or `rprivate` bind mounts.

**`ENTRYPOINT` vs `Cmd` across 3 launch paths**:
- **Standard Direct Docker Slot**: Overrides container `ENTRYPOINT` with `spec.runtime.command` and leaves `Cmd` empty.
- **UDS Egress Bridge active**: Sets `ENTRYPOINT` to `/run/sandbox-egress-bridge` and passes `spec.runtime.command` as `Cmd`.
- **WarmPool standby containers** (`mount_mode: none`, non-UDS only): Passes `command` as `Cmd` **without overriding the image's `ENTRYPOINT`**; WarmPool-enabled images must verify compatibility between image `ENTRYPOINT` and `command`.

### 4.2 Arbitrary Non-Root `uid:gid` Compatibility

Hosts (especially under POSIX storage) may run containers under any numeric `composable.default_workload_user` (e.g., `501:20`, `1001:1001`) absent from `/etc/passwd`:

1. **Omit `spec.runtime.user`** in `capability.yaml` to inherit `composable.default_workload_user`.
2. **Explicitly declare `ENV HOME=/home/sandbox` and full `ENV PATH=...` in the `Dockerfile`** so `$HOME` never falls back to read-only `/`.
3. **Pre-create tmpfs mountpoints at `0755`** (`/home/sandbox`, `/home/sandbox/.cache`, `/home/sandbox/.config`); never rely on image-baked `/mnt/user-data/*` permissions (`NoCopy: true` and bind mounts shadow them).
4. **Include `/bin/sh`** if the plugin will be called via `POST .../exec` or `code/contexts` (Docker exec wraps commands in `/bin/sh -c`; shell-less distroless images fail).

### 4.3 `tmpfs` Allowlist, Auto-Ownership & Toolchain Cache Strategy

**Allowed `tmpfs` paths**:
- **Fixed roots**: `/tmp`, `/var/tmp`, `/run`, `/mnt/projected` (plus any operator-configured single-segment `projected_mount_path` under `/mnt/<name>` distinct from `/mnt/user-data`), `/home/sandbox/.cache`, `/home/sandbox/.config`, `/home/sandbox/.local`, `/home/sandbox/.ipython`, `/home/sandbox/.jupyter`, `/home/sandbox/.vscode`, `/tmp/.X11-unix`.
- **Dot-directories under `/home/sandbox/`**: Single-level segments matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$` (e.g., `/home/sandbox/.npm`, `/home/sandbox/.gradle`, `/home/sandbox/.cargo`).
- **Cache subpaths**: 1–2 segment subpaths under `/home/sandbox/.cache/` matching the same segment pattern.
- **Special case**: When `workspace.mount_mode: none`, `/mnt/user-data` is also allowed as an ephemeral `tmpfs`.

**Exact auto-ownership rule**: The Docker driver appends `uid=<uid>,gid=<gid>` to every `tmpfs` whose options do **not** contain `mode=1777`, `uid=`, or `gid=`. Mounting `/home/sandbox/.cache` and `/home/sandbox/.config` guarantees writable ownership at container start.

> **Memory headroom note**: Under `docker_exec_mux`, the driver attaches an extra `4 MiB` `/run/sandbox-cap` tmpfs that is excluded from the manifest-time tmpfs sum; reserve headroom in `memory_bytes`.

**Cache separation & toolchain nuances** (never point caches into `/mnt/user-data`, which pollutes snapshots and fails on `view` read-only mounts):

| Toolchain | Recommended `env` | Recommended `tmpfs` & Key Caveats |
| :--- | :--- | :--- |
| **Python** | `PIP_CACHE_DIR=/home/sandbox/.cache/pip`, `UV_CACHE_DIR=/home/sandbox/.cache/uv`, `MPLCONFIGDIR=/home/sandbox/.cache/matplotlib`, `PYTHONDONTWRITEBYTECODE=1` | `/tmp`, `/home/sandbox/.cache`; Python `tempfile` honors `TMPDIR` |
| **Golang** | `GOPATH=/home/sandbox/.cache/go`, `GOCACHE=/home/sandbox/.cache/go-build`, `GOMODCACHE=/home/sandbox/.cache/go-mod` | `/tmp`, `/home/sandbox/.cache`; `go run`/`go test` execute temp binaries under `GOTMPDIR`/`TMPDIR` (blocked if `/tmp` is `noexec`) |
| **Node.js** | `NPM_CONFIG_CACHE=/home/sandbox/.npm`, `PNPM_STORE_DIR=/home/sandbox/.cache/pnpm`, `COREPACK_HOME=/home/sandbox/.cache/corepack` | `/tmp`, `/home/sandbox/.npm`, `/home/sandbox/.cache`; verify native addons / temp executables against `noexec` |
| **Flutter / Dart** | `PUB_CACHE=/home/sandbox/.cache/pub-cache`, `GRADLE_USER_HOME=/home/sandbox/.gradle` | `/tmp`, `/home/sandbox/.cache`, `/home/sandbox/.gradle`; run `flutter precache` during image build |
| **Office** (LibreOffice + PDF + Fonts) | `XDG_CONFIG_HOME=/home/sandbox/.config`, `XDG_CACHE_HOME=/home/sandbox/.cache`, `SAL_USE_VCLPLUGIN=svp`, `TMPDIR=/tmp` | `/tmp` (`512m`), `/home/sandbox/.config`, `/home/sandbox/.cache`; run `fc-cache -f` at build time (`/var/cache/fontconfig`) and pass per-call `-env:UserInstallation=file:///tmp/...` for concurrent `soffice` |

> **`noexec` exception policy**: Keep `/tmp` `noexec` by default. Omitting `noexec` is permitted only as a per-image audited exception when a toolchain (e.g., `go test` or `libffi`/`cffi` closures) genuinely executes temp artifacts (`nosuid,nodev` remain mandatory; explicit `exec` is forbidden).

### 4.4 Four Environment Layers & Static Denylist

1. **`Dockerfile` `ENV`**: Sets `PATH`, `HOME`, and SDK roots.
2. **Manifest / TOML static `env`**: Subject to the hard denylist below.
3. **Container-start runtime injection**: Injects `SANDBOX_ACCESS_MODE=view|control` (plus `SANDBOX_EGRESS_SOCKET` and `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy`/`NO_PROXY`/`no_proxy` when UDS egress bridge is active).
4. **Per-request `exec` / `code/contexts` `env`**: Uses separate POSIX key validation (`^[A-Za-z_][A-Za-z0-9_]*$`).

**Static `env` denylist**:
- Prefixes: `SANDBOX_*`, `LD_*`, `DYLD_*`
- Exact keys: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `BASH_ENV`, `ENV`, `IFS`, `GCONV_PATH`, `NLSPATH`, `LOCPATH`, `HOSTALIASES`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `ZDOTDIR`

> **Security note**: Treat `SANDBOX_ACCESS_MODE` as a UI/behavior hint only—real enforcement lives in kernel read-only mounts, Web Gateway filtering, and host scopes.

### 4.5 Entrypoint Signals (`exec`) & Web Plugin Contract (`web-http`)

- **`adapter: exec`**: Stay resident and exit cleanly on `SIGTERM`/`SIGINT` within `runtime.docker.stop_timeout_seconds` (default `10s`).
- **`adapter: web-http`**:
  1. Bind HTTP on Unix Domain Socket `/run/sandbox-cap/cap.sock` (remove stale socket first, `chmod 0600`); **never listen on external network sockets or publish container TCP ports**.
  2. **Pass HTTP readiness probing**: Both `linux_uds` and `docker_exec_mux` probe unauthenticated `GET http://localhost/` over `/run/sandbox-cap/cap.sock` and **require HTTP `200..399`** before marking the slot `ready`. Do not return `401`/`403`/`404` or cause write side effects on `/`.
  3. Honor `SANDBOX_ACCESS_MODE` and Gateway-injected `X-Sandbox-Access-Mode` (`view`/`control`), forbidding writes in `view` mode.

### 4.6 Seccomp Behavior

Docker slot creation injects bundled `chromium-seccomp.json` **only** for:
- `browser`: always.
- `desktop`: unless `DESKTOP_ENABLE_BROWSER=0` is set.
- `full`: only when `FULL_ENABLE_CDP=1` or `SANDBOX_FULL_ENABLE_CDP=1` is set.
- **External capability IDs**: Never auto-matched (even with `cdp` or bundled Chromium); they inherit the host Docker daemon's default security policy.

---

## 5. Workspace Storage, Trust Domains & Controlled Egress

### 5.1 Workspace Storage Backend Matrix

| `runtime.docker.workspace_storage.mode` | Multi-Slot `WorkspaceSession` | Initialization & Requirements |
| :--- | :---: | :--- |
| **`docker_volume`** (default) | **Supported** | Fresh named volumes initialize `uid:gid` ownership plus `workspace`, `uploads`, and `outputs` subdirs; existing volumes preserve ownership. |
| **`posix`** | **Supported** | Creates **only `/mnt/user-data`** (no subdirs); requires `composable.default_workload_user == runtime.docker.user` (default `65532:65532`) and matching `sandbox serve` `euid`. |
| **`s3`** | **Unsupported** | Retains single-instance semantics; opening a Composable `WorkspaceSession` fails closed with `400 instance.invalid_spec` (`ErrMultiSlotUnsupported`). *(ADR 0066 `chunkstore` is an internal evolution component, not `workspace_storage.mode="s3"`.)* |
| **`mount_mode: none`** | No shared Session | Stateless/unmounted slot; bypasses multi-slot storage checks. |

**`working_directory` & POSIX subdirectory setup**:
- Set `working_directory: "/mnt/user-data"` in manifests (pointing to `/mnt/user-data/workspace` on an empty POSIX mount risks runtime auto-creation with wrong ownership).
- `cwd` on `exec`/`code/contexts` **validates and forwards the path only—it never creates directories**. Under POSIX, initialize subdirs first:
  1. Init: `{"capability":"office","cwd":"/mnt/user-data","command":"mkdir -p workspace uploads outputs"}`
  2. Work: `{"capability":"office","cwd":"/mnt/user-data/workspace","command":"soffice --version"}`

### 5.2 Access Modes (`view` / `control`) & Actual Trust-Domain Classification

`planner.ClassifyTrustDomain(adapter, accessMode)` classifies **strictly by `(adapter, accessMode)`**—it does **not** inspect plugin origin, name (e.g., `mcp`), or `category`:

| Adapter | Effective `access_mode` | Classified Trust Domain |
| :--- | :--- | :--- |
| Any | `view` | `view_only` (mounts `/mnt/user-data` RO **when mounting the shared workspace**; `mount_mode: none` has no shared workspace mount) |
| `exec` / `web-vscode` / `web-jupyter` | `control` | `dev_rw` |
| `web-http` / `cdp` / `desktop` | `control` | `isolated` |

**Critical security warnings**:
1. **Untrusted `adapter: exec` plugins**: A third-party MCP plugin declaring `adapter: exec` in `control` mode classifies as **`dev_rw`** (not `isolated`). Explicitly set `workspace.mount_mode: ro` (or `none`) with `access.supported_modes: [view]`, or isolate it in dedicated Workspaces and egress policies.
2. **Composite reuse permission boundary**:
   - Omitting `access_mode` on `POST .../capabilities/:cap/ensure` skips request-mode matching.
   - When specified explicitly (including `control` on `POST .../exec` and `/code/contexts`), `EnsureCapabilityForTenant` checks `targetSpec.SupportsAccessMode(requestedMode)` **before** inspecting direct or composite slots and requires a composite provider's active slot mode to match (explicit `""`, whitespace, or `null` returns `400`).
   - In all cases, direct and composite providers must still permit their persisted slot mode under the active Registry (tightening a capability to `view`-only via reload excludes stale `control` slots from `/ensure`, `/exec`, and `/code/contexts`). Audit `provides` carefully.

### 5.3 Controlled Outbound Egress (`network_policy_ref`)

Slots run with `NetworkMode = "none"` by default. To permit controlled package fetches, predefine `[composable.network_policies.<ref>]` (prefer cross-platform `[composable.egress_gateway]`, or native Linux `composable.uds.egress_socket_root`) and pass `network_policy_ref` at Workspace creation; all hot-attached slots inherit it automatically.

---

## 6. Configuration Precedence, Hot Reload & Version Lifecycle

### 6.1 Exact 9-Stage Compilation Pipeline

`composable.Compile` builds an immutable `Registry` in memory (zero Docker/network calls):

```text
1. Built-in Presets (profiles/*/capability.yaml; only coding enabled by default)
2. blocks_dir templates (skipped if ID already exists; disabled by default)
3. plugins_dir external manifests (built-in shadowing forbidden; overrides same-ID Block; Enabled=false)
4. composable.enabled_plugins allowlist (sets Enabled=true on existing specs; unknown ID fails closed)
5. [capabilities.<id>] TOML overrides (field-by-field override or new SourceConfig entry)
6. Legacy [deployment.warm_pool] compatibility merge & conflict detection
7. Access mode / view_policy defaults & non-relaxable invariants:
     • web-vscode: forbids WS & requires RO mount
     • web-jupyter: preserves deny paths /api/kernels, /api/sessions, /api/terminals, /terminals/
     • mounted Web slots with allow_websocket=true: forces require_readonly_mount=true
8. Full compiled validation, RuntimePolicy ceiling checks & SpecDigest computation
9. Composite provides dependency & cycle graph validation
```

### 6.2 Recommended TOML Pattern

```toml
[server.api_auth]
mode = "bearer_file"
credentials_file = "/run/sandbox/local-auth.json" # required; mode 0600

[composable]
enabled = true
default_workload_user = "1000:1000"               # requires uid > 0 && gid > 0
plugins_dir = "/opt/sandbox/plugins"              # clean abs path, zero symlinks, clean top-level
enabled_plugins = ["office", "golang"]            # single switch for enabling/disabling plugins
max_total_slots = 16                              # hard max 256
max_total_memory_bytes = 17179869184              # hard max 256 GiB
max_workspace_slots = 4                           # hard max 32, <= max_total_slots
max_workspace_memory_bytes = 6442450944           # <= max_total_memory_bytes
slot_idle_ttl_seconds = 600                       # 0 (reaper disabled) or 30..86400
slot_idle_protected_capabilities = ["coding"]     # omitted or [] falls back to ["coding", "full"]

# Use [capabilities.<id>] ONLY for fields intentionally overridden (e.g., pinned image)
[capabilities.office]
image = "registry.example.com/sandbox/office@sha256:<64-hex-digest>"
```

**Four rules to prevent config footguns**:
1. **Never duplicate `enabled = true` inside `[capabilities.<id>]`**: Stage 5 overrides Stage 4, so removing the ID from `enabled_plugins` will not disable the plugin.
2. **Never partially override `env` or `tmpfs` in `[capabilities.<id>]`**: TOML overrides perform **full map replacement**, wiping all other entries from `capability.yaml`.
3. **Align POSIX UIDs**: Under `workspace_storage.mode = "posix"`, `composable.default_workload_user` must equal `runtime.docker.user` (default `65532:65532`) and the `sandbox serve` process `euid`.
4. **Configure governance modules independently**: `RuntimePolicy` ceilings, four-tier tenant quotas (`[composable.quota]`), durable WAL metering (`[composable.metering]`), and Docker writable-layer disk limits (which do not cap `/mnt/user-data` volumes) are separate controls.

### 6.3 Hot Reload Semantics & Running-Slot Impact Matrix

- **Triggers**:
  - `POST /composable/capabilities/reload` (`instances:admin`): Re-parses `enabled_plugins` / `[capabilities.*]` from `config.toml`, rescans `plugins_dir` / `blocks_dir`, and atomically swaps `Registry` on success (retaining prior `Registry` on failure).
  - `SIGHUP` (Unix): Reloads local API auth, Solo Fleet auth, and capability `Registry` **independently** (no cross-subsystem atomic transaction).
- **Startup-immutable settings (require restart)**: `RuntimePolicy` ceilings, `default_workload_user`, `require_pinned_images`, `plugins_dir`/`blocks_dir`, WarmPool topology/digests (changes reject reload), and Gateway/UDS startup state.

| Action | Registry | Running Containers | Web Gateway / Frame Cache | Existing Python `code/contexts` |
| :--- | :--- | :--- | :--- | :--- |
| Edit `version`/`category`/`tags` only | Updated (`SpecDigest` unchanged) | Preserved | Preserved | Preserved |
| Edit `image`/`env`/`command`/`tmpfs`/`resources`/`view_policy` | Updated (`SpecDigest` changed); new attaches use it | **Not auto-replaced** | Revoked & cleared | **Not auto-destroyed** (see note below) |
| Disable capability | Blocked from discovery, attach & routing | **Not auto-destroyed** | Revoked & cleared | **Not auto-destroyed** (explicitly delete or detach) |
| Explicit `DELETE .../slots/:capability_id` | Definition preserved | Stopped & destroyed (`outcome_unknown` on failure) | Revoked immediately | Terminated & unbound immediately |

> **Existing `code/contexts` reload caveat**: Existing context bindings stay attached to the old slot after reload/disable, and subsequent `/execute` calls on an existing `ctx_id` check slot binding only (not tightened Registry permissions). Explicitly delete contexts or detach the actual provider slot to block further runs.

#### Lifecycle Runtime Semantics

- **Global idle reaper toggle**: Local Composable auto-starts an adaptive idle reaper when `composable.slot_idle_ttl_seconds > 0` (`0` disables reaping completely). The HA constructor `NewProductionHAComposableRuntime` does not auto-start an idle reaper (host integrators own scheduling).
- **Per-capability `idle_detach_ttl_seconds`**: A positive value overrides the global TTL (shorter or longer). Disabled capabilities whose definitions stay in Registry keep their defined TTL for existing slots; removed capabilities fall back to global TTL. `slot_idle_protected_capabilities` remain exempt and do not accelerate sweep ticks.
- **Hot-reload ticker recalculation**: Successful reloads update both per-capability thresholds and the live sweep interval (`max(5s, min(minTTL/4, 60s))` across unprotected enabled capabilities). Changing global `slot_idle_ttl_seconds` or `slot_idle_protected_capabilities` requires a restart.
- **`max_lifetime_seconds` & idle footprint**: `max_lifetime_seconds` is parsed, hashed into `SpecDigest`, and bounds-checked (`<= 24h`), but no automatic lifetime reaper enforces it yet. Unattached capabilities without WarmPools hold zero running containers; attached containers are freed via explicit detach or idle reclamation.

### 6.4 Release, Canary & Rollback SOP

Registry does not natively serve multiple versions under one capability ID or percentage traffic splitting:

| Scenario | Recommended Practice |
| :--- | :--- |
| **Metadata-only update** | Update `version`/`category`/`tags` → reload (non-disruptive) |
| **Image / runtime upgrade** | Pin new `@sha256:` → reload → inspect & explicitly `DELETE` old slots to re-attach on the new digest |
| **Canary / A-B validation** | Publish a separate ID (e.g., `office-canary`) in `enabled_plugins` with isolated output subdirectories |
| **Rollback** | Restore prior `@sha256:` → reload → explicitly detach & re-attach slots as needed |
| **WarmPool changes** | Perform a planned controller restart (reload rejects WarmPool set/digest changes) |

#### Emergency Security Disable Runbook (6-Step Closure)

1. **Check overrides & reverse `provides`**: Audit `[capabilities.<id>]` overrides and every composite referencing the target (an enabled composite referencing a disabled target causes Registry compilation to fail closed).
2. **Disable & reload**: Remove the ID from `enabled_plugins`, trigger reload, and verify it disappears from `GET /composable/capabilities`.
3. **Enumerate across all affected tenants**: List both direct slots **and** actual `provided_by` composite slots using credentials covering every tenant (single-tenant `GET /composable/workspaces` hides other tenants).
4. **Detach slots**: Confirm new attaches are rejected, then call `DELETE .../slots/:capability_id` (note `DELETE` fences on Workspace Generation, not exact `SlotID`/`SlotGeneration`).
5. **Verify full teardown**: Check every `DELETE` response, re-query `GET /composable/workspaces/:id` to confirm `data.slots` no longer lists the observed slot identity (there is no standalone `GET .../slots/:capability_id` route), and confirm stale Python contexts vanished from `GET .../code/contexts` and return `404 instance.not_found` on execute.
6. **Escalate incomplete closure**: Treat any `outcome_unknown` slot, uncovered tenant, or missing scope as **incomplete teardown** requiring operator intervention.

---

## 7. Downstream HTTP Integration Contract

### 7.1 Required Scope Matrix

| Operation | Required Scope |
| :--- | :--- |
| `GET` `capabilities`, `network-policies`, `workspaces`, `egress/events`, `code/contexts`, `snapshots`, `frame`, `recordings` | `composable:read` |
| Workspace create/destroy, slot attach/detach, `ensure`, `exec`, `code/contexts` write, snapshots write, recordings write | `composable:rw` |
| Issue/revoke `control` Grants or Live Connections, manage `control-leases` | `composable:grant` |
| Issue/revoke `view` Grants or `view` Live Connections | `composable:grant:view` or `composable:grant` |
| Grant issuance with `auto_attach: true` | **Both** Grant scope **and `composable:rw`** when the slot is not yet Ready (already-Ready slot needs Grant scope only) |
| Metering read/ack | `composable:metering` |
| `POST /composable/capabilities/reload` | `instances:admin` |

> **Authorization boundaries**: `composable:rw` does not imply `composable:read`; `instances:admin` does not imply Composable scopes; `TenantID` and owner derive strictly from the authenticated Principal, never the request body.

### 7.2 Response & Error Envelopes (Handle Both Shapes)

1. **Standard middleware envelope** (most endpoints; errors serialize `"data": null`):
   ```json
   // Success (HTTP 200)
   {"code":"ok","message":"success","success":true,"data":{},"time":"2026-12-29T10:00:00Z","latency":12}

   // Typed business error (HTTP 400 / 404 / 409 / 429 / 501 / 503)
   {"code":"instance.not_found","message":"instance not found","success":false,"data":null,"time":"2026-12-29T10:00:00Z","latency":3}
   ```
2. **Direct JSON errors** (auth, gateway, frame, and certain policy errors omit `success`/`data`/`time`/`latency`):
   ```json
   {"code":"gateway_unavailable","message":"web gateway is not enabled"}
   ```

### 7.3 Optimistic Concurrency (`ETag` / `If-Match` / `expected_generation`)

Workspaces return `ETag: "<gen>"` and `data.generation`. Invalid values (`0`, `null`, malformed quotes, conflicting sources) return `400`; stale generations return **`409 Conflict` (`code: "instance.workspace_busy"`)** (not `412`). `WorkspaceGeneration` and `SlotGeneration` are distinct and non-interchangeable.

| Enforcement Tier | Endpoints |
| :--- | :--- |
| **Header `If-Match` / Query / Body** (all provided must match) | Attach Slot, Ensure, Exec, Code Context Create, Snapshot Create/Restore |
| **Header `If-Match` or Query `?expected_generation=` only** (body ignored) | `DELETE` Detach Slot, `DELETE` Destroy Workspace, `POST` Grant Issue, `GET` Frame (also accepts `?expected_slot_generation=`) |
| **No unified generation check** (`If-Match` ignored) | `POST .../code/contexts/:id/execute`, `POST .../reset`, `DELETE .../code/contexts/:id`, `DELETE .../snapshots/:id` |

### 7.4 Core Endpoint Contracts

| Endpoint | Wire Summary & Key Pitfalls |
| :--- | :--- |
| `GET /composable/capabilities` | `data` lists enabled capabilities (`id`, `version`, `category`, `tags`, `source`, `adapter`, `workspace_mount_mode`, access modes, `web_accessible`, `composite_provides`, `observation_features`). **No `"enabled"` field**—presence means enabled. |
| `GET /composable/workspaces/:id` | Returns `data.slots` (`capability`, `slot_id`, `slot_generation`, `access_mode`, `state`, `web_accessible`, `created_at`). **No `data.capabilities` field**; check `slot.state == "ready"`. |
| `POST /composable/workspaces/:id/capabilities/:capability_id/ensure` | Idempotently reuses or cold-attaches; returns `provided_by`, `reused`, `slot` (see error rules below). |
| `DELETE /composable/workspaces/:id/slots/:capability_id` | **Path segment is the capability ID (e.g., `office`), not container `slot_id`.** Revokes streams & Python kernels and destroys the slot. |
| `POST /composable/workspaces/:id/exec` | Requests `AccessModeControl`, auto-attaches if absent, returns output under `data.result.{stdout,stderr,exit_code}` (see limits below). |
| `POST /composable/workspaces/:id/code/contexts` & `/execute` | Persistent `language: "python"` kernel with flattened `data.*` output fields (see limits & `omitempty` rules below). |

#### Detailed Rules for `ensure`, `exec`, and `code/contexts`

- **`ensure` resolution & error codes**:
  - Explicit `""`, whitespace, `null`, invalid `access_mode`, or a mode unsupported by the target → `400`.
  - Supported mode conflicting with an existing direct slot, a direct slot whose persisted mode is disallowed after reload, or multiple matching composite providers → `409`. Composites with a mismatched active mode are skipped.
- **`exec` eligibility, limits & output**:
  - Eligible when `adapter: exec` or `provides` includes `coding`; `view`-only plugins fail closed before attach or composite reuse. Cold-attaches automatically when no matching Ready slot exists (`auto_attached: true` on actual cold attach; `false` on direct/composite reuse) without affecting `coding`.
  - Bounds: `32 KiB` command; **`256 KiB` stdout / `256 KiB` stderr (silently truncated; `ExecResult` has no `truncated` field)**; `64` env entries (`128B` key / `8 KiB` val / `32 KiB` total); `30s` default / `300s` max timeout.
  - HTTP `200` does not guarantee `exit_code == 0`; persist large artifacts to `/mnt/user-data`.
- **`code/contexts` eligibility, limits & `omitempty` fields**:
  - `language: "python"` only; requires an exec-capable `control` slot, `/bin/sh`, stdlib `python3`, and writable `/tmp` (**zero Jupyter/IPython/ipykernel requirement**).
  - Bounds: `256 KiB` code/output; `512 KiB` per display / `2 MiB` total / `8` displays; `8 MiB` frame; `30s` default / `300s` max timeout; **8 contexts/slot, 64 per KernelPool**; `10s` startup timeout; `15m` idle TTL (pruned on access). List items include `capability` and `provided_by`.
  - Response fields sit directly on `data`: `data.{result,stdout,stderr,error,truncated,timed_out,kernel_restarted,display_data}` (discovery also exposes `supported_access_modes` and `default_access_mode` on `GET /composable/capabilities`).
  - Fields `result`, `truncated`, `timed_out`, `kernel_restarted`, `error`, and `display_data` use `omitempty` (omitted when zero/empty; successful runs still include non-empty `display_data` and omit `result` when there is no expression value).
  - Treat omitted booleans as `false` and omitted `error` as no exception; Python exceptions return HTTP `200` with `data.error`; hard timeouts + `2s` grace can return `timed_out: true, kernel_restarted: true`.

**Request & response shape contrast (do not share one deserializer)**:

```json
// POST /composable/workspaces/ws-1/exec -> data (auto_attached=true on actual cold attach)
{"workspace_id":"ws-1","workspace_generation":1,"capability":"office","provided_by":"office","slot_id":"slot-...","auto_attached":true,"result":{"stdout":"ok\n","stderr":"","exit_code":0}}

// POST /composable/workspaces/ws-1/code/contexts request body
{"language":"python","capability":"office","cwd":"/mnt/user-data"}

// POST /composable/workspaces/ws-1/code/contexts/<ctx_id>/execute request body
{"code":"21 * 2","timeout_seconds":30}

// POST /composable/workspaces/ws-1/code/contexts/<ctx_id>/execute -> data (omitempty zero fields omitted on normal success)
{"context_id":"ctx-...","workspace_id":"ws-1","capability":"office","provided_by":"office","slot_id":"slot-...","execution_count":1,"result":"42","stdout":"","stderr":"","duration_ms":4}
```

### 7.5 Post-Reclamation & Fault Recovery Rules

- **Idle reaping vs contexts**: Idle Python `code/contexts` do **not** keep a slot alive against idle reaping (slots are pinned only during active `Create`/`Execute`/`Reset` calls; activity probes track Gateway, Live, Recording, and any wired PreviewBroker).
- **After slot detach/reap**:
  - `POST .../exec`: Transparently re-attaches a fresh container (`auto_attached: true`) subject to enablement, quota, image, and storage health; `/mnt/user-data` persists while `/tmp` resets.
  - `POST .../code/contexts/:ctx_id/execute`: Returns **`404 instance.not_found`**. Clients must handle both **`404`** and **`kernel_restarted: true`** by recreating or re-initializing context state.
- **MCP discovery**: `cmd/mcp-server` queries `GET /composable/capabilities` dynamically on every `tools/list` and composable tool call.

### 7.6 `web-http` End-to-End Browser Access Flow

1. **Configure Web Gateway at startup** (cannot be hot-enabled via reload; port must differ from API, enabled Provider, and Live ports; for cross-kernel hosts see `docker_exec_mux` in §9.2):
   ```toml
   [composable.uds]
   socket_root = "/run/sandbox-uds"  # required for linux_uds; clean abs path <= 64 bytes

   [composable.gateway]
   enabled = true
   host = "127.0.0.1"                # loopback only
   port = 8085
   base_domain = "localhost"         # localhost or subdomain only
   ```
2. **Mint a one-time Grant** (default TTL `60s`):
   ```http
   POST /composable/workspaces/ws-1/slots/doc-preview/grants
   {"access_mode": "view", "auto_attach": true}
   ```
   Returns `grant_id`, `grant_token`, `origin` (isolated per slot/generation/mode), `redeem_url`, `access_mode`, `expires_at`. (`view` slots cannot mint `control` grants; when `require_readonly_mount = true`, `control` slots cannot mint `view` grants.)
3. **Redeem the Grant in the browser (same-site constraints)**:
   - `redeem_url` accepts `POST` only (JSON or `application/x-www-form-urlencoded`), rejects `Origin: null` and `Sec-Fetch-Site: cross-site`, and returns `405` on `OPTIONS`—so cross-origin `application/json` `fetch` calls fail CORS preflight.
   - Use a **same-site** form `POST` navigation (still bound by `Sec-Fetch-Site: cross-site` rejection) or controlled same-origin submission (`grant=<grant_token>`) to receive the Host-only `HttpOnly` `SameSite=Lax` cookie (default TTL `3600s`) and `303` redirect.
   - Ensure browser/host loopback resolution works for `*.localhost`.
4. **Access the isolated `origin`**: WebSockets require exact matching `Origin`; mutating HTTP requests require matching `Origin`, or (when `Origin` is omitted) `Sec-Fetch-Site: same-origin`.
5. **Revoke immediately** via `DELETE /composable/grants/:grant_id` to close active streams.

---

## 8. CLI Workflow & End-to-End Acceptance Standards

### 8.1 Offline CLI & Its Exact Validation Scope

```bash
sandbox capability init my-tool --adapter exec --dir ./plugins
sandbox capability init my-ui   --adapter web-http --dir ./plugins
sandbox capability validate ./plugins --workload-user 1001:1001
sandbox capability validate ./plugins --workload-user 1001:1001 --require-pinned-images
sandbox capability list --plugins-dir ./plugins --json
```

**Offline validation scope & 3 explicit caveats** (`sandbox capability validate` compiles each manifest **independently** without full `enabled_plugins` + TOML merging):
1. **Cross-external-plugin `provides` false rejects**: If external plugin A lists external plugin B in `provides`, single-manifest validation rejects A because B is absent from A's isolated validation registry.
2. **Digest-pinning gap vs live startup**: Offline validation disables unrelated built-ins, so an external plugin passing `--require-pinned-images` can still fail at `sandbox serve` startup if default-enabled `coding` (`alpine:3.24`) is unpinned.
   - Conversely, referencing an unpinned built-in target in `provides` fails offline `--require-pinned-images`. Replace `init`'s `:local` tag with `@sha256:` before validating with `--require-pinned-images`.
3. **Single-file / single-subdir differences**: Validating one file with a built-in ID treats it as a preset override (whereas `plugins_dir` rejects shadowing at startup), and targeting a single plugin subdir uses `LoadFile` rather than `LoadDir`'s subdir-name & full-tree symlink checks. Always confirm with a real `sandbox serve` startup.

### 8.2 Two-Stage Plugin CI Acceptance

#### Stage A: Hardened Image Permissions & Toolchain Check (Fail-Fast, No `0777`)

```bash
#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE:?Set IMAGE to the locally built plugin image}"

docker run --rm \
  --pull=never \
  --init \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --network=none \
  --user=1001:1001 \
  --memory=2g \
  --cpus=2 \
  --pids-limit=512 \
  --workdir=/mnt/user-data \
  --tmpfs /mnt/user-data:rw,nosuid,nodev,size=128m,mode=0750,uid=1001,gid=1001 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777 \
  --tmpfs /home/sandbox/.config:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=1001,gid=1001 \
  --tmpfs /home/sandbox/.cache:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=1001,gid=1001 \
  --env SANDBOX_ACCESS_MODE=control \
  --entrypoint /bin/sh \
  "$IMAGE" \
  -ec '
    # Keep UID and GID as separate statements; chaining with && masks failures under errexit
    test "$(id -u)" = 1001
    test "$(id -g)" = 1001
    test "$HOME" = /home/sandbox
    # Verify actual read-only root mount flag via /proc/mounts (not just non-root touch /)
    awk '"'"'$2 == "/" { found=1; ok=0; split($4, o, ","); for (i in o) if (o[i] == "ro") ok=1 } END { exit !(found && ok) }'"'"' /proc/mounts
    mkdir -p workspace uploads outputs
    touch workspace/.ok "$HOME/.cache/.ok" "$HOME/.config/.ok"
    # Replace with your toolchain smoke check (include stdlib tempfile for Python):
    python3 -u -c "import ast,json,tempfile; f=tempfile.TemporaryFile(); f.close(); print(\"ok\")"
  '
```

> **Scope note**: Stage A simulates an initialized workspace via privately owned tmpfs and checks image permissions/binaries only; it does **not** prove Docker Volume/POSIX persistence or real entrypoint behavior.

#### Stage B: Real Entrypoint, Signal & Lifecycle Check

Run the manifest's real `spec.runtime.command` (without `--entrypoint`) through `sandbox serve` and verify:
- [ ] **`exec` plugin**: Stays alive, `POST .../exec` cold-attaches (`auto_attached: true`), exits within `stop_timeout_seconds` on `SIGTERM`, and—for `mount_mode != none`—rejects writes to `/mnt/user-data` in `view` mode.
- [ ] **`web-http` plugin**: Creates `0600` `/run/sandbox-cap/cap.sock`, listens on zero external ports and publishes zero container TCP ports, answers `GET /` with `200..399`, and passes Grant redeem, read-only fencing, and revocation.
- [ ] **Lifecycle**: `DELETE /composable/workspaces/:id/slots/:capability_id` (with `If-Match`) tears down the container and invalidates old Python contexts (`404`), and subsequent `exec` re-attaches cleanly.
- Native Linux Docker hosts can run [`scripts/linux-composable-smoke.sh`](../scripts/linux-composable-smoke.sh) (CI: [`.github/workflows/composable-e2e.yml`](../.github/workflows/composable-e2e.yml)).

### 8.3 Platform Verification Matrix

| Environment | Reliably Verifies | Does Not Prove |
| :--- | :--- | :--- |
| **macOS Docker Desktop** | Container UID/RO rootfs/tmpfs/toolchain, `docker_exec_mux` | Native Linux POSIX ownership, `linux_uds` |
| **Native Linux Local Docker** | Real bind/volume permissions, `linux_uds`, PID namespace, full smoke | Remote daemon file-path sharing |
| **Remote Docker Engine** | Container toolchain, `docker_exec_mux` (with daemon-side shim) | Controller-local bind paths visible on daemon |
| **gVisor / Kata** | `exec` plugins & `docker_exec_mux` under isolated OCI runtime | Host-kernel `linux_uds` peer PID checks |
| **Kubernetes** | Pod security context, K8s runtime behavior | That Local Docker scripts cover Pod identity/mount semantics |

---

## 9. Advanced Capabilities, Cross-Kernel Transport & Cluster Evolution

### 9.1 Composite Capabilities (`spec.provides`)

- **Slot reuse only**: `provides` lets an attached composite slot satisfy target requests (e.g., `full` providing `coding`/`browser`/`desktop`). It does **not** install dependencies, launch extra containers, or network sibling slots.
- **Dependency closure**: Every target ID must exist; an enabled composite cannot provide a disabled target (enabling `full` requires enabling its targets).
- **Single-hop resolution**: Direct Ready slot first → single-hop enabled composite with compatible `access_mode` (non-recursive; multiple matches fail closed with `409`).
- **Execution checks**:
  - `exec` and `code/contexts` verify that both target and final provider are exec-capable (`adapter: exec` or `provides` containing `coding`) and allow `control` in the active Registry, enforcing target `SupportsAccessMode` before reuse (excluding stale `control` slots tightened via reload).
  - Omitted `access_mode` on `ensure` may still reuse a Ready composite whose active Registry allows its persisted mode (see §5.2).

### 9.2 Web Transport Comparison

| Transport | Local TOML | Core Prerequisites | Identity & Security Boundary |
| :--- | :---: | :--- | :--- |
| **`linux_uds`** (default) | Supported | Native Linux local `unix://` Docker (rejects Docker Desktop, Colima, Lima, OrbStack, rootless, userns); aligned UID/GID | `openat(O_PATH\|O_NOFOLLOW)`, inode, `SO_PEERCRED`, dual PID namespace |
| **`docker_exec_mux`** | Supported | Docker `ExecAttach` + static Linux ELF64 `sandbox-slot-shim` matching container `GOARCH` (controller-verifiable & daemon-mountable) | Immutable container identity + `SlotGeneration`; zero plugin TCP ports published (Gateway still listens on its own port, e.g., `127.0.0.1:8085`) |
| **`pod_mtls`** | **Not a Local TOML option** | Kubernetes Runtime + isolated `supervisor` key domain | TLS 1.3 mTLS + SPKI pin |

Build a static `sandbox-slot-shim` (match `GOARCH=amd64` or `arm64` to your container):

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
  -o /usr/local/bin/sandbox-slot-shim ./cmd/sandbox-slot-shim
```

```toml
[composable.gateway]
enabled = true
transport = "docker_exec_mux"
slot_shim_binary = "/usr/local/bin/sandbox-slot-shim"
```

### 9.3 ADR 0066 Internal Primitives & Cluster Evolution Status

| Component | Status | Summary |
| :--- | :--- | :--- |
| **Tiered Activation Planner** (`internal/composable/planner`) | **Internal Go API** | Pure 6-stage planner (`Reuse → CompositeReuse → Bundle → Process → Prepared → Cold`) |
| **3-Tier Storage Planner** (`internal/composable/storage_tiers.go`) | **Internal Go API** | `PlanStorageTiers` for toolchains, extensions, and cache tiers; no Local TOML/HTTP wiring yet |
| **Cross-Slot L7 Preview** (`PreviewGrant` + `PreviewBroker`) | **Internal Go API** | Port-fenced `control`-only preview broker with dual-end revocation; no Local HTTP routes yet |
| **HA / Kubernetes Assembly** (`cmd/composable_ha.go` + `k8sruntime` + `pgstore` + `valkeynotify`) | **Internal Go API** | Multi-replica Go assembly requiring explicit host wiring and scheduling |

**Accurate integration boundaries**:
- **Tiered Activation Planner**: `Manager.EnsureCapabilityForTenant` currently invokes direct reuse, composite reuse, and cold attach; `k8sruntime` separately implements co-located `dev_rw` backends, external read-only BFFs, Peer Pods, and `Prepared`/`Extension` entrypoints.
- **3-Tier Storage Planner**: Plans Tier 1 (`/opt/sandbox-toolchains/<id>` RO), Tier 2 (`/extensions` RO), and Tier 3 (`/var/cache/sandbox` RW `noexec` + cache env vars), but is **not auto-wired in Local `sandbox serve` or HA assembly**—external plugins must still declare their own `tmpfs` and `env`.
- **Cross-Slot L7 Preview**: Uses `p<port>-<lease8>.preview.sandbox.internal`, blocks reserved ports (`<1024`, `>65535`, `5900-5999`, `8443-8444`, `9222-9223`, `18080`), restricts issuance to `control`, and enforces dual-end revocation. Host Go integrators must supply `WithPreviewBroker`, dialer, and routing.
- **HA / Kubernetes Assembly**:
  - Callers wire `Registry`, `pgstore.Store`, and `k8sruntime.Runtime`, and own idle reaping & cross-replica activity protection (`NewProductionHAComposableRuntime` does not auto-start a reaper).
  - **Local-to-K8s migration caveat**: K8s `RuntimePod` workers run on `/workspace` via `sandbox-pod-runtime` and **do not pass through all Local manifest fields (`command`/`tmpfs`/`working_directory`)**, so zero-change portability across both paths is not guaranteed.

---

## Appendix A: Built-In & Community Reference Implementations

| Capability | Manifest | Adapter | Workspace Mount | Notes |
| :--- | :--- | :--- | :---: | :--- |
| `coding` | [`profiles/coding/capability.yaml`](../profiles/coding/capability.yaml) | `exec` | `rw` | Only default-enabled base (`alpine:3.24`) |
| `coding-dev` | [`profiles/coding-dev/capability.yaml`](../profiles/coding-dev/capability.yaml) | `exec` | `rw` | Lean Alpine 3.24 `bash`/`git`/`python3`/`node` base with `/mnt/projected` tmpfs |
| `coding-data` | [`profiles/coding-data/capability.yaml`](../profiles/coding-data/capability.yaml) | `exec` | `rw` | Lean Debian Bookworm (`glibc`) Python 3.12 data/document + Node.js runtime with `/mnt/projected` tmpfs |
| `browser` | [`profiles/browser/capability.yaml`](../profiles/browser/capability.yaml) | `cdp` | `ro` | Hardened Chromium (read-only workspace default) |
| `desktop` | [`profiles/desktop/capability.yaml`](../profiles/desktop/capability.yaml) | `desktop` | `rw` | Isolated Linux GUI desktop |
| `full` | [`profiles/full/capability.yaml`](../profiles/full/capability.yaml) | `desktop` | `rw` | Composite (`provides: [coding, browser, desktop]`) |
| `vscode` | [`profiles/vscode/capability.yaml`](../profiles/vscode/capability.yaml) | `web-vscode` | `rw` | UDS `code-server` + dedicated read-only viewer |
| `jupyter` | [`profiles/jupyter/capability.yaml`](../profiles/jupyter/capability.yaml) | `web-jupyter` | `rw` | UDS `JupyterLab` + protocol-level read-only fencing |
| `flutter` (Community) | [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md) | `exec` | `rw` | Zero-Go-code external toolchain example |
| `mcp-sandbox` (Community) | [`examples/plugins/mcp-sandbox/`](../examples/plugins/mcp-sandbox/README.md) | `exec` | **`ro` (`view` only)** | Isolated RO MCP example (fail-closed rejected by `/exec`, `/code/contexts`, and `control` `/ensure`) |

---

## Appendix B: Common Errors & Troubleshooting

| Symptom / Error | Root Cause | Fix |
| :--- | :--- | :--- |
| Startup error `unsupported file ... in plugins directory` | Non-manifest file (`README.md`, `.sh`) at top level of `plugins_dir` | Move non-manifest files inside `<plugins_dir>/<id>/` |
| Startup error `path component ... is a symlink` | Symlink in `plugins_dir` path chain or plugin directory | Use real physical paths with zero symlinks |
| Still enabled after removing from `enabled_plugins` | `[capabilities.<id>]` still contains `enabled = true` | Remove redundant `enabled = true` from TOML |
| POSIX startup error `must match runtime.docker.user` or `workspace UID mismatch` | `default_workload_user`, `runtime.docker.user`, and process `euid` differ | Align all three to the same positive numeric UID |
| `POST /composable/workspaces` returns `400 instance.invalid_spec` | `workspace_storage.mode = "s3"` active | Switch to `docker_volume` or `posix` for Composable multi-slot sessions |
| `web-http` attach times out / `web capability not ready` | Socket missing at `/run/sandbox-cap/cap.sock`, or `GET /` returned `401`/`403`/`404` | Return `200..399` for unauthenticated `GET /` without write side effects |
| `POST .../code/contexts/:id/execute` returns `404 instance.not_found` | Slot reaped/detached or context evicted after `15m` idle | Catch `404` and recreate context via `POST .../code/contexts` |
| `POST .../exec` output truncated or Python state lost | Exceeded `256 KiB` stdout/stderr cap or hit hard timeout (`kernel_restarted: true`) | Persist large outputs to `/mnt/user-data`; check `kernel_restarted` and re-init |

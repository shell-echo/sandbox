# Multi-Container Pod Runtime & Extension Guide (`podruntime/`)

[简体中文](pod-runtime.zh-CN.md)

`podruntime/` and [`cmd/sandbox-pod-runtime/`](../cmd/sandbox-pod-runtime/) provide a standalone, general-purpose, zero-external-runtime-dependency **multi-container in-pod runtime infrastructure** for unprivileged Kubernetes Pods and isolated container fleets—requiring no Docker Socket, no privileged cgroup delegation, and remaining fully compatible with `readOnlyRootFilesystem: true`.

> **Contract Scope**
> These packages provide internal execution, file safety, cross-node workspace mobility, and extensibility primitives. They do **not** modify the locked [Provider Contract](../contract/) or [Product Contract](../product-contract/).

## TL;DR & Quick Navigation

One static binary (`sandbox-pod-runtime`) powers three isolated UID `1000` containers inside a single hardened Pod: a `supervisor` holding signing keys and control-plane state, a zero-socket `worker` executing commands, and an on-demand `browser` container.

| Section | What You'll Find |
| :--- | :--- |
| [1. Architecture](#1-architecture-same-image-3-container-pod-uid-1000) | 3-container Pod topology, isolation boundaries, and container roles |
| [2. Package Layout](#2-package-layout) | Map of every `podruntime/*` and `driver/kubernetes/` package |
| [3. Core HTTP Control Plane](#3-core-http-control-plane-mutual-ed25519-auth) | Unauthenticated probes and Ed25519-authenticated `/v1/*` routes |
| [4. Four Ways to Extend](#4-four-ways-to-add-custom-scripts-code-tools--software) | Choosing among dynamic bundles, Go hooks, K8s sidecars, and derived images |
| [5. Runnable Example](#5-runnable-example) | Single-command `go run` end-to-end walkthrough |

---

## 1. Architecture: Same-Image 3-Container Pod (UID 1000)

All three containers run inside one hardened Pod (`restartPolicy: Never`, `shareProcessNamespace: false`, `runAsUser: 1000`, `runAsGroup: 1000`, `cap-drop ALL`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`):

```text
Caller / Gateway (podruntime/client, mutual Ed25519 auth)
        │  HTTP + Ed25519 request/response signing & replay cache
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│ supervisor (UID 1000)                                                │
│  • Sole holder of Ed25519 keys (caller.pub, server.priv) & TLS certs │
│  • Probes: /livez, /restore-ready, /readyz (optional --probe-listen) │
│  • One-time bootstrap UDS (closes & unlinks socket after accept)     │
│  • Exec receipts, FD-confined files, workspace sync, /extensions     │
├──────────────────────────────────────────────────────────────────────┤
│ worker (UID 1000 · isolated PID/Mount NS · worker-seccomp.json)      │
│  • Sets PR_SET_DUMPABLE=0 (blocks same-UID reads of /proc/1)         │
│  • PID 1 PIDNamespaceSweeper (SIGSTOP → SIGKILL → wait4 + 2× /proc)  │
│  • Non-interactive 0600 scripts, minimal BaseEnv, zero open sockets  │
│  • /uploads & /extensions mounted kernel ReadOnly: true              │
├──────────────────────────────────────────────────────────────────────┤
│ browser (UID 1000 · isolated PID/Mount NS · chromium-seccomp.json)   │
│  • Single-flight lazy headless Chromium + idle shutdown & reaping    │
│  • Confined /cdp/* proxy (403 on non-/cdp/ & non-loopback Origin)    │
└──────────────────────────────────────────────────────────────────────┘
```

### Container Roles & Hardening

- **`supervisor` (UID 1000)**:
  - Sole container holding private Ed25519 keys (`caller.pub`, `server.priv`) and optional TLS/mTLS certificates (`--tls-cert-file`, `--tls-key-file`, `--tls-client-ca-file`).
  - Exposes `/livez`, `/restore-ready`, and `/readyz` (with an optional dedicated HTTP `--probe-listen` port when mTLS is active).
  - Accepts a one-time worker bootstrap UDS, then manages authoritative exec receipts, cancellation tombstones, directory-FD-confined files, workspace sync, and dynamic read-only extensions.
- **`worker` (UID 1000, isolated PID/Mount NS, `worker-seccomp.json`)**:
  - Hardens itself at startup with `PR_SET_DUMPABLE=0` to block same-UID child processes from inspecting `/proc/1`.
  - Runs `PIDNamespaceSweeper` as Linux PID 1 (`SIGSTOP → SIGKILL → wait4` + double `/proc` verification).
  - Executes non-interactive `0600` temporary scripts with a minimal explicit `BaseEnv`, opens zero listening sockets, and mounts `/uploads` and `/extensions` kernel read-only (`ReadOnly: true`).
- **`browser` (UID 1000, isolated PID/Mount NS, `chromium-seccomp.json`)**:
  - Single-flight lazy headless Chromium supervisor with optional idle shutdown and crash reaping without business replay.
  - Exposes a strictly confined `/cdp/*` proxy that returns `403` for non-`/cdp/` paths and non-loopback `Origin` headers.

---

## 2. Package Layout

| Package | Focus | Key Capabilities |
| :--- | :--- | :--- |
| [`podruntime/bootstrap/`](../podruntime/bootstrap/) | Transport & Auth | One-time UDS handshake (`ListenOnce`/`DialOnce`), mutual Ed25519 auth signing headers (`Range`, `Content-Range`, `X-Total-Size`, `X-Chunk-SHA256`), O(1) FIFO replay cache, `ProbeController`. |
| [`podruntime/rpc/`](../podruntime/rpc/) | In-Pod RPC | Bounded async send queue, per-write deadline, strict JSON (`DisallowUnknownFields`) framed RPC over the single bootstrap UDS. |
| [`podruntime/exec/`](../podruntime/exec/) | Command Execution | Non-interactive script runner, hard timeout + `NoOutputTimeout`, `WaitDelay` pipe handling, `ExecHook` interface, single-lock cleanup linearization, fail-closed quarantine. |
| [`podruntime/files/`](../podruntime/files/) | Confined Files | Directory-FD (`openat`/`unlinkat`/`renameat`/`mkdirat` + `O_NOFOLLOW`) atomic writes/appends/deletes, per-path write locks, exact-length `Range` reads, glob `Find`, regex `Search`. |
| [`podruntime/workspace/`](../podruntime/workspace/) | Workspace Sync | `GenerationalStore`, ancestor-safe `DiffManifests`, `Coordinator`, and resumable `TransferManager` (details below). |
| [`podruntime/extensions/`](../podruntime/extensions/) | Dynamic Bundles | Content-addressed, SHA-256-verified read-only user extension bundles (`Install`/`List`/`Remove`). |
| [`podruntime/browser/`](../podruntime/browser/) | Lazy Chromium | Single-flight lazy browser manager (independent launch context, `IdleTimeout`, clean `Close` reap wait) and strict `/cdp/*` proxy. |
| [`podruntime/supervisor/`](../podruntime/supervisor/) | Control Server | Embeddable server combining probes, auth, exec leases, files, workspace, extensions, and custom authenticated Go extension handlers. |
| [`podruntime/client/`](../podruntime/client/) | Go Client SDK | Mutual signature verification, non-replay `Lookup`, streaming chunked downloads, file R/W/search, extension management, and `SyncWorkspaceCrossNode`. |
| [`podruntime/seccomp/`](../podruntime/seccomp/) | Syscall Policy | Hardened worker seccomp profile ([`worker-seccomp.json`](../podruntime/seccomp/worker-seccomp.json)). |
| [`driver/kubernetes/`](../driver/kubernetes/) | K8s Pod Driver | `BuildRuntimePodSpec` (supervisor-only TLS/mTLS Secret mounts, named `rpc`/`probe` ports, HTTPS or dedicated HTTP probes), zero-dependency `RESTClient`, atomic `preconditions.uid` deletion, generation-fenced Pod replacement. |

**`podruntime/workspace/` components**:
- **`GenerationalStore`**: Workspace-isolated incremental storage with small-file packing, 0-byte file support, streaming `WriteGenerationFromDir`, rollback-safe mountpoint `Materialize`, and pin-aware GC.
- **`DiffManifests`**: Ancestor-safe generation diffing for cross-node transfers.
- **`Coordinator`**: Monotonic epochs, write/materialize leases, and sealed checkpoint receipt verification.
- **`TransferManager`**: Resumable upload sessions with payload-bound idempotency.

---

## 3. Core HTTP Control Plane (Mutual Ed25519 Auth)

Unauthenticated health probes: `GET /livez`, `GET /restore-ready`, `GET /readyz`.

All `/v1/*` routes pass through `bootstrap.Authenticator` mutual Ed25519 verification; both success and business error responses carry `X-Sandbox-Response-Signature`:

| Domain | Endpoints |
| :--- | :--- |
| **Lifecycle & Exec** | `POST /v1/state`, `POST /v1/exec`, `POST /v1/exec/cancel`, `GET /v1/exec/lookup`, `GET /v1/worker/status` |
| **Confined Files** | `POST /v1/files/{list,stat,snapshot,find,search}`, `GET /v1/files/stream` (`Range`), `PUT /v1/files/write` (atomic replace/append), `DELETE /v1/files/delete` |
| **Workspace Sync** | `POST /v1/workspace/{epoch,receipt,export/manifest,commit,materialize}`, `GET /v1/workspace/state`, `PUT /v1/workspace/import/chunk`, `GET /v1/workspace/import/progress`, `DELETE /v1/workspace/import/abort`, `POST /v1/workspace/import/commit` |
| **Dynamic Extensions** | `POST /v1/extensions/install`, `GET /v1/extensions`, `DELETE /v1/extensions/remove`, `ANY /v1/ext/<name>/*` |

---

## 4. Four Ways to Add Custom Scripts, Code, Tools & Software

| Method | Rebuild Image? | Trust Boundary | Best Fit |
| :--- | :---: | :--- | :--- |
| **1. Dynamic Read-Only Bundles** (`podruntime/extensions`) | No | Kernel RO `/extensions` | Scripts, libraries, skills, CLI helpers |
| **2. Compile-Time Go Handlers & Hooks** (`supervisor` / `exec`) | Host binary | Trusted `supervisor` process | Custom authenticated RPCs, audit/billing hooks |
| **3. Hardened K8s Sidecars** (`ExtraContainers`) | Separate image | Isolated container, zero keys | Compilers, renderers, tool servers |
| **4. Derived Container Images** (`Dockerfile`) | Yes (5 lines) | Standard container isolation | OS packages, fonts, full toolchains |

### 4.1 Dynamic Read-Only Extension Bundles (`podruntime/extensions`)

Push custom scripts, libraries, or CLI utilities at runtime via `POST /v1/extensions/install` (or `client.InstallExtension`) without rebuilding images:

- `supervisor` validates bundle names, file paths, environment keys (via `capabilities.ValidateEnvMap`), and per-file SHA-256 digests, publishing them atomically at `/extensions/<name>` (`0555` executables, `0444` data/code).
- `worker` and `browser` mount `/extensions` kernel read-only (`ReadOnly: true`), so commands execute `/extensions/<name>/...` without being able to tamper with installed files.

```go
info, err := cli.InstallExtension(ctx, extensions.InstallRequest{
    Name:        "my-scripts",
    Version:     "1.0.0",
    Entrypoints: map[string]string{"analyze": "bin/analyze.sh"},
    Env:         map[string]string{"TOOL_MODE": "strict"},
    Files: []extensions.BundleFile{
        {Path: "bin/analyze.sh", Executable: true, Content: []byte("#!/bin/sh\necho ready\n")},
        {Path: "lib/rules.json", Content: []byte(`{"strict":true}`)},
    },
})
```

### 4.2 Compile-Time Go Extension Handlers & Exec Hooks (`supervisor`, `exec`)

Embed `podruntime/supervisor.Server` in your Go host service:

- Call `sup.RegisterExtensionHandler("mytool", handler)` to mount custom HTTP endpoints at `/v1/ext/mytool/*`—inheriting Ed25519 mutual auth and replay defense without colliding with core `/v1/*` routes.
- Register `exec.ExecHook` implementations via `exec.Config.Hooks` for pre/post-exec auditing, billing, metrics, or policy enforcement.

> **Security Boundary**: `RegisterExtensionHandler` runs inside the `supervisor` process space and is strictly for audited, trusted compile-time code. Run untrusted user code in isolated containers via Method 1 or Method 3.

### 4.3 Custom Hardened Kubernetes Sidecars (`driver/kubernetes`)

Configure `driver/kubernetes.RuntimePodPlan.ExtraContainers` to attach custom compilers, renderers, or tool servers. Each sidecar automatically inherits `RunAsNonRoot` (`1000:1000`), `ReadOnlyRootFilesystem: true`, `AllowPrivilegeEscalation: false`, `CapabilitiesDrop: ["ALL"]`, and the seccomp baseline, with **zero access to supervisor signing secrets**:

```go
plan.ExtraContainers = []kubernetes.ExtraContainerPlan{
    {
        Name:             "custom-renderer",
        Image:            "registry.example.com/team/renderer:1.2.0",
        Command:          []string{"/usr/local/bin/renderer-srv"},
        NanoCPUs:         500_000_000,
        MemoryBytes:      512 << 20,
        MountWorkspaceRO: true,
        MountExtensions:  true,
    },
}
```

### 4.4 5-Line Derived Container Images (`profiles/podruntime/Dockerfile`)

Extend [`profiles/podruntime/Dockerfile`](../profiles/podruntime/Dockerfile) (or `COPY --from` the static `sandbox-pod-runtime` binary) to bundle custom OS packages, fonts, or toolchains. See [`examples/pod-runtime/Dockerfile.custom-example`](../examples/pod-runtime/Dockerfile.custom-example).

---

## 5. Runnable Example

See [`examples/pod-runtime/README.md`](../examples/pod-runtime/README.md) for a single-command `go run` walkthrough exercising custom extension handlers, dynamic script bundle installation, confined file search, and cross-node incremental workspace sync.

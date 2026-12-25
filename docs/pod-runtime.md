# Multi-Container Pod Runtime & Extension Guide (`podruntime/`)

[简体中文](pod-runtime.zh-CN.md)

`podruntime/` and [`cmd/sandbox-pod-runtime/`](../cmd/sandbox-pod-runtime/) provide a standalone, general-purpose, zero-external-runtime-dependency **multi-container in-pod runtime infrastructure** designed for unprivileged Kubernetes Pods and isolated container fleets (no Docker Socket, no privileged cgroup delegation, compatible with `readOnlyRootFilesystem: true`).

> These packages provide internal execution, file safety, cross-node workspace mobility, and extensibility primitives. They do not alter the locked [Provider Contract](../contract/) or [Product Contract](../product-contract/).

## 1. Architecture: Same-Image 3-Container Pod (UID 1000)

Inside a single Pod (`restartPolicy: Never`, `shareProcessNamespace: false`, `runAsUser: 1000`, `runAsGroup: 1000`, `cap-drop ALL`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`), a single binary `sandbox-pod-runtime` runs in three isolated roles:

- **`supervisor` (UID 1000)**: holds private Ed25519 auth secrets (`caller.pub`, `server.priv`), optional supervisor-only TLS/mTLS secrets (`tls.crt`, `tls.key`, `ca.crt` via `--tls-cert-file`, `--tls-key-file`, `--tls-client-ca-file`), private state/staging volumes, separated `/livez`, `/restore-ready`, `/readyz` probes (with optional dedicated HTTP `--probe-listen` port so kubelet probes work cleanly under mTLS), one-time UDS bootstrap listener (closed and unlinked immediately after worker handshake), authoritative exec receipts/tombstones, FD-confined file store, workspace coordinator, generational store, resumable transfer manager, and dynamic extension manager.
- **`worker` (UID 1000, isolated PID/Mount NS, `worker-seccomp.json`)**: hardens itself with `PR_SET_DUMPABLE=0`, uses `PIDNamespaceSweeper` as Linux PID 1 (`SIGSTOP → SIGKILL → wait4` + double `/proc` check), executes non-interactive `0600` scripts with a minimal explicit `BaseEnv`, listens on zero network sockets, and mounts `/uploads` and `/extensions` kernel read-only (`ReadOnly: true`).
- **`browser` (UID 1000, isolated PID/Mount NS, `chromium-seccomp.json`)**: single-flight lazy Chromium supervisor with optional idle shutdown, crash reaping without business replay, and a strictly confined `/cdp/*` proxy (`403` on non-`/cdp/` paths and non-loopback `Origin` headers).

## 2. Package Layout

| Package | Responsibility |
| :--- | :--- |
| [`podruntime/bootstrap/`](../podruntime/bootstrap/) | One-time UDS handshake (`ListenOnce`/`DialOnce`), mutual Ed25519 auth signing request/response headers (`Range`, `Content-Range`, `X-Total-Size`, `X-Chunk-SHA256`) + O(1) FIFO replay cache, separated `ProbeController`. |
| [`podruntime/rpc/`](../podruntime/rpc/) | Bounded async send queue, per-write deadline, strict JSON (`DisallowUnknownFields`) framed RPC over the single bootstrap UDS. |
| [`podruntime/exec/`](../podruntime/exec/) | Non-interactive script runner, hard timeout + `NoOutputTimeout`, `WaitDelay` pipe handling, `ExecHook` extension interface, single-lock cleanup linearization, and fail-closed quarantine. |
| [`podruntime/files/`](../podruntime/files/) | Directory-FD (`openat`/`unlinkat`/`renameat`/`mkdirat` + `O_NOFOLLOW`) atomic file writes/appends/deletes, per-path write locks, exact-length `Range` reads, glob `Find`, and regex `Search`. |
| [`podruntime/workspace/`](../podruntime/workspace/) | Workspace-isolated `GenerationalStore` (small-file packing, 0-byte support, streaming `WriteGenerationFromDir`, rollback-safe mountpoint `Materialize`, pin-aware GC), ancestor-safe `DiffManifests`, `Coordinator` (monotonic epochs, write/materialize leases, sealed checkpoint receipts), and `TransferManager` (resumable upload sessions + payload-bound idempotency). |
| [`podruntime/extensions/`](../podruntime/extensions/) | Content-addressed, SHA-256-verified read-only user extension bundles (`Install`/`List`/`Remove`). |
| [`podruntime/browser/`](../podruntime/browser/) | Single-flight lazy browser manager (independent launch context, `IdleTimeout`, clean `Close`) and strict `/cdp/*` proxy. |
| [`podruntime/supervisor/`](../podruntime/supervisor/) | Embeddable control-plane server combining probes, auth, exec leases, files, workspace, extensions, and custom authenticated Go extension handlers. |
| [`podruntime/client/`](../podruntime/client/) | General-purpose Go client SDK with mutual signature verification, file R/W/search, extension management, and resumable cross-node incremental sync (`SyncWorkspaceCrossNode`). |
| [`podruntime/seccomp/`](../podruntime/seccomp/) | Hardened worker seccomp profile ([`worker-seccomp.json`](../podruntime/seccomp/worker-seccomp.json)). |
| [`driver/kubernetes/`](../driver/kubernetes/) | Multi-container `BuildRuntimePodSpec` (including optional supervisor-only TLS/mTLS Secret projection via `SupervisorTLSSecretName` / `SupervisorTLSRequireClientAuth`, named `rpc`/`probe` container ports, and HTTPS or dedicated HTTP probe routing), dependency-free Core v1 `RESTClient`, atomic `preconditions.uid` deletion, and generation-checked terminal Pod replacement. |

## 3. Four Ways to Add Custom Scripts, Code, Tools & Software

1. **Dynamic Read-Only Extension Bundles (`podruntime/extensions` — zero image rebuild)**:
   Push custom scripts, libraries, or CLI utilities at runtime via `POST /v1/extensions/install` (or `client.InstallExtension`). Supervisor validates paths, environment keys (via `capabilities.ValidateEnvMap`), and SHA-256 digests, publishing them atomically at `/extensions/<name>` (`0555`/`0444`) while `worker` and `browser` mount `/extensions` kernel read-only.
2. **Compile-Time Go Extension Handlers & Exec Hooks (`podruntime/supervisor`, `podruntime/exec`)**:
   Embed `supervisor.Server` and call `RegisterExtensionHandler("mytool", handler)` to mount authenticated endpoints at `/v1/ext/mytool/*` (automatically protected by Ed25519 mutual auth and replay defense), or register `exec.ExecHook` implementations for auditing, metrics, and policy enforcement. *(Trusted compile-time code only; run untrusted user code in isolated containers.)*
3. **Custom Hardened Kubernetes Sidecars (`driver/kubernetes.RuntimePodPlan.ExtraContainers`)**:
   Attach custom software containers (compilers, renderers, tool servers) that automatically inherit `RunAsNonRoot`, `ReadOnlyRootFilesystem`, `AllowPrivilegeEscalation: false`, `CapabilitiesDrop: ["ALL"]`, and zero access to supervisor signing secrets.
4. **5-Line Derived Container Images (`profiles/podruntime/Dockerfile`)**:
   Extend [`profiles/podruntime/Dockerfile`](../profiles/podruntime/Dockerfile) (or `COPY --from` the static `sandbox-pod-runtime` binary) to bundle custom OS packages, fonts, or toolchains. See [`examples/pod-runtime/Dockerfile.custom-example`](../examples/pod-runtime/Dockerfile.custom-example).

## 4. Runnable Example

See [`examples/pod-runtime/README.md`](../examples/pod-runtime/README.md) for a single-command `go run` walkthrough exercising custom extension handlers, dynamic script bundle installation, confined file search, and cross-node incremental workspace sync.

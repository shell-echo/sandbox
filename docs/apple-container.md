# Apple Container

[简体中文](apple-container.zh-CN.md)

This guide covers **two independent uses** of Apple Container (`container` CLI v1.5.0+, Apple `Virtualization.framework` per-container Linux microVMs) on Apple silicon macOS hosts:

1. **MicroVM execution runtime driver (`runtime.driver = "apple_container"`)**: Uses `driver/applecontainer` to run standalone `/instances` and local `/composable` capability slots as lightweight per-container Linux microVMs on single-host macOS dev machines.
2. **Application packaging & smoke test**: Builds and runs the `sandbox` service itself as a Linux `arm64` OCI container.

See [Application Deployment](deployment.md) and [ADR 0047](adr/0047-deployment-levels-slos-and-release-gates.md) for deployment levels and release gates.

> [!IMPORTANT]
> **ADR 0047 Development-Only Boundary**: Apple Container is strictly a **Development-level** single-host macOS local isolation runtime. Production mode (`application.mode = "production"`) fails closed and rejects `runtime.driver = "apple_container"`. Apple Container is **not** wired into the protected Provider surface (`providerapi`) and is **not** a qualified multi-tenant or production target.

---

## Prerequisites

- Apple silicon Mac running a supported macOS release
- Apple Container CLI (`container` v1.5.0+, default `/usr/local/bin/container`)
- `curl` (for the application smoke test)
- Explicit operator setup of system services and the default Linux kernel

Check CLI version and daemon status:

```bash
container --version
container system status
```

If `apiserver` is stopped, start it explicitly:

```bash
container system start
```

If no default `arm64` Linux kernel is configured, install the recommended kernel once:

```bash
container system kernel set --recommended
```

Neither the runtime driver nor repository scripts ever auto-start `apiserver` or download external kernel archives. When services are stopped or the kernel is missing, the driver fails fast with `ErrDaemonNotRunning` or `ErrKernelNotConfigured`.

---

## Part 1: Apple Container Runtime Driver (`runtime.driver = "apple_container"`)

`driver/applecontainer` implements a single-host macOS microVM backend invoking `container` CLI subcommands directly via `exec.CommandContext` (never via a host shell).

### Supported Capabilities

- **Per-container Linux microVM hardening**: Each instance or composable slot boots in its own `Virtualization.framework` Linux microVM with enforced flags:
  - `--read-only`, `--cap-drop ALL`, `--init`, non-root numeric `--user <uid:gid>`
  - `--cpus`, `--memory`, `--ulimit nproc=<n>:<n>`
  - `--network none --no-dns` (strict fail-closed network isolation) and `--tmpfs /tmp`
  - Ownership labels (`sandbox.managed=true`, `sandbox.controller_id=...`, `sandbox.namespace=...`, `sandbox.instance_id=...` / `sandbox.slot_id=...`)
- **Workspace storage mounts (`instance.WorkspaceMountDriver`)**: Supports VirtioFS host bind mounts (`--mount type=bind,source=...,target=/mnt/user-data[,readonly]`) and Apple named volumes (`--mount type=volume,source=...,target=/mnt/user-data[,readonly]`).
- **Command execution, streaming & deterministic cancel reaping**:
  - Implements `instance.ExecDriver`, `instance.StreamExecDriver`, and `instance.InteractiveExecDriver`.
  - Injects a unique `SANDBOX_EXEC_TAG` and wraps commands with `posixio.ExecOOMAdjustWrapperScript`.
  - On host context cancellation or timeout, runs a follow-up `posixio.ExecForceKillScript` sweep inside the guest microVM so children and grandchildren are reaped deterministically after the host CLI exits.
- **Native file & archive transfer**: Implements `instance.FileTransferDriver` and composable slot file transfer via the shared `driver/internal/posixio` kernel over `container exec -i`, maintaining 100% symlink rejection, path confinement, atomic writes/swaps, and atomic `FileTransferCounters` parity with `driver/docker`.
- **Projected mounts (`/mnt/projected` or configured `projected_mount_path`)**: Handles Apple Container v1.5.0's `--tmpfs` ownership caveat cleanly:
  - When `ProjectedBackingRoot` (`projected_backing_root`) is configured, each microVM gets a private `0755` host directory bind-mounted at `ProjectedMountPath` (default `/mnt/projected`) so non-root guest UIDs can write and atomically replace projected subtrees; `Remove` (and creation rollback) deletes the directory automatically.
  - When `ProjectedBackingRoot` is unset and `ProjectedTmpfsBytes > 0`, falls back to `--tmpfs <projected_mount_path>` (default `--tmpfs /mnt/projected`).
- **Composable capability slots & external `sandbox.capability/v1` OCI images**:
  - Supports `CreateComposableSlot`, `StartComposableSlot`, `StopComposableSlot`, `RemoveComposableSlot`, `InspectComposableSlot`, `ExecComposableSlot`, `ExecComposableSlotStream`, and composable file/archive transfer.
  - Supports `OpenComposableSlotMux` and `OpenComposableSlotPortMux` over `container exec -i <id> /run/sandbox-shim uds-mux|port-mux ...` (with read-only bind mount of a static Linux `sandbox-slot-shim` binary).
- **Sanitized telemetry & resource stats**:
  - Implements `instance.RuntimeTelemetryDriver` (`Kind: apple_container`, `IsolationProfile: "microvm"`, sanitized semver from `container --version`).
  - Implements `instance.ContainerStatsDriver` via one cached batched `container stats --no-stream --format json` keyed strictly by logical instance/slot IDs (zero raw backend IDs or host paths).

### Transparent v1.5.0 Limitations & Fail-Closed Rules

1. **No production or Provider support (ADR 0047)**: Strictly Development-level single-host macOS only; rejected fail-closed under `application.mode = "production"`.
2. **No auto-start or kernel download**: Operators must run `container system start` before starting `sandbox`.
3. **Host-kernel `linux_uds` fails closed**: Each Apple Container runs a separate Linux microVM kernel (VirtioFS cannot satisfy host-kernel `SO_PEERCRED` PID namespace checks), so `linux_uds` and `SocketHostDir` return `ErrUnsupportedFeature`. Web capabilities (`vscode`, `jupyter`) must use `exec_mux` with `slot_shim_binary`.
4. **No Docker bridge egress gateways or host UDS egress sockets**: `RestrictedNetworkName`, `EgressSocketHostDir`, and `EgressBridgeHostPath` fail closed with `ErrUnsupportedFeature`; microVMs stay strictly `--network none --no-dns`.
5. **CLI v1.5.0 flag differences vs. Docker**:
   - Does not expose `--pids-limit`, `--security-opt no-new-privileges`, custom `--seccomp` JSON profiles, `--memory-swap`, or Docker log-driver flags.
   - The driver enforces `--cap-drop ALL`, `--read-only`, non-root `--user`, `--network none --no-dns`, and best-effort `--ulimit nproc=<n>:<n>` inside each `Virtualization.framework` microVM.
6. **`--tmpfs` option parsing caveat**: v1.5.0 `--tmpfs <path>` rejects Docker `uid=/gid=/size=` options and may mount root-owned `0755`. Set `ProjectedBackingRoot` (`projected_backing_root`) when non-root guest writes to `/mnt/projected` (or a custom `projected_mount_path`) are required.

### Running Driver Tests

Pure Go unit tests (mock CLI runner + real local `python3`/POSIX `/bin/sh` `posixio` checks; works even when `apiserver` is stopped):

```bash
go test -race -shuffle=on -count=1 ./driver/applecontainer/...
```

Tagged real-CLI integration tests (requires running `container system start`; skips cleanly if stopped):

```bash
go test -race -tags applecontainer -v ./driver/applecontainer/...
```

---

## Part 2: Application Packaging & Smoke Test

The root `Dockerfile` also builds a Linux `arm64` OCI image containing the `sandbox` service itself. The local smoke test verifies that Apple Container can:

1. Build that Dockerfile as a Linux `arm64` OCI image.
2. Start the image as a non-root container.
3. Publish the local management API to a host loopback port.
4. Receive a successful `/health` response.
5. Create and list one instance through the default in-memory fake runtime.

This packaging smoke test is separate from `runtime.driver = "apple_container"` and does not run nested Apple Container microVMs inside a container.

### Automated Smoke Test

Run from the repository root:

```bash
./scripts/apple-container-smoke.sh
```

Select another host port or keep the smoke-test image for inspection:

```bash
SANDBOX_APPLE_SMOKE_PORT=28080 \
SANDBOX_APPLE_SMOKE_KEEP_IMAGE=1 \
./scripts/apple-container-smoke.sh
```

### Manual Application Packaging Run

```bash
container build --progress plain --tag sandbox:apple-local .

container run \
  --detach \
  --remove \
  --name sandbox-apple \
  --publish 127.0.0.1:18080:8080 \
  --env SANDBOX_APPLICATION_MODE=development \
  --env SANDBOX_SERVER_API_HOST=0.0.0.0 \
  sandbox:apple-local

curl --fail http://127.0.0.1:18080/health
container stop sandbox-apple
```

The explicit `0.0.0.0` container-side listen address is required for the published port, while host exposure remains bound to `127.0.0.1` because the local management API has no end-user authentication.

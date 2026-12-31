# Apple Container

[简体中文](apple-container.zh-CN.md)

This document covers **two distinct uses** of Apple Container (`container` CLI
v1.5.0+, Apple `Virtualization.framework` per-container Linux microVMs) on
Apple silicon macOS hosts:

1. **Application packaging & smoke test**: building and running the `sandbox`
   service itself as a Linux `arm64` OCI container; and
2. **MicroVM execution runtime driver (`runtime.driver = "apple_container"`)**:
   using `driver/applecontainer` to run standalone `/instances` and local
   `/composable` capability slots as lightweight per-container Linux microVMs
   on single-host macOS development machines.

See [Application Deployment](deployment.md) and
[ADR 0047](adr/0047-deployment-levels-slos-and-release-gates.md) for deployment
levels and release gates.

> [!IMPORTANT]
> **ADR 0047 Development-Only Boundary**: Apple Container is strictly a
> **Development-level** single-host macOS local isolation runtime. Production
> mode (`application.mode = "production"`) fails closed and rejects
> `runtime.driver = "apple_container"`. Apple Container is **not** wired into
> the protected Provider surface (`providerapi`) and is **not** a qualified
> multi-tenant or production deployment target.

## Prerequisites

- Apple silicon Mac running a supported macOS release;
- Apple Container CLI (`container` v1.5.0+, default `/usr/local/bin/container`);
- `curl` (for the application smoke test); and
- explicit user setup of system services and Linux kernel:

```bash
container --version
container system status
```

If Apple Container reports that `apiserver` is not running, start it
explicitly:

```bash
container system start
```

If Apple Container reports that no default `arm64` Linux kernel is configured,
install its recommended kernel once:

```bash
container system kernel set --recommended
```

Neither the runtime driver nor repository scripts ever auto-start `apiserver`
or download external kernel archives. When `container system status` reports
stopped or unregistered services, the driver fails fast with an actionable
error (`ErrDaemonNotRunning` / `ErrKernelNotConfigured`).

---

## Part 1: Apple Container Runtime Driver (`runtime.driver = "apple_container"`)

The `driver/applecontainer` package implements a first-class single-host macOS
microVM runtime backend backed directly by `container` CLI subcommands via
`exec.CommandContext` (never via a host shell).

### Supported capabilities

- **Per-container Linux microVM isolation**: each instance or composable slot
  boots inside its own Apple `Virtualization.framework` Linux microVM with
  hardening flags enforced on every creation:
  - `--read-only`, `--cap-drop ALL`, `--init`, non-root numeric `--user <uid:gid>`;
  - `--cpus`, `--memory`, `--ulimit nproc=<n>:<n>`;
  - `--network none --no-dns` (strict fail-closed network isolation);
  - `--tmpfs /tmp`;
  - ownership labels (`sandbox.managed=true`, `sandbox.controller_id=...`,
    `sandbox.namespace=...`, `sandbox.instance_id=...` / `sandbox.slot_id=...`).
- **Workspace storage mounts**: supports host bind mounts via VirtioFS
  (`--mount type=bind,source=...,target=/mnt/user-data[,readonly]`) and Apple
  named volumes (`--mount type=volume,source=...,target=/mnt/user-data[,readonly]`)
  through `instance.WorkspaceMountDriver`.
- **Command execution, live streaming & deterministic cancel reaping**:
  implements `instance.ExecDriver`, `instance.StreamExecDriver`, and
  `instance.InteractiveExecDriver`. Every exec injects a unique
  `SANDBOX_EXEC_TAG` and runs `posixio.ExecOOMAdjustWrapperScript`; on host
  context cancellation or timeout, the driver executes a follow-up
  `posixio.ExecForceKillScript` sweep inside the guest microVM so background
  children and grandchildren are reaped deterministically even after the host
  CLI process exits.
- **Native file & archive transfer**: implements `instance.FileTransferDriver`
  and composable slot file transfer by delegating directly to the shared
  `driver/internal/posixio` kernel over `container exec -i`, giving 100%
  identical symlink rejection, path confinement, atomic writes/swaps, and
  atomic `FileTransferCounters` parity with `driver/docker`.
- **Projected mount (`/mnt/projected` or configured `projected_mount_path`) support**:
  handles Apple Container v1.5.0's `--tmpfs` ownership caveat cleanly:
  - When `ProjectedBackingRoot` (`projected_backing_root`) is configured, each
    microVM gets a private `0755` host directory under `ProjectedBackingRoot`
    bind-mounted at `ProjectedMountPath` (default `/mnt/projected`) so non-root
    UIDs inside the microVM can write and atomically replace projected subtrees;
    `Remove` (and creation rollback) automatically deletes the backing directory.
  - When `ProjectedBackingRoot` is unset and `ProjectedTmpfsBytes > 0`, the
    driver falls back to `--tmpfs <projected_mount_path>` (default
    `--tmpfs /mnt/projected`).
- **Composable capability slots & external `sandbox.capability/v1` OCI images**:
  supports `CreateComposableSlot`, `StartComposableSlot`, `StopComposableSlot`,
  `RemoveComposableSlot`, `InspectComposableSlot`, `ExecComposableSlot`,
  `ExecComposableSlotStream`, composable file/archive transfer, and
  `OpenComposableSlotMux` / `OpenComposableSlotPortMux` over
  `container exec -i <id> /run/sandbox-shim uds-mux|port-mux ...` (with
  read-only bind mount of a static Linux `sandbox-slot-shim` binary).
- **Sanitized telemetry & resource stats**: implements
  `instance.RuntimeTelemetryDriver` (`Kind: apple_container`,
  `IsolationProfile: "microvm"`, sanitized semver from `container --version`)
  and `instance.ContainerStatsDriver` (1 cached batched
  `container stats --no-stream --format json` keyed strictly by logical
  instance/slot IDs, zero raw backend IDs or host paths).

### Transparent v1.5.0 limitations & fail-closed rules

1. **No production or Provider support (ADR 0047)**: strictly Development-level
   single-host macOS only; rejected fail-closed when
   `application.mode = "production"`.
2. **No auto-start or kernel download**: `apiserver` must be started by the
   operator via `container system start` before starting `sandbox`.
3. **Host-kernel `linux_uds` fails closed**: because each Apple Container runs
   a separate Linux microVM kernel (VirtioFS cannot satisfy host-kernel
   `SO_PEERCRED` PID namespace verification), `linux_uds` and `SocketHostDir`
   are rejected with `ErrUnsupportedFeature`. Web capabilities (`vscode`,
   `jupyter`) must use `exec_mux` with `slot_shim_binary`.
4. **No Docker bridge egress gateways or host UDS egress sockets**:
   `RestrictedNetworkName`, `EgressSocketHostDir`, and `EgressBridgeHostPath`
   fail closed with `ErrUnsupportedFeature`. MicroVMs stay strictly
   `--network none --no-dns`.
5. **CLI v1.5.0 kernel-flag differences vs Docker**: Apple Container v1.5.0
   does not expose `--pids-limit`, `--security-opt no-new-privileges`, custom
   `--seccomp` JSON profiles, `--memory-swap`, or Docker log-driver flags. The
   driver enforces `--cap-drop ALL`, `--read-only`, non-root `--user`,
   `--network none --no-dns`, and best-effort `--ulimit nproc=<n>:<n>` inside
   each dedicated `Virtualization.framework` microVM.
6. **`--tmpfs` option parsing caveat**: v1.5.0 `--tmpfs <path>` does not accept
   Docker `uid=/gid=/size=` options and may mount root-owned `0755`. Configure
   `ProjectedBackingRoot` (`projected_backing_root`) when non-root guest writes
   to `/mnt/projected` (or a custom `projected_mount_path`) are needed.

### Running driver tests

Unit tests (pure Go with mock CLI runner + real local `python3`/POSIX `/bin/sh`
`posixio` verification; works even when `apiserver` is stopped):

```bash
go test -race -shuffle=on -count=1 ./driver/applecontainer/...
```

Tagged real-CLI integration test (requires running `container system start`;
skips cleanly if stopped):

```bash
go test -race -tags applecontainer -v ./driver/applecontainer/...
```

---

## Part 2: Application Packaging & Smoke Test

The repository Dockerfile also builds a Linux `arm64` OCI image containing the
`sandbox` service itself. The local smoke test verifies that Apple Container
can:

1. build that Dockerfile as a Linux `arm64` OCI image;
2. start the image as a non-root container;
3. publish the local management API to a host loopback port;
4. receive a successful `/health` response; and
5. create and list one instance through the default in-memory fake runtime.

This packaging smoke test is separate from `runtime.driver = "apple_container"`
and does not attempt to run nested Apple Container microVMs inside a container.

### Automated smoke test

From the repository root, run:

```bash
./scripts/apple-container-smoke.sh
```

Select another host port or keep the smoke-test image for inspection:

```bash
SANDBOX_APPLE_SMOKE_PORT=28080 \
SANDBOX_APPLE_SMOKE_KEEP_IMAGE=1 \
./scripts/apple-container-smoke.sh
```

### Manual application packaging run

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

The explicit `0.0.0.0` container-side listen address is required for the
published port. Host exposure remains bound to `127.0.0.1` because the local
management API has no end-user authentication.

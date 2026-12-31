# Apple Container

[English](apple-container.md)

本文档覆盖 Apple Container（`container` CLI v1.5.0+，基于 Apple `Virtualization.framework` 的单容器轻量 Linux microVM）在 Apple silicon macOS 宿主机上的**两类独立用途**：

1. **microVM 运行时执行驱动（`runtime.driver = "apple_container"`）**：通过 `driver/applecontainer` 在单机 macOS 开发环境中将独立 `/instances` 与本地 `/composable` 能力槽位运行在各自隔离的 Linux microVM 中。
2. **应用打包与本地 Smoke Test**：使用 Apple Container 构建并运行 `sandbox` 服务自身的 Linux `arm64` OCI 镜像。

跨平台部署级别与发布门禁参见 [部署概览](deployment.zh-CN.md) 与 [ADR 0047](adr/0047-deployment-levels-slos-and-release-gates.md)。

> [!IMPORTANT]
> **ADR 0047 仅限开发态（Development）边界**：Apple Container 严格定位于 macOS 单机本地开发隔离运行时。生产模式（`application.mode = "production"`）按 fail-closed 原则拒绝 `runtime.driver = "apple_container"`。Apple Container **不会**接入受保护的 Provider 接口（`providerapi`），也不构成生产级或敌对多租户隔离边界。

---

## 前置条件

- Apple silicon Mac 及 Apple Container 支持的 macOS 版本
- 已安装 Apple Container CLI（`container` v1.5.0+，默认路径 `/usr/local/bin/container`）
- `curl`（用于应用 Smoke Test）
- 由用户显式启动系统服务并配置默认 Linux 内核

检查 CLI 版本与系统服务状态：

```bash
container --version
container system status
```

若提示 `apiserver` 未运行，请手动启动：

```bash
container system start
```

若提示未配置默认 `arm64` Linux 内核，请手动执行一次安装：

```bash
container system kernel set --recommended
```

运行时驱动与仓库脚本**绝不会**自动启动 `apiserver` 或自动下载外部内核归档。若服务未启动或内核缺失，驱动将立即 fail-fast 并返回明确错误（`ErrDaemonNotRunning` / `ErrKernelNotConfigured`）。

---

## 第一部分：Apple Container 运行时执行驱动（`runtime.driver = "apple_container"`）

`driver/applecontainer` 直接通过 `exec.CommandContext` 调用 `container` CLI 子命令（绝不经过宿主机 shell），提供单机 macOS microVM 运行时后端。

### 已支持能力

- **单容器独立 Linux microVM 加固**：每个实例与 Composable 槽位均运行在独立的 `Virtualization.framework` Linux microVM 中，创建时强制附加以下参数：
  - `--read-only`、`--cap-drop ALL`、`--init`、非 root 数字 `--user <uid:gid>`
  - `--cpus`、`--memory`、`--ulimit nproc=<n>:<n>`
  - `--network none --no-dns`（fail-closed 网络隔离）与 `--tmpfs /tmp`
  - 归属标签（`sandbox.managed=true`、`sandbox.controller_id=...`、`sandbox.namespace=...`、`sandbox.instance_id=...` / `sandbox.slot_id=...`）
- **工作区挂载（`instance.WorkspaceMountDriver`）**：支持 VirtioFS 宿主机 bind 挂载（`--mount type=bind,source=...,target=/mnt/user-data[,readonly]`）及 Apple 命名卷（`--mount type=volume,source=...,target=/mnt/user-data[,readonly]`）。
- **命令执行、流式输出与确定性取消回收**：
  - 实现 `instance.ExecDriver`、`instance.StreamExecDriver` 与 `instance.InteractiveExecDriver`。
  - 每次执行注入唯一 `SANDBOX_EXEC_TAG` 并通过 `posixio.ExecOOMAdjustWrapperScript` 包装。
  - 宿主机 context 取消或超时时，驱动向 guest microVM 补发 `posixio.ExecForceKillScript` 清扫进程树，确保子进程与孙进程在宿主机 CLI 退出后仍被确定性回收。
- **原生文件与归档传输**：实现 `instance.FileTransferDriver` 及 Composable 槽位文件传输，经 `container exec -i` 直接复用共享内核 `driver/internal/posixio`，与 `driver/docker` 保持 100% 一致的符号链接拦截、路径禁闭、原子写入/替换及原子 `FileTransferCounters` 安全计数。
- **投影挂载（默认 `/mnt/projected` 或自定义 `projected_mount_path`）**：妥善处理 Apple Container v1.5.0 `--tmpfs` 权限限制：
  - 配置 `ProjectedBackingRoot`（`projected_backing_root`）时，为每个 microVM 创建 `0755` 私有宿主机目录并 bind 挂载到 `ProjectedMountPath`（默认 `/mnt/projected`），使 guest 内非 root UID 可写入并原子替换投影子树；`Remove`（及创建失败回滚）自动清理该目录。
  - 未配置 `ProjectedBackingRoot` 且 `ProjectedTmpfsBytes > 0` 时，回退为 `--tmpfs <projected_mount_path>`（默认 `--tmpfs /mnt/projected`）。
- **Composable 能力槽位与外部 `sandbox.capability/v1` OCI 镜像**：
  - 支持 `CreateComposableSlot`、`StartComposableSlot`、`StopComposableSlot`、`RemoveComposableSlot`、`InspectComposableSlot`、`ExecComposableSlot`、`ExecComposableSlotStream` 及槽位文件/归档传输。
  - 支持通过 `container exec -i <id> /run/sandbox-shim uds-mux|port-mux ...` 实现 `OpenComposableSlotMux` 与 `OpenComposableSlotPortMux`（只读挂载静态 Linux `sandbox-slot-shim` 二进制）。
- **脱敏遥测与资源统计**：
  - 实现 `instance.RuntimeTelemetryDriver`（`Kind: apple_container`、`IsolationProfile: "microvm"`、从 `container --version` 提取脱敏版本号）。
  - 实现 `instance.ContainerStatsDriver`：通过单次带缓存批量 `container stats --no-stream --format json` 采样，严格以逻辑实例/槽位 ID 为键，绝不暴露后端容器名、宿主机路径或原始 stderr。

### 透明限制与 fail-closed 边界（v1.5.0）

1. **禁止生产模式与 Provider 接入（ADR 0047）**：仅限单机 macOS 开发态，`application.mode = "production"` 下强制 fail-closed 拒绝。
2. **不自动启动守护进程或下载内核**：运行前须由用户显式执行 `container system start`。
3. **宿主机 `linux_uds` fail-closed 拒绝**：每个 Apple Container 运行独立 Linux microVM 内核（VirtioFS 无法跨内核满足宿主机 `SO_PEERCRED` PID 命名空间校验），因此 `linux_uds` 与 `SocketHostDir` 一律返回 `ErrUnsupportedFeature`。Web 能力（`vscode`、`jupyter`）须使用 `exec_mux` 搭配 `slot_shim_binary`。
4. **不支持 Docker 桥接出站网关或宿主机 UDS Egress**：`RestrictedNetworkName`、`EgressSocketHostDir` 与 `EgressBridgeHostPath` 均按 fail-closed 拒绝；microVM 始终保持 `--network none --no-dns`。
5. **CLI v1.5.0 与 Docker 的内核参数差异**：
   - v1.5.0 不支持 `--pids-limit`、`--security-opt no-new-privileges`、自定义 `--seccomp` JSON 配置、`--memory-swap` 或 Docker log-driver 参数。
   - 驱动在独立 `Virtualization.framework` microVM 边界内强制启用 `--cap-drop ALL`、`--read-only`、非 root `--user`、`--network none --no-dns` 以及 `--ulimit nproc=<n>:<n>`。
6. **`--tmpfs` 选项语法差异**：v1.5.0 `--tmpfs <path>` 不接受 Docker 的 `uid=/gid=/size=` 选项，可能以 root `0755` 挂载；需非 root 写入 `/mnt/projected`（或自定义 `projected_mount_path`）时请配置 `ProjectedBackingRoot`（`projected_backing_root`）。

### 运行驱动测试

纯 Go 单元测试（Mock CLI Runner + 本地真实 `python3`/POSIX `/bin/sh` 校验 `posixio`；无需启动 `apiserver`）：

```bash
go test -race -shuffle=on -count=1 ./driver/applecontainer/...
```

带标签的真实 CLI 集成测试（需提前执行 `container system start`；未启动时自动跳过）：

```bash
go test -race -tags applecontainer -v ./driver/applecontainer/...
```

---

## 第二部分：应用打包与本地 Smoke Test

仓库根目录 `Dockerfile` 也可构建包含 `sandbox` 服务自身的 Linux `arm64` OCI 镜像。本地 Smoke Test 验证 Apple Container 能够：

1. 将该 Dockerfile 构建为 Linux `arm64` OCI 镜像；
2. 以非 root 容器启动服务；
3. 将本地管理 API 发布到宿主机 `127.0.0.1` 回环端口；
4. 成功访问 `/health`；
5. 通过默认内存 Fake Runtime 创建并查询一个实例。

应用打包 Smoke Test 与 `runtime.driver = "apple_container"` 彼此独立，不会在容器内嵌套运行 Apple Container microVM。

### 自动 Smoke Test

在仓库根目录执行：

```bash
./scripts/apple-container-smoke.sh
```

指定其他端口或保留临时镜像以便排查：

```bash
SANDBOX_APPLE_SMOKE_PORT=28080 \
SANDBOX_APPLE_SMOKE_KEEP_IMAGE=1 \
./scripts/apple-container-smoke.sh
```

### 手动打包运行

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

容器内必须显式监听 `0.0.0.0`，宿主机才能通过发布端口访问；宿主机侧仍仅绑定 `127.0.0.1`，因为本地管理 API 不含终端用户认证。

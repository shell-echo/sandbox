# DeerFlow 沙箱接入指南

[English](deerflow-integration.md)

`sandbox` 可直接作为 **[DeerFlow](https://github.com/bytedance/deer-flow)** 的零信任容器沙箱后端使用，**无需修改 DeerFlow 源码**。DeerFlow 的 `SandboxConfig` 支持通过 `sandbox.use` 动态加载自定义 `SandboxProvider`，本项目 Python SDK（`sandbox-sdk`）已内置开箱即用的适配器 `sandbox.deerflow:DeerFlowSandboxProvider`。

## DeerFlow 2.3 推荐配置

将 [full 示例](../examples/deerflow/deerflow-full.yaml) 合入 DeerFlow 配置顶层，在 harness 环境中安装本仓库 Python SDK。同一用户和线程应路由到同一个 Provider 进程，无需修改 DeerFlow 内核。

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

使用 [sandbox-full.toml](../examples/deerflow/sandbox-full.toml)，按[凭据格式示例](../examples/deerflow/sandbox-composable-config.toml)准备权限为 0600 的文件，配置凭据和可写状态目录，检查专用出口网络与网段冲突。控制面仅绑定回环地址。Local Composable 在 `application.mode = "production"` 下会拒绝启动，部署应用需在外层实现鉴权与 TLS，管理令牌只留在可信后端。仅允许可信代码与可通过回环 CDP 操作的浏览器共用槽位。

```bash
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
docker build -t sandbox/full:local profiles/full
docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
docker build -t sandbox/vscode:local profiles/vscode/image
docker build -t sandbox/jupyter:local profiles/jupyter/image
docker network inspect sandbox-uplink >/dev/null || docker network create sandbox-uplink
./sandbox serve --config examples/deerflow/sandbox-full.toml
```

**回合生命周期。** `idle_park_seconds` 默认 0，接受有限非负数，建议从 60–300 秒起步。持久线程在 release 时先将 outputs 和 workspace 回写宿主机，停泊期间浏览器、后台进程和受控出口仍运行，持续占用 `replicas`。同一用户和线程再次获取时探活并同步新增或修改的 uploads。超时、容量不足（先淘汰最久未使用者）、删除线程和关闭 Provider 都会销毁停泊资源。匿名或非持久会话立即释放。自动快照在支持的存储上每次 release 尝试一次，删除线程跳过回写和快照。宿主机是上传文件的来源，删除文件时需同步调用删除钩子。回写沿用 SDK 的大小和时间限制。

**按需工具。** full 内置 Pillow、Matplotlib、pandas、openpyxl 和 pypdf。VS Code 与 Jupyter 需要原生 Linux，控制面和本地 Docker 守护进程须共用内核以验证 UDS 对端。Docker Desktop 上省略最后四个配置表和两个 Web 镜像构建步骤。将以下字段合入完整配置的同名表，三个槽位共存时工作区内存配额至少为 6 GiB。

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

上层控制台应先校验用户归属，再传入活跃 Provider 和沙箱 ID。`list_capabilities()` 查询可用能力，`provider.get(sandbox_id).inspect_workspace().slots` 查询已挂载槽位。示例回调需持续到工具使用结束。校验兑换地址与签发的 Origin 一致，从该 Origin 向兑换地址 POST JSON `{"grant": token}`，使用绑定该主机的 HttpOnly Cookie。令牌不得进入日志或 URL。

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

沙箱对象和 Provider 都提供 Grant 方法。设置 `auto_attach=True` 会先按当前代次确保挂载。两个工具与 full 共用同一份 `/mnt/user-data`。进入停泊前也应撤销 Grant。要验证自动回收，可省略显式 detach。服务跳过被占用或网关仍活跃的槽位。120 秒停泊到期时会整体销毁工作区，早于 600 秒工具超时。要观察单独回收，应让工作区继续处于活跃状态。

**观看。** 生产和多并发场景优先使用[原生 RFB](../examples/streaming-viewer/README.zh-CN.md)。需要视频轨道时选 WebRTC。旁路 VP8 WebM 录屏独立编码，使用 RFB 时也有额外 CPU 成本。参见 [Docker 验收报告](deerflow-full-validation.zh-CN.md)。

---

## 架构与能力映射

`DeerFlowSandboxProvider` 支持两种后端模式（通过 `backend` 字段切换，默认 `instances` 保持 100% 向后兼容）：

| DeerFlow 沙箱抽象 | `backend: instances`（默认，向后兼容） | `backend: composable`（轻量底座 + 按需槽位 + WarmPool + 快照） |
| :--- | :--- | :--- |
| `SandboxProvider.acquire` / `release` | `POST /instances` + `start` / `stop` + `DELETE /instances/:id` | `POST /composable/workspaces` + `DELETE /composable/workspaces/:id?expected_generation=<n>` |
| 默认运行镜像 | `sandbox-full:local`（`~1.7 GiB`） | 轻量 `coding-dev`（`sandbox/coding-dev:local`，`~226 MiB`，内置 `bash`/`git`/`python3`/`node`/`ripgrep`） |
| 预热池加速 | — | 支持服务端 WarmPool（如 `warm_capability: coding-dev-warm`，临时会话自动命中预热容器） |
| 线程工作区（`/mnt/user-data/{workspace,uploads,outputs}`） | 按 `(user_id, thread_id)` 派生的 Docker 命名卷挂载至 `/mnt/user-data` | 按 `(user_id, thread_id)` 派生的持久化 `WorkspaceSession`（`posix` 或 `docker_volume`），多槽位零拷贝共享 |
| `Sandbox.execute_command(..., env=..., timeout=...)` | `POST /instances/:id/exec`，结构化 `env` 直传，返回 `CommandOutput(exit_code=...)` | `POST /composable/workspaces/:id/exec`，自动路由至 `base_capability`（默认 `coding-dev`） |
| `Sandbox.write_file` / `update_file` / `read_file` / `download_file` | 自动分片 base64/`dd` 传输，严格遵循 `FileNotFoundError`、`PermissionError` 与 `errno.EFBIG` 契约 | 复用同一套 `ComposableWorkspaceSession` 分片原子传输与契约校验 |
| `Sandbox.list_dir` / `glob` / `grep` | 直接复用 DeerFlow 官方 `remote_list_dir_command` 与 `remote_search_command` 协议 | 同左，完全一致 |
| 扩展能力（仅 `composable`） | — | 按需热插拔能力槽位（`ensure_capability` / `execute_in_capability` / `detach_capability`）、工作区有状态 Python 内核（`create_code_context` / `execute_code`）、SHA-256 校验工作区快照（`create_snapshot` / `restore_snapshot`） |
| 零信任隔离基线 | 非 root、只读根、`--cap-drop ALL`、`no-new-privileges`、`NetworkMode=none`（`"isolated"`） | 同左，且控制面强制启用 `bearer_file` 分域鉴权（未授权返回 `401`） |

---

## 快速上手

### 1. 构建 `sandbox-full:local` 运行时镜像

DeerFlow Agent 依赖 `bash`、`python3`、GNU `find`/`grep` 以及非 root 用户可写的 `/mnt/user-data/{workspace,uploads,outputs}` 目录。先构建内置复合镜像：

```bash
docker build -t sandbox-full:local profiles/full
```

> [!IMPORTANT]
> `profiles/full` 内置 DeerFlow Agent 依赖的 `bash`、`python3` 与 GNU `find`/`grep`。本地 Docker 驱动挂载 `workspace_volume` 时固定启用 `NoCopy=true`，并在新建命名卷时通过无启动 carrier 容器自动初始化目录属主（`1000:1000` 或配置的容器 UID/GID），确保非 root 写入 `/mnt/user-data` 无需依赖 Docker copy-up。

### 2. 使用 Docker 驱动启动 `sandbox serve`

```bash
go build -o sandbox .
./sandbox serve --config examples/deerflow/sandbox-config.toml
```

若在 macOS Docker Desktop 环境下没有 `/var/run/docker.sock`，请显式传入用户态 Docker Socket：

```bash
DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" \
  ./sandbox serve --config examples/deerflow/sandbox-config.toml
```

检查服务健康状态：

```bash
curl http://127.0.0.1:8080/health
```

### 3. 在 DeerFlow 的 Python 环境中安装 `sandbox-sdk`

在运行 DeerFlow 的同一个虚拟环境中安装零依赖 Python SDK：

```bash
pip install -e ./sdk/python
```

### 4. 配置 DeerFlow（`config.yaml`）

- **原有 `/instances` 模式（默认，100% 向后兼容）**：将 [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) 合并到 DeerFlow 的 `config.yaml`：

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

- **推荐 `backend: composable` 模式（轻量 `coding-dev` 底座 + WarmPool + 按需槽位与快照）**：构建 `docker build -t sandbox/coding-dev:local profiles/coding-dev/image`，使用 [`examples/deerflow/sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) 启动 `sandbox serve`，并将 [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) 合并到 `config.yaml`：

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  backend: composable
  endpoint: http://127.0.0.1:8080
  api_token: $SANDBOX_TOKEN
  base_capability: coding-dev
  warm_capability: coding-dev-warm
  prefer_warm_for_ephemeral: true
  auto_snapshot_on_release: false
  request_timeout: 150
  bash_command_timeout: 120
  use_workspace_volume: true
  volume_prefix: df-ws-
  volume_key_version: v2
  prefer_bash: true
  replicas: 8
  environment:
    PYTHONUNBUFFERED: "1"
```

---

## 配置项说明

以下字段均位于 DeerFlow `config.yaml` 的 `sandbox:` 节点下：

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `use` | — | 设为 `sandbox.deerflow:DeerFlowSandboxProvider`（或别名 `sandbox.deerflow:ShellEchoSandboxProvider`）。 |
| `backend` | `instances` | 后端模式：`instances`（原有 `/instances` API，默认 100% 向后兼容）或 `composable`（接入 `/composable/workspaces`）。 |
| `base_capability` | `coding-dev` | 仅 `backend: composable` 生效；默认基础执行能力槽位（可见浏览器任务推荐 `full`）。 |
| `initial_capabilities` | `[]` | 仅 `backend: composable` 生效；创建工作区时随底座一并挂载的额外能力列表。 |
| `warm_capability` | 空 | 仅 `backend: composable` 生效；服务端配置了 WarmPool 的无状态能力 ID（如 `coding-dev-warm`），用于毫秒级领取。 |
| `prefer_warm_for_ephemeral` | `true` | 仅 `backend: composable` 生效；当 `use_workspace_volume=false` 或匿名会话（无 `thread_id`）且配置了 `warm_capability` 时自动路由到预热池。 |
| `auto_snapshot_on_release` | `false` | 仅 `backend: composable` 生效；在 `release()` 停泊或销毁工作区前尽力创建一条校验快照（失败仅记告警，不阻塞容器清理）。 |
| `adopt_existing_workspace` | `false` | 仅 `backend: composable` 生效；默认 fail-closed（多进程共享租户时不抢占其他存活进程持有的工作区）；仅在单主进程部署需要崩溃重启后接管残留持久工作区时显式开启。 |
| `network_policy_ref` | 空 | 仅 `backend: composable` 生效；可选引用服务端预定义的 `[composable.network_policies.<ref>]` 受控出口策略（需启用 `[composable.egress_gateway]`，ADR 0056）。配置后 `sandbox_network_mode()` 返回 `"restricted"`；默认未配置时保持 `"isolated"`（`NetworkMode=none`）。 |
| `endpoint` | `$SANDBOX_URL` 或 `http://127.0.0.1:8080` | `sandbox serve` 的 HTTP 地址。 |
| `api_token` | `$SANDBOX_TOKEN` 或空 | 可选 Bearer Token（通过 `Authorization: Bearer ...` 传递），适用于 `sandbox serve` 启用 `[server.api_auth] mode = "bearer_file"` 或前置鉴权反向代理的场景。 |
| `request_timeout` | `60` | 基础 HTTP 请求超时（秒）；建议保持 `>= bash_command_timeout + 15`（SDK 也会在 `exec_command` 时自动拉高单次 HTTP 超时）。 |
| `bash_command_timeout` | `120` | 单条命令超时（秒），自动收敛至 `/instances/:id/exec` 最大上限 `300`。 |
| `environment` | `{}` | 注入到每次命令执行的默认 POSIX 环境变量。 |
| `use_workspace_volume` | `true` | 为每个 `(user_id, thread_id)` 挂载确定性 Docker 命名卷至 `/mnt/user-data`，容器释放后重建仍保留线程文件。 |
| `volume_prefix` | `df-ws-` | 线程工作区命名卷前缀（须匹配 `[A-Za-z0-9._-]{1,32}`）。 |
| `volume_key_version` | `v1` | `v1` 保持旧版 64 位 `user_id:thread_id` 卷名向后兼容（标识可能含 `:` 时不推荐）；`v2` 采用长度前缀编码加 128 位截断摘要消除分隔符歧义（新部署推荐，存量环境请勿未迁移直接切换）。匿名会话（无 `thread_id`）始终使用完整 UUIDv4（122 位随机熵）而非 6 位显示后缀作为哈希输入（`v1` 输出 64 位、`v2` 输出 128 位摘要）。 |
| `workspace_busy_retries` | `3` | 遇到服务端 `409 instance.workspace_busy`（如前序释放仍在 Flush）时的有界重试次数。 |
| `workspace_busy_backoff` | `0.5` | `workspace_busy` 重试基础退避时间（秒）。 |
| `prefer_bash` | `true` | 镜像存在 `/bin/bash` 时优先使用 `bash -c`，否则自动回退到 `/bin/sh -c`。 |
| `replicas` | 不限 | 可选单进程最大并发活跃沙箱上限，超限时抛出 `SandboxCapacityExceededError`。 |

---

## 边界说明与运维提示

- **默认断网隔离（`NetworkMode=none`）与可选受控出口**：`/instances` 与 `/composable` 默认均强制启用 `NetworkMode=none`（`sandbox_network_mode() == "isolated"`）。在 `backend: composable` 模式下，如需为 Agent 提供受控公网/白名单访问，可在服务端启用跨平台 `[composable.egress_gateway]` 与 `[composable.network_policies.<ref>]`（ADR 0056，支持 `allowlist` 与 `public_web` 模式且强制屏蔽私网/元数据 CIDR），并在 DeerFlow `config.yaml` 中指定 `network_policy_ref`（此时 `sandbox_network_mode() == "restricted"`）。若挂载图形槽位（`desktop`/`full`），还可按需开启 `[composable.recording]` 获取独立于观看连接的 Seekable VP8 WebM 旁路录屏。
- **单次执行边界与超时语义**：`/instances/:id/exec` 限制单次命令 `32 KiB`、捕获 stdout/stderr 各 `256 KiB`、最多 `64` 个环境变量（总计 `32 KiB`）、最长超时 `300s`。`write_file`/`update_file`/`read_file`/`download_file` 在 SDK 层自动分片处理：读操作对照初始 `wc -c` 长度逐块校验精确字节数（前提为无外部并发修改同一路径）；非追加写先写入同目录临时文件、检查目标非已有目录（前提为无外部并发目录替换），非空写校验总字节数后执行 `mv -f` 原子替换（替换 inode，文件权限按容器默认 umask 生成）。命令超时时服务端会立即结束调用方等待并分离附加流；容器内残留子进程仍受容器 `PidsLimit`/CPU/内存配额约束，并在容器停止/释放时一并回收。
- **本地 `/instances` 信任边界**：本地管理面（`sandbox serve`）默认绑定 `127.0.0.1:8080` 面向本机可信调用方，并支持通过 `[server.api_auth] mode = "bearer_file"` 开启内置分域 Bearer 鉴权（支持 `SIGHUP` 热重载）。如需跨机暴露，请结合 TLS/mTLS 反向代理或直接部署完整鉴权的 Product/Provider 控制面。
- **工作区清理与多后端持久化存储**：关闭停泊时，`release()` 会停止并删除容器，但会按服务端配置的后端（`docker_volume`、`posix` 或 `s3`）保留 `/mnt/user-data` 数据。使用 `s3` 快照模式时请适当调高 `request_timeout` 以覆盖 hydrate/flush 耗时，并参阅[本地工作区持久化存储](workspace-storage.zh-CN.md)了解符号链接限制、CAS 冲突删除保护（`409 instance.workspace_protected`）与数据回收策略。
- **本地单元测试与全量契约/性能/安全对比验证**：

```bash
# Python SDK 单元测试（零第三方依赖）
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests

# 一键复现 DeerFlow 契约兼容性 + 性能/内存/并发/安全隔离对比验证
./benchmarks/run-deerflow-benchmark.sh
```

完整实测对比数据请参阅 **[DeerFlow 沙箱替代与性能/安全实测对比报告](deerflow-benchmark-report.zh-CN.md)**。

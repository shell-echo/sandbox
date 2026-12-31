# DeerFlow 沙箱接入指南

[English](deerflow-integration.md)

`sandbox` 可直接作为 **[DeerFlow](https://github.com/bytedance/deer-flow)** 的零信任容器沙箱后端使用，**无需修改 DeerFlow 源码**。DeerFlow 的 `SandboxConfig` 支持通过 `sandbox.use` 动态加载自定义 `SandboxProvider`，本项目 Python SDK（`sandbox-sdk`）已内置开箱即用的适配器 `sandbox.deerflow:DeerFlowSandboxProvider`。

## 后端与镜像选型

| 使用场景 | 推荐后端 | 推荐镜像 | 配置模板 |
| :--- | :--- | :--- | :--- |
| **生产加固部署**（`application.mode = "production"`、TLS/mTLS 反向代理、完整 DeerFlow 2.x 能力对齐） | `instances` | `@sha256:` 锁定摘要的 `coding-data`（`profiles/coding-data/image`，Debian/glibc，约 `350–450 MiB`） | [`sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) + [`deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml) |
| **本地开发 — 可见浏览器与 RFB/WebRTC 实时观看**（DeerFlow 2.3+） | `composable` | `sandbox/full:local`（`profiles/full`，约 `1.7–1.8 GiB`） | [`sandbox-full.toml`](../examples/deerflow/sandbox-full.toml) + [`deerflow-full.yaml`](../examples/deerflow/deerflow-full.yaml) |
| **本地开发 — 无头编码 / 数据处理 / 预热池 / 快照** | `composable` | `sandbox/coding-data:local`（Debian/glibc 数据与文档栈）或 `sandbox/coding-dev:local`（Alpine 3.24 CLI，约 `226 MiB`） | [`sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) + [`deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) |
| **本地单容器快速起步** | `instances` | `sandbox/full:local` 或 `sandbox/coding-data:local` | [`sandbox-config.toml`](../examples/deerflow/sandbox-config.toml) + [`deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) |

> [!NOTE]
> **`coding-data` vs. `coding-dev` vs. `full`**：
> - **`coding-data`**（`profiles/coding-data/image`，基于 `python:3.12-slim-bookworm`，约 `350–450 MiB`）：原生 Debian `glibc` / `manylinux` Python wheel 兼容，内置 `bash`、`curl`、`git`、`jq`、`ripgrep`、`unzip`、`zip`、`sqlite3`、`nodejs`、`npm`、`uv`、`pandas`、`matplotlib`、`openpyxl`、`pillow`、`pypdf`、`python-docx`、`python-pptx`、`duckdb`、`pdfplumber`，无 Chromium/XFCE/VNC 常驻内存开销。
> - **`coding-dev`**（`profiles/coding-dev/image`，基于 Alpine 3.24 `musl`，约 `226 MiB`）：无需 `manylinux` wheel 与预装数据/文档库时的轻量 CLI 底座。
> - **`full`**（`profiles/full`，约 `1.7–1.8 GiB`）：在编码与文档栈基础上额外包含可见 GUI Chromium CDP + TigerVNC（`Xvnc`）+ XFCE4 桌面，内置 `ripgrep`/`jq`/`unzip`/`uv`、`512 MiB` `/tmp` 与 `64 MiB` 投影 tmpfs。
> - **`coding`**（`profiles/coding`，Alpine 3.24，约 `13 MiB`）：保持极简默认基线不变。

---

## DeerFlow 2.3 本地开发推荐配置（Full 交互模式）

将 [full 示例](../examples/deerflow/deerflow-full.yaml) 合入 DeerFlow 配置顶层，推荐采用标准 DeerFlow 2.x 的 `sandbox.options:` 嵌套格式（旧版直接写在 `sandbox:` 顶层的键仍保持向后兼容）。在 harness 环境中安装本仓库 Python SDK，同一用户和线程应路由到同一个 Provider 进程，无需修改 DeerFlow 内核。

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  options:
    backend: composable
    endpoint: http://127.0.0.1:8080
    api_token: $SANDBOX_TOKEN
    base_capability: full
    network_policy_ref: public-web
    idle_park_seconds: 120
    sync_thread_data: true
    use_workspace_volume: true
    volume_key_version: v2
    skills_container_path: /mnt/skills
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

使用 [sandbox-full.toml](../examples/deerflow/sandbox-full.toml)，按[凭据格式示例](../examples/deerflow/sandbox-composable-config.toml)准备权限为 0600 的文件，配置凭据和可写状态目录，检查专用出口网络与网段冲突。控制面仅绑定回环地址。Local Composable 在 `application.mode = "production"` 下会拒绝启动（ADR 0047/0066）；如需生产加固部署，请参阅下方[生产环境部署（`/instances` + TLS/mTLS）](#生产环境部署instances--tlsmtls)。仅允许可信代码与可通过回环 CDP 操作的浏览器共用槽位。

```bash
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
docker build -t sandbox/coding-data:local profiles/coding-data/image
docker build -t sandbox/full:local profiles/full
docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
docker build -t sandbox/vscode:local profiles/vscode/image
docker build -t sandbox/jupyter:local profiles/jupyter/image
docker network inspect sandbox-uplink >/dev/null || docker network create sandbox-uplink
./sandbox doctor --config examples/deerflow/sandbox-full.toml
./sandbox serve --config examples/deerflow/sandbox-full.toml
```

**回合生命周期。** `idle_park_seconds` 默认 0，接受有限非负数，建议从 60–300 秒起步。持久线程在 release 时优先通过原生 `/files/archive` 将 outputs 和 workspace 回写宿主机，停泊期间浏览器、后台进程和受控出口仍运行，持续占用 `replicas`。同一用户和线程再次获取时探活并同步新增或修改的 uploads。超时、容量不足（先淘汰最久未使用者）、删除线程和关闭 Provider 都会销毁停泊资源。匿名或非持久会话立即释放。自动快照在支持的存储上每次 release 尝试一次，删除线程跳过回写和快照。宿主机是上传文件的来源，删除文件时需同步调用删除钩子。回写沿用 SDK 的大小和时间限制。

**按需 Web IDE 工具（`vscode` / `jupyter`）。** `full` 内置 Pillow、Matplotlib、pandas、openpyxl、pypdf、`uv`、`ripgrep`、`jq` 和 `unzip`。针对 VS Code 与 Jupyter 槽位：
- **原生 Linux 本地 Docker**：使用默认 `linux_uds` 传输（`[composable.uds]` + `[composable.gateway]`），通过同内核 UDS 对端校验接入。
- **macOS Docker Desktop（及远程 Docker / gVisor / Kata）**：可省略后四个配置表和两个 Web 镜像构建，**或**按 ADR 0066 在 `[composable.gateway]` 中启用 `transport = "docker_exec_mux"` 并配置静态 Linux `sandbox-slot-shim` 二进制（详见 [`docs/capability-plugin-standard.md`](capability-plugin-standard.md#92-web-transport-comparison)）。

将以下字段合入完整配置的同名表，三个槽位共存时工作区内存配额至少为 6 GiB：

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
# 在 macOS Docker Desktop / 远程 Docker / gVisor / Kata 上可移除 [composable.uds] 并启用：
# transport = "docker_exec_mux"
# slot_shim_binary = "/usr/local/bin/sandbox-slot-shim"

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

## 生产环境部署（`/instances` + TLS/mTLS）

生产环境（`application.mode = "production"`）请采用加固的 **`backend: instances`** 路径，配套 [`examples/deerflow/sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) 与 [`examples/deerflow/deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml)：

1. **构建、推送并锁定 `coding-data` 的 `@sha256:` 不可变摘要**：
   ```bash
   docker build -t registry.example.com/sandbox/coding-data:1.0.0 profiles/coding-data/image
   docker push registry.example.com/sandbox/coding-data:1.0.0
   docker inspect --format='{{index .RepoDigests 0}}' registry.example.com/sandbox/coding-data:1.0.0
   ```
2. **启动加固版 `sandbox serve`**：
   - 开启 `application.mode = "production"`、`runtime.driver = "docker"`、`@sha256:` 锁定镜像、`projected_tmpfs_bytes = 67108864` 与 `projected_mount_path = "/mnt/skills"`（`64 MiB` 有界 `nosuid,nodev` 投影 tmpfs）、`repository.driver = "file"`、`server.api.host = "127.0.0.1"`、`server.api_auth.mode = "bearer_file"`，且 `composable.enabled = false`。
   - 在本机回环 `http://127.0.0.1:8080` 前方部署运维侧 TLS/mTLS 反向代理（如 Nginx/Envoy/Caddy）。
   - 启动前先运行自检校验宿主目录与 UID 对齐：
     ```bash
     ./sandbox doctor --config examples/deerflow/sandbox-production-config.toml
     ./sandbox serve --config examples/deerflow/sandbox-production-config.toml
     ```
3. **在 DeerFlow 中配置 TLS/mTLS（`sandbox.options:`）**：
   ```yaml
   sandbox:
     use: sandbox.deerflow:DeerFlowSandboxProvider
     options:
       backend: instances
       endpoint: https://sandbox-proxy.internal:8443
       api_token: $SANDBOX_TOKEN
       ca_file: /etc/deerflow/certs/sandbox-ca.pem
       client_cert_file: /etc/deerflow/certs/deerflow-client.pem
       client_key_file: /etc/deerflow/certs/deerflow-client.key
       request_timeout: 150
       bash_command_timeout: 120
       sync_thread_data: true
       use_workspace_volume: true
       volume_prefix: df-ws-
       volume_key_version: v2
       skills_container_path: /mnt/skills
       prefer_bash: true
       replicas: 16
       environment:
         PYTHONUNBUFFERED: "1"
   ```
   Python SDK 会基于 `ca_file`、`client_cert_file` 和 `client_key_file`（亦支持环境变量 `SANDBOX_CA_FILE`、`SANDBOX_CLIENT_CERT_FILE`、`SANDBOX_CLIENT_KEY_FILE`）构造强校验 `ssl.SSLContext`（强制 `TLSv1.2+`、`CERT_REQUIRED` 与主机名校验）。

> [!IMPORTANT]
> **明确的接口面边界（ADR 0047 与 ADR 0066）**：
> - **生产 `/instances`**：完整通过 `application.mode = "production"` 全部 fail-closed 门禁，同时具备 **DeerFlow 2.x 全量能力**（原生二进制 `/files` 与 `/files/archive`、有界 `/mnt/skills` 投影 tmpfs 与原子技能隔离、异步命令取消 + ADR 0058 进程树回收、严格 UTF-8 `read_file` 与 Debian/glibc `coding-data`）。
> - **Local `/composable`**：按 ADR 0047/0066 保持**仅限开发态**（`application.mode = "production"` 下强制拒绝启动），用于本地多槽位开发（WarmPool、快照、按需 `browser`/`desktop`/`vscode`/`jupyter`）。
> - **Provider `v1`（`providerapi`）与 Product `v1alpha1`（`productapi`）**：面向平台级控制面的锁定契约（由调用方平台掌握业务真值与鉴权），二者均未暴露 DeerFlow 所需的同步内联 Shell stdout/stderr 或直接文件读写路由，**不是** DeerFlow `SandboxProvider` 的直接替代入口。

---

## 架构与能力映射

| DeerFlow 沙箱抽象 | `backend: instances`（生产支持 & 默认后端） | `backend: composable`（本地多槽位开发） |
| :--- | :--- | :--- |
| `SandboxProvider.acquire` / `release` | `POST /instances` + `start` / `stop` + `DELETE /instances/:id` | `POST /composable/workspaces` + `DELETE /composable/workspaces/:id?expected_generation=<n>` |
| 推荐镜像 | `sandbox/coding-data:local`（生产使用 `@sha256:` 锁定）/ `sandbox/full:local` | `sandbox/coding-data:local`（glibc 数据/文档栈）、`sandbox/coding-dev:local`（Alpine 3.24，约 `226 MiB`）或 `sandbox/full:local`（GUI） |
| 线程工作区（`/mnt/user-data/{workspace,uploads,outputs}`） | 按 `(user_id, thread_id)` 派生的持久化工作区（`docker_volume`、`posix` 或 `s3`）挂载至 `/mnt/user-data` | 按 `(user_id, thread_id)` 派生的持久化 `WorkspaceSession`（`docker_volume` 或 `posix`），多槽位零拷贝共享 |
| Agent 技能挂载（`/mnt/skills`） | 可选 `runtime.docker.projected_tmpfs_bytes = 67108864` + `runtime.docker.projected_mount_path = "/mnt/skills"`（保持 `ReadonlyRootfs=true`）+ `PUT /instances/:id/files/archive?dest=/mnt/skills&replace=public,custom,legacy,integrations&read_only=true` | 配置 `runtime.docker.projected_mount_path = "/mnt/skills"` 并在 `coding-dev`、`coding-data`、`full` 能力块中覆写 `"/mnt/skills": "rw,nosuid,nodev,size=64m,mode=0755"` tmpfs + `PUT /composable/workspaces/:id/files/archive` |
| `Sandbox.execute_command` 与主动取消（`supports_command_cancellation = True`） | `POST /instances/:id/exec` 及异步 `/instances/:id/exec/jobs`（启动/轮询/流式/取消），结构化 `env` 直传，支持 ADR 0058 `SANDBOX_EXEC_TAG` 进程树主动回收 | `POST /composable/workspaces/:id/exec` 及异步 `/composable/workspaces/:id/exec/jobs`（作业期间锁定槽位防闲置回收；取消时主动回收标记进程树） |
| `Sandbox.write_file` / `update_file` / `read_file` / `download_file` 与线程同步 | 原生二进制 `GET`/`PUT`/`DELETE /instances/:id/files` 与 `PUT`/`GET /instances/:id/files/archive`（单文件/归档上限 `64 MiB`，宿主机 tar 净化 + 容器侧 `O_NOFOLLOW` 原子写/解压）；严格 UTF-8 `read_file`（`marks_read_failures = True`）；仅对旧版服务端或根外路径回退 exec | 复用同一套 `/composable/workspaces/:id/files` 与 `/files/archive` 原生路由并附带代次校验（`X-Sandbox-Workspace-Generation`） |
| `Sandbox.list_dir` / `glob` / `grep` | 直接复用 DeerFlow 官方 `remote_list_dir_command` 与 `remote_search_command` 协议（并内置对齐的独立回退实现） | 同左，完全一致 |
| 扩展能力（仅 `composable`） | — | WarmPool 预热池、按需热插拔能力槽位（`ensure_capability` / `detach_capability`）、工作区有状态 Python 内核、SHA-256 校验工作区快照 |
| 零信任隔离基线 | 非 root（`1000:1000`）、`ReadonlyRootfs=true`、`--cap-drop ALL`、`no-new-privileges`、`NetworkMode=none`（`"isolated"`） | 同左，强制 `bearer_file` 分域鉴权，并可选 `[composable.egress_gateway]`（`"restricted"`） |

---

## 快速上手（本地开发）

### 0. 一键生成本地配置脚手架（推荐）

自动探测本机运行时（`docker` 或 `apple_container`），按操作系统选择兼容的工作区存储（`docker_volume`），并生成回环监听的 `config.toml`、权限 `0600` 的 SHA-256 哈希凭据 `secrets/api-tokens.json` 以及权限 `0600` 的 `.env`：

```bash
./sandbox quickstart --profile coding-data --out ./local-sandbox
./sandbox doctor --config ./local-sandbox/config.toml
./sandbox serve --config ./local-sandbox/config.toml
```

可选参数：`--mode composable|instances`、`--runtime auto|docker|apple_container`、`--profile coding|coding-dev|coding-data|full`、`--image <ref>`、`--port <port>`、`--fleet`（可选启用 Solo Fleet 控制台并生成独立哈希管理员令牌）以及 `--force`。如需在 DeerFlow 中投影 `/mnt/skills`，请在 `[runtime.docker]`（或 `[runtime.apple_container]`）下添加 `projected_mount_path = "/mnt/skills"` 并参照 [`examples/deerflow/`](../examples/deerflow/) 配置能力 `tmpfs`。启动 DeerFlow 前执行 `set -a && source ./local-sandbox/.env && set +a` 并将 [`examples/deerflow/`](../examples/deerflow/) 中对应的 YAML 模板合入 DeerFlow 的 `config.yaml`。

### 1. 构建运行时镜像

DeerFlow Agent 依赖 `bash`、`python3`、GNU `find`/`grep`，以及非 root 用户可写的 `/mnt/user-data/{workspace,uploads,outputs}` 与 `/mnt/skills/{public,custom,legacy,integrations}` 目录。按需构建对应镜像：

```bash
# 无头 Debian/glibc 数据与文档运行时（推荐默认，约 350-450 MiB）：
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Full 复合镜像（含可见 Chromium CDP + XFCE + TigerVNC RFB，约 1.7-1.8 GiB）：
docker build -t sandbox/full:local profiles/full

# 轻量 Alpine 3.24 CLI 运行时（约 226 MiB）：
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
```

> [!IMPORTANT]
> 本地 Docker 驱动挂载 `workspace_volume` 时固定启用 `NoCopy=true`，并在新建命名卷时通过无启动 carrier 容器自动初始化目录属主（`1000:1000` 或配置的容器 UID/GID），确保非 root 写入 `/mnt/user-data` 无需依赖 Docker copy-up。

### 2. 自检并启动 `sandbox serve`

```bash
go build -o sandbox .
./sandbox doctor --config examples/deerflow/sandbox-config.toml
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

- **`/instances` 模式（默认，支持生产部署）**：将 [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) 合并到 DeerFlow 的 `config.yaml`：

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  options:
    endpoint: http://127.0.0.1:8080
    request_timeout: 150
    bash_command_timeout: 120
    use_workspace_volume: true
    volume_prefix: df-ws-
    skills_container_path: /mnt/skills
    prefer_bash: true
    replicas: 8
    environment:
      PYTHONUNBUFFERED: "1"
```

- **本地开发 `backend: composable` 模式（`coding-dev` / `coding-data` + WarmPool + 按需槽位与快照）**：使用 [`examples/deerflow/sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) 启动 `sandbox serve`，并将 [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) 合并到 `config.yaml`：

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  options:
    backend: composable
    endpoint: http://127.0.0.1:8080
    api_token: $SANDBOX_TOKEN
    base_capability: coding-dev   # 或改为 coding-data 以使用 Debian/glibc 数据与文档栈
    warm_capability: coding-dev-warm
    prefer_warm_for_ephemeral: true
    auto_snapshot_on_release: false
    request_timeout: 150
    bash_command_timeout: 120
    use_workspace_volume: true
    volume_prefix: df-ws-
    volume_key_version: v2
    skills_container_path: /mnt/skills
    prefer_bash: true
    replicas: 8
    environment:
      PYTHONUNBUFFERED: "1"
```

---

## 核心能力与契约说明

### 原生二进制与 Tar 归档传输（`/files` 与 `/files/archive`）

`/instances` 与 `/composable` 均提供原生二进制单文件及 tar/gzip 归档接口，底层采用受限非 root `ExecAttach`（`execBinaryIO`）在容器实时挂载命名空间内执行（统一覆盖 Docker 卷、POSIX 绑定、S3 暂存以及 `/mnt/skills` 等内核 `tmpfs` 挂载，规避了 Docker `CopyToContainer` 无法读写 `tmpfs` 及以 daemon root 解压的风险）：

- **路由与上限**：`GET`/`PUT`/`DELETE .../files` 与 `PUT`/`GET .../files/archive` 严格限制在 `/mnt/user-data` 与 `/mnt/skills` 根下，传输上限 `64 MiB`（所有 JSON 接口继续保持 `64 KiB` 请求体上限）。
- **零误伤与安全净化**：宿主机侧 tar 净化器（`archive/tar`）仅放行普通文件与目录（拒绝符号链接、硬链接、设备节点、FIFO、路径穿越与解压炸弹），剥离 setuid/setgid/sticky 权限位并在触碰容器前完成落盘缓冲；容器侧采用 `O_NOFOLLOW` 路径遍历与原子替换/分阶段目录切换。
- **严格 UTF-8 `read_file`**：`DeerFlowSandbox.marks_read_failures = True`，`read_file()` 严格按 UTF-8 解码（不再使用 `errors="replace"` 静默替换坏字节），并如实抛出 `UnicodeDecodeError`、`FileNotFoundError`、`IsADirectoryError`、`PermissionError` 与 `OSError`（HTTP `413` 映射为 `errno.EFBIG`）。
- **兼容回退**：SDK 对 `/mnt/user-data/...` 和 `/mnt/skills/...` 自动走 `/files` 与 `/files/archive`，仅在对接旧版服务端（`404`/`405`/`501`）或访问根外路径（如 `/tmp/...`）时回退至 exec。

### 受控 `/mnt/skills` Tmpfs 与技能隔离（`supports_agent_skill_isolation = True`）

- 容器全程保持 `ReadonlyRootfs=true`。内置能力默认挂载 `/mnt/projected`；对接 DeerFlow 时请在 `[runtime.docker]` 配置 `projected_mount_path = "/mnt/skills"` 与 `projected_tmpfs_bytes = 67108864`（并在 `coding-dev`、`coding-data` 与 `full` 能力块中覆写 `"/mnt/skills": "rw,nosuid,nodev,size=64m,mode=0755"`，详见 [`examples/deerflow/`](../examples/deerflow/)；`coding` 13 MiB 极简镜像保持不变）。
- `acquire()` 会检测宿主机是否存在线程策略视图目录（`paths.thread_skills_view_dir(...)`），若存在则跳过共享技能上传以避免策略受限 Agent 观测到未裁剪共享技能树；否则将共享技能打包后通过单次 `PUT .../files/archive?dest=/mnt/skills&replace=public,custom,legacy,integrations&read_only=true` 原子写入。
- `sync_agent_skills()` 按沙箱串行化执行，打包全部 4 类目录（`public`、`custom`、`legacy`、`integrations`，仅解引用类内合法普通文件软链），单次 HTTP 请求原子替换并置为只读（`read_only=true`）；任何 HTTP 或归档错误均 **fail-closed** 抛出 `RuntimeError`（例如 `/mnt/skills` 未以可写 tmpfs 挂载返回 `403` 时给出明确提示）。

### 主动命令取消与 ADR 0058 进程树回收

- `DeerFlowSandbox.supports_command_cancellation = True` 在 **`instances` 与 `composable` 双后端**同时生效（分别对接 `/instances/:id/exec/jobs` 与 `/composable/workspaces/:id/exec/jobs`）。
- 完整实现 `execute_command_in_scope`、`request_command_cancel`（非阻塞触发远端取消）、`cancel_command_scope`（有界同步取消）与 `release_command_scope`；Composable 异步作业在终态前持续锁定槽位，防止闲置回收器中途销毁正在执行的槽位。
- 每次 Docker exec 均注入唯一 `SANDBOX_EXEC_TAG`（ADR 0058）；超时或主动取消时，驱动会立即扫描并终止整个标记进程树（`SIGTERM` → 有界宽限 → `SIGKILL`），不再遗留后台孤儿进程。

### 冷启动 `supports_isolated_bash` 预加载建议

- `DeerFlowSandboxProvider.supports_isolated_bash = True` 直接定义在类属性中，且 `import sandbox.deerflow` 为零 I/O 导入（<15 ms）。SDK 主动避免安装全局 `.pth` 副作用钩子。
- 若 DeerFlow Gateway 在首次 `acquire()` 之前执行能力探测，建议在 Gateway 启动阶段预加载 `import sandbox.deerflow`（或在上游 `deerflow/sandbox/catalog.py` 中注册 `sandbox.deerflow:DeerFlowSandboxProvider`），确保冷启动即可发现 `supports_isolated_bash = True`。

### `sandbox doctor` POSIX UID 对齐校验

- 当 `workspace_storage.mode` 为 `"posix"`（或 `"s3"`）时，`./sandbox doctor --config <file>` 会校验 `runtime.docker.user` 与宿主机工作区目录属主 / `sandbox serve` 进程 UID 是否一致，不匹配时直接输出 `fail` 与修复建议。
- 当 `composable.enabled = true` 且 `workspace_storage.mode = "posix"` 时，`sandbox doctor` 还会额外校验 `composable.default_workload_user == runtime.docker.user`。
- 在 **macOS Docker Desktop** 环境下（宿主机 UID 通常与容器 `1000:1000` 不同），推荐直接使用 `workspace_storage.mode = "docker_volume"`。

---

## 配置项说明

选项解析严格遵循优先级：**Python 显式关键字参数 > `sandbox.options.<key>` > 旧版顶层 `sandbox.<key>` > 环境变量 > 默认值**。推荐使用 DeerFlow 2.x 标准的 `sandbox.options:` 嵌套格式：

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `use`（位于 `sandbox:` 顶层） | — | 设为 `sandbox.deerflow:DeerFlowSandboxProvider`（或别名 `sandbox.deerflow:ShellEchoSandboxProvider`）。 |
| `backend` | `instances` | 后端模式：`instances`（`/instances` API，同时支持开发态与 `application.mode = "production"`）或 `composable`（本地开发态 `/composable/workspaces`）。 |
| `endpoint` | `$SANDBOX_URL` 或 `http://127.0.0.1:8080` | `sandbox serve`（或前置 HTTPS/mTLS 反向代理）的地址。 |
| `api_token` | `$SANDBOX_TOKEN` 或空 | Bearer Token（通过 `Authorization: Bearer ...` 传递），适用于 `[server.api_auth] mode = "bearer_file"` 或鉴权反向代理。 |
| `ca_file` | `$SANDBOX_CA_FILE` 或空 | 可选 PEM CA 证书路径，用于校验 HTTPS 反向代理服务端证书（强制 `TLSv1.2+`、`CERT_REQUIRED` 与主机名校验）。 |
| `client_cert_file` | `$SANDBOX_CLIENT_CERT_FILE` 或空 | 可选 PEM 客户端证书路径，用于向 HTTPS 反向代理发起 mTLS 双向认证。 |
| `client_key_file` | `$SANDBOX_CLIENT_KEY_FILE` 或空 | 可选 PEM 客户端私钥路径，与 `client_cert_file` 配对使用。 |
| `skills_container_path` | `/mnt/skills` | 容器内 Agent 技能投影根路径（含 `public`、`custom`、`legacy`、`integrations`）。 |
| `base_capability` | `coding-dev` | 仅 `backend: composable` 生效；主执行槽位（无头 Debian/glibc 数据文档任务推荐 `coding-data`，轻量 CLI 选 `coding-dev`，可见浏览器/桌面选 `full`）。 |
| `initial_capabilities` | `[]` | 仅 `backend: composable` 生效；创建工作区时随底座一并挂载的额外能力列表。 |
| `warm_capability` | 空 | 仅 `backend: composable` 生效；服务端配置了 WarmPool 的无状态能力 ID（如 `coding-dev-warm`），用于毫秒级领取。 |
| `prefer_warm_for_ephemeral` | `true` | 仅 `backend: composable` 生效；临时会话（`use_workspace_volume=false` 或匿名）在配置了 `warm_capability` 时自动路由到预热池。 |
| `auto_snapshot_on_release` | `false` | 仅 `backend: composable` 生效；在 `release()` 停泊或销毁工作区前尽力创建一条校验快照（失败仅记告警，不阻塞容器清理）。 |
| `adopt_existing_workspace` | `false` | 仅 `backend: composable` 生效；默认 fail-closed（多进程共享租户时不抢占其他存活进程持有的工作区）；仅在单主进程部署需要崩溃重启后接管残留持久工作区时显式开启。 |
| `network_policy_ref` | 空 | 仅 `backend: composable` 生效；可选引用服务端预定义的 `[composable.network_policies.<ref>]` 受控出口策略（需启用 `[composable.egress_gateway]`，ADR 0056）。配置后 `sandbox_network_mode()` 返回 `"restricted"`；默认保持 `"isolated"`（`NetworkMode=none`）。 |
| `idle_park_seconds` | `0` | 可选持久线程停泊 TTL（秒，交互场景建议 `60–300`，`0` 为关闭停泊）。 |
| `sync_thread_data` | `true` | `acquire` 时恢复宿主机线程上传文件、`release` 时回写 outputs 与 workspace 变更（优先走原生 `/files/archive`）。 |
| `request_timeout` | `60` | 基础 HTTP 请求超时（秒）；建议保持 `>= bash_command_timeout + 15`（SDK 也会在 `exec_command` 时自动拉高单次 HTTP 超时）。 |
| `bash_command_timeout` | `120` | 单条命令超时（秒），自动收敛至最大上限 `300`。 |
| `environment` | `{}` | 注入到每次命令执行的默认 POSIX 环境变量。 |
| `use_workspace_volume` | `true` | 为每个 `(user_id, thread_id)` 挂载确定性持久化工作区至 `/mnt/user-data`，容器释放后重建仍保留线程文件。 |
| `volume_prefix` | `df-ws-` | 线程工作区命名卷前缀（须匹配 `[A-Za-z0-9._-]{1,32}`）。 |
| `volume_key_version` | `v1` | `v1` 保持旧版 64 位 `user_id:thread_id` 卷名向后兼容；`v2` 采用长度前缀编码加 128 位截断摘要消除分隔符歧义（新部署推荐，存量环境请勿未迁移直接切换）。匿名会话始终使用完整 UUIDv4 作为哈希输入。 |
| `workspace_busy_retries` | `3` | 遇到服务端 `409 instance.workspace_busy`（如前序释放仍在 Flush）时的有界重试次数。 |
| `workspace_busy_backoff` | `0.5` | `workspace_busy` 重试基础退避时间（秒）。 |
| `prefer_bash` | `true` | 镜像存在 `/bin/bash` 时优先使用 `bash -c`，否则自动回退到 `/bin/sh -c`。 |
| `replicas` | 不限 | 可选单进程最大并发活跃沙箱上限，超限时抛出 `SandboxCapacityExceededError`。 |

---

## 边界说明与验证

- **默认断网隔离（`NetworkMode=none`）与可选受控出口**：`/instances` 与 `/composable` 默认均强制启用 `NetworkMode=none`（`sandbox_network_mode() == "isolated"`）。在 `backend: composable` 模式下，如需为 Agent 提供受控公网/白名单访问，可在服务端启用 `[composable.egress_gateway]` 与 `[composable.network_policies.<ref>]`（ADR 0056），并在配置中指定 `network_policy_ref`（此时 `sandbox_network_mode() == "restricted"`）。
- **单次执行边界**：同步 `exec` 限制单次命令 `32 KiB`、捕获 stdout/stderr 各 `256 KiB`、最多 `64` 个环境变量（总计 `32 KiB`）、最长超时 `300s`。大文件与批量归档走原生 `/files` 与 `/files/archive`（最高 `64 MiB`），不再受 `exec` 命令/输出体积限制。
- **工作区清理与多后端持久化存储**：关闭停泊时，`release()` 会停止并删除容器，但会按服务端配置的后端（`docker_volume`、`posix` 或 `s3`）保留 `/mnt/user-data` 数据。使用 `s3` 快照模式时请适当调高 `request_timeout` 以覆盖 hydrate/flush 耗时，并参阅[本地工作区持久化存储](workspace-storage.zh-CN.md)了解符号链接限制、CAS 冲突删除保护（`409 instance.workspace_protected`）与数据回收策略。
- **本地单元测试与全量契约/性能/安全对比验证**：

```bash
# Python SDK 单元测试（零第三方依赖）
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests

# 一键复现 DeerFlow 契约兼容性 + 性能/内存/并发/安全隔离对比验证
./benchmarks/run-deerflow-benchmark.sh
```

完整实测对比数据请参阅 **[DeerFlow 沙箱替代与性能/安全实测对比报告](deerflow-benchmark-report.zh-CN.md)**。

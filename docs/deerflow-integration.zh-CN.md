# DeerFlow 沙箱接入指南

[English](deerflow-integration.md)

将 `sandbox` 直接接入 **[DeerFlow](https://github.com/bytedance/deer-flow)** 作为零信任容器沙箱后端，**无需修改 DeerFlow 源码**。
DeerFlow 的 `SandboxConfig` 通过 `sandbox.use` 动态加载自定义 `SandboxProvider`，`sandbox-sdk` 已内置开箱即用的 `sandbox.deerflow:DeerFlowSandboxProvider` 适配器。

## 快速上手

一键生成本机回环配置、完成宿主机自检、启动服务并安装 Python SDK：

```bash
go build -o sandbox .
./sandbox quickstart --profile coding-data --out ./local-sandbox
./sandbox doctor --config ./local-sandbox/config.toml
./sandbox serve --config ./local-sandbox/config.toml
```

在 DeerFlow 所在的 Python 虚拟环境中安装 SDK：

```bash
pip install -e ./sdk/python
```

随后导入环境变量（`set -a && source ./local-sandbox/.env && set +a`），并将 [`examples/deerflow/`](../examples/deerflow/) 中对应的模板合入 DeerFlow 的 `config.yaml`。

---

## 后端与镜像选型

| 使用场景 | 推荐后端 | 推荐镜像 | 配置模板 |
| :--- | :--- | :--- | :--- |
| **生产加固部署**（`application.mode = "production"`、TLS/mTLS 反向代理、完整 DeerFlow 2.x 能力对齐） | `instances` | `@sha256:` 锁定摘要的 `coding-data`（约 `350–450 MiB`） | [`sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) + [`deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml) |
| **本地开发 — 可见浏览器与 RFB/WebRTC 实时观看**（DeerFlow 2.3+） | `composable` | `sandbox/full:local`（约 `1.7–1.8 GiB`） | [`sandbox-full.toml`](../examples/deerflow/sandbox-full.toml) + [`deerflow-full.yaml`](../examples/deerflow/deerflow-full.yaml) |
| **本地开发 — 无头编码 / 数据处理 / 预热池 / 快照** | `composable` | `sandbox/coding-data:local` 或 `sandbox/coding-dev:local` | [`sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) + [`deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml) |
| **本地单容器快速起步** | `instances` | `sandbox/full:local` 或 `sandbox/coding-data:local` | [`sandbox-config.toml`](../examples/deerflow/sandbox-config.toml) + [`deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) |

### 运行时镜像对比

- **`coding-data`**（[`profiles/coding-data/image`](../profiles/coding-data/image/README.md)，`python:3.12-slim-bookworm`，约 `350–450 MiB`）：原生 Debian `glibc` / `manylinux` Python wheel 兼容，无 Chromium/XFCE/VNC 常驻内存开销。
  - 预装 `bash`、`curl`、`git`、`jq`、`ripgrep`、`unzip`、`zip`、`sqlite3`、`nodejs`、`npm`、`uv`、`pandas`、`matplotlib`、`openpyxl`、`pillow`、`pypdf`、`python-docx`、`python-pptx`、`duckdb` 与 `pdfplumber`。
- **`coding-dev`**（[`profiles/coding-dev/image`](../profiles/coding-dev/image/README.md)，基于 Alpine 3.24 `musl`，约 `226 MiB`）：无需 `manylinux` wheel 与预装数据/文档库时的轻量 CLI 底座。
- **`full`**（[`profiles/full`](../profiles/full/README.md)，约 `1.7–1.8 GiB`）：额外提供可见 GUI Chromium CDP + TigerVNC（`Xvnc`）+ XFCE4 桌面，内置 `ripgrep`/`jq`/`unzip`/`uv`、`512 MiB` `/tmp` 与 `64 MiB` 投影 tmpfs。
- **`coding`**（`profiles/coding`，Alpine 3.24，约 `13 MiB`）：保持极简默认基线不变。

---

## DeerFlow 2.3 本地开发推荐配置（Full 交互模式）

将 [`examples/deerflow/deerflow-full.yaml`](../examples/deerflow/deerflow-full.yaml) 合入 DeerFlow 配置顶层。
推荐采用标准 DeerFlow 2.x 的 `sandbox.options:` 嵌套格式（旧版直接写在 `sandbox:` 顶层的键仍保持向后兼容）。
在 harness 环境中安装本仓库 Python SDK，并将同一 `(user_id, thread_id)` 路由至同一个 Provider 进程。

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

### 启动本地 Composable 服务

准备 [`examples/deerflow/sandbox-full.toml`](../examples/deerflow/sandbox-full.toml) 前请确认：

- 参照[凭据格式示例](../examples/deerflow/sandbox-composable-config.toml)创建权限为 `0600` 的 Bearer 凭据文件。
- 配置凭据文件路径与可写的状态仓库目录。
- 准备专用出口网络 `sandbox-uplink`，并排查网段冲突。
- 控制面仅监听本机回环地址（`127.0.0.1`）。
- 仅允许可信代码与可通过回环 CDP 操作的浏览器共用槽位。

> [!NOTE]
> Local Composable 在 `application.mode = "production"` 下会强制拒绝启动（ADR 0047/0066）。生产加固部署请参阅[生产环境部署（`/instances` + TLS/mTLS）](#生产环境部署instances--tlsmtls)。

构建镜像、自检并启动服务：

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

### 回合生命周期与空闲停泊

- **配置范围**：`idle_park_seconds` 默认为 `0`（关闭），接受任意有限非负数；交互场景建议从 `60–300` 秒起步。
- **释放与回写**：持久线程在 `release()` 时优先通过原生 `/files/archive` 将 `outputs` 和 `workspace` 回写宿主机，随后继续保持停泊运行（保留后台进程、浏览器状态与受控出口），并继续计入 `replicas` 配额。
- **再次领取**：同一 `(user_id, thread_id)` 再次 `acquire()` 时探活工作区，仅同步新增或变更的 `uploads`。
- **销毁条件**：停泊超时、容量不足（按最久未使用顺序淘汰）、删除线程或关闭 Provider 时均会销毁停泊资源；匿名或非持久会话不参与停泊。
- **快照与上传同步**：自动快照在受支持的存储上每次 `release()` 尽力尝试一次；删除线程跳过回写与快照。宿主机上传目录为权威来源，删文件时请调用删除钩子；回写沿用 SDK 既有的体积与超时上限。

### 按需 Web IDE 工具（`vscode` / `jupyter`）

`full` 镜像已内置 Pillow、Matplotlib、pandas、openpyxl、pypdf、`uv`、`ripgrep`、`jq` 和 `unzip`。
启用按需 VS Code / Jupyter Web IDE 槽位时，请根据宿主机平台选择传输方式：

- **原生 Linux 本地 Docker**：使用默认 `linux_uds` 传输（`[composable.uds]` + `[composable.gateway]`），通过同内核 UDS 对端校验接入。
- **macOS Docker Desktop（及远程 Docker / gVisor / Kata）**：可省略下方四个配置表和两个 Web 镜像构建，**或**按 ADR 0066 在 `[composable.gateway]` 中启用 `transport = "docker_exec_mux"` 并配置静态 Linux `sandbox-slot-shim` 二进制（详见 [`docs/capability-plugin-standard.md`](capability-plugin-standard.md#92-web-transport-comparison)）。

将以下字段合入 `sandbox-full.toml` 的同名配置表，三槽位（`full`、`vscode`、`jupyter`）共存时工作区内存配额至少需 `6 GiB`：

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

#### Grant 签发与兑换流程（可信控制台）

1. 先校验当前用户对 `sandbox_id` 的归属权，再操作活跃 Provider。
2. 用 `list_capabilities()` 查询可用能力，用 `provider.get(sandbox_id).inspect_workspace().slots` 查询已挂载槽位。
3. 保持 `show_in_browser` 回调处于打开状态直至工具使用结束。
4. 校验 `grant.redeem_url` 属于签发的 `grant.origin`，再从该 Origin 向兑换地址 `POST` JSON `{"grant": token}`。
5. 将返回的 `HttpOnly` Cookie 严格绑定到该主机；令牌严禁写入日志或 URL。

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

Grant 与自动回收要点：

- 沙箱对象和 Provider 均提供 Grant 方法；设置 `auto_attach=True` 会先按当前代次确保槽位已挂载。
- `vscode`、`jupyter` 与 `full` 共用同一份 `/mnt/user-data`。
- 释放或进入停泊前均应撤销活跃 Grant。
- 若需验证空闲自动回收，可省略显式 `detach_capability`；被占用或网关仍活跃的槽位会被跳过。
- 120 秒停泊到期时会销毁整个工作区，早于 600 秒工具空闲计时；如需单独观察工具回收，请保持工作区持续活跃。

### 实时观看与录屏

- 生产与多并发观看优先使用[原生 RFB](../examples/streaming-viewer/README.zh-CN.md)。
- 仅在客户端明确需要视频轨时选用 WebRTC。
- 旁路 VP8 WebM 录屏采用独立编码，即使观看端走 RFB 也会带来额外 CPU 开销。
- 实测 CPU 与内存数据请参阅 [Docker 验收报告](deerflow-full-validation.zh-CN.md)。

---

## 生产环境部署（`/instances` + TLS/mTLS）

生产环境（`application.mode = "production"`）请采用加固的 **`backend: instances`** 路径，配套 [`examples/deerflow/sandbox-production-config.toml`](../examples/deerflow/sandbox-production-config.toml) 与 [`examples/deerflow/deerflow-production-config.yaml`](../examples/deerflow/deerflow-production-config.yaml)。

### 1. 构建、推送并锁定 `coding-data` 摘要

```bash
docker build -t registry.example.com/sandbox/coding-data:1.0.0 profiles/coding-data/image
docker push registry.example.com/sandbox/coding-data:1.0.0
docker inspect --format='{{index .RepoDigests 0}}' registry.example.com/sandbox/coding-data:1.0.0
```

### 2. 启动加固版 `sandbox serve`

生产配置模板默认启用以下边界：

- `application.mode = "production"`、`runtime.driver = "docker"` 与 `@sha256:` 不可变摘要锁定的 `coding-data` 镜像
- `projected_tmpfs_bytes = 67108864` 与 `projected_mount_path = "/mnt/skills"`（`64 MiB` 有界 `nosuid,nodev` 投影 tmpfs）
- `repository.driver = "file"`、`server.api.host = "127.0.0.1"`、`server.api_auth.mode = "bearer_file"` 且 `composable.enabled = false`

在 `http://127.0.0.1:8080` 前方部署运维侧 TLS/mTLS 反向代理（Nginx / Envoy / Caddy），启动前先执行自检：

```bash
./sandbox doctor --config examples/deerflow/sandbox-production-config.toml
./sandbox serve --config examples/deerflow/sandbox-production-config.toml
```

### 3. 在 DeerFlow 中配置 TLS/mTLS（`sandbox.options:`）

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

Python SDK 会基于 `ca_file`、`client_cert_file` 与 `client_key_file`（亦支持环境变量 `SANDBOX_CA_FILE`、`SANDBOX_CLIENT_CERT_FILE`、`SANDBOX_CLIENT_KEY_FILE`）构造强校验 `ssl.SSLContext`（强制 `TLSv1.2+`、`CERT_REQUIRED` 与主机名校验）。

> [!IMPORTANT]
> **接口面边界（ADR 0047 与 ADR 0066）**
> - **生产 `/instances`**：完整通过 `application.mode = "production"` 全部 fail-closed 门禁，同时具备 **DeerFlow 2.x 全量能力**（原生二进制 `/files` 与 `/files/archive`、有界 `/mnt/skills` 投影 tmpfs 与原子技能隔离、异步命令取消 + ADR 0058 进程树回收、严格 UTF-8 `read_file` 与 Debian/glibc `coding-data`）。
> - **Local `/composable`**：按 ADR 0047/0066 保持**仅限开发态**（`application.mode = "production"` 下强制拒绝启动），用于本地多槽位开发（WarmPool、快照、按需 `browser`/`desktop`/`vscode`/`jupyter`）。
> - **Provider `v1`（`providerapi`）与 Product `v1alpha1`（`productapi`）**：面向平台级控制面的锁定契约（由调用方平台掌握业务真值与鉴权），二者均未暴露 DeerFlow 所需的同步内联 Shell stdout/stderr 或直接文件读写路由，**不是** DeerFlow `SandboxProvider` 的直接替代入口。

---

## 架构与能力映射

| DeerFlow 沙箱抽象 | `backend: instances`（生产支持 & 默认） | `backend: composable`（本地多槽位开发） |
| :--- | :--- | :--- |
| `acquire` / `release` | `POST /instances` + `start`/`stop` + `DELETE /instances/:id` | `POST /composable/workspaces` + `DELETE /composable/workspaces/:id?expected_generation=<n>` |
| 推荐镜像 | `coding-data`（生产 `@sha256:` 锁定）或 `full` | `coding-data`、`coding-dev`（Alpine 3.24，约 `226 MiB`）或 `full`（GUI） |
| 线程工作区（`/mnt/user-data/{workspace,uploads,outputs}`） | 按 `(user_id, thread_id)` 派生的持久化工作区（`docker_volume`、`posix` 或 `s3`） | 按 `(user_id, thread_id)` 派生的持久化 `WorkspaceSession`（`docker_volume` 或 `posix`），多槽位零拷贝共享 |
| 技能投影（`/mnt/skills`） | `projected_tmpfs_bytes = 67108864` + `projected_mount_path = "/mnt/skills"` + `PUT .../files/archive?dest=/mnt/skills&replace=...&read_only=true`（保持 `ReadonlyRootfs=true`） | `projected_mount_path = "/mnt/skills"` + 能力 `tmpfs`（`size=64m`，适用于 `coding-dev`/`coding-data`/`full`）+ `PUT /composable/workspaces/:id/files/archive` |
| `execute_command` 与主动取消（`supports_command_cancellation = True`） | `POST /instances/:id/exec` 及异步 `/instances/:id/exec/jobs`，结构化 `env` + ADR 0058 `SANDBOX_EXEC_TAG` 进程树回收 | `POST /composable/workspaces/:id/exec` 及异步 `/composable/workspaces/:id/exec/jobs`（作业期间锁定槽位；取消时主动回收标记进程树） |
| 文件读写与线程同步 | 原生二进制 `GET`/`PUT`/`DELETE /instances/:id/files` 与 tar `/files/archive`（上限 `64 MiB`、`O_NOFOLLOW`、严格 UTF-8 `marks_read_failures = True`）；仅对旧版服务端或根外路径回退 exec | 复用 `/composable/workspaces/:id/files` 与 `/files/archive`，附带代次校验（`X-Sandbox-Workspace-Generation`） |
| `list_dir` / `glob` / `grep` | 复用 DeerFlow 官方 `remote_list_dir_command` 与 `remote_search_command` 协议（含独立回退实现） | 同左，完全一致 |
| 扩展能力（仅 `composable`） | — | WarmPool 预热池、按需热插拔槽位（`ensure_capability`/`detach_capability`）、有状态 Python 内核、SHA-256 校验快照 |
| 零信任隔离基线 | 非 root（`1000:1000`）、`ReadonlyRootfs=true`、`--cap-drop ALL`、`no-new-privileges`、`NetworkMode=none`（`"isolated"`） | 同左 + 强制 `bearer_file` 分域鉴权 + 可选 `[composable.egress_gateway]`（`"restricted"`） |

---

## 分步本地搭建

### 0. 一键生成本地配置脚手架（推荐）

`sandbox quickstart` 会自动探测运行时（`docker` 或 `apple_container`）、选择兼容的持久化存储（`docker_volume`），并生成回环监听的 `config.toml`、权限 `0600` 的 SHA-256 哈希凭据 `secrets/api-tokens.json` 与权限 `0600` 的 `.env`：

```bash
./sandbox quickstart --profile coding-data --out ./local-sandbox
./sandbox doctor --config ./local-sandbox/config.toml
./sandbox serve --config ./local-sandbox/config.toml
```

常用参数：

- `--mode composable|instances`、`--runtime auto|docker|apple_container`、`--profile coding|coding-dev|coding-data|full`
- `--image <ref>`、`--port <port>`、`--force`
- `--fleet`：可选启用 Solo Fleet 控制台并生成独立哈希管理员令牌

如需在 DeerFlow 中投影 `/mnt/skills`，请在 `[runtime.docker]`（或 `[runtime.apple_container]`）下添加 `projected_mount_path = "/mnt/skills"` 并参照 [`examples/deerflow/`](../examples/deerflow/) 配置能力 `tmpfs`。
启动 DeerFlow 前执行 `set -a && source ./local-sandbox/.env && set +a`，再将 [`examples/deerflow/`](../examples/deerflow/) 中对应的 YAML 模板合入 DeerFlow 的 `config.yaml`。

### 1. 构建运行时镜像

DeerFlow 依赖 `bash`、`python3`、GNU `find`/`grep`，以及非 root 用户可写的 `/mnt/user-data/{workspace,uploads,outputs}` 与 `/mnt/skills/{public,custom,legacy,integrations}`：

```bash
# 无头 Debian/glibc 数据与文档运行时（推荐默认，约 350-450 MiB）：
docker build -t sandbox/coding-data:local profiles/coding-data/image

# Full 复合镜像（可见 Chromium CDP + XFCE + TigerVNC RFB，约 1.7-1.8 GiB）：
docker build -t sandbox/full:local profiles/full

# 轻量 Alpine 3.24 CLI 运行时（约 226 MiB）：
docker build -t sandbox/coding-dev:local profiles/coding-dev/image
```

> [!IMPORTANT]
> 本地 Docker 驱动挂载 `workspace_volume` 时固定启用 `NoCopy=true`。新建命名卷时通过无启动 carrier 容器自动初始化目录属主（`1000:1000` 或配置的容器 UID/GID），避免依赖 Docker copy-up。

### 2. 自检并启动 `sandbox serve`

```bash
go build -o sandbox .
./sandbox doctor --config examples/deerflow/sandbox-config.toml
./sandbox serve --config examples/deerflow/sandbox-config.toml
```

在 macOS Docker Desktop 环境下若无 `/var/run/docker.sock`，请显式指定用户态 Socket：

```bash
DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" \
  ./sandbox serve --config examples/deerflow/sandbox-config.toml
```

检查健康状态：

```bash
curl http://127.0.0.1:8080/health
```

### 3. 在 DeerFlow 的 Python 环境中安装 `sandbox-sdk`

```bash
pip install -e ./sdk/python
```

### 4. 配置 DeerFlow（`config.yaml`）

- **`/instances` 模式（默认，支持生产部署）**：合入 [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml)：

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

- **本地开发 `backend: composable` 模式（`coding-dev` / `coding-data` + WarmPool + 快照）**：用 [`examples/deerflow/sandbox-composable-config.toml`](../examples/deerflow/sandbox-composable-config.toml) 启动 `sandbox serve`，并合入 [`examples/deerflow/deerflow-composable-config.yaml`](../examples/deerflow/deerflow-composable-config.yaml)：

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

`/instances` 与 `/composable` 均提供原生单文件二进制与 tar/gzip 归档接口，底层通过受限非 root `ExecAttach`（`execBinaryIO`）在容器实时挂载命名空间内执行。
该路径统一覆盖 Docker 卷、POSIX 绑定、S3 暂存及 `/mnt/skills` 等内核 `tmpfs` 挂载，规避了 Docker `CopyToContainer` 无法读写 `tmpfs` 及以 daemon root 解压的风险。

- **路由与上限**：`GET`/`PUT`/`DELETE .../files` 与 `PUT`/`GET .../files/archive` 严格限制在 `/mnt/user-data` 与 `/mnt/skills` 下，单次传输上限 `64 MiB`（所有 JSON 接口保持 `64 KiB` 上限）。
- **安全净化与原子替换**：宿主机侧 tar 净化器（`archive/tar`）仅放行普通文件与目录（拒绝软链、硬链、设备节点、FIFO、路径穿越与解压炸弹），剥离 setuid/setgid/sticky 权限位并在触碰容器前完成落盘缓冲；容器侧通过 `O_NOFOLLOW` 路径遍历完成原子替换或分阶段目录切换。
- **严格 UTF-8 `read_file`**：`DeerFlowSandbox.marks_read_failures = True`，严格按 UTF-8 解码（不再用 `errors="replace"` 静默破坏坏字节），如实抛出 `UnicodeDecodeError`、`FileNotFoundError`、`IsADirectoryError`、`PermissionError` 与 `OSError`（HTTP `413` 映射为 `errno.EFBIG`）。
- **兼容回退**：SDK 对 `/mnt/user-data/...` 和 `/mnt/skills/...` 自动走原生接口，仅在对接旧版服务端（`404`/`405`/`501`）或根外路径（如 `/tmp/...`）时回退至 exec。

### 受控 `/mnt/skills` Tmpfs 与技能隔离（`supports_agent_skill_isolation = True`）

- **保持只读根**：容器全程启用 `ReadonlyRootfs=true`（内置能力默认挂载 `/mnt/projected`）。
  - `/instances`：在 `[runtime.docker]` 配置 `projected_mount_path = "/mnt/skills"` 与 `projected_tmpfs_bytes = 67108864`。
  - `/composable`：同时在 `coding-dev`、`coding-data` 与 `full` 能力块覆写 `"/mnt/skills": "rw,nosuid,nodev,size=64m,mode=0755"`（详见 [`examples/deerflow/`](../examples/deerflow/)；`coding` 13 MiB 极简镜像不变）。
- **领取时识别线程策略视图**：`acquire()` 会检查宿主机是否存在 `paths.thread_skills_view_dir(...)`。存在时跳过上传未裁剪共享技能树；否则打包共享技能并通过 `PUT .../files/archive?dest=/mnt/skills&replace=public,custom,legacy,integrations&read_only=true` 原子写入。
- **原子 `sync_agent_skills()`**：按沙箱串行执行，打包全部 4 类目录（`public`、`custom`、`legacy`、`integrations`，仅解引用类内合法普通文件软链），单次请求原子替换并置只读（`read_only=true`）；任何 HTTP 或归档错误均 **fail-closed** 抛出 `RuntimeError`（例如 `/mnt/skills` 未以可写 tmpfs 挂载返回 `403` 时给出明确提示）。

### 主动命令取消与 ADR 0058 进程树回收

- `DeerFlowSandbox.supports_command_cancellation = True` 在 `instances`（`/instances/:id/exec/jobs`）与 `composable`（`/composable/workspaces/:id/exec/jobs`）双后端同时生效。
- 完整支持 `execute_command_in_scope`、`request_command_cancel`（非阻塞）、`cancel_command_scope`（有界同步）与 `release_command_scope`。
- Composable 异步作业在终态前持续锁定槽位，防止闲置回收器中途销毁正在运行的槽位。
- 每次 Docker exec 均注入唯一 `SANDBOX_EXEC_TAG`（ADR 0058）；超时或主动取消时，驱动会立即扫描并终止整个标记进程树（`SIGTERM` → 有界宽限 → `SIGKILL`），不留孤儿进程。

### 冷启动 `supports_isolated_bash` 预加载建议

- `DeerFlowSandboxProvider.supports_isolated_bash = True` 直接定义在类属性中，`import sandbox.deerflow` 为零 I/O 导入（<15 ms），SDK 不会安装全局 `.pth` 副作用钩子。
- 若 DeerFlow Gateway 在首次 `acquire()` 之前探测能力，请在 Gateway 启动时预加载 `import sandbox.deerflow`（或在上游 `deerflow/sandbox/catalog.py` 注册 `sandbox.deerflow:DeerFlowSandboxProvider`）。

### `sandbox doctor` POSIX UID 对齐校验

- 当 `workspace_storage.mode` 为 `"posix"`（或 `"s3"`）时，`./sandbox doctor --config <file>` 会校验 `runtime.docker.user` 与宿主机目录属主 / `sandbox serve` 进程 UID 是否一致，不匹配时输出 `fail` 与修复指引。
- 当 `composable.enabled = true` 且 `workspace_storage.mode = "posix"` 时，额外校验 `composable.default_workload_user == runtime.docker.user`。
- 在 **macOS Docker Desktop** 环境下（宿主机 UID 通常不同于容器 `1000:1000`），推荐直接使用 `workspace_storage.mode = "docker_volume"`。

---

## 配置项说明

优先级：**Python 显式关键字参数 > `sandbox.options.<key>` > 旧版顶层 `sandbox.<key>` > 环境变量 > 默认值**。
推荐在 DeerFlow 2.x 中统一写在 `sandbox.options:` 下：

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `use`（位于 `sandbox:` 顶层） | — | 设为 `sandbox.deerflow:DeerFlowSandboxProvider`（或别名 `sandbox.deerflow:ShellEchoSandboxProvider`）。 |
| `backend` | `instances` | `instances`（支持开发态与 `application.mode = "production"`）或 `composable`（本地开发 `/composable/workspaces`）。 |
| `endpoint` | `$SANDBOX_URL` / `http://127.0.0.1:8080` | `sandbox serve` 或前置 HTTPS/mTLS 反向代理地址。 |
| `api_token` | `$SANDBOX_TOKEN` / 空 | Bearer Token（`Authorization: Bearer ...`），用于 `bearer_file` 或鉴权反向代理。 |
| `ca_file` | `$SANDBOX_CA_FILE` / 空 | 可选 PEM CA 证书路径，校验 HTTPS 代理证书（强制 `TLSv1.2+`、`CERT_REQUIRED` 与主机名校验）。 |
| `client_cert_file` | `$SANDBOX_CLIENT_CERT_FILE` / 空 | 可选 PEM 客户端证书路径，用于 HTTPS 代理 mTLS 双向认证。 |
| `client_key_file` | `$SANDBOX_CLIENT_KEY_FILE` / 空 | 可选 PEM 客户端私钥路径，与 `client_cert_file` 配对。 |
| `skills_container_path` | `/mnt/skills` | 容器内 Agent 技能投影根路径（含 `public`、`custom`、`legacy`、`integrations`）。 |
| `base_capability` | `coding-dev` | 仅 `composable` 生效。主执行槽位：`coding-data`（glibc 数据/文档）、`coding-dev`（Alpine CLI）或 `full`（GUI）。 |
| `initial_capabilities` | `[]` | 仅 `composable` 生效。创建工作区时随底座一并挂载的额外能力列表。 |
| `warm_capability` | 空 | 仅 `composable` 生效。服务端 WarmPool 无状态能力 ID（如 `coding-dev-warm`），用于毫秒级领取。 |
| `prefer_warm_for_ephemeral` | `true` | 仅 `composable` 生效。临时会话（`use_workspace_volume=false` 或匿名）自动路由到 `warm_capability`。 |
| `auto_snapshot_on_release` | `false` | 仅 `composable` 生效。`release()` 停泊或销毁前尽力创建校验快照（失败仅记告警，不阻塞清理）。 |
| `adopt_existing_workspace` | `false` | 仅 `composable` 生效。默认 fail-closed，避免多进程共享租户时抢占活跃工作区；仅单主进程崩溃接管场景开启。 |
| `network_policy_ref` | 空 | 仅 `composable` 生效。引用 `[composable.network_policies.<ref>]` 受控出口策略（需启用 `[composable.egress_gateway]`，ADR 0056）；配置后 `sandbox_network_mode()` 返回 `"restricted"`，否则为 `"isolated"`。 |
| `idle_park_seconds` | `0` | 持久线程停泊 TTL（秒；交互场景建议 `60–300`，`0` 为关闭）。 |
| `sync_thread_data` | `true` | `acquire` 时恢复宿主机上传文件、`release` 时回写 outputs 与 workspace 变更（优先 `/files/archive`）。 |
| `request_timeout` | `60` | 基础 HTTP 超时（秒；建议 `>= bash_command_timeout + 15`，SDK 也会在 `exec_command` 时自动拉高单次超时）。 |
| `bash_command_timeout` | `120` | 单条命令超时（秒），自动收敛至上限 `300`。 |
| `environment` | `{}` | 注入到每次命令执行的默认 POSIX 环境变量。 |
| `use_workspace_volume` | `true` | 为每个 `(user_id, thread_id)` 挂载确定性持久化工作区至 `/mnt/user-data`。 |
| `volume_prefix` | `df-ws-` | 线程工作区命名卷前缀（须匹配 `[A-Za-z0-9._-]{1,32}`）。 |
| `volume_key_version` | `v1` | `v1` 兼容旧版 64 位 `user_id:thread_id` 卷名；`v2` 采用长度前缀 + 128 位摘要消除分隔符歧义（新部署推荐，存量环境切换前需迁移）。匿名会话始终使用完整 UUIDv4 哈希。 |
| `workspace_busy_retries` | `3` | 遇到 `409 instance.workspace_busy`（前序释放仍在 Flush）时的有界重试次数。 |
| `workspace_busy_backoff` | `0.5` | `workspace_busy` 重试基础退避时间（秒）。 |
| `prefer_bash` | `true` | 镜像存在 `/bin/bash` 时优先用 `bash -c`，否则回退到 `/bin/sh -c`。 |
| `replicas` | 不限 | 可选单进程最大并发活跃沙箱上限，超限抛出 `SandboxCapacityExceededError`。 |

---

## 边界说明与验证

- **默认断网隔离与受控出口**：`/instances` 与 `/composable` 默认均强制 `NetworkMode=none`（`sandbox_network_mode() == "isolated"`）。在 `composable` 模式下，如需受控公网/白名单访问，启用 `[composable.egress_gateway]` + `[composable.network_policies.<ref>]`（ADR 0056）并配置 `network_policy_ref`（`"restricted"`）。
- **单次执行 vs. 文件路由边界**：同步 `exec` 限制命令 `32 KiB`、捕获 stdout/stderr 各 `256 KiB`、最多 `64` 个环境变量（总计 `32 KiB`）、最长超时 `300s`。大文件与批量归档走 `/files` 与 `/files/archive`（最高 `64 MiB`）。
- **工作区清理与多后端存储**：关闭停泊时，`release()` 会销毁容器，并按服务端后端（`docker_volume`、`posix` 或 `s3`）保留 `/mnt/user-data`。使用 `s3` 快照模式时请适当调高 `request_timeout` 以覆盖 hydrate/flush 耗时，并参阅[本地工作区持久化存储](workspace-storage.zh-CN.md)了解软链限制、CAS 删除保护（`409 instance.workspace_protected`）与数据回收策略。
- **单元测试与基准复现**：完整实测对比数据请参阅 **[DeerFlow 沙箱替代与性能/安全实测对比报告](deerflow-benchmark-report.zh-CN.md)**。

```bash
# Python SDK 单元测试（零第三方依赖）
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests

# 一键复现 DeerFlow 契约兼容性 + 性能/内存/并发/安全隔离对比验证
./benchmarks/run-deerflow-benchmark.sh
```

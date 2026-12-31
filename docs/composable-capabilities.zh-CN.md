# 统一可组合能力层（`coding` + `browser` / `desktop` / `vscode` / `jupyter` / 自定义能力）

[English](composable-capabilities.md)

Local 可组合能力层采用声明式的 **Capability Registry**（支持通过 `SIGHUP` / `ReloadRegistry` 原子热重载插件与能力配置）。每个工作区以轻量的 `coding` 为底座，按需围绕同一个持久化 **Workspace Session** 挂载或卸载 `browser`、`desktop`、`vscode`、`jupyter` 或自定义 `exec` / `web-http` 能力；浏览器访问的 IDE 与 Web 工具统一经由独立 Origin 的 **Linux UDS / Exec-Mux Web Gateway** 隔离暴露。

> **职责与契约边界**
> 声明式 `/composable/*` 编排与 Web Gateway 仅属于本地 `sandbox serve` 控制面，不修改已锁定的 Provider 契约（`contract/`）、Product 契约（`product-contract/`）或生产 Kubernetes 清单（`deploy/kubernetes/production/`）。在 `application.mode = "production"` 下，启用 Local Composable / Web IDE，或检测到历史 Composable 状态文件（含符号链接或无法确认不存在）均保持 fail-closed 拒绝启动。

## TL;DR 与阅读导航

```text
调用方 / SDK / MCP ──► Local 控制面（:8080，bearer_file 鉴权）
                             │
          ┌──────────────────┼──────────────────┬──────────────────────┐
          ▼                  ▼                  ▼                      ▼
  Workspace Session    槽位生命周期        视觉观测              Web 与实时通道
  (docker_volume       (Registry +        (/frame 关键帧 &      (:8085 UDS/Mux IDE
   或 posix)            原子热重载)        /recordings WebM)     :8086 Live PTY/RTC)
          └────────┬─────────┘
                   ▼
     ┌────────────────────────────────────────────────┐
     │ 共享 /mnt/user-data（统一非 root 数值 UID）     │
     │  [coding]  [vscode]  [browser]  [custom ...]   │
     │  默认 NetworkMode=none（或命名受控出口策略）    │
     └────────────────────────────────────────────────┘
```

| 章节 | 适用场景 |
| :--- | :--- |
| [零常驻资源验收语义](#零常驻资源验收语义) | 核对未启用/按需/卸载后的 `0/0` 资源开销保证 |
| [存储所有权模型](#存储所有权模型local-workspace-session) | 查看 `docker_volume`、`posix` 与 `s3` 的多槽共享语义 |
| [安全与平台边界](#安全与平台边界) | 了解鉴权、UDS vs `docker_exec_mux` 与实时断流机制 |
| [快速配置示例](#快速配置示例原生-linux-本地-docker) | 3 步跑通本地 Composable + Web IDE |
| [Local API 与 MCP 工具清单](#local-api-与-mcp-工具清单) | 速查 `/composable/*` 端点、乐观并发锁与 MCP 工具集 |
| [统一访问权限模型（`view` vs `control`）](#统一访问权限模型view-只读-vs-control-可交互覆盖-vs-code--jupyter-与未来所有扩展) | 配置只读/交互模式与零代码自定义 `web-http` 权限策略 |
| [单帧关键帧观测（`/frame`）](#单帧关键帧观测get-composableworkspacesidslotsslotframe-与-observation_features) | 零落盘抓取图形槽位 PNG/WebP 关键帧 |
| [槽位级旁路连续录屏（`[composable.recording]`）](#槽位级旁路连续录屏与-seekable-webm-导出composablerecording) | 无人观看时持续录制 `desktop_display` 并导出 Seekable WebM |
| [同执行环境实时连接（`[composable.live]`）](#同执行环境实时连接与独占-controllease兼容-sandboxviewer) | 接入实时 PTY/WebRTC 流与独占 `ControlLease` 人工接管 |
| [预定义出站网络策略（`network_policy_ref`）](#可选预定义出站网络策略引用network_policy_ref) | 通过跨平台出口网关或 Linux UDS 开启白名单/公网调研 |
| [Python & TypeScript SDK 示例](#python--typescript-sdk-调用示例零第三方运行时依赖) | 直接复用的零依赖客户端示例 |

---

## 零常驻资源验收语义

| 能力状态 | 镜像准备 | 空闲容器 | 能力进程 | WarmPool 后台协程 |
| :--- | :--- | :---: | :---: | :---: |
| **Disabled**（`vscode`、`jupyter`、`browser`、`desktop`、`full` 默认禁用） | 禁止（含 `doctor`、健康检查与启动探测） | `0` | `0` | `0` |
| **Enabled + 按需**（`warm_min_ready = 0`，`warm_max_idle = 0`） | 仅首次显式创建/Attach 时 | `0` | 未使用时为 `0` | `0` |
| **Enabled + 预热**（仅限 `workspace_mount_mode = "none"` 且非 UDS） | 受限预热池 | 受限 | 受限 | 仅对可预热能力启动 |
| **Detached** | 不拉取 | `0` | `0`（容器与 UDS 目录已清理） | `0` |

新增命令型能力（`adapter = "exec"`）或自定义 UDS Web 能力（`adapter = "web-http"`）只需在 `config.toml` 中声明 `[capabilities.<id>]`（或导入内部 `blocks/` 清单），无需修改核心编排代码。

---

## 存储所有权模型（Local Workspace Session）

多 Slot 共享工作区通过持久化 **Workspace Session** 与原有 `/instances` 单实例绑定统一协调：

| 工作区存储后端 | 多 Slot 支持 | 行为说明 |
| :--- | :---: | :--- |
| `docker_volume` | 支持 | 同一 `WorkspaceSession` 内多个 Slot 共享由服务端派生的受控卷（`sbx-ws-<hash>`）。 |
| `posix` | 支持 | 同一 `WorkspaceSession` 内多个 Slot 共享 `<posix.root>/v1/...` 下的受控目录。 |
| `s3` | 单实例排他 | Composable 多 Slot 请求在创建容器前直接拒绝；原有 `/instances` S3 提交与 CAS 语义不变。 |
| `none`（`workspace_mount_mode = "none"`） | 支持 | 独立运行，不参与工作区存储生命周期。 |

### 核心存储不变量

- **排他所有权**：同一物理工作区同时最多由一个 `/instances` 绑定 **或** 一个 `WorkspaceSession` 持有（严格互斥）。
- **挂载实证核验**：只读（`workspace_mount_mode = "ro"`）与读写（`"rw"`）挂载在进入 `ready` 前均经 Docker 实际挂载证据端到端核验。
- **受控释放**：任意成员处于 `reserved`、`active`、`removing` 或 `outcome_unknown` 时，禁止释放 Session 所有权。
- **统一非 root 身份**：共享工作区的所有 Slot 统一使用非 root 数字 `uid:gid`（默认 `1000:1000`）。

---

## 安全与平台边界

### 1. Local 控制面鉴权闭环（`[server.api_auth]`）

- 开启 `[composable]` 强制要求 `server.api_auth.mode = "bearer_file"`，指向 mode `0600` 的 JSON 凭据文件（保存令牌 SHA-256 摘要、主体、租户与作用域）：
  - 宿主机 `/instances` 管理员：`instances:admin`
  - 租户级 Composable 作用域：`composable:read`、`composable:rw`、`composable:grant` 与只读观察 `composable:grant:view`
- 鉴权同时保护 `/instances/*` 与 `/composable/*`，杜绝绕过授权；`/instances` 拒绝保留的 `sbx-ws-*` 物理卷前缀。

### 2. Docker 资源分类隔离

- 受管容器统一携带 `io.github.shell-echo.sandbox.resource-kind = instance | warm-idle | composable-slot`。
- `/instances` 的列表、检查、执行与启动恢复严格排除 `warm-idle` 与 `composable-slot`，防止重启误接管。

### 3. Web IDE / `web-http` 传输边界（`linux_uds` vs `docker_exec_mux`）

- `vscode` 与 `jupyter` 均以 `NetworkMode=none`、只读根文件系统、`--cap-drop ALL`、`no-new-privileges:true`、Docker 默认 seccomp 及每 Slot 代次独立的 `/run/sandbox-cap/cap.sock` 运行。
- **默认 `linux_uds`（仅限原生 Linux 本地 Docker）**：
  - 要求原生 Linux 本地 `unix://` Docker Engine（macOS/Windows Docker Desktop、远程 daemon 与未验证的 rootless / userns-remap 启动即 fail-closed 拒绝）。
  - 宿主拨号使用 `openat(O_DIRECTORY|O_NOFOLLOW)` + `openat(O_PATH|O_NOFOLLOW)` + `fstat(S_IFSOCK, uid)` + `SO_PEERCRED` + 容器 PID Namespace 校验，防范符号链接替换与 TOCTOU 竞争。
- **跨内核 `docker_exec_mux` 传输**：
  - 在 **macOS Docker Desktop**、远程 Docker daemon、gVisor 或 Kata 等跨内核环境中，可配置 `[composable.gateway] transport = "docker_exec_mux"` 并搭配静态 Linux `sandbox-slot-shim` 二进制（`slot_shim_binary`，ADR 0066；详见 [`docs/capability-plugin-standard.zh-CN.md`](capability-plugin-standard.zh-CN.md#92-web-传输模式精确对比)），经 Docker `ExecAttach` 转发 HTTP/WebSocket 而零暴露容器 TCP 端口。

### 4. 独立 Origin Web Gateway 与实时流吊销

- **按槽位隔离 Origin**：浏览器流量由独立监听器（`[composable.gateway]`，默认 `127.0.0.1:8085`）提供，按槽位代次分配独立回环 Origin（`http://<slot-alias>.localhost:8085`），隔离管理面与跨槽位的 Origin 及 host-only `HttpOnly` Cookie。
- **一次性 Grant 兑换**：`POST /composable/workspaces/:id/slots/:slot/grants` 签发短时一次性 Grant（仅保存 SHA-256 摘要）；浏览器在 `POST /_sandbox/redeem` 原子兑换（拒绝 `Origin: null` 与 `Sec-Fetch-Site: cross-site`）。只要浏览器会话仍存活，Grant ID 吊销映射就会持续保留。
- **协议与 CSRF 加固**：WebSocket Upgrade 强制完整 RFC 6455 校验（`GET`、16 字节 `Sec-WebSocket-Key`、`Connection: upgrade`、`Sec-WebSocket-Accept`、有界握手读及 `Set-Cookie`/`Location` 清洗）与精确 `Origin` 校验（防 CSWSH）；变更类 HTTP 强制 CSRF 校验；每 `(slot_id, generation)` 独享上游 `http.Transport` 并在每次拨号时实时解析容器 PID。
- **实时主动断流**：调用 `DELETE /composable/grants/:id`、`DELETE /composable/workspaces/:id/slots/:slot` 或 `DELETE /composable/workspaces/:id` 时，**立即主动关闭全部已建立的 WebSocket 连接并中断活跃 HTTP 流式响应**，并在关停时有界排空连接池。

---

## 快速配置示例（原生 Linux 本地 Docker）

1. 按需构建所需的可选镜像（未启用时不拉取、不构建）：

```bash
docker build -t sandbox/vscode:local profiles/vscode/image
docker build -t sandbox/jupyter:local profiles/jupyter/image
```

2. 创建 mode `0600` 的 Local API 凭证文件（`/run/sandbox/local-auth.json`）：

```json
{
  "version": 1,
  "principals": [
    {
      "subject": "dev-alice",
      "tenant_id": "tenant-local",
      "token_sha256": "<Bearer令牌的小写sha256十六进制>",
      "scopes": ["instances:admin", "composable:read", "composable:rw", "composable:grant"]
    }
  ]
}
```

3. 在 `config.toml` 中仅启用所需能力（完整模板与 `curl` 演练脚本见 [`examples/composable/`](../examples/composable/)）：

```toml
[server.api]
host = "127.0.0.1"
port = 8080

[server.api_auth]
mode = "bearer_file"
credentials_file = "/run/sandbox/local-auth.json"

[composable]
enabled = true
default_workload_user = "1000:1000"
slot_idle_ttl_seconds = 600   # 可选：空闲超时自动回收重型插件槽位（默认保留 coding/full 底座热态）

[composable.uds]
socket_root = "/run/sandbox-uds"

[composable.gateway]
enabled = true
host = "127.0.0.1"
port = 8085
base_domain = "localhost"

[capabilities.vscode]
enabled = true
warm_min_ready = 0
warm_max_idle = 0

[capabilities.jupyter]
enabled = false
```

---

## Local API 与 MCP 工具清单

### 能力发现与工作区

| 方法 | 路径 | 所需作用域 | 用途 |
| :--- | :--- | :--- | :--- |
| `GET` | `/composable/capabilities` | `composable:read` | 查询当前主体可用能力与 `observation_features` |
| `GET` | `/composable/network-policies` | `composable:read` | 列出预定义出站网络策略脱敏摘要（绝不泄露上游代理/凭据） |
| `POST` | `/composable/workspaces` | `composable:rw` | 创建工作区及初始槽位 |
| `GET` | `/composable/workspaces` | `composable:read` | 列出当前租户工作区 |
| `GET` | `/composable/workspaces/:id` | `composable:read` | 查看工作区、`generation` 与槽位状态 |
| `GET` | `/composable/workspaces/:id/egress/events` | `composable:read` | 查询近期脱敏出站允许/拒绝/配额/吊销事件（`?limit=1..64`） |
| `DELETE` | `/composable/workspaces/:id` | `composable:rw` | 受控销毁工作区并释放存储 Session |

### 槽位、执行、文件与有状态 Python 上下文

| 方法 | 路径 | 所需作用域 | 用途 |
| :--- | :--- | :--- | :--- |
| `POST` | `/composable/workspaces/:id/slots` | `composable:rw` | 按需 Attach 可选能力槽位 |
| `POST` | `/composable/workspaces/:id/capabilities/:capability/ensure` | `composable:rw` | 幂等接入能力（已有直接/复合槽位则复用，否则热挂载） |
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | 实时吊销并销毁单个槽位 |
| `POST` | `/composable/workspaces/:id/exec` | `composable:rw` | 执行有界命令（缺能力时自动懒挂载，默认 `coding`） |
| `POST` / `GET` | `/composable/workspaces/:id/exec/jobs` | `composable:rw` / `composable:read` | 启动或查询可取消异步执行作业（钉住槽位；支持 `client_call_id`） |
| `GET` / `POST` | `/composable/workspaces/:id/exec/jobs/:job_id` (`/stream`, `/cancel`) | `composable:read` / `composable:rw` | 轮询、SSE 流式读取或取消异步作业（按 ADR 0058 清理进程树） |
| `GET` / `PUT` / `DELETE` | `/composable/workspaces/:id/files` | `composable:read` / `composable:rw` | 原生二进制单文件读、原子 `O_NOFOLLOW` 写/追加或删除（`/mnt/user-data` 或 `/mnt/projected`，上限 `64 MiB`） |
| `PUT` / `GET` | `/composable/workspaces/:id/files/archive` | `composable:rw` / `composable:read` | 宿主机净化 tar/gzip 上传（支持 `replace=` 与 `read_only=true`）或 tar 导出 |
| `POST` / `GET` | `/composable/workspaces/:id/code/contexts` | `composable:rw` / `composable:read` | 启动亚 5ms 有状态 Python 内核（自动懒挂载）或列出活跃上下文 |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/execute` | `composable:rw` | 在持久内核中执行代码块（保留变量、导入与富显示输出） |
| `POST` / `DELETE` | `/composable/workspaces/:id/code/contexts/:context_id/reset` 与 `DELETE .../code/contexts/:context_id` | `composable:rw` | 重置 Python 内核内存或终止删除上下文 |

### 视觉观测与连续录屏

| 方法 | 路径 | 所需作用域 | 用途 |
| :--- | :--- | :--- | :--- |
| `GET` | `/composable/workspaces/:id/slots/:slot/frame` | `composable:read` | 直接抓取图形槽位单帧 PNG/WebP（零落盘；`ETag` / `If-None-Match` → `304`） |
| `POST` | `/composable/workspaces/:id/slots/:slot/recordings` | `composable:rw` | 启动槽位级旁路连续录制（`202 Accepted` + `Location`、`Idempotency-Key`） |
| `GET` | `/composable/recordings/:recording_id` | `composable:read` | 查询录制状态、时钟锚点、进度与 WebM 元数据（跨租户 → `404`） |
| `GET` | `/composable/workspaces/:id/recordings` | `composable:read` | 租户作用域游标分页列举工作区录制（`?limit=&cursor=`） |
| `GET` | `/composable/recordings/:recording_id/clock` | `composable:read` | 采样同源单调媒体时钟（`clock_id`、`media_time_ms`、`state`、`sampled_at`） |
| `POST` | `/composable/recordings/:recording_id/finalize` | `composable:rw` | 幂等停采并封装已校验 Seekable VP8 WebM（原槽销毁后仍可封存） |
| `GET` / `HEAD` | `/composable/recordings/:recording_id/video` | `composable:read` | 有界内存流式视频与单段 HTTP `206`（`Range`、`If-Range`、`ETag`、`416`、`private, no-store`，严禁 gzip） |
| `DELETE` | `/composable/recordings/:recording_id` | `composable:rw` | 立即吊销读取、栅栏中止采集并幂等清扫分段与成品 |

### Web IDE Grant 与快照

| 方法 | 路径 | 所需作用域 | 用途 |
| :--- | :--- | :--- | :--- |
| `POST` | `/composable/workspaces/:id/slots/:slot/grants` | `composable:grant` 或 `:view` | 签发一次性浏览器 Grant（`auto_attach: true` 需 `composable:rw`；`:view` 限 `view`） |
| `DELETE` | `/composable/grants/:id` | `composable:grant` 或 `:view` | 立即吊销 Grant 并断开活跃 WebSocket / HTTP 流（`:view` 限 `view`） |
| `POST` / `GET` | `/composable/workspaces/:id/snapshots` | `composable:rw` / `composable:read` | 创建不可变 SHA-256 快照（POSIX 后端）或列出该工作区快照 |
| `GET` / `DELETE` | `/composable/snapshots` 与 `/composable/snapshots/:snapshot_id` | `composable:read` / `composable:rw` | 列出当前租户全部快照或永久删除快照 |
| `POST` | `/composable/workspaces/:id/snapshots/:snapshot_id/restore` | `composable:rw` | 重算 SHA-256 并原地恢复同租户快照（支持回滚或跨工作区克隆） |

### 乐观并发控制（`ETag` / `If-Match` / `expected_generation`）

创建与查询工作区返回单调递增的 `generation` 与 `ETag: "<generation>"`。代际过期返回 `409 Conflict`，畸形或冲突参数返回 `400 Bad Request`：

| 操作 | `If-Match: "<n>"` | `?expected_generation=<n>` | JSON Body `expected_generation` |
| :--- | :---: | :---: | :---: |
| `POST .../slots`、`.../ensure`、`.../exec`、`.../code/contexts`、`.../snapshots`、`.../restore` | 支持 | 支持 | 支持 |
| `DELETE .../slots/:slot`、`DELETE /composable/workspaces/:id` | 支持 | 支持 | 不读取（忽略） |
| `GET .../slots/:slot/frame` | 支持 | 支持（另可选 `expected_slot_generation`） | 不适用 |

> **重要提示**：`DELETE` 接口**不解析** JSON 请求体；调用 `DELETE` 时务必通过 `If-Match` 请求头或 `?expected_generation=<n>` 传入代际前置条件。

### MCP 服务端工具面（`cmd/mcp-server`）

stdio MCP 服务端通过 `GET /composable/capabilities` 自动发现可用能力，对外提供 **21 个可组合工具** 与 **16 个核心实例工具**（合计 **37 个工具**）。发现失败或 Composable 未启用时可组合工具自动隐藏并在调用时 fail-closed 拦截；错误经严格白名单脱敏，且绝不暴露长期凭据或浏览器 Grant 签发能力。

<details>
<summary>查看全部 21 个可组合 MCP 工具分类清单</summary>

- **能力发现与网络**：`sandbox_capabilities_list`、`sandbox_network_policies_list`、`sandbox_workspace_egress_events`
- **工作区与槽位**：`sandbox_workspace_create`、`sandbox_workspace_inspect`、`sandbox_slot_attach`、`sandbox_capability_ensure`、`sandbox_slot_detach`
- **命令执行与 Python 内核**：`sandbox_workspace_exec`、`sandbox_workspace_code_context_create`、`sandbox_workspace_code_run`、`sandbox_workspace_code_context_reset`、`sandbox_workspace_code_context_delete`
- **工作区文件与变更**：`sandbox_workspace_changes`、`sandbox_workspace_file_read`、`sandbox_workspace_file_grep`、`sandbox_workspace_file_write`
- **快照**：`sandbox_snapshot_create`、`sandbox_snapshot_list`、`sandbox_snapshot_restore`、`sandbox_snapshot_delete`

</details>

---

## 统一访问权限模型（`view` 只读 vs `control` 可交互，覆盖 VS Code / Jupyter 与未来所有扩展）

所有可组合能力——包括内置能力（`vscode`、`jupyter`、`coding` 等）与任意自定义扩展（`adapter = "web-http"` / `"exec"`）——均自动继承两级访问权限（`view` = 只读查看，`control` = 完整交互控制）：

| 控制层级 | `view`（只读查看）强制机制 | `control`（可交互控制） |
| :--- | :--- | :--- |
| **控制面 Scope** | `composable:grant:view` 仅可签发/吊销 `view` Grant，申请 `control` 返回 `403`。 | 需持有 `composable:grant`。 |
| **Origin 与 Cookie 隔离** | 按 `(slot_id, generation, view)` 派生独立浏览器 Origin（`SlotAliasForMode`），与 `control` 彻底隔离 Cookie 与存储。 | 使用槽位 `(slot_id, generation)` Origin。 |
| **槽位挂载与容器环境** | `{"capability":"vscode","access_mode":"view"}` 强制 `/mnt/user-data` **`ro`**（启动与恢复均核验）并注入 `SANDBOX_ACCESS_MODE=view`（同工作区 `coding` 底座仍可保持 `rw`）。 | 按能力策略挂载（`rw`）并注入 `SANDBOX_ACCESS_MODE=control`。 |
| **VS Code（`web-vscode`）** | 要求 `view`（`ro`）槽位且 Gateway 禁 WS；`entrypoint.sh` 经 `/proc/self/mountinfo` 核验只读后仅启动 GET/HEAD 只读浏览器 `readonly_viewer.mjs`（不启 `code-server`，零终端/扩展宿主/Shell）。 | 完整 `code-server`，支持编辑与内置终端。 |
| **JupyterLab（`web-jupyter`）** | Gateway 仅放行 `GET/HEAD/OPTIONS`，拦截 `PUT/POST/DELETE`、`/api/kernels`、`/api/sessions`、`/api/terminals` 及 WS；`view` 槽位核验 `/proc/self/mountinfo` 并禁用终端。 | 完整 Notebook 执行与终端。 |
| **自定义 Web（`web-http`）** | Fail-Closed 默认 `default_access_mode = "view"`、`require_readonly_mount = true`；拦截写方法与 WS；剥离伪造头；注入 `X-Sandbox-Access-Mode: view` 与零脚本 `READ-ONLY VIEW` 徽标。 | 透传 `X-Sandbox-Access-Mode: control`，放行完整 HTTP/WS。 |

### 新增自定义 Web 扩展（零代码自动获得权限隔离）

只需在 TOML 中声明 `adapter = "web-http"` 与可选 `view_policy`，无需改动 Go Gateway 代码：

```toml
[capabilities.tensorboard]
enabled = true
adapter = "web-http"
image = "my-registry/tensorboard-uds:1.0"
command = ["/usr/local/bin/tensorboard-uds-entrypoint"]
workspace_mount_mode = "rw"
supported_access_modes = ["view", "control"]
default_access_mode = "view"

[capabilities.tensorboard.view_policy]
allow_methods = ["GET", "HEAD", "OPTIONS"]
allow_websocket = false
deny_path_prefixes = ["/admin", "/api/delete"]
require_readonly_mount = true
inject_readonly_banner = true
```

### 编译器不变量与升级说明（Fail-Closed）

- **`web-vscode` 不可放宽不变量**：`view_policy.allow_websocket = false` 与 `view_policy.require_readonly_mount = true` 为编译硬约束，TOML 尝试放宽时启动即 fail-closed 拒绝。
- **挂载工作区的 WebSocket 约束**：对任何 `workspace_mount_mode != "none"` 的 Web 能力，若 `view_policy` 开启 `allow_websocket = true`，编译器自动强制 `require_readonly_mount = true`，防止复用 WebSocket 绕过 HTTP 写拦截修改 `/mnt/user-data`。
- **徽标提示 vs 真正强执**：零脚本 `READ-ONLY VIEW` HTML 徽标仅作用于未压缩 `200 OK` 内联 `text/html` GET 响应；真正的安全强执依赖 Gateway HTTP/WS 过滤、按模式隔离的 Origin 与内核级 `ro` 挂载。
- **原地升级行为**：`supported_access_modes`、`default_access_mode` 与 `view_policy` 已纳入 `SpecDigest`；从早期版本升级时，启动恢复会自动销毁 digest 不匹配的旧持久化槽位并移除记录（销毁失败则标 `outcome_unknown`），升级后重新 Attach 即可。

---

## 单帧关键帧观测（`GET /composable/workspaces/:id/slots/:slot/frame` 与 `observation_features`）

`GET /composable/capabilities` 为每个已启用能力返回 `observation_features`，按 **Profile/Adapter × 当前驱动 × 镜像配置 × 服务端策略** 的交集诚实声明：

```json
{
  "frame_capture": true,
  "frame_formats": ["png", "webp"],
  "frame_surfaces": ["desktop_display"],
  "terminal_stream": false,
  "webrtc": false,
  "human_control": false,
  "recording": false
}
```

- **诚实能力矩阵**：Fake/内存驱动、无显示面能力（`coding`、`coding-dev`、`coding-data`、`vscode`、`jupyter`）及同时关闭 `FULL_ENABLE_X11` 与 `FULL_ENABLE_CDP` 的 `full` 均诚实返回 `frame_capture: false`。
- **复合 `full` 显示面**：`observation_features.frame_capture` 与 `frame_surfaces` 严格对应实际启用服务（`FULL_ENABLE_X11=1` 开启 `desktop_display`；`FULL_ENABLE_CDP=1` 开启 `browser_page`；双开返回 `["desktop_display", "browser_page"]`）。请求未启用显示面返回 `422 slot_not_observable`。
- **就绪探测与槽位代际**：图形槽位（`desktop`、`browser` 及启用 X11/CDP 的 `full`）通过有界就绪探测后才标记 `Ready`（避免冷启动误报 `503 frame_surface_unavailable`）；`GET /composable/workspaces/:id` 暴露 `slot_generation` 供 `?expected_slot_generation=<n>` 校验。

### 接口契约（`GET /composable/workspaces/:id/slots/:slot/frame`）

- **作用域**：`composable:read`。未知或畸形查询参数 fail-closed 返回 `400`。
- **查询参数**：
  - `expected_generation`（可选正整数，兼容 `If-Match`，不匹配 → `409 Conflict`）
  - `expected_slot_generation`（可选正整数，不匹配或捕获期间卸载/换代 → `409 Conflict`）
  - `max_width`：`64..1920`（默认 `1280`）
  - `format`：`png` 或 `webp`（默认 `png`；未指定且 `Accept` 偏好 `image/webp` 时返回 `webp`）
  - `surface`：`auto`、`desktop_display` 或 `browser_page`
  - `target_id`：可选，浏览器多标签页下确定性绑定 CDP target
- **响应与保护**：
  - `200 OK`：原始 `image/png` 或 `image/webp`（硬上限 `2 MiB`，容器与宿主机均零落盘），携带 `Cache-Control: no-store, private`、`X-Content-Type-Options: nosniff`、`ETag`、`X-Sandbox-Generation`、`X-Sandbox-Slot-Generation`、`X-Sandbox-Frame-Seq`、`X-Sandbox-Captured-At`（RFC3339）、`X-Sandbox-Frame-Surface`、`X-Sandbox-Frame-Width`、`X-Sandbox-Frame-Height` 及 `X-Sandbox-Target-ID`（浏览器）。
  - `304 Not Modified`：命中 `If-None-Match`（SHA-256 `ETag`）时返回 0 字节 body 实现静止帧去重。
  - 错误拦截：非图形槽位返回 `422 Unprocessable Entity`（`slot_not_observable`）；每槽/租户/全局限流与并发上限在启动采集**前**返回 `429 Too Many Requests` + `Retry-After`。
- **同显示面抓取（零裸端口暴露）**：
  - `desktop` / 启用 X11 的 `full`：经 Docker exec 二进制管道直接从 `DISPLAY=:99` 流式出帧（`ffmpeg -f x11grab -i :99 -frames:v 1 ... pipe:1`）。
  - `browser` / `full` 内 Chromium：经容器内 `/usr/bin/socat STDIO TCP:127.0.0.1:9222` 调用 CDP `Page.captureScreenshot`（兼容原生 Linux Docker 与 macOS Docker Desktop，全程 `NetworkMode=none`）。

### 可选配置（`[composable.frame_capture]`）

```toml
[composable.frame_capture]
enabled = true
max_fps_per_slot = 2          # 1..5
max_concurrent_per_tenant = 4 # 1..16
max_concurrent_global = 8     # 1..32
default_max_width = 1280      # 64..1920
max_frame_bytes = 2097152     # 64 KiB..2 MiB
timeout_seconds = 10          # 1..15
```

---

## 槽位级旁路连续录屏与 Seekable WebM 导出（`[composable.recording]`）

显式启用 `[composable.recording]` 可在**无人观看时**持续录制图形槽位画面，且在前端刷新、断连或 RFB `view`/`control` 切换期间绝不中断（默认关闭保持 `0/0` 零常驻；`application.mode = "production"` 下 fail-closed 拒绝）。

```text
starting ──► recording ──► finalizing ──► ready（SeekHead + Info.Duration + Cues）
   │             │             │            │
   └──► failed   └──►（任意未删除态）──► deleting（.deleted 墓碑 + 栅栏）──► deleted
```

### 基础设施边界与诚实能力保证

- **短期导出缓冲定位**：Sandbox 专注按需采集、抗崩溃关键帧分段、纯 Go Seekable VP8 WebM 封装（`SeekHead` + `Info.Duration` + 尾部 `Cues`）、HTTP `206` 流式读取与带 fencing 的彻底擦除；长期归档、业务事件对齐与终端回放权限归调用平台——建议 `ready` 后拉取 `/video` 并立即调用 `DELETE /composable/recordings/:recording_id`（默认 `1h` TTL 作为兜底）。
- **独立于观看连接与 RFB**：录制生命周期强绑定 `(tenant_id, workspace_id, workspace_generation, capability, slot_id, slot_generation, recording_id)`，绝不依赖 `connection_id`；背压队列满时优先丢弃非关键帧，绝不阻塞实时 RFB 控制。
- **诚实能力发现**：仅当 `[composable.recording] enabled = true`、真实 `RecordingSource`/`RecordingStore` 就绪且能力暴露 `desktop_display`（`desktop` 与启用 X11 的 `full`）时，才声明 `recording: true` 与 `recording_profiles`（`id: "webm-vp8"`、`surfaces: ["desktop_display"]`、`seekable: true`、`range_requests: true`）；纯 `browser`、`coding`、`vscode`、`jupyter` 均诚实返回 `recording: false`。
- **抗崩溃恢复与删除优先 Fencing**：按关键帧边界原子落盘短分段并更新 manifest；崩溃、槽销毁或触达时长/字节上限时，已提交分段可封装为 `playable: true, complete: false, stop_reason: "<reason>"`（无有效关键帧或结构校验失败绝不发布为 `ready`）。`DELETE` 先写 `.deleted` tombstone 并递增 fencing token 再清理文件，确保旧 `finalize` 绝不复活已删除文件。

### 可选配置（`[composable.recording]`）

```toml
[composable.recording]
enabled = false                     # 默认关闭；关闭时 0/0 零常驻开销
# storage_dir = "/var/lib/sandbox/recordings"
default_width = 1280                # 保守默认值；max_width 可配至 1920
default_height = 720                # 保守默认值；max_height 可配至 1080
max_width = 1920
max_height = 1080
default_fps = 15                    # 保守默认值；max_fps 可配至 30
max_fps = 30
default_bitrate_kbps = 1200         # 默认 ~1.2 Mbps；max_bitrate_kbps 最高 4000
max_bitrate_kbps = 2500
keyframe_interval_seconds = 2       # 1..10
encoder_threads = 1                 # 1..4（保护容器内 Chromium 与 RFB 低延迟）
max_duration_seconds = 1800         # 30 分钟
max_bytes = 536870912               # 512 MiB
max_concurrent_per_slot = 1
max_concurrent_per_tenant = 2
max_concurrent_global = 4
retention_seconds = 3600            # 默认 1h 导出缓冲 TTL（最高 86400 = 24h）
max_tenant_disk_bytes = 1073741824  # 1 GiB
max_global_disk_bytes = 4294967296  # 4 GiB
```

---

## 同执行环境实时连接与独占 `ControlLease`（兼容 `SandboxViewer`）

启用独立回环 **Local Live Connection Authority**（`[composable.live]`），无需暴露裸 VNC/CDP/宿主机端口即可为本地 Composable 工作区提供实时观察与受控人工接管；与 Web IDE Gateway（`[composable.gateway]`）解耦，`application.mode = "production"` 下 fail-closed 拒绝，签发的凭证可直接传入零改动 `@shell-echo/sandbox-sdk` `SandboxViewer.fromGrant(conn)`。

### 端点与作用域隔离

| 路径 | 作用域 | 说明 |
| :--- | :--- | :--- |
| `POST /composable/workspaces/:id/slots/:slot/connections` | `composable:grant` 或 `:view`（`control` 须 `:grant`） | 签发一次性短效票据（`Cache-Control: no-store, private`），绑定 `(tenant, workspace, workspace_generation, slot, slot_generation)`，支持 `expected_generation` / `expected_slot_generation`（不匹配 → `409`）。 |
| `DELETE /composable/connections/:connection_id` | `composable:grant` 或 `:view`（`:view` 禁删 `control` → `403`） | 立即断开活跃 PTY WebSocket（关闭码 `1008`）或 WebRTC `PeerConnection`，作废未消费票据。 |
| `POST /composable/workspaces/:id/slots/:slot/control-leases` | `composable:grant` | 获取（或 `force: true` 抢占）单槽独占 `ControlLease`（默认 `30s`，范围 `5..120s`）及单调 `control_fence`；抢占立即踢出前任。 |
| `POST /composable/control-leases/:lease_id/renew` | `composable:grant` | 续租当前持有者的活跃 `ControlLease`。 |
| `DELETE /composable/control-leases/:lease_id` | `composable:grant` | 释放 `ControlLease` 并立即断开所有绑定控制连接。 |

### 传输协议

- **`product-terminal.v1`**（`ws://<live.host>:<live.port>/live/terminal`）：
  - 一次性票据仅经 `Sec-WebSocket-Protocol: product-terminal.v1, product-ticket.<ticket>` 传递（禁入 URL/Cookie）。
  - 在目标槽位容器内打开真实交互式 Linux PTY（共享 `/workspace` 与非 root UID:GID），多观察者共享 `64 KiB` 回放环形缓冲。
  - `view` 输入立即以 `1008` 拒绝；`control` 每次写入/resize 前同步校验 `ControlLease` + `control_fence`；最后连接关闭或槽位卸载即清理 PTY（`0/0` 零常驻）。
- **`product-desktop.v1`**（`http://<live.host>:<live.port>/live/desktop`，需 `webrtc_enabled = true`）：
  - 经 Docker `ExecAttach` IVF 管道从 `desktop` / X11 `full` 的 `DISPLAY=:99` 推送实时 VP8（`pion/webrtc/v4`，零端口暴露、零落盘）。
  - `view` 禁止打开 `product-desktop-control.v1`；`control` 复用单条持久化 `xdotool -` 管道（零按事件 fork），每次动作前校验 `ControlLease` + `control_fence`，支持 `pointer`（移动/点击/双击/拖拽）、带可选 `(x, y)` 的 `wheel`、Web DOM `KeyboardEvent.key` 组合键及 UTF-8/中文 `insert_text`（`<= 1024` 字节）。
  - 响应含 `source_width`、`source_height` 与 `coordinate_space: "video"`，高分屏（如 `FULL_SCREEN=1920x1080x24`）等比映射到真实源分辨率（如 `1280x720` → `1920x1080`），单动作可指定 `"coordinate_space": "source"`。
- **`product-browser-live.v1`**（`http://<live.host>:<live.port>/live/browser`，`webrtc_enabled = true` 时随 `browser` 与 `FULL_ENABLE_CDP=1` `full` 就绪）：
  - 经容器内持久化 `/usr/bin/socat STDIO TCP:127.0.0.1:9222` 复用单条 CDP WS：将 `Page.startScreencast` 编码为 VP8 IVF 推流（首帧即出），`product-browser-control.v1` 直派原生 CDP `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent` / `Input.insertText` 并按 `Page.getLayoutMetrics` 动态映射坐标。
  - `profiles/full` 内置 `xdotool` 与 `x11-xserver-utils`（`xsetroot`/`xrandr`），X11 启动配置标准箭头光标与深色根背景；CDP 支持 `FULL_BROWSER_WINDOW_SIZE`（默认 `1280,720`，如 `1920,1080`）与初始 `about:blank` target。

### 诚实能力声明矩阵

| 配置状态 | `terminal_stream` | `webrtc` | `human_control` | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| `composable.live.enabled = false` | `false` | `false` | `false` | 实时监听未开启 |
| `enabled = true`，`webrtc_enabled = false`（macOS/开发默认） | `true` | `false` | `true` | 请求 WebRTC 返回 `422 protocol_unsupported` |
| `enabled = true`，`webrtc_enabled = true` | `true` | `true` | `true` | 工作区/槽位销毁、代际变更或租约过期/抢占立即断流 |

### 可选配置（`[composable.live]`）

```toml
[composable.live]
enabled = true
webrtc_enabled = false                # 按需开启；仅用 PTY + /frame 时保持 false
host = "127.0.0.1"                    # 仅允许回环地址
port = 8086                           # 不得与 api / provider / gateway 端口冲突
allowed_origins = ["http://localhost:3000"] # 仅允许精确 Origin，拒绝通配符
ticket_ttl_seconds = 60               # 10..300
control_lease_ttl_seconds = 30        # 5..120
max_connections_per_slot = 8          # 1..64
max_total_connections = 64            # max_connections_per_slot..512
idle_timeout_seconds = 120            # 10..3600
```

---

## 可选预定义出站网络策略引用（`network_policy_ref`）

默认所有 Local Composable 槽位均运行在 **`NetworkMode = "none"`**（零信任断网）。开发环境需可控出网时，在 `config.toml` 预定义命名策略，并在两种互斥出口传输中显式二选一：

```text
方案 A（推荐，Linux + macOS 同构）：[composable.egress_gateway]（ADR 0056）
  槽位容器 ─► 每槽 /29 internal=true 专网 (sandbox-egnet-*) ─► 无特权 scratch 网关 (sandbox-egw-*) ─► sandbox-uplink

方案 B（仅原生 Linux）：[composable.uds].egress_socket_root
  槽位容器（NetworkMode=none）─► [可选 127.0.0.1 代理桥] ─► 宿主机 UDS (egress.sock) ─► 宿主出站内核
```

### 策略与桥接配置示例

```toml
[composable.uds]
egress_socket_root = "/run/sandbox-egress"
# 可选静态 Linux ELF 透明代理桥（Loopback TCP -> UDS，注入 HTTP_PROXY/HTTPS_PROXY/NO_PROXY）：
# GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/sandbox-egress-bridge ./cmd/sandbox-egress-bridge
egress_bridge_binary = "/usr/local/bin/sandbox-egress-bridge"
egress_bridge_port = 18080

# 档位 1：严格白名单（默认；支持精确域名、PSL 校验的 '*.example.com' 与 denied_hosts 排除）
[composable.network_policies.dev-approved-web]
mode = "allowlist"
allowed_hosts = ["docs.python.org", "*.github.com", "pypi.org", "files.pythonhosted.org"]
denied_hosts = ["admin.github.com"]
allowed_ports = [443]
allow_redirects = false
max_response_bytes = 33554432
timeout_seconds = 30

# 档位 2：公网调研（强制防 SSRF / 云元数据 / 内网后缀底线，支持 denied_hosts 黑名单）
[composable.network_policies.public-research]
mode = "public_web"
allowed_ports = [80, 443]
denied_hosts = ["internal.example.com", "*.restricted.example.org"]
allow_redirects = true
max_response_bytes = 33554432
timeout_seconds = 30
# 可选企业上游代理（http://、https://、socks5://）；绝不透出给容器或 API 响应：
# upstream_proxy = "https://proxy.corp.example:8443"
# upstream_proxy_credentials_file = "/run/sandbox/upstream-proxy.creds" # 权限 0600
# upstream_proxy_ca_file = "/etc/sandbox/corp-proxy-ca.pem"             # 需配合 https://
# upstream_resolve_dns = false
```

### 策略引用与统一编译内核（`internal/egresscore`）

- **仅按策略名引用**：在 `POST /composable/workspaces` 传入 `"network_policy_ref": "public-research"`；可通过 `GET /composable/network-policies` 查询 `ref`、`transport`、`mode`、`digest`、`allowed_hosts`、`denied_hosts`、`allowed_ports`、`allow_redirects` 及安全生效配额（绝不泄露 `upstream_proxy`、凭据或宿主机路径）。
- **统一规则引擎**：双传输统一经 `internal/egresscore` 编译策略，支持 PSL 保护的通配白名单（`*.example.com`，基于 `golang.org/x/net/publicsuffix`）、`allowlist` 与 `public_web` 双模式 `denied_hosts` 排除（裸域名同时拦截根域名与子域名）、统一配额，以及脱敏出站事件（`GET /composable/workspaces/:id/egress/events` 与 MCP `sandbox_workspace_egress_events`，优先保留拒绝/配额/吊销事件并在销毁时清理）。
- **子槽自动继承**：同工作区热挂载的 `browser`/`full` 等槽位自动继承 `network_policy_ref` 并获配独立网关/UDS 桥，卸载或销毁时立即断流。

### 方案 A：跨平台透明受限出口网关（`[composable.egress_gateway]`，ADR 0056）

推荐用于 **macOS Docker Desktop**、锁定 `browser` 镜像与不识别 `HTTP_PROXY` 的 CLI 工具（Linux 与 macOS 行为完全同构，无 VirtioFS UDS 限制，零 `HTTP_PROXY`，零 `iptables`/`CAP_NET_ADMIN`）：

```bash
docker build -t sandbox/egress-gateway:local -f profiles/egress-gateway/Dockerfile .
docker network create --driver bridge sandbox-uplink
```

```toml
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
supernet = "10.200.0.0/16"
drain_timeout_seconds = 3
```

- **隔离机制**：每槽位分配独立 `/29` `internal=true` 专网（`sandbox-egnet-*`）与无特权 `scratch` 网关（`sandbox-egw-*`，`USER 65532`、`--cap-drop ALL`、只读 rootfs、`net.ipv4.ip_unprivileged_port_start=0`），基于 `internal/egresscore` 与 `internal/egressproxy` 提供合成权威 DNS（`:53`）、透明 HTTP（`:80`）、透明 TLS SNI（`:443`）及只读挂载企业上游代理凭据/CA（严禁直连降级），支持 `SIGTERM` 排空与 `Absent` 零残留校验。
- **互斥与前提**：与 `composable.uds.egress_socket_root` 互斥；`uplink_network` 必须为显式自建 `bridge` 网络（启动期校验）。
- **Kubernetes 参考部署**：参见 `deploy/kubernetes/egress-gateway/`（每槽位双 Pod 隔离）与 `deploy/kubernetes/enterprise/egress-gateway.yaml`（共享策略分层，使用非特权高端口 `5353/8080/8443` 与解耦 `listen_address`/`advertised_address`，无需放行不安全 kubelet sysctl）。

### 方案 B：原生 Linux UDS 出站与容器内透明桥（`egress_bridge_binary`）

- **原生 Linux 同内核约束**：`egress_socket_root` 模式下容器保持 `NetworkMode = "none"`（`ip route` 为空），流量仅经每槽 UDS 由 `internal/composable/egress` + `internal/egresscore` 转发（无隐式 TCP 旁路）。在 macOS Docker Desktop（VirtioFS）上，`sandbox serve` 与 `sandbox doctor` 快速报错并推荐 `[composable.egress_gateway]`。
- **容器内透明代理桥**：配置 `egress_bridge_binary` 后，启动期校验其为可执行 Linux ELF，只读 bind-mount 到 `/run/sandbox-egress-bridge`，先行监听 `127.0.0.1:<egress_bridge_port>` 并注入 `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy`（`http://127.0.0.1:18080`）、`NO_PROXY`/`no_proxy`（`localhost,127.0.0.1,::1`）与 `SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock`。
- **Chromium 透传**：`profiles/full/entrypoint.sh`（`FULL_ENABLE_CDP=1`）自动传递 `--proxy-server` 与 `--proxy-bypass-list="<-loopback>;localhost;127.0.0.1"`，保持锁定的 Provider `profiles/browser/image/publication.go` 零改动。

### 策略配额、孤儿清扫与 Fail-Closed 安全底线

<details>
<summary>查看全部策略配额范围、启动孤儿清扫、Prometheus 指标与 SSRF/代理防护细则</summary>

**策略级有界配额**（任意 `[composable.network_policies.<ref>]` 均可配置，由 `internal/egresscore` 在双传输下统一强执）：
- `max_tunnels_per_slot`：`1..256`
- `max_tunnel_bytes_total`：最高 `4 GiB`
- `max_slot_bytes_total`：单槽累计字节，最高 `64 GiB`
- `max_tunnel_bytes_per_second`：`>= 1024`
- `max_dns_qps`：`1..1000`（`egress_gateway`）
- `max_connect_qps`：`1..1000`
- `idle_timeout_seconds`：`1..600`
- `max_tunnel_duration_seconds`：`1..3600`
- `max_response_bytes`：`1024..512 MiB`
- `timeout_seconds`：`5..60`

**启动孤儿清扫与低基数可观测性**：
- 启动完成工作区恢复后，控制器自动清扫归属当前 `(namespace, controller_id)` 且未绑定活跃恢复槽位的孤儿 `sandbox-egw-*` 容器与 `sandbox-egnet-*` `/29` 专网；绝不误触其他控制器资源，若内部网络仍挂非托管容器则 fail-closed 报错。
- 审计事件脱敏（剥离凭据/URL/请求头），写入每工作区 `EgressEventStore`（`GET /composable/workspaces/:id/egress/events`），并输出低基数 Prometheus 指标（`internal/telemetry/egress.go`）：`sandbox_egress_connections_total`、`sandbox_egress_active_tunnels`、`sandbox_egress_bytes_total`、`sandbox_egress_quota_exhaustions_total`、`sandbox_egress_audit_dropped_total`。

**Fail-Closed SSRF、走私与上游代理防护**：
- 请求体动态传域名/IP 或未知策略引用一律 `400`；带网络策略的工作区绝不复用 WarmPool；`application.mode = "production"` 下 fail-closed 拒绝。
- `allowlist` 与 `public_web` 均拦截裸 IP、单标签主机及保留内网后缀（`.localhost`、`.local`、`.internal`、`.arpa`、`.lan`、`.cluster.local`、`.svc`、`.onion` 等）。
- 单次解析 DNS 并拦截全部私网/保留网段：RFC1918、loopback、link-local、云元数据（`169.254.169.254`）、IPv6 ULA、站点本地（`fec0::/10`）、IPv4 兼容/映射 IPv6（`::/96`、`::ffff:0:0:0/96`）与 NAT64（`64:ff9b::/96`）。
- 拨号上游前校验 TLS ClientHello SNI 一致性，拦截 HTTP `Upgrade` 与重复 `Location` 走私，强执单槽/全局隧道数与空闲/时长/字节上限，并复检 HTTP 3xx 重定向目标。
- 配置 `upstream_proxy` 时：目标策略、裸 IP/内网后缀与 SNI 校验仍先执行，严禁直连降级，配置凭据时 SOCKS5 拒绝降级为无认证（`0x00`）；`egress_gateway` 拒绝回环上游与 URL 内嵌凭据（统一改用只读挂载的 `upstream_proxy_credentials_file` 与 `https://` 专用的 `upstream_proxy_ca_file`）。

</details>

---

## Python & TypeScript SDK 调用示例（零第三方运行时依赖）

内置的零依赖 Python SDK（`sdk/python/`）与 TypeScript SDK（`sdk/typescript/`）均完整支持 `/composable/*` 能力发现、`access_mode`（`"view"` / `"control"`）、`ETag` / `If-Match` / `expected_generation` 乐观并发锁以及 Grant 签发与实时吊销：

### Python SDK

```python
from sandbox import SandboxClient

client = SandboxClient(
    endpoint="http://127.0.0.1:8080",
    api_token="<bearer-token>",
)

# 1. 发现当前主体可用的声明式能力（含 supported_access_modes）
caps = client.list_capabilities()

# 2. 创建包含 coding 底座的工作区并获取 generation / ETag
ws = client.create_workspace("ws-dev-1", ["coding"])

# 3. 携带代际乐观锁以只读 UI 模式（view）按需 Attach VS Code，底座 coding 仍可读写
slot = client.attach_slot(
    ws.id,
    "vscode",
    access_mode="view",
    expected_generation=ws.generation,
    if_match=ws.etag,
)

# 4. 签发一次性只读浏览器 Grant，使用后立即吊销
grant = client.issue_slot_grant(ws.id, "vscode", access_mode="view")
print(grant.access_mode, grant.origin, grant.redeem_url)
client.revoke_grant(grant.grant_id)

# 5. 卸载槽位并销毁工作区
client.detach_slot(ws.id, "vscode", if_match=ws.etag)
client.destroy_workspace(ws.id, expected_generation=ws.generation)
```

### TypeScript SDK

```ts
import { SandboxClient } from "@shell-echo/sandbox-sdk";

const client = new SandboxClient({
  endpoint: "http://127.0.0.1:8080",
  apiToken: "<bearer-token>",
});

const caps = await client.listCapabilities();
const ws = await client.createWorkspace({ id: "ws-dev-1", capabilities: ["coding"] });

await client.attachSlot(ws.id, {
  capability: "vscode",
  accessMode: "view",
  expectedGeneration: ws.generation,
  ifMatch: ws.etag,
});

const grant = await client.issueSlotGrant(ws.id, "vscode", { accessMode: "view" });
console.log(grant.access_mode, grant.origin, grant.redeem_url);

await client.revokeGrant(grant.grant_id);
await client.detachSlot(ws.id, "vscode", { ifMatch: ws.etag });
await client.destroyWorkspace(ws.id, { expectedGeneration: ws.generation });
```

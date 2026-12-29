# 统一可组合能力层（`coding` + `browser` / `desktop` / `vscode` / `jupyter` / 自定义能力）

[English](composable-capabilities.md)

Local 可组合能力层采用声明式的 **Capability Registry**（支持通过 `SIGHUP` / `ReloadRegistry` 原子热重载插件与能力配置）。

它以轻量的 `coding` 为默认底座，按需围绕同一个持久化 **Workspace** 挂载或卸载 `browser`、`desktop`、`vscode`、`jupyter` 以及自定义 `exec` / `web-http` 能力；其中浏览器访问的 IDE 与 Web 能力统一通过独立域名的 **Linux UDS Web Gateway** 提供隔离入口。

> **职责与契约边界**
> 声明式 `/composable/*` 编排与 UDS Web Gateway 仅属于本地 `sandbox serve` 控制面，不修改已锁定的 Provider 契约（`contract/`）、Product 契约（`product-contract/`）或生产 Kubernetes 清单（`deploy/kubernetes/production/`）。在 `application.mode = "production"` 下，启用 Local Composable / Web IDE，或检测到历史 Composable 状态文件（含符号链接或无法确认不存在）均保持 fail-closed 拒绝启动。

---

## 零常驻资源验收语义

| 能力状态 | 镜像准备 | 空闲容器 | 能力进程 | WarmPool 后台协程 |
| :--- | :--- | :---: | :---: | :---: |
| **Disabled**（`vscode`、`jupyter`、`browser`、`desktop`、`full` 默认禁用） | 禁止（含 `doctor`、健康检查与启动探测） | `0` | `0` | `0` |
| **Enabled + 按需**（`warm_min_ready = 0`，`warm_max_idle = 0`） | 仅首次显式创建/Attach 时 | `0` | 未使用时为 `0` | `0` |
| **Enabled + 预热**（仅限 `workspace_mount_mode = "none"` 且非 UDS） | 受限预热池 | 受限 | 受限 | 仅对可预热能力启动 |
| **Detached** | 不拉取 | `0` | `0`（容器与 UDS 目录已清理） | `0` |

新增普通命令型能力（`adapter = "exec"`）或自定义 UDS Web 能力（`adapter = "web-http"`）只需在 `config.toml` 中声明 `[capabilities.<id>]`（或导入受检内部 `blocks/` 清单），无需修改核心编排代码。

---

## 存储所有权模型（Local Workspace Session）

多 Slot 共享工作区通过持久化 **Workspace Session** 与原有 `/instances` 单实例绑定统一协调：

| 工作区存储后端 | 一期多 Slot 支持 | 行为说明 |
| :--- | :--- | :--- |
| `docker_volume` | 支持 | 同一 `WorkspaceSession` 内多个 Slot 共享由服务端派生的受控卷（`sbx-ws-<hash>`）。 |
| `posix` | 支持 | 同一 `WorkspaceSession` 内多个 Slot 共享 `<posix.root>/v1/...` 下的受控目录。 |
| `s3` | 保持单实例排他 | Composable 多 Slot 请求在创建任何 Docker 容器前直接拒绝；原有 `/instances` S3 提交与 CAS 语义不变。 |
| `none`（`workspace_mount_mode = "none"`） | 支持 | 独立运行，不参与工作区存储生命周期。 |

关键不变量：

- 同一物理工作区同时最多由一个 `/instances` 绑定 **或** 一个 `WorkspaceSession` 持有（严格互斥）。
- 只读（`workspace_mount_mode = "ro"`）与读写（`"rw"`）挂载在进入 `ready` 前都会经 Docker 实际挂载证据端到端核验。
- 任意成员处于 `reserved`、`active`、`removing` 或 `outcome_unknown` 时，禁止释放 Session 所有权。
- 共享工作区的所有 Slot 统一使用非 root 数字 `uid:gid`（默认 `1000:1000`）。

---

## 安全与平台边界

1. **Local 控制面鉴权闭环（`[server.api_auth]`）**：
   - 开启 `[composable]` 强制要求 `server.api_auth.mode = "bearer_file"`，通过 mode `0600` JSON 文件配置令牌的 SHA-256 摘要、主体、租户与作用域（宿主机管理员专用的 `instances:admin`，以及租户级 `composable:read`、`composable:rw`、`composable:grant` 与只读观察 `composable:grant:view`）。
   - 鉴权中间件同时保护 `/instances/*` 与 `/composable/*`，杜绝经由旧管理入口绕过授权，且 `/instances` 创建入口保留并拒绝 `sbx-ws-*` Composable 物理卷前缀。
2. **Docker 资源分类隔离**：
   - 受管容器统一携带 `io.github.shell-echo.sandbox.resource-kind = instance | warm-idle | composable-slot`。
   - `/instances` 的列表、检查、执行与启动恢复严格排除 `warm-idle` 与 `composable-slot`，防止重启误接管。
3. **原生 Linux 本地 Docker UDS 边界**：
   - `vscode` 与 `jupyter` 均以 `NetworkMode=none`、只读根文件系统、`--cap-drop ALL`、`no-new-privileges:true`、Docker 默认 seccomp 及每 Slot 代次独立的 `/run/sandbox-cap` UDS 目录运行。
   - 一期 Web IDE 的 UDS 传输仅支持**原生 Linux 本地 `unix://` Docker Engine**（macOS/Windows Docker Desktop、远程 Docker daemon 及未验证的 rootless / userns-remap 环境在启动时 fail-closed 拒绝）。
   - 宿主代理采用 `openat(O_DIRECTORY|O_NOFOLLOW)` + `openat(O_PATH|O_NOFOLLOW)` + `fstat(S_IFSOCK, uid)` + `SO_PEERCRED` + 容器 PID Namespace 一致性校验，彻底防范符号链接替换与 TOCTOU 路径竞争。
4. **独立 Origin Web Gateway 与实时 WebSocket / HTTP 流吊销**：
   - 浏览器访问由独立原生 `net/http` 监听端口（`[composable.gateway]`，默认 `127.0.0.1:8085`）提供，按 Slot 代次分配独立回环 Origin（`http://<slot-alias>.localhost:8085`），隔离管理面与跨 Slot 的 Origin 及 host-only `HttpOnly` Cookie。
   - 控制面 `POST /composable/workspaces/:id/slots/:slot/grants` 签发短时一次性 Grant（服务端仅保存 SHA-256 摘要），浏览器在 `POST /_sandbox/redeem` 原子兑换（拒绝 `Origin: null` 与 `Sec-Fetch-Site: cross-site`）。只要关联浏览器会话仍存活，Grant ID 吊销映射就会持续保留。
   - WebSocket Upgrade 强制完整 RFC 6455 握手校验（`GET`、16 字节 `Sec-WebSocket-Key`、`Connection: upgrade`、`Sec-WebSocket-Accept`、有界握手读及 `Set-Cookie`/`Location` 清洗）与精确 `Origin` 校验（防 CSWSH）；状态变更 HTTP 请求强制 CSRF 校验；每个 `(slot_id, generation)` 独享上游 `http.Transport` 并在每次拨号时实时解析容器 PID。
   - 调用 `DELETE /composable/grants/:id`、`DELETE /composable/workspaces/:id/slots/:slot` 或 `DELETE /composable/workspaces/:id` 时，**立即主动关闭全部已建立的 WebSocket 连接并中断活跃 HTTP 流式响应**，同时在关停时有界排空连接池。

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

3. 在 `config.toml` 中仅启用所需能力（完整配置模板与 `curl` 端到端演练脚本见 [`examples/composable/`](../examples/composable/)）：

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

| 方法 | 路径 | 所需作用域 | 用途 |
| :--- | :--- | :--- | :--- |
| `GET` | `/composable/capabilities` | `composable:read` | 查询当前主体可用能力 |
| `GET` | `/composable/network-policies` | `composable:read` | 列出服务端预定义出站网络策略（脱敏摘要：传输方式、模式、规则、摘要与生效配额，绝不泄露上游代理或凭据） |
| `POST` | `/composable/workspaces` | `composable:rw` | 创建工作区及初始槽位 |
| `GET` | `/composable/workspaces` | `composable:read` | 列出当前租户工作区 |
| `GET` | `/composable/workspaces/:id` | `composable:read` | 查看工作区与槽位状态 |
| `GET` | `/composable/workspaces/:id/egress/events` | `composable:read` | 查询工作区近期脱敏出站允许/拒绝/配额/吊销事件（`?limit=1..64`，有界环形缓冲且优先保留拒绝与配额事件） |
| `POST` | `/composable/workspaces/:id/slots` | `composable:rw` | 按需 Attach 可选能力槽位 |
| `POST` | `/composable/workspaces/:id/capabilities/:capability/ensure` | `composable:rw` | 幂等可插拔接入能力（已有直接或复合槽位则零开销复用，否则热挂载） |
| `POST` | `/composable/workspaces/:id/exec` | `composable:rw` | 工作区级自动路由执行命令（缺能力时自动懒接入，默认 `coding`） |
| `POST` | `/composable/workspaces/:id/code/contexts` | `composable:rw` | 在工作区内启动持久亚 5ms 有状态 Python 内核（缺能力时自动懒接入） |
| `GET` | `/composable/workspaces/:id/code/contexts` | `composable:read` | 列出工作区内活跃的有状态 Python 上下文 |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/execute` | `composable:rw` | 在持久内核中执行 Python 代码块（保留内存变量/导入与富输出） |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/reset` | `composable:rw` | 重启工作区 Python 内核并清空内存变量 |
| `DELETE` | `/composable/workspaces/:id/code/contexts/:context_id` | `composable:rw` | 终止并删除工作区有状态 Python 上下文 |
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | 实时吊销并销毁单个槽位 |
| `GET` | `/composable/workspaces/:id/slots/:slot/frame` | `composable:read` | 直接从图形槽位真实显示面/CDP 抓取单帧 PNG/WebP 关键帧（零落盘，支持 `ETag` / `If-None-Match` → `304` 静止帧去重） |
| `POST` | `/composable/workspaces/:id/slots/:slot/recordings` | `composable:rw` | 启动独立于观看连接的槽位级旁路连续录制（`202 Accepted` + `Location`，支持 `Idempotency-Key`、代际与配额校验） |
| `GET` | `/composable/recordings/:recording_id` | `composable:read` | 查询录制状态、同源媒体时钟锚点、进度与已封存 Seekable WebM 元数据（跨租户一律返回 `404`） |
| `GET` | `/composable/workspaces/:id/recordings` | `composable:read` | 租户作用域游标分页列举工作区录制（`?limit=&cursor=`），便于对账与清理 |
| `GET` | `/composable/recordings/:recording_id/clock` | `composable:read` | 采样同源单调媒体时钟（`clock_id`、`media_time_ms`、`state`、`sampled_at`） |
| `POST` | `/composable/recordings/:recording_id/finalize` | `composable:rw` | 幂等停止采集并封装已校验的 Seekable VP8 WebM（含 `SeekHead`/`Info.Duration`/`Cues`）；原槽销毁后仍可封存已落盘分段 |
| `GET` / `HEAD` | `/composable/recordings/:recording_id/video` | `composable:read` | 有界内存流式视频与单段 HTTP `206 Partial Content` 读取端点（`Range`、`If-Range`、`ETag`、`416`、`private, no-store`，严禁 gzip） |
| `DELETE` | `/composable/recordings/:recording_id` | `composable:rw` | 立即吊销读取权限、栅栏拦截并中止活跃采集、彻底清理分段与成品文件（重复删除幂等） |
| `POST` | `/composable/workspaces/:id/slots/:slot/grants` | `composable:grant` 或 `composable:grant:view` | 为 Web 槽位签发一次性浏览器 Grant（同时持有 `composable:rw` 时支持 `auto_attach: true` 自动懒挂载；`composable:grant:view` 仅允许 `view`） |
| `DELETE` | `/composable/grants/:id` | `composable:grant` 或 `composable:grant:view` | 立即吊销 Grant 并断开活跃 WebSocket / HTTP 流（`composable:grant:view` 仅可吊销 `view` Grant） |
| `POST` | `/composable/workspaces/:id/snapshots` | `composable:rw` | 创建不可变 SHA-256 校验工作区快照（POSIX 工作区后端） |
| `GET` | `/composable/workspaces/:id/snapshots` | `composable:read` | 列出指定工作区下的快照 |
| `GET` | `/composable/snapshots` | `composable:read` | 列出当前租户拥有的全部快照 |
| `POST` | `/composable/workspaces/:id/snapshots/:snapshot_id/restore` | `composable:rw` | 重算 SHA-256 并原地恢复同租户快照（支持原地回滚或跨工作区克隆） |
| `DELETE` | `/composable/snapshots/:snapshot_id` | `composable:rw` | 永久删除租户快照 |
| `DELETE` | `/composable/workspaces/:id` | `composable:rw` | 受控销毁工作区并释放存储 Session |

创建与查询工作区会返回单调递增的 `generation` 字段与 `ETag: "<generation>"` 响应头。写接口的代际乐观并发前置条件在旧代际时返回 `409 Conflict`，畸形或冲突参数返回 `400 Bad Request`，各接口支持方式如下：

| 写操作 | `If-Match: "<n>"` | `?expected_generation=<n>` | JSON Body `expected_generation` |
| :--- | :---: | :---: | :---: |
| `POST /composable/workspaces/:id/slots` | 支持 | 支持 | 支持 |
| `POST /composable/workspaces/:id/capabilities/:capability/ensure` | 支持 | 支持 | 支持 |
| `POST /composable/workspaces/:id/exec` | 支持 | 支持 | 支持 |
| `POST /composable/workspaces/:id/code/contexts` | 支持 | 支持 | 支持 |
| `POST /composable/workspaces/:id/snapshots` | 支持 | 支持 | 支持 |
| `POST /composable/workspaces/:id/snapshots/:snapshot_id/restore` | 支持 | 支持 | 支持 |
| `DELETE /composable/workspaces/:id/slots/:slot` | 支持 | 支持 | 不读取（会被忽略） |
| `DELETE /composable/workspaces/:id` | 支持 | 支持 | 不读取（会被忽略） |
| `GET /composable/workspaces/:id/slots/:slot/frame` | 支持 | 支持（`expected_generation`，可选 `expected_slot_generation`） | 不适用 |

> **重要提示**：`DELETE` 接口**不解析** JSON 请求体；调用 `DELETE` 时务必通过 `If-Match` 请求头或 `?expected_generation=<n>` 查询参数传入代际前置条件。

stdio MCP 服务端（`cmd/mcp-server`）会自动通过 `GET /composable/capabilities` 发现可用能力，并按发现结果收敛 17 个参数化可组合工具（`sandbox_capabilities_list`、`sandbox_network_policies_list`、`sandbox_workspace_egress_events`、`sandbox_workspace_create`、`sandbox_workspace_inspect`、`sandbox_slot_attach`、`sandbox_capability_ensure`、`sandbox_workspace_exec`、`sandbox_workspace_code_context_create`、`sandbox_workspace_code_run`、`sandbox_workspace_code_context_reset`、`sandbox_workspace_code_context_delete`、`sandbox_slot_detach`、`sandbox_snapshot_create`、`sandbox_snapshot_list`、`sandbox_snapshot_restore`、`sandbox_snapshot_delete`），并与核心实例命令流式执行和有状态代码解释器工具并列提供；发现失败或未启用时可组合工具自动隐藏并在调用时门禁拦截（fail closed），且后端错误经白名单脱敏，绝不向模型暴露长期管理凭证或浏览器 Grant 签发能力。

---

## 统一访问权限模型（`view` 只读 vs `control` 可交互，覆盖 VS Code / Jupyter 与未来所有扩展）

所有可组合能力——包括内置能力（`vscode`、`jupyter`、`coding` 等）以及未来任何自定义扩展（`adapter = "web-http"` 或 `"exec"`）——均自动继承与 Product/Viewer 一致的两级访问权限（`view` = 只读查看，`control` = 完整交互控制）：

| 控制层级 | `view`（只读查看）强制机制 | `control`（可交互控制） |
| :--- | :--- | :--- |
| **控制面 Scope** | 仅持有 `composable:grant:view` 的主体只能签发/吊销 `view` Grant，申请 `control` 直接返回 `403`。 | 需持有 `composable:grant`。 |
| **Origin 与 Cookie 隔离** | `view` Grant 按 `(slot_id, generation, view)` 派生独立浏览器 Origin（`SlotAliasForMode`），与同一槽位上的 `control` 会话彻底隔离 Cookie 与前端存储。 | 使用该槽位 `(slot_id, generation)` 专属 Origin。 |
| **槽位挂载与容器环境** | `POST .../slots` 传入 `{"capability":"vscode","access_mode":"view"}` 时，强制将 `/mnt/user-data` 以 **`ro`** 只读挂载（启动与崩溃恢复均做核验）并注入 `SANDBOX_ACCESS_MODE=view`（同一工作区的 `coding` 底座仍可保持 `rw`）。 | 按能力配置挂载（如 `rw`），注入 `SANDBOX_ACCESS_MODE=control`。 |
| **VS Code（`web-vscode`）** | Fail-Closed：`view` Grant 必须绑定在 `view`（`ro`）槽位上且 Gateway 禁止 WebSocket；`entrypoint.sh` 通过 `/proc/self/mountinfo` 校验 `/mnt/user-data` 确实只读后，直接启动专用 GET/HEAD 只读代码浏览器（`readonly_viewer.mjs`），**不启动 `code-server`**（零终端、零扩展宿主、零 Shell 攻击面）。 | 启动完整 `code-server`，支持交互式编辑与内置终端。 |
| **JupyterLab（`web-jupyter`）** | Gateway 在协议层拦截全部写操作（仅放行 `GET/HEAD/OPTIONS`，`403` 拦截 `PUT/POST/DELETE`、`/api/kernels`、`/api/sessions`、`/api/terminals` 及 WebSocket）并附加尽力而为的零脚本 `READ-ONLY VIEW` 标识；`view` 槽位还会通过 `/proc/self/mountinfo` 校验只读挂载并禁用终端插件。 | 完整 Notebook 编辑、Kernel 执行与终端。 |
| **未来新 Web 扩展（`web-http`）** | Fail-Closed 默认值：`default_access_mode = "view"`、`require_readonly_mount = true`，自动拦截非只读 HTTP 方法与 WebSocket、剥离客户端伪造头、注入可信头 `X-Sandbox-Access-Mode: view`，并对内联 `200 OK` HTML 响应附加尽力而为的零脚本 `READ-ONLY VIEW` 徽标。 | 透传 `X-Sandbox-Access-Mode: control`，放行完整 HTTP/WS 交互。 |

### 新增自定义 Web 扩展（零代码自动获得只读/交互权限）

未来接入任何浏览器可视化工具（如 TensorBoard、Streamlit、Grafana 等），只需在 TOML 中声明 `adapter = "web-http"` 与可选 `view_policy`，无需改动 Gateway Go 代码即可自动继承完整权限控制：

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

> **编译器不变量与升级说明（Fail-Closed）**：
> - 对于内置 `adapter = "web-vscode"`，`view_policy.allow_websocket = false` 与 `view_policy.require_readonly_mount = true` 为不可放宽的编译不变量（若 TOML 配置尝试放宽任一项，启动时直接 fail-closed 拒绝）。
> - 对于所有挂载工作区的 Web 能力（`workspace_mount_mode != "none"`），只要在 `view_policy` 中开启 `allow_websocket = true`，能力编译器就会自动强制 `require_readonly_mount = true`，防止复用 WebSocket 协议绕过 HTTP 写拦截修改 `/mnt/user-data`。
> - 注入的 `READ-ONLY VIEW` HTML 徽标属于尽力而为的 UI 提示（仅作用于未压缩的 `200 OK` 内联 `text/html` GET 响应）；真正的安全强制执行依赖 Gateway HTTP/WebSocket 过滤、按模式隔离的浏览器 Origin 以及内核级 `ro` 工作区挂载。
> - `supported_access_modes`、`default_access_mode` 与 `view_policy` 已纳入能力的 `SpecDigest`；若从早期版本原地升级且存在旧的持久化运行中槽位，启动恢复阶段会自动销毁 digest 不匹配的旧容器并移除对应槽位记录（若销毁失败则标记为 `outcome_unknown`），升级后重新 Attach 对应槽位即可。

---

## 单帧关键帧观测（`GET /composable/workspaces/:id/slots/:slot/frame` 与 `observation_features`）

`GET /composable/capabilities` 会为每个已启用能力返回 `observation_features`，按 **Profile/Adapter 能力 × 当前驱动支持 × 镜像配置 × 服务端策略** 的交集诚实声明：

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

- Fake/内存驱动、无显示面的能力（`coding`、`coding-dev`、`vscode`、`jupyter`）以及同时未启用 `FULL_ENABLE_X11=1` 与 `FULL_ENABLE_CDP=1` 的 `full` 均诚实返回 `frame_capture: false`。
- 对于可选 `full` 复合能力，`observation_features.frame_capture` 与 `frame_surfaces` 严格对应实际启用的服务（`FULL_ENABLE_X11=1` 开启 `desktop_display`；`FULL_ENABLE_CDP=1` 开启 `browser_page`；两者均开启时返回 `["desktop_display", "browser_page"]`）；对未启用的 surface 请求 `/frame` 会 fail-closed 返回 `422 slot_not_observable`。
- 声明了图形 surface 的槽位（`desktop`、`browser` 及启用了 X11/CDP 的 `full`）在启动阶段会执行有界就绪探测，确认 X11/CDP 可用后才标记为 `Ready`，避免冷启动竞态引发误报 `503 frame_surface_unavailable`。
- `GET /composable/workspaces/:id` 同步暴露每个槽位的 `slot_generation`，调用方可通过 `?expected_slot_generation=<n>` 防止槽位换代误读。

### 接口契约与安全硬约束

- **路径**：`GET /composable/workspaces/:id/slots/:slot/frame`（作用域 `composable:read`）
- **查询参数**（未知或畸形参数 fail-closed 返回 `400`）：
  - `expected_generation`（可选正整数，同时支持 `If-Match`，不匹配返回 `409 Conflict`）
  - `expected_slot_generation`（可选正整数，不匹配或捕获期间槽位卸载/换代返回 `409 Conflict`）
  - `max_width`（`64..1920`，默认 `1280`）
  - `format`（`png` 或 `webp`，默认 `png`；未指定时若 `Accept` 明确偏好 `image/webp` 则返回 `webp`）
  - `surface`（`auto`、`desktop_display` 或 `browser_page`）
  - `target_id`（可选，浏览器多标签页场景下确定性绑定 CDP target）
- **响应格式与保护**：
  - `200 OK` 直接返回原始 `image/png` 或 `image/webp` 二进制流（硬上限 `2 MiB`，容器内与宿主机均**零落盘持久化**），响应头包含 `Cache-Control: no-store, private`、`X-Content-Type-Options: nosniff`、`ETag`、`X-Sandbox-Generation`、`X-Sandbox-Slot-Generation`、`X-Sandbox-Frame-Seq`、`X-Sandbox-Captured-At`（RFC3339）、`X-Sandbox-Frame-Surface`、`X-Sandbox-Frame-Width`、`X-Sandbox-Frame-Height`（浏览器附带 `X-Sandbox-Target-ID`）。
  - 携带 `If-None-Match` 且画面未变化时返回 `304 Not Modified`（0 字节 body），实现静止帧零传输去重。
  - 非图形槽位返回 `422 Unprocessable Entity`（`slot_not_observable`）；每槽位/租户/全局限流与并发上限在启动 Docker 捕获**之前**直接拦截并返回 `429 Too Many Requests` + `Retry-After`。
- **同显示面与零端口暴露**：
  - `desktop` / 启用 X11 的 `full`：通过独立 Docker exec 二进制管道直接从槽位内 `DISPLAY=:99` 流式出帧（`ffmpeg -f x11grab -frames:v 1 ... pipe:1`），绝不另起容器或写临时文件。
  - `browser` / `full` 内 Chromium：通过容器内 `/usr/bin/socat STDIO TCP:127.0.0.1:9222` 隧道直连同一个 Chromium 的 CDP `Page.captureScreenshot`（兼容原生 Linux Docker 与 macOS Docker Desktop，全程 `NetworkMode=none`，零裸端口暴露）。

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

为了在**无人观看时**持续录制图形槽位画面（且在前端刷新、断连或 RFB `view`/`control` 热切换期间绝不中断），可显式启用 `[composable.recording]`（默认关闭以保持 `0/0` 零常驻开销；在 `application.mode = "production"` 下保持 fail-closed 拒绝）。

### 基础设施边界与诚实能力保证

- **短期导出缓冲定位（产品中立）**：Sandbox 专注按需采集、抗崩溃关键帧边界分段、纯 Go Seekable VP8 WebM 封装（`SeekHead` + `Info.Duration` + 尾部 `Cues`）、HTTP `206 Partial Content` 流式 Range 读取与带 fencing 的彻底擦除；长期归档、业务事件章节对齐与终端用户回放权限由上层调用平台负责——建议调用方在录制 `ready` 后通过 `/video` 拉取成品入库，随后立即调用 `DELETE /composable/recordings/:recording_id` 释放缓冲（默认 `1h` TTL 作为异常兜底）。
- **独立于观看连接与 RFB**：录制生命周期严格绑定 `(tenant_id, workspace_id, workspace_generation, capability, slot_id, slot_generation, recording_id)`，绝不绑定 `connection_id`；采集背压使用有界队列并优先丢弃非关键帧，绝不反向阻塞容器内实时 RFB 控制与输入。
- **诚实能力发现**：仅当 `[composable.recording] enabled = true`、真实 `RecordingSource` 与 `RecordingStore` 均就绪，且能力暴露 `desktop_display`（`desktop` 与启用 X11 的 `full` 槽）时，才在 `observation_features` 中声明 `recording: true` 与 `recording_profiles`（`id: "webm-vp8"`、`seekable: true`、`range_requests: true`）；纯 `browser`、`coding`、`vscode`、`jupyter` 均诚实返回 `recording: false`。
- **抗崩溃恢复与删除优先 Fencing**：确定性状态机覆盖 `starting -> recording -> finalizing -> ready`（任意未删除态 `-> deleting -> deleted`，不可恢复故障 `-> failed`）。按关键帧边界原子落盘短分段并更新 manifest；进程崩溃、槽销毁或触发时长/字节上限时可从最后完整分段恢复封装为 `playable: true, complete: false, stop_reason: "<reason>"`（无有效关键帧或结构校验失败绝不发布为 `ready`）。`DELETE` 先持久化 `.deleted` tombstone 并递增 fencing token 再清理文件，保证并发 `finalize` 旧 worker 绝不会复活已删除文件。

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

为了在不暴露任何容器裸端口（无裸 VNC/CDP/宿主机端口映射）的前提下支持本地 Composable 工作区的实时终端观察、图形流与人工接管，服务提供独立的回环 **Local Live Connection Authority**（`[composable.live]`）：与 UDS Web IDE Gateway（`[composable.gateway]`）完全解耦，在 `application.mode = "production"` 下 fail-closed 拒绝，签发的连接凭证可直接传入零改动的 `@shell-echo/sandbox-sdk` `SandboxViewer.fromGrant(conn)`。

### 端点与作用域隔离

| 路径 | 作用域 | 说明 |
| --- | --- | --- |
| `POST /composable/workspaces/:id/slots/:slot/connections` | `composable:grant` 或 `composable:grant:view`（申请 `control` 严格要求 `composable:grant`，`view` 作用域返回 `403`） | 签发一次性短效连接票据（`Cache-Control: no-store, private`），强绑定精确 `(tenant, workspace, workspace_generation, slot, slot_generation)`，支持 `expected_generation` / `expected_slot_generation` 乐观锁（不匹配返回 `409 Conflict`）。 |
| `DELETE /composable/connections/:connection_id` | `composable:grant` 或 `composable:grant:view`（`view` 作用域禁止吊销 `control` 连接 -> `403`） | 服务端立即强制断开活跃 PTY WebSocket（关闭码 `1008`）或 WebRTC `PeerConnection`，并作废未消费票据。 |
| `POST /composable/workspaces/:id/slots/:slot/control-leases` | `composable:grant` | 获取（或 `force: true` 抢占）单槽位独占短租约 `ControlLease`（默认 `30s`，范围 `5..120s`），颁发单调递增 `control_fence` 栅栏号；抢占时立即踢掉前任控制连接。 |
| `POST /composable/control-leases/:lease_id/renew` | `composable:grant` | 续租当前持有者的活跃 `ControlLease`。 |
| `DELETE /composable/control-leases/:lease_id` | `composable:grant` | 立即释放 `ControlLease` 并强制断开所有绑定该租约的控制连接。 |

### 传输协议与诚实能力声明

- **`product-terminal.v1`**（`ws://<live.host>:<live.port>/live/terminal`）：
  - 一次性票据仅通过 `Sec-WebSocket-Protocol: product-terminal.v1, product-ticket.<ticket>` 传输（严禁进入 URL 查询串或 Cookie）。
  - 直接在目标槽位容器内打开真实交互式 Linux PTY（共享同一容器、`/workspace` 与非 root UID:GID），多观察者共享同一 PTY 广播流与 64 KiB 回放环形缓冲。
  - `view` 连接发送任何输入均立即以 `1008` 拒绝；`control` 连接在每次写入/resize 前同步校验 `ControlLease` 与 `control_fence`；最后一个连接关闭或槽位卸载/换代时立即清理容器内 PTY 进程（维持 0/0 零常驻）。
- **`product-desktop.v1`**（`http://<live.host>:<live.port>/live/desktop`，需显式开启 `composable.live.webrtc_enabled = true`）：
  - 通过 Docker `ExecAttach` 直接从运行中 `desktop` / 开启 X11 的 `full` 槽位 `DISPLAY=:99` 拉取实时 VP8 IVF 流并接入 `pion/webrtc/v4`（全程 `NetworkMode=none`，零容器端口暴露、零本地落盘）。
  - `view` 模式严禁建立控制 DataChannel；`control` 模式建立单条随会话自动销毁的持久化 `xdotool -` 通道（零按事件 fork），每次派发前同步校验 `ControlLease` 栅栏，支持 `pointer`（移动/点击/双击/拖拽）、带可选 `(x, y)` 的 `wheel`、标准 Web DOM `KeyboardEvent.key` 与组合键映射以及受限 UTF-8/中文 `text`（`insert_text`，上限 `1024` 字节）。
  - 信令响应返回 `source_width`、`source_height` 与 `coordinate_space: "video"`，高分屏（如 `FULL_SCREEN=1920x1080x24`）协商为低分辨率视频（如 `1280x720`）时，服务端自动等比映射坐标，杜绝点击偏移。
- **`product-browser-live.v1`**（`http://<live.host>:<live.port>/live/browser`，`composable.live.webrtc_enabled = true` 时自动随 `browser` 与开启 `FULL_ENABLE_CDP=1` 的 `full` 槽位就绪）：
  - 通过容器内持久化 `/usr/bin/socat STDIO TCP:127.0.0.1:9222` 复用单条 CDP WebSocket：实时画面经 CDP `Page.startScreencast` 编码为 VP8 IVF 推流到 WebRTC（首帧即采即出，无黑屏），`product-browser-control.v1` 经同一条 CDP 连接毫秒级直派 `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent` / `Input.insertText` 并自动按浏览器实时视口尺寸（`Page.getLayoutMetrics`）映射坐标。
  - `profiles/full` 镜像内置 `xdotool` 与 `x11-xserver-utils`（`xsetroot` / `xrandr`）：开启 X11 时自动配置标准箭头光标与深色根背景；开启 CDP 时支持 `FULL_BROWSER_WINDOW_SIZE`（默认 `1280,720`，如 `1920,1080`）并以 `about:blank` 作为初始页启动，冷启动即存在可捕获、可接管的 page target。
- **诚实能力矩阵**：
  - `composable.live.enabled = false`：`terminal_stream: false, webrtc: false, human_control: false`。
  - `composable.live.enabled = true, webrtc_enabled = false`（macOS 与本地开发默认）：`terminal_stream: true, webrtc: false, human_control: true`；请求 WebRTC 协议返回 `422 protocol_unsupported`。
  - 工作区销毁、槽位卸载、generation 变更或租约过期/抢占时，所有已签发票据、租约与活跃连接均立即失效并断流。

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

默认情况下，所有 Local Composable 槽位容器均严格保持 **`NetworkMode = "none"`**（零信任断网）。若开发环境需要可控访问文档/依赖源或公网网页调研，仅允许运维在服务端 `config.toml` 中预配置命名策略：

```toml
[composable.uds]
egress_socket_root = "/run/sandbox-egress"
# 可选静态 Linux ELF 容器内透明代理桥（Loopback TCP -> UDS，自动注入 HTTP_PROXY/HTTPS_PROXY/NO_PROXY，
# 使 curl、pip、python urllib/requests、node、Chromium 无缝工作）：
# 构建命令：GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/sandbox-egress-bridge ./cmd/sandbox-egress-bridge
egress_bridge_binary = "/usr/local/bin/sandbox-egress-bridge"
egress_bridge_port = 18080

# 档位 1：严格白名单模式（默认；支持精确域名、PSL 校验的 `*.example.com` 通配与 `denied_hosts` 排除）
[composable.network_policies.dev-approved-web]
mode = "allowlist"
allowed_hosts = ["docs.python.org", "*.github.com", "pypi.org", "files.pythonhosted.org"]
denied_hosts = ["admin.github.com"]
allowed_ports = [443]
allow_redirects = false
max_response_bytes = 33554432
timeout_seconds = 30

# 档位 2：公网调研模式（强制防 SSRF / 云元数据 / 内网后缀底线，支持 denied_hosts 黑名单）
[composable.network_policies.public-research]
mode = "public_web"
allowed_ports = [80, 443]
denied_hosts = ["internal.example.com", "*.restricted.example.org"]
allow_redirects = true
max_response_bytes = 33554432
timeout_seconds = 30
# 可选企业上游代理（支持 http://、https://、socks5://）；egress_gateway 与 uds_proxy 双传输均支持，
# 绝对不透出给容器或 API 响应：
# upstream_proxy = "https://proxy.corp.example:8443"
# upstream_proxy_credentials_file = "/run/sandbox/upstream-proxy.creds" # 权限 0600
# upstream_proxy_ca_file = "/etc/sandbox/corp-proxy-ca.pem"             # 需配合 https://
# upstream_resolve_dns = false
```

- 创建工作区时仅可传入策略引用名：`POST /composable/workspaces` 携带 `{"id": "ws-1", "capabilities": ["coding-dev"], "network_policy_ref": "public-research"}`（可通过 `GET /composable/network-policies` 查询 `ref`、`transport`、`mode`、`digest`、`allowed_hosts`、`denied_hosts`、`allowed_ports`、`allow_redirects` 及生效配额摘要，绝不泄露 `upstream_proxy`、凭据或宿主机路径）。
- 两种出站传输（`[composable.egress_gateway]` 与 `[composable.uds].egress_socket_root`）统一经 `internal/egresscore` 编译策略：均支持通配白名单（`*.example.com`，基于 `golang.org/x/net/publicsuffix` 禁止公共/多租户后缀根通配）、在 `allowlist` 与 `public_web` 下均支持 `denied_hosts` 排除（裸域名同时拦截根域名与全部子域名）、统一每槽/每隧道配额，以及一等脱敏出站事件查询（`GET /composable/workspaces/:id/egress/events` 与 MCP 工具 `sandbox_workspace_egress_events`，优先保留拒绝/配额/吊销事件并在工作区销毁时同步清理）。
- 同一工作区热挂载的子槽位（如 `browser`、`full`）自动继承 `network_policy_ref` 与独立每槽网关或 UDS 代理桥，并在卸载或销毁时立即断流并清理资源。
- **容器内透明代理桥（`egress_bridge_binary`）**：
  - 启用后，服务端在启动阶段 fail-closed 校验其为可执行 Linux ELF 静态文件，以**只读**方式 bind-mount 到 `/run/sandbox-egress-bridge`，在容器主进程启动前先行监听 `127.0.0.1:<egress_bridge_port>`，并自动注入 `HTTP_PROXY`、`HTTPS_PROXY`、`http_proxy`、`https_proxy`（`http://127.0.0.1:18080`）及 `NO_PROXY`/`no_proxy`（`localhost,127.0.0.1,::1`），同时保留 `SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock` 向后兼容。
  - `profiles/full/entrypoint.sh` 在 `FULL_ENABLE_CDP=1` 时会自动向 Chromium 透传 `--proxy-server` 与 `--proxy-bypass-list="<-loopback>;localhost;127.0.0.1"`，同时保持锁定的 Provider `profiles/browser/image/publication.go` 零改动。
- **跨平台透明受限出口网关（`[composable.egress_gateway]`，ADR 0056 — 推荐用于 macOS Docker Desktop、锁定 `browser` 镜像及不识别 `HTTP_PROXY` 的 CLI 工具）**：
  - 无需宿主机 UDS 与 `HTTP_PROXY` 环境变量：每个带 `network_policy_ref` 的槽位自动分配独立 `/29` `internal=true` 专网（`sandbox-egnet-*`）与无特权 `scratch` 网关容器（`sandbox-egw-*`，`USER 65532`、`--cap-drop ALL`、只读根文件系统、`net.ipv4.ip_unprivileged_port_start=0`），基于 `internal/egresscore` 与 `internal/egressproxy` 提供合成权威 DNS（`:53`）、透明 HTTP（`:80`）、透明 TLS SNI（`:443`）以及企业上游代理（只读挂载 `upstream_proxy_credentials_file` / `upstream_proxy_ca_file`，严禁直连降级）。
  - 在 **原生 Linux Docker 与 macOS Docker Desktop 下行为完全同构**（无 VirtioFS UDS 限制、零 `iptables`/`CAP_NET_ADMIN`、支持 `SIGTERM` 有界断流排空与 `Absent` 零残留清理，内置隧道与槽位级字节/速率/时长及 DNS QPS 配额）：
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
  - 与 `composable.uds.egress_socket_root` 互斥（必须二选一显式声明出口传输模式）；`uplink_network` 必须是显式运维自建的 `bridge` 网络（启动期校验）。
  - **策略级配额、启动孤儿清扫与低基数可观测性**：
    - 任意 `[composable.network_policies.<ref>]` 均支持可选有界配额，由 `internal/egresscore` 在两种传输下统一强执：`max_tunnels_per_slot`（`1..256`）、`max_tunnel_bytes_total`（最高 `4 GiB`）、`max_slot_bytes_total`（单槽累计字节，最高 `64 GiB`）、`max_tunnel_bytes_per_second`（`>= 1024`）、`max_dns_qps`（`1..1000`，`egress_gateway`）、`max_connect_qps`（`1..1000`）、`idle_timeout_seconds`（`1..600`）、`max_tunnel_duration_seconds`（`1..3600`）、`max_response_bytes`（`1024..512 MiB`）与 `timeout_seconds`（`5..60`）。
    - 服务启动完成工作区恢复后，控制器自动清扫归属当前 `(namespace, controller_id)` 且未绑定任何活跃恢复槽位的孤儿 `sandbox-egw-*` 网关容器与 `sandbox-egnet-*` `/29` 内部网络；绝不误触其他控制器资源，若内部网络仍挂载非托管容器则 fail-closed 报错。
    - 审计事件严格脱敏（不记录凭证、完整 URL 或请求头），实时写入每工作区有界 `EgressEventStore`（`GET /composable/workspaces/:id/egress/events`），并配套低基数 Prometheus 指标记录器（`internal/telemetry/egress.go`：`sandbox_egress_connections_total`、`sandbox_egress_active_tunnels`、`sandbox_egress_bytes_total`、`sandbox_egress_quota_exhaustions_total`、`sandbox_egress_audit_dropped_total`）。
  - **Kubernetes 参考部署清单**：参见 `deploy/kubernetes/egress-gateway/`（每槽位双 Pod 强隔离）与 `deploy/kubernetes/enterprise/egress-gateway.yaml`（共享策略分层部署，支持非特权高端口 `5353/8080/8443` 与解耦的 `listen_address` / `advertised_address`，无需放行 kubelet 不安全 sysctl）。
- **Fail-Closed 安全边界与平台要求**：
  - 在 UDS 传输（`egress_socket_root`）下，容器本身**仍保持 `NetworkMode = "none"`**（容器内 `ip route` 为空）；出站流量仅通过每槽位独立 UDS 经 `internal/composable/egress` 与 `internal/egresscore` 转发（绝不隐式降级为 TCP 旁路）。
  - **原生 Linux 同内核约束（仅 UDS 传输）**：将宿主机 Unix Domain Socket（`egress_socket_root`）挂载进 Linux 容器需要控制器与 Docker Engine 共享同一 Linux 内核。在 macOS Docker Desktop（VirtioFS）环境下，`sandbox serve` 与 `sandbox doctor` 会对 `egress_socket_root` 快速报错并推荐改用跨平台 `[composable.egress_gateway]`（在 Linux 与 macOS Docker Desktop 下均可原生工作）。
  - 严禁请求体动态传入域名或 IP（未知字段直接 `400` 拒绝），未知策略引用 `400` 拒绝，且启用网络策略的工作区绝不混用无状态 WarmPool 容器。
  - `allowlist` 与 `public_web` 均强制拒绝裸 IP、单标签主机及保留内网后缀（`.localhost`、`.local`、`.internal`、`.arpa`、`.lan`、`.cluster.local`、`.svc`、`.onion` 等），单次解析 DNS 并拦截所有 RFC1918 私网段、loopback、link-local、云元数据 IP（`169.254.169.254`）、IPv6 ULA、站点本地（`fec0::/10`）、IPv4 兼容/映射 IPv6（`::/96`、`::ffff:0:0:0/96`）与 NAT64（`64:ff9b::/96`），在拨号上游之前校验 TLS ClientHello SNI 一致性，拒绝 HTTP `Upgrade` 与重复 `Location` 走私，强执单槽/全局隧道并发、空闲/最大时长与字节上限，并复检 HTTP 3xx 重定向目标。
  - 即使配置 `upstream_proxy`，仍先执行完整目标策略与 SNI 校验、严禁直连降级，且配置凭据时 SOCKS5 拒绝降级为无认证（`0x00`）；在 `egress_gateway` 下拒绝回环上游地址与 URL 内嵌凭据（统一改用只读挂载的 `upstream_proxy_credentials_file` 与 `https://` 专用的 `upstream_proxy_ca_file`）。
  - `application.mode = "production"` 下强制 fail-closed 拒绝。

---

## Python & TypeScript SDK 调用示例（零第三方运行时依赖）

仓库内置的零依赖 Python SDK（`sdk/python/`）与 TypeScript SDK（`sdk/typescript/`）均已完整支持 `/composable/*` 能力发现、`access_mode`（`"view"` / `"control"`）、带 `ETag` / `If-Match` / `expected_generation` 的 Workspace/Slot 生命周期以及 Grant 签发与实时吊销：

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

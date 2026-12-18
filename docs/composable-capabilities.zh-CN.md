# 统一可组合能力层（`coding` + `browser` / `desktop` / `vscode` / `jupyter` / 自定义能力）

[English](composable-capabilities.md)

Local 可组合能力层提供启动期编译、运行期不可变的声明式 **Capability Registry**：以轻量 `coding` 为底座，让 `browser`、`desktop`、`vscode`、`jupyter` 以及用户通过 `[capabilities.<id>]` 声明的自定义 `exec` / `web-http` 能力围绕同一个持久化 **Local Workspace Session** 平级按需挂载与卸载；面向浏览器的交互式 IDE 与自定义 Web 能力（`vscode` / `code-server`、`jupyter` / `JupyterLab` 及 `adapter = "web-http"`）则通过独立 Origin **Unix Domain Socket（UDS）Web Gateway** 提供隔离访问。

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
| `POST` | `/composable/workspaces` | `composable:rw` | 创建工作区及初始槽位 |
| `GET` | `/composable/workspaces` | `composable:read` | 列出当前租户工作区 |
| `GET` | `/composable/workspaces/:id` | `composable:read` | 查看工作区与槽位状态 |
| `POST` | `/composable/workspaces/:id/slots` | `composable:rw` | 按需 Attach 可选能力槽位 |
| `POST` | `/composable/workspaces/:id/capabilities/:capability/ensure` | `composable:rw` | 幂等可插拔接入能力（已有直接或复合槽位则零开销复用，否则热挂载） |
| `POST` | `/composable/workspaces/:id/exec` | `composable:rw` | 工作区级自动路由执行命令（缺能力时自动懒接入，默认 `coding`） |
| `POST` | `/composable/workspaces/:id/code/contexts` | `composable:rw` | 在工作区内启动持久亚 5ms 有状态 Python 内核（缺能力时自动懒接入） |
| `GET` | `/composable/workspaces/:id/code/contexts` | `composable:read` | 列出工作区内活跃的有状态 Python 上下文 |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/execute` | `composable:rw` | 在持久内核中执行 Python 代码块（保留内存变量/导入与富输出） |
| `POST` | `/composable/workspaces/:id/code/contexts/:context_id/reset` | `composable:rw` | 重启工作区 Python 内核并清空内存变量 |
| `DELETE` | `/composable/workspaces/:id/code/contexts/:context_id` | `composable:rw` | 终止并删除工作区有状态 Python 上下文 |
| `DELETE` | `/composable/workspaces/:id/slots/:slot` | `composable:rw` | 实时吊销并销毁单个槽位 |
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

> **重要提示**：`DELETE` 接口**不解析** JSON 请求体；调用 `DELETE` 时务必通过 `If-Match` 请求头或 `?expected_generation=<n>` 查询参数传入代际前置条件。

stdio MCP 服务端（`cmd/mcp-server`）会自动通过 `GET /composable/capabilities` 发现可用能力，并按发现结果收敛 15 个参数化可组合工具（`sandbox_capabilities_list`、`sandbox_workspace_create`、`sandbox_workspace_inspect`、`sandbox_slot_attach`、`sandbox_capability_ensure`、`sandbox_workspace_exec`、`sandbox_workspace_code_context_create`、`sandbox_workspace_code_run`、`sandbox_workspace_code_context_reset`、`sandbox_workspace_code_context_delete`、`sandbox_slot_detach`、`sandbox_snapshot_create`、`sandbox_snapshot_list`、`sandbox_snapshot_restore`、`sandbox_snapshot_delete`），并与核心实例命令流式执行和有状态代码解释器工具并列提供；发现失败或未启用时可组合工具自动隐藏并在调用时门禁拦截（fail closed），且后端错误经白名单脱敏，绝不向模型暴露长期管理凭证或浏览器 Grant 签发能力。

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

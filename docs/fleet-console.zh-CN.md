# Sandbox Fleet Console（可选基础设施运维控制台）

[English](fleet-console.md)

**Sandbox Fleet Console**（`internal/fleet/`、`server/fleet/`）是一个**严格可选、默认关闭、纯基础设施定位**的运维观测与治理附加模块。仅使用 `sandbox serve` 核心能力的开发者无需配置、运行甚至编译它；有需要时，它可以从单机只读开发视图平滑扩展至具备多集群联邦、高可用共享会话与加密 Break-Glass 治理的 Enterprise 生产控制台。

架构定案见 [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)、[ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md)、[ADR 0064](adr/0064-enterprise-production-fleet-console.md) 与 [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)。

**本文导航：**
- [核心零耦合与构建期裁剪](#核心零耦合与构建期裁剪)
- [分层架构与纯基础设施定位](#分层架构与纯基础设施定位)
- [安全边界与独立认证模型](#安全边界与独立认证模型)
- [Solo 开发模式启用步骤](#solo-开发模式启用步骤)
- [基础只读 API 速查（Phase 1）](#基础只读-api-速查phase-1)
- [可选模块化扩展能力（Phase 2 — 默认全部关闭，ADR 0060）](#可选模块化扩展能力phase-2--默认全部关闭adr-0060)
- [Enterprise 生产模式（`sandbox fleet serve`，ADR 0064）](#enterprise-生产模式sandbox-fleet-serveadr-0064)
- [分布式多集群联邦与高可用控制台（`ADR 0065`）](#分布式多集群联邦与高可用控制台adr-0065)

---

## 核心零耦合与构建期裁剪

- **Sandbox Core 保持独立纯粹**：仅需运行 `sandbox serve` 或嵌入 Go 运行时内核的开发者无需配置、启动或链接任何控制台代码。
- **默认关闭零运行开销（`fleet.enabled = false`）**：零监听端口、零路由注册、零投影状态、零后台协程，也无需填写任何 Fleet 认证配置。
- **构建期彻底裁剪（`-tags nofleet`）**：可编译出零 Fleet Go 代码与零嵌入 Fleet 静态资源的二进制（`productweb/` 仍归属 Enterprise Product 角色）：

```bash
go build -tags nofleet -o sandbox .
```

使用 `-tags nofleet` 编译的二进制在 `fleet.enabled = false`（默认）时正常运行；若显式配置 `fleet.enabled = true`，启动时直接 fail-closed 拒绝。

![Sandbox Fleet Console — 可选只读脱敏 Solo 实拍](assets/demos/fleet-console-live.zh-CN.png)

*实拍自 `./examples/fleet-console/run-solo-fleet-demo.sh`：采用 `shadcn/ui` `sidebar-08` 侧栏内嵌布局，支持中英文即时切换与跟随系统 / 浅色 / 深色三态主题、快捷筛选、全局 KPI 概览、脱敏 `ws_*` / `tenant-*` 工作区列表与右侧槽位详情抽屉（零 CDN、零浏览器本地存储、零租户内容、零生命周期写接口）。*

---

## 分层架构与纯基础设施定位

![Sandbox Fleet Console 可选附加模块与安全边界](assets/fleet-architecture.zh-CN.svg)

### 默认只读基线观测范围

开启 `fleet.enabled = true`（且 `[fleet.capabilities.*]` 全部保持 `false`）时，Fleet Console 仅观测**通用沙箱基础设施元数据**：

- **运行时与隔离态势**：引擎类型（`docker`、`kubernetes`、`apple_container`、`fake`）、真实隔离等级（`standard`、`hardened`、`microvm`、`unknown`）、脱敏语义版本与闭合特性开关。
- **工作区、独立 `/instances`、存储与投影挂载**：运行态、健康态、存储与云同步后端（`docker_volume`、`posix`、`s3`、`pvc`、`ephemeral`）、投影挂载（`/mnt/projected`）态势（`disabled`、`ro`、`rw`），以及闭合枚举出网决策计数（绝不暴露原始 Host、SNI 或 IP）。
- **能力槽位与来源溯源**：槽位分布及来源（内置 `builtin` 与外部 `sandbox.capability/v1` `plugin`/`block`/`config`、版本、适配器、工作区挂载模式、短规格摘要）。
- **实时遥测、租约、异步执行与文件安全计数**：
  - CPU %、内存使用/上限、PID 使用/上限、运行时长、空闲时长/回收阈值、Warm Hit / Pin / 活跃流标记。
  - 活跃接管租约 `ControlLease`（HMAC 脱敏 `holder-<16-hex>`、围栏号、剩余 TTL）。
  - 最近脱敏异步执行任务（`job_<24-hex>`、状态、退出码、输出字节、耗时，零命令与输出正文）。
  - 文件安全拦截计数（`symlink_blocked`、`path_traversal_blocked`、`permission_denied`、`size_limit_blocked`、`archive_rejected`）。
- **容量、目录与投影健康度**：能力目录与 `SIGHUP` 热重载修订号、Warm Pool 水位、配额利用率、快照总计、休眠/擦除状态、隔离槽位计数，以及投影新鲜度/完整度/覆盖率（`as_of`、`revision`、`freshness`、`completeness`、`coverage`）。

### 架构级明确排除

- **不含业务域逻辑**：零业务任务/线程、用户/组织目录、计费账单规则或消费平台专有适配。
- **不主动抓取租户内容**：零后台缩略图墙。按需帧预览、实时画面/接管与录屏回放均在 `[fleet.capabilities.*]` 下逐项 opt-in，并受细粒度 Scope 与 Break-Glass 门禁约束。
- **基线只读无写接口**：基线 `/api/v1/*` 严格仅允许 `GET` 和 `HEAD`；生命周期写操作必须同时启用 `[fleet.capabilities.ops]` 且持有 `fleet:ops`。

---

## 安全边界与独立认证模型

### 1. 独立管理员认证域（`[fleet.auth]`）

- 使用独立 mode-`0600` JSON 凭据文件（`version = 1`，`admins` 数组要求 `role = "fleet_admin"`、`scopes = ["fleet:read"]` 与小写 `token_sha256`）。未知字段、重复 JSON 键及大小写变体键一律 fail-closed 拒绝。
- **与 Local `/instances` 严格隔离**：绝不复用 `RequireScope` / `RequireAnyScope`，并拒绝与 `server.api_auth.credentials_file` 共用文件或任意相同 `token_sha256` 摘要（通过路径比对、`EvalSymlinks`、`os.SameFile` 与启动期摘要互斥联合校验）。
- **Solo 前置约束与重载规则**：
  - Solo 模式在运行时初始化前即要求 `server.api_auth.mode = "bearer_file"`；外部认证域（Product/Provider）亦须独立签发令牌。
  - Phase 1 Solo 模式下轮换或吊销 `fleet-admins.json` 需重启 `sandbox serve` 生效。
  - Solo Fleet 运行期间，`SIGHUP` 重载 Local Auth 会执行提交前互斥校验，阻止任何与活跃 Fleet 管理员重叠的 `token_sha256`（拒绝时保留原 Local 凭据）。

### 2. 页面、静态资源与 API 统一会话校验

- **最小化登录壳**：`GET /login`（含 `/auth/login.js`、`/auth/login.css`、`/auth/logo.png`）不含任何控制台业务代码或清单数据。密码框省略 `name`，提交按钮默认 `disabled` 直至 `login.js` 绑定 `fetch`，且 CSP 强制 `form-action 'none'`，彻底杜绝令牌回退进入 GET URL。
- **会话兑换**：`POST /auth/session` 将专用管理员凭据（`Authorization: Bearer <token>` 或 Enterprise mTLS 客户端证书）兑换为短期、服务端可撤销的 `HttpOnly; SameSite=Strict` Cookie（Solo 回环 HTTP 下为 `sandbox_fleet_session`；Enterprise HTTPS 下为 `__Host-sandbox_fleet_session` + `Secure` + HSTS）。
- **统一拦截**：`GET /`、`GET /assets/*` 与 `GET`/`HEAD /api/v1/*` 共用同一 fail-closed 会话门禁（未认证返回 `401`，缺少 `fleet_admin` 或 `fleet:read` 返回 `403`）。
- **零令牌泄露**：管理员令牌绝不出现在 URL、查询参数、浏览器存储、HTML、日志或错误响应中。

### 3. 浏览器安全加固、回环信任边界与防 DNS Rebinding

- **精确 `Host` 白名单**：Solo HTTP 模式默认仅允许字面回环地址 `<host>:<port>`，拒绝非回环绑定、DNS Rebinding 及默认 HTTP 端口 `80`。
- **请求卫生校验**：在登录与受保护路由统一 fail-closed 拒绝 `OPTIONS *`、绝对形式 request-target 及重复/畸形会话 Cookie（防 Cookie Tossing）。
- **Origin 与 Fetch Metadata 校验**：`/api/v1/*`、`/assets/*` 与 `/auth/session` 强制精确 `Origin` 白名单与 `Sec-Fetch-Site: same-origin`（同时拦截 `cross-site` 与同机跨端口 `same-site` 请求）；`DELETE /auth/session` 另校验常量时间比对的 `X-CSRF-Token`。
- **强制安全响应头**：全路由下发 `Cache-Control: no-store`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 及严格 CSP：
  `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`。
- **零 CDN 与零 `innerHTML`**：内嵌前端零外部 CDN 请求、零 `innerHTML` 拼接。

> [!WARNING]
> **回环同主机 Cookie 信任边界**
>
> - 浏览器按主机名而非端口隔离 Cookie（`__Host-`、`HttpOnly`、`Sec-Fetch-Site` 均无法阻止浏览器向同一 IP 其他端口上的 HTTP 服务发送该 Cookie）。
> - 请勿在与 Fleet 相同的回环 IP 上运行不可信 HTTP 应用——建议为 Fleet 绑定独立受信任回环 IP（如 Linux 下的 `127.0.0.2`，同时保持 `composable.gateway` 使用 `*.localhost`），生产/企业环境则须使用独立域名 + HTTPS + `__Host-`。

### 4. 稳定 API 脱敏边界

- 使用进程级随机密钥 HMAC-SHA256 生成不透明引用（`ws_<32-hex>`、`slot_<32-hex>`、`tenant-<16-hex>`）。
- 绝不暴露后端容器 ID、`pod_uid`、`runtime_uid`、宿主机路径、原始内部 IP/子网、原始节点名、未脱敏 daemon 诊断、凭据或租户内容。

### 5. 旁路故障隔离（零生命周期干扰）

- 全部请求仅读取有界、可重建的只读内存投影，绝不直接调用容器驱动。
- 高频刷新控制台绝不调用 `TouchSlotActivity`，不 `pin` 槽位，不触发 `ensure`/`attach`/`hydrate`，不延迟空闲槽位回收。
- 控制台过载仅触发自身并发限流（`429`），绝不反压主控制面。

### 6. 生产模式 Fail-Closed 保护

- 在 `application.mode = "production"` 下，任何 Local Solo `[fleet]` 配置（含 `mode = ""` / `"solo"` 或遗留 `SANDBOX_FLEET_*` 环境变量）在启动期 fail-closed 拒绝。
- 生产环境必须通过独立进程 `sandbox fleet serve` 运行，配置 `fleet.mode = "enterprise"`、强制 TLS、Enterprise 认证（`oidc_jwt` / `mtls` / `bearer_file`）及独立 Enterprise 只读数据源（见 [Enterprise 生产模式](#enterprise-生产模式sandbox-fleet-serveadr-0064)）。

---

## Solo 开发模式启用步骤

### 1. 生成独立的 mode-`0600` 管理员凭据文件

确保 Local API 凭据文件（`local-auth.json`）与 Fleet 管理员凭据文件（`fleet-admins.json`）物理独立：

```bash
FLEET_TOKEN="$(openssl rand -hex 24)"
FLEET_HASH="$(printf '%s' "$FLEET_TOKEN" | shasum -a 256 | awk '{print $1}')"

cat > ./fleet-admins.json <<EOF
{
  "version": 1,
  "admins": [
    {
      "subject": "solo-ops",
      "role": "fleet_admin",
      "token_sha256": "${FLEET_HASH}",
      "scopes": ["fleet:read"]
    }
  ]
}
EOF
chmod 600 ./fleet-admins.json
```

### 2. 在 Solo 配置中显式开启 `[fleet]`

```toml
[application]
mode = "development"

[server.api_auth]
mode = "bearer_file"
credentials_file = "/absolute/path/to/local-auth.json"

[composable]
enabled = true

[fleet]
enabled = true
host = "127.0.0.1"
port = 8088
# 可选回环 Origin 白名单（默认 ["http://127.0.0.1:8088"]）
# allowed_origins = ["http://127.0.0.1:8088"]
session_ttl_seconds = 1800
idle_ttl_seconds = 900
max_sessions = 64
sync_interval_seconds = 5
min_sync_interval_ms = 1000
stale_after_seconds = 15
max_workspaces = 512
max_quarantined = 256
max_event_queue = 256
max_concurrent_requests = 32

[fleet.auth]
mode = "bearer_file"
credentials_file = "/absolute/path/to/fleet-admins.json"
```

### 3. 登录观测

浏览器访问 `http://127.0.0.1:8088/login` 输入专用 `fleet_admin` 令牌登录，或直接运行开箱即用示例 [`examples/fleet-console/`](../examples/fleet-console/README.zh-CN.md)。

---

## 基础只读 API 速查（Phase 1）

以下基础元数据路由仅允许 **`GET` / `HEAD`**，并强制校验 Fleet 会话 Cookie（`sandbox_fleet_session`）。库存投影响应（`/api/v1/overview`、`/api/v1/workspaces`、`/api/v1/workspaces/{resource_ref}`）均附带 `projection` 元数据（`as_of`、`revision`、`freshness`、`completeness`、`truncated`、`coverage`）。

| 方法与路径 | 查询参数 | 说明 |
| :--- | :--- | :--- |
| `POST /auth/session` | *（无）* | 校验 `Authorization: Bearer <fleet-admin-token>` 与精确 `Origin`，下发 `HttpOnly` 会话 Cookie 与 `csrf_token`。 |
| `GET /auth/session` | *（无）* | 返回当前管理员主体信息、过期时间与 `csrf_token`。 |
| `DELETE /auth/session` | *（无）* | 吊销当前会话（需精确 `Origin` 与 `X-CSRF-Token`）。 |
| `GET /api/v1/overview` | *（无）* | 汇总工作区、独立实例、槽位来源、运行时/存储、`/mnt/projected`、异步任务、活跃会话、安全拦截、快照、隔离槽位、Warm Pool 与投影覆盖率。 |
| `GET /api/v1/workspaces` | `cluster_alias`、`state`、`isolation_profile`、`runtime_kind`、`storage_backend`、`capability`、`quarantined`、`anomaly`、`limit`（`1..200`）、`cursor` | 多维筛选与游标分页的脱敏工作区列表（含所属集群、运行时、存储、投影挂载、活跃任务与安全拦截标签）。 |
| `GET /api/v1/workspaces/{resource_ref}` | *（无）* | 单工作区详情：存储/云同步/快照、`/mnt/projected`、闭合枚举出网与文件安全计数、最近异步任务（<= 8）、槽位来源、实时遥测与 `ControlLease`。 |
| `GET /api/v1/instances` | `cluster_alias`、`runtime_kind`、`state`、`isolation_profile`、`storage_backend`、`limit`（`1..200`）、`cursor` | 多维筛选与游标分页的独立 `/instances` 脱敏沙箱列表（`inst_<32-hex>`）。 |
| `GET /api/v1/instances/{instance_ref}` | *（无）* | 单独立实例详情，包含实时资源遥测、`/mnt/projected`、文件安全计数与最近脱敏异步执行任务（<= 8）。 |
| `GET /api/v1/runtimes` | *（无）* | 返回各数据源脱敏运行时健康/版本/特性列表，以及编译后的能力目录与 `SIGHUP` 热重载修订号。 |
| `GET /api/v1/capabilities` | *（无）* | 返回服务端启用状态、运行时可用性与当前管理员 Scope 的有效交集。 |
| `GET /api/v1/operations` | `limit`（`1..200`） | 按最新优先返回脱敏后的应急操作与 Break-Glass 审计账本。 |

---

## 可选模块化扩展能力（Phase 2 — 默认全部关闭，ADR 0060）

所有扩展能力均在 `[fleet.capabilities.*]` 下**逐项独立 opt-in**（默认全部 `false`），且**必须同时满足**服务端开关开启与 `fleet-admins.json` 显式授予对应 Scope（持有 `fleet:read` 绝不会隐式提权）。

| 配置开关 | 所需 Scope | 运行时依赖 | 能力摘要 |
| :--- | :--- | :--- | :--- |
| `[fleet.capabilities.ops]`（`enabled = true`） | `fleet:ops` | *（无）* | 带代际 Fencing 的应急吊销、解绑与销毁操作（零租户内容） |
| `[fleet.capabilities.frame_preview]`（`enabled = true`） | `fleet:frame`（启用工单门禁另需 `fleet:breakglass`） | `composable.frame_capture.enabled = true` | 单槽位按需 `png`/`webp` 关键帧抓拍（零后台缩略图墙） |
| `[fleet.capabilities.live]`（`enabled = true`，`allow_takeover = true`） | `fleet:live`（观看）；`control` 另需 `fleet:takeover`（工单门禁另需 `fleet:breakglass`） | `composable.live.enabled = true` | 同源会话绑定 WebSocket 实时观看与带 Fencing 人工接管 |
| `[fleet.capabilities.playback]`（`enabled = true`，`allow_control = true`） | `fleet:playback`（启停录制另需 `fleet:ops`；工单门禁另需 `fleet:breakglass`） | `composable.recording.enabled = true` | 审计授权的 Seekable WebM 录屏列表、启停与 HTTP `206` Range 回放 |

### 端点与治理细则

- **应急操作（`[fleet.capabilities.ops]`）**：
  - 端点：`POST /api/v1/workspaces/{ref}/actions/revoke-access`、`POST .../actions/destroy`（强制校验精确 `confirm_resource_ref`）、`POST .../slots/{slot_ref}/actions/revoke-access`、`POST .../slots/{slot_ref}/actions/detach`。
  - 每次操作强制校验 CSRF、精确 `Origin` 与必填 `reason`（`8..256` 字符），并写入 `GET /api/v1/operations`（可选落盘至 mode-`0600` `fleet.audit_log_file`）。
- **单槽位帧预览（`[fleet.capabilities.frame_preview]`）**：
  - 端点：`POST /api/v1/workspaces/{ref}/slots/{slot_ref}/frame-preview`（`png`/`webp`）。当 `require_breakglass_ticket = true` 时额外要求 `fleet:breakglass`。
- **实时观看与人工接管（`[fleet.capabilities.live]`）**：
  - 端点：`POST .../live-sessions`、不向浏览器暴露原始票据的同源 WebSocket 桥接 `GET /api/v1/live-sessions/{id}/ws`、RFB 模式切换 `POST /api/v1/live-sessions/{id}/mode` 以及 `DELETE /api/v1/live-sessions/{id}`。
  - 已桥接协议为 `product-terminal.v1` 与 `product-rfb.v1`，按槽位 `ObservationFeatures` 严格校验。
  - Fleet 登出、过期、凭据重载或停服时自动吊销所有关联活跃流与 `ControlLease`。
- **录屏与回放（`[fleet.capabilities.playback]`）**：
  - 端点：`GET .../recordings`（按精确槽位过滤的脱敏列表）、可选运维启停 `POST .../recordings/start` 与 `POST /api/v1/recordings/{rec_ref}/finalize`、显式审计授权 `POST /api/v1/recordings/{rec_ref}/playback-grants`，以及支持删除即中断的同源 HTTP `206 Partial Content` Range 拉流 `GET /api/v1/recordings/{rec_ref}/video`。

完整模块化能力威胁模型与动态 CSP 边界请参阅 [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md)。

### 真实 Docker 实时观看、人工接管与可拖动 WebM 录屏回放实拍

运行 `./examples/fleet-console/run-docker-fleet-live-demo.sh` 启动真实 `sandbox/full` Docker 容器，即可在 Fleet Console 中端到端体验全部 Phase 2 可选能力：

![Fleet Console — 实时 RFB 3.8 画面观看与带 Fencing 人工接管](assets/demos/fleet-live-takeover.png)

*同源会话绑定 WebSocket 实时推流真实 Docker `DISPLAY=:99` 桌面（`1280×720`），切换至接管控制模式（`Control Active`）后可直接在 `<canvas>` 内向容器发送键鼠操作。*

![Fleet Console — 单槽位按需关键帧预览](assets/demos/fleet-frame-preview.png)

*经审计的单槽位按需 `1280×720` PNG 屏幕快照抓取（`desktop_display`，零后台缩略图墙）。*

![Fleet Console — 显式授权 Seekable VP8 WebM 录屏回放](assets/demos/fleet-webm-playback.png)

*显式审计授权后的 HTTP `206 Partial Content` Range 可拖动 Seekable VP8 WebM 录屏回放。*

---

## Enterprise 生产模式（`sandbox fleet serve`，ADR 0064）

在 `application.mode = "production"` 下，Local Solo Fleet（`fleet.mode = ""` 或 `"solo"`）始终 fail-closed 拒绝启动。Enterprise 生产部署通过独立进程 `sandbox fleet serve` 配合 `fleet.mode = "enterprise"` 运行，**绝不**初始化 Local Composable、Local Live Authority 或 UDS Gateway。

### 部署形态支持矩阵

| 入口 / 模式 | 能力与数据源 | 启动期门禁 |
| :--- | :--- | :--- |
| `sandbox serve`（`fleet.mode = "solo"`） | 本地 Composable 只读 + 可选 Phase 2（仅限开发态） | `application.mode = "production"` 下 fail-closed 拒绝 |
| `sandbox fleet serve`（`fleet.mode = "enterprise"`） | 只读 Kubernetes 集群观测（`fleet.enterprise_source.kubernetes_enabled = true`）+ HTTPS + OIDC/mTLS + Prometheus `/metrics` | 开启 `[fleet.capabilities.*]` 但未注入 Enterprise 控制器时 fail-closed 拒绝 |
| 自定义装配根（`cmd.NewEnterpriseFleetAssembly`） | 注入 Enterprise `OpsController` / `FramePreviewer` / `LiveController` / `RecordingController`、共享 `SessionStore`（Valkey/Redis）与 ADR 0054 `BreakGlassVerifier` | 强制满足全部 Enterprise TLS、审计链与 Break-Glass 不变量 |

### Enterprise 安全、治理与可观测性控制

- **强制 HTTPS 与安全 Cookie（`[fleet.tls]`）**：强制 TLS 1.2+ AEAD 套件、精确 `https://` `allowed_origins`、`Strict-Transport-Security` 以及 `__Host-sandbox_fleet_session`（`Secure; HttpOnly; SameSite=Strict; Path=/`）。
- **Enterprise 管理员认证（`[fleet.auth]`）**：`sandbox fleet serve` 支持 `SIGHUP` 热重载（失败保留旧有效配置，成功立即清理失效会话及关联资源；TLS 证书/私钥轮换通过滚动重启完成）：
  - `oidc_jwt`：基于离线 mode-`0600` `oidc_jwks_file` 与固定 `oidc_issuer` / `oidc_audience` 执行 `RS256` / `ES256` / `EdDSA` JWS 验签；浏览器会话过期时间封顶于 `min(session_ttl_seconds, jwt.exp)`。
  - `mtls`：强制开启 `fleet.tls.client_ca_file`（`RequireAndVerifyClientCert`），通过 mode-`0600` 策略文件将 SPIFFE URI SAN / Subject CN（及可选叶证书 SHA-256 指纹）映射为 `fleet_admin` 与闭合 Scope，支持 `/login` 证书直登。
  - `bearer_file`：独立 mode-`0600` SHA-256 摘要凭据文件。
- **独立只读数据源（`[fleet.enterprise_source]`）**：对接脱敏 Kubernetes 集群观测源（`kubernetes_enabled = true`，ADR 0063）或外部 Enterprise 只读投影源。
- **防篡改持久化操作台账（`fleet.audit_log_file`）**：Enterprise 模式下开启任意可选能力时必填。每条记录携带单调 `sequence` 与 SHA-256 哈希链（`prev_hash` -> `entry_hash`），逐条 `fsync` 落盘，并在启动期全链验真。
- **加密双人审批 Break-Glass（`[fleet.breakglass]`）**：Enterprise 模式下开启任意敏感能力（`frame_preview`、`live`、`playback`）时强制启用。支持内置 Ed25519 双签校验（`ed25519_dual_approval`，强制申请者 ≠ 审批者与 `fsync` 单次防重放账本），也支持通过 `cmd.NewADR0054BreakGlassAdapter` 桥接 ADR 0054 的 `break-glass-controller`。
- **独立低基数 Prometheus 监听器（`[fleet.metrics]`）**：
  - 可选独立 `GET`/`HEAD /metrics` 端点，严格输出闭合枚举标签指标——零租户、工作区、实例、槽位、任务、IP 或 UID 标签。
  - 覆盖多运行时健康态、独立实例、槽位来源、存储/同步态势、投影挂载（`sandbox_fleet_projected_mounts`）、投影同步（`sandbox_projected_sync_total`）、活跃异步任务、活跃会话、安全拦截观测、快照总计及可选 `ExtraWriters`。
  - Local API `GET /metrics` 亦支持通过 `api.WithExtraMetrics(...)` 组合多个低基数 `telemetry.PrometheusWriter`。

完整生产级约束详见 [ADR 0064](adr/0064-enterprise-production-fleet-console.md)。

---

## 分布式多集群联邦与高可用控制台（`ADR 0065`）

面向跨多个 Kubernetes 集群或边缘节点的分布式生产环境，Enterprise Fleet Console 提供**多集群状态汇总**、**跨节点远程管理**与**多副本高可用共享会话**，同时保持 Sandbox Core（`-tags nofleet`）100% 零耦合。

### 1. 多集群统一状态汇总

- **多集群只读 Kubernetes 采集（`[[fleet.enterprise_source.kubernetes_clusters]]`）**：
  - 单个中心 Hub 可同时只读汇总最多 32 个集群（与单集群 `kubernetes_enabled = true` 互斥）。
  - 每个工作区与槽位生成按集群隔离的不透明 HMAC 引用（`ws_*`、`slot_*`），并附带人类可读的 `cluster_alias`，支持在界面及 `GET /api/v1/workspaces?cluster_alias=<alias>` 中筛选。
- **Hub-Spoke 联邦节点（`[[fleet.enterprise_source.peers]]`）**：
  - 通过双向 mTLS（TLS 1.2+ AEAD、固定 CA、Hub 客户端证书及可选 mode-`0600` Bearer 令牌）对接最多 32 个运行 `sandbox fleet peer`（或 `cmd.NewEnterpriseFleetPeerAssembly`）的区域 Spoke 节点。
  - Spoke 节点仅向授权 Hub 暴露脱敏库存与按需开启的远程控制接口；Peer 间递归级联一律 fail-closed 拒绝。

### 2. 跨节点远程管理与双层安全门禁

按 Peer 独立启用 `enable_ops`、`enable_frame_preview`、`enable_live`、`enable_playback` 后，中心 Hub 可将应急操作、单帧预览、实时 Terminal/RFB WebSocket 与 Seekable WebM HTTP `206` Range 回放透明路由至所属节点：

- **第一层 — 中心 Hub**：
  - 统一执行 HTTPS、OIDC/mTLS/Bearer 认证、RBAC Scope、CSRF、精确 `Origin` 与 Break-Glass 核验。
  - 在持久化 `AuditLedger` 中以共享 `op_id` 写入“派发前意图 + 派发后结果”。
  - 浏览器 Cookie、OIDC JWT、原始 Break-Glass 票据、Peer 内部地址与 Peer 连接令牌**绝不越界透传**。
- **第二层 — Spoke Peer**：
  - 校验 mTLS 与短期（`<= 60s`）Hub 签发的 **Ed25519 目标绑定委托令牌**，精确锁定 `peer_id`、`source_epoch`、`operation_id`、`workspace_handle`、`slot_handle`、`peer_session_id`、`recording_handle`/`recording_version` 与代际 Fencing。
  - 对变更与建连请求执行原子防重放去重（`>= 120s` 窗口），录屏终结具备存储级原子版本校验，WebM 分块拉流强制 `If-Match` 版本锁定，且 Peer 独立强制执行 `<= 60s` 人工接管硬租约上限。

### 3. 多副本高可用中心 Hub（`fleet.ha_replica_mode = true`）

在会话亲和负载均衡后部署多副本 Enterprise Hub 时：

- **Redis / Valkey 共享浏览器会话（`[fleet.session_store]`）**：配置 `mode = "redis"` 并强制 TLS（`redis_tls_required = true`）。基于 Redis 服务端 `TIME` 的原子 Lua 脚本强制全局 `max_sessions` 与滑动空闲过期；会话吊销通过 Pub/Sub 实时广播至全副本（断线重连自动复核，WebSocket 在底层套接字级强制 `<= 500ms` 断开）。
- **跨副本一致身份与脱敏映射**：配置共享 32 字节 `fleet.redaction_key_file`、显式 `fleet.replica_id`（写入每条持久化审计记录）以及共享单调递增 `fleet.policy_revision >= 1`，确保引用与凭据代际一致且不复活已吊销凭据。
- **分布式 Break-Glass 门禁**：当 `ha_replica_mode = true` 且启用敏感能力（`frame_preview`、`live`、`playback`）时，启动期拒绝单机文件防重放账本，强制注入 `fleet.DistributedBreakGlassVerifier`（如 ADR 0054 的 `break-glass-controller` 适配器）。

对着目标 TLS Redis / Valkey 集群验证多副本 Lua 脚本、服务端 `TIME` 过期与 Pub/Sub 跨副本吊销（配置 `SANDBOX_TEST_REDIS_ADDR` 及可选 `SANDBOX_TEST_REDIS_CA`、`SANDBOX_TEST_REDIS_CERT`、`SANDBOX_TEST_REDIS_KEY`、`SANDBOX_TEST_REDIS_PASSWORD_FILE`）：

```bash
go test -v -race -tags redisintegration ./server/fleet/redissession
```

完整架构设计与配置示例请参阅 [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md) 与 [`examples/fleet-console/enterprise.example.toml`](../examples/fleet-console/enterprise.example.toml)。

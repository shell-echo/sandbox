# 架构设计

[English](architecture.md)

## 系统边界

`sandbox` 通过向内收敛的依赖方向严格分离三个接口面：

1. **Provider 执行面（`providerapi/`、`provider/`）**
   - 实现仓库自有、契约锁定的 Provider API（`contract/`）。
   - 负责单机/集群侧的容器生命周期、沙箱网络隔离、受控命令执行、终端/制品与执行证据。
   - **不持有**调用方的业务真相、期望状态、终端用户鉴权或全局操作账本。
   - 通信 DTO 绝不复用本地 `/instances` 或 Docker 引擎内部结构。
2. **Product 业务面（`productapi/`、`productweb/`、`product/`）**
   - 对齐 `product-contract/` 定义并实现多租户工作区控制面（契约覆盖 Workspace、Slot 槽位、会话、授权、文件、传输、开发环境与录制；`cmd/product_storage.go` 对尚未完成生产装配的 `development`、`recording` 或缺少 V3 Guest Hub/对象存储的 `files` 在启动期直接 fail-closed 拒绝）。
   - 状态持久化在 PostgreSQL（`product/adapter/postgres`），大对象存储在 S3 兼容对象存储（`product/adapter/blob/s3`）。
   - 通过清晰适配器边界组合 Provider 与 Gateway 角色。
3. **本地管理与可组合面（`server/`、`instance/`、`internal/composable/`、`driver/`）**
   - 通过 `sandbox serve` 提供单机 `/instances`（Docker 与内存 `fake` 驱动）以及声明式 `/composable/*` HTTP 接口（真实容器槽位由 Docker 驱动承载，Web IDE UDS 网关限定为原生 Linux 本地 Docker；非 Docker 驱动仅使用内存 Slot 分配器）。
   - 与锁定的 Provider / Product 线契约彻底解耦；在 `application.mode = "production"` 下，Local Composable 与 Web IDE UDS 网关严格 fail-closed（`cmd/composable.go` 还会检测并拒绝存在残留本地 Composable 状态或容器的启动）。

### 当前各控制面装配状态与运行边界

为避免将“接口契约定义”或“独立驱动包”误解为“全链路已完成生产装配”，下表汇总各 CLI 角色当前的真实接线状态：

| 控制面 / CLI 角色 | 当前装配的运行驱动 | 关键装配与 Fail-Closed 边界 |
| :--- | :--- | :--- |
| **`sandbox serve`（本地 / 独立服务）** | `driver/docker`（支持显式注册 OCI 运行时：`runsc`、`kata*`、`sysbox-runc`）或 `driver/fake` | 在 `application.mode = "production"` 下，满足 `@sha256:` 镜像与加密 Docker 传输约束的 `/instances` 可正常启动；`fake` 驱动、`/composable/*`、UDS Web Gateway、Local Live、Solo Fleet 及残留本地 Composable 状态/容器均启动即拒绝（`cmd/serve.go`、`cmd/composable.go`）。 |
| **`sandbox provider serve`** | `provider/lifecycle/driver/docker` | 契约锁定的 `contract/` 执行面（`coding`、`browser`、`desktop`）；强制 `production` 模式启动（`cmd/provider_serve.go`），要求 mTLS + 签名 JWS 准入。 |
| **`sandbox product serve`** | 组合 Provider、Gateway、PostgreSQL 与 S3 兼容对象存储 | `product-contract/` 属于接口规范而非全能力生产可用声明（`cmd/product_storage.go`）：`development` 与 `recording` 默认 fail-closed 拒绝部分启动，`files` 需 V3 Guest Hub + 对象存储。公共 HTTP/TLS 监听具备进程内连接上限（默认 `256`，与 `/api/`、Web BFF 及 `/livez` / `/readyz` 共享），`PrivateGuestServer` 独立运行在物理隔离的有界 mTLS 监听上。 |
| **`sandbox fleet serve` / `fleet peer`** | `driver/kubernetes`（`RuntimePod` + 在线 `RuntimeClass` handler 白名单校验）及 Solo 本地观测源 | 可选 Enterprise 多集群运维与应急 Break-Glass 控制面（`ADR 0064` / `ADR 0065`）。注：`driver/kubernetes/` 当前装配于 Enterprise Fleet / Peer 角色，尚未端到端接入通用 `sandbox serve` / Provider / Product 执行调度。 |

![Sandbox 系统架构总览](assets/architecture.zh-CN.svg)

### Workspace 动态组合与 Warm Pool 热插拔时序

![Workspace 动态组合与 Warm Pool 热插拔时序](assets/workspace-lifecycle.zh-CN.svg)

---

## 统一可组合能力层（Unified Composable Capability Layer）

所有运行能力围绕同一 Workspace，以轻量化 `coding` 为底座并平级按需组合：

- **`coding` 底座（`profiles/coding-shell/`、`provider/exec/`、`provider/terminal/`、`provider/artifact/`）**：极轻容器化代码执行环境，支持有界命令执行、交互式 PTY 终端与带恶意软件扫描（ClamAV）的制品传输。
- **`browser`（`profiles/browser/`、`provider/browser/`、`gateway/cdpfence/`）**：基于 `chromedp/headless-shell` 与定制 Chromium seccomp，前置出口网关、CDP 动作围栏、Valkey 共享容量与吊销、PostgreSQL 最小权限操作历史见证。
- **`desktop`（`profiles/desktop/`、`provider/desktop/`、`internal/desktopbroker/`）**：基于 `Xvfb` + `Openbox` + `FFmpeg` 的隔离桌面与 WebRTC 实时流式交互及加密录制。
- **`vscode`、`jupyter` 与自定义能力（`profiles/vscode/`、`profiles/jupyter/`、`internal/composable/`）**：默认关闭（不用时 `0` 资源常驻），需要时按需拉起；通过原生 Linux UDS 独立域名 Web Gateway 提供隔离访问，并支持实时断开 WebSocket / HTTP 流（详见 [可组合能力层指南](composable-capabilities.zh-CN.md)）。
- **可选 `full` 复合镜像（`profiles/full/`）**：集成 Python 3、Node.js、Chromium 与 Xvfb/Openbox（刻意不含沉重的 VS Code Server 与 Jupyter），保留非 root 与定制 seccomp，适合单机极简部署。

> **接口面边界**：`coding`、`browser`、`desktop` 同时覆盖契约锁定的 Provider/Product 生产角色（`contract/`、`product-contract/`）与本地单机场景；声明式 `/composable/*` 槽位编排与 UDS Web Gateway 仅属于本地 `sandbox serve` 控制面。

---

## 包目录结构与 Core / Addons 分层边界

`sandbox` 在不搬移既有 Go 包路径与受锁契约目录的前提下，通过自动化 CI 架构依赖守卫测试（`internal/archguard/import_guard_test.go`，详见 [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)）严格强制四层单向依赖：

![Sandbox Fleet Console 与 Core/Addons 分层架构](assets/fleet-architecture.zh-CN.svg)

| 架构分层 | 包路径 | 职责与单向依赖守卫 |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `blocks/`、`capabilities/`、`driver/`（`docker/`、`kubernetes/`、`fake/`）、`podruntime/`、`guestagent/`、`storage/`、`instance/`、`internal/composable/`、`internal/quota/`、`internal/hibernation/`、`internal/erasure/`、`internal/egresscore/`、`internal/egressgateway/`、`internal/egressrelay/`、`internal/netpolicy/`、`internal/warmpool/`、`internal/recordingwebm/`、`server`、`server/api/` | 独立沙箱运行时内核、Docker/Kubernetes `RuntimePod` 多后端执行、工作区存储、四级配额/冷热休眠/可验证物理合规擦除、能力槽位编排与本地 `/instances` + `/composable/*` 接口。**绝不**反向 import `productweb/`、`internal/fleet/` 或 `server/fleet/`。 |
| **公共基础原语** | `config/`、`logger/`、`option/`、`profiles/`、`internal/secretfile/`、`internal/telemetry/` | 跨层配置、日志、持久化 WAL 计量与低基数遥测、镜像配置定义。**绝不** import 外围可选模块。 |
| **2. Enterprise Control Plane** | `provider/`、`providerapi/`、`product/`、`productapi/`、`gateway/`、`roleprocess/`、`internal/workloadpki/`、`internal/workloadtlsagent/`、`internal/secretref/`、`internal/breakglass/`、`internal/artifactverify/`、`internal/backup/`、`internal/rollout/` | 契约锁定的 Provider/Product 控制面、流式网关、进程装配与 Phase 6 安全/运维原语。与 `instance/`、`driver/`、`internal/composable/` 及 Fleet 严格隔离。 |
| **3. Optional Addons** | `productweb/`、`internal/fleet/`、`internal/fleet/solosource/`、`internal/fleet/solocontrol/`、`internal/fleet/k8ssource/`、`server/fleet/` | 严格可选、默认关闭的浏览器 BFF 与 [Fleet Console](fleet-console.zh-CN.md)（支持 Solo 回环 HTTP 与 Enterprise HTTPS `sandbox fleet serve`、按需 Ops/帧预览/实时接管/录屏回放、双人审批 Break-Glass、哈希链持久化审计账本与低基数 Prometheus `/metrics`）。Fleet 前端静态资源仅封装在 `server/fleet/` 内，支持 `go build -tags nofleet .` 编译期彻底裁剪。 |
| **4. Verification / Contracts / Gates** | `contract/`、`product-contract/`、`compatibility/`、`internal/archguard/`、`internal/contractlock/`、`internal/conformance/`、`productphase3gate/`–`productphase6gate/`、`qualification/`、`benchmarks/`、`e2e/` | 锁定 OpenAPI/JSON Schema、一致性套件、CI 架构依赖守卫、发布门禁与性能基准。 |
| **CLI 入口与条件装配** | `cmd/`（`cmd/fleet_enabled.go`、`cmd/fleet_disabled.go`、`cmd/fleet_enterprise.go`、`cmd/fleet_serve.go`、`cmd/k8s_driver.go`、`cmd/k8s_source.go`） | CLI 参数解析、启动即拒绝（fail-closed）预检、Kubernetes 驱动/观测源装配与构建期条件编译裁剪。 |

---

## 核心架构不变量

- **启动即拒绝（Fail-Closed）**：未完整接线的生产能力、不安全默认值、缺失 TLS/凭据或制品校验失败一律拒绝启动，不静默降级。
- **零敏感信息泄漏**：稳定 API 绝不暴露底层容器 ID、宿主机路径、内部原始地址、守护进程诊断文本或密钥材料。
- **严格上下文传播**：所有外部 I/O（Docker、PostgreSQL、Valkey、S3、HTTP、Unix Socket）严格遵守 `context.Context` 超时与取消。
- **聚焦可选能力接口**：驱动与服务通过细粒度可选接口（如 `instance.ExecDriver`）按需扩展，不强迫不支持的后端实现空桩。
- **生产装配状态**：明确启用但生产依赖图尚未完成装配的能力（例如 `product serve` 中的 `development`、`recording` 或未配齐 V3 Guest Hub 与对象存储的 `files`）会在**启动期直接 fail-closed 拒绝启动**（`cmd/product_storage.go`）；已启动角色在运行期遇到未启用或退化的下游依赖时，会显式返回 `unavailable` / `503` 而绝不 fail-open。

---

## 参考项目与产品定位

`sandbox` 面向需要将 Agent 能力交付给终端用户的团队，核心优势在于将 **人工随时可接管、会话期内权限可实时吊销、故障不产生隐性重复副作用或残留资源** 统一贯穿到 Terminal、Browser、Desktop、Files 与 Development 五类能力中。

| 参考项目 | 所在层级与长处 | 对本项目的架构启示 |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC 浏览器/Linux 桌面低延迟流式传输、多人协作与成员认证 | 仅有流式画面与远程输入不足以构成差异化；控制面治理需跨多能力统一交接、围栏与实时吊销 |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | 单容器集成浏览器、Shell、文件、IDE 与 SDK，上手极快 | 工具清单丰富不等同于生产安全姿态；通过 Workspace 共享卷 + 动态热插拔槽位兼顾文件零拷贝与强隔离 |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | 基于 OpenVMM 的硬件隔离 microVM 执行层与生命周期服务 | 硬件虚拟化与上层控制面治理属于不同层级；容器加固绝不能宣称等价于 microVM 级恶意负载隔离 |

此外，浏览器 seccomp 策略（`profiles/browser/image/chromium-seccomp.json`）按 Apache-2.0 协议派生自 **[Microsoft Playwright](https://github.com/microsoft/playwright)**（详见 `profiles/browser/image/NOTICE.chromium-seccomp`）。详细设计演进记录请查阅 [`docs/adr/`](adr/)。

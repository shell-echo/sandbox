# 架构设计

[English](architecture.md)

本文档说明 `sandbox` 如何隔离三个 API 控制面、每个 CLI 角色当前实际装配了哪些运行驱动、可组合能力层如何围绕工作区运作，以及单向包依赖守卫如何保护 Sandbox Core 的独立性。

## 系统边界

`sandbox` 通过向内收敛的依赖方向严格隔离三个接口面：

1. **Provider 执行面（`providerapi/`、`provider/`）**
   - 实现仓库自有、契约锁定的 Provider API（`contract/`）。
   - 负责容器生命周期、沙箱网络隔离、受控命令执行、终端/制品传输与执行证据。
   - **不持有**调用方的业务真相、期望状态、终端用户鉴权或全局操作账本。
   - 通信 DTO 绝不复用本地 `/instances` 或 Docker 引擎内部结构。
2. **Product 业务面（`productapi/`、`productweb/`、`product/`）**
   - 对齐 `product-contract/` 实现多租户工作区控制面（覆盖 Workspace、Slot、会话、授权、文件、传输、开发环境与录制）。
   - 状态持久化在 PostgreSQL（`product/adapter/postgres`），大对象存放在 S3 兼容对象存储（`product/adapter/blob/s3`）。
   - 通过清晰适配器边界组合 Provider 与 Gateway 角色。
3. **本地管理与可组合面（`server/`、`instance/`、`internal/composable/`、`driver/`）**
   - 通过 `sandbox serve` 提供单机 `/instances` 与声明式 `/composable/*` 接口。
   - 真实容器槽位由 Docker 或 macOS Apple Container 承载（非容器开发驱动使用内存 Slot 分配器）；UDS Web IDE 网关限定为原生 Linux 本地 Docker。
   - 与锁定的 Provider / Product 契约彻底解耦。

### 当前各控制面装配状态与运行边界

为避免将“接口契约定义”或“独立驱动包”误解为“全链路已完成生产装配”，下表汇总各 CLI 角色当前的真实接线状态：

| CLI 角色 | 当前装配的运行驱动 | 适用范围 |
| :--- | :--- | :--- |
| **`sandbox serve`** | `driver/docker`（支持显式 OCI 运行时：`runsc`、`kata*`、`sysbox-runc`）、`driver/applecontainer`（macOS 开发）、`driver/fake` | 本地 `/instances` 与 `/composable/*` |
| **`sandbox composable serve`** | `driver/kubernetes`（强制 `verify_runtime_classes=true`）+ PostgreSQL | 生产态多副本 HA 可组合控制面（[ADR 0066](adr/0066-composable-hot-mount-evolution.md)） |
| **`sandbox provider serve`** | `provider/lifecycle/driver/docker` | 契约锁定的 `contract/` 执行面（`coding`、`browser`、`desktop`） |
| **`sandbox product serve`** | 组合 Provider、Gateway、PostgreSQL 与 S3 兼容对象存储 | 多租户 `product-contract/` 控制面与 Web BFF |
| **`sandbox fleet serve` / `fleet peer`** | `driver/kubernetes`（`RuntimePod` + 在线 `RuntimeClass` 校验）及 Solo 本地源 | 可选 Enterprise 观测与 Break-Glass 运维（[ADR 0064](adr/0064-enterprise-production-fleet-console.md)、[ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)） |

> **生产态 Fail-Closed 边界**
>
> - **`sandbox serve` 开启 `application.mode = "production"`**：允许满足 `@sha256:` 镜像与加密 Docker 传输约束的 `/instances` 启动；但会 fail-closed 拒绝 `fake`、`apple_container`（ADR 0047）、`/composable/*`、UDS Web Gateway、Local Live、Solo Fleet 及残留本地 Composable 状态或容器。
> - **`sandbox provider serve`**：仅允许生产模式启动，并强制要求 mTLS 与签名 JWS 准入。
> - **`sandbox product serve`**：`product-contract/` 是接口规范而非全能力可用承诺。未装配的 `development` 与 `recording` 在启动期直接 fail-closed 拒绝，`files` 需配齐 V3 Guest Hub 与对象存储。公共 HTTP/TLS 监听共享进程内连接上限（默认 `256`，覆盖 `/api/`、Web BFF 及 `/livez` / `/readyz`），`PrivateGuestServer` 独立运行在物理隔离的有界 mTLS 监听上。
> - **Kubernetes 驱动装配范围**：`driver/kubernetes/` 当前接入 `sandbox composable serve` 与 Enterprise Fleet / Peer 角色，尚未接入通用 `sandbox serve`、Provider 或 Product 调度。

![Sandbox 系统架构总览](assets/architecture.zh-CN.svg)

### Workspace 动态组合与 Warm Pool 热插拔时序

![Workspace 动态组合与 Warm Pool 热插拔时序](assets/workspace-lifecycle.zh-CN.svg)

---

## 统一可组合能力层（Unified Composable Capability Layer）

所有运行能力围绕同一 Workspace，以轻量化代码底座起步，并按需平级组合其他能力槽位：

- **`coding` 代码底座（`profiles/coding/`、`coding-shell/`、`coding-dev/`、`coding-data/`）**
  - 按需选用 `13 MiB` `alpine:3.24`（`coding`）、锁定 `65532:65532`（`coding-shell`）、Alpine CLI（`coding-dev`）或 Debian Bookworm `glibc` 数据/文档栈（`coding-data`）。
  - 提供有界命令执行、交互式 PTY 终端、带恶意软件扫描（ClamAV）的制品传输，以及只读根之上的可配置 `projected_mount_path`（默认 `/mnt/projected`）。
- **`browser`（`profiles/browser/`、`provider/browser/`、`gateway/cdpfence/`）**
  - 基于 `chromedp/headless-shell` 与定制 Chromium seccomp，前置出口网关与 CDP 动作围栏，结合 Valkey 容量/吊销存储及最小权限 PostgreSQL 操作历史见证。
- **`desktop`（`profiles/desktop/`、`provider/desktop/`、`internal/desktopbroker/`）**
  - 基于 `Xvfb` + `Openbox` + `FFmpeg` 的隔离桌面，支持代理式 WebRTC/RFB 实时交互与可选加密录屏。
- **`vscode`、`jupyter` 与自定义能力（`profiles/vscode/`、`profiles/jupyter/`、`internal/composable/`）**
  - 默认关闭（不用时 `0` 资源常驻），在本地 `sandbox serve` 中按需拉起；通过原生 Linux 独立 Origin UDS Web Gateway 隔离访问，支持实时切断 HTTP/WebSocket 流。详见 [可组合能力层指南](composable-capabilities.zh-CN.md)。
- **可选 `full` 复合镜像（`profiles/full/`）**
  - 集成 Python 3、Node.js、Chromium 与 Xvfb/Openbox（刻意不含沉重的 VS Code Server 与 Jupyter），保持非 root 与定制 seccomp，适合单机极简部署。

> **接口面边界**：`coding`、`browser`、`desktop` 同时覆盖契约锁定的 Provider/Product 生产角色（`contract/`、`product-contract/`）与本地单机场景；声明式 `/composable/*` 槽位编排与 UDS Web Gateway 属于本地 `sandbox serve`（以及基于 Kubernetes HA 的 `sandbox composable serve`）。

---

## 包目录结构与 Core / Addons 分层边界

`sandbox` 在保持既有 Go 包路径稳定的前提下，通过自动化 CI 架构依赖守卫测试（`internal/archguard/import_guard_test.go`，[ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)）严格锁定四层单向依赖：

![Sandbox Fleet Console 与 Core/Addons 分层架构](assets/fleet-architecture.zh-CN.svg)

| 架构分层 | 核心职责 | 单向依赖守卫 |
| :--- | :--- | :--- |
| **1. Sandbox Core** | 运行时驱动、工作区存储、四级配额/休眠/物理擦除、槽位编排与本地 `/instances` + `/composable/*` 接口 | **绝不** import 可选附加模块 |
| **公共基础原语** | 跨层配置、日志、持久化 WAL 计量、低基数遥测与运行时 Profile | **绝不** import 可选附加模块 |
| **2. Enterprise Control Plane** | 契约锁定的 Provider/Product 控制面、流式网关、进程装配与 Phase 6 安全/运维原语 | 与 `instance/`、`driver/`、`internal/composable/` 及 Fleet 严格隔离 |
| **3. Optional Addons** | 默认关闭的浏览器 BFF 与 [Fleet Console](fleet-console.zh-CN.md)（Solo HTTP + Enterprise HTTPS、Break-Glass、审计账本、`/metrics`） | 严格可选；支持 `-tags nofleet` 编译裁剪 |
| **4. Verification & Gates** | 锁定 OpenAPI/JSON Schema、一致性套件、CI 架构依赖守卫、发布门禁与性能基准 | 仅校验与测试 |
| **CLI 入口** | CLI 参数解析、fail-closed 启动预检、Kubernetes 驱动/观测源装配与条件编译裁剪 | 顶层装配（`cmd/`） |

**各层对应 Go 包路径**：
- **1. Sandbox Core**：`blocks/`、`capabilities/`、`driver/`（`docker/`、`kubernetes/`、`applecontainer/`、`fake/`）、`podruntime/`、`guestagent/`、`storage/`、`instance/`、`internal/composable/`、`internal/quota/`、`internal/hibernation/`、`internal/erasure/`、`internal/egress*`、`internal/netpolicy/`、`internal/warmpool/`、`internal/recordingwebm/`、`server/`、`server/api/`。
- **公共基础原语**：`config/`、`logger/`、`option/`、`profiles/`、`internal/secretfile/`、`internal/telemetry/`。
- **2. Enterprise Control Plane**：`provider/`、`providerapi/`、`product/`、`productapi/`、`gateway/`、`roleprocess/`、`internal/workloadpki/`、`internal/workloadtlsagent/`、`internal/secretref/`、`internal/breakglass/`、`internal/artifactverify/`、`internal/backup/`、`internal/rollout/`。
- **3. Optional Addons**：`productweb/`、`internal/fleet/`（`solosource/`、`solocontrol/`、`k8ssource/`）、`server/fleet/`。
- **4. Verification & Gates**：`contract/`、`product-contract/`、`compatibility/`、`internal/archguard/`、`internal/contractlock/`、`internal/conformance/`、`productphase3gate/`–`productphase6gate/`、`qualification/`、`benchmarks/`、`e2e/`。

- **零运维台编译裁剪**：所有 Fleet 前端静态资源仅封装在 `server/fleet/` 内，执行 `go build -tags nofleet .` 即可在编译期彻底剥离。
- **CI 自动守卫**：若 Sandbox Core 或公共基础原语误引入 `productweb/`、`internal/fleet/` 或 `server/fleet/`，CI 依赖守卫测试将直接失败。

---

## 核心架构不变量

- **启动即拒绝（Fail-Closed）**：未完整接线的生产能力、不安全默认值、缺失 TLS/凭据或制品校验失败一律拒绝启动，绝不静默降级。
- **零敏感信息泄漏**：稳定 API 绝不暴露底层容器 ID、宿主机路径、内部原始地址、守护进程诊断文本或密钥材料。
- **严格上下文传播**：所有外部 I/O（Docker、PostgreSQL、Valkey、S3、HTTP、gRPC、Unix Socket）严格遵守 `context.Context` 超时与取消。
- **聚焦可选能力接口**：驱动与服务通过细粒度可选接口（如 `instance.ExecDriver`）按需扩展，不强迫不支持的后端实现空桩。
- **显式生产装配状态**：
  - 生产依赖图尚未装配完成的能力（如 `product serve` 中的 `development`、`recording` 或缺少 V3 Guest Hub/对象存储的 `files`）在**启动期直接 fail-closed 拒绝**。
  - 服务运行期若遇未启用或退化的下游依赖，一律返回显式 `unavailable` / `503`，绝不 fail-open。

---

## 参考项目与产品定位

`sandbox` 面向需要将 AI Agent 能力交付给终端用户的团队，核心目标是将 **人工随时可接管、会话期内权限可实时吊销、故障不产生隐性重复副作用或残留资源** 统一贯穿到 Terminal、Browser、Desktop、Files 与 Development 五类能力中。

| 参考项目 | 所在层级与长处 | 对本项目的架构启示 |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC 浏览器/Linux 桌面低延迟流式传输、多人协作与成员认证 | 仅有流式画面与远程输入不足以构成差异化；控制面治理必须跨多能力统一交接、围栏与实时吊销。 |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | 单容器集成浏览器、Shell、文件、IDE 与 SDK，上手极快 | 工具清单丰富不等同于生产安全姿态；快速体验面必须与加固生产边界严格分离。 |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | 基于 OpenVMM 的硬件隔离 microVM 执行层与生命周期服务 | 硬件虚拟化与控制面治理属于不同层级；容器加固绝不能宣称等价于 microVM 级恶意负载隔离。 |
| **OS 级进程沙箱（Seatbelt / Bubblewrap / Landlock）** | 借助 macOS Seatbelt、Linux `bubblewrap`/Landlock+seccomp 或 Windows Restricted Token 实现 ~0 ms 宿主机进程权限收敛 | 仅收敛宿主机权限无法提供可复现镜像、cgroup 配额、原子快照回滚、多租户隔离，也无法隔离浏览器、桌面与 IDE。 |

> **为什么 IDE 与 MCP 需要容器/VM 级隔离**：宿主机进程封装仍共享宿主机文件系统与 IDE 上下文（例如恶意 `node_modules` 可污染宿主机 IDE）。`sandbox` 将计算、浏览器/桌面与 Web IDE 全部收敛进容器/VM 边界，并可在独立能力槽位中安全运行第三方 MCP Server。

### 上游致谢

- **[Microsoft Playwright](https://github.com/microsoft/playwright)**：`profiles/browser/image/chromium-seccomp.json` 基于 Playwright 的 Chromium Docker seccomp 配置按 Apache-2.0 协议派生调整（见 `profiles/browser/image/NOTICE.chromium-seccomp`）。
- **运行时基础组件**：基于 **chromedp/headless-shell**、**Alpine Linux**、**Debian Bookworm**、**Xvfb/Openbox/FFmpeg**、**ClamAV**、**PostgreSQL**、**Valkey**、**HashiCorp Vault** 与 **CoreDNS** 构建。

详细设计演进决策请查阅 [`docs/adr/`](adr/)。

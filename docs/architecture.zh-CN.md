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
   - 实现统一的工作区控制面（Workspace、Slot 槽位、会话、授权、文件、传输、开发环境与加密录制）。
   - 状态持久化在 PostgreSQL（`product/adapter/postgres`），大对象存储在 S3 兼容对象存储（`product/adapter/blob/s3`）。
   - 通过清晰适配器边界组合 Provider 与 Gateway 角色。
3. **本地管理与可组合面（`server/`、`instance/`、`internal/composable/`、`driver/`）**
   - 通过 `sandbox serve` 提供单机 `/instances`（Docker 与内存 `fake` 驱动）以及声明式 `/composable/*` HTTP 接口（真实容器槽位由 Docker 驱动承载，Web IDE UDS 网关限定为原生 Linux 本地 Docker；非 Docker 驱动仅使用内存 Slot 分配器）。
   - 与锁定的 Provider / Product 线契约彻底解耦；在 `application.mode = "production"` 下，Local Composable 与 Web IDE UDS 网关严格 fail-closed。

![Sandbox 系统架构总览](assets/architecture.zh-CN.svg)

### Workspace 动态组合与 Warm Pool 热插拔时序

![Workspace 动态组合与 Warm Pool 热插拔时序](assets/workspace-lifecycle.zh-CN.svg)

---

## 统一可组合能力层（Unified Composable Capability Layer）

所有运行能力围绕同一 Workspace，以轻量化 `coding` 为底座并平级按需组合：

- **`coding` 底座（`profiles/coding-shell/`、`provider/exec/`、`provider/terminal/`、`provider/artifact/`）**：极轻容器化代码执行环境，支持有界命令执行、交互式 PTY 终端与带恶意软件扫描（ClamAV）的制品传输。
- **`browser`（`profiles/browser/`、`provider/browser/`、`gateway/cdpfence/`）**：基于 `chromedp/headless-shell` 与定制 Chromium seccomp，前置出口网关、CDP 动作围栏、Valkey 共享容量与吊销、PostgreSQL 最小权限操作历史见证。
- **`desktop`（`profiles/desktop/`、`provider/desktop/`、`internal/desktopbroker/`）**：基于 `Xvfb` + `Openbox` + `FFmpeg` 的隔离桌面与 WebRTC 实时流式交互及加密录制。
- **`vscode`、`jupyter` 与自定义声明式能力（`profiles/vscode/`、`profiles/jupyter/`、`internal/composable/`）**：默认禁用（`0/0` 零常驻）的按需插拔能力，与 `coding`/`browser`/`desktop` 及自定义 `[capabilities.<id>]`（`adapter = "exec"` 或 `adapter = "web-http"`）统一编译进入本地 `sandbox serve` Capability Registry，配合原生 Linux UDS 独立 Origin Web Gateway 与实时 WebSocket/HTTP 流吊销（详见 [可组合能力层指南](composable-capabilities.zh-CN.md)）。
- **可选 `full` 复合镜像（`profiles/full/`）**：集成 Python 3、Node.js、Chromium 与 Xvfb/Openbox（刻意不含沉重的 VS Code Server 与 Jupyter），保留非 root 与定制 seccomp，适合单机极简部署。

> **接口面边界**：`coding`、`browser`、`desktop` 同时覆盖契约锁定的 Provider/Product 生产角色（`contract/`、`product-contract/`）与本地单机场景；声明式 `/composable/*` 槽位编排与 UDS Web Gateway 仅属于本地 `sandbox serve` 控制面。

---

## 包目录结构

| 层级 | 包路径 | 职责 |
| :--- | :--- | :--- |
| 入口与装配 | `cmd/`、`roleprocess/`、`config/` | CLI 参数解析、配置加载、启动即拒绝（fail-closed）校验与进程装配 |
| 契约与一致性 | `contract/`、`product-contract/`、`compatibility/`、`internal/contractlock/`、`internal/conformance/` | 锁定的 OpenAPI/JSON Schema、语义规则、测试夹具与一致性测试运行器 |
| Provider 执行面 | `providerapi/`、`provider/` | 准入控制、能力发现、异步生命周期、受限网络与 Coding/Browser/Desktop 执行 |
| Product 业务面 | `productapi/`、`productweb/`、`product/` | Workspace 领域模型、HTTP API、Web BFF 与 PostgreSQL/S3/Guest/录制适配器 |
| 网关与 Guest | `gateway/`、`guestagent/` | 流式代理、CDP 动作围栏、共享容量/吊销与沙箱内文件/开发环境处理 |
| 运行时驱动 | `driver/docker/`、`driver/fake/` | 容器引擎驱动与细粒度可选能力接口 |
| 安全与基础设施 | `internal/workloadpki/`、`internal/workloadtlsagent/`、`internal/secretref/`、`internal/breakglass/`、`internal/artifactverify/` | 内部 mTLS/PKI、CRL/见证护栏、分域密钥/KMS、应急 Break-Glass 与启动制品校验 |
| 运维能力库 | `internal/backup/`、`internal/telemetry/`、`internal/rollout/` | 备份与 PITR 校验、低基数指标/SLO/W3C 链路追踪以及灰度/升级/容灾编排 |

---

## 核心架构不变量

- **启动即拒绝（Fail-Closed）**：未完整接线的生产能力、不安全默认值、缺失 TLS/凭据或制品校验失败一律拒绝启动，不静默降级。
- **零敏感信息泄漏**：稳定 API 绝不暴露底层容器 ID、宿主机路径、内部原始地址、守护进程诊断文本或密钥材料。
- **严格上下文传播**：所有外部 I/O（Docker、PostgreSQL、Valkey、S3、HTTP、Unix Socket）严格遵守 `context.Context` 超时与取消。
- **聚焦可选能力接口**：驱动与服务通过细粒度可选接口（如 `instance.ExecDriver`）按需扩展，不强迫不支持的后端实现空桩。
- **生产装配状态**：在 `product serve`、`provider serve` 与 `gateway serve` 中，任何在当前部署配置下未完成全链路依赖接线的能力都会显式 fail-closed，返回 `unavailable` / `503` 响应。

---

## 参考项目与产品定位

`sandbox` 面向需要将 Agent 能力交付给终端用户的团队，核心优势在于将 **人工随时可接管、会话期内权限可实时吊销、故障不产生隐性重复副作用或残留资源** 统一贯穿到 Terminal、Browser、Desktop、Files 与 Development 五类能力中。

| 参考项目 | 所在层级与长处 | 对本项目的架构启示 |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC 浏览器/Linux 桌面低延迟流式传输、多人协作与成员认证 | 仅有流式画面与远程输入不足以构成差异化；控制面治理需跨多能力统一交接、围栏与实时吊销 |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | 单容器集成浏览器、Shell、文件、IDE 与 SDK，上手极快 | 工具清单丰富不等同于生产安全姿态；通过 Workspace 共享卷 + 动态热插拔槽位兼顾文件零拷贝与强隔离 |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | 基于 OpenVMM 的硬件隔离 microVM 执行层与生命周期服务 | 硬件虚拟化与上层控制面治理属于不同层级；容器加固绝不能宣称等价于 microVM 级恶意负载隔离 |

此外，浏览器 seccomp 策略（`profiles/browser/image/chromium-seccomp.json`）按 Apache-2.0 协议派生自 **[Microsoft Playwright](https://github.com/microsoft/playwright)**（详见 `profiles/browser/image/NOTICE.chromium-seccomp`）。详细设计演进记录请查阅 [`docs/adr/`](adr/)。

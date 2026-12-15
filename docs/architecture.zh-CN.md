# 架构设计

[English](architecture.md)

## 系统边界

`sandbox-runtime` 通过向内收敛的依赖方向严格分离三个接口面：

1. **Provider 执行面（`providerapi/`、`provider/`）**
   - 实现仓库自有、契约锁定的 Provider API（`contract/`）。
   - 负责单机/集群侧的容器生命周期、沙箱网络隔离、受控命令执行、终端/制品与执行证据。
   - **不持有**调用方的业务真相、期望状态、终端用户鉴权或全局操作账本。
   - 通信 DTO 绝不复用本地 `/instances` 或 Docker 引擎内部结构。
2. **Product 业务面（`productapi/`、`productweb/`、`product/`）**
   - 实现统一的工作区控制面（Workspace、Slot 槽位、会话、授权、文件、传输、开发环境与加密录制）。
   - 状态持久化在 PostgreSQL（`product/adapter/postgres`），大对象存储在 S3 兼容对象存储（`product/adapter/blob/s3`）。
   - 通过清晰适配器边界组合 Provider 与 Gateway 角色。
3. **本地管理面（`server/`、`instance/`、`driver/`）**
   - 通过 `sandbox-runtime serve` 提供单机 `/instances`（含 `/instances/:id/exec` 与 `/metrics`）HTTP 接口，面向本地开发（Docker 或 macOS Apple Container）。
   - 与 Provider 线契约彻底解耦。

```mermaid
flowchart TB
    subgraph Clients["🌐 接入层 · Clients & Agent Ecosystem"]
        direction LR
        WebUI["🖥️ Web Browser UI\n(productweb)"]:::client
        ExtCaller["🔗 外部平台调用方\n(Provider Caller)"]:::client
        MCP["🤖 MCP Server\n(cmd/mcp-server)"]:::client
        SDK["📦 Python / TS SDK\n(sdk/)"]:::client
    end

    subgraph ControlPlane["🧭 三套解耦控制面 · Control Surfaces"]
        direction LR
        Product["🏛️ Product Surface\nproductapi / productweb / product\n工作区 · 权限 · 文件 · 传输 · 录制"]:::surface
        Provider["📜 Provider Surface\nproviderapi / provider / contract\n契约锁定执行与生命周期"]:::surface
        LocalAPI["🛠️ Local Management API\nserver/api / instance\n/instances · /exec · /metrics · traceparent"]:::surface
    end

    subgraph Orchestration["⚡ 动态编排与流式网关 · Orchestration & Gateway"]
        direction LR
        Composable["🧩 Workspace 槽位编排\ninternal/composable\n按需热插拔 · 懒加载"]:::core
        WarmPool["🔥 Warm Pool 预热池\ninternal/warmpool\n无租户断网预热 · 严格单次使用"]:::core
        Gateway["📡 Streaming Gateway\ngateway / cdpfence\nTerminal PTY · WebRTC BrowserLive & DesktopLive"]:::core
    end

    subgraph SecurityStorage["🔐 安全、存储与可观测基础设施 · Security & Persistence"]
        direction LR
        Sec["🛡️ 内部安全\ninternaltls / workloadpki / secretref\negress / breakglass"]:::infra
        PG[("🐘 PostgreSQL 16\n业务状态 + 最小权限见证")]:::infra
        Valkey[("⚡ Valkey / Redis 8\n共享容量 · 会话实时吊销")]:::infra
        ObjStore[("☁️ S3 / MinIO\nVault / KMS")]:::infra
        Obs["📊 可观测与运维\ntelemetry / backup / rollout"]:::infra
    end

    subgraph Runtime["📦 加固容器运行层 · Docker / Apple Container"]
        direction LR
        Coding["💻 Coding 槽位\nAlpine · Shell · Guest Agent"]:::runtime
        Browser["🌍 Browser 槽位\nChromium CDP · 定制 Seccomp · 出口代理"]:::runtime
        Desktop["🖼️ Desktop 槽位\nXvfb · Openbox · FFmpeg · Broker"]:::runtime
        Full["🧰 可选 Full 槽位\nprofiles/full"]:::runtime
        Vol[("💾 Workspace 共享数据卷\n/mnt/user-data")]:::volume
    end

    WebUI --> Product
    ExtCaller --> Provider
    MCP --> LocalAPI
    SDK --> LocalAPI
    SDK --> Product

    Product --> Provider
    Product --> Gateway
    Product --> PG
    Product --> ObjStore
    Provider --> Composable
    Provider --> WarmPool
    Provider --> PG
    LocalAPI --> WarmPool

    Gateway --> Valkey
    Gateway --> PG
    Gateway --> Coding
    Gateway --> Browser
    Gateway --> Desktop

    ControlPlane -. mTLS / CRL / 分域密钥 .-> Sec
    ControlPlane -. 指标 / W3C 追踪 .-> Obs

    Composable --> Coding
    Composable --> Browser
    Composable --> Desktop
    Composable --> Full
    WarmPool --> Coding
    WarmPool --> Browser
    WarmPool --> Desktop

    Coding --- Vol
    Browser --- Vol
    Desktop --- Vol
    Full --- Vol

    classDef client fill:#EEF2FF,stroke:#4F46E5,stroke-width:1.5px,color:#1E1B4B
    classDef surface fill:#E0F2FE,stroke:#0284C7,stroke-width:1.5px,color:#0C4A6E
    classDef core fill:#F3E8FF,stroke:#7C3AED,stroke-width:1.5px,color:#3B0764
    classDef infra fill:#FEF3C7,stroke:#D97706,stroke-width:1.5px,color:#78350F
    classDef runtime fill:#DCFCE7,stroke:#16A34A,stroke-width:1.5px,color:#14532D
    classDef volume fill:#CCFBF1,stroke:#0D9488,stroke-width:2px,color:#134E4A

    style Clients fill:#F8FAFF,stroke:#818CF8,stroke-width:1.5px,color:#312E81
    style ControlPlane fill:#F0F9FF,stroke:#38BDF8,stroke-width:1.5px,color:#075985
    style Orchestration fill:#FAF5FF,stroke:#A78BFA,stroke-width:1.5px,color:#5B21B6
    style SecurityStorage fill:#FFFBEB,stroke:#FBBF24,stroke-width:1.5px,color:#92400E
    style Runtime fill:#F0FDF4,stroke:#4ADE80,stroke-width:1.5px,color:#166534
```

### Workspace 动态组合与 Warm Pool 热插拔时序

```mermaid
sequenceDiagram
    participant Caller as Agent / 调用方
    participant WS as Workspace 编排器
    participant Pool as Warm Pool (断网预热态)
    participant Vol as 共享数据卷 (/mnt/user-data)

    Caller->>WS: CreateWorkspace (capabilities: [coding])
    WS->>Pool: Claim(coding, tenantBinding)
    Pool-->>WS: 领取预热 Coding 槽位 (~100-300ms)
    WS->>Vol: 挂载 /mnt/user-data 到 Coding 槽位

    Caller->>WS: 触发浏览器任务 (lazyAttach=true)
    WS->>Pool: Claim(browser, tenantBinding)
    Pool-->>WS: 领取预热 Browser 槽位
    WS->>Vol: 挂载同一个 /mnt/user-data 到 Browser 槽位
    Note over WS,Vol: Browser 下载的文件，Coding 槽位立即零拷贝可读

    Caller->>WS: DetachSlot(browser)
    WS->>Pool: Destroy(browserSlot)
    Note over Pool: 严格单次使用不回池；释放浏览器内存，Coding 不断线

    Caller->>WS: DestroyWorkspace
    WS->>Pool: Destroy(codingSlot)
```

---

## 运行形态（Execution Profiles）

- **Coding & Remote Shell（`profiles/coding-shell/`、`provider/coding/`、`provider/terminal/`、`provider/artifact/`）**：极轻容器化代码执行环境，支持有界命令执行、交互式 PTY 终端与带恶意软件扫描（ClamAV）的制品传输。
- **Browser Runtime（`profiles/browser/`、`provider/browser/`、`gateway/cdpfence/`）**：基于 `chromedp/headless-shell` 与定制 Chromium seccomp，前置出口网关、CDP 动作围栏、Valkey 共享容量与吊销、PostgreSQL 最小权限操作历史见证。
- **Desktop Runtime（`profiles/desktop/`、`provider/desktop/`、`internal/desktopbroker/`）**：基于 `Xvfb` + `Openbox` + `FFmpeg` 的隔离桌面与 WebRTC 实时流式交互及加密录制。
- **可选 Full 复合镜像（`profiles/full/`）**：集成 Python 3、Node.js、Chromium 与 Xvfb/Openbox（刻意不含沉重的 VS Code Server 与 Jupyter），保留非 root 与定制 seccomp，适合单机极简部署。

---

## 核心架构不变量

- **启动即拒绝（Fail-Closed）**：未完整接线的生产能力、不安全默认值、缺失 TLS/凭据或制品校验失败一律拒绝启动，不静默降级。
- **零敏感信息泄漏**：稳定 API 绝不暴露底层容器 ID、宿主机路径、内部原始地址、守护进程诊断文本或密钥材料。
- **严格上下文传播**：所有外部 I/O（Docker、PostgreSQL、Valkey、S3、HTTP、Unix Socket）严格遵守 `context.Context` 超时与取消。
- **聚焦可选能力接口**：驱动与服务通过细粒度可选接口（如 `instance.ExecDriver`）按需扩展，不强迫不支持的后端实现空桩。

---

## 参考项目与产品定位

`sandbox-runtime` 面向需要将 Agent 能力交付给终端用户的团队，核心优势在于将 **人工随时可接管、会话期内权限可实时吊销、故障不产生隐性重复副作用或残留资源** 统一贯穿到 Terminal、Browser、Desktop、Files 与 Development 五类能力中。

| 参考项目 | 所在层级与长处 | 对本项目的架构启示 |
| :--- | :--- | :--- |
| **[Neko](https://github.com/m1k1o/neko)** | WebRTC 浏览器/Linux 桌面低延迟流式传输、多人协作与成员认证 | 仅有流式画面与远程输入不足以构成差异化；控制面治理需跨多能力统一交接、围栏与实时吊销 |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | 单容器集成浏览器、Shell、文件、IDE 与 SDK，上手极快 | 工具清单丰富不等同于生产安全姿态；通过 Workspace 共享卷 + 动态热插拔槽位兼顾文件零拷贝与强隔离 |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** | 基于 OpenVMM 的硬件隔离 microVM 执行层与生命周期服务 | 硬件虚拟化与上层控制面治理属于不同层级；容器加固绝不能宣称等价于 microVM 级恶意负载隔离 |

此外，浏览器 seccomp 策略（`profiles/browser/image/chromium-seccomp.json`）按 Apache-2.0 协议派生自 **[Microsoft Playwright](https://github.com/microsoft/playwright)**（详见 `profiles/browser/image/NOTICE.chromium-seccomp`）。详细设计演进记录请查阅 [`docs/adr/`](adr/)。

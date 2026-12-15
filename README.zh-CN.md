# Sandbox Runtime

[English](README.md) · [文档目录](docs/README.zh-CN.md) · [架构设计](docs/architecture.zh-CN.md) · [部署指南](docs/deployment.zh-CN.md) · [开发指南](docs/development.zh-CN.md)

`sandbox-runtime` 是一个基于 Go 构建的容器沙箱运行时服务，在架构上严格分离三个边界：

- **Provider API**：仓库自有、契约锁定的执行面，面向持有业务真相、期望状态与终端用户鉴权的调用方。
- **Product 业务面**：集成了工作区、终端、文件、传输、浏览器、桌面与开发环境的控制面，组合 Provider 与 Gateway 角色。
- **本地 `/instances` 管理 API**：用于本地开发与单机运行的容器生命周期管理接口（支持 Docker 与 macOS Apple Container）。

---

## 系统架构总览

```mermaid
flowchart TB
    subgraph ClientsLayer["🌐 接入层 · Clients & Ecosystem"]
        direction LR
        C1["🖥️ Web UI\n(productweb)"]:::client
        C2["🔗 外部平台调用方\n(Provider Client)"]:::client
        C3["🤖 MCP Server\n(cmd/mcp-server)"]:::client
        C4["📦 Python / TS SDK\n(sdk/)"]:::client
    end

    subgraph SurfacesLayer["🧭 三套解耦控制面 · Control Surfaces"]
        direction LR
        Product["🏛️ Product API & Web BFF\n工作区 · 权限 · 文件 · 录制"]:::surface
        Provider["📜 契约锁定 Provider API\n受控执行 · 生命周期"]:::surface
        Local["🛠️ 本地管理 API\n/instances · /exec · /metrics"]:::surface
    end

    subgraph CoreLayer["⚡ 动态编排与流式网关 · Orchestration & Gateway"]
        direction LR
        Composable["🧩 Workspace 动态槽位编排\n按需热插拔 · 懒加载"]:::core
        WarmPool["🔥 Warm Pool 预热池\n断网无租户 · 严格单次使用"]:::core
        Gateway["📡 Streaming Gateway\nPTY · CDP 围栏 · WebRTC GUI"]:::core
    end

    subgraph InfraLayer["🔐 存储与安全基础设施 · Security & Persistence"]
        direction LR
        PG[("🐘 PostgreSQL 16\n业务状态 + 最小权限见证")]:::infra
        Valkey[("⚡ Valkey 8\n容量控制 + 实时吊销")]:::infra
        Obj[("☁️ S3 / Vault / KMS\n大对象 · 分域密钥")]:::infra
        Sec["🛡️ 内部 mTLS / CRL\nW3C 追踪 · 指标"]:::infra
    end

    subgraph RuntimeLayer["📦 加固容器运行层 · 非 Root / 只读根 / 定制 Seccomp"]
        direction LR
        Coding["💻 Coding 槽位\nAlpine · Shell · Guest"]:::runtime
        Browser["🌍 Browser 槽位\nChromium CDP · 出口代理"]:::runtime
        Desktop["🖼️ Desktop 槽位\nXvfb · Openbox · FFmpeg"]:::runtime
        Full["🧰 可选 Full 槽位\nprofiles/full"]:::runtime
        Vol[("💾 Workspace 共享数据卷\n/mnt/user-data")]:::volume
    end

    ClientsLayer --> SurfacesLayer
    Product --> Provider
    Product --> Gateway
    Provider --> Composable
    Composable --> WarmPool
    Local --> WarmPool

    SurfacesLayer --> InfraLayer
    Gateway --> PG
    Gateway --> Valkey

    WarmPool --> RuntimeLayer
    Gateway --> Coding
    Gateway --> Browser
    Gateway --> Desktop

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

    style ClientsLayer fill:#F8FAFF,stroke:#818CF8,stroke-width:1.5px,color:#312E81
    style SurfacesLayer fill:#F0F9FF,stroke:#38BDF8,stroke-width:1.5px,color:#075985
    style CoreLayer fill:#FAF5FF,stroke:#A78BFA,stroke-width:1.5px,color:#5B21B6
    style InfraLayer fill:#FFFBEB,stroke:#FBBF24,stroke-width:1.5px,color:#92400E
    style RuntimeLayer fill:#F0FDF4,stroke:#4ADE80,stroke-width:1.5px,color:#166534
```

更完整的组件分层与动态热插拔时序图请参阅 [架构设计](docs/architecture.zh-CN.md)。

---

## 核心能力

- **契约锁定的 Provider 接口**：在 `contract/` 与 `compatibility/sandbox-runtime/contract.lock.json` 下锁定 OpenAPI、JSON Schema、语义规则、测试夹具与一致性测试套件。
- **多形态运行环境**：
  - **Coding & Remote Shell**：容器生命周期、受控命令执行、交互式 PTY 终端与制品传输。
  - **Browser Runtime**：Chromium 浏览器沙箱、出口网关、CDP 围栏隔离、共享容量与吊销控制以及 PostgreSQL 操作历史见证。
  - **Desktop Runtime**：隔离桌面环境、受控会话交接与加密录制支持。
- **安全与隔离基线**：非 root 运行（`1000:1000`）、只读根文件系统、`--cap-drop ALL`、`no-new-privileges`、seccomp 策略、内部 mTLS/PKI 与 CRL 吊销护栏、分域密钥/KMS 注册表，以及不安全配置启动即拒绝（fail-closed）。
- **生产运维与交付支持**：PostgreSQL 16 与 Redis/Valkey 8 适配器、S3 兼容对象存储、备份与 PITR 演练、低基数可观测性与 SLO 模型、升级/回滚/金丝雀与容灾规划、多架构可复现镜像构建（`linux/amd64`、`linux/arm64/v8`）以及 Kubernetes Kustomize 配置。

> **支持范围与非声明边界**  
> 本项目适用于经过认证的可信多租户 Linux 生产部署（Docker / Kubernetes）以及有界单机 macOS Apple Container 开发场景。共享内核的容器隔离**不声明**针对恶意内核攻击负载的 VM/microVM 级硬隔离（`hostile_workload_isolation`）。详见 [运维与支持范围](docs/operations.zh-CN.md) 与 [安全模型](docs/security.zh-CN.md)。

---

## 快速开始

### 环境要求

- Go 1.26+（参见 `go.mod`）
- Docker（容器运行时与集成测试）或 Apple Container CLI（macOS 单机开发）

### 本地 10 秒快速体验

```bash
go build -o sandbox-runtime .
./sandbox-runtime init --profile dev --out ./local-dev
./sandbox-runtime doctor --config ./local-dev/config.toml
./sandbox-runtime serve --config ./local-dev/config.toml
```

或一条命令启动全栈 Docker Compose：

```bash
docker compose -f deploy/docker-compose.yml up -d
./examples/curl-quickstart.sh
```

完整入门指南（含原生 MCP Server `cmd/mcp-server` 与 Python/TypeScript SDK）请查看 [5 分钟快速上手](docs/quickstart.zh-CN.md)。

---

## 主要 CLI 角色

| 命令 | 说明 |
| :--- | :--- |
| `sandbox-runtime serve` | 本地单机 `/instances` 管理服务 |
| `sandbox-runtime product serve` | Product API 与 Web BFF 进程 |
| `sandbox-runtime product migrate` | 执行 Product PostgreSQL 数据库迁移 |
| `sandbox-runtime provider serve` | 契约锁定的 Provider 执行进程 |
| `sandbox-runtime gateway serve` | 流式网关（终端、浏览器、桌面） |
| `sandbox-runtime guest serve` | 沙箱内 Guest Agent（文件与开发环境） |

更多基础设施控制角色（证书控制器、工作负载凭据控制器、出口策略权威、应急 Break-Glass 控制器等）请参阅 [角色与进程说明](docs/roles-and-processes.zh-CN.md)。

---

## 常用校验命令

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
```

集成测试（Docker、PostgreSQL、Valkey 与 E2E）请查阅 [开发指南](docs/development.zh-CN.md)。

---

## 参考项目与上游致谢

`sandbox-runtime` 聚焦将 **人工随时可接管、会话期内权限可实时吊销、故障不产生隐性重复副作用或残留资源** 统一贯穿到 Terminal、Browser、Desktop、Files 与 Development 五类能力中。架构设计过程中参考并对标了以下不同层级的开源项目：

- **[Neko](https://github.com/m1k1o/neko)**：基于 WebRTC 的浏览器与 Linux 桌面流式传输、多用户协作及成员认证体系。
- **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)**：集成浏览器、Shell、文件与开发工具的统一沙箱环境与云部署实践。
- **[Microsoft NVX](https://github.com/microsoft/nvx)**：基于 OpenVMM 的硬件隔离 microVM 执行层与沙箱生命周期服务（明确了容器加固与硬件虚拟化恶意负载隔离之间的边界）。

详细分层对比请参见 [架构设计](docs/architecture.zh-CN.md#参考项目与产品定位)。

**上游派生与致谢**：

- **[Microsoft Playwright](https://github.com/microsoft/playwright)**：`profiles/browser/image/chromium-seccomp.json` 基于 Playwright 的 Chromium Docker seccomp 配置按 Apache-2.0 协议派生调整（详见 `profiles/browser/image/NOTICE.chromium-seccomp` 与 `LICENSE.chromium-seccomp`）。


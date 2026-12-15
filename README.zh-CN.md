# Sandbox Runtime

[English](README.md) · [文档目录](docs/README.zh-CN.md) · [示例与演示](examples/demo/README.zh-CN.md) · [性能基准](docs/benchmarks.zh-CN.md) · [架构设计](docs/architecture.zh-CN.md) · [部署指南](docs/deployment.zh-CN.md) · [开发指南](docs/development.zh-CN.md)

`sandbox-runtime` 是一个基于 Go 构建的容器沙箱运行时服务，在架构上严格分离三个边界：

- **Provider API**：仓库自有、契约锁定的执行面，面向持有业务真相、期望状态与终端用户鉴权的调用方。
- **Product 业务面**：集成了工作区、终端、文件、传输、浏览器、桌面与开发环境的控制面，组合 Provider 与 Gateway 角色。
- **本地 `/instances` 管理 API**：用于本地开发与单机运行的容器生命周期管理接口（支持 Docker 与 macOS Apple Container）。

---

## 系统架构总览

![Sandbox Runtime 系统架构总览](docs/assets/architecture.zh-CN.svg)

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

或一条命令启动 **30fps 交互式实时工作台** / 真实 Docker 四形态端到端 Demo（完整演示与截图见 [`examples/demo/README.zh-CN.md`](examples/demo/README.zh-CN.md)）：

```bash
./examples/demo/run-workbench.sh            # 交互式实时体验工作台（30fps 云桌面 + 图形 Chrome + 真 PTY + 人工接管/吊销，推荐）
./examples/demo/run-real-demo.sh all        # 或单跑: coding | browser | desktop | full
./examples/demo/run-demo.sh                 # 无需 Docker 的 5 秒快速演示
go run ./examples/demo/go_composable_demo.go
```

> **交互式工作台 4 场景实拍导览**：`1/4` 30fps 云桌面 + 完整图形 Chrome + 同屏停靠 10 面板官方 DevTools → `2/4` Tier 1 安全脱敏审计（`Authorization` / `X-API-Key` 自动脱敏）→ `3/4` 同屏人工接管审批门禁（Human Takeover）→ `4/4` 真实 Linux PTY 终端（`xterm.js`）与 `/mnt/user-data` 共享卷。

![Sandbox Runtime 交互式工作台 4 场景演示](docs/assets/demos/workbench-demo.gif)

<details>
<summary>展开查看 16:9 交互式工作台高清截图与 6 维实测 Benchmark 摘要</summary>

![Sandbox Runtime 交互式实时工作台界面（16:9）](docs/assets/demos/workbench-ui.png)

**基础设施实测基线**（一键复现 [`./benchmarks/run-benchmark.sh`](benchmarks/README.zh-CN.md) · [完整性能报告](docs/benchmarks.zh-CN.md)）：
- **冷启动 → 首次 `/exec`**：p50 **156 ms** · **Warm Pool 领取**：p50 **24 ms** · **Exec RTT**：p50 **17 ms**（**58 ops/s**）
- **并发与密度（`C=10`）**：10/10 独立命名空间，单沙箱平均 RSS **1.46 MiB**，销毁后 **0 残留容器**
- **跨槽位零拷贝共享卷（`32 MiB`）**：对端槽位读取 **258 MiB/s**，SHA-256 100% 一致
- **安全与治理门禁**：非 root `1000:1000`、只读根、路径穿越拦截、`--cap-drop ALL` + 定制 `chromium-seccomp.json`、Gateway 实时吊销套件 **100% PASS**

</details>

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

## 仓库目录结构

| 路径 | 用途 |
| :--- | :--- |
| `cmd/` | CLI 入口、各角色服务进程与校验工具 |
| `contract/`、`compatibility/` | 锁定的 Provider 契约规范、Schema、夹具与一致性测试套件 |
| `product-contract/` | 锁定的 Product 契约规范、Schema 与夹具 |
| `provider/`、`providerapi/` | Provider 领域逻辑、准入、生命周期、网络、浏览器与桌面实现 |
| `product/`、`productapi/`、`productweb/` | Product 控制面、HTTP API、Web BFF 与 PostgreSQL/S3 适配器 |
| `gateway/` | 流式网关、CDP 围栏、容量协调与实时吊销 |
| `guestagent/` | 沙箱内 Guest Agent 协议、文件操作与开发环境处理器 |
| `roleprocess/` | Product、Provider、Gateway 与 Guest 进程装配 |
| `driver/` | 容器运行时驱动（Docker、Apple Container） |
| `internal/` | 安全隔离、TLS/PKI、出口策略、备份、可观测性、预热池与动态槽位编排 |
| `deploy/kubernetes/` | Kubernetes `development/` 与 `production/` Kustomize 编排清单 |
| `profiles/` | 运行时镜像构建上下文（`coding-shell`、`browser`、`desktop`、`full`） |
| `examples/` | 30fps 交互式实时工作台、真实四形态 Docker 演示、MCP 配置与快速脚本（[示例与演示](examples/demo/README.zh-CN.md)） |
| `benchmarks/` | 一键可复现的 6 维基础设施标准 Benchmark 套件（[性能基准](docs/benchmarks.zh-CN.md)） |
| `sdk/` | 零依赖 Python（`sdk/python/`）与 TypeScript（`sdk/typescript/`）SDK |
| `docs/` | 架构、安全、部署、运维、开发指南与 ADR 决策记录 |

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


<p align="center">
  <img src="docs/assets/logo.png" alt="Sandbox — 可组合 AI Agent 基础设施" width="116" />
</p>

<h1 align="center">Sandbox</h1>

<p align="center">
  <strong>可组合 AI Agent 基础设施 — 面向代码、浏览器、30fps 云桌面与按需 VS Code / Jupyter 的零信任 Linux 容器沙箱。</strong><br/>
  契约锁定 Provider API · 统一按需能力槽位（<code>0/0</code> 零常驻） · 同屏人工接管与 403 会话期内实时吊销
</p>

<p align="center">
  <a href="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml"><img src="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Runtime-Docker%20%7C%20K8s%20%7C%20Apple%20Container-2496ED" alt="Runtime" />
  <img src="https://img.shields.io/badge/MCP-Native-7C3AED" alt="MCP Native" />
</p>

<p align="center">
  <a href="README.md">English</a> &nbsp;·&nbsp;
  <a href="docs/quickstart.zh-CN.md">快速上手</a> &nbsp;·&nbsp;
  <a href="examples/demo/README.zh-CN.md">示例与工作台</a> &nbsp;·&nbsp;
  <a href="docs/benchmarks.zh-CN.md">性能基准</a> &nbsp;·&nbsp;
  <a href="docs/architecture.zh-CN.md">架构设计</a> &nbsp;·&nbsp;
  <a href="docs/README.zh-CN.md">文档目录</a>
</p>

<br/>

<p align="center">
  <img src="docs/assets/demos/workbench-demo.zh-CN.gif" alt="Sandbox 交互式工作台与按需 VS Code 6 场景演示" width="100%" />
</p>

> **6 场景实拍导览**：`1/6` 30fps 云桌面 + 完整图形 Chrome + 同屏停靠 10 面板官方 DevTools → `2/6` Tier 1 安全脱敏审计（`Authorization` / `X-API-Key` 自动脱敏）→ `3/6` 同屏人工接管审批门禁（Human Takeover）→ `4/6` 真实 Linux PTY 终端（`xterm.js`）与 `/mnt/user-data` 共享卷 → `5/6` **统一能力槽位（Capability Slots）**（`coding` 底座 + `browser`/`desktop`/`vscode`/`jupyter` 热插拔、`ETag`/`If-Match` 与一次性 Grant）→ `6/6` **真实按需 VS Code Web IDE（`code-server`）** 零拷贝挂载 `/mnt/user-data/workspace`。

| 统一可组合能力槽位（`vscode` 实时 Grant · `jupyter` `0/0`） | 真实按需 VS Code Web IDE（`code-server`） |
| :---: | :---: |
| ![统一可组合能力槽位面板实拍](docs/assets/demos/capability-slots.zh-CN.png) | ![真实按需 VS Code Web IDE（code-server）](docs/assets/demos/vscode-live.png) |

| 真实按需 JupyterLab（`jupyter` UDS 隔离槽位 · UID 1000） | 零依赖 WebRTC 实时接管（`1920×1080` 原生 CDP + 中文直投） |
| :---: | :---: |
| ![真实按需 JupyterLab UDS 隔离运行实拍](docs/assets/demos/jupyter-live.png) | ![零依赖 WebRTC 实时接管（SandboxViewer）](docs/assets/demos/webrtc-live-viewer.png) |

`sandbox` 是一个基于 Go 构建的容器沙箱运行时服务，在架构上严格分离三个控制面边界：

- **Provider API（`contract/`）**：仓库自有、契约锁定的生产执行面，面向持有业务真相、期望状态与终端用户鉴权的调用方（`coding`、`browser`、`desktop`）。
- **Product 业务面（`product-contract/`）**：集成了多租户工作区、终端、文件、传输、浏览器、桌面与开发环境的控制面，组合 Provider 与 Gateway 角色。
- **本地管理与可组合面（`sandbox serve`）**：单机运行入口，提供 `/instances` 容器生命周期接口以及声明式 `/composable/*` 能力注册表、多槽位 `WorkspaceSession`（`docker_volume` / `posix`）与原生 Linux UDS 独立 Origin Web Gateway（在 `application.mode = "production"` 下严格 fail-closed）。

---

## 系统架构总览

![Sandbox 系统架构总览](docs/assets/architecture.zh-CN.svg)

更完整的组件分层与动态热插拔时序图请参阅 [架构设计](docs/architecture.zh-CN.md)。

---

## 核心能力

- **契约锁定的生产接口面**：Provider（`contract/`、`compatibility/sandbox/contract.lock.json`）与 Product（`product-contract/`）的 OpenAPI、JSON Schema、语义规则、测试夹具与一致性测试套件保持独立锁定，与本地 Composable 接口彻底解耦。
- **统一可组合能力层**（详见 [可组合能力层指南](docs/composable-capabilities.zh-CN.md)）：
  - **`coding` 轻量底座与 `coding-dev` CLI 底座**：极轻 Linux 代码与远程 Shell 底座（`13 MiB`，`169 ms` 冷启 / `39 ms` 预热，非 root 只读根；另提供可选 Alpine 3.23 `profiles/coding-dev/` 预装 `bash`/`git`/`python3`/`node`/`jq`/`ripgrep`），提供受控同步命令执行、**异步流式命令作业**（实时 SSE `/exec/jobs/:job_id/stream`、增量游标轮询与 `idle_timeout_seconds` 静默超时看门狗）、**轻量级亚 5ms 有状态 Python 代码解释器上下文**（同时支持 `/instances/:id/code/contexts` 与自动路由的 `/composable/workspaces/:id/code/contexts` — 保留内存变量与导入、支持 `_repr_html_`/`_repr_png_` 富输出、`SIGALRM` 超时隔离且零 Jupyter 驻留开销）、交互式 PTY 终端与制品传输。
  - **随用随取可插拔能力、空闲自动回收、工作区快照与旁路录屏**：从单一轻量 Workspace 起步，通过幂等 **`EnsureCapability`**（`/composable/workspaces/:id/capabilities/:capability/ensure`，自动复用直接或复合槽位）、**工作区自动路由 `exec`**（`/composable/workspaces/:id/exec`）以及 `auto_attach: true` Grant 按需热插拔 **`browser`**（Chromium + 出口网关 + CDP 围栏 + PostgreSQL 操作历史见证）、**`desktop`**（隔离桌面 + 受控会话交接 + 加密录制）、**`vscode`**（`code-server`，默认禁用 `0/0` 零常驻，原生 Linux UDS 隔离）、**`jupyter`**（`JupyterLab`，默认禁用 `0/0` 零常驻，原生 Linux UDS 隔离）与**自定义声明式能力**（`[capabilities.<id>]`，`adapter = "exec"` 或 `adapter = "web-http"`），支持**可配置空闲槽位自动回收**（`slot_idle_ttl_seconds`，感知在途任务与活跃 Gateway 连接防误杀）、**一等工作区快照**（`/composable/workspaces/:id/snapshots` — SHA-256 原子回滚与同租户跨工作区克隆）、**按需开启的槽位级旁路连续录屏**（独立于观看连接与 RFB、抗崩溃分段持久化、纯 Go 封装校验 Seekable VP8 WebM `SeekHead`/`Info.Duration`/`Cues`、单调 `/clock` 时钟采样与有界内存 HTTP `206` Range 读取），并保留可选的单容器 `full` 复合镜像。
  - **开放能力插件开发标准（`sandbox.capability/v1`）**（详见 [能力插件开发标准](docs/capability-plugin-standard.zh-CN.md)）：全部内置能力（`profiles/*/capability.yaml`）与任意第三方扩展插件（如 [`examples/plugins/flutter/`](examples/plugins/flutter/README.md)）共用同一套解析器、安全上限编译器与运行时驱动，配套 `sandbox capability init|validate|list` 开发者 CLI、`composable.plugins_dir` 外部插件目录，以及无竞态原子热重载（`SIGHUP` / `POST /composable/capabilities/reload`）。
  - **接口面边界说明**：`coding`、`browser`、`desktop` 同时贯穿契约锁定的 Provider/Product 生产角色与本地单机场景；声明式 `/composable/*` 槽位编排与 UDS Web Gateway（`vscode`/`jupyter`）仅属于本地 `sandbox serve` 控制面（生产模式 fail-closed）。
- **安全与隔离基线**：非 root 运行（`1000:1000`）、只读根文件系统、`--cap-drop ALL`、`no-new-privileges`、seccomp 策略、内部 mTLS/PKI 与 CRL 吊销护栏、分域密钥/KMS 注册表，以及不安全配置启动即拒绝（fail-closed）。
- **Agent 框架开箱即用（MCP、多语言 SDK、DeerFlow 与实时流/录屏）**：内置标准 stdio MCP Server（`cmd/mcp-server`，支持自动发现 `/composable/capabilities`）、零依赖 Go / Python / TypeScript SDK（`sdk/`，完整覆盖 `/instances`、带 `ETag`/`If-Match` 与 Grant 吊销的 `/composable/*`、槽位级 Seekable VP8 WebM 旁路录屏与 HTTP `206` Range 导出，以及 `SandboxViewer` WebRTC/RFB 实时播放器，详见 [实时视频流与录屏指南](docs/streaming-and-recording.zh-CN.md)），以及内置的 **[DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`**（`sandbox.deerflow:DeerFlowSandboxProvider`），可直接作为 DeerFlow 的零信任容器沙箱后端使用，无需改动 DeerFlow 源码（详见 [DeerFlow 沙箱接入指南](docs/deerflow-integration.zh-CN.md)）。
- **生产生命周期与企业级运维能力**：四级权威资源配额与持久化基础设施计量 WAL（[ADR 0061](docs/adr/0061-authoritative-quotas-and-durable-metering.md)）、单一代际冷热休眠与带 SHA-256 回执的可验证物理合规擦除（[ADR 0062](docs/adr/0062-single-generation-hibernation-and-verifiable-erasure.md)）、Kubernetes 多容器 `RuntimePod` 驱动、RuntimeClass handler 校验与 Pod-UID 绑定 Ed25519 `RuntimePodExecutor` 执行组件（[ADR 0063](docs/adr/0063-kubernetes-single-execution-model-closure.md)）、独立 Enterprise 生产态 HTTPS Fleet Console `sandbox fleet serve`（OIDC/mTLS、双人审批 Break-Glass、哈希链持久化审计账本与低基数 Prometheus `/metrics`，[ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md)），以及 PostgreSQL 16 / Valkey 8、S3 对象存储与 Kubernetes Kustomize 编排。

> **支持范围与非声明边界**  
> 本项目适用于经过认证的可信多租户 Linux 生产部署（Docker / Kubernetes）以及有界单机 macOS Apple Container 开发场景。共享内核的容器隔离**不声明**针对恶意内核攻击负载的 VM/microVM 级硬隔离（`hostile_workload_isolation`）。详见 [运维与支持范围](docs/operations.zh-CN.md) 与 [安全模型](docs/security.zh-CN.md)。

---

## 快速开始

### 环境要求

- Go 1.26+（参见 `go.mod`）
- Docker（容器运行时与集成测试）或 Apple Container CLI（macOS 单机开发）

### 本地 10 秒快速体验

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

或一条命令启动 **30fps 交互式实时工作台**、零依赖 SDK 示例与 MCP 客户端演示（完整目录见 [`examples/README.zh-CN.md`](examples/README.zh-CN.md)）：

```bash
./examples/demo/run-workbench.sh                                          # 交互式实时工作台（桌面 + Chrome + PTY + 能力槽位，推荐）
./examples/demo/run-real-demo.sh all                                      # 真实 Docker 四形态端到端演示：coding | browser | desktop | full
./examples/fleet-console/run-solo-fleet-demo.sh                           # 可选只读脱敏 Solo Fleet Console 运维台演示（零 Docker）
python3 examples/sdk-quickstart/python_quickstart.py --mock               # 零 Docker 跑通 Python SDK 极简上手
node examples/composable/ts_composable_walkthrough.mjs --mock             # 零 Docker 跑通 TypeScript /composable/* 全链路
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend              # 真实 Go cmd/mcp-server stdio 动态能力发现演示
```

#### 零依赖 SDK 极简预览（Python / TypeScript）

```python
from sandbox import SandboxClient

client = SandboxClient(endpoint="http://127.0.0.1:8080", api_token="<bearer-token>")
ws = client.create_workspace("ws-agent-1", ["coding"])
res = client.exec_in_workspace(ws.id, "python3 --version")          # 自动路由并复用槽位
client.ensure_capability(ws.id, "browser", if_match=ws.etag)        # 幂等接入插件，共享 /mnt/user-data
grant = client.issue_slot_grant(ws.id, "vscode", auto_attach=True)  # 懒挂载 + 独立回环 Origin 一次性授权
client.revoke_grant(grant.grant_id)                                 # 立即断开活跃 WebSocket / HTTP 流
client.destroy_workspace(ws.id, if_match=ws.etag)
```

#### 示例全景矩阵（Examples Gallery）

| 示例目录 | 展示能力 | 一键体验命令 |
| :--- | :--- | :--- |
| [`examples/demo/`](examples/demo/README.zh-CN.md) | 30fps 交互工作台（桌面 + Chrome + DevTools + PTY + 能力槽位）、四形态 Docker 演示、Go 槽位编排 | `./examples/demo/run-workbench.sh` |
| [`examples/sdk-quickstart/`](examples/sdk-quickstart/README.zh-CN.md) | Python & TypeScript 零依赖极简上手（命令执行、分块文件读写、路径穿越拦截） | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`examples/composable/`](examples/composable/README.zh-CN.md) | Python、TypeScript 与 `curl` `/composable/*` 全链路（`ETag`/`If-Match`、`409` 冲突、Grant 实时吊销） | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`examples/agent-integrations/`](examples/agent-integrations/README.zh-CN.md) | OpenAI Tool-Calling Agent、LangChain `BaseTool` 适配器与 Browser+Coding `site_to_markdown` | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`examples/streaming-viewer/`](examples/streaming-viewer/README.zh-CN.md) | 零依赖 `SandboxViewer` WebRTC 实时播放器（键鼠与中文接管控制、`403` 实时吊销、`.webm` 零转码回放） | `python3 examples/streaming-viewer/serve.py` |
| [`examples/mcp-client/`](examples/mcp-client/README.zh-CN.md) | 原生 stdio MCP 客户端，实测 `cmd/mcp-server` 动态发现 `/composable/capabilities` | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`examples/fleet-console/`](examples/fleet-console/README.zh-CN.md) | 可选 Solo Fleet Console（`fleet.enabled = true`，支持按需 Ops/实时 RFB 接管/回放）、Enterprise HTTPS `sandbox fleet serve` 配置与纯净 Core（`-tags nofleet`）示例 | `./examples/fleet-console/run-solo-fleet-demo.sh` |
| [`examples/deerflow/`](examples/deerflow/) | DeerFlow `SandboxProvider` 开箱即用配置模板（[接入指南](docs/deerflow-integration.zh-CN.md)） | 见 [`docs/deerflow-integration.zh-CN.md`](docs/deerflow-integration.zh-CN.md) |

#### 基础设施实测基线（独立 Linux 云主机同机实测）

一键可复现压测套件（[`./benchmarks/run-benchmark.sh`](benchmarks/README.zh-CN.md) · [`./benchmarks/run-peer-benchmark.sh`](benchmarks/run-peer-benchmark.sh) · [完整报告与同机对等横向对比](docs/benchmarks.zh-CN.md)）。  
*测试环境：阿里云 `ecs.c9i.xlarge`（`Intel Xeon 6982P-C`，4 vCPU / 8 GiB RAM，`80 GiB` NVMe，Ubuntu 24.04.5 LTS，Linux `6.8.0`，原生 Docker Engine `29.10.2`，镜像预缓存）。*

| 形态 / 能力分层 | 解压镜像体积 | 冷启动 → 就绪（`p50`） | 稳态内存（`p50`） | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| **`sandbox` · `coding`（层级 A）** | **13 MiB** | **169 ms** 冷启 / **39 ms** 预热 | **0.63 MiB** 均值（`C=10`） | 非 root `1000:1000`、只读根、`0` 残留容器、共享卷零拷贝读 `177 MiB/s` |
| **`sandbox` · `browser`（层级 B）** | **795 MiB** | **244 ms** | **49.8 MiB**（`t+10s`） | 无头 Chromium CDP、`--cap-drop ALL` + 定制 `chromium-seccomp.json` |
| **`sandbox` · `full`（层级 C）** | **2.50 GiB** | **614 ms** | **250.9 MiB**（`t+10s`） | TigerVNC + XFCE4 + noVNC + 图形 Chrome（CDP）+ PTY WS *（不含 VS Code / Jupyter）* |
| **安全与治理门禁** | — | — | — | 非 root、只读根、路径穿越拦截、定制 seccomp 与 `403` 实时吊销套件 **100% PASS** |

完整同机层级 C 对等横向对比（含 `agent-infra/sandbox`（内置 VS Code + Jupyter）与 `m1k1o/neko`（WebRTC Chromium）实测数据）请参阅 [性能基准与同机对等实测报告](docs/benchmarks.zh-CN.md)。

或一条命令启动全栈 Docker Compose：

```bash
docker compose -f deploy/docker-compose.yml up -d
./examples/curl-quickstart.sh
```

完整入门指南（含原生 MCP Server `cmd/mcp-server` 与 Python/TypeScript SDK）请查看 [5 分钟快速上手](docs/quickstart.zh-CN.md)；统一可组合能力层（`coding` 底座 + `browser`/`desktop`/`vscode`/`jupyter`/自定义能力按需编排、Python/TS SDK 与 `curl` 示例）请查看 [可组合能力层指南](docs/composable-capabilities.zh-CN.md)（配置模板与演练脚本见 [`examples/composable/`](examples/composable/)）；作为 DeerFlow 沙箱后端接入请查看 [DeerFlow 沙箱接入指南](docs/deerflow-integration.zh-CN.md)（配置模板位于 [`examples/deerflow/`](examples/deerflow/)）。

---

## 主要 CLI 角色

| 命令 | 说明 |
| :--- | :--- |
| `sandbox serve` | 本地单机 `/instances` 与声明式 `/composable/*` 管理服务 |
| `sandbox product serve` | Product API 与 Web BFF 进程 |
| `sandbox product migrate` | 执行 Product PostgreSQL 数据库迁移 |
| `sandbox provider serve` | 契约锁定的 Provider 执行进程 |
| `sandbox gateway serve` | 流式网关（终端、浏览器、桌面） |
| `sandbox guest serve` | 沙箱内 Guest Agent（文件与开发环境） |
| `sandbox fleet serve` | 独立 Enterprise 生产态 HTTPS Fleet Console 与低基数 `/metrics` 进程（[ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md)） |

更多基础设施控制角色（证书控制器、工作负载凭据控制器、出口策略权威、应急 Break-Glass 控制器等）请参阅 [角色与进程说明](docs/roles-and-processes.zh-CN.md)。

---

## 分层架构导航（Core / Enterprise / Optional Addons / Gates）

`sandbox` 保持 **Sandbox Core** 独立纯粹、可零控制台单独使用，并通过 CI 架构依赖守卫测试（`internal/archguard`）与 [ADR 0059](docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md) 锁定单向依赖边界：

| 分层 | 路径 | 使用方式 |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `driver/`、`podruntime/`、`guestagent/`、`storage/`、`capabilities/`、`blocks/`、`instance/`、`internal/composable/`、`internal/egresscore/`、`internal/warmpool/`、`server/api/` | 默认 `fleet.enabled = false` 直接运行 `sandbox serve`（零 Fleet 监听/路由/协程），或使用 `go build -tags nofleet .` 在编译期彻底剥离 Fleet Console 代码与 Fleet 静态资源。 |
| **共享基础原语** | `config/`、`logger/`、`option/`、`profiles/`、`internal/secretfile/`、`internal/telemetry/` | 供 Core 与 Enterprise 角色共用的配置、日志、低基数指标与运行时 Profile 定义（绝不反向依赖可选附加模块）。 |
| **2. Enterprise Control Plane** | `provider/`、`providerapi/`、`product/`、`productapi/`、`gateway/`、`roleprocess/`、`internal/workloadpki/`、`internal/secretref/`、`internal/breakglass/` | 运行契约锁定的多租户生产角色（`sandbox provider serve`、`sandbox product serve`、`sandbox gateway serve`、`sandbox guest serve`）。 |
| **3. Optional Addons** | `productweb/`（Enterprise Product BFF）、`internal/fleet/`、`server/fleet/`（[Fleet Console 指南](docs/fleet-console.zh-CN.md)） | 严格可选、默认关闭的外围模块，统一遵循 `shadcn/ui` Zinc Neutral 设计体系。支持 Solo 模式按需开启（含可选 Ops/帧预览/实时 RFB 接管/录屏回放）、Enterprise 生产态独立 `sandbox fleet serve`，或使用 `-tags nofleet` 编译期裁剪。 |
| **4. Verification & Gates** | `contract/`、`product-contract/`、`compatibility/`、`internal/archguard/`、`internal/contractlock/`、`internal/conformance/`、`productphase*gate/`、`benchmarks/`、`e2e/` | 锁定契约、一致性套件、CI 架构依赖守卫与可复现基准测试。 |

<details>
<summary><strong>实拍预览：可选只读脱敏 Solo Fleet Console（默认关闭，按需 <code>fleet.enabled = true</code> 开启）</strong></summary>

<p align="center">
  <img src="docs/assets/demos/fleet-console-live.png" alt="可选只读脱敏 Sandbox Fleet Console 实拍" width="96%" />
</p>

运行 `./examples/fleet-console/run-solo-fleet-demo.sh` 可在本地一键体验该零 CDN、独立会话鉴权的只读脱敏运维台；若仅需纯净 Core，保持默认关闭或使用 `go build -tags nofleet .` 编译期裁剪（详见 [Fleet Console 指南](docs/fleet-console.zh-CN.md)）。

</details>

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
| `driver/` | 容器与 Kubernetes 运行时驱动（`driver/docker/`、`driver/kubernetes/`、`driver/fake/`；Apple Container 通过应用镜像与烟测工作流支持） |
| `internal/` | 安全隔离、TLS/PKI、出口策略、备份、可观测性、预热池与动态槽位编排 |
| `deploy/kubernetes/` | Kubernetes `development/` 与 `production/` Kustomize 编排清单 |
| `profiles/` | 运行时镜像构建上下文（`coding-shell`、`browser`、`desktop`、`vscode`、`jupyter` 与可选 `full` 复合镜像） |
| `examples/` | 30fps 交互式实时工作台（含能力槽位面板）、真实四形态 Docker 演示、`composable/` 配置与演练脚本、MCP 配置与快速脚本（[示例与演示](examples/demo/README.zh-CN.md)） |
| `benchmarks/` | 一键可复现的 6 维基础设施标准 Benchmark 套件（[性能基准](docs/benchmarks.zh-CN.md)） |
| `sdk/` | 零依赖 Python（`sdk/python/`，含 `/instances`、`/composable/*` 与 `sandbox.deerflow`）与 TypeScript（`sdk/typescript/`，含 `/instances`、`/composable/*` 与 `SandboxViewer`）SDK |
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

`sandbox` 聚焦将 **人工随时可接管、会话期内权限可实时吊销、故障不产生隐性重复副作用或残留资源** 统一贯穿到 Terminal、Browser、Desktop、Files 与 Development 五类能力中。架构设计过程中参考并对标了以下不同层级的开源项目：

- **[Neko](https://github.com/m1k1o/neko)**：基于 WebRTC 的浏览器与 Linux 桌面流式传输、多用户协作及成员认证体系。
- **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)**：集成浏览器、Shell、文件与开发工具的统一沙箱环境与云部署实践。
- **[Microsoft NVX](https://github.com/microsoft/nvx)**：基于 OpenVMM 的硬件隔离 microVM 执行层与沙箱生命周期服务（明确了容器加固与硬件虚拟化恶意负载隔离之间的边界）。

详细分层对比请参见 [架构设计](docs/architecture.zh-CN.md#参考项目与产品定位)。

**上游派生与致谢**：

- **[Microsoft Playwright](https://github.com/microsoft/playwright)**：`profiles/browser/image/chromium-seccomp.json` 基于 Playwright 的 Chromium Docker seccomp 配置按 Apache-2.0 协议派生调整（详见 `profiles/browser/image/NOTICE.chromium-seccomp` 与 `LICENSE.chromium-seccomp`）。


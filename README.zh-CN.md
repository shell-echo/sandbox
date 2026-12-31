<p align="center">
  <img src="docs/assets/logo.png" alt="Sandbox — 面向 AI Agent 的零信任可组合 Linux 沙箱" width="116" />
</p>

<h1 align="center">Sandbox</h1>

<p align="center">
  <strong>面向 AI Agent 的零信任可组合 Linux 沙箱 — 按需运行代码、云浏览器、交互式云桌面、VS Code 与 Jupyter。</strong><br/>
  <code>13 MiB</code> 极轻代码底座 · 闲置槽位 <code>0</code> 资源常驻 · 同屏随时人工接管与会话期实时吊销 · 契约锁定的 Go / Python / TS / MCP 接口
</p>

<p align="center">
  <a href="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml"><img src="https://github.com/shell-echo/sandbox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+" />
  <img src="https://img.shields.io/badge/Runtime-Docker%20%7C%20K8s%20%7C%20Apple%20Container-2496ED" alt="Runtime" />
  <img src="https://img.shields.io/badge/MCP-Native-7C3AED" alt="MCP Native" />
  <img src="https://img.shields.io/badge/SDKs-Go%20%7C%20Python%20%7C%20TypeScript-18181B" alt="SDKs: Go, Python, TypeScript" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="README.md">English</a> &nbsp;·&nbsp;
  <a href="#为什么选择-sandbox">为什么选择 Sandbox</a> &nbsp;·&nbsp;
  <a href="#快速开始">快速开始</a> &nbsp;·&nbsp;
  <a href="#sdk-预览">SDK 预览</a> &nbsp;·&nbsp;
  <a href="examples/demo/README.zh-CN.md">示例与工作台</a> &nbsp;·&nbsp;
  <a href="docs/benchmarks.zh-CN.md">性能基准</a> &nbsp;·&nbsp;
  <a href="docs/architecture.zh-CN.md">架构设计</a> &nbsp;·&nbsp;
  <a href="docs/security.zh-CN.md">安全模型</a> &nbsp;·&nbsp;
  <a href="docs/README.zh-CN.md">文档目录</a> &nbsp;·&nbsp;
  <a href="https://shell-echo.github.io/zh/sandbox/">在线文档</a>
</p>

---

## 为什么选择 Sandbox？

多数 AI Agent 沙箱往往陷入两难：要么将 Shell、浏览器和 IDE 全部打进数 GB 的巨型单镜像导致大量闲置内存浪费，要么仅做宿主机进程级受限封装，缺乏浏览器/桌面隔离、统一出网治理与会话期实时吊销。`sandbox` 在基础设施边界同时解决这些问题：

- **`13 MiB` 极轻可组合底座，闲置槽位 `0` 常驻**：每个工作区从加固 `13 MiB` `alpine:3.24` 代码底座起步（冷启 `169 ms`，平均 Docker 内存 `0.63 MiB`），按需热插拔 `browser`、`desktop`、`vscode`、`jupyter` 或自定义 `sandbox.capability/v1` 插件，共享 `/mnt/user-data`；闲置槽位自动回收，未启用的 IDE 零资源占用。
- **同屏实时人工接管与会话期即时吊销**：通过零依赖 WebRTC/RFB 播放器（`SandboxViewer`）实时观摩并接管 Agent 浏览器或云桌面，为 VS Code/Jupyter 签发独立 Origin 一次性授权，吊销后立即切断活跃 HTTP/WS/CDP 流。
- **零信任纵深防御与无密钥容器出网**：默认非 root（`1000:1000` / `65532:65532`）、只读根文件系统、`--cap-drop ALL`、Seccomp 与 `O_NOFOLLOW` 目录约束；内置默认拒绝的 DNS/HTTP/TLS SNI 出网网关阻断私网与 IMDS，所有上游 API 密钥停留在容器外的中继层。
- **本地开发与生产契约严格解耦**：快速本地开发面（`sandbox serve`）与契约锁定的生产多角色（`sandbox provider serve`、`sandbox product serve`、`sandbox gateway serve`、`sandbox guest serve`）通过 fail-closed 启动门禁、mTLS/Ed25519 内部 RPC 和编译期 `-tags nofleet` 裁剪严格隔离。
- **Agent 生态开箱即用**：内置支持动态能力发现的原生 stdio MCP Server、零依赖 Python / TypeScript SDK、可拖拽 VP8 WebM 旁路录屏，以及免改源码接入的 [DeerFlow](https://github.com/bytedance/deer-flow) `SandboxProvider`。

### 横向定位对比

| 能力维度 | **Sandbox** | **全功能巨型单镜像沙箱** | **纯流式桌面容器** | **OS 级进程沙箱** |
| :--- | :--- | :--- | :--- | :--- |
| **闲置开销与模块化** | `13 MiB` 代码底座 + 按需槽位（`browser`、`desktop`、`vscode`、`jupyter`、插件）；闲置 `0` 占用 | 数 GB 单镜像同时拉起 Shell、浏览器与 IDE | 仅含浏览器/桌面容器，无按需代码/IDE 槽位 | ~`0 ms` 宿主机进程封装，无独立浏览器/桌面/IDE 隔离 |
| **人工接管与实时吊销** | 统一 WebRTC/RFB 接管、独立 Origin IDE 授权，吊销即切断活跃 WS/CDP 流 | 独立工具端点，吊销通常不围栏活跃 CDP/WS | 支持多用户画面协同，缺少工作区与 API 控制面 | 无 |
| **出网与密钥隔离** | 内置 DNS/HTTP/SNI 出网网关、阻断私网/IMDS 与容器外密钥注入中继 | 依赖外部云防火墙或容器内环境变量 | 仅依赖外部网络策略 | 共享宿主机网络或粗粒度防火墙 |
| **生产级契约与治理** | 锁定 Provider/Product 契约、mTLS/Ed25519、fail-closed 生产门禁与 K8s `RuntimeClass` | 单层部署形态 | 单容器 / 房间模型 | 仅限本地宿主机权限收敛 |

详细分层对比请参阅 [架构设计 — 参考项目与产品定位](docs/architecture.zh-CN.md#参考项目与产品定位)。

---

## 交互式实拍预览

<p align="center">
  <img src="docs/assets/demos/workbench-demo.zh-CN.gif" alt="Sandbox 交互式工作台与按需 VS Code 6 场景演示" width="100%" />
</p>

**6 场景实拍导览**：
1. 交互式云桌面（可配置目标帧率）+ 完整图形 Chrome + 同屏停靠 10 面板 DevTools
2. 敏感请求头自动脱敏审计（自动遮罩 `Authorization`、`X-API-Key` 等凭据）
3. 同屏人工审批与接管（Human Takeover）
4. 真实 Linux PTY 终端与 `/mnt/user-data` 共享工作区
5. 按需能力槽位（从轻量 `coding` 按需挂载/卸载 `browser`、`desktop`、`vscode`、`jupyter`）
6. 按需拉起的 VS Code Web IDE，通过共享数据卷直接编辑同一份 `/mnt/user-data/workspace` 文件

| 统一可组合能力槽位（`vscode` 实时 Grant · `jupyter` `0/0`） | 真实按需 VS Code Web IDE（`code-server`） |
| :---: | :---: |
| ![统一可组合能力槽位面板实拍](docs/assets/demos/capability-slots.zh-CN.png) | ![真实按需 VS Code Web IDE（code-server）](docs/assets/demos/vscode-live.png) |

| 真实按需 JupyterLab（UDS 隔离 · UID 1000） | 零依赖 WebRTC 实时接管（`1920×1080` 原生 CDP） |
| :---: | :---: |
| ![真实按需 JupyterLab UDS 隔离运行实拍](docs/assets/demos/jupyter-live.png) | ![零依赖 WebRTC 实时接管（SandboxViewer）](docs/assets/demos/webrtc-live-viewer.png) |

---

## 从这里开始：按场景选择接入面

请先按你的使用阶段选择对应控制面，**不要**把本地开发态的便捷能力等同于生产 API 承诺：

| 接入路径 | 入口与契约 | 适用场景 | 当前运行驱动与 Fail-Closed 边界 |
| :--- | :--- | :--- | :--- |
| **1. 本地单机与快速集成** | `sandbox serve`（`/instances`、`/composable/*`） | 本地开发、按需插拔能力槽位（`coding`、`browser`、`desktop`、`vscode`、`jupyter`）、Linux UDS Web IDE 网关与可选 Solo Fleet 运维台。 | 支持 Docker（或 `fake`）驱动。在 `application.mode = "production"` 下，满足 `@sha256:` 镜像与加密 Docker 传输约束的 `/instances` 可启动，但 `fake` 驱动、`/composable/*`、UDS Web 网关、Local Live、Solo Fleet 及残留本地 Composable 状态/容器均**启动即拒绝（fail-closed）**。 |
| **2. Provider 执行面** | `sandbox provider serve`（`contract/`） | 已有自身业务系统、用户鉴权与计费规则的平台方；`sandbox` 只负责隔离执行（`coding` / `browser` / `desktop`）与可验证证据。 | 锁定 OpenAPI 与一致性套件（`compatibility/`）。强制生产模式运行（`cmd/provider_serve.go`），由 Docker 生命周期驱动承载，要求 mTLS + 签名 JWS 准入。 |
| **3. Product 多租户控制面** | `sandbox product serve` + `gateway serve` + `guest serve`（`product-contract/`） | 组合 Provider、Gateway、PostgreSQL 与 S3 兼容对象存储的一体化多租户控制面（工作区、会话、授权、人工接管与吊销）。 | `product-contract/` 属于接口契约，不代表全能力均已完成生产装配：`sandbox product serve` 默认保持 fail-closed 未装配（`product.workspace = unavailable`）；生产 Schema v2 提供显式按需开启的 `[product_process.provider_execution]` 路径，对接 `sandbox provider serve`（v2 `coding_shell`）完成创建、对账与安全销毁闭环；未装配的 `development` 与 `recording` 在启动期 fail-closed 拒绝，`files` 需配套 V3 Guest Hub 与对象存储。 |

> **首次上手验收标准**：先运行 `./sandbox init --profile dev --out ./local-dev && ./sandbox doctor --config ./local-dev/config.toml`（或零 Docker 执行 `python3 examples/sdk-quickstart/python_quickstart.py --mock`）确认本地链路跑通，再考虑接入生产角色。

---

## 快速开始

### 环境要求

- **Go 1.26+**（参见 `go.mod`；CI 运行 `1.26.8`）
- **Docker**（容器运行时与集成测试）或 **Apple Container CLI**（macOS 单机开发）
- **Python 3.14+** / **Node.js 24 LTS+**（可选，用于零依赖 Python 与 TypeScript SDK）

### 本地 10 秒快速体验

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

或一条命令启动 **交互式实时工作台**、零 Docker SDK 示例与 MCP 客户端演示（完整目录见 [`examples/README.zh-CN.md`](examples/README.zh-CN.md)）：

```bash
./examples/demo/run-workbench.sh                                          # 交互式实时工作台（桌面 + Chrome + PTY + 能力槽位，推荐）
./examples/demo/run-real-demo.sh all                                      # 真实 Docker 四形态端到端演示：coding | browser | desktop | full
./examples/fleet-console/run-solo-fleet-demo.sh                           # 可选只读脱敏 Solo Fleet Console 运维台演示（零 Docker）
python3 examples/sdk-quickstart/python_quickstart.py --mock               # 零 Docker 跑通 Python SDK 极简上手
node examples/composable/ts_composable_walkthrough.mjs --mock             # 零 Docker 跑通 TypeScript /composable/* 全链路
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend              # 真实 Go cmd/mcp-server stdio 动态能力发现演示
```

或一条命令启动全栈 Docker Compose：

```bash
docker compose -f deploy/docker-compose.yml up -d
./examples/curl-quickstart.sh
```

### SDK 预览

零依赖 Python（`sdk/python/`）与 TypeScript（`sdk/typescript/`）SDK 共享一致的可组合工作区、乐观锁（`If-Match` / generation）与会话期即时吊销语义：

**Python（`sdk/python/`）**：

```python
from sandbox import SandboxClient

client = SandboxClient(endpoint="http://127.0.0.1:8080", api_token="<bearer-token>")
ws = client.create_workspace("ws-agent-1", ["coding"])
res = client.exec_in_workspace(ws.id, "python3 --version")          # 自动路由并复用槽位
client.ensure_capability(ws.id, "browser", if_match=ws.etag)        # 幂等接入插件，共享 /mnt/user-data
grant = client.issue_slot_grant(ws.id, "vscode", auto_attach=True)  # 懒挂载 + 独立回环 Origin 一次性授权
client.revoke_grant(grant.grant_id)                                 # 吊销授权并关闭活跃 WebSocket / HTTP 流
client.destroy_workspace(ws.id, if_match=ws.etag)
```

**TypeScript（`sdk/typescript/`）**：

```ts
import { SandboxClient } from "./sdk/typescript/dist/index.js";

const client = new SandboxClient({ endpoint: "http://127.0.0.1:8080", apiToken: "<bearer-token>" });
const ws = await client.createWorkspace({ id: "ws-agent-1", capabilities: ["coding"] });
await client.execInWorkspace(ws.id, { command: "python3 --version", ifMatch: ws.etag });
await client.ensureCapability(ws.id, "browser", { ifMatch: ws.etag });
const grant = await client.issueSlotGrant(ws.id, "vscode", { autoAttach: true });
await client.revokeGrant(grant.grant_id);
await client.destroyWorkspace(ws.id, { ifMatch: ws.etag });
```

### 示例全景矩阵（Examples Gallery）

| 示例目录 | 展示能力 | 一键体验命令 |
| :--- | :--- | :--- |
| [`demo`](examples/demo/README.zh-CN.md) | 交互式工作台（桌面 + Chrome + DevTools + PTY + 能力槽位）与真实 Docker 四形态演示 | `./examples/demo/run-workbench.sh` |
| [`pod-runtime`](examples/pod-runtime/README.zh-CN.md) | 零 Docker 演示多容器 Pod 运行时、自定义扩展热安装与跨节点增量同步 | `go run ./examples/pod-runtime` |
| [`sdk-quickstart`](examples/sdk-quickstart/README.zh-CN.md) | Python & TypeScript 零依赖上手（命令执行、文件读写与路径逃逸拦截） | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`composable`](examples/composable/README.zh-CN.md) | Python、TypeScript 与 `curl` 按需槽位编排、并发防冲突与授权会话期吊销 | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](examples/agent-integrations/README.zh-CN.md) | OpenAI Tool-Calling、LangChain 适配器与浏览器转 Markdown 流水线 | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](examples/streaming-viewer/README.zh-CN.md) | 零依赖 WebRTC 实时画面播放器（键鼠与中文接管、会话期吊销、`.webm` 回放） | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](examples/mcp-client/README.zh-CN.md) | 原生 stdio MCP 客户端，演示动态发现已启用的沙箱能力 | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](examples/fleet-console/README.zh-CN.md) | 可选 Solo / Enterprise Fleet 运维台（含实时画面接管、录屏回放与 `-tags nofleet` 裁剪） | `./examples/fleet-console/run-solo-fleet-demo.sh` |
| [`production-coding`](examples/production-coding/README.zh-CN.md) | 生产四角色 Coding 开箱即用引导（`prod-coding`、角色感知 `doctor` 与 `--live` 端到端验证） | `./examples/production-coding/run.sh --check` |
| [`deerflow`](examples/deerflow/) | DeerFlow 沙箱后端开箱配置模板（[接入指南](docs/deerflow-integration.zh-CN.md)） | 见 [接入指南](docs/deerflow-integration.zh-CN.md) |

延伸阅读：
- [5 分钟快速上手](docs/quickstart.zh-CN.md) — MCP Server、Python / TypeScript SDK 与完整入门步骤
- [可组合能力层指南](docs/composable-capabilities.zh-CN.md) — 按需槽位编排、热重载与 [`examples/composable/`](examples/composable/) 脚本
- [DeerFlow 沙箱接入指南](docs/deerflow-integration.zh-CN.md) — 开箱即用的 [`examples/deerflow/`](examples/deerflow/) 配置模板

---

## 系统架构总览

![Sandbox 系统架构总览](docs/assets/architecture.zh-CN.svg)

更完整的组件分层与动态热插拔时序图请参阅 [架构设计](docs/architecture.zh-CN.md)。

### 核心能力

| 能力领域 | 解决什么问题 | 详细文档 |
| :--- | :--- | :--- |
| **轻量代码底座** | 默认 `coding` 镜像仅 `13 MiB`（`alpine:3.24`），支持同步/流式命令、PTY 终端与服务端 Warm Pool（`composable` / DeerFlow）；搭配内置 `python3` 的 `coding-dev`（或自定义 Python 镜像）即可开启有状态 Python 解释器上下文。 | [快速上手](docs/quickstart.zh-CN.md) |
| **按需能力槽位** | 本地 `sandbox serve` 从一个轻量工作区起步，按需挂载浏览器、云桌面、VS Code、Jupyter 或自定义插件，共享 `/mnt/user-data`；闲置自动回收，不用时 `0` 资源常驻。 | [可组合能力层](docs/composable-capabilities.zh-CN.md) |
| **开放插件与热重载** | 内置能力与第三方扩展共用 `sandbox.capability/v1` 标准与安全上限校验，配套脚手架 CLI，支持 `SIGHUP` 原子热重载。 | [能力插件标准](docs/capability-plugin-standard.zh-CN.md) |
| **快照回滚与旁路录屏** | 支持本地 SHA-256 校验的工作区快照回滚与同租户克隆；可选连续旁路录屏，抗崩溃落盘并支持进度条拖拽与分段下载。 | [实时流与录屏](docs/streaming-and-recording.zh-CN.md) |
| **零信任纵深防御** | 非 root + 只读根 + 禁提权 + Seccomp + 默认阻断未知出网；密钥不进容器，内部双向验签/mTLS，会话与人工接管权限支持会话期内实时吊销。 | [安全模型](docs/security.zh-CN.md) |
| **Agent 开箱接入** | 内置标准 stdio MCP Server、零依赖 Go / Python / TypeScript SDK、WebRTC/RFB 播放器，以及免改源码接入的 [DeerFlow](https://github.com/bytedance/deer-flow) 适配器。 | [DeerFlow 接入](docs/deerflow-integration.zh-CN.md) |
| **生产治理、K8s 驱动与运维** | 四级配额与持久化计量、冷热休眠与可验证物理擦除、带 `RuntimeClass` 校验的 Kubernetes `RuntimePod` 驱动（已接入 Enterprise Fleet），以及可选 HTTPS 运维台 `sandbox fleet serve`。 | [Fleet 运维台](docs/fleet-console.zh-CN.md) · [Pod 运行时](docs/pod-runtime.zh-CN.md) |

> **支持范围与隔离层级边界**
>
> - **Docker（默认容器 + 显式 OCI 运行时）**：默认采用加固共享内核 Linux 容器（`1000:1000`、只读根、`--cap-drop ALL`、Seccomp）；同时支持配置已注册在 Docker Engine 中的显式 OCI 运行时（`runsc`、`kata`、`kata-clh`、`kata-qemu`、`kata-fc`、`sysbox-runc`），并在启动期校验。
> - **Kubernetes `RuntimePod` 与 `RuntimeClass`**：`driver/kubernetes/` 已实现多容器 Pod 规格与在线 `RuntimeClass` handler 白名单校验（`standard` / `hardened`（`gvisor`） / `microvm`（`kata-clh`）），目前装配在 Enterprise Fleet 链路（`sandbox fleet serve` / `sandbox fleet peer`）。`sandbox serve` 装配 Docker/`fake`，`sandbox provider serve` 在生产模式下装配 Docker 生命周期驱动，`sandbox product serve` 则作为控制面组合 Provider、Gateway、PostgreSQL 与 S3。
> - **敌对负载边界**：普通共享内核容器**不等价于**硬件虚拟化（VM / microVM）对恶意内核攻击的硬隔离；如需隔离高度敌对代码，请在经验证的节点上叠加 gVisor 或 Kata / Firecracker。详见 [运维与支持范围](docs/operations.zh-CN.md) 与 [安全模型](docs/security.zh-CN.md)。

---

## 基础设施参考基线（历史 Linux 云主机实测摘要）

一键可复现压测套件（[`./benchmarks/run-benchmark.sh`](benchmarks/README.zh-CN.md) · [`./benchmarks/run-deerflow-benchmark.sh`](benchmarks/README.zh-CN.md) · [`./benchmarks/run-peer-benchmark.sh`](benchmarks/run-peer-benchmark.sh) · [完整报告与评测边界](docs/benchmarks.zh-CN.md)）。

*历史单机参考摘要：阿里云 `ecs.c9i.xlarge`（`Intel Xeon 6982P-C`，4 vCPU / 8 GiB RAM，`80 GiB` NVMe，Ubuntu 24.04.5 LTS，Linux `6.8.0`，原生 Docker Engine `29.10.2`，镜像预缓存）。内存口径为 `docker stats` 单容器 `MemUsage`（不含 Docker daemon、宿主机页缓存与控制面开销）。*

| 形态 / 能力分层 | 解压镜像体积 | 冷启动 → 就绪（`p50`） | Docker `MemUsage` | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| **`sandbox` · `coding`（层级 A）** | **13 MiB** | **169 ms** 冷启（`n=8`）/ **39 ms** 预启动*（`n=5`） | **0.63 MiB** 均值（`C=10`） | 非 root `1000:1000`、只读根、`0` 残留 controller 容器、共享卷跨容器读 `177 MiB/s`（SHA-256 校验一致） |
| **`sandbox` · `browser`（层级 B）** | **795 MiB** | **244 ms**（`n=3`） | **49.8 MiB** `p50`（`t+10s`） | 无头 Chromium CDP、`--cap-drop ALL` + 定制 `chromium-seccomp.json` |
| **`sandbox` · `full`（层级 C）** | **2.50 GiB** | **614 ms**（`n=3`） | **250.9 MiB** `p50`（`t+10s`） | TigerVNC + XFCE4 + noVNC + 图形 Chrome（CDP）+ PTY WS *（不含 VS Code / Jupyter）* |
| **安全与治理门禁** | — | — | — | 历史快照通过非 root、只读写拒绝、SDK 路径拦截、`CapEff=0` 与 `./gateway` 吊销退出码 `0`；当前 v2 脚本已强化 `/proc/mounts` `ro`、`Seccomp: 2`、真实命中 `--- PASS:` 与非零退出 *（待新 Linux 报告）* |

*\*`39 ms` 为已启动 `/instances` 容器的首次 `/exec` 延迟（并非服务端 Warm Pool 领取）；真实服务端 Composable Warm Pool 压测请运行 `./benchmarks/run-deerflow-benchmark.sh`。*

完整评测边界与同机层级 C 对比（含 `agent-infra/sandbox`（内置 VS Code + Jupyter）与 `m1k1o/neko`（WebRTC Chromium）实测数据）请参阅 [性能基准与同机对比报告](docs/benchmarks.zh-CN.md)。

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
| `sandbox fleet serve` | 独立 Enterprise 生产态 HTTPS Fleet Console 与低基数 `/metrics` 进程（[ADR 0064](docs/adr/0064-enterprise-production-fleet-console.md)、[ADR 0065](docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)） |
| `sandbox fleet peer` | 区域 Spoke mTLS 联邦节点，向中心 Fleet Hub 提供脱敏库存汇总与 Ed25519 委托远程控制（[ADR 0065](docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)） |

更多基础设施控制角色（证书控制器、工作负载凭据控制器、出口策略权威、应急 Break-Glass 控制器等）请参阅 [角色与进程说明](docs/roles-and-processes.zh-CN.md)。

---

## 分层架构导航（Core / Enterprise / Optional Addons / Gates）

`sandbox` 保持 **Sandbox Core** 独立纯粹、可零控制台单独使用，并通过 CI 架构依赖守卫测试（`internal/archguard`）与 [ADR 0059](docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md) 锁定单向依赖边界：

| 分层 | 路径 | 使用方式 |
| :--- | :--- | :--- |
| **1. Sandbox Core** | `driver/`、`podruntime/`、`guestagent/`、`storage/`、`capabilities/`、`blocks/`、`instance/`、`internal/composable/`、`internal/egresscore/`、`internal/warmpool/`、`server/api/` | 默认 `fleet.enabled = false` 直接运行 `sandbox serve`（零 Fleet 监听/路由/协程），或使用 `go build -tags nofleet .` 在编译期彻底剥离 Fleet Console 代码与 Fleet 静态资源。 |
| **共享基础原语** | `config/`、`logger/`、`option/`、`profiles/`、`internal/secretfile/`、`internal/telemetry/` | 供 Core 与 Enterprise 角色共用的配置、日志、低基数指标与运行时 Profile 定义（绝不反向依赖可选附加模块）。 |
| **2. Enterprise Control Plane** | `provider/`、`providerapi/`、`product/`、`productapi/`、`gateway/`、`roleprocess/`、`internal/workloadpki/`、`internal/secretref/`、`internal/breakglass/` | 运行契约锁定的多租户生产角色（`sandbox provider serve`、`sandbox product serve`、`sandbox gateway serve`、`sandbox guest serve`）。 |
| **3. Optional Addons** | `productweb/`（Enterprise Product BFF）、`internal/fleet/`、`server/fleet/`（[Fleet Console 指南](docs/fleet-console.zh-CN.md)） | 严格可选、默认关闭的外围模块，统一遵循 `shadcn/ui` Zinc Neutral 设计体系。支持 Solo 模式按需开启（含可选 Ops/帧预览/实时 RFB 接管/录屏回放）、Enterprise 多集群联邦与高可用 Redis 共享会话（`sandbox fleet serve` / `sandbox fleet peer`），或使用 `-tags nofleet` 编译期裁剪。 |
| **4. Verification & Gates** | `contract/`、`product-contract/`、`compatibility/`、`internal/archguard/`、`internal/contractlock/`、`internal/conformance/`、`productphase*gate/`、`benchmarks/`、`e2e/` | 锁定契约、一致性套件、CI 架构依赖守卫与可复现基准测试。 |

### 实拍预览：可选 Fleet Console 运维台

<p align="center">
  <img src="docs/assets/demos/fleet-console-live.zh-CN.png" alt="可选只读脱敏 Sandbox Fleet Console 实拍" width="96%" />
</p>

默认关闭（按需开启 `fleet.enabled = true`）。运行 `./examples/fleet-console/run-solo-fleet-demo.sh` 可本地体验该零 CDN、`shadcn/ui` `sidebar-08` 脱敏运维台（支持中英文实时切换与跟随系统 / 浅色 / 深色三态主题）；若仅需纯净 Core，保持默认关闭或使用 `go build -tags nofleet .` 编译期裁剪（详见 [Fleet Console 指南](docs/fleet-console.zh-CN.md)）。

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
| `examples/` | 交互式实时工作台（含能力槽位面板）、真实四形态 Docker 演示、`composable/` 配置与演练脚本、MCP 配置与快速脚本（[示例与演示](examples/demo/README.zh-CN.md)） |
| `benchmarks/` | 一键可复现的 6 维基础设施标准 Benchmark 套件（[性能基准](docs/benchmarks.zh-CN.md)） |
| `sdk/` | 零依赖 Python（`sdk/python/`，含 `/instances`、`/composable/*` 与 `sandbox.deerflow`）与 TypeScript（`sdk/typescript/`，含 `/instances`、`/composable/*` 与 `SandboxViewer`）SDK |
| `docs/` | 架构、安全、部署、运维、开发指南与 ADR 决策记录 |

---

## 常用校验命令

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go build -tags nofleet -o /dev/null .
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
go run ./cmd/verify-posture -root .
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

---

## 安全、贡献与许可证

- **安全策略**：发现未修复安全漏洞请遵循 [SECURITY.md](SECURITY.md) 私密上报；完整零信任威胁模型与 L1–L4 验证矩阵见 [docs/security.zh-CN.md](docs/security.zh-CN.md)。
- **参与贡献**：提交 Pull Request 前请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [AGENTS.md](AGENTS.md)。
- **开源协议**：本项目基于 [MIT License](LICENSE) 开源。

# 文档目录

[English](README.md)

按当前目标快速定位文档——无论你是本地快速试用、开发自定义能力插件、接入 AI Agent 框架，还是部署生产级多租户集群。

## 从这里开始

- [5 分钟快速上手](quickstart.zh-CN.md) — 本地 `sandbox quickstart`、`init`/`doctor`、Docker Compose、MCP Server 与多语言 SDK。
- [单机与小团队零依赖指南](solo-quickstart.md)（English） — 零外部数据库，在单台 macOS/Linux 主机体验桌面、浏览器、RFB 直播与出网控制。
- [交互式实时工作台与 Demo 示例](../examples/demo/README.zh-CN.md) — 30fps 云桌面 + 图形 Chrome + 真 PTY 工作台与真实四形态 Docker 演示。
- [性能与治理基准报告](benchmarks.zh-CN.md) · [Benchmark 套件](../benchmarks/README.zh-CN.md) — 一键可复现的 6 维冷启动、并发密度、零拷贝与安全吊销基准。

## 核心概念

- [架构设计](architecture.zh-CN.md) — 三个接口面、当前驱动装配状态、可组合能力层与 Core/Enterprise/Addons 单向边界。
- [安全模型](security.zh-CN.md) — 容器隔离基线、内部 mTLS/PKI、出网策略、分域密钥与显式非声明边界。
- [角色与进程说明](roles-and-processes.zh-CN.md) — 主 CLI 角色、基础设施控制器与契约校验工具清单。

## 核心能力

- [可组合能力层指南](composable-capabilities.zh-CN.md)（[English](composable-capabilities.md)） — 围绕轻量 `coding` 底座按需挂载 `browser`/`desktop`/`vscode`/`jupyter` 与自定义插件。
- [能力开发与开放插件规范（`sandbox.capability/v1`）](capability-plugin-standard.zh-CN.md)（[English](capability-plugin-standard.md)） — Manifest Schema、安全上限、`SIGHUP` 热重载、HTTP 契约与 CI 验收标准。
- [通用多容器 Pod 运行时与扩展指南](pod-runtime.zh-CN.md)（[English](pod-runtime.md)） — 三容器 Pod 运行时（`supervisor`/`worker`/`browser`）、双向验签/mTLS、跨节点同步与扩展方式。
- [实时视频流与 Seekable 录屏接入指南](streaming-and-recording.zh-CN.md)（[English](streaming-and-recording.md)） — `SandboxViewer` WebRTC/RFB 播放器、Product `.webm` 导出与槽位级旁路录屏（HTTP `206` Range）。
- [Fleet Console（可选运维台）](fleet-console.zh-CN.md)（[English](fleet-console.md)） — 默认关闭的 Solo 与 Enterprise HTTPS 运维台（OIDC/mTLS、双人 Break-Glass、审计账本、`/metrics`），支持 `-tags nofleet` 裁剪。
- [运行时容器镜像档位](../profiles/README.zh-CN.md)（[English](../profiles/README.md)） — 全部内置镜像说明（`coding`、`coding-dev`、`coding-data`、`browser`、`desktop`、`vscode`、`jupyter`、`full`、`podruntime`）。
- [Full 复合运行时镜像](../profiles/full/README.zh-CN.md)（[English](../profiles/full/README.md)） — 可选单容器 Coding + Browser + Desktop X11 运行时镜像。

## 部署与运维

- [部署概览](deployment.zh-CN.md)（[English](deployment.md)） — 本地开发、Compact 精简生产、Strict 多角色与 Kubernetes 拓扑选型。
- [运维与支持范围](operations.zh-CN.md)（[English](operations.md)） — 验证范围、启停排空顺序、PostgreSQL PITR 演练、可观测性与灰度回滚。
- [本地工作区持久化存储](workspace-storage.zh-CN.md)（[English](workspace-storage.md)） — 可插拔 `docker_volume`、预挂载 `posix`（NFS/NAS/JuiceFS）与带 HEAD CAS 的 `s3` 快照后端。
- [Docker 指南](docker.zh-CN.md)（[English](docker.md)） — Docker Engine 运行时配置、安全基线与显式 OCI 运行时接入。
- [Kubernetes 指南](kubernetes.zh-CN.md)（[English](kubernetes.md)） · [Kubernetes 清单说明](../deploy/kubernetes/README.zh-CN.md) — Kustomize 编排（`development`/`production`/`enterprise`）与 `RuntimeClass` 校验。
- [企业级多租户集群蓝图](enterprise-cluster-blueprint.md)（English） — 生产 Kubernetes 参考拓扑、四级配额、冷热休眠与容量规划。
- [Apple Container (macOS)](apple-container.zh-CN.md)（[English](apple-container.md)） — macOS 本地轻量化 microVM 驱动与烟测工作流（仅开发态）。

## 集成与契约

- [DeerFlow 沙箱接入指南](deerflow-integration.zh-CN.md)（[English](deerflow-integration.md)） — 免改源码接入的 `DeerFlowSandboxProvider`（`sandbox.deerflow`）、`coding-data` 与 `projected_mount_path` 配置。
- [Provider 集成指南](platform-integration-profile.zh-CN.md)（[English](platform-integration-profile.md)） — 外部业务平台对接 Provider 契约的非规范实践指南。
- [Provider 契约兼容性](../compatibility/sandbox/README.md) — 锁定 Provider 契约清单与一致性套件运行说明。
- [Product 契约](../product-contract/README.md) — 锁定 Product API 契约规范、Schema 与测试夹具。
- [外部调用方认证规范](qualification/external-caller-coding-shell-v1.md) — Coding/Shell v1 外部调用方认证协议（英文规范）。
- [端到端验证模块（`e2e/`）](../e2e/README.zh-CN.md)（[English](../e2e/README.md)） — Provider、Gateway 与 Browser 独立端到端验证套件。

## 开发与架构决策（ADR）

- [开发指南](development.zh-CN.md)（[English](development.md)） — 工具链、单测与集成测试、契约校验及 `shadcn/ui` Web UI 规范。
- [架构决策记录（`docs/adr/`）](adr/) — 完整 ADR 归档（`0001`–`0066`），近期核心演进包括：
  - [ADR 0059](adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md) — Core/Addons 分层守卫与 Solo 只读脱敏 Fleet Console。
  - [ADR 0060](adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md) — Fleet Console 可选模块（Ops、帧预览、实时 RFB 接管、WebM 回放）。
  - [ADR 0061](adr/0061-authoritative-quotas-and-durable-metering.md) — 四级权威配额账本与持久化基础设施计量 WAL。
  - [ADR 0062](adr/0062-single-generation-hibernation-and-verifiable-erasure.md) — 单一代际冷热休眠与可验证物理合规擦除。
  - [ADR 0063](adr/0063-kubernetes-single-execution-model-closure.md) — Kubernetes 单一执行模型闭环与脱敏集群观测。
  - [ADR 0064](adr/0064-enterprise-production-fleet-console.md) — Enterprise 生产态 HTTPS Fleet Console（`sandbox fleet serve`）。
  - [ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md) — 分布式多集群 Fleet 联邦（`sandbox fleet peer`）与 HA 共享会话。
  - [ADR 0066](adr/0066-composable-hot-mount-evolution.md) — 可组合能力热挂载演进（Local `docker_exec_mux`、L7 预览、K8s 运行时与 PG HA 装配）。

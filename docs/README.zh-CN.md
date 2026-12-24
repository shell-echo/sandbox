# 文档目录

[English](README.md)

## 核心文档

- [5 分钟快速上手](quickstart.zh-CN.md) — 零依赖本地启动、Docker Compose、`init`/`doctor`、MCP 与 SDK。
- [交互式实时工作台与 Demo 示例](../examples/demo/README.zh-CN.md) — 30fps 云桌面 + 图形 Chrome + 真 PTY 交互工作台、真实 Docker 四形态演示与 Go 槽位编排示例。
- [性能与治理基准报告](benchmarks.zh-CN.md) · [Benchmark 套件](../benchmarks/README.zh-CN.md) — 一键可复现的 6 维启动、并发密度、零拷贝与安全吊销基准测试。
- [架构设计](architecture.zh-CN.md) — 系统边界、架构图、统一能力层与动态槽位编排、包结构与参考项目对比。
- [通用多容器 Pod 运行时与扩展指南](pod-runtime.zh-CN.md)（[English](pod-runtime.md)） — 同镜像三容器运行时（`podruntime/` + `cmd/sandbox-pod-runtime`）、Ed25519 双向验签、目录 FD 受限文件、跨节点增量同步、K8s 编排与 4 种自定义脚本/代码/软件扩展方式。
- [可组合能力层指南](composable-capabilities.zh-CN.md)（[English](composable-capabilities.md)） — 声明式 Capability Registry（`coding` 底座 + `browser`/`desktop`/`vscode`/`jupyter`/自定义能力平级插拔）、Workspace Session、原生 Linux UDS Web Gateway、实时吊销、槽位级旁路录屏与 Go/Python/TS SDK 示例。
- [Full 复合运行时镜像](../profiles/full/README.zh-CN.md) — 可选单容器 Coding + Browser + Desktop X11 镜像说明。
- [安全模型](security.zh-CN.md) — 隔离基线、内部 mTLS/PKI、出口策略、分域密钥与显式非声明边界。
- [角色与进程说明](roles-and-processes.zh-CN.md) — CLI 角色、基础设施控制器与校验工具职责。
- [运维与支持范围](operations.zh-CN.md) — 启停排空顺序、备份 PITR、可观测性、灰度容灾与支持范围。
- [开发指南](development.zh-CN.md) — 工具链、测试、契约校验与工程规范。

## 集成与契约

- [DeerFlow 沙箱接入指南](deerflow-integration.zh-CN.md)（[English](deerflow-integration.md)） — 开箱即用的 `DeerFlowSandboxProvider` 适配器（`sandbox.deerflow`）与配置模板。
- [实时视频流与 Seekable 录屏接入指南](streaming-and-recording.zh-CN.md)（[English](streaming-and-recording.md)） — 零依赖 `SandboxViewer` WebRTC/RFB 播放器、Product `.webm` 导出，以及 Composable 槽位级旁路连续录屏与 Seekable VP8 WebM（HTTP `206` Range）流式读取。
- [Provider 集成指南](platform-integration-profile.zh-CN.md)（[English](platform-integration-profile.md)） — 外部调用方对接 Provider 契约的非规范指南。
- [端到端验证模块（`e2e/`）](../e2e/README.zh-CN.md)（[English](../e2e/README.md)） — Provider、Gateway 与 Browser 端到端验证套件说明。
- [外部调用方认证规范](qualification/external-caller-coding-shell-v1.md) — Coding/Shell 外部调用方认证协议（英文规范）。
- [Provider 契约兼容性](../compatibility/sandbox/README.md) — 契约锁与一致性测试运行说明。
- [Product 契约](../product-contract/README.md) — Product API 契约锁与规范入口。

## 部署指南

- [部署概览](deployment.zh-CN.md)（[English](deployment.md)）
- [本地工作区持久化存储](workspace-storage.zh-CN.md)（[English](workspace-storage.md)） — 可插拔 `docker_volume`、预挂载 `posix`（CFS/NAS/EFS/JuiceFS/NFS）与带 HEAD CAS 的 `s3` 快照后端，以及 S3 `addressing_style`。
- [Docker 指南](docker.zh-CN.md)（[English](docker.md)）
- [Kubernetes 指南](kubernetes.zh-CN.md)（[English](kubernetes.md)） · [Kubernetes 清单说明](../deploy/kubernetes/README.zh-CN.md)
- [Apple Container (macOS)](apple-container.zh-CN.md)（[English](apple-container.md)）

## 架构决策记录（ADR）

- [`docs/adr/`](adr/) — 架构决策记录（`0001`–`0058`）。

# 文档目录

[English](README.md)

## 核心文档

- [5 分钟快速上手](quickstart.zh-CN.md) — 零依赖本地启动、Docker Compose、`init`/`doctor`、MCP 与 SDK。
- [架构设计](architecture.zh-CN.md) — 系统边界、Mermaid 架构图、动态槽位编排、包结构与参考项目对比。
- [安全模型](security.zh-CN.md) — 隔离基线、内部 mTLS/PKI、出口策略、分域密钥与显式非声明边界。
- [角色与进程说明](roles-and-processes.zh-CN.md) — CLI 角色、基础设施控制器与校验工具职责。
- [运维与支持范围](operations.zh-CN.md) — 启停排空顺序、备份 PITR、可观测性、灰度容灾与支持范围。
- [开发指南](development.zh-CN.md) — 工具链、测试、契约校验与工程规范。

## 集成与契约

- [Provider 集成指南](platform-integration-profile.md) — 外部调用方对接 Provider 契约的非规范指南（英文）。
- [外部调用方认证规范](qualification/external-caller-coding-shell-v1.md) — Coding/Shell 外部调用方认证协议（英文）。
- [Provider 契约兼容性](../compatibility/sandbox-runtime/README.md) — 契约锁与一致性测试运行说明。
- [Product 契约](../product-contract/README.md) — Product API 契约锁与规范入口。

## 部署指南

- [部署概览](deployment.zh-CN.md)（[English](deployment.md)）
- [Docker 指南](docker.zh-CN.md)（[English](docker.md)）
- [Kubernetes 指南](kubernetes.zh-CN.md)（[English](kubernetes.md)） · [Kubernetes 清单说明](../deploy/kubernetes/README.md)
- [Apple Container (macOS)](apple-container.zh-CN.md)（[English](apple-container.md)）

## 架构决策记录（ADR）

- [`docs/adr/`](adr/) — 架构决策记录（`0001`–`0055`）。

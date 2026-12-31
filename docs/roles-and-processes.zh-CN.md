# 角色与进程说明

[English](roles-and-processes.md)

`sandbox` 将职责拆分为三类可执行程序：主应用 CLI 角色（`sandbox`）、位于 `cmd/` 下的专用基础设施守护进程，以及契约与安全姿态校验工具。本页用于快速查阅本地单机与多角色生产部署中各进程的职责边界。

## 主应用 CLI 角色（`sandbox`）

| 命令 | 职责 |
| :--- | :--- |
| `sandbox quickstart` | 自动探测运行时（`docker` / `apple_container`）、匹配 OS 存储并生成带哈希 Bearer 凭据的本地配置包（`coding`、`coding-dev`、`coding-data`、`full`）。 |
| `sandbox init` | 按 `dev`、`compose`、`compact-prod` 或四角色 `prod-coding` 档位生成 `0600` 配置、`.env` 与 `0700` 密钥目录。 |
| `sandbox doctor` | 执行角色感知的启动前体检与 `--strict` 上线门禁校验。 |
| `sandbox serve` | 本地单机 `/instances` 与声明式 `/composable/*` 管理 API（含 `/instances/:id/exec`、UDS Web Gateway 与 `/metrics`）。 |
| `sandbox composable serve` | 基于 Kubernetes（强制 `verify_runtime_classes=true`）+ PostgreSQL 的多副本生产 HA 可组合控制面（[ADR 0066](adr/0066-composable-hot-mount-evolution.md)）。 |
| `sandbox capability` | 开发、列举与校验 `sandbox.capability/v1` 能力插件清单（`init`、`list`、`validate`）。 |
| `sandbox product serve` | 多租户 Product API 与 Web BFF 服务（工作区、沙箱、授权、文件、传输、录制）。 |
| `sandbox product migrate` | 执行 Product PostgreSQL 数据库表结构迁移。 |
| `sandbox provider serve` | 契约锁定的 Provider 执行面进程（`coding`、`browser` 或 `desktop` 档位）。 |
| `sandbox provider migrate` | 执行 Provider PostgreSQL 数据库表结构迁移。 |
| `sandbox gateway serve` | 终端 PTY、浏览器 CDP 围栏与实时 WebRTC/RFB 流式网关，支持会话期实时吊销。 |
| `sandbox guest serve` | 沙箱内 Guest Agent，提供防路径穿越（`O_NOFOLLOW`）文件读写与开发环境处理。 |
| `sandbox fleet serve` | 独立 Enterprise 生产态 HTTPS Fleet Console 与低基数 `/metrics` 进程（[ADR 0064](adr/0064-enterprise-production-fleet-console.md)、[ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)）。 |
| `sandbox fleet peer` | 区域 Spoke mTLS 联邦节点，向中心 Fleet Hub 提供脱敏库存与 Ed25519 委托远控（[ADR 0065](adr/0065-distributed-fleet-federation-and-ha-sessions.md)）。 |

> **`sandbox doctor` 检查范围**
>
> - **支持角色**：`serve`、`product_serve`、`product_migrate`、`provider_serve`、`provider_migrate`。
> - **体检内容**：共享启动前置约束、按角色隔离的 `workload-material-agent` 套接字布局、制品扫描器静态可执行准入（拒绝 `true` 等空操作）、Provider SDK 同源 Docker 镜像架构探测，以及 `--strict` 上线门禁。

---

## 生态与专用控制进程（`cmd/`）

| 二进制 | 职责 |
| :--- | :--- |
| `mcp-server` | JSON-RPC 2.0 **MCP Server**（支持 `stdio` 与 `streamable-http`），向 AI Agent 暴露 `/instances`、`sandbox_exec`、原生 `/files` 及动态发现的 `/composable/*` 工具。 |
| `certificate-controller` | 签发并轮换内部工作负载 TLS 证书与 CRL。 |
| `workload-credential-controller` | 管理分域工作负载凭据签发与吊销。 |
| `workload-tls-agent` | 通过本地 Unix Socket 为各角色提供 mTLS 身份并支持静默优雅停机。 |
| `workload-material-agent` | 向已授权本地角色分发分域密钥材料。 |
| `egress-policy-state-authority` / `egress-policy-broker` | 管理、下发并支持 `SIGUSR1` 热重载的出口网络策略权威与代理。 |
| `browser-action-ingress` | 浏览器自动化动作认证入口（带见证与吊销护栏）。 |
| `browser-executor-backend` / `desktop-executor-backend` | 隔离的浏览器与桌面执行后端进程。 |
| `break-glass-controller` / `break-glass-operator` | 受控应急 Break-Glass 授权控制器与运维 CLI。 |
| `ingress-relay` / `fd-loader` / `terminal-cleanup` | 入口中继、FD 安全传递与终端残留清理辅助组件。 |

---

## 契约与安全姿态校验 CLI（`cmd/`）

| 二进制 | 用途 |
| :--- | :--- |
| `verify-contract` | 校验锁定的 Provider 契约树、清单与 Schema（`compatibility/sandbox/contract.lock.json`）。 |
| `verify-product-contract` | 校验锁定的 Product 契约清单与资源摘要（`product-contract/compatibility/contract.lock.json`）。 |
| `verify-posture` | 校验插件清单与 Kubernetes 安全策略（Kyverno、Tetragon、默认拒绝 NetworkPolicy）是否满足 OWASP Agentic Top 10 安全基线。 |
| `run-conformance` | 对本地实现执行 Provider 契约一致性测试套件。 |
| `run-remote-conformance` | 对远端在线服务执行黑盒一致性测试套件。 |

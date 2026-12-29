# 角色与进程说明

[English](roles-and-processes.md)

## 主应用 CLI 角色（`sandbox`）

| 命令 | 职责 |
| :--- | :--- |
| `sandbox init` | 按 `dev` / `compose` / `compact-prod` / 四角色 `prod-coding` 档位生成严格 `0600` 配置、`.env` 与 `0700` 密钥目录。 |
| `sandbox doctor` | 角色感知环境体检（`serve` / `product_serve` / `product_migrate` / `provider_serve` / `provider_migrate`），覆盖共享启动前置约束、材料代理套接字布局、扫描器静态可执行准入、Provider SDK 同源 Docker 镜像架构探测及 `--strict` 上线门禁。 |
| `sandbox serve` | 本地单机 `/instances` 与声明式 `/composable/*` 管理 API（含 `/instances/:id/exec`、UDS Web Gateway 与 `/metrics`）。 |
| `sandbox product serve` | Product API 与 Web BFF 服务（工作区、沙箱、授权、文件、传输、录制）。 |
| `sandbox product migrate` | 执行 Product PostgreSQL 数据库表结构迁移。 |
| `sandbox provider serve` | 契约锁定的 Provider 执行面进程（Coding / Browser / Desktop）。 |
| `sandbox provider migrate` | 执行 Provider PostgreSQL 数据库表结构迁移。 |
| `sandbox gateway serve` | 终端 PTY、浏览器 CDP 围栏与实时 WebRTC GUI 流式网关。 |
| `sandbox guest serve` | 沙箱内 Guest Agent，提供防路径穿越（`O_NOFOLLOW`）文件操作与开发环境处理。 |

---

## 生态与专用控制进程（`cmd/`）

| 二进制 | 职责 |
| :--- | :--- |
| `mcp-server` | 标准 JSON-RPC 2.0 stdio **MCP Server**，向 AI Agent 暴露 `/instances`、`sandbox_exec` 以及自动发现的 `/composable/*` 工作区与能力槽位工具。 |
| `certificate-controller` | 签发并轮换内部工作负载 TLS 证书与 CRL。 |
| `workload-credential-controller` | 管理分域工作负载凭据签发与吊销。 |
| `workload-tls-agent` | 通过本地 Unix Socket 为各角色提供 mTLS 身份并支持静默优雅停机。 |
| `workload-material-agent` | 向已授权本地角色分发分域密钥材料。 |
| `egress-policy-state-authority` / `egress-policy-broker` | 管理、下发并支持 `SIGUSR1` 热重载的出口网络策略权威与代理。 |
| `browser-action-ingress` | 浏览器自动化动作认证入口（带见证与吊销护栏）。 |
| `browser-executor-backend` / `desktop-executor-backend` | 隔离的浏览器与桌面执行后端进程。 |
| `break-glass-controller` / `break-glass-operator` | 受控的应急 Break-Glass 授权控制器与运维 CLI。 |
| `ingress-relay` / `fd-loader` / `terminal-cleanup` | 入口中继、FD 安全传递与终端残留清理辅助组件。 |

---

## 契约与一致性校验 CLI（`cmd/`）

| 二进制 | 用途 |
| :--- | :--- |
| `verify-contract` | 校验锁定的 Provider 契约树、清单与 Schema（`compatibility/sandbox/contract.lock.json`）。 |
| `verify-product-contract` | 校验锁定的 Product 契约清单与资源摘要（`product-contract/compatibility/contract.lock.json`）。 |
| `run-conformance` | 对本地实现执行 Provider 契约一致性测试套件。 |
| `run-remote-conformance` | 对远端在线服务执行黑盒一致性测试套件。 |

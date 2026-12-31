# 5 分钟快速上手

[English](quickstart.md)

本指南帮你在几分钟内跑通 `sandbox`。本地单机评估从第 1 节开始；体验全栈容器编排看第 2 节；准备接入生产角色请直接跳到第 3 节。

## 1. 零依赖本地体验（10 秒跑通）

### 方式 A：使用 `sandbox quickstart` 自动脚手架（推荐）

`sandbox quickstart` 会自动探测 Docker 或 macOS Apple Container 运行时、匹配 OS 友好的工作区存储，并生成哈希 Bearer 凭据：

```bash
go build -o sandbox .
./sandbox quickstart --profile coding-dev --out ./local-sandbox
./sandbox serve --config ./local-sandbox/config.toml
```

常用参数：
- `--profile`：`coding`（`13 MiB` 极简 Alpine）、`coding-dev`（Alpine CLI，默认）、`coding-data`（Debian `glibc` Python 数据/文档栈）或 `full`。
- `--runtime`：`auto`（默认）、`docker` 或 `apple_container`（仅限 macOS 开发）。
- `--mode`：`composable`（默认）或 `instances`。
- `--fleet`：可选开启 Solo Fleet 运维台并生成独立哈希管理员令牌。

> **提示**：如需在保持只读根文件系统的前提下向容器投影只读文件或 Agent 技能目录，可在 `[runtime.docker]` 或 `[runtime.apple_container]` 中配置 `projected_mount_path`（默认 `/mnt/projected`，支持 `/mnt/<name>` 单段路径，不可与 `/mnt/user-data` 冲突）。

### 方式 B：经典 `sandbox init` + `sandbox doctor`

如需最小 `/instances` 入门配置与显式体检流程：

```bash
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

另开终端执行生命周期冒烟脚本（健康检查、创建、列举、查看 `/metrics`）：

```bash
./examples/curl-quickstart.sh
```

---

## 2. 一条命令启动全栈（Docker Compose）

同时拉起 `sandbox`、PostgreSQL 18、Valkey 9 与 MinIO：

```bash
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/health
```

---

## 3. 生产模式接入（Compact 精简版与四角色 Coding）

### Compact 精简生产模式（Product 控制面核心）

`deploy/docker-compose.prod.yml` 启动 `product`、`postgres`、`valkey` 三容器控制面核心，保留非 root、只读根、seccomp、PG 见证与吊销安全边界。Provider、Gateway 与 Egress 角色按配置独立部署接入。

```bash
./sandbox init --profile compact-prod --out ./prod-runtime
# 填写 ./prod-runtime/config.toml（sandbox.product-process.v2）中的占位项
# 并在 ./prod-runtime/secrets/ 挂载 role-material-agent socket
./sandbox doctor --config ./prod-runtime/config.toml
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

> **Fail-Closed 默认行为**：默认情况下 `sandbox product serve` 上报 `product.workspace = unavailable`，调用 `POST /api/v1/workspaces` 会返回 `422 PRODUCT_CAPABILITY_UNSUPPORTED`，直到显式装配 Provider 执行后端。

### 完整四角色生产 Coding 配置包（`prod-coding`）

如需落地生产 Schema v2 的四角色 Coding 执行闭环（`sandbox.product-process.v2` ↔ `sandbox.provider-process.v2` `coding_shell`，配合独立 `product migrate` / `provider migrate`），先生成配置包并逐一诊断：

```bash
./sandbox init --profile prod-coding --out ./prod-coding
./sandbox doctor --config ./prod-coding/provider-migrate.toml
./sandbox doctor --config ./prod-coding/product-migrate.toml
./sandbox doctor --config ./prod-coding/provider.toml
./sandbox doctor --config ./prod-coding/product.toml

# 零 Docker 校验脚本（检查权限、doctor --json 角色报告与 --strict 门禁）：
./examples/production-coding/run.sh --check
```

上线前检查清单：
1. 替换配置中的所有占位镜像、策略与 `suite_digest` 摘要。
2. 安装真实 fail-closed 制品扫描器（规范绝对路径可执行文件）。`sandbox provider serve` 与 `sandbox doctor` 均拒绝 `true` 等空操作命令，仍需独立验证真实检出能力。
3. 在 `/run/sandbox/secrets/<role>/` 挂载四角色隔离的 `workload-material-agent` 套接字。
4. 对每个角色配置通过 `sandbox doctor --strict` 上线门禁。
5. 依次运行 `sandbox provider migrate` 与 `sandbox product migrate`，再启动 `provider serve` 与 `product serve`。

完整操作步骤见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)。

如需在本地执行真实双进程二进制 + PostgreSQL + Docker 端到端验证：

```bash
./examples/production-coding/run.sh --live
```

---

## 4. 通过原生 MCP Server 接入 AI Agent

直接运行标准 MCP 服务端（默认 `stdio`，也支持 `streamable-http`）：

```bash
SANDBOX_URL=http://127.0.0.1:8080 go run ./cmd/mcp-server
```

- 将 [`examples/mcp-client/mcp-config.json`](../examples/mcp-client/mcp-config.json) 填入任意支持 MCP 的客户端即可使用。
- 面向 HTTP 客户端可传 `--transport streamable-http`；使用 `--poll-interval` 控制 `/composable/capabilities` 动态发现周期，使用 `--projected-mount-path`（或环境变量 `SANDBOX_PROJECTED_MOUNT_PATH`）匹配自定义投影挂载路径。

---

## 5. 使用零依赖 Python / TypeScript SDK

两套 SDK 均**零第三方运行时依赖**，统一覆盖 `/instances` 与 `/composable/*`（含 `ETag`/`If-Match` 乐观锁与授权吊销）：

- **Python SDK（`sdk/python/`）**：执行 `pip install -e ./sdk/python` 安装。提供 `SandboxClient`、`SandboxSession`、`SandboxManager`、原生文件/归档传输，以及可选 [DeerFlow 沙箱适配器](deerflow-integration.zh-CN.md)（`sandbox.deerflow:DeerFlowSandboxProvider`）。
- **TypeScript SDK（`sdk/typescript/`）**：包名 `@shell-echo/sandbox-sdk`，完整覆盖 `/instances`、`/composable/*` 与 `SandboxViewer`。

---

## 6. 体验交互式实时工作台与真实四形态 Demo

一键启动 30fps 云桌面 + 完整图形 Chrome + `xterm.js` 真 PTY 交互工作台，或运行真实 Docker 四形态演示（`coding`、`browser`、`desktop`、`full`）：

```bash
./examples/demo/run-workbench.sh      # 交互式 Web 工作台 http://127.0.0.1:18888
./examples/demo/run-real-demo.sh all  # 真实 Docker 四形态端到端演示与截图
./examples/demo/run-demo.sh           # 5 秒零 Docker 快速演示
```

完整演示说明见 [`examples/demo/README.zh-CN.md`](../examples/demo/README.zh-CN.md)。

---

## 7. 统一可组合能力层

围绕同一 Local Workspace 按需插拔平级能力槽位（`browser`、`desktop`、`vscode`、`jupyter` 或自定义 `[capabilities.<id>]` 插件）。在原生 Linux 本地 Docker 下，`vscode` 与 `jupyter` 闲置时保持 `0/0` 零常驻，启用后通过独立 Origin UDS Web Gateway 隔离访问。

请参阅 [可组合能力层指南](composable-capabilities.zh-CN.md) 及 [`examples/composable/`](../examples/composable/) 中的配置模板与演练脚本。

---

## 8. 可选只读 Fleet Console 与纯净 Core（`-tags nofleet`）

默认 `fleet.enabled = false`，以纯净 Sandbox Core 模式运行——零控制台监听器、零路由、零投影状态、零后台协程。

本地零 Docker 体验可选 Solo 只读脱敏运维台（内置独立 `fleet_admin` 临时令牌）：

```bash
./examples/fleet-console/run-solo-fleet-demo.sh
# 打开 http://127.0.0.1:8088/login 并输入脚本打印的临时管理员令牌
```

如需在编译期彻底剥离全部 Fleet Go 包与嵌入式前端静态资源：

```bash
go build -tags nofleet -o sandbox .
```

实拍预览、安全边界与只读 API 说明请参阅 [Fleet Console 指南](fleet-console.zh-CN.md) 与 [`examples/fleet-console/README.zh-CN.md`](../examples/fleet-console/README.zh-CN.md)。

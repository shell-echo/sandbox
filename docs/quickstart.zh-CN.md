# 5 分钟快速上手

[English](quickstart.md)

## 1. 零依赖本地体验（10 秒跑通）

编译二进制、生成入门配置、运行环境体检并启动服务：

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

新开一个终端，运行完整生命周期示例脚本（健康检查、创建、列举、查看 `/metrics`）：

```bash
./examples/curl-quickstart.sh
```

---

## 2. 一条命令启动全栈（Docker Compose）

同时拉起 `sandbox`、PostgreSQL 16、Valkey 8 与 MinIO：

```bash
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/health
```

---

## 3. 精简生产模式（Compact Profile，Product 控制面核心）

面向中小规模集群，保留非 root、只读根、seccomp、PG 见证与吊销安全边界（`deploy/docker-compose.prod.yml` 启动 `product`、`postgres`、`valkey` 三容器控制面核心；Provider、Gateway 与 Egress 角色按配置独立部署与接入）：

```bash
./sandbox init --profile compact-prod --out ./prod-runtime
# 按实际环境填写 ./prod-runtime/config.toml（sandbox.product-process.v2）并在 ./prod-runtime/secrets/ 挂载 role-material-agent socket
./sandbox doctor --config ./prod-runtime/config.toml
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

默认情况下，`sandbox product serve` 保持 fail-closed（`/api/v1/capabilities` 上报 `product.workspace = unavailable`，`POST /api/v1/workspaces` 返回 `422 PRODUCT_CAPABILITY_UNSUPPORTED`）。如需开箱上手生产 Schema v2 的四角色 Coding 执行闭环（`sandbox.product-process.v2` ↔ `sandbox.provider-process.v2` `coding_shell` + 独立 `product migrate` / `provider migrate`），可直接生成配置包并运行角色感知诊断：

```bash
./sandbox init --profile prod-coding --out ./prod-coding
./sandbox doctor --config ./prod-coding/provider-migrate.toml
./sandbox doctor --config ./prod-coding/product-migrate.toml
./sandbox doctor --config ./prod-coding/provider.toml
./sandbox doctor --config ./prod-coding/product.toml
# 或执行零 Docker 一键校验脚本（校验权限、doctor --json 角色报告与 --strict 门禁）：
./examples/production-coding/run.sh --check
```

上线前请按提示替换占位镜像/策略/`suite_digest` 摘要、部署真实 fail-closed 制品扫描器（规范绝对路径可执行文件，`sandbox provider serve` 与 `sandbox doctor` 均拒绝 `true` 等无条件放行命令，真实检出行为仍需独立验证）、挂载四角色的 `/run/sandbox/secrets/<role>/` 材料代理套接字，并通过 `sandbox doctor --strict` 门禁检查后再依次执行迁移与启动服务。完整清单见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)。

如需在本地运行真实双进程二进制 + PostgreSQL + Docker 垂直端到端验证：

```bash
./examples/production-coding/run.sh --live
```

---

## 4. 通过原生 MCP Server 接入 AI Agent

直接启动标准 stdio MCP 服务端（支持生命周期管理与 `sandbox_exec` 命令执行）：

```bash
SANDBOX_URL=http://127.0.0.1:8080 go run ./cmd/mcp-server
```

将 [`examples/mcp-client/mcp-config.json`](../examples/mcp-client/mcp-config.json) 填入任意支持 MCP 的客户端即可使用。

---

## 5. 使用零依赖 Python / TypeScript SDK

- **Python SDK**：`pip install -e ./sdk/python`（零第三方运行时依赖；提供支持 `/instances` 与 `/composable/*`（含 `ETag`/`If-Match` 与 Grant 控制）的 `SandboxClient`、`SandboxSession`、`SandboxManager`，以及可选的 [DeerFlow 沙箱适配器](deerflow-integration.zh-CN.md) `sandbox.deerflow:DeerFlowSandboxProvider`）
- **TypeScript SDK**：位于 `sdk/typescript/`（`@shell-echo/sandbox-sdk`，零第三方运行时依赖，完整覆盖 `/instances`、`/composable/*` 与 `SandboxViewer`）

---

## 6. 体验交互式实时工作台与真实四形态 Demo

一键启动 30fps 云桌面 + 完整图形 Chrome + `xterm.js` 真 PTY 交互工作台，或运行真实 Docker 四形态命令行演示（`coding`、`browser`、`desktop`、`full`）：

```bash
./examples/demo/run-workbench.sh      # 交互式 Web 工作台 http://127.0.0.1:18888
./examples/demo/run-real-demo.sh all  # 真实 Docker 四形态端到端演示与截图
./examples/demo/run-demo.sh           # 5 秒零 Docker 快速演示
```

完整演示任务与操作说明请参阅 [`examples/demo/README.zh-CN.md`](../examples/demo/README.zh-CN.md)。

---

## 7. 统一可组合能力层（`coding` + `browser` / `desktop` / `vscode` / `jupyter` / 自定义能力）

如需围绕同一 Local Workspace 按需插拔平级能力槽位（含原生 Linux 本地 Docker 下 `0/0` 零常驻的 `vscode` / `jupyter` 独立 Origin UDS Web Gateway，或自定义 `[capabilities.<id>]` 声明式能力），请参阅 [可组合能力层指南](composable-capabilities.zh-CN.md)（内含 Python/TypeScript SDK 示例）与 [`examples/composable/`](../examples/composable/) 中的配置模板及 `curl` 演练脚本。

---

## 8. 可选只读 Fleet Console 与纯净 Core（`-tags nofleet`）

默认 `fleet.enabled = false` 以纯净 Sandbox Core 模式运行（零控制台监听器、零路由、零投影状态、零后台协程）。如需一键体验可选的 Solo 只读脱敏基础设施运维台（零 Docker 内存驱动 + 独立 `fleet_admin` 凭据）：

```bash
./examples/fleet-console/run-solo-fleet-demo.sh
# 打开 http://127.0.0.1:8088/login 并输入脚本打印的临时管理员令牌
```

如需在编译期彻底剥离全部 Fleet Go 包与嵌入式前端静态资源：

```bash
go build -tags nofleet -o sandbox .
```

控制台实拍预览、安全边界与只读 API 说明请参阅 [Fleet Console 指南](fleet-console.zh-CN.md) 与 [`examples/fleet-console/README.zh-CN.md`](../examples/fleet-console/README.zh-CN.md)。

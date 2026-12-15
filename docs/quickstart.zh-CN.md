# 5 分钟快速上手

[English](quickstart.md)

## 1. 零依赖本地体验（10 秒跑通）

编译二进制、生成入门配置、运行环境体检并启动服务：

```bash
go build -o sandbox-runtime .
./sandbox-runtime init --profile dev --out ./local-dev
./sandbox-runtime doctor --config ./local-dev/config.toml
./sandbox-runtime serve --config ./local-dev/config.toml
```

新开一个终端，运行完整生命周期示例脚本（健康检查、创建、列举、查看 `/metrics`）：

```bash
./examples/curl-quickstart.sh
```

---

## 2. 一条命令启动全栈（Docker Compose）

同时拉起 `sandbox-runtime`、PostgreSQL 16、Valkey 8 与 MinIO：

```bash
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/health
```

---

## 3. 精简生产模式（Compact Profile，2–4 GiB 控制面）

面向中小规模集群，保留非 root、只读根、seccomp、PG 见证与吊销安全边界，无需 82 容器全量 sidecar 底噪：

```bash
./sandbox-runtime init --profile compact-prod --out ./prod-runtime
# 在 ./prod-runtime/secrets/ 中放入 postgres.dsn 与 identity-bindings.json（权限 0600）
./sandbox-runtime doctor --config ./prod-runtime/config.toml
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

---

## 4. 通过原生 MCP Server 接入 AI Agent

直接启动标准 stdio MCP 服务端（支持生命周期管理与 `sandbox_exec` 命令执行）：

```bash
SANDBOX_RUNTIME_URL=http://127.0.0.1:8080 go run ./cmd/mcp-server
```

将 [`examples/mcp-client/mcp-config.json`](../examples/mcp-client/mcp-config.json) 填入任意支持 MCP 的客户端即可使用。

---

## 5. 使用零依赖 Python / TypeScript SDK

- **Python SDK**：`pip install -e ./sdk/python`（提供 `SandboxRuntimeClient`、`SandboxSession` 与 `SandboxManager`）
- **TypeScript SDK**：位于 `sdk/typescript/`（`@shell-echo/sandbox-runtime-sdk`，零第三方运行时依赖）

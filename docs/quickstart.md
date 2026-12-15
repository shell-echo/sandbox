# 5-Minute Quickstart / 5 分钟快速上手

## 1. Zero-Dependency Local Mode (10 Seconds)

Build the binary, initialize a starter config, run diagnostics, and start serving:

```bash
go build -o sandbox-runtime .
./sandbox-runtime init --profile dev --out ./local-dev
./sandbox-runtime doctor --config ./local-dev/config.toml
./sandbox-runtime serve --config ./local-dev/config.toml
```

In another terminal, run the quickstart script:

```bash
./examples/curl-quickstart.sh
```

---

## 2. One-Command All-in-One Stack (Docker Compose)

Start `sandbox-runtime` alongside PostgreSQL 16, Valkey 8, and MinIO:

```bash
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/health
```

---

## 3. Compact Production Profile (2–4 GiB Control Plane)

For small-to-medium production clusters without the 82-container strict sidecar footprint:

```bash
./sandbox-runtime init --profile compact-prod --out ./prod-runtime
# Populate ./prod-runtime/secrets/{postgres.dsn,identity-bindings.json} (mode 0600)
./sandbox-runtime doctor --config ./prod-runtime/config.toml
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

---

## 4. Connect AI Agents via MCP

Build or run the native stdio MCP server:

```bash
SANDBOX_RUNTIME_URL=http://127.0.0.1:8080 go run ./cmd/mcp-server
```

Drop [`examples/mcp-client/mcp-config.json`](../examples/mcp-client/mcp-config.json) into your MCP-compatible agent client.

---

## 5. Use Python / TypeScript SDKs or Migrate DeerFlow

- **Python SDK**: `pip install -e ./sdk/python`
- **TypeScript SDK**: `@shell-echo/sandbox-runtime-sdk` in `sdk/typescript/`
- **DeerFlow 2.0 Migration**: See [DeerFlow Integration Guide](integrations/deerflow.md) to replace `agent-infra/sandbox` in 3 lines of `config.yaml`.

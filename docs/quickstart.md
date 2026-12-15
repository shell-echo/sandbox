# 5-Minute Quickstart

[简体中文](quickstart.zh-CN.md)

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

## 5. Use Python & TypeScript SDKs

- **Python SDK**: `pip install -e ./sdk/python` (provides `SandboxRuntimeClient`, `SandboxSession`, and `SandboxManager`)
- **TypeScript SDK**: `@shell-echo/sandbox-runtime-sdk` in `sdk/typescript/`

---

## 6. Try Interactive Workbench & Real 4-Profile Demos

Launch the live 30fps cloud desktop + full GUI Chrome + real `xterm.js` PTY workbench, or run the CLI 4-profile Docker demo (`coding`, `browser`, `desktop`, `full`):

```bash
./examples/demo/run-workbench.sh      # Interactive Web UI at http://127.0.0.1:18888
./examples/demo/run-real-demo.sh all  # Real Docker 4-profile demo with live screenshots
./examples/demo/run-demo.sh           # 5-second zero-Docker demo
```

See the complete demo walkthrough in [`examples/demo/README.md`](../examples/demo/README.md).

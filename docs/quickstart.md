# 5-Minute Quickstart

[简体中文](quickstart.zh-CN.md)

## 1. Zero-Dependency Local Mode (10 Seconds)

Build the binary, initialize a starter config, run diagnostics, and start serving:

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

In another terminal, run the quickstart script:

```bash
./examples/curl-quickstart.sh
```

---

## 2. One-Command All-in-One Stack (Docker Compose)

Start `sandbox` alongside PostgreSQL 16, Valkey 8, and MinIO:

```bash
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/health
```

---

## 3. Compact Production Profile (Product Control-Plane Starter)

For small-to-medium production clusters without the full per-role sidecar footprint (`deploy/docker-compose.prod.yml` starts the 3-container Product control plane — `product`, `postgres`, and `valkey`; Provider, Gateway, and Egress roles are configured and deployed separately):

```bash
./sandbox init --profile compact-prod --out ./prod-runtime
# Update placeholders in ./prod-runtime/config.toml (sandbox.product-process.v2) and provide the material-agent socket in ./prod-runtime/secrets/
./sandbox doctor --config ./prod-runtime/config.toml
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

By default, `sandbox product serve` starts fail-closed with `product.workspace = unavailable` (`POST /api/v1/workspaces` returns `422 PRODUCT_CAPABILITY_UNSUPPORTED`). To enable real Coding workspace execution on Production Schema v2 (`sandbox.product-process.v2`), pair it with an independent `sandbox provider serve` (v2 `coding_shell` profile), set `[product_process.provider_execution] enabled = true` with 4 additional role-private material bindings (Provider CA bundle, mTLS client cert/key with sole URI SAN matching `subject`, and Ed25519 admission signing key — 8 bindings total; `expected_tree` pins the local contract tree while live Provider Discovery verifies `api_version = "v1"` and `provider_revision_id`), and use `POST /api/v1/workspaces/{id}/desired-state` (`desired_state = "terminated"`) for verified container teardown.

To run the real-binary PostgreSQL + Docker vertical verification locally:

```bash
SANDBOX_PRODUCT_EXECUTION_INTEGRATION=1 go test -tags=integration -race -v -count=1 ./cmd -run '^TestProductProductionCodingExecutionEndToEnd$'
```

---

## 4. Connect AI Agents via MCP

Build or run the native stdio MCP server:

```bash
SANDBOX_URL=http://127.0.0.1:8080 go run ./cmd/mcp-server
```

Drop [`examples/mcp-client/mcp-config.json`](../examples/mcp-client/mcp-config.json) into your MCP-compatible agent client.

---

## 5. Use Python & TypeScript SDKs

- **Python SDK**: `pip install -e ./sdk/python` (zero runtime dependencies; provides `SandboxClient` for `/instances` and `/composable/*` with `ETag`/`If-Match` & Grant controls, `SandboxSession`, `SandboxManager`, and the optional [DeerFlow SandboxProvider](deerflow-integration.md) at `sandbox.deerflow:DeerFlowSandboxProvider`)
- **TypeScript SDK**: `@shell-echo/sandbox-sdk` in `sdk/typescript/` (zero runtime dependencies; covers `/instances`, `/composable/*`, and `SandboxViewer`)

---

## 6. Try Interactive Workbench & Real 4-Profile Demos

Launch the live 30fps cloud desktop + full GUI Chrome + real `xterm.js` PTY workbench, or run the CLI 4-profile Docker demo (`coding`, `browser`, `desktop`, `full`):

```bash
./examples/demo/run-workbench.sh      # Interactive Web UI at http://127.0.0.1:18888
./examples/demo/run-real-demo.sh all  # Real Docker 4-profile demo with live screenshots
./examples/demo/run-demo.sh           # 5-second zero-Docker demo
```

See the complete demo walkthrough in [`examples/demo/README.md`](../examples/demo/README.md).

---

## 7. Unified Composable Capabilities (`coding` + `browser` / `desktop` / `vscode` / `jupyter` / Custom)

To compose peer on-demand slots around one Local Workspace (including `0/0` zero-resident `vscode` / `jupyter` over isolated native Linux UDS + Web Gateway, or custom declarative `[capabilities.<id>]` entries), follow the [Composable Capability Layer Guide](composable-capabilities.md) (with Python/TypeScript SDK examples) and adapt the ready-to-use templates in [`examples/composable/`](../examples/composable/).

---

## 8. Optional Read-Only Fleet Console & Pure Core (`-tags nofleet`)

By default, `fleet.enabled = false` runs pure Sandbox Core with zero console listeners, routes, projection state, or background goroutines. To try the optional Solo read-only sanitized operational console (with dedicated `fleet_admin` credentials and zero-Docker fake runtime):

```bash
./examples/fleet-console/run-solo-fleet-demo.sh
# Open http://127.0.0.1:8088/login and sign in with the printed ephemeral token
```

To compile a stripped pure Core binary with zero Fleet packages or embedded UI assets:

```bash
go build -tags nofleet -o sandbox .
```

See the [Fleet Console Guide](fleet-console.md) and [`examples/fleet-console/README.md`](../examples/fleet-console/README.md) for the live UI preview, security boundaries, and read-only API reference.

# 5-Minute Quickstart

[简体中文](quickstart.zh-CN.md)

This guide gets you from a fresh clone to a running `sandbox` instance in minutes. Start with Section 1 for local single-host evaluation, Section 2 for the full Docker Compose stack, or Section 3 for hardened production onboarding.

## 1. Zero-Dependency Local Mode (10 Seconds)

### Option A: Auto-Configured `sandbox quickstart` (Recommended)

`sandbox quickstart` auto-detects Docker or macOS Apple Container, selects OS-aware workspace storage, and generates hashed Bearer credentials:

```bash
go build -o sandbox .
./sandbox quickstart --profile coding-dev --out ./local-sandbox
./sandbox serve --config ./local-sandbox/config.toml
```

Common flags:
- `--profile`: `coding` (`13 MiB` Alpine), `coding-dev` (Alpine CLI, default), `coding-data` (Debian `glibc` Python/data/doc stack), or `full`.
- `--runtime`: `auto` (default), `docker`, or `apple_container` (macOS dev only).
- `--mode`: `composable` (default) or `instances`.
- `--fleet`: enable the optional Solo Fleet Console with a separate hashed admin token.

> **Tip**: Need read-only projected files or agent skills inside a read-only rootfs container? Set `projected_mount_path` (default `/mnt/projected`, any single-segment `/mnt/<name>` distinct from `/mnt/user-data`) under `[runtime.docker]` or `[runtime.apple_container]`.

### Option B: Classic `sandbox init` + `sandbox doctor`

For a minimal `/instances` starter config with explicit preflight diagnostics:

```bash
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
./sandbox serve --config ./local-dev/config.toml
```

In another terminal, run the lifecycle smoke script:

```bash
./examples/curl-quickstart.sh
```

---

## 2. One-Command All-in-One Stack (Docker Compose)

Start `sandbox` alongside PostgreSQL 18, Valkey 9, and MinIO:

```bash
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/health
```

---

## 3. Production Onboarding (Compact & 4-Role Coding)

### Compact Production Profile (Product Control-Plane Core)

`deploy/docker-compose.prod.yml` launches the 3-container Product control plane (`product`, `postgres`, and `valkey`) for small-to-medium clusters. Provider, Gateway, and Egress roles are configured and deployed separately.

```bash
./sandbox init --profile compact-prod --out ./prod-runtime
# Edit placeholders in ./prod-runtime/config.toml (sandbox.product-process.v2)
# and mount the material-agent socket under ./prod-runtime/secrets/
./sandbox doctor --config ./prod-runtime/config.toml
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

> **Fail-Closed Default**: Out of the box, `sandbox product serve` reports `product.workspace = unavailable` and returns `422 PRODUCT_CAPABILITY_UNSUPPORTED` on `POST /api/v1/workspaces` until a Provider execution backend is explicitly composed.

### Full 4-Role Production Coding Bundle (`prod-coding`)

To deploy the full Production Schema v2 Coding loop (`sandbox.product-process.v2` ↔ `sandbox.provider-process.v2` `coding_shell` plus isolated `product migrate` and `provider migrate` roles), generate the bundle and validate every role config:

```bash
./sandbox init --profile prod-coding --out ./prod-coding
./sandbox doctor --config ./prod-coding/provider-migrate.toml
./sandbox doctor --config ./prod-coding/product-migrate.toml
./sandbox doctor --config ./prod-coding/provider.toml
./sandbox doctor --config ./prod-coding/product.toml

# Zero-Docker onboarding verification (checks file permissions, doctor --json, and --strict):
./examples/production-coding/run.sh --check
```

Before starting production services:
1. Replace all placeholder image, policy, and `suite_digest` digests.
2. Install real fail-closed artifact scanners as clean absolute executables. Both `sandbox provider serve` and `sandbox doctor` reject known no-ops such as `true`; verify real detection behavior independently.
3. Mount per-role `workload-material-agent` sockets under `/run/sandbox/secrets/<role>/`.
4. Gate rollout with `sandbox doctor --strict` on every role config.
5. Run `sandbox provider migrate` and `sandbox product migrate`, then start `provider serve` and `product serve`.

See [`examples/production-coding/README.md`](../examples/production-coding/README.md) for the complete operator checklist.

To run the real-binary PostgreSQL + Docker vertical check locally:

```bash
./examples/production-coding/run.sh --live
```

---

## 4. Connect AI Agents via MCP

Run the native MCP server over `stdio` (default) or `streamable-http`:

```bash
SANDBOX_URL=http://127.0.0.1:8080 go run ./cmd/mcp-server
```

- Drop [`examples/mcp-client/mcp-config.json`](../examples/mcp-client/mcp-config.json) into any MCP-compatible agent client.
- Pass `--transport streamable-http` for HTTP clients, `--poll-interval` to tune dynamic `/composable/capabilities` discovery, or `--projected-mount-path` (env `SANDBOX_PROJECTED_MOUNT_PATH`) when exposing a custom projected mount.

---

## 5. Use Python & TypeScript SDKs

Both SDKs have **zero third-party runtime dependencies** and cover `/instances` and `/composable/*` (including `ETag`/`If-Match` optimistic locking and grant revocation):

- **Python SDK (`sdk/python/`)**: Install via `pip install -e ./sdk/python`. Ships `SandboxClient`, `SandboxSession`, `SandboxManager`, native file/archive APIs, and the optional [DeerFlow `SandboxProvider`](deerflow-integration.md) (`sandbox.deerflow:DeerFlowSandboxProvider`).
- **TypeScript SDK (`sdk/typescript/`)**: Package `@shell-echo/sandbox-sdk`. Covers `/instances`, `/composable/*`, and `SandboxViewer`.

---

## 6. Try Interactive Workbench & Real 4-Profile Demos

Launch the live 30fps cloud desktop + GUI Chrome + real `xterm.js` PTY workbench, or run the 4-profile Docker demo (`coding`, `browser`, `desktop`, `full`):

```bash
./examples/demo/run-workbench.sh      # Interactive Web UI at http://127.0.0.1:18888
./examples/demo/run-real-demo.sh all  # Real Docker 4-profile demo with live screenshots
./examples/demo/run-demo.sh           # 5-second zero-Docker demo
```

See the full walkthrough in [`examples/demo/README.md`](../examples/demo/README.md).

---

## 7. Unified Composable Capabilities

Compose peer on-demand slots (`browser`, `desktop`, `vscode`, `jupyter`, or custom `[capabilities.<id>]` plugins) around one Local Workspace. On native Linux local Docker, `vscode` and `jupyter` run with `0/0` idle footprint behind an origin-isolated UDS Web Gateway.

Read the [Composable Capability Layer Guide](composable-capabilities.md) and adapt the starter configs in [`examples/composable/`](../examples/composable/).

---

## 8. Optional Read-Only Fleet Console & Pure Core (`-tags nofleet`)

By default, `fleet.enabled = false` runs pure Sandbox Core with zero console listeners, routes, projection state, or background goroutines.

Preview the optional Solo read-only sanitized console locally (zero-Docker fake runtime with a dedicated `fleet_admin` token):

```bash
./examples/fleet-console/run-solo-fleet-demo.sh
# Open http://127.0.0.1:8088/login and sign in with the printed ephemeral token
```

Build a stripped pure Core binary with zero Fleet Go packages or embedded UI assets:

```bash
go build -tags nofleet -o sandbox .
```

See the [Fleet Console Guide](fleet-console.md) and [`examples/fleet-console/README.md`](../examples/fleet-console/README.md) for UI previews, security boundaries, and read-only API details.

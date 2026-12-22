# Sandboxed Third-Party MCP Server Plugin (`mcp-sandbox`)

Local AI coding agents frequently launch third-party MCP servers (`npx ...`, `uvx ...`) directly on the developer's host with full access to `~/.ssh`, `~/.aws`, browser cookies, and arbitrary outbound network egress.

This `sandbox.capability/v1` plugin runs untrusted third-party MCP servers inside an isolated, non-root (`1000:1000`), read-only rootfs, `--cap-drop ALL`, `NetworkMode=none` (or domain-allowlisted `network_policy_ref`) capability slot with `/mnt/user-data` mounted **read-only by default** (`access.default_mode: view`).

## Quick Start

1. Build the plugin image:
   ```bash
   docker build -t sandbox/mcp-sandbox:local examples/plugins/mcp-sandbox
   ```
2. Validate the manifest with the `sandbox` CLI:
   ```bash
   ./sandbox capability validate examples/plugins/mcp-sandbox/capability.yaml
   ```
3. Point `composable.plugins_dir` in `config.toml` at `examples/plugins`, enable `[capabilities.mcp-sandbox]`, and attach `mcp-sandbox` to any Workspace (`POST /composable/workspaces/:id/slots`).
4. Route outbound SaaS API calls through `internal/egressrelay` so third-party MCP servers never see plaintext API keys or OAuth refresh tokens.

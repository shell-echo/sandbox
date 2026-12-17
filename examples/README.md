# Examples & Starter Templates

[简体中文](README.zh-CN.md)

Ready-to-run demos, starter configurations, and integration examples for `sandbox`.

## Layout

| Path | Purpose |
| :--- | :--- |
| [`demo/`](demo/) | Flagship **30fps Interactive Live Workbench** (with unified Capability Slots panel + opt-in live `/composable/*` bridge), real 4-profile Docker demo, 5-second zero-Docker demo, and Go composable slot demo. See [`demo/README.md`](demo/README.md). |
| [`composable/`](composable/) | Native Linux local Docker `config.example.toml` and end-to-end `curl` walkthrough for `/composable/*` (`coding` + `vscode` / `jupyter`, `If-Match`, one-time Grants, and instant revocation). See [`composable/README.md`](composable/README.md). |
| [`deerflow/`](deerflow/) | Starter `deerflow-config.yaml` and `sandbox-config.toml` for running `sandbox` as a drop-in DeerFlow `SandboxProvider`. See [`docs/deerflow-integration.md`](../docs/deerflow-integration.md). |
| [`mcp-client/`](mcp-client/) | Sample stdio MCP client configuration (`mcp-config.json`) pointing at `cmd/mcp-server`. |
| [`curl-quickstart.sh`](curl-quickstart.sh) | Minimal `/health`, `/instances`, and `/metrics` lifecycle script for local `sandbox serve`. |

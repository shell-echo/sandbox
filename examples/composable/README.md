# Composable Capability Layer Examples (`coding` + `vscode` / `jupyter` / Custom)

[简体中文](README.zh-CN.md)

- [`config.example.toml`](config.example.toml) — Ready-to-adapt `sandbox serve` configuration for native Linux + local rootful Docker enabling on-demand (`0/0`, zero resident containers) `vscode` (`code-server`) and `jupyter` (`JupyterLab`) over isolated UDS + Web Gateway alongside the `coding` baseline.
- [`walkthrough.sh`](walkthrough.sh) — End-to-end `curl` walkthrough: discover capabilities → create a Workspace → hot-attach `vscode` or `jupyter` with `expected_generation` → issue a one-time browser Grant → revoke the Grant (closing active WebSocket & HTTP streams) → detach the slot with `If-Match` → destroy the Workspace cleanly.
- [`python_composable_walkthrough.py`](python_composable_walkthrough.py) — Zero-dependency Python SDK walkthrough (supports `--mock` self-contained mode with `409 Conflict` demo or live `--endpoint` + `--token`).
- [`ts_composable_walkthrough.mjs`](ts_composable_walkthrough.mjs) — Zero-dependency TypeScript/Node SDK walkthrough (supports `--mock` or live `--endpoint` + `--token`).

Full documentation:
- English: [docs/composable-capabilities.md](../../docs/composable-capabilities.md)
- 简体中文: [docs/composable-capabilities.zh-CN.md](../../docs/composable-capabilities.zh-CN.md)

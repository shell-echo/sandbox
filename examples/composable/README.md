# Composable Capability Layer Examples (`coding` + `vscode` / `jupyter` / Custom)

[简体中文](README.zh-CN.md)

- [`config.example.toml`](config.example.toml) — Ready-to-adapt `sandbox serve` configuration for local Docker (native Linux or macOS Docker Desktop in development mode) enabling on-demand (`0/0`, zero resident containers) `vscode` (`code-server`) and `jupyter` (`JupyterLab`) over isolated UDS + Web Gateway, optional `profiles/coding-dev/image` lean CLI base, optional `1920x1080` `profiles/full` live RFB/WebRTC slot, opt-in `[composable.recording]` Seekable VP8 WebM bypass recording template, cross-platform `[composable.egress_gateway]` / `network_policies` templates, and automatic idle plugin slot reclamation (`slot_idle_ttl_seconds` / `slot_idle_protected_capabilities`).
- [`walkthrough.sh`](walkthrough.sh) — End-to-end `curl` walkthrough: discover capabilities → create a Workspace → hot-attach `vscode` or `jupyter` with `expected_generation` → issue a one-time browser Grant → revoke the Grant (closing active WebSocket & HTTP streams) → detach the slot with `If-Match` → destroy the Workspace cleanly.
- [`python_composable_walkthrough.py`](python_composable_walkthrough.py) — Zero-dependency Python SDK plug-and-play walkthrough covering capability discovery, lean `coding` Workspace creation, auto-routed `exec_in_workspace`, Workspace-level stateful Python code interpreter (`create_workspace_code_context` / `execute_workspace_code`), idempotent `ensure_capability`, one-call `auto_attach` browser Grant + revocation, Workspace checkpoint snapshots, and `409 Conflict` stale-generation protection (`--mock` or live `--endpoint` + `--token`).
- [`ts_composable_walkthrough.mjs`](ts_composable_walkthrough.mjs) — Zero-dependency TypeScript/Node SDK plug-and-play walkthrough covering the same 8-step lifecycle (`--mock` or live `--endpoint` + `--token`).

Full documentation:
- English: [docs/composable-capabilities.md](../../docs/composable-capabilities.md)
- 简体中文: [docs/composable-capabilities.zh-CN.md](../../docs/composable-capabilities.zh-CN.md)

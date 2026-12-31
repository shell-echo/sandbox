# Composable Capability Layer Examples

[简体中文](README.zh-CN.md)

Ready-to-run configuration and client walkthroughs for the Local Composable framework (`coding` / `coding-dev` / `full` base + on-demand `vscode`, `jupyter`, and custom capabilities).

## Quick Run (Zero Docker)

```bash
# Zero-dependency Python SDK 8-step walkthrough (mock mode)
python3 examples/composable/python_composable_walkthrough.py --mock

# Zero-dependency TypeScript/Node SDK 8-step walkthrough (mock mode)
node examples/composable/ts_composable_walkthrough.mjs --mock
```

Pass `--endpoint http://127.0.0.1:8080 --token "$SANDBOX_TOKEN"` to run either script against a live `sandbox serve` instance.

## Files

| File | Summary |
| :--- | :--- |
| [`config.example.toml`](config.example.toml) | Local Docker `sandbox serve` config (native Linux or macOS Docker Desktop dev mode) with `0/0` `vscode`/`jupyter`, optional `coding-dev` & `1920x1080` `full` slots, recording, egress policies, and idle reclamation. |
| [`walkthrough.sh`](walkthrough.sh) | End-to-end `curl` lifecycle: discover → create → attach (`expected_generation`) → issue/revoke Grant → detach (`If-Match`) → destroy. |
| [`python_composable_walkthrough.py`](python_composable_walkthrough.py) | Zero-dependency Python SDK 8-step walkthrough (`--mock` or live `--endpoint` + `--token`). |
| [`ts_composable_walkthrough.mjs`](ts_composable_walkthrough.mjs) | Zero-dependency TypeScript/Node SDK 8-step walkthrough (`--mock` or live `--endpoint` + `--token`). |

### What's Covered

- **Config (`config.example.toml`)**: Zero-resident (`0/0`) `vscode` (`code-server`) and `jupyter` (`JupyterLab`) over UDS + Web Gateway, plus optional `profiles/coding-dev/image` and `profiles/full` RFB/WebRTC slots.
  - Also includes `[composable.recording]` VP8 WebM, `[composable.egress_gateway]` / `network_policies`, and automatic idle reclamation (`slot_idle_ttl_seconds` / `slot_idle_protected_capabilities`).
- **SDK walkthroughs (Python & TypeScript)**: Capability discovery, `coding` Workspace creation, `exec_in_workspace`, and stateful Python interpreter (`create_workspace_code_context` / `execute_workspace_code`).
  - Also covers idempotent `ensure_capability`, `auto_attach` Grant + revocation (closing active WS/HTTP streams), checkpoint snapshots, and `409 Conflict` stale-generation protection.

## Documentation

- [Composable Capability Layer Guide (English)](../../docs/composable-capabilities.md)
- [可组合能力层指南（简体中文）](../../docs/composable-capabilities.zh-CN.md)

# SDK Quickstart (Python & TypeScript)

[简体中文](README.zh-CN.md)

Minimal, zero-dependency examples for the Python (`sdk/python/`) and TypeScript (`sdk/typescript/`) SDKs covering instance lifecycle, bounded exec, chunked file transfer, path-traversal confinement, and capability discovery.

## Quick Run (Zero Docker)

Both scripts run out of the box with `--mock` (an in-process mock server):

```bash
# Python SDK
python3 examples/sdk-quickstart/python_quickstart.py --mock

# TypeScript / Node SDK
node examples/sdk-quickstart/typescript_quickstart.mjs --mock
```

## Run Against a Live `sandbox serve`

```bash
# Python SDK
python3 examples/sdk-quickstart/python_quickstart.py --endpoint http://127.0.0.1:8080

# TypeScript / Node SDK
SANDBOX_URL=http://127.0.0.1:8080 node examples/sdk-quickstart/typescript_quickstart.mjs
```

> [!NOTE]
> **Live server prerequisite**: Ensure your container image or volume provides writable `/mnt/user-data/workspace`, `/mnt/user-data/uploads`, and `/mnt/user-data/outputs` owned by the configured workload user.
> See [`examples/deerflow/sandbox-config.toml`](../deerflow/sandbox-config.toml) and [`docs/deerflow-integration.md`](../../docs/deerflow-integration.md).

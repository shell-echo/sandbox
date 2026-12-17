# SDK Quickstart (Python & TypeScript)

[简体中文](README.zh-CN.md)

Minimal, zero-dependency examples demonstrating `sandbox`'s Python (`sdk/python/`) and TypeScript (`sdk/typescript/`) SDKs for instance lifecycle, bounded command execution, chunked file transfer, path-traversal confinement, and capability discovery.

Both scripts support `--mock` (self-contained in-process mock server, zero Docker required) as well as live `--endpoint` execution against `sandbox serve`.

> **Live Server Prerequisite**: For live `--endpoint` runs, ensure the target container image/volume exposes writable `/mnt/user-data/workspace`, `/mnt/user-data/uploads`, and `/mnt/user-data/outputs` directories owned by the configured workload user (see [`examples/deerflow/sandbox-config.toml`](../deerflow/sandbox-config.toml) and [`docs/deerflow-integration.md`](../../docs/deerflow-integration.md)).

## Python Quickstart

```bash
# Self-contained mock run
python3 examples/sdk-quickstart/python_quickstart.py --mock

# Live local sandbox serve
python3 examples/sdk-quickstart/python_quickstart.py --endpoint http://127.0.0.1:8080
```

## TypeScript / Node Quickstart

```bash
# Self-contained mock run
node examples/sdk-quickstart/typescript_quickstart.mjs --mock

# Live local sandbox serve
SANDBOX_URL=http://127.0.0.1:8080 node examples/sdk-quickstart/typescript_quickstart.mjs
```

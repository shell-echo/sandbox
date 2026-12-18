# Flutter Capability Plugin Example (`sandbox.capability/v1`)

This directory is a complete reference third-party capability plugin implementing the [Open Capability Plugin Standard](../../../docs/capability-plugin-standard.md). It demonstrates how any developer can add a custom toolchain (`flutter` + `dart`) with **zero Go code changes**.

## 1. Validate Locally

```bash
go run . capability validate examples/plugins/flutter
```

## 2. Build the Hardened Plugin Image

```bash
docker build -t sandbox/flutter:local examples/plugins/flutter
```

> Note: Because Composable capability slots run with `NetworkMode=none` and `ReadonlyRootfs=true`, pre-bake SDK binaries (and any offline pub cache if desired) into the image and redirect writable caches via `spec.runtime.env` + `spec.runtime.tmpfs`.

## 3. Register & Enable in `sandbox serve`

Point `composable.plugins_dir` to your plugins directory (containing `flutter/capability.yaml`) and explicitly enable `flutter`:

```toml
[composable]
enabled = true
plugins_dir = "/path/to/examples/plugins"
enabled_plugins = ["flutter"]
slot_idle_ttl_seconds = 600
```

You can also hot-reload newly added plugins without restarting `sandbox serve` via `SIGHUP` or `POST /composable/capabilities/reload` (requires `instances:admin` scope).

## 4. Use On-Demand from an Agent / SDK

```python
from sandbox import SandboxClient

client = SandboxClient(endpoint="http://127.0.0.1:8080", api_token="<token>")
ws = client.create_workspace("ws-mobile", ["coding"])

# Lightweight coding slot runs by default; Flutter plugs in automatically on first use!
res = client.exec_in_workspace(ws.id, "flutter --version && flutter test", capability="flutter")
print(res.provided_by, res.auto_attached, res.result.stdout)
```

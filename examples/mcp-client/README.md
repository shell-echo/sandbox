# Native stdio MCP Client Examples

[简体中文](README.zh-CN.md)

Drop-in MCP configuration and a runnable zero-dependency stdio JSON-RPC 2.0 client for `cmd/mcp-server`.

## Quick Run

```bash
# Real cmd/mcp-server backed by an in-process mock backend (zero Docker):
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend

# Live run against sandbox serve:
SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer-token> \
  python3 examples/mcp-client/mcp_stdio_demo.py
```

## Files

- [`mcp-config.json`](mcp-config.json) — Drop-in MCP client config pointing to `go run ./cmd/mcp-server`.
- [`mcp_stdio_demo.py`](mcp_stdio_demo.py) — Python stdio MCP client that spawns `cmd/mcp-server`, runs `initialize`, inspects dynamically discovered `tools/list` (including `/composable/capabilities` auto-discovery), and invokes `tools/call`.

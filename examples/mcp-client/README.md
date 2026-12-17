# Native stdio MCP Client Examples

[简体中文](README.zh-CN.md)

Configuration and runnable stdio JSON-RPC 2.0 client for `cmd/mcp-server`.

- [`mcp-config.json`](mcp-config.json) — Drop-in MCP client config pointing to `go run ./cmd/mcp-server`.
- [`mcp_stdio_demo.py`](mcp_stdio_demo.py) — Zero-dependency Python stdio MCP client that launches `cmd/mcp-server`, performs `initialize`, inspects dynamically discovered `tools/list` (including `/composable/capabilities` auto-discovery), and executes `tools/call`.

## Quick Run (Real `cmd/mcp-server` + Local Mock Backend)

```bash
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend
```

## Live Run Against `sandbox serve`

```bash
SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer-token> \
  python3 examples/mcp-client/mcp_stdio_demo.py
```

# 原生 stdio MCP 客户端示例

[English](README.md)

面向 `cmd/mcp-server` 的客户端配置模板与零依赖 stdio JSON-RPC 2.0 演练脚本。

## 快速运行

```bash
# 真实 cmd/mcp-server + 本地 Mock 后端（零 Docker）：
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend

# 直连本地 sandbox serve：
SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer-token> \
  python3 examples/mcp-client/mcp_stdio_demo.py
```

## 目录文件

- [`mcp-config.json`](mcp-config.json) — 可直接填入 MCP 客户端的标准配置模板（指向 `go run ./cmd/mcp-server`）。
- [`mcp_stdio_demo.py`](mcp_stdio_demo.py) — 零依赖 Python stdio MCP 客户端：拉起 `cmd/mcp-server`，依次执行 `initialize`、`tools/list`（含 `/composable/capabilities` 动态发现）与 `tools/call`。

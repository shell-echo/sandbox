# 原生 stdio MCP 客户端示例

[English](README.md)

提供对接 `cmd/mcp-server` 的客户端配置模板与真实可运行的 stdio JSON-RPC 2.0 演练脚本：

- [`mcp-config.json`](mcp-config.json) — 可直接填入任意 MCP 客户端的配置模板。
- [`mcp_stdio_demo.py`](mcp_stdio_demo.py) — 零依赖 Python stdio MCP 客户端：自动拉起 `cmd/mcp-server`，执行 `initialize`、`tools/list`（直观展示 `/composable/capabilities` 动态工具发现）与 `tools/call`。

## 快速演练（真实 `cmd/mcp-server` + 本地 Mock 后端）

```bash
python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend
```

## 直连真实 `sandbox serve`

```bash
SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer-token> \
  python3 examples/mcp-client/mcp_stdio_demo.py
```

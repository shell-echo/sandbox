# 示例与配置模板（`examples/`）

[English](README.md)

本目录收录开箱即用的交互工作台、零依赖 SDK 演练、AI Agent 框架集成、WebRTC 实时播放器、MCP 客户端与配置模板。

## 示例索引

| 路径 | 演示内容 | 一键体验命令 |
| :--- | :--- | :--- |
| [`demo`](demo/README.zh-CN.md) | 30fps 交互式实时工作台（含能力槽位与 Opt-in `/composable/*` 桥接）、Docker 四形态演示、5 秒零 Docker 演示与 Go 槽位示例。 | `./examples/demo/run-workbench.sh` |
| [`pod-runtime`](pod-runtime/README.zh-CN.md) | 零 Docker Go 演示（UDS 握手、Ed25519 双向验签、`/v1/ext/*`、脚本扩展、正则搜索、增量同步）与自定义 `Dockerfile`。 | `go run ./examples/pod-runtime` |
| [`sdk-quickstart`](sdk-quickstart/README.zh-CN.md) | 零依赖 Python & TypeScript SDK 上手示例（命令执行、分块文件读写、路径穿越拦截、释放清理）。 | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`composable`](composable/README.zh-CN.md) | 本地 Docker `config.example.toml` 及 Python、TypeScript、`curl` `/composable/*` 全链路（`ETag`/`If-Match`、`409` 防护、Grant 与吊销）。 | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](agent-integrations/README.zh-CN.md) | OpenAI Tool-Calling Agent、LangChain `BaseTool` / LangGraph 适配器，以及 Browser（CDP）+ Coding `site_to_markdown` 流水线。 | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](streaming-viewer/README.zh-CN.md) | 零依赖 `SandboxViewer` WebRTC 播放器（Desktop / Browser / Terminal `fromGrant()`、键鼠/中文接管、`403` 吊销与 `.webm` 回放）。 | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](mcp-client/README.zh-CN.md) | 原生 stdio MCP 配置（`mcp-config.json`）与可运行 JSON-RPC 2.0 客户端（`mcp_stdio_demo.py`）。 | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](fleet-console/README.zh-CN.md) | 可选 Solo Fleet Console（零 Docker 元数据/Ops 与 Docker 实时 RFB 3.8 接管、帧预览、WebM 回放）、Enterprise HTTPS 配置与 `-tags nofleet`。 | `./examples/fleet-console/run-docker-fleet-live-demo.sh` |
| [`production-coding`](production-coding/README.zh-CN.md) | 生产四角色 Coding 引导（`sandbox init --profile prod-coding`、`sandbox doctor --strict` 与 `--live` 端到端验证）。 | `./examples/production-coding/run.sh --check` |
| [`deerflow`](deerflow/) | DeerFlow `SandboxProvider` 配置模板（详见[接入指南](../docs/deerflow-integration.zh-CN.md)）。 | 详见接入指南 |
| [`curl-quickstart.sh`](curl-quickstart.sh) | 面向本地 `sandbox serve` 的最简 `/health`、`/instances`、`/metrics` 脚本。 | `./examples/curl-quickstart.sh` |

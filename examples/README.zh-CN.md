# 示例与配置模板（`examples/`）

[English](README.md)

本目录收录开箱即用的交互工作台、零依赖 SDK 演练、AI Agent 框架集成、WebRTC 实时播放器、MCP 客户端与配置模板。

## 目录结构

| 路径 | 用途 | 一键体验命令 |
| :--- | :--- | :--- |
| [`demo`](demo/README.zh-CN.md) | 旗舰 **30fps 交互式实时工作台**（含统一能力槽位面板与 Opt-in 实连 `/composable/*` 桥接）、真实 Docker 四形态演示、5 秒零 Docker 演示与 Go 槽位编排示例。 | `./examples/demo/run-workbench.sh` |
| [`pod-runtime`](pod-runtime/README.zh-CN.md) | 零 Docker 端到端 Go 演示：一次性 UDS 握手、Ed25519 双向验签、自定义 `/v1/ext/*` 路由、只读脚本扩展包热安装、受限正则搜索、跨节点增量同步，以及自定义软件镜像 `Dockerfile` 模板。 | `go run ./examples/pod-runtime` |
| [`sdk-quickstart`](sdk-quickstart/README.zh-CN.md) | 零依赖 Python & TypeScript SDK 极简上手（命令执行、分块文件读写、路径穿越拦截与干净释放）。 | `python3 examples/sdk-quickstart/python_quickstart.py --mock` |
| [`composable`](composable/README.zh-CN.md) | 原生 Linux 本地 Docker `config.example.toml` 及 Python、TypeScript、`curl` `/composable/*` 全链路演练（`ETag`/`If-Match`、`409` 旧代际防护、一次性 Grant 与实时吊销）。 | `python3 examples/composable/python_composable_walkthrough.py --mock` |
| [`agent-integrations`](agent-integrations/README.zh-CN.md) | OpenAI 兼容 Tool-Calling Agent、LangChain `BaseTool` / LangGraph 适配器，以及 Browser（CDP）+ Coding `site_to_markdown` 流水线。 | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`streaming-viewer`](streaming-viewer/README.zh-CN.md) | 零依赖 `SandboxViewer` WebRTC 实时播放器（Desktop / Browser / Terminal `fromGrant()`、键鼠与中文接管控制、`403` 实时吊销与 `.webm` 零转码回放）。 | `python3 examples/streaming-viewer/serve.py` |
| [`mcp-client`](mcp-client/README.zh-CN.md) | 原生 stdio MCP 配置模板（`mcp-config.json`）与真实可运行的 JSON-RPC 2.0 客户端（`mcp_stdio_demo.py`），直观展示 `cmd/mcp-server` 动态能力发现。 | `python3 examples/mcp-client/mcp_stdio_demo.py --mock-backend` |
| [`fleet-console`](fleet-console/README.zh-CN.md) | 可选 Solo Fleet Console（零 Docker 只读与应急操作演示、真实 Docker **实时 RFB 3.8 画面观看、人工接管、按需帧预览与 Seekable WebM 录屏回放**）、Enterprise HTTPS 配置模板与纯净 Core（`-tags nofleet`）指南。 | `./examples/fleet-console/run-docker-fleet-live-demo.sh` |
| [`production-coding`](production-coding/README.zh-CN.md) | 生产四角色 Coding 开箱即用引导（`sandbox init --profile prod-coding` + 角色感知 `sandbox doctor` / `--strict` 门禁 + 真实双进程 `--live` 端到端验证）。 | `./examples/production-coding/run.sh --check` |
| [`deerflow`](deerflow/) | 将 `sandbox` 作为 DeerFlow `SandboxProvider` 后端的 `deerflow-config.yaml` 与 `sandbox-config.toml` 模板。详见 [`docs/deerflow-integration.zh-CN.md`](../docs/deerflow-integration.zh-CN.md)。 | 详见接入指南 |
| [`curl-quickstart.sh`](curl-quickstart.sh) | 面向本地 `sandbox serve` 的最简 `/health`、`/instances`、`/metrics` 快速验证脚本。 | `./examples/curl-quickstart.sh` |

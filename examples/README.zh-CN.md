# 示例与配置模板（`examples/`）

[English](README.md)

本目录收录开箱即用的交互演示、入门配置与框架集成模板。

## 目录结构

| 路径 | 用途 |
| :--- | :--- |
| [`demo/`](demo/) | 旗舰 **30fps 交互式实时工作台**（含统一能力槽位面板与 Opt-in 实连 `/composable/*` 桥接）、真实 Docker 四形态演示、5 秒零 Docker 演示与 Go 槽位编排示例。详见 [`demo/README.zh-CN.md`](demo/README.zh-CN.md)。 |
| [`composable/`](composable/) | 原生 Linux 本地 Docker 下的 `config.example.toml` 配置模板与 `curl` 端到端演练脚本（覆盖 `coding` + `vscode`/`jupyter`、`If-Match`、一次性 Grant 与实时吊销）。详见 [`composable/README.zh-CN.md`](composable/README.zh-CN.md)。 |
| [`deerflow/`](deerflow/) | 将 `sandbox` 作为 DeerFlow `SandboxProvider` 后端的 `deerflow-config.yaml` 与 `sandbox-config.toml` 模板。详见 [`docs/deerflow-integration.zh-CN.md`](../docs/deerflow-integration.zh-CN.md)。 |
| [`mcp-client/`](mcp-client/) | 对接原生 stdio MCP 服务端（`cmd/mcp-server`）的客户端配置样例（`mcp-config.json`）。 |
| [`curl-quickstart.sh`](curl-quickstart.sh) | 面向本地 `sandbox serve` 的最简 `/health`、`/instances`、`/metrics` 快速验证脚本。 |

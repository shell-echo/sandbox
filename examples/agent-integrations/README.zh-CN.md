# AI Agent 框架集成示例

[English](README.md)

展示主流 AI Agent 框架零侵入对接 `sandbox` 的集成模式，涵盖 `/mnt/user-data` 路径隔离与干净资源回收。

## 快速体验（离线自检）

```bash
python3 examples/agent-integrations/openai_tool_agent.py --demo
python3 examples/agent-integrations/langchain_tool.py --demo
python3 examples/agent-integrations/site_to_markdown.py --demo
```

## 示例清单

| 文件 | 集成模式 |
| :--- | :--- |
| [`openai_tool_agent.py`](openai_tool_agent.py) | OpenAI 兼容 Chat Completions Tool-Calling 闭环（`sandbox_exec`、`sandbox_write_file`、`sandbox_read_file`、`sandbox_list_dir`），内置 `/mnt/user-data` 路径穿越拦截。 |
| [`langchain_tool.py`](langchain_tool.py) | LangChain `BaseTool` / LangGraph 工具适配器（`build_sandbox_tools`），直接绑定 `SandboxSession`。 |
| [`site_to_markdown.py`](site_to_markdown.py) | **Browser（CDP）+ Coding** 流水线：经 CDP 抓取渲染后 HTML，转换为 Markdown 与元数据 JSON 并落盘至隔离 `coding` 沙箱的 `/mnt/user-data/outputs/`。 |

**DeerFlow**（`SandboxProvider`）配置与指南见 [`examples/deerflow/`](../deerflow/) 与 [`docs/deerflow-integration.zh-CN.md`](../../docs/deerflow-integration.zh-CN.md)。

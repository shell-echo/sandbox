# AI Agent 框架集成示例

[English](README.md)

展示主流 AI Agent 架构如何零入侵对接 `sandbox`，并在共享工作区 `/mnt/user-data` 下实现路径隔离与干净的资源回收。

## 示例清单

| 文件 | 集成模式 | 离线自检命令 |
| :--- | :--- | :--- |
| [`openai_tool_agent.py`](openai_tool_agent.py) | OpenAI 兼容 Chat Completions Tool-Calling 闭环（`sandbox_exec`、`sandbox_write_file`、`sandbox_read_file`、`sandbox_list_dir`），内置 `/mnt/user-data` 路径穿越拦截。 | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`langchain_tool.py`](langchain_tool.py) | 面向 LangChain `BaseTool` / LangGraph 的工具适配器（`build_sandbox_tools`），直接绑定 `SandboxSession`。 | `python3 examples/agent-integrations/langchain_tool.py --demo` |
| [`site_to_markdown.py`](site_to_markdown.py) | **Browser（CDP）+ Coding** 流水线：通过浏览器 CDP 抓取渲染后 HTML，转换为 Markdown 与结构化 JSON 并写入隔离 `coding` 沙箱的 `/mnt/user-data/outputs/`。 | `python3 examples/agent-integrations/site_to_markdown.py --demo` |

**DeerFlow**（`SandboxProvider`）配置与指南请参阅 [`examples/deerflow/`](../deerflow/) 与 [`docs/deerflow-integration.zh-CN.md`](../../docs/deerflow-integration.zh-CN.md)。

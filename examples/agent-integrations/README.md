# Agent Framework Integrations

[简体中文](README.zh-CN.md)

Drop-in examples connecting popular AI agent frameworks to `sandbox` with strict `/mnt/user-data` confinement and clean teardown.

## Quick Run (Offline Demos)

```bash
python3 examples/agent-integrations/openai_tool_agent.py --demo
python3 examples/agent-integrations/langchain_tool.py --demo
python3 examples/agent-integrations/site_to_markdown.py --demo
```

## Included Patterns

| File | Integration Pattern |
| :--- | :--- |
| [`openai_tool_agent.py`](openai_tool_agent.py) | OpenAI-compatible Chat Completions tool-calling loop (`sandbox_exec`, `sandbox_write_file`, `sandbox_read_file`, `sandbox_list_dir`) with `/mnt/user-data` path confinement. |
| [`langchain_tool.py`](langchain_tool.py) | LangChain `BaseTool` / LangGraph adapter (`build_sandbox_tools`) bound to a `SandboxSession`. |
| [`site_to_markdown.py`](site_to_markdown.py) | **Browser (CDP) + Coding** pipeline: fetches rendered HTML over CDP, converts it to Markdown + metadata JSON, and saves both under `/mnt/user-data/outputs/` in an isolated `coding` sandbox. |

For **DeerFlow** (`SandboxProvider`), see [`examples/deerflow/`](../deerflow/) and [`docs/deerflow-integration.md`](../../docs/deerflow-integration.md).

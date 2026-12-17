# Agent Framework Integrations

[简体中文](README.zh-CN.md)

Drop-in integration patterns showing how popular AI agent architectures connect to `sandbox` with zero-trust workspace confinement and clean lifecycle teardown.

## Examples

| File | Pattern | Offline Demo |
| :--- | :--- | :--- |
| [`openai_tool_agent.py`](openai_tool_agent.py) | OpenAI-compatible Chat Completions tool-calling loop (`sandbox_exec`, `sandbox_write_file`, `sandbox_read_file`, `sandbox_list_dir`) with strict `/mnt/user-data` path confinement. | `python3 examples/agent-integrations/openai_tool_agent.py --demo` |
| [`langchain_tool.py`](langchain_tool.py) | LangChain `BaseTool` / LangGraph tool adapter (`build_sandbox_tools`) bound to a `SandboxSession`. | `python3 examples/agent-integrations/langchain_tool.py --demo` |
| [`site_to_markdown.py`](site_to_markdown.py) | **Browser (CDP) + Coding** pipeline: fetches rendered HTML via a CDP browser endpoint, converts it to Markdown + metadata JSON, and persists both artifacts under `/mnt/user-data/outputs/` in an isolated `coding` sandbox. | `python3 examples/agent-integrations/site_to_markdown.py --demo` |

For **DeerFlow** (`SandboxProvider`), see [`examples/deerflow/`](../deerflow/) and [`docs/deerflow-integration.md`](../../docs/deerflow-integration.md).

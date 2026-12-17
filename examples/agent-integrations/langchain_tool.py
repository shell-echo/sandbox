#!/usr/bin/env python3
"""LangChain / LangGraph BaseTool adapter for shell-echo/sandbox.

Works directly with `langchain_core.tools.BaseTool` when installed, and degrades
cleanly to a lightweight compatible base class for zero-dependency inspection
and `--demo` verification.

Usage:
  # Self-contained verification (no LangChain or Docker required):
  python3 examples/agent-integrations/langchain_tool.py --demo

  # In a LangChain / LangGraph project (add examples/agent-integrations to PYTHONPATH):
  from langchain_tool import build_sandbox_tools
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from sandbox import ExecResult, SandboxManager, SandboxSession, normalize_workspace_path  # noqa: E402

try:
    from langchain_core.tools import BaseTool as _BaseTool  # type: ignore[import-not-found]
    HAS_LANGCHAIN = True
except ImportError:
    HAS_LANGCHAIN = False

    class _BaseTool:  # type: ignore[no-redef]
        """Minimal drop-in fallback when langchain_core is not installed."""

        name: str = ""
        description: str = ""

        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

        def invoke(self, tool_input: Any) -> str:
            if isinstance(tool_input, dict):
                return self._run(**tool_input)
            return self._run(tool_input)


class SandboxExecTool(_BaseTool):
    """Execute a bounded command inside a hardened sandbox session."""

    name: str = "sandbox_exec"
    description: str = (
        "Run a bounded Linux shell command in the isolated sandbox rooted at /mnt/user-data."
    )
    session: Any = None

    def _run(self, command: str, cwd: str = "/mnt/user-data/workspace", timeout_seconds: int = 30) -> str:
        safe_cwd = normalize_workspace_path(cwd)
        res = self.session.exec_raw(command, cwd=safe_cwd, timeout_seconds=timeout_seconds)
        return f"exit_code={res.exit_code}\n{res.stdout}{res.stderr}"


class SandboxWriteFileTool(_BaseTool):
    """Write a text artifact atomically inside /mnt/user-data."""

    name: str = "sandbox_write_file"
    description: str = "Write UTF-8 text to a file under /mnt/user-data/workspace or /mnt/user-data/outputs."
    session: Any = None

    def _run(self, path: str, content: str) -> str:
        safe_path = normalize_workspace_path(path)
        self.session.write_file(safe_path, content)
        return f"wrote {len(content)} chars to {safe_path}"


class SandboxReadFileTool(_BaseTool):
    """Read a text artifact confined under /mnt/user-data."""

    name: str = "sandbox_read_file"
    description: str = "Read UTF-8 text from a file under /mnt/user-data."
    session: Any = None

    def _run(self, path: str) -> str:
        safe_path = normalize_workspace_path(path)
        return self.session.read_file(safe_path)


def build_sandbox_tools(session: SandboxSession | Any) -> list[_BaseTool]:
    """Build a standard LangChain/LangGraph toolset bound to one SandboxSession."""
    return [
        SandboxExecTool(session=session),
        SandboxWriteFileTool(session=session),
        SandboxReadFileTool(session=session),
    ]


class _InMemorySession:
    def __init__(self) -> None:
        self._files: dict[str, str] = {}

    def exec_raw(self, command: str, cwd: str | None = None, timeout_seconds: int = 30) -> ExecResult:
        return ExecResult(stdout=f"[demo cwd={cwd}] ran: {command}\n", stderr="", exit_code=0)

    def write_file(self, path: str, content: str) -> None:
        self._files[path] = content

    def read_file(self, path: str) -> str:
        return self._files[path]


def main() -> None:
    parser = argparse.ArgumentParser(description="LangChain / LangGraph BaseTool adapter for sandbox")
    parser.add_argument("--demo", action="store_true", help="Run self-contained tool verification")
    parser.add_argument("--endpoint", default=os.environ.get("SANDBOX_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--token", default=os.environ.get("SANDBOX_TOKEN", ""))
    args = parser.parse_args()

    if args.demo:
        tools = build_sandbox_tools(_InMemorySession())
        exec_tool, write_tool, read_tool = tools
        print(f"[langchain] loaded {len(tools)} tools (langchain_core installed={HAS_LANGCHAIN})")
        print("[write]", write_tool.invoke({"path": "/mnt/user-data/workspace/hello.py", "content": "print('hi')\n"}))
        print("[read]", repr(read_tool.invoke({"path": "/mnt/user-data/workspace/hello.py"})))
        print("[exec]", exec_tool.invoke({"command": "python3 /mnt/user-data/workspace/hello.py"}).strip())
        return

    mgr = SandboxManager(endpoint=args.endpoint, api_token=args.token or None)
    sid = mgr.acquire(session_key="langchain-demo")
    try:
        session = mgr.get(sid)
        assert session is not None
        exec_tool, write_tool, read_tool = build_sandbox_tools(session)
        print(write_tool.invoke({"path": "/mnt/user-data/workspace/check.py", "content": "print('langchain+sandbox ok')\n"}))
        print(exec_tool.invoke({"command": "python3 /mnt/user-data/workspace/check.py"}))
        print(read_tool.invoke({"path": "/mnt/user-data/workspace/check.py"}))
    finally:
        mgr.release(sid)


if __name__ == "__main__":
    main()

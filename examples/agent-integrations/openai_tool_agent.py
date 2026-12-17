#!/usr/bin/env python3
"""OpenAI-compatible Tool-Calling Agent backed by shell-echo/sandbox (zero external deps).

Demonstrates an LLM tool-calling loop where the model executes code and manages
workspace artifacts safely inside a hardened `sandbox` container via `SandboxManager`
and `SandboxSession`.

Usage:
  # Self-contained offline demo (no API key or Docker required):
  python3 examples/agent-integrations/openai_tool_agent.py --demo

  # Live run against any OpenAI-compatible API + local `sandbox serve`:
  OPENAI_API_KEY="sk-..." OPENAI_BASE_URL="https://api.openai.com/v1" \\
  OPENAI_MODEL="gpt-4o-mini" SANDBOX_URL="http://127.0.0.1:8080" \\
    python3 examples/agent-integrations/openai_tool_agent.py \\
      --prompt "Write a Python script that computes the first 10 Fibonacci numbers and save the JSON report to /mnt/user-data/outputs/fib.json"
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from sandbox import SandboxManager, SandboxSession, normalize_workspace_path  # noqa: E402

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "sandbox_exec",
            "description": "Execute a bounded shell command inside the isolated Linux sandbox.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to execute"},
                    "cwd": {"type": "string", "description": "Working directory under /mnt/user-data"},
                    "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 120},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "sandbox_write_file",
            "description": "Atomically write UTF-8 text to a file confined under /mnt/user-data.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "sandbox_read_file",
            "description": "Read UTF-8 text from a file confined under /mnt/user-data.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "sandbox_list_dir",
            "description": "List files under /mnt/user-data/workspace, uploads, or outputs.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
]


def dispatch_tool(session: Any, name: str, arguments: dict[str, Any]) -> str:
    """Execute one tool call with strict path confinement and bounded errors."""
    try:
        if name == "sandbox_exec":
            cwd = arguments.get("cwd")
            if cwd is not None:
                cwd = normalize_workspace_path(str(cwd))
            res = session.exec_raw(
                str(arguments["command"]),
                cwd=cwd,
                timeout_seconds=int(arguments.get("timeout_seconds", 30)),
            )
            return json.dumps({"exit_code": res.exit_code, "stdout": res.stdout, "stderr": res.stderr})
        if name == "sandbox_write_file":
            path = normalize_workspace_path(str(arguments["path"]))
            session.write_file(path, str(arguments["content"]))
            return json.dumps({"ok": True, "path": path})
        if name == "sandbox_read_file":
            path = normalize_workspace_path(str(arguments["path"]))
            return json.dumps({"ok": True, "path": path, "content": session.read_file(path)})
        if name == "sandbox_list_dir":
            path = normalize_workspace_path(str(arguments["path"]))
            return json.dumps({"ok": True, "entries": session.list_dir(path)})
        return json.dumps({"ok": False, "error": f"unknown tool: {name}"})
    except Exception as exc:
        return json.dumps({"ok": False, "error": str(exc)})


def call_openai_chat(
    *,
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"invalid OPENAI_BASE_URL: {base_url!r}")
    url = f"{base_url.strip().rstrip('/')}/chat/completions"
    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "tools": TOOLS_SCHEMA,
            "tool_choice": "auto",
            "temperature": 0,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    # Never follow HTTP redirects so Authorization headers cannot leak to another origin.
    with _NO_REDIRECT_OPENER.open(req, timeout=60.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


class _DemoSession:
    """In-memory SandboxSession stand-in for offline --demo runs."""

    def __init__(self) -> None:
        self.files: dict[str, str] = {}

    def exec_raw(self, command: str, cwd: str | None = None, timeout_seconds: int = 30) -> Any:
        from sandbox import ExecResult

        if "fib.py" in command:
            fibs = [0, 1]
            while len(fibs) < 10:
                fibs.append(fibs[-1] + fibs[-2])
            self.files["/mnt/user-data/outputs/fib.json"] = json.dumps({"fibonacci": fibs})
            return ExecResult(stdout=f"Wrote {len(fibs)} numbers\n", stderr="", exit_code=0)
        return ExecResult(stdout=f"[demo] {command}\n", stderr="", exit_code=0)

    def write_file(self, path: str, content: str) -> None:
        self.files[normalize_workspace_path(path)] = content

    def read_file(self, path: str) -> str:
        return self.files[normalize_workspace_path(path)]

    def list_dir(self, path: str) -> list[str]:
        root = normalize_workspace_path(path)
        return sorted(p for p in self.files if p == root or p.startswith(root + "/"))


def run_demo() -> None:
    """Run a deterministic 3-turn tool-calling agent loop offline."""
    session = _DemoSession()
    scripted_turns = [
        {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "sandbox_write_file",
                        "arguments": json.dumps(
                            {
                                "path": "/mnt/user-data/workspace/fib.py",
                                "content": "import json\nfibs=[0,1]\nfor _ in range(8): fibs.append(fibs[-1]+fibs[-2])\nopen('/mnt/user-data/outputs/fib.json','w').write(json.dumps({'fibonacci':fibs}))\nprint(f'Wrote {len(fibs)} numbers')\n",
                            }
                        ),
                    },
                },
                {
                    "id": "call_2",
                    "type": "function",
                    "function": {
                        "name": "sandbox_exec",
                        "arguments": json.dumps({"command": "python3 /mnt/user-data/workspace/fib.py", "cwd": "/mnt/user-data/workspace"}),
                    },
                },
            ],
        },
        {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "call_3",
                    "type": "function",
                    "function": {
                        "name": "sandbox_read_file",
                        "arguments": json.dumps({"path": "/mnt/user-data/outputs/fib.json"}),
                    },
                },
                {
                    "id": "call_4",
                    "type": "function",
                    "function": {
                        "name": "sandbox_read_file",
                        "arguments": json.dumps({"path": "/mnt/user-data/workspace/../../etc/passwd"}),
                    },
                },
            ],
        },
        {
            "role": "assistant",
            "content": "Completed in isolated sandbox: generated /mnt/user-data/outputs/fib.json and verified path-traversal confinement.",
        },
    ]

    for step, assistant_msg in enumerate(scripted_turns, start=1):
        tool_calls = assistant_msg.get("tool_calls") or []
        if not tool_calls:
            print(f"[turn {step}] Assistant final answer: {assistant_msg['content']}")
            break
        for tc in tool_calls:
            fn = tc["function"]["name"]
            args = json.loads(tc["function"]["arguments"])
            out = dispatch_tool(session, fn, args)
            print(f"[turn {step}] Tool {fn} -> {out}")


def run_live(args: argparse.Namespace) -> None:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise SystemExit("set OPENAI_API_KEY for live mode (or pass --demo for offline verification)")
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")

    manager = SandboxManager(endpoint=args.endpoint, api_token=args.token)
    sandbox_id = manager.acquire(session_key="openai-tool-agent")
    print(f"[sandbox] Acquired {sandbox_id}")
    try:
        session: SandboxSession | None = manager.get(sandbox_id)
        assert session is not None
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": "You have access to a hardened Linux sandbox rooted at /mnt/user-data. Use the provided tools to write code, run it, and verify outputs.",
            },
            {"role": "user", "content": args.prompt},
        ]
        for turn in range(1, args.max_turns + 1):
            resp = call_openai_chat(base_url=base_url, api_key=api_key, model=model, messages=messages)
            choice = resp["choices"][0]["message"]
            messages.append(choice)
            tool_calls = choice.get("tool_calls") or []
            if not tool_calls:
                print(f"[turn {turn}] Final response:\n{choice.get('content', '')}")
                return
            for tc in tool_calls:
                fn = tc["function"]["name"]
                fn_args = json.loads(tc["function"].get("arguments") or "{}")
                tool_out = dispatch_tool(session, fn, fn_args)
                print(f"[turn {turn}] {fn} -> {tool_out[:200]}")
                messages.append({"role": "tool", "tool_call_id": tc["id"], "content": tool_out})
    finally:
        manager.release(sandbox_id)
        print(f"[sandbox] Released {sandbox_id}")


def main() -> None:
    parser = argparse.ArgumentParser(description="OpenAI-compatible tool-calling agent backed by sandbox")
    parser.add_argument("--demo", action="store_true", help="Run self-contained offline demo")
    parser.add_argument("--endpoint", default=os.environ.get("SANDBOX_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--token", default=os.environ.get("SANDBOX_TOKEN"))
    parser.add_argument("--max-turns", type=int, default=6)
    parser.add_argument(
        "--prompt",
        default="Write a Python script under /mnt/user-data/workspace/fib.py that writes the first 10 Fibonacci numbers to /mnt/user-data/outputs/fib.json, run it, and confirm the output.",
    )
    args = parser.parse_args()
    if args.demo:
        run_demo()
    else:
        run_live(args)


if __name__ == "__main__":
    main()

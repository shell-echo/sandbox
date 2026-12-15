#!/usr/bin/env python3
"""End-to-end Python SDK demo for sandbox-runtime.

Usage:
    PYTHONPATH=sdk/python python3 examples/demo/python_agent_demo.py [endpoint]
"""

from __future__ import annotations

import sys
import urllib.request

from sandbox_runtime import SandboxManager, normalize_workspace_path


def main() -> None:
    endpoint = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    print(f"==> Connecting to sandbox-runtime at {endpoint}")

    # 1. Verify health + W3C traceparent propagation
    req = urllib.request.Request(
        f"{endpoint}/health",
        headers={"Traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        traceparent = resp.headers.get("Traceparent", "")
        print(f"    [health] HTTP {resp.status} | traceparent={traceparent}")

    # 2. Acquire a single-use sandbox session mapped to a logical session key
    manager = SandboxManager(endpoint=endpoint)
    sandbox_id = manager.acquire(session_key="demo-agent-task-01")
    print(f"    [acquire] sandbox_id={sandbox_id}")

    try:
        session = manager.get(sandbox_id)
        assert session is not None

        # 3. Execute a bounded command inside the running sandbox
        output = session.execute_command("echo 'Hello from sandbox-runtime!'")
        print(f"    [exec] {output.strip()}")

        # 4. Write a file into the confined workspace root (/mnt/user-data/workspace)
        session.write_file("/mnt/user-data/workspace/report.txt", "demo report payload\n")
        print("    [write_file] wrote /mnt/user-data/workspace/report.txt")

        # 5. Verify path-traversal confinement rejects escapes outside /mnt/user-data/*
        try:
            normalize_workspace_path("/mnt/user-data/workspace/../../etc/passwd")
            raise AssertionError("expected path escape to be rejected")
        except ValueError as err:
            print(f"    [security] blocked path traversal: {err}")

        # 6. Inspect Prometheus metrics emitted by the server
        with urllib.request.urlopen(f"{endpoint}/metrics", timeout=5) as resp:
            metrics = [
                line
                for line in resp.read().decode("utf-8").splitlines()
                if line and not line.startswith("#")
            ]
            print("    [metrics] " + ", ".join(metrics))
    finally:
        # 7. Stop and destroy the sandbox (strict single-use, zero leftovers)
        manager.release(sandbox_id)
        assert manager.get(sandbox_id) is None
        print(f"    [release] destroyed sandbox_id={sandbox_id} cleanly")

    print("==> Demo completed successfully!")


if __name__ == "__main__":
    main()

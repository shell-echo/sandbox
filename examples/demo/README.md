# Sandbox Runtime Demos / 端到端示例

Two self-contained, zero-dependency demos you can run immediately after cloning the repository.

## 1. End-to-End Agent Session Demo (1 Command)

Builds `sandbox-runtime`, starts a local server, drives the full sandbox lifecycle using the Python SDK (`acquire` → `execute_command` → `write_file` → `metrics` & W3C `traceparent` check → `release`), and tears everything down cleanly:

```bash
./examples/demo/run-demo.sh
```

Or run the Python client directly against an already-running server:

```bash
PYTHONPATH=sdk/python python3 examples/demo/python_agent_demo.py http://127.0.0.1:8080
```

## 2. Composable Workspace Slots + Warm Pool Demo (Go)

Demonstrates `internal/warmpool` + `internal/composable` in action: pre-warmed standby slots, lightweight `coding`-only workspace start, lazy hot-attach of a `browser` slot sharing `/mnt/user-data`, hot-detach to reclaim browser memory without interrupting coding, and clean teardown:

```bash
go run ./examples/demo/go_composable_demo.go
```

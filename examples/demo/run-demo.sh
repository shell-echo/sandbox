#!/usr/bin/env bash
set -euo pipefail

# One-command self-contained demo:
# builds sandbox, runs a temporary local server, executes the Python SDK
# lifecycle demo, and cleans up the binary and process on exit.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PORT="${SANDBOX_DEMO_PORT:-18980}"
GO_BIN="${GO_BIN:-go}"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "==> Building sandbox..."
(cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${TMP_DIR}/sandbox" .)

echo "==> Starting local server on 127.0.0.1:${PORT}..."
SANDBOX_APPLICATION_MODE=development \
SANDBOX_SERVER_API_HOST=127.0.0.1 \
SANDBOX_SERVER_API_PORT="${PORT}" \
  "${TMP_DIR}/sandbox" serve >"${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

if ! curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
  echo "Server failed to become healthy; log:" >&2
  cat "${TMP_DIR}/server.log" >&2
  exit 1
fi

PYTHONPATH="${REPO_ROOT}/sdk/python" \
  python3 "${REPO_ROOT}/examples/demo/python_agent_demo.py" "http://127.0.0.1:${PORT}"

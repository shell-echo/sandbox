#!/usr/bin/env bash
set -euo pipefail

# One-command reproducible 6-dimension infrastructure benchmark for sandbox-runtime.
# Usage:
#   ./benchmarks/run-benchmark.sh [--cold-iters 8] [--warm-size 5] [--exec-iters 25] [--concurrency 5,10]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${SANDBOX_RUNTIME_BENCH_PORT:-18992}"
GO_BIN="${GO_BIN:-go}"
GO_BIN="$(command -v "${GO_BIN}")"
CONTROLLER_ID="bench-$$"
OUT_JSON="${SANDBOX_RUNTIME_BENCH_OUT:-${REPO_ROOT}/benchmarks/results/latest.json}"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required to run the infrastructure benchmark." >&2
  exit 1
fi

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  docker ps -aq --filter "label=io.github.shell-echo.sandbox-runtime.controller-id=${CONTROLLER_ID}" | xargs -r docker rm -f >/dev/null 2>&1 || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT INT TERM

echo "==> Building sandbox-runtime binary..."
BIN="${TMP_DIR}/sandbox-runtime"
(cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${BIN}" .)

DOCKER_HOST_VAL="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"
mkdir -p "${TMP_DIR}/repo"
cat >"${TMP_DIR}/bench.toml" <<EOF
[application]
name = "sandbox-runtime"
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${PORT}

[repository]
driver = "file"

[repository.file]
path = "${TMP_DIR}/repo/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
host = "${DOCKER_HOST_VAL}"
image = "alpine:3.23"
pull_policy = "if_not_present"
memory_bytes = 268435456
nano_cpus = 1000000000
pids_limit = 128
operation_timeout_seconds = 30
pull_timeout_seconds = 180
stop_timeout_seconds = 5
user = "1000:1000"
namespace = "benchmark"
controller_id = "${CONTROLLER_ID}"

[logger]
level = "warn"
EOF

echo "==> Starting sandbox-runtime serve (Docker driver) on 127.0.0.1:${PORT}..."
"${BIN}" serve --config "${TMP_DIR}/bench.toml" >"${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
if ! curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
  cat "${TMP_DIR}/server.log" >&2
  exit 1
fi

GO_BIN="${GO_BIN}" python3 "${REPO_ROOT}/benchmarks/bench_runner.py" \
  --endpoint "http://127.0.0.1:${PORT}" \
  --controller-id "${CONTROLLER_ID}" \
  --output-json "${OUT_JSON}" \
  "$@"

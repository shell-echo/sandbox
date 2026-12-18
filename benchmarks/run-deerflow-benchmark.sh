#!/usr/bin/env bash
# One-command reproducible DeerFlow sandbox compatibility, performance,
# concurrency, zero-leak, and security isolation benchmark.
#
# Starts two isolated local `sandbox serve` instances (legacy /instances with
# sandbox-full:local, and composable with coding-dev + POSIX snapshots + WarmPool),
# runs `benchmarks/deerflow_benchmark.py`, verifies 0 residual benchmark containers
# after graceful server shutdown, and writes both JSON and Markdown reports.
#
# Never inspects or modifies unrelated Docker containers (e.g. redis / mysql).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COLD_ITERS="${COLD_ITERS:-5}"
EXEC_ITERS="${EXEC_ITERS:-20}"
CONCURRENCY="${CONCURRENCY:-4,8}"
AIO_IMAGE="${AIO_IMAGE:-ghcr.io/agent-infra/sandbox:latest}"
INSTANCES_IMAGE="${INSTANCES_IMAGE:-sandbox-full:local}"
COMPOSABLE_IMAGE="${COMPOSABLE_IMAGE:-sandbox/coding-dev:local}"
WARM_MIN_READY="${WARM_MIN_READY:-8}"
WARM_MAX_IDLE="${WARM_MAX_IDLE:-12}"
OUT_JSON="${OUT_JSON:-${REPO_ROOT}/benchmarks/results/deerflow-latest.json}"
OUT_MD="${OUT_MD:-${REPO_ROOT}/docs/deerflow-benchmark-report.zh-CN.md}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cold-iters) COLD_ITERS="$2"; shift 2 ;;
    --exec-iters) EXEC_ITERS="$2"; shift 2 ;;
    --concurrency) CONCURRENCY="$2"; shift 2 ;;
    --aio-image) AIO_IMAGE="$2"; shift 2 ;;
    --output-json) OUT_JSON="$2"; shift 2 ;;
    --output-md) OUT_MD="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

# Detect Docker socket on macOS Docker Desktop if /var/run/docker.sock is absent
if [[ -z "${DOCKER_HOST:-}" && ! -S /var/run/docker.sock && -S "${HOME}/.docker/run/docker.sock" ]]; then
  export DOCKER_HOST="unix://${HOME}/.docker/run/docker.sock"
fi

# Resolve toolchains (honoring mise if installed and env overrides if provided)
GO_MISE_SPEC="${GO_MISE_SPEC:-go@1.26.8}"
PYTHON_MISE_SPEC="${PYTHON_MISE_SPEC:-python@3.15.3}"

run_go() {
  if command -v mise >/dev/null 2>&1 && mise where "${GO_MISE_SPEC}" >/dev/null 2>&1; then
    mise exec "${GO_MISE_SPEC}" -- env -u GOROOT go "$@"
  else
    env -u GOROOT go "$@"
  fi
}

run_python() {
  if command -v mise >/dev/null 2>&1 && mise where "${PYTHON_MISE_SPEC}" >/dev/null 2>&1; then
    PYTHONDONTWRITEBYTECODE=1 mise exec "${PYTHON_MISE_SPEC}" -- python3 -B -W error "$@"
  else
    PYTHONDONTWRITEBYTECODE=1 python3 -B -W error "$@"
  fi
}

# Ensure required local images exist before timing
if ! docker image inspect "${COMPOSABLE_IMAGE}" >/dev/null 2>&1; then
  echo "==> Building ${COMPOSABLE_IMAGE} from profiles/coding-dev/image..."
  docker build -t "${COMPOSABLE_IMAGE}" "${REPO_ROOT}/profiles/coding-dev/image"
fi
if ! docker image inspect "${INSTANCES_IMAGE}" >/dev/null 2>&1; then
  echo "==> Building ${INSTANCES_IMAGE} from profiles/full..."
  docker build -t "${INSTANCES_IMAGE}" "${REPO_ROOT}/profiles/full"
fi
if ! docker image inspect alpine:3.23 >/dev/null 2>&1; then
  echo "==> Pulling alpine:3.23..."
  docker pull alpine:3.23
fi

# For POSIX workspace storage (snapshots), runtime.docker.user and composable.default_workload_user
# must match the controller process euid when running as a non-root host user (e.g. 501:20 on macOS).
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
if [[ "${HOST_UID}" != "0" && "${HOST_GID}" != "0" ]]; then
  COMP_USER="${HOST_UID}:${HOST_GID}"
else
  COMP_USER="1000:1000"
fi
RUN_ID="$$-$(date +%s)"
INST_CTRL="df-bench-inst-${RUN_ID}"
COMP_CTRL="df-bench-comp-${RUN_ID}"

# Use a symlink-free path under repo data/ so macOS Docker Desktop bind mounts & POSIX storage work cleanly
WORK_ROOT="${REPO_ROOT}/data/deerflow-bench-${RUN_ID}"
mkdir -p "${WORK_ROOT}/inst-state" "${WORK_ROOT}/comp-state" "${WORK_ROOT}/comp-posix"
WORK_ROOT="$(run_python -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${WORK_ROOT}")"

INST_PID=""
COMP_PID=""

cleanup() {
  local rc=$?
  set +e
  if [[ -n "${INST_PID}" ]]; then
    kill -TERM "${INST_PID}" 2>/dev/null || true
    wait "${INST_PID}" 2>/dev/null || true
  fi
  if [[ -n "${COMP_PID}" ]]; then
    kill -TERM "${COMP_PID}" 2>/dev/null || true
    wait "${COMP_PID}" 2>/dev/null || true
  fi

  # Verify zero residual containers for our benchmark controller IDs (and force-clean if interrupted)
  local leftover_inst leftover_comp
  leftover_inst="$(docker ps -aq --filter "label=io.github.shell-echo.sandbox.controller-id=${INST_CTRL}" 2>/dev/null || true)"
  leftover_comp="$(docker ps -aq --filter "label=io.github.shell-echo.sandbox.controller-id=${COMP_CTRL}" 2>/dev/null || true)"
  if [[ -n "${leftover_inst}" ]]; then
    echo "WARN: cleaning leftover instances benchmark containers: ${leftover_inst}" >&2
    docker rm -f ${leftover_inst} >/dev/null 2>&1 || true
  fi
  if [[ -n "${leftover_comp}" ]]; then
    echo "WARN: cleaning leftover composable benchmark containers: ${leftover_comp}" >&2
    docker rm -f ${leftover_comp} >/dev/null 2>&1 || true
  fi

  # Clean up temporary benchmark Docker volumes created with prefix df-b-inst-
  local vols
  vols="$(docker volume ls -q --filter "name=^df-b-inst-" 2>/dev/null || true)"
  if [[ -n "${vols}" ]]; then
    docker volume rm -f ${vols} >/dev/null 2>&1 || true
  fi

  rm -rf "${WORK_ROOT}" 2>/dev/null || true
  exit "${rc}"
}
trap cleanup EXIT INT TERM

echo "==> Building sandbox binary into ${WORK_ROOT}/sandbox..."
(cd "${REPO_ROOT}" && run_go build -o "${WORK_ROOT}/sandbox" .)

# Pick two free local TCP ports
read -r INST_PORT COMP_PORT <<<"$(run_python -c '
import socket
ports = []
socks = []
for _ in range(2):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    socks.append(s)
for s in socks:
    s.close()
print(ports[0], ports[1])
')"

# Generate ephemeral bearer token and mode-0600 credentials file for composable server
read -r COMP_TOKEN COMP_SHA256 <<<"$(run_python -c '
import hashlib, secrets
tok = "dfbench-" + secrets.token_hex(24)
print(tok, hashlib.sha256(tok.encode("utf-8")).hexdigest())
')"

AUTH_FILE="${WORK_ROOT}/auth.json"
cat > "${AUTH_FILE}" <<EOF
{
  "version": 1,
  "principals": [
    {
      "subject": "deerflow-bench",
      "tenant_id": "deerflow-bench-tenant",
      "token_sha256": "${COMP_SHA256}",
      "scopes": ["instances:admin", "composable:read", "composable:rw", "composable:grant"]
    }
  ]
}
EOF
chmod 0600 "${AUTH_FILE}"

# Write legacy /instances config (sandbox-full:local)
INST_CFG="${WORK_ROOT}/instances.toml"
cat > "${INST_CFG}" <<EOF
[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${INST_PORT}

[repository]
driver = "file"

[repository.file]
path = "${WORK_ROOT}/inst-state/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
image = "${INSTANCES_IMAGE}"
pull_policy = "never"
memory_bytes = 1073741824
nano_cpus = 2000000000
pids_limit = 512
operation_timeout_seconds = 30
pull_timeout_seconds = 120
stop_timeout_seconds = 5
user = "1000:1000"
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait \$!; done"]
namespace = "df-bench-inst"
controller_id = "${INST_CTRL}"

[logger]
level = "warn"
EOF

# Write composable config (coding-dev + POSIX workspace + snapshots + WarmPool coding-dev-warm + coding)
COMP_CFG="${WORK_ROOT}/composable.toml"
cat > "${COMP_CFG}" <<EOF
[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${COMP_PORT}

[server.api_auth]
mode = "bearer_file"
credentials_file = "${AUTH_FILE}"

[repository]
driver = "file"

[repository.file]
path = "${WORK_ROOT}/comp-state/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
image = "${COMPOSABLE_IMAGE}"
pull_policy = "never"
memory_bytes = 1073741824
nano_cpus = 2000000000
pids_limit = 512
operation_timeout_seconds = 30
pull_timeout_seconds = 120
stop_timeout_seconds = 5
user = "${COMP_USER}"
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait \$!; done"]
namespace = "df-bench-comp"
controller_id = "${COMP_CTRL}"

[runtime.docker.workspace_storage]
mode = "posix"

[runtime.docker.workspace_storage.posix]
root = "${WORK_ROOT}/comp-posix"
require_mount = false

[composable]
enabled = true
default_workload_user = "${COMP_USER}"
max_total_slots = 32
max_total_memory_bytes = 17179869184
max_workspace_slots = 4
max_workspace_memory_bytes = 4294967296

[capabilities.coding-dev]
enabled = true
image = "${COMPOSABLE_IMAGE}"
user = "${COMP_USER}"
workspace_mount_mode = "rw"
warm_min_ready = 0
warm_max_idle = 0

[capabilities.coding-dev-warm]
enabled = true
adapter = "exec"
description = "Pre-warmed stateless coding-dev slot with ephemeral tmpfs /mnt/user-data"
image = "${COMPOSABLE_IMAGE}"
user = "${COMP_USER}"
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait \$!; done"]
working_directory = "/mnt/user-data"
workspace_mount_mode = "none"
memory_bytes = 1073741824
nano_cpus = 2000000000
pids_limit = 512
warm_min_ready = ${WARM_MIN_READY}
warm_max_idle = ${WARM_MAX_IDLE}
warm_max_age_seconds = 300
tmpfs = { "/tmp" = "rw,nosuid,nodev,size=128m,mode=1777", "/home/sandbox/.cache" = "rw,nosuid,nodev,size=256m,mode=0700", "/mnt/user-data" = "rw,nosuid,nodev,size=256m,mode=0770" }

[capabilities.coding]
enabled = true
user = "${COMP_USER}"
warm_min_ready = 0
warm_max_idle = 0

[logger]
level = "warn"
EOF

wait_health() {
  local url="$1"
  local log_file="$2"
  for _ in $(seq 1 60); do
    if curl -fsS "${url}/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "Server at ${url} failed to become healthy. Logs:" >&2
  cat "${log_file}" >&2 || true
  return 1
}

echo "==> Starting legacy /instances server on 127.0.0.1:${INST_PORT}..."
"${WORK_ROOT}/sandbox" serve --config "${INST_CFG}" >"${WORK_ROOT}/inst.log" 2>&1 &
INST_PID=$!
wait_health "http://127.0.0.1:${INST_PORT}" "${WORK_ROOT}/inst.log"

echo "==> Starting composable server on 127.0.0.1:${COMP_PORT}..."
"${WORK_ROOT}/sandbox" serve --config "${COMP_CFG}" >"${WORK_ROOT}/comp.log" 2>&1 &
COMP_PID=$!
wait_health "http://127.0.0.1:${COMP_PORT}" "${WORK_ROOT}/comp.log"

echo "==> Running DeerFlow verification & benchmark suite..."
run_python "${REPO_ROOT}/benchmarks/deerflow_benchmark.py" \
  --instances-endpoint "http://127.0.0.1:${INST_PORT}" \
  --instances-controller-id "${INST_CTRL}" \
  --instances-image "${INSTANCES_IMAGE}" \
  --composable-endpoint "http://127.0.0.1:${COMP_PORT}" \
  --composable-token "${COMP_TOKEN}" \
  --composable-controller-id "${COMP_CTRL}" \
  --composable-image "${COMPOSABLE_IMAGE}" \
  --composable-user "${COMP_USER}" \
  --warm-min-ready "${WARM_MIN_READY}" \
  --warm-max-idle "${WARM_MAX_IDLE}" \
  --aio-image "${AIO_IMAGE}" \
  --cold-iters "${COLD_ITERS}" \
  --exec-iters "${EXEC_ITERS}" \
  --concurrency "${CONCURRENCY}" \
  --output-json "${OUT_JSON}" \
  --output-md "${OUT_MD}"

# Explicitly verify graceful shutdown drains WarmPool + all containers to 0
echo "==> Verifying graceful server shutdown drains all WarmPool and slot containers to 0..."
kill -TERM "${INST_PID}" "${COMP_PID}"
wait "${INST_PID}" 2>/dev/null || true
wait "${COMP_PID}" 2>/dev/null || true
INST_PID=""
COMP_PID=""

POST_INST="$(docker ps -aq --filter "label=io.github.shell-echo.sandbox.controller-id=${INST_CTRL}" | wc -l | tr -d ' ')"
POST_COMP="$(docker ps -aq --filter "label=io.github.shell-echo.sandbox.controller-id=${COMP_CTRL}" | wc -l | tr -d ' ')"
echo "==> Post-shutdown residual containers: instances=${POST_INST}, composable=${POST_COMP}"
if [[ "${POST_INST}" != "0" || "${POST_COMP}" != "0" ]]; then
  echo "ERROR: non-zero residual containers after graceful shutdown!" >&2
  exit 1
fi

#!/usr/bin/env bash
set -euo pipefail

# Interactive Sandbox Runtime Live Workbench Launcher
# Starts:
#   1. Real `sandbox-runtime serve` (Docker driver) + non-root read-only Coding container
#   2. Hardened `sandbox-runtime-workbench:local` container (non-root 1000:1000, cap-drop=ALL,
#      custom chromium-seccomp.json) hosting Chromium CDP + Xvfb/Openbox/GUI apps + Portal
#   3. Shared Docker volume mounted at `/mnt/user-data` across both containers (zero-copy)
#   4. Interactive Web Workbench UI on http://127.0.0.1:18888
#
# Usage:
#   ./examples/demo/run-workbench.sh

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WB_DIR="${REPO_ROOT}/examples/demo/workbench"
RUNTIME_PORT="${SANDBOX_RUNTIME_WB_API_PORT:-18986}"
CDP_PORT="${SANDBOX_RUNTIME_WB_CDP_PORT:-19226}"
UI_PORT="${SANDBOX_RUNTIME_WB_UI_PORT:-18888}"
GO_BIN="${GO_BIN:-go}"
VOL_NAME="sandbox-runtime-wb-vol-$$"
WB_CONTAINER="sandbox-runtime-wb-$$"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
CODING_ID=""

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required to run the interactive workbench." >&2
  exit 1
fi

cleanup() {
  echo
  echo "==> Shutting down Sandbox Runtime Live Workbench..."
  if [[ -n "${CODING_ID}" ]]; then
    curl -fsS -X POST "http://127.0.0.1:${RUNTIME_PORT}/instances/${CODING_ID}/stop" >/dev/null 2>&1 || true
    curl -fsS -X DELETE "http://127.0.0.1:${RUNTIME_PORT}/instances/${CODING_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  docker rm -f "${WB_CONTAINER}" >/dev/null 2>&1 || true
  docker volume rm -f "${VOL_NAME}" >/dev/null 2>&1 || true
  rm -rf "${TMP_DIR}"
  echo "==> Clean exit."
}
trap cleanup EXIT INT TERM

# 1. Ensure images exist (profiles/full -> workbench)
if ! docker image inspect sandbox-runtime-full:local >/dev/null 2>&1; then
  echo "==> Building base full image (sandbox-runtime-full:local)..."
  docker build -t sandbox-runtime-full:local "${REPO_ROOT}/profiles/full"
fi
if ! docker image inspect sandbox-runtime-workbench:local >/dev/null 2>&1; then
  echo "==> Building interactive workbench image (sandbox-runtime-workbench:local)..."
  docker build -t sandbox-runtime-workbench:local -f "${WB_DIR}/Dockerfile.workbench" "${WB_DIR}"
fi

# 2. Create shared Docker volume (/mnt/user-data) with uid/gid 1000:1000
echo "==> Creating shared /mnt/user-data Docker volume (${VOL_NAME})..."
docker volume create "${VOL_NAME}" >/dev/null
docker run --rm -v "${VOL_NAME}:/mnt/user-data" alpine:3.23 sh -c \
  'mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs && chown -R 1000:1000 /mnt/user-data'

# 3. Build & start real sandbox-runtime serve (Docker driver)
echo "==> Building sandbox-runtime binary..."
BIN="${TMP_DIR}/sandbox-runtime"
(cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${BIN}" .)

DOCKER_HOST_VAL="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"
mkdir -p "${TMP_DIR}/repo"
cat >"${TMP_DIR}/runtime.toml" <<EOF
[application]
name = "sandbox-runtime"
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${RUNTIME_PORT}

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
namespace = "workbench"
controller_id = "workbench-coding"

[logger]
level = "info"
EOF

echo "==> Starting sandbox-runtime serve (Docker driver) on 127.0.0.1:${RUNTIME_PORT}..."
"${BIN}" serve --config "${TMP_DIR}/runtime.toml" >"${TMP_DIR}/runtime.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${RUNTIME_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
if ! curl -fsS "http://127.0.0.1:${RUNTIME_PORT}/health" >/dev/null 2>&1; then
  cat "${TMP_DIR}/runtime.log" >&2
  exit 1
fi

# 4. Provision & start real Coding instance attached to shared volume
CODING_ID="$(PYTHONPATH="${REPO_ROOT}/sdk/python" python3 - "http://127.0.0.1:${RUNTIME_PORT}" "${VOL_NAME}" <<'PY'
import sys
from sandbox_runtime import SandboxRuntimeClient
client = SandboxRuntimeClient(endpoint=sys.argv[1])
created = client.create_instance({
    "name": "workbench-coding-slot",
    "workload": "shell",
    "workspace_volume": sys.argv[2],
})
sid = created["data"]["id"]
client.start_instance(sid)
print(sid)
PY
)"
echo "==> Coding slot live: ${CODING_ID} (non-root 1000:1000, read-only rootfs)"

# 5. Start hardened Workbench container (Chromium CDP + Xvfb + Openbox + Portal)
SECCOMP="${REPO_ROOT}/profiles/browser/image/chromium-seccomp.json"
echo "==> Starting hardened Workbench container (${WB_CONTAINER}, Chromium CDP + X11 Desktop)..."
docker run -d --name "${WB_CONTAINER}" \
  --user 1000:1000 \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --security-opt "seccomp=${SECCOMP}" \
  --memory 2g \
  --cpus 2 \
  --pids-limit 512 \
  --tmpfs /tmp:rw,nosuid,nodev,size=256m \
  -p "127.0.0.1:${CDP_PORT}:9222" \
  -e HOME=/tmp \
  -e XDG_CONFIG_HOME=/tmp/.config \
  -e XDG_CACHE_HOME=/tmp/.cache \
  -e DISPLAY=:99 \
  -v "${VOL_NAME}:/mnt/user-data" \
  -v "${WB_DIR}/portal_app.py:/opt/workbench/portal_app.py:ro" \
  --entrypoint /bin/bash \
  sandbox-runtime-workbench:local -lc '
    set -euo pipefail
    Xvfb :99 -screen 0 1280x720x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
    sleep 0.8
    openbox >/tmp/openbox.log 2>&1 &
    sleep 0.5
    xsetroot -display :99 -solid "#0f172a" || true
    python3 /opt/workbench/portal_app.py >/tmp/portal.log 2>&1 &
    socat TCP4-LISTEN:9222,fork,reuseaddr TCP4:127.0.0.1:9223 >/tmp/socat.log 2>&1 &
    exec /headless-shell/headless-shell \
      --disable-gpu --disable-dev-shm-usage \
      --remote-debugging-port=9223 --remote-allow-origins=* \
      --window-size=1280,720 about:blank
  ' >/dev/null

echo "==> Launching Interactive Workbench UI at http://127.0.0.1:${UI_PORT}"
echo "    Press Ctrl+C to stop and cleanly tear down all sandbox containers."
echo

SANDBOX_RUNTIME_ENDPOINT="http://127.0.0.1:${RUNTIME_PORT}" \
CODING_INSTANCE_ID="${CODING_ID}" \
WORKBENCH_CONTAINER="${WB_CONTAINER}" \
BROWSER_CDP_URL="http://127.0.0.1:${CDP_PORT}" \
SHARED_VOLUME="${VOL_NAME}" \
WORKBENCH_PORT="${UI_PORT}" \
python3 "${WB_DIR}/server.py"

#!/usr/bin/env bash
set -euo pipefail

# Sandbox Interactive Live Workbench Launcher
#
# Starts a real, hardened 30fps cloud computer + full GUI Chromium + PTY terminal:
#   1. Real `sandbox serve` (Docker driver) + non-root read-only Coding slot
#   2. Hardened `sandbox-workbench:local` container (UID 1000:1000, cap-drop=ALL,
#      no-new-privileges, custom chromium-seccomp.json) running:
#        - TigerVNC (Xvnc :99, native 30-60fps RFB + dynamic RandR resize)
#        - Modern XFCE4 desktop (xfwm4, xfce4-panel, xfdesktop4, mousepad, thunar, terminal)
#        - Real Full GUI Chromium 156 with simultaneous CDP (Agent & Human share one browser!)
#        - Official noVNC + websockify on 127.0.0.1:16080
#        - Real Linux PTY WebSocket server (`xterm.js`) on 127.0.0.1:17681
#   3. Shared `/mnt/user-data` Docker volume across Coding & Full/Desktop containers
#   4. Clean shadcn/ui Interactive Workbench UI at http://127.0.0.1:18888

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WB_DIR="${REPO_ROOT}/examples/demo/workbench"
RUNTIME_PORT="${SANDBOX_WB_API_PORT:-18986}"
CDP_PORT="${SANDBOX_WB_CDP_PORT:-19226}"
VNC_PORT="${SANDBOX_WB_VNC_PORT:-16080}"
PTY_PORT="${SANDBOX_WB_PTY_PORT:-17681}"
UI_PORT="${SANDBOX_WB_UI_PORT:-18888}"
WB_GEOMETRY="${SANDBOX_WB_GEOMETRY:-1920x1080}"
GO_BIN="${GO_BIN:-go}"
VOL_NAME="sandbox-wb-vol-$$"
WB_CONTAINER="sandbox-wb-$$"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
CODING_ID=""

if [[ ! "${WB_GEOMETRY}" =~ ^([0-9]{3,4})x([0-9]{3,4})$ ]]; then
  echo "ERROR: SANDBOX_WB_GEOMETRY must be WIDTHxHEIGHT (e.g. 1920x1080 or 1280x720), got '${WB_GEOMETRY}'." >&2
  exit 2
fi
WB_WIDTH="${BASH_REMATCH[1]}"
WB_HEIGHT="${BASH_REMATCH[2]}"
if (( WB_WIDTH < 800 || WB_WIDTH > 3840 || WB_HEIGHT < 600 || WB_HEIGHT > 2160 )); then
  echo "ERROR: SANDBOX_WB_GEOMETRY out of safe bounds (800..3840 x 600..2160): '${WB_GEOMETRY}'." >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required to run the interactive workbench." >&2
  exit 1
fi

cleanup() {
  echo
  echo "==> Shutting down Sandbox Interactive Workbench..."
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
if ! docker image inspect sandbox-full:local >/dev/null 2>&1; then
  echo "==> Building base full image (sandbox-full:local)..."
  docker build -t sandbox-full:local "${REPO_ROOT}/profiles/full"
fi
if ! docker image inspect sandbox-workbench:local >/dev/null 2>&1; then
  echo "==> Building XFCE + Full Chromium + TigerVNC + noVNC + xterm.js image..."
  docker build -t sandbox-workbench:local -f "${WB_DIR}/Dockerfile.workbench" "${WB_DIR}"
fi

# 2. Create shared Docker volume (/mnt/user-data) with uid/gid 1000:1000
echo "==> Creating shared /mnt/user-data Docker volume (${VOL_NAME})..."
docker volume create "${VOL_NAME}" >/dev/null
docker run --rm -v "${VOL_NAME}:/mnt/user-data" alpine:3.23 sh -c \
  'mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs && chown -R 1000:1000 /mnt/user-data'

# 3. Build & start real sandbox serve (Docker driver)
echo "==> Building sandbox binary..."
BIN="${TMP_DIR}/sandbox"
(cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${BIN}" .)

DOCKER_HOST_VAL="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"
mkdir -p "${TMP_DIR}/repo"
cat >"${TMP_DIR}/runtime.toml" <<EOF
[application]
name = "sandbox"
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

echo "==> Starting sandbox serve (Docker driver) on 127.0.0.1:${RUNTIME_PORT}..."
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
from sandbox import SandboxClient
client = SandboxClient(endpoint=sys.argv[1])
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

# 5. Start hardened 30fps XFCE4 + Full GUI Chromium + TigerVNC + noVNC + PTY container
SECCOMP="${REPO_ROOT}/profiles/browser/image/chromium-seccomp.json"
PTY_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
PTY_ALLOWED_ORIGINS="http://127.0.0.1:${UI_PORT},http://localhost:${UI_PORT},http://[::1]:${UI_PORT}"
echo "==> Starting hardened Workbench container (${WB_CONTAINER}, 30fps TigerVNC ${WB_GEOMETRY} + XFCE4 + Full Chromium + PTY)..."
docker run -d --name "${WB_CONTAINER}" \
  --user 1000:1000 \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --security-opt "seccomp=${SECCOMP}" \
  --memory 3g \
  --cpus 2 \
  --pids-limit 512 \
  --shm-size 512m \
  --tmpfs /tmp:rw,nosuid,nodev,size=256m \
  -p "127.0.0.1:${CDP_PORT}:9222" \
  -p "127.0.0.1:${VNC_PORT}:6080" \
  -p "127.0.0.1:${PTY_PORT}:7681" \
  -e HOME=/home/sandbox \
  -e DISPLAY=:99 \
  -e WORKBENCH_GEOMETRY="${WB_GEOMETRY}" \
  -e XDG_RUNTIME_DIR=/tmp/xdg-runtime \
  -e PTY_TOKEN="${PTY_TOKEN}" \
  -e PTY_ALLOWED_ORIGINS="${PTY_ALLOWED_ORIGINS}" \
  -v "${VOL_NAME}:/mnt/user-data" \
  -v "${WB_DIR}/portal_app.py:/opt/workbench/portal_app.py:ro" \
  -v "${WB_DIR}/pty_server.py:/opt/workbench/pty_server.py:ro" \
  -v "${WB_DIR}/vnc_embed.html:/usr/share/novnc/embed.html:ro" \
  --entrypoint /bin/bash \
  sandbox-workbench:local -lc '
    set -euo pipefail
    mkdir -p /tmp/xdg-runtime /tmp/chrome-profile && chmod 700 /tmp/xdg-runtime

    start_desktop() {
      rm -f /tmp/.X99-lock /tmp/.X11-unix/X99
      # 1. Native 30-60fps TigerVNC X11 display server.
      #    Disable SetDesktopSize (-AcceptSetDesktopSize=0) to avoid TigerVNC 1.15
      #    getRenderedCursor() segfault on concurrent/dock resize events; noVNC uses
      #    smooth client-side scaleViewport instead.
      Xvnc :99 -geometry "${WORKBENCH_GEOMETRY:-1920x1080}" -depth 24 -rfbport 5900 -SecurityTypes None \
        -localhost yes -AlwaysShared=1 -AcceptSetDesktopSize=0 -nolisten tcp >/tmp/xvnc.log 2>&1 &
      XVNC_PID=$!
      sleep 1.0

      # 2. Modern lightweight XFCE4 desktop (neutral Zinc backdrop)
      xsetroot -display :99 -solid "#e4e4e7" || true
      dbus-launch --exit-with-session xfwm4 >/tmp/xfwm4.log 2>&1 &
      sleep 0.4
      xfce4-panel >/tmp/xfce4-panel.log 2>&1 &
    }

    start_desktop

    # 3. WebSocket RFB bridge (noVNC) + Real Linux PTY WebSocket + In-sandbox Portal
    websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/tmp/websockify.log 2>&1 &
    python3 /opt/workbench/pty_server.py >/tmp/pty.log 2>&1 &
    python3 /opt/workbench/portal_app.py >/tmp/portal.log 2>&1 &
    socat TCP4-LISTEN:9222,fork,reuseaddr TCP4:127.0.0.1:9223 >/tmp/socat.log 2>&1 &

    sleep 0.6

    # 4. Launch Real Full GUI Chromium 156 in background (NOT PID 1!) so closing
    #    the Chrome window NEVER kills Xvnc / XFCE / noVNC / PTY or causes reconnect flicker.
    chromium \
      --user-data-dir=/tmp/chrome-profile \
      --no-first-run \
      --no-default-browser-check \
      --disable-gpu \
      --disable-software-rasterizer \
      --disable-dev-shm-usage \
      --remote-debugging-port=9223 \
      --remote-allow-origins=* \
      --start-maximized \
      http://127.0.0.1:18090/portal >/tmp/chromium.log 2>&1 &

    # Supervise Xvnc cleanly until SIGTERM (never auto-relaunch Chrome if closed by user)
    trap "exit 0" TERM INT
    while true; do
      if ! kill -0 "${XVNC_PID}" 2>/dev/null; then
        start_desktop
      fi
      sleep 2 &
      wait $!
    done
  ' >/dev/null

echo "==> Launching shadcn/ui Interactive Workbench at http://127.0.0.1:${UI_PORT}"
echo "    Press Ctrl+C to stop and cleanly tear down all sandbox containers."
echo

SANDBOX_ENDPOINT="http://127.0.0.1:${RUNTIME_PORT}" \
CODING_INSTANCE_ID="${CODING_ID}" \
WORKBENCH_CONTAINER="${WB_CONTAINER}" \
BROWSER_CDP_URL="http://127.0.0.1:${CDP_PORT}" \
VNC_EMBED_URL="http://127.0.0.1:${VNC_PORT}/embed.html" \
PTY_WS_URL="ws://127.0.0.1:${PTY_PORT}/?token=${PTY_TOKEN}" \
SHARED_VOLUME="${VOL_NAME}" \
WORKBENCH_PORT="${UI_PORT}" \
python3 "${WB_DIR}/server.py"

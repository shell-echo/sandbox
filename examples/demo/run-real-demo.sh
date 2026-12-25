#!/usr/bin/env bash
set -euo pipefail

# Real Docker end-to-end demo covering all 4 sandbox profiles:
#   coding  - Real `sandbox serve` + Docker driver + Python SDK (/instances + /exec + RO rootfs + shared volume)
#   browser - Real Chromium headless-shell with custom chromium-seccomp.json rendering a live PNG screenshot
#   desktop - Real Xvfb + Openbox + FFmpeg virtual X11 desktop capturing a live framebuffer PNG
#   full    - Real `profiles/full/Dockerfile` composite image (Python + Node + Chromium + Xvfb/Openbox/FFmpeg)
#   all     - Runs all 4 profiles sequentially + proves zero-copy shared /mnt/user-data volume across slots
#
# Usage:
#   ./examples/demo/run-real-demo.sh [coding|browser|desktop|full|all]

MODE="${1:-all}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${SANDBOX_DEMO_OUT:-${REPO_ROOT}/demo-artifacts}"
PORT="${SANDBOX_DEMO_PORT:-18982}"
CDP_PORT="${SANDBOX_DEMO_CDP_PORT:-19222}"
GO_BIN="${GO_BIN:-go}"
VOL_NAME="sandbox-demo-vol-$$"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
DEMO_CONTAINERS=()

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required for real profile demos." >&2
  exit 1
fi

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  for c in "${DEMO_CONTAINERS[@]:-}"; do
    [[ -n "${c}" ]] && docker rm -f "${c}" >/dev/null 2>&1 || true
  done
  docker volume rm -f "${VOL_NAME}" >/dev/null 2>&1 || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

mkdir -p "${OUT_DIR}"

init_shared_volume() {
  if docker volume inspect "${VOL_NAME}" >/dev/null 2>&1; then
    return
  fi
  echo "==> Preparing shared Workspace volume (${VOL_NAME}) with uid/gid 1000:1000..."
  docker volume create "${VOL_NAME}" >/dev/null
  docker run --rm -v "${VOL_NAME}:/mnt/user-data" alpine:3.23 sh -c \
    'mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs && chown -R 1000:1000 /mnt/user-data'
}

export_artifacts() {
  echo "==> Exporting artifacts from shared volume to ${OUT_DIR}/ ..."
  docker run --rm \
    -v "${VOL_NAME}:/src:ro" \
    -v "${OUT_DIR}:/dst" \
    alpine:3.23 sh -c 'cp -R /src/outputs/. /dst/ 2>/dev/null || true; cp -R /src/workspace/. /dst/ 2>/dev/null || true'
}

demo_coding() {
  echo
  echo "============================================================"
  echo " [1/4] REAL CODING PROFILE (sandbox serve + Docker)"
  echo "============================================================"
  init_shared_volume

  local bin="${TMP_DIR}/sandbox"
  local cfg="${TMP_DIR}/coding-docker.toml"
  local data_dir="${TMP_DIR}/repo"
  mkdir -p "${data_dir}"

  echo "--> Building sandbox binary..."
  (cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${bin}" .)

  local docker_host="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"

  cat >"${cfg}" <<EOF
[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${PORT}

[repository]
driver = "file"

[repository.file]
path = "${data_dir}/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
host = "${docker_host}"
image = "alpine:3.23"
pull_policy = "if_not_present"
memory_bytes = 268435456
nano_cpus = 1000000000
pids_limit = 128
operation_timeout_seconds = 30
pull_timeout_seconds = 180
stop_timeout_seconds = 5
user = "1000:1000"
namespace = "demo"
controller_id = "demo-coding"

[logger]
level = "info"
EOF

  echo "--> Starting sandbox serve (Docker driver) on 127.0.0.1:${PORT}..."
  "${bin}" serve --config "${cfg}" >"${TMP_DIR}/server.log" 2>&1 &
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

  PYTHONPATH="${REPO_ROOT}/sdk/python" python3 - "http://127.0.0.1:${PORT}" "${VOL_NAME}" <<'PY'
import sys
from sandbox import SandboxClient, SandboxSession

endpoint, vol_name = sys.argv[1], sys.argv[2]
client = SandboxClient(endpoint=endpoint)

created = client.create_instance({
    "name": "real-coding-demo",
    "workload": "shell",
    "workspace_volume": vol_name,
})
sid = created["data"]["id"]
print(f"    [created] id={sid} (shared volume={vol_name})")
try:
    client.start_instance(sid)
    session = SandboxSession(sid, client)

    print("    [exec id/uname] " + session.execute_command("id && uname -srm").strip().replace("\n", " | "))
    ro_check = session.execute_command("touch /ro-probe 2>&1 || echo READ_ONLY_ROOTFS_ENFORCED")
    print("    [security ro-rootfs] " + ro_check.strip().splitlines()[-1])

    session.write_file("/mnt/user-data/workspace/coding-demo.txt", "Written by real Docker Coding container (uid 1000)\n")
    content = session.read_file("/mnt/user-data/workspace/coding-demo.txt").strip()
    print(f"    [workspace readback] {content}")
finally:
    client.stop_instance(sid)
    client.remove_instance(sid)
    print(f"    [cleanup] stopped & removed real Docker container {sid}")
PY

  kill "${SERVER_PID}" 2>/dev/null || true
  wait "${SERVER_PID}" 2>/dev/null || true
  SERVER_PID=""
}

demo_browser() {
  echo
  echo "============================================================"
  echo " [2/4] REAL BROWSER PROFILE (Chromium CDP + Custom Seccomp)"
  echo "============================================================"
  init_shared_volume

  local seccomp="${REPO_ROOT}/profiles/browser/image/chromium-seccomp.json"
  local cname="sandbox-demo-browser-$$"
  DEMO_CONTAINERS+=("${cname}")

  cat >"${TMP_DIR}/browser-page.html" <<'HTML'
<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>Sandbox · Browser Profile</title>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "DejaVu Sans", sans-serif; background: #fafafa; color: #09090b; display: flex; align-items: center; justify-content: center; height: 100vh; }
    .card { background: #ffffff; border: 1px solid #e4e4e7; border-radius: 12px; padding: 40px 56px; max-width: 780px; box-shadow: 0 1px 3px rgba(9,9,11,0.06); }
    .badge { display: inline-block; background: #18181b; color: #fafafa; padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; letter-spacing: 0.04em; }
    h1 { margin: 18px 0 10px; font-size: 32px; color: #09090b; letter-spacing: -0.02em; }
    p { color: #3f3f46; font-size: 17px; line-height: 1.6; }
    .meta { margin-top: 24px; padding-top: 16px; border-top: 1px solid #e4e4e7; font-family: monospace; font-size: 13px; color: #71717a; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">SANDBOX · BROWSER PROFILE</span>
    <h1>Real Chromium CDP Render</h1>
    <p>Driven over live Chrome DevTools Protocol (<code>Page.navigate</code> + <code>Runtime.evaluate</code> + <code>Page.captureScreenshot</code>) inside a non-root (1000:1000) Linux container with <code>cap-drop=ALL</code> and custom <code>chromium-seccomp.json</code>.</p>
    <div class="meta">Output: /mnt/user-data/outputs/browser-demo.png · Zero-copy shared with Coding Slot</div>
  </div>
</body>
</html>
HTML

  # Copy HTML into shared volume
  docker run --rm -v "${VOL_NAME}:/mnt/user-data" -v "${TMP_DIR}/browser-page.html:/in.html:ro" alpine:3.23 \
    sh -c 'cp /in.html /mnt/user-data/workspace/browser-page.html && chown 1000:1000 /mnt/user-data/workspace/browser-page.html'

  echo "--> Starting hardened chromedp/headless-shell (custom chromium-seccomp.json, CDP on 127.0.0.1:${CDP_PORT})..."
  docker run -d --name "${cname}" \
    --user 1000:1000 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --security-opt "seccomp=${seccomp}" \
    --memory 1g \
    --cpus 1 \
    --pids-limit 256 \
    --tmpfs /tmp:rw,nosuid,nodev,size=128m \
    -p "127.0.0.1:${CDP_PORT}:9222" \
    -e HOME=/tmp \
    -e XDG_CONFIG_HOME=/tmp/.config \
    -e XDG_CACHE_HOME=/tmp/.cache \
    -v "${VOL_NAME}:/mnt/user-data" \
    --entrypoint /bin/sh \
    docker.io/chromedp/headless-shell:latest \
    -c 'socat TCP4-LISTEN:9222,fork,reuseaddr TCP4:127.0.0.1:9223 & exec /headless-shell/headless-shell --disable-gpu --disable-dev-shm-usage --remote-debugging-port=9223 --remote-allow-origins=* --window-size=1280,720 about:blank' >/dev/null

  python3 "${REPO_ROOT}/examples/demo/cdp_capture.py" \
    "http://127.0.0.1:${CDP_PORT}" \
    "file:///mnt/user-data/workspace/browser-page.html" \
    "${TMP_DIR}/browser-demo.png"

  docker rm -f "${cname}" >/dev/null 2>&1 || true

  # Store rendered PNG in the shared volume outputs/
  docker run --rm -v "${VOL_NAME}:/mnt/user-data" -v "${TMP_DIR}/browser-demo.png:/in.png:ro" alpine:3.23 \
    sh -c 'cp /in.png /mnt/user-data/outputs/browser-demo.png && chown 1000:1000 /mnt/user-data/outputs/browser-demo.png && ls -lh /mnt/user-data/outputs/browser-demo.png'
}

demo_desktop() {
  echo
  echo "============================================================"
  echo " [3/4] REAL DESKTOP PROFILE (Xvfb + Openbox + FFmpeg Grab)"
  echo "============================================================"
  init_shared_volume

  local img="sandbox-demo-desktop:local"
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    echo "--> Building lightweight Xvfb + Openbox + FFmpeg desktop demo image (${img})..."
    cat >"${TMP_DIR}/Dockerfile.desktop" <<'DOCKERFILE'
FROM alpine:3.23
RUN apk add --no-cache xvfb openbox ffmpeg font-dejavu xsetroot \
 && addgroup -g 1000 sandbox \
 && adduser -D -u 1000 -G sandbox sandbox
USER 1000:1000
DOCKERFILE
    docker build -q -t "${img}" -f "${TMP_DIR}/Dockerfile.desktop" "${TMP_DIR}" >/dev/null
  fi

  local cname="sandbox-demo-desktop-$$"
  DEMO_CONTAINERS+=("${cname}")

  echo "--> Starting Xvfb (:99 1280x720) + Openbox and capturing live X11 framebuffer..."
  docker run --rm --name "${cname}" \
    --user 1000:1000 \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --memory 512m \
    --cpus 1 \
    --pids-limit 128 \
    --tmpfs /tmp:rw,nosuid,nodev,size=64m \
    -e HOME=/tmp \
    -e DISPLAY=:99 \
    -v "${VOL_NAME}:/mnt/user-data" \
    "${img}" sh -c '
      set -eu
      Xvfb :99 -screen 0 1280x720x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
      XVFB_PID=$!
      sleep 1
      openbox >/tmp/openbox.log 2>&1 &
      OB_PID=$!
      sleep 1
      xsetroot -display :99 -solid "#fafafa"
      ffmpeg -y -loglevel error -f x11grab -video_size 1280x720 -i :99 -frames:v 1 \
        -vf "drawbox=x=120:y=120:w=1040:h=480:color=#ffffff@0.98:t=fill,drawbox=x=120:y=120:w=1040:h=480:color=#e4e4e7:t=2,drawtext=fontfile=/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf:text=SANDBOX DESKTOP PROFILE (Xvfb + Openbox + FFmpeg):x=165:y=250:fontsize=23:fontcolor=#09090b,drawtext=fontfile=/usr/share/fonts/dejavu/DejaVuSans.ttf:text=Non-root UID 1000 / GID 1000 | Read-only rootfs | cap-drop ALL | 1280x720 X11:x=165:y=330:fontsize=19:fontcolor=#52525b" \
        /mnt/user-data/outputs/desktop-demo.png
      kill $OB_PID $XVFB_PID 2>/dev/null || true
    '

  docker run --rm -v "${VOL_NAME}:/mnt/user-data:ro" alpine:3.23 \
    sh -c 'ls -lh /mnt/user-data/outputs/desktop-demo.png'
}

demo_full() {
  echo
  echo "============================================================"
  echo " [4/4] REAL FULL PROFILE (profiles/full: Python+Node+Browser+Desktop)"
  echo "============================================================"
  init_shared_volume

  local img="sandbox-full:local"
  local seccomp="${REPO_ROOT}/profiles/browser/image/chromium-seccomp.json"
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    echo "--> Building profiles/full/Dockerfile (${img})..."
    docker build -t "${img}" "${REPO_ROOT}/profiles/full"
  fi

  local cname="sandbox-demo-full-$$"
  DEMO_CONTAINERS+=("${cname}")

  echo "--> Running Coding (Python+Node) + Browser (Chromium CDP) + Desktop (Xvfb+Openbox+FFmpeg) inside ONE hardened full container..."
  docker run --rm --name "${cname}" \
    --user 1000:1000 \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --security-opt "seccomp=${seccomp}" \
    --memory 2g \
    --cpus 2 \
    --pids-limit 256 \
    --tmpfs /tmp:rw,nosuid,nodev,size=128m \
    -e HOME=/tmp \
    -e XDG_CONFIG_HOME=/tmp/.config \
    -e XDG_CACHE_HOME=/tmp/.cache \
    -v "${VOL_NAME}:/mnt/user-data" \
    -v "${REPO_ROOT}/examples/demo/cdp_capture.py:/opt/demo/cdp_capture.py:ro" \
    --entrypoint /bin/bash \
    "${img}" -lc '
      set -euo pipefail
      echo "    [full:coding] $(python3 --version) | node $(node --version) | $(id)"
      if [[ -f /mnt/user-data/workspace/coding-demo.txt ]]; then
        echo "    [full:shared-vol] read coding-demo.txt -> $(cat /mnt/user-data/workspace/coding-demo.txt)"
      fi
      python3 -c "import json, platform; open(\"/mnt/user-data/outputs/full-summary.json\", \"w\").write(json.dumps({\"profile\":\"full\",\"arch\":platform.machine(),\"python\":platform.python_version(),\"status\":\"ok\"}, indent=2))"

      cat > /tmp/full-page.html <<HTML
<!doctype html><html><head><meta charset="utf-8"/><title>Sandbox · Full Profile</title></head>
<body style="margin:0;background:#fafafa;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
<div style="background:#ffffff;border:1px solid #e4e4e7;border-radius:12px;padding:40px 56px;max-width:820px;box-shadow:0 1px 3px rgba(9,9,11,0.06);">
  <div style="display:inline-block;background:#18181b;color:#fafafa;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:600;letter-spacing:0.04em;">SANDBOX · FULL COMPOSITE PROFILE</div>
  <h1 style="margin:16px 0 12px;font-size:30px;color:#09090b;letter-spacing:-0.02em;">Python + Node + Chromium CDP + Xvfb in One Hardened Container</h1>
  <p style="color:#52525b;font-size:17px;line-height:1.5;">Non-root 1000:1000 · network=none · cap-drop=ALL · Custom chromium-seccomp.json · Shared /mnt/user-data</p>
</div></body></html>
HTML

      /headless-shell/headless-shell \
        --disable-gpu --disable-dev-shm-usage \
        --remote-debugging-port=9222 --remote-allow-origins=* \
        --window-size=1280,720 about:blank >/tmp/chromium.log 2>&1 &
      CHROME_PID=$!
      python3 /opt/demo/cdp_capture.py http://127.0.0.1:9222 file:///tmp/full-page.html /mnt/user-data/outputs/full-browser.png
      kill $CHROME_PID 2>/dev/null || true
      wait $CHROME_PID 2>/dev/null || true

      Xvfb :99 -screen 0 1280x720x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
      XVFB_PID=$!
      sleep 1
      openbox >/tmp/openbox.log 2>&1 &
      OB_PID=$!
      sleep 1
      FONT_FILE="$(find /usr/share/fonts -name "*Sans*Regular*.ttf" -o -name "*DejaVuSans.ttf" -o -name "*LiberationSans-Regular.ttf" 2>/dev/null | head -n 1 || true)"
      if [[ -z "${FONT_FILE}" ]]; then
        FONT_FILE="$(find /usr/share/fonts -name "*.ttf" ! -name "*Oblique*" ! -name "*Italic*" 2>/dev/null | head -n 1 || true)"
      fi
      if [[ -n "${FONT_FILE}" ]]; then
        VF="drawbox=x=0:y=0:w=1280:h=720:color=#fafafa:t=fill,drawbox=x=120:y=140:w=1040:h=440:color=#ffffff:t=fill,drawbox=x=120:y=140:w=1040:h=440:color=#e4e4e7:t=2,drawtext=fontfile=${FONT_FILE}:text=SANDBOX FULL PROFILE DESKTOP (Xvfb + Openbox + FFmpeg):x=160:y=255:fontsize=23:fontcolor=#09090b,drawtext=fontfile=${FONT_FILE}:text=Live X11 Display 99 1280x720 Framebuffer | Same Container as Python+Node+Chromium:x=160:y=335:fontsize=18:fontcolor=#52525b"
      else
        VF="drawbox=x=0:y=0:w=1280:h=720:color=#fafafa:t=fill,drawbox=x=120:y=140:w=1040:h=440:color=#ffffff:t=fill,drawbox=x=120:y=140:w=1040:h=440:color=#e4e4e7:t=2"
      fi
      ffmpeg -y -loglevel error -f x11grab -video_size 1280x720 -i :99 -frames:v 1 \
        -vf "${VF}" \
        /mnt/user-data/outputs/full-desktop.png
      kill $OB_PID $XVFB_PID 2>/dev/null || true
      echo "    [full:desktop] captured /mnt/user-data/outputs/full-desktop.png"
      ls -lh /mnt/user-data/outputs/full-summary.json /mnt/user-data/outputs/full-browser.png /mnt/user-data/outputs/full-desktop.png
    '
}

case "${MODE}" in
  coding)  demo_coding ;;
  browser) demo_browser ;;
  desktop) demo_desktop ;;
  full)    demo_full ;;
  all)
    demo_coding
    demo_browser
    demo_desktop
    demo_full
    echo
    echo "============================================================"
    echo " [CROSS-SLOT PROOF] Zero-copy files in shared /mnt/user-data"
    echo "============================================================"
    docker run --rm -v "${VOL_NAME}:/mnt/user-data:ro" alpine:3.23 \
      sh -c 'ls -lh /mnt/user-data/workspace /mnt/user-data/outputs'
    ;;
  *)
    echo "Usage: $0 [coding|browser|desktop|full|all]" >&2
    exit 2
    ;;
esac

export_artifacts
echo
echo "==> Real Demo (${MODE}) finished! Artifacts saved in: ${OUT_DIR}/"
ls -lh "${OUT_DIR}/"

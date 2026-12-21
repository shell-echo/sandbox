#!/usr/bin/env bash
set -euo pipefail

# Lightweight composite entrypoint: prepares shared workspace layout, starts Xvfb
# when GUI mode is requested, and keeps the sandbox container alive for exec,
# browser CDP, and desktop streaming sessions.

mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs

if [[ "${FULL_ENABLE_X11:-${SANDBOX_FULL_ENABLE_X11:-0}}" == "1" ]]; then
  Xvfb :99 -screen 0 "${FULL_SCREEN:-${SANDBOX_FULL_SCREEN:-1280x720x24}}" -nolisten tcp &
  XVFB_PID=$!
  openbox &
  OPENBOX_PID=$!
fi

if [[ "${FULL_ENABLE_CDP:-${SANDBOX_FULL_ENABLE_CDP:-0}}" == "1" ]]; then
  CDP_ARGS=(
    --headless
    --disable-gpu
    --disable-dev-shm-usage
    --no-first-run
    --no-default-browser-check
    --user-data-dir=/tmp/cdp-profile
    --remote-debugging-address=127.0.0.1
    --remote-debugging-port=9222
  )
  if [[ -n "${HTTPS_PROXY:-${HTTP_PROXY:-}}" ]]; then
    CDP_ARGS+=(
      "--proxy-server=${HTTPS_PROXY:-${HTTP_PROXY}}"
      "--proxy-bypass-list=<-loopback>;localhost;127.0.0.1"
    )
  fi
  /headless-shell/headless-shell "${CDP_ARGS[@]}" &
  CDP_PID=$!
fi

cleanup() {
  [[ -n "${CDP_PID:-}" ]] && kill "${CDP_PID}" 2>/dev/null || true
  [[ -n "${OPENBOX_PID:-}" ]] && kill "${OPENBOX_PID}" 2>/dev/null || true
  [[ -n "${XVFB_PID:-}" ]] && kill "${XVFB_PID}" 2>/dev/null || true
  exit 0
}
trap cleanup TERM INT

while true; do
  sleep 3600 &
  wait $!
done

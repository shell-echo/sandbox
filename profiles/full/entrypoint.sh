#!/usr/bin/env bash
set -euo pipefail

# Lightweight composite entrypoint: prepares shared workspace layout, starts Xvfb
# (with standard pointer cursor + clean dark root background) when GUI mode is
# requested, starts headless Chromium CDP with configurable window size and an
# initial about:blank page target when CDP mode is requested, and keeps the
# sandbox container alive for exec, browser CDP, and desktop streaming sessions.
# Compatible with non-root 1000:1000 and read-only root filesystems.

mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs

# Keep Openbox, Fontconfig, and Chromium caches strictly inside writable /tmp
# so read-only root filesystems work cleanly without warnings.
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/tmp/.cache}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-/tmp/.config}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/.runtime}"
mkdir -p "${XDG_CACHE_HOME}" "${XDG_CONFIG_HOME}" "${XDG_RUNTIME_DIR}"

if [[ "${FULL_ENABLE_X11:-${SANDBOX_FULL_ENABLE_X11:-0}}" == "1" ]]; then
  SCREEN_SPEC="${FULL_SCREEN:-${SANDBOX_FULL_SCREEN:-1280x720x24}}"
  Xvfb :99 -screen 0 "${SCREEN_SPEC}" -nolisten tcp &
  XVFB_PID=$!

  # Wait briefly for the X11 UNIX socket before applying cursor/background and starting openbox.
  for _ in $(seq 1 60); do
    if [[ -S /tmp/.X11-unix/X99 ]]; then
      break
    fi
    sleep 0.05
  done

  if command -v xsetroot >/dev/null 2>&1; then
    xsetroot -display :99 -cursor_name left_ptr -solid "#1e1e2e" 2>/dev/null || true
  fi

  openbox &
  OPENBOX_PID=$!
fi

if [[ "${FULL_ENABLE_CDP:-${SANDBOX_FULL_ENABLE_CDP:-0}}" == "1" ]]; then
  BROWSER_WINDOW_SIZE="${FULL_BROWSER_WINDOW_SIZE:-${SANDBOX_FULL_BROWSER_WINDOW_SIZE:-1280,720}}"
  if [[ ! "${BROWSER_WINDOW_SIZE}" =~ ^[0-9]{3,4},[0-9]{3,4}$ ]]; then
    BROWSER_WINDOW_SIZE="1280,720"
  fi
  CDP_ARGS=(
    --headless
    --disable-gpu
    --disable-dev-shm-usage
    --no-first-run
    --no-default-browser-check
    "--window-size=${BROWSER_WINDOW_SIZE}"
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
  /headless-shell/headless-shell "${CDP_ARGS[@]}" about:blank &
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

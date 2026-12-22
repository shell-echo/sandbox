#!/usr/bin/env bash
set -euo pipefail

# Official interactive RFB Desktop entrypoint for `desktop` slots:
#   - TigerVNC Xvnc (:99, 127.0.0.1:5900, zero exposed container ports)
#   - Lightweight XFCE4 desktop (xfwm4 + xfce4-panel)
#   - Full GUI Chromium on DISPLAY=:99 with container-local CDP 127.0.0.1:9222
#     (set DESKTOP_ENABLE_BROWSER=0 to start XFCE4 desktop without auto-launching Chromium)
#   - Compatible with non-root 1000:1000 and --read-only root filesystem

mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs

export HOME="${HOME:-/tmp/sandbox-home}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/tmp/.cache}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-/tmp/.config}"
export XDG_DATA_HOME="${XDG_DATA_HOME:-/tmp/.local/share}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/.runtime}"
export DISPLAY=:99

mkdir -p "${HOME}/.vnc" "${XDG_CACHE_HOME}" "${XDG_CONFIG_HOME}" "${XDG_DATA_HOME}" "${XDG_RUNTIME_DIR}" /tmp/chrome-profile
chmod 700 "${XDG_RUNTIME_DIR}"

if [[ -d /etc/sandbox-xfce && ! -d "${XDG_CONFIG_HOME}/xfce4" ]]; then
  cp -r /etc/sandbox-xfce "${XDG_CONFIG_HOME}/xfce4"
fi

validate_proxy_url() {
  local raw="$1"
  if [[ -z "${raw}" ]] || [[ "${raw}" =~ [[:space:][:cntrl:]@] ]]; then
    return 1
  fi
  [[ "${raw}" =~ ^https?://[A-Za-z0-9._:/-]+$ ]]
}

resolve_geometry() {
  local raw="${DESKTOP_GEOMETRY:-${FULL_SCREEN:-1920x1080}}"
  if [[ "${raw}" =~ ^([0-9]{3,4})x([0-9]{3,4})(x[0-9]{1,2})?$ ]]; then
    local w="${BASH_REMATCH[1]}"
    local h="${BASH_REMATCH[2]}"
    if (( w >= 800 && w <= 3840 && h >= 600 && h <= 2160 )); then
      echo "${w}x${h}"
      return 0
    fi
  fi
  echo "1920x1080"
}

XVNC_PID=""
XFWM_PID=""
PANEL_PID=""
CHROME_PID=""

stop_helpers() {
  if [[ -n "${PANEL_PID}" ]]; then
    kill "${PANEL_PID}" 2>/dev/null || true
    wait "${PANEL_PID}" 2>/dev/null || true
    PANEL_PID=""
  fi
  if [[ -n "${XFWM_PID}" ]]; then
    kill "${XFWM_PID}" 2>/dev/null || true
    wait "${XFWM_PID}" 2>/dev/null || true
    XFWM_PID=""
  fi
}

wait_rfb_ready() {
  for _ in $(seq 1 80); do
    if [[ -S /tmp/.X11-unix/X99 ]] && (exec 3<>/dev/tcp/127.0.0.1/5900) 2>/dev/null; then
      exec 3>&- 3<&- || true
      return 0
    fi
    if ! kill -0 "${XVNC_PID}" 2>/dev/null; then
      return 1
    fi
    sleep 0.05
  done
  [[ -S /tmp/.X11-unix/X99 ]]
}

start_desktop() {
  stop_helpers
  local geom
  geom="$(resolve_geometry)"
  rm -f /tmp/.X99-lock /tmp/.X11-unix/X99

  Xvnc :99 \
    -geometry "${geom}" \
    -depth 24 \
    -rfbport 5900 \
    -SecurityTypes None \
    -localhost yes \
    -AlwaysShared=1 \
    -AcceptSetDesktopSize=0 \
    -nolisten tcp >/tmp/xvnc.log 2>&1 &
  XVNC_PID=$!

  if ! wait_rfb_ready; then
    return 1
  fi

  xsetroot -display :99 -cursor_name left_ptr -solid "#e4e4e7" 2>/dev/null || true
  dbus-launch --exit-with-session xfwm4 >/tmp/xfwm4.log 2>&1 &
  XFWM_PID=$!
  sleep 0.3
  xfce4-panel >/tmp/xfce4-panel.log 2>&1 &
  PANEL_PID=$!
  return 0
}

start_desktop

if [[ "${DESKTOP_ENABLE_BROWSER:-1}" == "1" ]] && command -v chromium >/dev/null 2>&1; then
  CHROME_ARGS=(
    --user-data-dir=/tmp/chrome-profile
    --no-first-run
    --no-default-browser-check
    --disable-gpu
    --disable-software-rasterizer
    --disable-dev-shm-usage
    --remote-debugging-address=127.0.0.1
    --remote-debugging-port=9222
    --start-maximized
  )
  PROXY_VAL="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
  if validate_proxy_url "${PROXY_VAL}"; then
    CHROME_ARGS+=(
      "--proxy-server=${PROXY_VAL}"
      "--proxy-bypass-list=<-loopback>;localhost;127.0.0.1"
    )
  fi
  chromium "${CHROME_ARGS[@]}" about:blank >/tmp/chromium.log 2>&1 &
  CHROME_PID=$!
fi

cleanup() {
  [[ -n "${CHROME_PID}" ]] && kill "${CHROME_PID}" 2>/dev/null || true
  [[ -n "${PANEL_PID}" ]] && kill "${PANEL_PID}" 2>/dev/null || true
  [[ -n "${XFWM_PID}" ]] && kill "${XFWM_PID}" 2>/dev/null || true
  [[ -n "${XVNC_PID}" ]] && kill "${XVNC_PID}" 2>/dev/null || true
  exit 0
}
trap cleanup TERM INT

XVNC_RESTART_FAILURES=0
while true; do
  if ! kill -0 "${XVNC_PID}" 2>/dev/null; then
    wait "${XVNC_PID}" 2>/dev/null || true
    if start_desktop; then
      XVNC_RESTART_FAILURES=0
    else
      XVNC_RESTART_FAILURES=$((XVNC_RESTART_FAILURES + 1))
      if (( XVNC_RESTART_FAILURES >= 5 )); then
        echo "ERROR: Xvnc failed to restart 5 consecutive times; exiting." >&2
        cleanup
        exit 1
      fi
    fi
  fi
  sleep 2 &
  wait $!
done

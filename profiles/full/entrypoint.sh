#!/usr/bin/env bash
set -euo pipefail

# Official composite entrypoint for profiles/full:
#   - Prepares /mnt/user-data/{workspace,uploads,outputs}
#   - Keeps all writable runtime/XDG/XFCE/VNC/Chrome state strictly inside /tmp
#     so containers run cleanly with --read-only rootfs and non-root 1000:1000
#   - When FULL_ENABLE_X11=1: starts TigerVNC Xvnc (:99, loopback RFB :5900,
#     -localhost yes -SecurityTypes None -AlwaysShared=1 -AcceptSetDesktopSize=0
#     -nolisten tcp) + lightweight XFCE4 (xfwm4 + xfce4-panel)
#   - When FULL_ENABLE_CDP=1:
#       * If FULL_ENABLE_X11=1: starts Full GUI Chromium on DISPLAY=:99 with
#         container-local --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222
#         so Agent CDP and Human RFB share the exact same live browser window
#         (launched as a background process, NOT PID 1, so closing Chrome never
#         tears down Xvnc/XFCE/terminal).
#       * If FULL_ENABLE_X11=0: starts /headless-shell/headless-shell on 127.0.0.1:9222.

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

# Validate proxy URL strictly (http/https only, no embedded credentials, no whitespace/control chars).
validate_proxy_url() {
  local raw="$1"
  if [[ -z "${raw}" ]]; then
    return 1
  fi
  if [[ "${raw}" =~ [[:space:][:cntrl:]@] ]]; then
    return 1
  fi
  if [[ "${raw}" =~ ^https?://[A-Za-z0-9._:/-]+$ ]]; then
    return 0
  fi
  return 1
}

# Parse geometry from FULL_SCREEN / SANDBOX_FULL_SCREEN / DESKTOP_GEOMETRY
# supporting both "1920x1080" and legacy "1280x720x24" specs.
resolve_geometry() {
  local raw="${DESKTOP_GEOMETRY:-${FULL_SCREEN:-${SANDBOX_FULL_SCREEN:-1920x1080}}}"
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

ENABLE_X11="${FULL_ENABLE_X11:-${SANDBOX_FULL_ENABLE_X11:-0}}"
ENABLE_CDP="${FULL_ENABLE_CDP:-${SANDBOX_FULL_ENABLE_CDP:-0}}"
XVNC_PID=""
XFWM_PID=""
PANEL_PID=""
CDP_PID=""

stop_x11_helpers() {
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

start_x11_desktop() {
  stop_x11_helpers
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

  if command -v xsetroot >/dev/null 2>&1; then
    xsetroot -display :99 -cursor_name left_ptr -solid "#e4e4e7" 2>/dev/null || true
  fi

  if command -v xfwm4 >/dev/null 2>&1; then
    dbus-launch --exit-with-session xfwm4 >/tmp/xfwm4.log 2>&1 &
    XFWM_PID=$!
    sleep 0.3
  fi
  if command -v xfce4-panel >/dev/null 2>&1; then
    xfce4-panel >/tmp/xfce4-panel.log 2>&1 &
    PANEL_PID=$!
  fi
  return 0
}

if [[ "${ENABLE_X11}" == "1" ]]; then
  start_x11_desktop
fi

if [[ "${ENABLE_CDP}" == "1" ]]; then
  PROXY_VAL="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
  PROXY_FLAGS=()
  if validate_proxy_url "${PROXY_VAL}"; then
    PROXY_FLAGS=(
      "--proxy-server=${PROXY_VAL}"
      "--proxy-bypass-list=<-loopback>;localhost;127.0.0.1"
    )
  fi

  if [[ "${ENABLE_X11}" == "1" ]] && command -v chromium >/dev/null 2>&1; then
    # Full GUI Chromium on Xvnc :99 sharing the exact same browser window with Agent CDP.
    GUI_ARGS=(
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
    if (( ${#PROXY_FLAGS[@]} > 0 )); then
      GUI_ARGS+=("${PROXY_FLAGS[@]}")
    fi
    chromium "${GUI_ARGS[@]}" about:blank >/tmp/chromium.log 2>&1 &
    CDP_PID=$!
  else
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
    if (( ${#PROXY_FLAGS[@]} > 0 )); then
      CDP_ARGS+=("${PROXY_FLAGS[@]}")
    fi
    /headless-shell/headless-shell "${CDP_ARGS[@]}" about:blank >/tmp/cdp.log 2>&1 &
    CDP_PID=$!
  fi
fi

cleanup() {
  [[ -n "${CDP_PID}" ]] && kill "${CDP_PID}" 2>/dev/null || true
  [[ -n "${PANEL_PID}" ]] && kill "${PANEL_PID}" 2>/dev/null || true
  [[ -n "${XFWM_PID}" ]] && kill "${XFWM_PID}" 2>/dev/null || true
  [[ -n "${XVNC_PID}" ]] && kill "${XVNC_PID}" 2>/dev/null || true
  exit 0
}
trap cleanup TERM INT

XVNC_RESTART_FAILURES=0
while true; do
  if [[ "${ENABLE_X11}" == "1" && -n "${XVNC_PID}" ]]; then
    if ! kill -0 "${XVNC_PID}" 2>/dev/null; then
      wait "${XVNC_PID}" 2>/dev/null || true
      if start_x11_desktop; then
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
  else
    sleep 3600 &
    wait $!
  fi
done

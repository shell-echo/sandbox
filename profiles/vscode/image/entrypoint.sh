#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
  echo "refusing to run code-server as root" >&2
  exit 1
fi

SOCKET_DIR="/run/sandbox-cap"
SOCKET_PATH="${SOCKET_DIR}/cap.sock"

if [[ ! -d "${SOCKET_DIR}" || ! -w "${SOCKET_DIR}" ]]; then
  echo "required UDS mount directory ${SOCKET_DIR} is missing or not writable" >&2
  exit 1
fi

if [[ -L "${SOCKET_PATH}" ]]; then
  echo "refusing symlink at ${SOCKET_PATH}" >&2
  exit 1
fi
rm -f "${SOCKET_PATH}"

ACCESS_MODE="${SANDBOX_ACCESS_MODE:-control}"
if [[ "${ACCESS_MODE}" != "control" && "${ACCESS_MODE}" != "view" ]]; then
  echo "invalid SANDBOX_ACCESS_MODE=${ACCESS_MODE} (must be view or control)" >&2
  exit 1
fi

USER_DATA_DIR="${XDG_DATA_HOME:-/home/sandbox/.local/share}/code-server"
EXTENSIONS_DIR="${USER_DATA_DIR}/extensions"

mkdir -p \
  "${XDG_CONFIG_HOME:-/home/sandbox/.config}/code-server" \
  "${USER_DATA_DIR}/User" \
  "${EXTENSIONS_DIR}" \
  "${XDG_CACHE_HOME:-/home/sandbox/.cache}"

is_mount_readonly() {
  local target="$1"
  awk -v mp="${target}" '
    $5 == mp || index($5, mp "/") == 1 {
      ro = 0
      split($6, vopts, ",")
      for (i in vopts) {
        if (vopts[i] == "ro") ro = 1
      }
      for (i = 7; i <= NF; i++) {
        if ($i == "-") {
          split($(i + 3), sopts, ",")
          for (j in sopts) {
            if (sopts[j] == "ro") ro = 1
          }
          break
        }
      }
      state[$5] = ro
    }
    END {
      if (!(mp in state) || !state[mp]) exit 1
      for (p in state) {
        if (!state[p]) exit 1
      }
      exit 0
    }
  ' /proc/self/mountinfo
}

if [[ "${ACCESS_MODE}" == "view" ]]; then
  # Verify /mnt/user-data is genuinely mounted read-only via kernel mountinfo
  # without touching or creating any files inside the user workspace.
  if ! is_mount_readonly /mnt/user-data; then
    echo "refusing VS Code view mode on writable or unmounted /mnt/user-data" >&2
    exit 1
  fi
  # Run the dedicated GET/HEAD-only workspace viewer instead of code-server so
  # view mode has zero WebSocket, terminal, task, or extension host surface.
  export SOCKET_PATH
  export WORKSPACE_ROOT="/mnt/user-data"
  exec /opt/code-server/lib/node /usr/local/lib/sandbox-vscode-readonly/readonly_viewer.mjs
fi

# Application-level auth is disabled ONLY because this container runs with
# NetworkMode=none and is reachable exclusively via /run/sandbox-cap/cap.sock
# behind the authenticated, SO_PEERCRED + PID-namespace verified host Gateway.
# --disable-proxy disables code-server's built-in port-forwarding proxy.
exec /usr/local/bin/code-server \
  --socket "${SOCKET_PATH}" \
  --socket-mode 0660 \
  --auth none \
  --disable-telemetry \
  --disable-update-check \
  --disable-workspace-trust \
  --disable-proxy \
  --user-data-dir "${USER_DATA_DIR}" \
  --extensions-dir "${EXTENSIONS_DIR}" \
  /mnt/user-data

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

mkdir -p \
  "${XDG_CONFIG_HOME:-/home/sandbox/.config}/code-server" \
  "${XDG_DATA_HOME:-/home/sandbox/.local/share}/code-server" \
  "${XDG_CACHE_HOME:-/home/sandbox/.cache}"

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
  --user-data-dir "${XDG_DATA_HOME:-/home/sandbox/.local/share}/code-server" \
  --extensions-dir "${XDG_DATA_HOME:-/home/sandbox/.local/share}/code-server/extensions" \
  /mnt/user-data

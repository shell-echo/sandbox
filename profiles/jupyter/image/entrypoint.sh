#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
  echo "refusing to run JupyterLab as root" >&2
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
  "${JUPYTER_CONFIG_DIR:-/home/sandbox/.jupyter}" \
  "${JUPYTER_DATA_DIR:-/home/sandbox/.local/share/jupyter}" \
  "${JUPYTER_RUNTIME_DIR:-/tmp/jupyter-runtime}" \
  "${IPYTHONDIR:-/home/sandbox/.ipython}" \
  "${XDG_CACHE_HOME:-/home/sandbox/.cache}"

# Empty Jupyter Server token is permitted ONLY because this container runs with
# NetworkMode=none and listens exclusively on /run/sandbox-cap/cap.sock behind
# the authenticated, origin-isolated, SO_PEERCRED + PID-namespace verified host
# Gateway. ServerApp.disable_check_xsrf stays False to preserve upstream XSRF
# defense-in-depth inside the isolated slot origin.
exec jupyter lab \
  --ServerApp.sock="${SOCKET_PATH}" \
  --ServerApp.sock_mode=0660 \
  --ServerApp.base_url=/ \
  --ServerApp.root_dir=/mnt/user-data \
  --ServerApp.open_browser=False \
  --ServerApp.allow_remote_access=True \
  --IdentityProvider.token='' \
  --ServerApp.password='' \
  --ServerApp.disable_check_xsrf=False \
  --ServerApp.terminals_enabled=True

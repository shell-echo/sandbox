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

ACCESS_MODE="${SANDBOX_ACCESS_MODE:-control}"
if [[ "${ACCESS_MODE}" != "control" && "${ACCESS_MODE}" != "view" ]]; then
  echo "invalid SANDBOX_ACCESS_MODE=${ACCESS_MODE} (must be view or control)" >&2
  exit 1
fi

JUPYTER_CFG_DIR="${JUPYTER_CONFIG_DIR:-/home/sandbox/.jupyter}"

mkdir -p \
  "${JUPYTER_CFG_DIR}/labconfig" \
  "${JUPYTER_DATA_DIR:-/home/sandbox/.local/share/jupyter}" \
  "${JUPYTER_RUNTIME_DIR:-/tmp/jupyter-runtime}" \
  "${IPYTHONDIR:-/home/sandbox/.ipython}" \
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

TERMINALS_ENABLED="True"
if [[ "${ACCESS_MODE}" == "view" ]]; then
  # Verify /mnt/user-data is genuinely mounted read-only via kernel mountinfo
  # without touching or creating any files inside the user workspace.
  if ! is_mount_readonly /mnt/user-data; then
    echo "refusing JupyterLab view mode on writable or unmounted /mnt/user-data" >&2
    exit 1
  fi
  TERMINALS_ENABLED="False"
  # Hide terminal UI entrypoints in JupyterLab (paired with Gateway HTTP/WS
  # read-only enforcement and READ-ONLY VIEW badge).
  cat > "${JUPYTER_CFG_DIR}/labconfig/page_config.json" <<'EOF'
{
  "disabledExtensions": {
    "@jupyterlab/terminal-extension": true,
    "@jupyterlab/terminal-extension:plugin": true
  }
}
EOF
fi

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
  --ServerApp.terminals_enabled="${TERMINALS_ENABLED}"

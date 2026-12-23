#!/usr/bin/env bash
set -euo pipefail

profile=$1
arch=$2
image=$3
user=1000:1000
if [[ $profile == egress-gateway ]]; then user=65532:65532; fi
actual=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image")
[[ $actual == "linux/$arch $user" ]] || { echo "Unexpected platform or user: $actual" >&2; exit 1; }

run=(docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges)
case "$profile" in
  full) "${run[@]}" --entrypoint python3 "$image" -c 'import PIL, matplotlib, pandas, openpyxl, pypdf' ;;
  coding-dev) "${run[@]}" --entrypoint bash "$image" -ec 'git --version; node --version; python3 --version; rg --version' ;;
  vscode) "${run[@]}" --entrypoint /opt/code-server/lib/node "$image" --version ;;
  jupyter) "${run[@]}" --entrypoint python "$image" -c 'import jupyterlab, jupyter_server, ipykernel' ;;
  egress-gateway)
    # No config or network needed to exercise the scratch image's real entrypoint.
    status=0
    output=$("${run[@]}" "$image" invalid arguments 2>&1) || status=$?
    [[ $status == 1 && $output == 'sandbox-egress-gateway: usage: sandbox-egress-gateway <serve|healthcheck>' ]] ;;
  *) exit 2 ;;
esac

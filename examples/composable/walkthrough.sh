#!/usr/bin/env bash
# End-to-end Local Composable API walkthrough for vscode & jupyter on native Linux.
#
# Usage:
#   SANDBOX_URL=http://127.0.0.1:8080 \
#   SANDBOX_TOKEN="your-bearer-token" \
#   CAPABILITY=vscode \
#   ./examples/composable/walkthrough.sh
set -euo pipefail

BASE_URL="${SANDBOX_URL:-http://127.0.0.1:8080}"
TOKEN="${SANDBOX_TOKEN:?set SANDBOX_TOKEN to a bearer token with composable:read, composable:rw, composable:grant}"
WS_ID="${WORKSPACE_ID:-ws-ide-demo}"
CAP="${CAPABILITY:-vscode}" # vscode or jupyter

auth_hdr=(-H "Authorization: Bearer ${TOKEN}")

echo "==> 1. Discover enabled capabilities"
curl -fsS "${auth_hdr[@]}" "${BASE_URL}/composable/capabilities" | jq .

echo "==> 2. Create workspace ${WS_ID} with initial coding slot"
CREATE_RESP="$(curl -fsS -X POST "${auth_hdr[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"id\":\"${WS_ID}\",\"capabilities\":[\"coding\"]}" \
  "${BASE_URL}/composable/workspaces")"
echo "${CREATE_RESP}" | jq .
WS_GEN="$(echo "${CREATE_RESP}" | jq -r '.data.generation // .generation')"
echo "Workspace generation: ${WS_GEN}"

echo "==> 3. On-demand attach ${CAP} (with optimistic generation precondition)"
curl -fsS -X POST "${auth_hdr[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"capability\":\"${CAP}\",\"expected_generation\":${WS_GEN}}" \
  "${BASE_URL}/composable/workspaces/${WS_ID}/slots" | jq .

echo "==> 4. Issue short-lived one-time browser Grant for ${CAP}"
GRANT_RESP="$(curl -fsS -X POST "${auth_hdr[@]}" \
  "${BASE_URL}/composable/workspaces/${WS_ID}/slots/${CAP}/grants")"
echo "${GRANT_RESP}" | jq '{grant_id: (.data.grant_id // .grant_id), origin: (.data.origin // .origin), redeem_url: (.data.redeem_url // .redeem_url), expires_at: (.data.expires_at // .expires_at)}'

GRANT_ID="$(echo "${GRANT_RESP}" | jq -r '.data.grant_id // .grant_id')"
REDEEM_URL="$(echo "${GRANT_RESP}" | jq -r '.data.redeem_url // .redeem_url')"

echo
echo "Open in browser or redeem via POST ${REDEEM_URL} with JSON body {\"grant\":\"<grant_token>\"}."
echo "Press Enter to revoke Grant ${GRANT_ID}, detach ${CAP}, and destroy ${WS_ID}..."
read -r _

echo "==> 5. Immediately revoke Grant (closes active WebSocket & HTTP streams)"
curl -fsS -X DELETE "${auth_hdr[@]}" "${BASE_URL}/composable/grants/${GRANT_ID}" | jq .

echo "==> 6. Detach ${CAP} slot (with If-Match generation check)"
curl -fsS -X DELETE "${auth_hdr[@]}" \
  -H "If-Match: \"${WS_GEN}\"" \
  "${BASE_URL}/composable/workspaces/${WS_ID}/slots/${CAP}" | jq .

echo "==> 7. Destroy workspace ${WS_ID} (releases WorkspaceSession & volume lock)"
curl -fsS -X DELETE "${auth_hdr[@]}" \
  -H "If-Match: \"${WS_GEN}\"" \
  "${BASE_URL}/composable/workspaces/${WS_ID}" | jq .

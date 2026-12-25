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

CURL_AUTH_CFG="$(mktemp /tmp/sbx-walkthrough-auth.XXXXXX)"
chmod 600 "${CURL_AUTH_CFG}"
printf 'header = "Authorization: Bearer %s"\n' "${TOKEN}" > "${CURL_AUTH_CFG}"
auth_hdr=(-K "${CURL_AUTH_CFG}")
COOKIE_JAR="$(mktemp /tmp/sbx-walkthrough-cookies.XXXXXX)"
chmod 600 "${COOKIE_JAR}"

WS_CREATED=0
SLOT_ATTACHED=0
GRANT_ID=""
GRANT_REVOKED=0
WS_GEN=""

cleanup() {
  local rc=$?
  set +e
  if [ -n "${GRANT_ID}" ] && [ "${GRANT_REVOKED}" -eq 0 ]; then
    curl -fsS -X DELETE "${auth_hdr[@]}" "${BASE_URL}/composable/grants/${GRANT_ID}" >/dev/null 2>&1 || true
  fi
  # Always reuse the original WS_GEN from workspace creation (never re-fetch!)
  # so cleanup fails safely with 409 if another caller destroyed and recreated WS_ID.
  if [ "${WS_CREATED}" -eq 1 ] && [ -n "${WS_GEN}" ]; then
    if [ "${SLOT_ATTACHED}" -eq 1 ]; then
      curl -fsS -X DELETE "${auth_hdr[@]}" -H "If-Match: \"${WS_GEN}\"" \
        "${BASE_URL}/composable/workspaces/${WS_ID}/slots/${CAP}" >/dev/null 2>&1 || true
    fi
    curl -fsS -X DELETE "${auth_hdr[@]}" -H "If-Match: \"${WS_GEN}\"" \
      "${BASE_URL}/composable/workspaces/${WS_ID}" >/dev/null 2>&1 || true
  fi
  rm -f "${COOKIE_JAR}" "${CURL_AUTH_CFG}"
  exit "${rc}"
}
trap cleanup EXIT

echo "==> 1. Discover enabled capabilities"
curl -fsS "${auth_hdr[@]}" "${BASE_URL}/composable/capabilities" | jq .

echo "==> 2. Create workspace ${WS_ID} with initial coding slot"
CREATE_RESP="$(curl -fsS -X POST "${auth_hdr[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"id\":\"${WS_ID}\",\"capabilities\":[\"coding\"]}" \
  "${BASE_URL}/composable/workspaces")"
WS_CREATED=1
echo "${CREATE_RESP}" | jq .
WS_GEN="$(printf '%s' "${CREATE_RESP}" | jq -r '.data.generation // .generation')"
echo "Workspace generation: ${WS_GEN}"

echo "==> 3. On-demand attach ${CAP} (with optimistic generation precondition)"
curl -fsS -X POST "${auth_hdr[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"capability\":\"${CAP}\",\"expected_generation\":${WS_GEN}}" \
  "${BASE_URL}/composable/workspaces/${WS_ID}/slots" | jq .
SLOT_ATTACHED=1

echo "==> 4. Issue short-lived one-time Grant for ${CAP} and redeem via POST"
GRANT_RESP="$(curl -fsS -X POST "${auth_hdr[@]}" \
  "${BASE_URL}/composable/workspaces/${WS_ID}/slots/${CAP}/grants")"
printf '%s' "${GRANT_RESP}" | jq '{grant_id: (.data.grant_id // .grant_id), origin: (.data.origin // .origin), redeem_url: (.data.redeem_url // .redeem_url), expires_at: (.data.expires_at // .expires_at)}'

GRANT_ID="$(printf '%s' "${GRANT_RESP}" | jq -r '.data.grant_id // .grant_id')"
ORIGIN="$(printf '%s' "${GRANT_RESP}" | jq -r '.data.origin // .origin')"
REDEEM_URL="$(printf '%s' "${GRANT_RESP}" | jq -r '.data.redeem_url // .redeem_url')"

# Pass grant_token exclusively over stdin pipes so it never appears in process argv.
REDEEM_STATUS="$(printf '%s' "${GRANT_RESP}" | jq -c '{grant: (.data.grant_token // .grant_token)}' | \
  curl -sS -o /dev/null -w '%{http_code}' -c "${COOKIE_JAR}" \
    -X POST "${REDEEM_URL}" \
    -H "Content-Type: application/json" \
    --data-binary @-)"
unset GRANT_RESP
echo "POST ${REDEEM_URL} -> HTTP ${REDEEM_STATUS} (HttpOnly session cookie stored in ${COOKIE_JAR})"
if [ "${REDEEM_STATUS}" != "303" ]; then
  echo "ERROR: expected HTTP 303 on grant redemption, got ${REDEEM_STATUS}" >&2
  exit 1
fi

echo "==> 5. Verify authenticated access against isolated slot origin ${ORIGIN}"
PRE_REVOKE_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -b "${COOKIE_JAR}" "${ORIGIN}/")"
echo "GET ${ORIGIN}/ (before revoke) -> HTTP ${PRE_REVOKE_STATUS}"
if [ "${PRE_REVOKE_STATUS}" -lt 200 ] || [ "${PRE_REVOKE_STATUS}" -ge 400 ]; then
  echo "ERROR: expected 2xx/3xx from isolated slot origin before revoke, got ${PRE_REVOKE_STATUS}" >&2
  exit 1
fi

if [ -t 0 ] && [ "${NONINTERACTIVE:-0}" != "1" ]; then
  echo
  echo "Press Enter to revoke Grant ${GRANT_ID}, detach ${CAP}, and destroy ${WS_ID}..."
  read -r _ || true
fi

echo "==> 6. Immediately revoke Grant (closes active WebSocket & HTTP streams)"
curl -fsS -X DELETE "${auth_hdr[@]}" "${BASE_URL}/composable/grants/${GRANT_ID}" | jq .
GRANT_REVOKED=1

POST_REVOKE_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -b "${COOKIE_JAR}" "${ORIGIN}/")"
echo "GET ${ORIGIN}/ (after revoke) -> HTTP ${POST_REVOKE_STATUS}"
if [ "${POST_REVOKE_STATUS}" != "401" ] && [ "${POST_REVOKE_STATUS}" != "403" ]; then
  echo "ERROR: expected HTTP 401/403 after grant revocation, got ${POST_REVOKE_STATUS}" >&2
  exit 1
fi

echo "==> 7. Detach ${CAP} slot (pinned to creation If-Match generation)"
curl -fsS -X DELETE "${auth_hdr[@]}" \
  -H "If-Match: \"${WS_GEN}\"" \
  "${BASE_URL}/composable/workspaces/${WS_ID}/slots/${CAP}" | jq .
SLOT_ATTACHED=0

echo "==> 8. Destroy workspace ${WS_ID} (pinned to creation If-Match generation)"
curl -fsS -X DELETE "${auth_hdr[@]}" \
  -H "If-Match: \"${WS_GEN}\"" \
  "${BASE_URL}/composable/workspaces/${WS_ID}" | jq .
WS_CREATED=0

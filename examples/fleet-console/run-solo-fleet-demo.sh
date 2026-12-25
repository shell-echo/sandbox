#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

sha256_hex() {
  if command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  else
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  fi
}

rand_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    python3 -c 'import secrets; print(secrets.token_hex(24))'
  fi
}

LOCAL_TOKEN="$(rand_hex)"
FLEET_TOKEN="$(rand_hex)"
LOCAL_HASH="$(sha256_hex "$LOCAL_TOKEN")"
FLEET_HASH="$(sha256_hex "$FLEET_TOKEN")"
API_PORT="${API_PORT:-18080}"
FLEET_PORT="${FLEET_PORT:-8088}"
FLEET_ENABLE_OPS="${FLEET_ENABLE_OPS:-0}"
FLEET_ENABLE_ALL="${FLEET_ENABLE_ALL:-0}"

LOCAL_CREDS="$TMP_DIR/local-auth.json"
FLEET_CREDS="$TMP_DIR/fleet-admins.json"
AUDIT_LOG="$TMP_DIR/fleet-audit.jsonl"
CFG_PATH="$TMP_DIR/config.toml"
BIN_PATH="$TMP_DIR/sandbox"

FLEET_SCOPES='"fleet:read"'
FLEET_TOP_TOML=""
FLEET_CAPS_TOML=""
if [[ "$FLEET_ENABLE_ALL" == "1" ]]; then
  FLEET_SCOPES='"fleet:read", "fleet:ops", "fleet:frame", "fleet:live", "fleet:takeover", "fleet:playback", "fleet:breakglass"'
  FLEET_TOP_TOML="audit_log_file = \"${AUDIT_LOG}\""
  FLEET_CAPS_TOML=$(cat <<TOML
[fleet.capabilities.ops]
enabled = true

[fleet.capabilities.frame_preview]
enabled = true

[fleet.capabilities.live]
enabled = true
allow_takeover = true

[fleet.capabilities.playback]
enabled = true
allow_control = true
TOML
)
elif [[ "$FLEET_ENABLE_OPS" == "1" ]]; then
  FLEET_SCOPES='"fleet:read", "fleet:ops"'
  FLEET_TOP_TOML="audit_log_file = \"${AUDIT_LOG}\""
  FLEET_CAPS_TOML=$(cat <<TOML
[fleet.capabilities.ops]
enabled = true
TOML
)
fi

cat >"$LOCAL_CREDS" <<EOF
{
  "version": 1,
  "principals": [
    {
      "subject": "demo-dev",
      "tenant_id": "tenant-demo",
      "token_sha256": "${LOCAL_HASH}",
      "scopes": ["instances:admin", "composable:read", "composable:rw"]
    }
  ]
}
EOF
chmod 600 "$LOCAL_CREDS"

cat >"$FLEET_CREDS" <<EOF
{
  "version": 1,
  "admins": [
    {
      "subject": "solo-fleet-ops",
      "role": "fleet_admin",
      "token_sha256": "${FLEET_HASH}",
      "scopes": [${FLEET_SCOPES}]
    }
  ]
}
EOF
chmod 600 "$FLEET_CREDS"

cat >"$CFG_PATH" <<EOF
[application]
name = "sandbox-solo-fleet-demo"
mode = "development"

[logger]
level = "info"

[server.api]
host = "127.0.0.1"
port = ${API_PORT}

[server.api_auth]
mode = "bearer_file"
credentials_file = "${LOCAL_CREDS}"

[repository]
driver = "memory"

[runtime]
driver = "fake"

[composable]
enabled = true
slot_idle_ttl_seconds = 600

[capabilities.coding]
enabled = true
workspace_mount_mode = "none"

[capabilities.browser]
enabled = true
workspace_mount_mode = "none"

[fleet]
enabled = true
host = "127.0.0.1"
port = ${FLEET_PORT}
allowed_origins = ["http://127.0.0.1:${FLEET_PORT}"]
sync_interval_seconds = 2
stale_after_seconds = 10
${FLEET_TOP_TOML}

[fleet.auth]
mode = "bearer_file"
credentials_file = "${FLEET_CREDS}"

${FLEET_CAPS_TOML}
EOF
chmod 600 "$CFG_PATH"

echo "Building sandbox binary..."
(cd "$ROOT_DIR" && go build -o "$BIN_PATH" .)

echo "Starting sandbox serve (API :${API_PORT}, optional Fleet Console :${FLEET_PORT})..."
# Strip inherited SANDBOX_* overrides so the demo runs strictly from its generated config.
ENV_UNSET_ARGS=()
while IFS= read -r var_name; do
  [[ -n "$var_name" ]] && ENV_UNSET_ARGS+=("-u" "$var_name")
done < <(compgen -v SANDBOX_ || true)
env ${ENV_UNSET_ARGS[@]+"${ENV_UNSET_ARGS[@]}"} "$BIN_PATH" serve --config "$CFG_PATH" >"$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!

READY=0
for _ in $(seq 1 40); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "sandbox serve exited unexpectedly:" >&2
    cat "$TMP_DIR/server.log" >&2
    exit 1
  fi
  if curl -fsS --connect-timeout 3 --max-time 10 "http://127.0.0.1:${API_PORT}/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.25
done
if [[ "$READY" -ne 1 ]]; then
  echo "sandbox serve did not become ready in time:" >&2
  cat "$TMP_DIR/server.log" >&2
  exit 1
fi

echo "Creating two sample composable workspaces..."
# Pass the bearer token via curl -K stdin rather than CLI argv to avoid process-list exposure.
printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
  curl -fsS --connect-timeout 3 --max-time 10 -K - -X POST "http://127.0.0.1:${API_PORT}/composable/workspaces" \
    -H "Content-Type: application/json" \
    -d '{"id":"ws-coding-alpha","capabilities":["coding"]}' >/dev/null

printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
  curl -fsS --connect-timeout 3 --max-time 10 -K - -X POST "http://127.0.0.1:${API_PORT}/composable/workspaces" \
    -H "Content-Type: application/json" \
    -d '{"id":"ws-browser-beta","capabilities":["coding","browser"]}' >/dev/null

MODE_LABEL="Read-Only Sanitized Solo Demo"
if [[ "$FLEET_ENABLE_ALL" == "1" ]]; then
  MODE_LABEL="Modular Ops + All Capability Switches Demo (fake driver; Docker required for real Live/Frame/Recording)"
elif [[ "$FLEET_ENABLE_OPS" == "1" ]]; then
  MODE_LABEL="Modular Ops + Audit Ledger Solo Demo"
fi
echo ""
echo "================================================================"
echo "Sandbox Fleet Console (${MODE_LABEL}) is ready!"
echo "  Login URL   : http://127.0.0.1:${FLEET_PORT}/login"
echo "  Admin Token : ${FLEET_TOKEN}"
echo "  (Never put the token in URLs; sign in via the login form.)"
echo "================================================================"
echo "Press Ctrl+C to stop and clean up temporary credentials."

wait "$SERVER_PID"

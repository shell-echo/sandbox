#!/usr/bin/env bash
set -euo pipefail

# Sandbox Fleet Console — Real Docker Live View, RFB 3.8 Takeover & WebM Playback Demo
#
# Starts a real Docker-backed `sandbox serve` with:
#   - [composable.live]      (native RFB 3.8 over WebSocket + PTY terminal)
#   - [composable.recording] (slot-level bypass Seekable VP8 WebM recording)
#   - [fleet]                (optional loopback Fleet Console with ops, frame_preview,
#                             live + allow_takeover, playback + allow_control)
#   - One live `full` sandbox workspace (`ws-desktop-live`) displaying an interactive
#     self-contained desktop page in Chromium on DISPLAY=:99 so you can immediately
#     test on-demand Frame Preview, Live RFB 3.8 observation, fenced Human Takeover
#     (live mouse clicks & keyboard typing), and Seekable WebM playback.

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
WS_CREATED=0

API_PORT="${API_PORT:-18082}"
LIVE_PORT="${LIVE_PORT:-18086}"
FLEET_PORT="${FLEET_PORT:-18088}"
GO_BIN="${GO_BIN:-go}"
PRE_RECORD="${PRE_RECORD:-1}"
FULL_IMAGE="${SANDBOX_FULL_IMAGE:-}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required for the real Live/Takeover/Playback Fleet demo." >&2
  exit 1
fi

if [[ -z "$FULL_IMAGE" ]]; then
  for candidate in "sandbox/full:local" "sandbox/full:veronica" "sandbox-full:local"; do
    if docker image inspect "$candidate" >/dev/null 2>&1; then
      FULL_IMAGE="$candidate"
      break
    fi
  done
fi
if [[ -z "$FULL_IMAGE" ]]; then
  echo "Building sandbox/full:local from profiles/full..."
  docker build -t sandbox/full:local "${ROOT_DIR}/profiles/full"
  FULL_IMAGE="sandbox/full:local"
fi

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

LOCAL_CREDS="$TMP_DIR/local-auth.json"
FLEET_CREDS="$TMP_DIR/fleet-admins.json"
AUDIT_LOG="$TMP_DIR/fleet-audit.jsonl"
REC_DIR="$TMP_DIR/recordings"
REPO_DIR="$TMP_DIR/repo"
CFG_PATH="$TMP_DIR/config.toml"
BIN_PATH="$TMP_DIR/sandbox"
mkdir -p "$REC_DIR" "$REPO_DIR"
chmod 700 "$REC_DIR" "$REPO_DIR"

cleanup() {
  echo ""
  echo "Cleaning up Fleet live demo workspace and server..."
  if [[ "$WS_CREATED" -eq 1 ]] && [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
      curl -fsS --connect-timeout 3 --max-time 15 -K - -X DELETE \
        "http://127.0.0.1:${API_PORT}/composable/workspaces/ws-desktop-live" >/dev/null 2>&1 || true
  fi
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

cat >"$LOCAL_CREDS" <<EOF
{
  "version": 1,
  "principals": [
    {
      "subject": "demo-dev",
      "tenant_id": "tenant-fleet-live",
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
      "subject": "fleet-sre-demo",
      "role": "fleet_admin",
      "token_sha256": "${FLEET_HASH}",
      "scopes": [
        "fleet:read",
        "fleet:ops",
        "fleet:frame",
        "fleet:live",
        "fleet:takeover",
        "fleet:playback",
        "fleet:breakglass"
      ]
    }
  ]
}
EOF
chmod 600 "$FLEET_CREDS"

DOCKER_HOST_VAL="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"

cat >"$CFG_PATH" <<EOF
[application]
name = "sandbox-fleet-docker-live-demo"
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
driver = "file"

[repository.file]
path = "${REPO_DIR}/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
host = "${DOCKER_HOST_VAL}"
image = "${FULL_IMAGE}"
pull_policy = "never"
memory_bytes = 2147483648
nano_cpus = 2000000000
pids_limit = 1024
operation_timeout_seconds = 30
pull_timeout_seconds = 60
stop_timeout_seconds = 5
user = "1000:1000"
command = ["/usr/local/bin/sandbox-full-entrypoint"]
namespace = "fleet-live-demo"
controller_id = "fleet-live-demo"

[composable]
enabled = true
slot_idle_ttl_seconds = 1800

[composable.live]
enabled = true
rfb_enabled = true
host = "127.0.0.1"
port = ${LIVE_PORT}
ticket_ttl_seconds = 60
control_lease_ttl_seconds = 60
max_connections_per_slot = 8
max_total_connections = 32
idle_timeout_seconds = 300

[composable.frame_capture]
enabled = true
max_fps_per_slot = 2
default_max_width = 1280

[composable.recording]
enabled = true
storage_dir = "${REC_DIR}"
default_width = 1280
default_height = 720
default_fps = 12
default_bitrate_kbps = 1000
max_duration_seconds = 300

[capabilities.coding]
enabled = true
workspace_mount_mode = "none"

[capabilities.browser]
enabled = true
workspace_mount_mode = "none"

[capabilities.desktop]
enabled = true
workspace_mount_mode = "none"

[capabilities.full]
enabled = true
image = "${FULL_IMAGE}"
workspace_mount_mode = "none"
[capabilities.full.env]
DISPLAY = ":99"
FULL_ENABLE_X11 = "1"
FULL_SCREEN = "1280x720x24"
FULL_ENABLE_CDP = "0"

[fleet]
enabled = true
host = "127.0.0.1"
port = ${FLEET_PORT}
allowed_origins = ["http://127.0.0.1:${FLEET_PORT}"]
sync_interval_seconds = 2
stale_after_seconds = 10
audit_log_file = "${AUDIT_LOG}"

[fleet.auth]
mode = "bearer_file"
credentials_file = "${FLEET_CREDS}"

[fleet.capabilities.ops]
enabled = true

[fleet.capabilities.frame_preview]
enabled = true

[fleet.capabilities.live]
enabled = true
allow_takeover = true
control_lease_ttl_seconds = 60

[fleet.capabilities.playback]
enabled = true
allow_control = true
EOF
chmod 600 "$CFG_PATH"

echo "Building sandbox binary (using image: ${FULL_IMAGE})..."
(cd "$ROOT_DIR" && "$GO_BIN" build -o "$BIN_PATH" .)

echo "Starting sandbox serve (Docker API :${API_PORT}, Live :${LIVE_PORT}, Fleet Console :${FLEET_PORT})..."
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

echo "Provisioning real Docker full desktop workspace (ws-desktop-live)..."
printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
  curl -fsS --connect-timeout 5 --max-time 60 -K - -X POST "http://127.0.0.1:${API_PORT}/composable/workspaces" \
    -H "Content-Type: application/json" \
    -d '{"id":"ws-desktop-live","capabilities":["full"]}' >/dev/null
WS_CREATED=1

echo "Launching interactive desktop demo app inside sandbox DISPLAY=:99..."
LAUNCH_CMD='cat >/tmp/fleet-demo.html <<'\''HTML'\''
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Sandbox Live Desktop — Fleet Takeover Target</title>
<style>
  * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
  body { margin: 0; background: #09090b; color: #fafafa; padding: 32px; }
  .card { max-width: 980px; margin: 0 auto; background: #18181b; border: 1px solid #27272a; border-radius: 12px; padding: 28px; }
  .top { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #27272a; padding-bottom: 16px; margin-bottom: 22px; }
  .badge { background: #10b98122; color: #34d399; border: 1px solid #10b98155; padding: 5px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; }
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 22px; }
  .kpi { background: #09090b; border: 1px solid #27272a; border-radius: 10px; padding: 16px; }
  .kpi label { color: #a1a1aa; font-size: 12px; display: block; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .val { font-size: 26px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .row { display: flex; gap: 12px; align-items: center; margin-bottom: 16px; }
  button { background: #fafafa; color: #09090b; border: 0; border-radius: 8px; padding: 12px 20px; font-size: 15px; font-weight: 600; cursor: pointer; }
  button.secondary { background: #27272a; color: #fafafa; border: 1px solid #3f3f46; }
  input { flex: 1; background: #09090b; color: #fafafa; border: 1px solid #3f3f46; border-radius: 8px; padding: 12px 14px; font-size: 15px; }
  .log { background: #09090b; border: 1px solid #27272a; border-radius: 8px; padding: 14px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 13px; color: #a1a1aa; min-height: 110px; white-space: pre-wrap; }
</style>
</head>
<body>
  <div class="card">
    <div class="top">
      <div>
        <div style="font-size:22px;font-weight:700;">Sandbox Live Desktop (DISPLAY=:99)</div>
        <div style="color:#a1a1aa;font-size:14px;margin-top:4px;">Real Docker Container · Streamed via Fleet Console Same-Origin RFB 3.8 &lt;canvas&gt;</div>
      </div>
      <div class="badge" id="status-pill">LIVE · READY FOR TAKEOVER</div>
    </div>
    <div class="grid">
      <div class="kpi"><label>Container Clock (UTC)</label><div class="val" id="clock">--:--:--</div></div>
      <div class="kpi"><label>Human Takeover Clicks</label><div class="val" id="clicks">0</div></div>
      <div class="kpi"><label>Last Action</label><div class="val" id="last" style="font-size:18px;">Idle</div></div>
    </div>
    <div class="row">
      <button id="btn-approve">Approve Agent Step (+1)</button>
      <button id="btn-pause" class="secondary">Pause Agent</button>
      <input id="note" placeholder="Enable Takeover in Fleet Console, click here and type..." />
    </div>
    <div class="log" id="log">[sandbox] Desktop ready on :99 — open Fleet Console -> Live View -> Takeover to interact directly.</div>
  </div>
  <script>
    let clicks = 0;
    const logEl = document.getElementById("log");
    const addLog = (msg) => { logEl.textContent = "[" + new Date().toISOString().slice(11,19) + "] " + msg + "\n" + logEl.textContent; };
    setInterval(() => { document.getElementById("clock").textContent = new Date().toISOString().slice(11,19); }, 500);
    document.getElementById("btn-approve").addEventListener("click", () => {
      clicks++;
      document.getElementById("clicks").textContent = String(clicks);
      document.getElementById("last").textContent = "Approved #" + clicks;
      document.getElementById("status-pill").textContent = "HUMAN TAKEOVER ACTIVE";
      addLog("Operator clicked Approve Agent Step (#" + clicks + ")");
    });
    document.getElementById("btn-pause").addEventListener("click", () => {
      document.getElementById("last").textContent = "Paused";
      addLog("Operator clicked Pause Agent");
    });
    document.getElementById("note").addEventListener("input", (e) => {
      document.getElementById("last").textContent = "Typed (" + e.target.value.length + " chars)";
    });
  </script>
</body>
</html>
HTML
for i in $(seq 1 30); do
  if [ -S /tmp/.X11-unix/X99 ]; then break; fi
  sleep 0.25
done
DISPLAY=:99 nohup chromium --no-sandbox --disable-gpu --disable-dev-shm-usage --window-size=1280,720 --window-position=0,0 --app=file:///tmp/fleet-demo.html >/tmp/chromium.log 2>&1 &
sleep 2
echo "launched"'

EXEC_JSON="$(python3 -c 'import json,sys; print(json.dumps({"command":sys.argv[1],"timeout_seconds":25}))' "$LAUNCH_CMD")"
printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
  curl -fsS --connect-timeout 5 --max-time 35 -K - -X POST \
    "http://127.0.0.1:${API_PORT}/composable/workspaces/ws-desktop-live/exec" \
    -H "Content-Type: application/json" \
    -d "$EXEC_JSON" >/dev/null

if [[ "$PRE_RECORD" == "1" ]]; then
  echo "Capturing a 4-second Seekable VP8 WebM recording so Playback is ready immediately..."
  REC_RESP="$(printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
    curl -fsS --connect-timeout 5 --max-time 15 -K - -X POST \
      "http://127.0.0.1:${API_PORT}/composable/workspaces/ws-desktop-live/slots/full/recordings" \
      -H "Content-Type: application/json" \
      -d '{}')"
  REC_ID="$(printf '%s' "$REC_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("recording_id") or d.get("data",{}).get("recording_id",""))')"
  if [[ -n "$REC_ID" ]]; then
    sleep 4
    printf 'header = "Authorization: Bearer %s"\n' "$LOCAL_TOKEN" | \
      curl -fsS --connect-timeout 5 --max-time 25 -K - -X POST \
        "http://127.0.0.1:${API_PORT}/composable/recordings/${REC_ID}/finalize" \
        -H "Content-Type: application/json" \
        -d '{}' >/dev/null || true
  fi
fi

echo ""
echo "========================================================================"
echo "Sandbox Fleet Console — Real Docker Live View & Takeover Demo is READY!"
echo "  Login URL   : http://127.0.0.1:${FLEET_PORT}/login"
echo "  Admin Token : ${FLEET_TOKEN}"
echo "  Docker Image: ${FULL_IMAGE}"
echo ""
echo "Try in Fleet Console:"
echo "  1. Sign in with the Admin Token above and click the workspace row."
echo "  2. Click 'Snapshot' to capture a real on-demand PNG from DISPLAY=:99."
echo "  3. Click 'Live & Control' (protocol: product-rfb.v1) to watch the live"
echo "     ticking sandbox desktop, then click 'Take Control' to click buttons"
echo "     and type directly into the container."
echo "  4. Click 'Recordings' to play back the finalized Seekable WebM recording"
echo "     or start/finalize a new recording."
echo "  Tip: Toggle 中文/EN and System/Light/Dark themes anytime from the header or sidebar."
echo "========================================================================"
echo "Press Ctrl+C to cleanly destroy ws-desktop-live and shut down."

wait "$SERVER_PID"

#!/usr/bin/env bash
# End-to-end native Linux + real rootful Docker verification for the
# Local Composable Capability Layer, sandbox.capability/v1 plugins,
# atomic hot reload, workspace stateful Python code interpreter,
# SHA-256 snapshots, and UDS + SO_PEERCRED Web Gateway fencing.
#
# Usage:
#   ./scripts/linux-composable-smoke.sh
#   SANDBOX_BIN=/path/to/sandbox ./scripts/linux-composable-smoke.sh
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "ERROR: scripts/linux-composable-smoke.sh requires native Linux (got $(uname -s))" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for bin in docker python3 curl; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: required command '${bin}' not found in PATH" >&2
    exit 1
  fi
done
docker info >/dev/null

# Pick a numeric non-root workload UID:GID that matches the host controller UID
# (required by UDS DirManager and POSIX workspace backend without 0777).
CUR_UID="$(id -u)"
CUR_GID="$(id -g)"
if [ "${CUR_UID}" -eq 0 ]; then
  WORKLOAD_USER="1000:1000"
else
  WORKLOAD_USER="${CUR_UID}:${CUR_GID}"
fi

WORK_DIR="$(mktemp -d /tmp/sbx-smoke-XXXXXX)"
UDS_ROOT="$(mktemp -d /tmp/sbx-uds-XXXXXX)"
STATE_DIR="${WORK_DIR}/state"
POSIX_ROOT="${WORK_DIR}/workspaces"
PLUGINS_DIR="${WORK_DIR}/plugins"
REPO_FILE="${STATE_DIR}/instances.json"
AUTH_FILE="${WORK_DIR}/local-auth.json"
CFG_FILE="${WORK_DIR}/config.toml"
SERVER_LOG="${WORK_DIR}/sandbox-serve.log"
API_PORT="${SANDBOX_SMOKE_API_PORT:-18080}"
GW_PORT="${SANDBOX_SMOKE_GW_PORT:-18085}"
NS="smoke-$$"
CTRL="ctrl-smoke-$$"

mkdir -p "${STATE_DIR}" "${POSIX_ROOT}" "${PLUGINS_DIR}"

SERVER_PID=""
SANDBOX_BIN="${SANDBOX_BIN:-}"
BUILT_BIN=""

cleanup() {
  local rc=$?
  set +e
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
    for _ in $(seq 1 30); do
      kill -0 "${SERVER_PID}" 2>/dev/null || break
      sleep 0.2
    done
    kill -KILL "${SERVER_PID}" 2>/dev/null || true
  fi
  if [ "${rc}" -ne 0 ] && [ -f "${SERVER_LOG}" ]; then
    echo "=== sandbox serve log (tail) ===" >&2
    tail -n 120 "${SERVER_LOG}" >&2 || true
  fi
  # Sweep any smoke-namespace containers if a step aborted mid-flight.
  leftover="$(docker ps -aq --filter "label=io.github.shell-echo.sandbox.namespace=${NS}" 2>/dev/null || true)"
  if [ -n "${leftover}" ]; then
    docker rm -f ${leftover} >/dev/null 2>&1 || true
  fi
  docker rmi -f "sandbox/smoke-cli:${NS}" "sandbox/smoke-web:${NS}" "sandbox/coding-dev:${NS}" >/dev/null 2>&1 || true
  rm -rf "${UDS_ROOT}" "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

if [ -z "${SANDBOX_BIN}" ]; then
  if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: set SANDBOX_BIN or install Go to build sandbox" >&2
    exit 1
  fi
  BUILT_BIN="${WORK_DIR}/sandbox"
  echo "==> [1/7] Building sandbox binary"
  (cd "${REPO_ROOT}" && go build -o "${BUILT_BIN}" .)
  SANDBOX_BIN="${BUILT_BIN}"
fi

echo "==> [2/7] Validating all built-ins, Flutter reference plugin, and scaffolding smoke plugins"
for cap in coding coding-dev browser desktop full vscode jupyter; do
  "${SANDBOX_BIN}" capability validate "${REPO_ROOT}/profiles/${cap}/capability.yaml"
done
"${SANDBOX_BIN}" capability validate "${REPO_ROOT}/examples/plugins/flutter"
"${SANDBOX_BIN}" capability init smoke-cli --adapter exec --dir "${PLUGINS_DIR}" --image "sandbox/smoke-cli:${NS}"
"${SANDBOX_BIN}" capability init smoke-web --adapter web-http --dir "${PLUGINS_DIR}" --image "sandbox/smoke-web:${NS}"
"${SANDBOX_BIN}" capability validate "${PLUGINS_DIR}"
"${SANDBOX_BIN}" capability list --plugins-dir "${PLUGINS_DIR}" >/dev/null

echo "==> [3/7] Building lightweight Alpine 3.23 Docker images (coding-dev, smoke-cli, smoke-web)"
docker build -q -t "sandbox/coding-dev:${NS}" "${REPO_ROOT}/profiles/coding-dev/image" >/dev/null
docker build -q -t "sandbox/smoke-cli:${NS}" "${PLUGINS_DIR}/smoke-cli" >/dev/null
docker build -q -t "sandbox/smoke-web:${NS}" "${PLUGINS_DIR}/smoke-web" >/dev/null

echo "==> [4/7] Writing mode-0600 credentials and hardened config.toml (workload user=${WORKLOAD_USER})"
ADMIN_TOKEN="smoke-admin-token-$$"
TENANT_TOKEN="smoke-tenant-token-$$"
python3 - "${AUTH_FILE}" "${ADMIN_TOKEN}" "${TENANT_TOKEN}" <<'PY'
import hashlib, json, os, sys

auth_path, admin_tok, tenant_tok = sys.argv[1], sys.argv[2], sys.argv[3]
payload = {
    "version": 1,
    "principals": [
        {
            "subject": "smoke-admin",
            "tenant_id": "tenant-smoke",
            "token_sha256": hashlib.sha256(admin_tok.encode()).hexdigest(),
            "scopes": [
                "instances:admin",
                "composable:read",
                "composable:rw",
                "composable:grant",
                "composable:grant:view",
            ],
        },
        {
            "subject": "smoke-tenant",
            "tenant_id": "tenant-smoke",
            "token_sha256": hashlib.sha256(tenant_tok.encode()).hexdigest(),
            "scopes": [
                "composable:read",
                "composable:rw",
                "composable:grant",
                "composable:grant:view",
            ],
        },
    ],
}
fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
PY

write_config() {
  local enabled_plugins_toml="$1"
  cat > "${CFG_FILE}" <<EOF
[application]
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${API_PORT}

[server.api_auth]
mode = "bearer_file"
credentials_file = "${AUTH_FILE}"

[repository]
driver = "file"

[repository.file]
path = "${REPO_FILE}"

[runtime]
driver = "docker"

[runtime.docker]
namespace = "${NS}"
controller_id = "${CTRL}"
user = "${WORKLOAD_USER}"
pull_policy = "never"

[runtime.docker.workspace_storage]
mode = "posix"

[runtime.docker.workspace_storage.posix]
root = "${POSIX_ROOT}"
require_mount = false

[composable]
enabled = true
plugins_dir = "${PLUGINS_DIR}"
enabled_plugins = ${enabled_plugins_toml}
default_workload_user = "${WORKLOAD_USER}"
max_total_slots = 8
max_total_memory_bytes = 8589934592
max_workspace_slots = 4
max_workspace_memory_bytes = 4294967296
slot_idle_ttl_seconds = 30
slot_idle_protected_capabilities = ["coding"]

[composable.uds]
socket_root = "${UDS_ROOT}"

[composable.gateway]
enabled = true
host = "127.0.0.1"
port = ${GW_PORT}
base_domain = "localhost"
grant_ttl_seconds = 60
session_ttl_seconds = 600

[capabilities.coding]
enabled = true
image = "sandbox/coding-dev:${NS}"
warm_min_ready = 0
warm_max_idle = 0
EOF
}

# Start with only smoke-web enabled; smoke-cli will be enabled via LIVE HOT RELOAD!
write_config '["smoke-web"]'

echo "==> [5/7] Starting sandbox serve on 127.0.0.1:${API_PORT} (Gateway 127.0.0.1:${GW_PORT})"
"${SANDBOX_BIN}" serve --config "${CFG_FILE}" >"${SERVER_LOG}" 2>&1 &
SERVER_PID="$!"

for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:${API_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "ERROR: sandbox serve exited prematurely" >&2
    exit 1
  fi
  sleep 0.2
done
curl -fsS "http://127.0.0.1:${API_PORT}/health" >/dev/null

echo "==> [6/7] Running live E2E verification (exec, code kernel, snapshots, hot reload, UDS Gateway view/revoke)"
PYTHONPATH="${REPO_ROOT}/sdk/python" python3 - \
  "http://127.0.0.1:${API_PORT}" \
  "${ADMIN_TOKEN}" \
  "${TENANT_TOKEN}" \
  "${CFG_FILE}" <<'PY'
import http.client
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

from sandbox import SandboxClient, SandboxError

endpoint, admin_tok, tenant_tok, cfg_path = sys.argv[1:5]
tenant = SandboxClient(endpoint=endpoint, api_token=tenant_tok)

# 1. Discovery metadata
caps = {c.id: c for c in tenant.list_capabilities()}
assert "coding" in caps and caps["coding"].source == "builtin", caps
assert "smoke-web" in caps and caps["smoke-web"].source == "plugin", caps
assert "smoke-cli" not in caps, "smoke-cli must not be enabled before hot reload"
print("  [ok] capability discovery (builtin + plugin metadata)")

ws = tenant.create_workspace("ws-linux-smoke", ["coding"])
try:
    # 2. Auto-routed workspace exec
    ex = tenant.exec_in_workspace(ws.id, "printf 'hello-from-coding' > /mnt/user-data/hello.txt && cat /mnt/user-data/hello.txt", if_match=ws.etag)
    assert ex.result.exit_code == 0 and ex.result.stdout == "hello-from-coding", ex
    print("  [ok] auto-routed workspace exec on coding-dev base")

    # 3. Workspace-level stateful Python code interpreter
    ctx = tenant.create_workspace_code_context(ws.id, language="python", if_match=ws.etag)
    try:
        tenant.execute_workspace_code(ws.id, ctx.context_id, "val = 21")
        c2 = tenant.execute_workspace_code(
            ws.id,
            ctx.context_id,
            "data = open('/mnt/user-data/hello.txt').read(); print(f'{data}:{val * 2}'); val * 2",
        )
        assert c2.stdout.strip() == "hello-from-coding:42" and c2.result == "42", c2
    finally:
        tenant.delete_workspace_code_context(ws.id, ctx.context_id)
    print("  [ok] workspace-level stateful Python code interpreter (state + shared /mnt/user-data)")

    # 4. SHA-256 Workspace snapshot create -> mutate -> restore -> verify -> delete
    snap = tenant.create_snapshot(ws.id, name="cp-1", if_match=ws.etag)
    try:
        tenant.exec_in_workspace(ws.id, "printf 'mutated' > /mnt/user-data/hello.txt", if_match=ws.etag)
        prev_gen = ws.generation
        restored = tenant.restore_snapshot(ws.id, snap.snapshot_id, if_match=ws.etag)
        assert restored.workspace_generation == prev_gen + 1, (restored, prev_gen)
        ws = tenant.inspect_workspace(ws.id)
        assert ws.generation == restored.workspace_generation, (ws, restored)
        chk = tenant.exec_in_workspace(ws.id, "cat /mnt/user-data/hello.txt", if_match=ws.etag)
        assert chk.result.stdout == "hello-from-coding", chk
    finally:
        tenant.delete_snapshot(snap.snapshot_id)
    print("  [ok] SHA-256 workspace snapshot rollback & generation bump verified")

    # 5. Live atomic hot reload: tenant denied 403, admin reloads config with smoke-cli enabled!
    req_tenant_reload = urllib.request.Request(
        f"{endpoint}/composable/capabilities/reload",
        method="POST",
        headers={"Authorization": f"Bearer {tenant_tok}"},
    )
    try:
        urllib.request.urlopen(req_tenant_reload, timeout=10)
        raise AssertionError("expected 403 for tenant-scoped reload")
    except urllib.error.HTTPError as exc:
        assert exc.code == 403, f"expected 403, got {exc.code}"

    with open(cfg_path, "r", encoding="utf-8") as fh:
        cfg_text = fh.read()
    updated = cfg_text.replace('enabled_plugins = ["smoke-web"]', 'enabled_plugins = ["smoke-web", "smoke-cli"]')
    assert updated != cfg_text
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(updated)

    req_admin_reload = urllib.request.Request(
        f"{endpoint}/composable/capabilities/reload",
        method="POST",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    with urllib.request.urlopen(req_admin_reload, timeout=15) as resp:
        assert resp.status == 200
        reload_body = json.loads(resp.read().decode("utf-8"))
        reloaded_ids = {item["id"] for item in reload_body["data"]["capabilities"]}
        assert "smoke-cli" in reloaded_ids, reload_body

    # Immediately execute on hot-reloaded smoke-cli plugin sharing /mnt/user-data!
    ex_plugin = tenant.exec_in_workspace(
        ws.id,
        "cat /mnt/user-data/hello.txt && printf ':%s' \"$TOOL_CACHE_DIR\"",
        capability="smoke-cli",
        if_match=ws.etag,
    )
    assert ex_plugin.provided_by == "smoke-cli" and ex_plugin.auto_attached is True, ex_plugin
    assert ex_plugin.result.stdout == "hello-from-coding:/home/sandbox/.cache/smoke-cli", ex_plugin
    print("  [ok] zero-restart atomic hot reload + smoke-cli plugin env & shared workspace")

    # 6. Native Linux UDS + SO_PEERCRED + Web Gateway view mode + real-time revocation
    grant = tenant.issue_slot_grant(ws.id, "smoke-web", access_mode="view", auto_attach=True)
    assert grant.access_mode == "view" and grant.origin.startswith("http://"), grant

    # Connect directly to 127.0.0.1:<gw_port> with explicit Host header so the
    # smoke test never depends on runner DNS/IPv6 resolution of *.localhost.
    parsed_origin = urllib.parse.urlsplit(grant.origin)
    gw_port = parsed_origin.port or 80
    gw_host = parsed_origin.netloc

    def gw_request(method, path, *, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", gw_port, timeout=10)
        try:
            req_headers = {"Host": gw_host}
            if headers:
                req_headers.update(headers)
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    redeem_path = urllib.parse.urlsplit(grant.redeem_url).path or "/_sandbox/redeem"
    status, headers, _ = gw_request(
        "POST",
        redeem_path,
        body=json.dumps({"grant": grant.grant_token}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert status == 303, f"expected 303 on redeem, got {status}"
    set_cookie = next((v for k, v in headers.items() if k.lower() == "set-cookie"), "")
    cookie_pair = set_cookie.split(";", 1)[0].strip()
    assert cookie_pair, f"missing session cookie on redeem: {headers}"

    # Authenticated GET in view mode succeeds with mode=view + injected read-only banner
    status, _, raw_html = gw_request("GET", "/", headers={"Cookie": cookie_pair})
    html = raw_html.decode("utf-8", errors="replace")
    assert status == 200, f"expected 200 on view GET, got {status}: {html}"
    assert "mode=view" in html and "READ-ONLY" in html.upper(), html

    # Mutating POST in view mode is rejected by Web Gateway view_policy
    status, _, body_post = gw_request(
        "POST",
        "/mutate",
        body=b"x=1",
        headers={"Cookie": cookie_pair, "Origin": grant.origin},
    )
    assert status in (403, 405), f"expected 403/405 for view POST, got {status}: {body_post!r}"

    # Revoke grant -> immediate 401/403
    rev = tenant.revoke_grant(grant.grant_id)
    assert rev.revoked is True, rev
    status, _, body_rev = gw_request("GET", "/", headers={"Cookie": cookie_pair})
    assert status in (401, 403), f"expected 401/403 after revoke, got {status}: {body_rev!r}"
    print("  [ok] native Linux UDS + SO_PEERCRED Web Gateway view fencing & instant revocation")
finally:
    tenant.destroy_workspace(ws.id, if_match=ws.etag)
    print("  [ok] workspace destroyed cleanly with If-Match")
PY

echo "==> [7/7] Verifying zero leftover Docker containers in namespace ${NS}"
REMAINING="$(docker ps -aq --filter "label=io.github.shell-echo.sandbox.namespace=${NS}")"
if [ -n "${REMAINING}" ]; then
  echo "ERROR: leftover Docker containers detected: ${REMAINING}" >&2
  exit 1
fi

echo "PASS: Native Linux Composable & Capability Plugin Standard E2E smoke succeeded with zero residue!"

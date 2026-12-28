#!/usr/bin/env bash
set -euo pipefail

# One-command reproducible 6-dimension infrastructure benchmark for sandbox.
# Usage:
#   ./benchmarks/run-benchmark.sh [--cold-iters 8] [--prestarted-size 5] [--exec-iters 25] [--concurrency 5,10]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Reject user arguments that would override wrapper-managed internal flags
# (use SANDBOX_BENCH_PORT / SANDBOX_BENCH_OUT environment variables instead).
for arg in "$@"; do
  case "${arg}" in
    --endpoint|--endpoint=*|--controller-id|--controller-id=*|--output-json|--output-json=*|--no-overwrite|--no-overwrite=*|--staged-output|--staged-output=*)
      echo "ERROR: ${arg} is managed internally by run-benchmark.sh (use SANDBOX_BENCH_PORT or SANDBOX_BENCH_OUT instead)." >&2
      exit 2
      ;;
  esac
done
if [[ -n "${SANDBOX_BENCH_PORT:-}" ]]; then
  PORT="${SANDBOX_BENCH_PORT}"
else
  PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
fi
GO_BIN="${GO_BIN:-go}"
GO_BIN="$(command -v "${GO_BIN}")"
RUN_UUID="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:8])')"
CONTROLLER_ID="bench-$$-${RUN_UUID}"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_JSON_EXPLICIT=0
if [[ -n "${SANDBOX_BENCH_OUT:-}" ]]; then
  OUT_JSON="${SANDBOX_BENCH_OUT}"
  OUT_JSON_EXPLICIT=1
else
  OUT_JSON="${REPO_ROOT}/benchmarks/results/run-${RUN_STAMP}-${RUN_UUID}.json"
fi
TMP_DIR="$(mktemp -d)"
STAGED_JSON="${TMP_DIR}/staged-report.json"
SERVER_PID=""
SIGNAL_EXIT=0
IN_CLEANUP=0

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required to run the infrastructure benchmark." >&2
  rm -rf "${TMP_DIR}"
  exit 1
fi

verify_pid_owns_port() {
  local pid="$1"
  local port="$2"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -a -p "${pid}" -iTCP:"${port}" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -ltnp "sport = :${port}" 2>/dev/null | grep -q "pid=${pid},"
    return $?
  fi
  echo "ERROR: neither lsof nor ss is available to verify benchmark server port ownership." >&2
  return 2
}

handle_signal() {
  local sig_rc="$1"
  SIGNAL_EXIT="${sig_rc}"
  # If cleanup() is already on the call stack (even on its very first line
  # before IN_CLEANUP=1 executes), only record SIGNAL_EXIT without aborting.
  local fn=""
  for fn in "${FUNCNAME[@]}"; do
    if [[ "${fn}" == "cleanup" ]]; then
      return 0
    fi
  done
  if [[ "${IN_CLEANUP}" -eq 1 ]]; then
    return 0
  fi
  exit "${sig_rc}"
}

server_process_active() {
  local pid="$1"
  if ! kill -0 "${pid}" 2>/dev/null; then
    return 1
  fi
  if command -v ps >/dev/null 2>&1; then
    local state=""
    if state="$(ps -o state= -p "${pid}" 2>/dev/null)"; then
      state="${state//[[:space:]]/}"
      if [[ -z "${state}" || "${state}" == Z* ]]; then
        return 1
      fi
    elif ! kill -0 "${pid}" 2>/dev/null; then
      return 1
    fi
  fi
  return 0
}

cleanup() {
  local exit_code=$?
  local cleanup_failed=0
  local cleanup_reasons=""
  IN_CLEANUP=1
  set +e
  trap '' HUP PIPE

  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    # Poll with a real bounded grace window (50 x 0.2s = 10s) so a hung process
    # ignoring SIGTERM always escalates to SIGKILL instead of blocking forever
    # inside `wait`, while checking zombie state so normal exits break out early.
    local wait_tries=0
    while server_process_active "${SERVER_PID}"; do
      if [[ "${wait_tries}" -ge 50 ]]; then
        kill -9 "${SERVER_PID}" 2>/dev/null || true
        break
      fi
      sleep 0.2
      wait_tries=$((wait_tries + 1))
    done
    local kill_tries=0
    while server_process_active "${SERVER_PID}"; do
      if [[ "${kill_tries}" -ge 25 ]]; then
        break
      fi
      sleep 0.1
      kill_tries=$((kill_tries + 1))
    done
    # Fail closed if the server remained active after SIGKILL; otherwise reap
    # the exited/zombie child (retrying if a trapped signal interrupts `wait`).
    if server_process_active "${SERVER_PID}"; then
      echo "ERROR: sandbox serve process (pid=${SERVER_PID}) remained active after SIGTERM and SIGKILL" >&2 || true
      cleanup_failed=1
      cleanup_reasons="${cleanup_reasons}wrapper_server_shutdown_failed,"
      exit_code=1
    else
      local reap_tries=0
      while [[ "${reap_tries}" -eq 0 ]] || kill -0 "${SERVER_PID}" 2>/dev/null; do
        wait "${SERVER_PID}" 2>/dev/null || true
        reap_tries=$((reap_tries + 1))
        if ! kill -0 "${SERVER_PID}" 2>/dev/null || [[ "${reap_tries}" -ge 5 ]]; then
          break
        fi
      done
    fi
    SERVER_PID=""
  fi
  if ! (trap '' INT TERM; python3 -u - "${CONTROLLER_ID}" <<'PY'
import re, signal, subprocess, sys
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)

def log_stderr(msg):
    try:
        print(msg, file=sys.stderr)
    except (OSError, UnicodeError):
        pass

controller_id = sys.argv[1]
try:
    ps = subprocess.run(
        ["docker", "ps", "-aq", "--no-trunc", "--filter", f"label=io.github.shell-echo.sandbox.controller-id={controller_id}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
    )
except (subprocess.TimeoutExpired, OSError) as exc:
    log_stderr(f"ERROR: fallback residual container query failed for controller {controller_id}: {exc}")
    sys.exit(1)

if ps.returncode != 0:
    err_txt = ps.stderr.decode("utf-8", errors="replace").strip()
    log_stderr(f"ERROR: fallback residual container query failed (rc={ps.returncode}): {err_txt}")
    sys.exit(1)

raw = ps.stdout
if not raw:
    sys.exit(0)

# Strictly validate raw binary lines without NUL-stripping or shell word-splitting.
if raw.endswith(b"\n"):
    raw = raw[:-1]
lines = raw.split(b"\n")

valid_ids = []
invalid_count = 0
for line in lines:
    if re.fullmatch(rb"[0-9a-f]{64}", line):
        valid_ids.append(line.decode("ascii"))
    else:
        log_stderr(f"ERROR: unexpected non-container-ID bytes in docker ps stdout: {line!r}")
        invalid_count += 1

if valid_ids:
    log_stderr(f"ERROR: fallback cleanup found {len(valid_ids)} residual container(s) for controller {controller_id}")
    try:
        rm = subprocess.run(["docker", "rm", "-f", *valid_ids], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=15)
        if rm.returncode != 0:
            log_stderr(f"ERROR: fallback docker rm -f failed for controller {controller_id}: {rm.stderr.strip()}")
    except (subprocess.TimeoutExpired, OSError) as exc:
        log_stderr(f"ERROR: fallback docker rm -f failed for controller {controller_id}: {exc}")

if valid_ids or invalid_count > 0:
    sys.exit(1)
PY
  ); then
    cleanup_failed=1
    cleanup_reasons="${cleanup_reasons}wrapper_residual_containers,"
    exit_code=1
  fi

  if ! (trap '' INT TERM; python3 -u - "${CONTROLLER_ID}" <<'PY'
import re, signal, subprocess, sys
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)

def log_stderr(msg):
    try:
        print(msg, file=sys.stderr)
    except (OSError, UnicodeError):
        pass

controller_id = sys.argv[1]
try:
    vls = subprocess.run(
        ["docker", "volume", "ls", "-q", "--filter", f"label=io.github.shell-echo.sandbox.controller-id={controller_id}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
    )
except (subprocess.TimeoutExpired, OSError) as exc:
    log_stderr(f"ERROR: fallback residual volume query failed for controller {controller_id}: {exc}")
    sys.exit(1)

if vls.returncode != 0:
    err_txt = vls.stderr.decode("utf-8", errors="replace").strip()
    log_stderr(f"ERROR: fallback residual volume query failed (rc={vls.returncode}): {err_txt}")
    sys.exit(1)

raw = vls.stdout
if not raw:
    sys.exit(0)

if raw.endswith(b"\n"):
    raw = raw[:-1]
lines = raw.split(b"\n")
expected_prefix = f"sandbox-bench-vol-{controller_id}-".encode("ascii")

valid_vols = []
invalid_count = 0
for line in lines:
    if line.startswith(expected_prefix) and re.fullmatch(rb"[a-zA-Z0-9][a-zA-Z0-9_.-]{1,127}", line):
        valid_vols.append(line.decode("ascii"))
    else:
        log_stderr(f"ERROR: unexpected volume name bytes in docker volume ls stdout: {line!r}")
        invalid_count += 1

if valid_vols:
    log_stderr(f"ERROR: fallback cleanup found {len(valid_vols)} residual volume(s) for controller {controller_id}")
    try:
        rm = subprocess.run(["docker", "volume", "rm", "-f", *valid_vols], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=15)
        if rm.returncode != 0:
            log_stderr(f"ERROR: fallback docker volume rm -f failed for controller {controller_id}: {rm.stderr.strip()}")
    except (subprocess.TimeoutExpired, OSError) as exc:
        log_stderr(f"ERROR: fallback docker volume rm -f failed for controller {controller_id}: {exc}")

if valid_vols or invalid_count > 0:
    sys.exit(1)
PY
  ); then
    cleanup_failed=1
    cleanup_reasons="${cleanup_reasons}wrapper_residual_volumes,"
    exit_code=1
  fi

  # Defer publishing the final JSON report until all wrapper teardown and
  # residual container/volume checks have finished. Mask INT/TERM at the commit
  # boundary before re-checking SIGNAL_EXIT so either the run aborts before
  # publishing (exiting with SIGNAL_EXIT and no report) or finishes publishing
  # atomically with an exit code matching the committed report's gate_summary.
  trap '' INT TERM
  if [[ "${SIGNAL_EXIT}" -eq 0 && -f "${STAGED_JSON}" ]]; then
    if ! (trap '' INT TERM; python3 -u - "${STAGED_JSON}" "${OUT_JSON}" "${OUT_JSON_EXPLICIT}" "${cleanup_failed}" "${cleanup_reasons}" "${TMP_DIR}" "${exit_code}" <<'PY'
import json, os, shutil, signal, sys, uuid
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)

staged_path = sys.argv[1]
out_path = os.path.abspath(sys.argv[2])
allow_overwrite = sys.argv[3] == "1"
cleanup_failed = sys.argv[4] == "1"
cleanup_reasons = [r for r in sys.argv[5].split(",") if r]
tmp_dir = sys.argv[6]
wrapper_exit_code = int(sys.argv[7])

with open(staged_path, "r", encoding="utf-8") as f:
    report = json.load(f)

if cleanup_failed or wrapper_exit_code != 0:
    gs = report.get("gate_summary")
    if not isinstance(gs, dict):
        gs = {"passed": False, "failures": []}
        report["gate_summary"] = gs
    gs["passed"] = False
    failures = gs.get("failures")
    if not isinstance(failures, list):
        failures = []
        gs["failures"] = failures
    extra_reasons = list(cleanup_reasons)
    if cleanup_failed and not extra_reasons:
        extra_reasons.append("wrapper_cleanup_failed")
    if wrapper_exit_code != 0 and not failures and not extra_reasons:
        extra_reasons.append(f"wrapper_nonzero_exit_{wrapper_exit_code}")
    for reason in extra_reasons:
        if reason not in failures:
            failures.append(reason)

os.makedirs(os.path.dirname(out_path), exist_ok=True)
dest_stage = None
try:
    fh = None
    for _ in range(16):
        candidate_stage = f"{out_path}.stage-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        try:
            fh = open(candidate_stage, "x", encoding="utf-8")
        except FileExistsError:
            continue
        dest_stage = candidate_stage
        break
    if fh is None or dest_stage is None:
        raise RuntimeError(f"failed to allocate non-existing staging file for {out_path}")
    with fh:
        json.dump(report, fh, indent=2)
    shutil.rmtree(tmp_dir)
    if allow_overwrite:
        os.replace(dest_stage, out_path)
        dest_stage = None
        saved = out_path
    else:
        base, ext = os.path.splitext(out_path)
        candidate = out_path
        saved = None
        for _ in range(16):
            try:
                os.link(dest_stage, candidate)
            except FileExistsError:
                candidate = f"{base}-{uuid.uuid4().hex[:6]}{ext}"
                continue
            try:
                os.unlink(dest_stage)
                dest_stage = None
            except BaseException as unlink_err:
                try:
                    os.unlink(candidate)
                except OSError as rollback_err:
                    try:
                        print(
                            f"ERROR: published report {candidate} could not be rolled back after stage unlink failed "
                            f"(unlink={unlink_err}; rollback={rollback_err})",
                            file=sys.stderr,
                        )
                    except (OSError, UnicodeError):
                        pass
                raise
            saved = candidate
            break
        if saved is None:
            raise RuntimeError(f"failed to allocate non-existing report path from {out_path}")
except BaseException:
    if dest_stage is not None:
        try:
            os.unlink(dest_stage)
        except FileNotFoundError:
            pass
        except OSError as unlink_exc:
            try:
                print(f"WARN: failed to remove staging file {dest_stage}: {unlink_exc}", file=sys.stderr)
            except (OSError, UnicodeError):
                pass
    raise

try:
    final_passed = bool(isinstance(report.get("gate_summary"), dict) and report["gate_summary"].get("passed") is True)
    print(f"Final Gate Status            : {'PASS' if final_passed else 'FAIL'}")
    print(f"Published Report             : {saved}", flush=True)
except (OSError, UnicodeError):
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except OSError:
        import io
        try:
            sys.stdout.close()
        except OSError:
            pass
        sys.stdout = io.StringIO()
PY
    ); then
      echo "ERROR: failed to publish benchmark report to ${OUT_JSON}" >&2 || true
      exit_code=1
    fi
  fi

  rm -rf "${TMP_DIR}"
  if [[ "${SIGNAL_EXIT}" -ne 0 ]]; then
    exit_code="${SIGNAL_EXIT}"
  fi
  exit "${exit_code}"
}
trap cleanup EXIT
trap 'handle_signal 130' INT
trap 'handle_signal 143' TERM

echo "==> Building sandbox binary..."
BIN="${TMP_DIR}/sandbox"
(cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${BIN}" .)

DOCKER_HOST_VAL="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"
mkdir -p "${TMP_DIR}/repo"
cat >"${TMP_DIR}/bench.toml" <<EOF
[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = ${PORT}

[repository]
driver = "file"

[repository.file]
path = "${TMP_DIR}/repo/instances.json"

[runtime]
driver = "docker"

[runtime.docker]
host = "${DOCKER_HOST_VAL}"
image = "alpine:3.23"
pull_policy = "if_not_present"
memory_bytes = 268435456
nano_cpus = 1000000000
pids_limit = 128
operation_timeout_seconds = 30
pull_timeout_seconds = 180
stop_timeout_seconds = 5
user = "1000:1000"
namespace = "benchmark"
controller_id = "${CONTROLLER_ID}"

[logger]
level = "warn"
EOF

echo "==> Starting sandbox serve (Docker driver) on 127.0.0.1:${PORT} (controller=${CONTROLLER_ID})..."
"${BIN}" serve --config "${TMP_DIR}/bench.toml" >"${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!

READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "ERROR: spawned sandbox serve (pid=${SERVER_PID}) exited prematurely; refusing to probe port ${PORT}." >&2
    cat "${TMP_DIR}/server.log" >&2
    exit 1
  fi
  port_rc=0
  verify_pid_owns_port "${SERVER_PID}" "${PORT}" || port_rc=$?
  if [[ "${port_rc}" -eq 2 ]]; then
    exit 1
  fi
  if [[ "${port_rc}" -eq 0 ]] && \
     curl --connect-timeout 1 --max-time 2 -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1 && \
     curl --connect-timeout 1 --max-time 2 -fsS "http://127.0.0.1:${PORT}/instances" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.2
done
if [[ "${READY}" -ne 1 ]] || ! kill -0 "${SERVER_PID}" 2>/dev/null; then
  echo "ERROR: spawned sandbox serve (pid=${SERVER_PID}) did not bind and pass readiness on 127.0.0.1:${PORT}." >&2
  cat "${TMP_DIR}/server.log" >&2
  exit 1
fi

set +e
GO_BIN="${GO_BIN}" python3 -u "${REPO_ROOT}/benchmarks/bench_runner.py" \
  "$@" \
  --endpoint "http://127.0.0.1:${PORT}" \
  --controller-id "${CONTROLLER_ID}" \
  --output-json "${STAGED_JSON}" \
  --staged-output
RUNNER_RC=$?
set -e

exit "${RUNNER_RC}"

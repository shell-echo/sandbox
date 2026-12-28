#!/usr/bin/env bash
# Reproducible same-host comparison with workload-specific readiness probes for Linux Docker hosts.
#
# Measures:
#   - Tier A: sandbox `coding` profile (real `sandbox serve` 6-dimension suite)
#   - Tier B: sandbox `browser` profile (hardened Chromium CDP ready + docker stats MemUsage)
#   - Tier C: Full GUI Sandbox comparison on the EXACT same host & Docker daemon:
#       * sandbox `full / workbench` (TigerVNC + XFCE4 + Full GUI Chromium + PTY)
#       * ghcr.io/agent-infra/sandbox:latest (Chrome + VNC + Terminal + VS Code + Jupyter)
#       * ghcr.io/m1k1o/neko/chromium:latest (WebRTC + Xorg + Chromium + PulseAudio)
#
# Note: Readiness probes and bundled services intentionally differ by image;
# treat this as a same-host comparison with transparent service inventories,
# not a strict task-identical apples-to-apples benchmark.
#
# All images are pre-pulled/built BEFORE timing so cold-start measures pure container
# and service initialization (not network download speed).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ITERS="${ITERS:-3}"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_JSON_EXPLICIT=0
if [[ -n "${OUT_JSON:-}" ]]; then
  OUT_JSON_EXPLICIT=1
else
  OUT_JSON="${REPO_ROOT}/benchmarks/results/peer-run-${RUN_STAMP}-$$.json"
fi

exec python3 -u - "${REPO_ROOT}" "${ITERS}" "${OUT_JSON}" "${OUT_JSON_EXPLICIT}" <<'PY'
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

REPO_ROOT = sys.argv[1]
ITERS_RAW = sys.argv[2]
OUT_JSON = sys.argv[3]
OUT_JSON_EXPLICIT = sys.argv[4] == "1"
RUN_ID = uuid.uuid4().hex[:8]
TMP_DIR = None
ITERS = 3
_pending_sigterm = None

def _handle_sigterm(signum, _frame):
    # Never raise asynchronously inside the signal handler; record pending
    # signal so Popen creation and process-group/container cleanup always run
    # uninterrupted and exit cleanly at explicit safe checkpoints.
    global _pending_sigterm
    if _pending_sigterm is None:
        _pending_sigterm = signum

def _check_pending_sigterm():
    if _pending_sigterm is not None:
        raise SystemExit(128 + _pending_sigterm)

signal.signal(signal.SIGTERM, _handle_sigterm)
signal.signal(signal.SIGINT, _handle_sigterm)

class CommandExecutionError(RuntimeError):
    pass

class ProcessGroupCleanupError(RuntimeError):
    pass

class PublishedReportCleanupError(RuntimeError):
    def __init__(self, published_path, unlink_error, rollback_error):
        self.published_path = published_path
        self.unlink_error = unlink_error
        self.rollback_error = rollback_error
        super().__init__(
            f"published report {published_path} could not be rolled back after stage unlink failed "
            f"(unlink={unlink_error}; rollback={rollback_error})"
        )

def _pgid_alive(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

def _cleanup_process_group(proc, grace_seconds=15.0):
    if proc is None:
        return "", ""
    pgid = proc.pid
    out_chunks = []
    err_chunks = []

    def _reap_step(timeout):
        if proc.poll() is not None:
            return
        try:
            o, e = proc.communicate(timeout=timeout)
            if o:
                out_chunks.append(o)
            if e:
                err_chunks.append(e)
        except subprocess.TimeoutExpired:
            pass

    cleanup_err = None
    try:
        if _pgid_alive(pgid):
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + grace_seconds
        while _pgid_alive(pgid) and time.monotonic() < deadline:
            if proc.poll() is None:
                _reap_step(max(0.05, min(0.2, deadline - time.monotonic())))
            else:
                time.sleep(0.05)

        if _pgid_alive(pgid):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            kill_deadline = time.monotonic() + 5.0
            while _pgid_alive(pgid) and time.monotonic() < kill_deadline:
                if proc.poll() is None:
                    _reap_step(0.2)
                else:
                    time.sleep(0.05)

        if proc.poll() is None:
            _reap_step(2.0)
            if proc.poll() is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                _reap_step(2.0)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass

        if proc.poll() is None or _pgid_alive(pgid):
            cleanup_err = ProcessGroupCleanupError(
                f"process group {pgid} did not terminate within bounded SIGTERM/SIGKILL cleanup"
            )
    except ProcessGroupCleanupError as exc:
        cleanup_err = exc
    except Exception as exc:
        cleanup_err = ProcessGroupCleanupError(
            f"failed to clean up process group {pgid}: {exc}"
        )
        cleanup_err.__cause__ = exc
    finally:
        close_errors = []
        for stream_name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if stream is None:
                continue
            try:
                if not stream.closed:
                    stream.close()
            except Exception as close_exc:
                close_errors.append((stream_name, close_exc))
        if cleanup_err is None and close_errors:
            first_name, first_exc = close_errors[0]
            cleanup_err = ProcessGroupCleanupError(
                f"failed to close {first_name} pipe for process group {pgid}: {first_exc}"
            )
            cleanup_err.__cause__ = first_exc
    if cleanup_err is not None:
        raise cleanup_err
    return "".join(out_chunks), "".join(err_chunks)

def alloc_free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def _log_stderr(msg):
    try:
        print(msg, file=sys.stderr)
    except (OSError, UnicodeError):
        pass

def _unlink_owned_stage(stage_path):
    if not stage_path:
        return
    try:
        os.unlink(stage_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        _log_stderr(f"WARN: failed to remove staging file {stage_path}: {exc}")

def stage_json_report(path, payload):
    abs_path = os.path.abspath(path)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    stage_path = None
    try:
        fh = None
        for _ in range(16):
            candidate_stage = f"{abs_path}.stage-{os.getpid()}-{uuid.uuid4().hex[:6]}"
            try:
                fh = open(candidate_stage, "x", encoding="utf-8")
            except FileExistsError:
                continue
            stage_path = candidate_stage
            break
        if fh is None or stage_path is None:
            raise RuntimeError(f"failed to allocate non-existing staging file for {abs_path}")
        with fh:
            json.dump(payload, fh, indent=2)
        return stage_path
    except BaseException:
        _unlink_owned_stage(stage_path)
        raise

def publish_staged_report(stage_path, path, allow_overwrite):
    abs_path = os.path.abspath(path)
    if not allow_overwrite:
        base, ext = os.path.splitext(abs_path)
        candidate = abs_path
        for _ in range(16):
            try:
                os.link(stage_path, candidate)
            except FileExistsError:
                candidate = f"{base}-{uuid.uuid4().hex[:6]}{ext}"
                continue
            try:
                os.unlink(stage_path)
            except BaseException as unlink_err:
                try:
                    os.unlink(candidate)
                except OSError as rollback_err:
                    if isinstance(unlink_err, OSError):
                        raise PublishedReportCleanupError(candidate, unlink_err, rollback_err) from unlink_err
                    _log_stderr(
                        f"ERROR: failed to roll back published report {candidate} after interruption ({rollback_err})"
                    )
                raise
            return candidate
        raise RuntimeError(f"failed to allocate non-existing report path from {abs_path}")
    os.replace(stage_path, abs_path)
    return abs_path

def write_json_report(path, payload, allow_overwrite):
    stage_path = stage_json_report(path, payload)
    try:
        return publish_staged_report(stage_path, path, allow_overwrite)
    except BaseException:
        _unlink_owned_stage(stage_path)
        raise

def sh(cmd, check=True, timeout=300, interruptible=True):
    if not interruptible:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise CommandExecutionError(f"cmd failed ({p.returncode}): {cmd}\n{p.stdout}\n{p.stderr}")
        return p.stdout.strip()
    _check_pending_sigterm()
    proc = None
    active_base_exc = False
    try:
        proc = subprocess.Popen(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout = ""
        stderr = ""
        timed_out = False
        deadline = time.monotonic() + float(timeout)
        while True:
            if _pending_sigterm is not None:
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            try:
                stdout, stderr = proc.communicate(timeout=min(0.25, rem))
                break
            except subprocess.TimeoutExpired:
                pass
        if _pending_sigterm is not None:
            p, proc = proc, None
            _cleanup_process_group(p, grace_seconds=5.0)
            _check_pending_sigterm()
        if timed_out:
            p, proc = proc, None
            _cleanup_process_group(p, grace_seconds=5.0)
            raise subprocess.TimeoutExpired(cmd, timeout)
        proc_rc = proc.returncode
        p, proc = proc, None
        _cleanup_process_group(p, grace_seconds=5.0)
        if check and proc_rc != 0:
            raise CommandExecutionError(f"cmd failed ({proc_rc}): {cmd}\n{stdout}\n{stderr}")
        return stdout.strip()
    except BaseException as exc:
        if not isinstance(exc, Exception):
            active_base_exc = True
        raise
    finally:
        if proc is not None:
            try:
                _cleanup_process_group(proc, grace_seconds=5.0)
            except ProcessGroupCleanupError as cleanup_exc:
                if active_base_exc:
                    _log_stderr(f"ERROR: subprocess cleanup failed during interruption: {cleanup_exc}")
                else:
                    raise

def http_ready(url, timeout=1.0):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sandbox-peer-bench"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return 200 <= r.status < 400
    except Exception:
        return False

def parse_mem_mib(mem_usage_str):
    # docker stats MemUsage looks like "342.5MiB / 7.65GiB" or "1.12GiB / 7.65GiB"
    if not mem_usage_str or "/" not in mem_usage_str:
        return None
    first = mem_usage_str.split("/")[0].strip()
    m = re.match(r"^([0-9.]+)\s*([KMG]i?B|B)$", first)
    if not m:
        return None
    val, unit = float(m.group(1)), m.group(2)
    factors = {"B": 1 / (1024 * 1024), "KB": 1 / 1024, "KiB": 1 / 1024, "MB": 1.0, "MiB": 1.0, "GB": 1024.0, "GiB": 1024.0}
    return round(val * factors.get(unit, 1.0), 2)

def docker_stats_mem_usage(ctr):
    out = sh(f"docker stats --no-stream --format '{{{{.MemUsage}}}}' {shlex.quote(ctr)}", check=False)
    return parse_mem_mib(out)

def docker_top_proc_count(ctr):
    try:
        out = sh(f"docker top {shlex.quote(ctr)} -eo pid", check=True, timeout=30)
    except (CommandExecutionError, subprocess.TimeoutExpired):
        return None
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    return len(lines) - 1

def docker_image_info(img):
    size_bytes = int(sh(f"docker image inspect --format '{{{{.Size}}}}' {img}", check=False) or "0")
    digests = sh(f"docker image inspect --format '{{{{json .RepoDigests}}}}' {img}", check=False)
    iid = sh(f"docker image inspect --format '{{{{.Id}}}}' {img}", check=False)
    return {
        "image": img,
        "id": iid[:19],
        "repo_digests": json.loads(digests) if digests.startswith("[") else [],
        "size_mib": round(size_bytes / (1024 * 1024), 1),
    }

def collect_host_info():
    cpu_model = ""
    lscpu = sh("lscpu 2>/dev/null || true", check=False)
    for line in lscpu.splitlines():
        if line.startswith("Model name:"):
            cpu_model = line.split(":", 1)[1].strip()
            break
    mem_total = sh("free -h 2>/dev/null | awk '/^Mem:/ {print $2}' || true", check=False)
    os_pretty = sh(". /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\" || uname -s", check=False)
    docker_ver = sh("docker version --format '{{.Server.Version}}' 2>/dev/null || true", check=False)
    return {
        "arch": platform.machine(),
        "cpu_model": cpu_model or platform.processor(),
        "cpu_count": os.cpu_count(),
        "memory_total": mem_total,
        "os": os_pretty,
        "kernel": platform.release(),
        "docker_version": docker_ver,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

def _docker_rm_force_if_present(ctr):
    p = subprocess.run(
        ["docker", "rm", "-f", ctr],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if p.returncode == 0:
        return
    lines = [ln.strip() for ln in f"{p.stdout}\n{p.stderr}".splitlines() if ln.strip()]
    if len(lines) == 1 and re.fullmatch(
        rf"(?i:error(?:\s+response\s+from\s+daemon)?:\s*)?(?i:no such container:\s*){re.escape(ctr)}",
        lines[0],
    ):
        return
    raise CommandExecutionError(
        f"docker rm -f {ctr} failed ({p.returncode}): {p.stdout.strip()} {p.stderr.strip()}".strip()
    )

def bench_container(name, tier, image, bundled_services, run_cmd_fn, ready_urls, wait_timeout=90.0):
    print(f"\n=== Benchmarking [{tier}] {name} ({image}) x{ITERS} ===")
    cold_ms_list = []
    rss_mib_list = []
    teardown_ms_list = []
    proc_counts = []
    for i in range(1, ITERS + 1):
        _check_pending_sigterm()
        ctr = f"bench-{re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')}-{i}-{RUN_ID}-{uuid.uuid4().hex[:6]}"
        _docker_rm_force_if_present(ctr)
        td_ms = None
        ctr_base_exc = False
        try:
            t0 = time.perf_counter()
            sh(run_cmd_fn(ctr))
            deadline = time.time() + wait_timeout
            ready = False
            while time.time() < deadline:
                _check_pending_sigterm()
                if all(http_ready(u) for u in ready_urls):
                    ready = True
                    break
                time.sleep(0.1)
            cold_ms = (time.perf_counter() - t0) * 1000.0
            if not ready:
                logs = sh(f"docker logs --tail 30 {ctr} 2>&1 || true", check=False)
                raise RuntimeError(f"{name} did not become ready within {wait_timeout}s.\nLogs:\n{logs}")

            # Let processes settle for 10s for container docker stats MemUsage sampling
            settle_deadline = time.monotonic() + 10.0
            while time.monotonic() < settle_deadline:
                _check_pending_sigterm()
                time.sleep(min(0.2, max(0.0, settle_deadline - time.monotonic())))
            mem_usage = docker_stats_mem_usage(ctr)
            proc_cnt = docker_top_proc_count(ctr)

            td0 = time.perf_counter()
            sh(f"docker rm -f {shlex.quote(ctr)} >/dev/null 2>&1", interruptible=False)
            td_ms = (time.perf_counter() - td0) * 1000.0
            ctr = ""

            cold_ms_list.append(round(cold_ms, 1))
            if mem_usage is not None:
                rss_mib_list.append(mem_usage)
            teardown_ms_list.append(round(td_ms, 1))
            if proc_cnt is not None:
                proc_counts.append(proc_cnt)
            mem_label = f"{mem_usage:.1f} MiB" if mem_usage is not None else "unavailable"
            proc_label = str(proc_cnt) if proc_cnt is not None else "unavailable"
            print(f"  iter {i}: ready={cold_ms:.1f}ms | docker_mem@t+10s={mem_label} | procs={proc_label} | teardown={td_ms:.1f}ms")
        except BaseException as exc:
            if not isinstance(exc, Exception):
                ctr_base_exc = True
            raise
        finally:
            if ctr:
                try:
                    _docker_rm_force_if_present(ctr)
                except Exception as rm_exc:
                    if ctr_base_exc:
                        _log_stderr(f"ERROR: container teardown for {ctr} failed during interruption: {rm_exc}")
                    else:
                        raise
        _check_pending_sigterm()

    return {
        "name": name,
        "tier": tier,
        "bundled_services": bundled_services,
        "image_info": docker_image_info(image),
        "iterations": ITERS,
        "cold_ready_ms": {
            "p50": round(statistics.median(cold_ms_list), 1),
            "min": min(cold_ms_list),
            "max": max(cold_ms_list),
            "samples": cold_ms_list,
        },
        "steady_docker_mem_usage_mib": {
            "p50": round(statistics.median(rss_mib_list), 1) if rss_mib_list else None,
            "min": min(rss_mib_list) if rss_mib_list else None,
            "max": max(rss_mib_list) if rss_mib_list else None,
            "samples": rss_mib_list,
        },
        "teardown_ms": {
            "p50": round(statistics.median(teardown_ms_list), 1),
            "samples": teardown_ms_list,
        },
        "process_count_median": statistics.median(proc_counts) if proc_counts else None,
    }

host = None
peer_results = []
coding_report = None
staged_pass_report = None
saved_path = None

try:
    ITERS = int(ITERS_RAW)
    if ITERS < 1:
        raise ValueError(f"ITERS must be >= 1, got {ITERS}")
    TMP_DIR = tempfile.mkdtemp(prefix=f"sandbox-peer-bench-{RUN_ID}-")
    host = collect_host_info()
    print("Host:", json.dumps(host, indent=2))

    # Ensure images are pre-pulled / built before timing
    print("\n==> Pre-pulling & building images (excluded from cold-start timing)...")
    sh("docker pull alpine:3.23 >/dev/null")
    sh("docker pull chromedp/headless-shell:latest >/dev/null")
    if sh("docker image inspect sandbox-full:local >/dev/null 2>&1 && echo ok || true", check=False) != "ok":
        sh(f"docker build -t sandbox-full:local {shlex.quote(os.path.join(REPO_ROOT, 'profiles/full'))}", timeout=900)
    if sh("docker image inspect sandbox-workbench:local >/dev/null 2>&1 && echo ok || true", check=False) != "ok":
        wb_root = os.path.join(REPO_ROOT, "examples/demo/workbench")
        wb_dockerfile = os.path.join(wb_root, "Dockerfile.workbench")
        sh(f"docker build -t sandbox-workbench:local -f {shlex.quote(wb_dockerfile)} {shlex.quote(wb_root)}", timeout=900)

    # Optional peer images (pull cleanly; skip with clear note if unreachable)
    aio_img = "ghcr.io/agent-infra/sandbox:latest"
    aio_ok = False
    try:
        sh(f"docker pull {aio_img}", timeout=600)
        aio_ok = True
    except (CommandExecutionError, subprocess.TimeoutExpired) as e:
        print(f"WARN: Could not pull {aio_img}: {e}")

    neko_img = "ghcr.io/m1k1o/neko/chromium:latest"
    neko_ok = False
    try:
        sh(f"docker pull {neko_img}", timeout=600)
        neko_ok = True
    except (CommandExecutionError, subprocess.TimeoutExpired) as e:
        print(f"WARN: Could not pull {neko_img}: {e}")

    # Tier A: Run standard 6-dimension `coding` benchmark using run-private temp report & ephemeral port.
    # Pass paths via cwd/env without shell=True so spaces in TMPDIR or REPO_ROOT never split arguments,
    # preserve any structured Tier A failure JSON before propagating non-zero exit, and fail closed if
    # the report is missing or did not pass gates.
    print("\n=== Benchmarking [Tier A] sandbox coding (6-dimension suite) ===")
    coding_json = os.path.join(TMP_DIR, "tier_a_coding.json")
    tier_a_port = alloc_free_port()
    tier_a_env = dict(os.environ)
    tier_a_env["SANDBOX_BENCH_PORT"] = str(tier_a_port)
    tier_a_env["SANDBOX_BENCH_OUT"] = coding_json
    tier_a_err = None
    proc = None
    tier_a_cleaned = False
    tier_a_base_exc = False
    _check_pending_sigterm()
    try:
        proc = subprocess.Popen(
            [
                "./benchmarks/run-benchmark.sh",
                "--cold-iters", "8",
                "--prestarted-size", "5",
                "--exec-iters", "25",
                "--concurrency", "5,10",
                "--io-mib", "32",
            ],
            cwd=REPO_ROOT,
            env=tier_a_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout = ""
        stderr = ""
        timed_out = False
        wait_deadline = time.monotonic() + 600.0
        while True:
            if _pending_sigterm is not None:
                break
            rem = wait_deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            try:
                stdout, stderr = proc.communicate(timeout=min(0.25, rem))
                break
            except subprocess.TimeoutExpired:
                pass
        if _pending_sigterm is not None:
            pass
        elif timed_out:
            tier_a_cleaned = True
            # Outer grace (90s) strictly exceeds run-benchmark.sh's worst-case
            # bounded cleanup (12.5s server drain + 4x15s Docker fallback = 72.5s)
            # so inner container/volume cleanup always finishes before SIGKILL.
            stdout, stderr = _cleanup_process_group(proc, grace_seconds=90.0)
            tier_a_err = RuntimeError(f"Tier A benchmark timed out after 600s:\n{stdout}\n{stderr}")
        elif proc.returncode != 0:
            tier_a_err = RuntimeError(f"Tier A benchmark exited {proc.returncode}:\n{stdout}\n{stderr}")
    except Exception as exc:
        tier_a_err = exc
    except BaseException:
        tier_a_base_exc = True
        raise
    finally:
        # Always verify the entire Tier A process group is gone (even if the
        # leader exited cleanly while a background descendant survived).
        if proc is not None and not tier_a_cleaned:
            try:
                _cleanup_process_group(proc, grace_seconds=90.0)
            except ProcessGroupCleanupError as cleanup_exc:
                if tier_a_base_exc:
                    _log_stderr(f"ERROR: Tier A cleanup failed during interruption: {cleanup_exc}")
                else:
                    raise
    _check_pending_sigterm()
    if os.path.exists(coding_json):
        try:
            with open(coding_json, encoding="utf-8") as f:
                coding_report = json.load(f)
        except Exception as load_exc:
            if tier_a_err is None:
                raise RuntimeError(f"failed to parse Tier A report {coding_json}: {load_exc}") from load_exc
            coding_report = {"load_error": str(load_exc)}
    if tier_a_err is not None:
        raise tier_a_err
    if not isinstance(coding_report, dict):
        raise RuntimeError(f"Tier A benchmark exited 0 but did not produce report {coding_json}")
    gate = coding_report.get("gate_summary")
    if not isinstance(gate, dict) or gate.get("passed") is not True:
        raise RuntimeError(f"Tier A benchmark report did not pass gates: {gate}")

    # Tier B: sandbox browser profile (hardened chromedp + custom seccomp)
    seccomp = os.path.join(REPO_ROOT, "profiles/browser/image/chromium-seccomp.json")
    seccomp_opt = shlex.quote(f"seccomp={seccomp}")
    peer_results.append(
        bench_container(
            name="sandbox (browser profile)",
            tier="Tier B: Headless / CDP Browser",
            image="chromedp/headless-shell:latest",
            bundled_services="Chromium headless-shell (CDP), non-root 1000:1000, cap-drop=ALL, custom seccomp",
            run_cmd_fn=lambda ctr: (
                f"docker run -d --name {shlex.quote(ctr)} --user 1000:1000 --cap-drop ALL "
                f"--security-opt no-new-privileges --security-opt {seccomp_opt} "
                f"--memory 1g --cpus 2 --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,size=128m "
                f"-e HOME=/tmp -e XDG_CONFIG_HOME=/tmp/.config -e XDG_CACHE_HOME=/tmp/.cache "
                f"-p 127.0.0.1:29222:9222 --entrypoint /bin/sh chromedp/headless-shell:latest "
                f"-c 'socat TCP4-LISTEN:9222,fork,reuseaddr TCP4:127.0.0.1:9223 & exec /headless-shell/headless-shell --disable-gpu --disable-dev-shm-usage --remote-debugging-port=9223 --remote-allow-origins=* --window-size=1280,720 about:blank'"
            ),
            ready_urls=["http://127.0.0.1:29222/json/version"],
        )
    )

    # Tier C-1: sandbox full / workbench (TigerVNC + XFCE4 + Full GUI Chromium + PTY)
    wb_dir = os.path.join(REPO_ROOT, "examples/demo/workbench")
    pty_mount = shlex.quote(f"{os.path.join(wb_dir, 'pty_server.py')}:/opt/workbench/pty_server.py:ro")
    vnc_mount = shlex.quote(f"{os.path.join(wb_dir, 'vnc_embed.html')}:/usr/share/novnc/embed.html:ro")
    peer_results.append(
        bench_container(
            name="sandbox (full / workbench)",
            tier="Tier C: Full GUI Browser + Desktop + Terminal",
            image="sandbox-workbench:local",
            bundled_services="TigerVNC (Xvnc 1366x768) + XFCE4 + noVNC + Full GUI Chromium (CDP) + Linux PTY WS (non-root 1000:1000, cap-drop=ALL, custom seccomp; no VS Code/Jupyter)",
            run_cmd_fn=lambda ctr: (
                f"docker run -d --name {shlex.quote(ctr)} --user 1000:1000 --cap-drop ALL "
                f"--security-opt no-new-privileges --security-opt {seccomp_opt} "
                f"--memory 3g --cpus 2 --shm-size 512m --tmpfs /tmp:rw,nosuid,nodev,size=256m "
                f"-p 127.0.0.1:29223:9222 -p 127.0.0.1:26080:6080 -p 127.0.0.1:27681:7681 "
                f"-e HOME=/home/sandbox -e DISPLAY=:99 -e XDG_RUNTIME_DIR=/tmp/xdg-runtime "
                f"-v {pty_mount} "
                f"-v {vnc_mount} "
                f"--entrypoint /bin/bash sandbox-workbench:local -lc '"
                f"mkdir -p /tmp/xdg-runtime /tmp/chrome-profile && chmod 700 /tmp/xdg-runtime && "
                f"Xvnc :99 -geometry 1366x768 -depth 24 -rfbport 5900 -SecurityTypes None -localhost yes -AlwaysShared=1 -AcceptSetDesktopSize=0 -nolisten tcp >/tmp/xvnc.log 2>&1 & "
                f"sleep 0.8 && dbus-launch --exit-with-session xfwm4 >/tmp/xfwm4.log 2>&1 & "
                f"xfce4-panel >/tmp/xfce4-panel.log 2>&1 & "
                f"websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/tmp/ws.log 2>&1 & "
                f"python3 /opt/workbench/pty_server.py >/tmp/pty.log 2>&1 & "
                f"socat TCP4-LISTEN:9222,fork,reuseaddr TCP4:127.0.0.1:9223 >/tmp/socat.log 2>&1 & "
                f"chromium --user-data-dir=/tmp/chrome-profile --no-first-run --no-default-browser-check --disable-gpu --disable-software-rasterizer --disable-dev-shm-usage --remote-debugging-port=9223 --remote-allow-origins=* about:blank >/tmp/chrome.log 2>&1 & "
                f"trap \"exit 0\" TERM INT; while true; do sleep 3600 & wait $!; done'"
            ),
            ready_urls=["http://127.0.0.1:26080/embed.html", "http://127.0.0.1:29223/json/version"],
        )
    )

    # Tier C-2: Agent Infra Sandbox (All-in-One)
    if aio_ok:
        peer_results.append(
            bench_container(
                name="agent-infra/sandbox (All-in-One)",
                tier="Tier C: Full GUI Browser + Desktop + Terminal",
                image=aio_img,
                bundled_services="All-in-One: Chromium + VNC + Terminal + File/Shell API + VS Code Server + Jupyter Server",
                run_cmd_fn=lambda ctr: (
                    f"docker run -d --name {ctr} --security-opt seccomp=unconfined "
                    f"--memory 3g --cpus 2 --shm-size 1g -p 127.0.0.1:28080:8080 {aio_img}"
                ),
                ready_urls=["http://127.0.0.1:28080/v1/sandbox"],
                wait_timeout=120.0,
            )
        )

    # Tier C-3: m1k1o/neko (WebRTC Chromium)
    if neko_ok:
        peer_results.append(
            bench_container(
                name="m1k1o/neko (WebRTC Chromium)",
                tier="Tier C: Full GUI Browser + Desktop + Terminal",
                image=neko_img,
                bundled_services="WebRTC media server + Xorg + Chromium + PulseAudio (no PTY/coding API)",
                run_cmd_fn=lambda ctr: (
                    f"docker run -d --name {ctr} --memory 3g --cpus 2 --shm-size 1g "
                    f"-p 127.0.0.1:28081:8080 -e NEKO_MEMBER_MULTIUSER_USER_PASSWORD=neko "
                    f"-e NEKO_MEMBER_MULTIUSER_ADMIN_PASSWORD=admin -e NEKO_DESKTOP_SCREEN=1280x720@30 {neko_img}"
                ),
                ready_urls=["http://127.0.0.1:28081/"],
                wait_timeout=90.0,
            )
        )

    _check_pending_sigterm()
    summary = {
        "status": "passed",
        "host": host,
        "tier_a_coding": coding_report,
        "peers": peer_results,
    }
    # Stage the passed report privately, fail closed if TMP_DIR removal fails,
    # mask SIGINT/SIGTERM at the commit boundary before re-checking pending
    # signals, and only then atomically publish the final report so an
    # interruption either aborts cleanly before publishing (exit 130/143) or
    # cannot interrupt a committed passed report.
    staged_pass_report = stage_json_report(OUT_JSON, summary)
    if TMP_DIR:
        shutil.rmtree(TMP_DIR)
        TMP_DIR = None
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    _check_pending_sigterm()
    saved_path = publish_staged_report(staged_pass_report, OUT_JSON, allow_overwrite=OUT_JSON_EXPLICIT)
    staged_pass_report = None
except PublishedReportCleanupError as exc:
    try:
        print(f"\nERROR: {exc}", file=sys.stderr)
    except (OSError, UnicodeError):
        pass
    sys.exit(128 + _pending_sigterm if _pending_sigterm is not None else 1)
except Exception as exc:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if _pending_sigterm is not None:
        try:
            print(
                f"\nERROR: peer benchmark interrupted (sig={_pending_sigterm}) during error ({exc})",
                file=sys.stderr,
            )
        except (OSError, UnicodeError):
            pass
        sys.exit(128 + _pending_sigterm)
    failure_summary = {
        "status": "failed",
        "error": str(exc),
        "host": host,
        "tier_a_coding": coding_report,
        "peers": peer_results,
    }
    fail_path = write_json_report(OUT_JSON, failure_summary, allow_overwrite=OUT_JSON_EXPLICIT)
    try:
        print(f"\nERROR: peer benchmark failed ({exc}); wrote failure report to {fail_path}", file=sys.stderr)
    except (OSError, UnicodeError):
        pass
    sys.exit(1)
finally:
    _unlink_owned_stage(staged_pass_report)
    if TMP_DIR:
        shutil.rmtree(TMP_DIR, ignore_errors=True)

if saved_path is not None:
    try:
        print(f"\nSaved complete peer benchmark results to {saved_path}", flush=True)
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

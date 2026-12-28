#!/usr/bin/env python3
"""Standard Reproducible 6-Dimension Infrastructure Benchmark for sandbox.

Measures real Docker-backed `/instances` performance, concurrency lifecycle
timings, container MemUsage density, observed residual container hygiene,
sequential persistent-volume handoff integrity/throughput, and fail-closed
security/governance gates using Python stdlib + `sdk/python` only.

Note:
- Suite [2/6] measures a pre-started `/instances` container -> first `/exec`,
  NOT server-side Composable Warm Pool inventory checkout/contention. For real
  server-side Warm Pool evaluation, use `benchmarks/deerflow_benchmark.py`.
- Memory figures come from `docker stats --no-stream` (`MemUsage`), which is
  container cgroup usage and does NOT include Docker daemon, host page cache,
  or control-plane overhead.
"""

from __future__ import annotations

import argparse
import concurrent.futures
from io import StringIO
import json
import math
import os
import platform
import re
import signal
import statistics
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from sandbox import SandboxClient, SandboxSession  # noqa: E402


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] * (c - k) + s[c] * (k - f), 2)


def stats_ms(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "count": 0,
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
            "mean_ms": None,
        }
    out: dict[str, Any] = {
        "count": len(values),
        "min_ms": round(min(values), 2),
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "max_ms": round(max(values), 2),
        "mean_ms": round(statistics.mean(values), 2),
    }
    if len(values) < 20:
        out["tail_latency_note"] = "small sample (<20); p95/p99 are empirical interpolations only"
    return out


def _parse_mem_mib(mem_str: str) -> float | None:
    # Example: "3.42MiB / 256MiB" or "920KiB / 256MiB"
    if not mem_str or "/" not in mem_str:
        return None
    used = mem_str.split("/")[0].strip()
    for unit, div in (("GiB", 1 / 1024.0), ("MiB", 1.0), ("KiB", 1024.0), ("B", 1024.0 * 1024.0)):
        if used.endswith(unit):
            try:
                return round(float(used[: -len(unit)].strip()) / div, 2)
            except ValueError:
                return None
    return None


def _docker_controller_containers(controller_id: str) -> list[str]:
    out = subprocess.check_output(
        [
            "docker",
            "ps",
            "-aq",
            "--filter",
            f"label=io.github.shell-echo.sandbox.controller-id={controller_id}",
        ],
        text=True,
        timeout=30,
    ).strip()
    return [ln for ln in out.splitlines() if ln.strip()]


_EXPECTED_UNSTARTED_STOP_CODES = frozenset({"instance.invalid_state", "instance.invalid_transition"})


def _is_expected_unstarted_stop_error(exc: Exception) -> bool:
    status = getattr(exc, "status", None)
    code = getattr(exc, "code", None)
    if not code:
        payload = getattr(exc, "payload", None)
        if isinstance(payload, dict):
            code = payload.get("code")
    return status == 409 and isinstance(code, str) and code in _EXPECTED_UNSTARTED_STOP_CODES


def _destroy_instance_detailed(endpoint: str, sid: str, *, started: bool = True) -> tuple[bool, str | None]:
    """Stop and remove an instance, returning `(removed, cleanup_error)`.

    Always attempts `remove_instance` even if `stop_instance` fails so created
    containers are not leaked. If `started` is True, any stop failure is still
    reported as a cleanup error (matching the fail-closed lifecycle gate). Only
    an expected HTTP 409 `instance.invalid_state` / `instance.invalid_transition`
    stop error on a never-started instance (`started=False`) is exempted when
    removal succeeds.
    """
    c = SandboxClient(endpoint=endpoint, timeout=30.0)
    stop_err: Exception | None = None
    try:
        c.stop_instance(sid)
    except Exception as exc:
        stop_err = exc
    try:
        c.remove_instance(sid)
    except Exception as rm_exc:
        if stop_err is not None:
            return False, f"{sid}: stop={stop_err}; remove={rm_exc}"
        return False, f"{sid}: remove={rm_exc}"
    if stop_err is not None:
        if not started and _is_expected_unstarted_stop_error(stop_err):
            return True, None
        return True, f"{sid}: stop={stop_err} (removed)"
    return True, None


def _safe_destroy_instance(endpoint: str, sid: str, *, started: bool = True) -> str | None:
    _, err = _destroy_instance_detailed(endpoint, sid, started=started)
    return err


def _collect_git_and_image_metadata(coding_image: str) -> dict[str, Any]:
    meta: dict[str, Any] = {"coding_image": coding_image}
    try:
        meta["git_commit"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), text=True, stderr=subprocess.DEVNULL, timeout=10
        ).strip()
        status = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=str(REPO_ROOT), text=True, stderr=subprocess.DEVNULL, timeout=10
        ).strip()
        meta["git_dirty"] = bool(status)
    except Exception:
        meta["git_commit"] = "unknown"
        meta["git_dirty"] = None
    try:
        digests = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", coding_image],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=15,
        ).strip()
        meta["coding_image_repo_digests"] = json.loads(digests) if digests.startswith("[") else []
        meta["coding_image_id"] = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", coding_image],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=15,
        ).strip()
    except Exception:
        meta["coding_image_repo_digests"] = []
        meta["coding_image_id"] = "unknown"
    return meta


def _unlink_owned_stage(path: str | None) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        try:
            print(f"WARN: failed to remove staging file {path}: {exc}", file=sys.stderr)
        except (OSError, UnicodeError):
            pass


def _write_json_report(output_path: str, payload: dict[str, Any], no_overwrite: bool) -> str:
    abs_path = os.path.abspath(output_path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    tmp_path: str | None = None
    try:
        fh = None
        for _ in range(16):
            candidate_stage = f"{abs_path}.tmp-{os.getpid()}-{uuid.uuid4().hex[:6]}"
            try:
                fh = open(candidate_stage, "x", encoding="utf-8")
            except FileExistsError:
                continue
            tmp_path = candidate_stage
            break
        if fh is None or tmp_path is None:
            raise RuntimeError(f"failed to allocate non-existing staging file for {abs_path}")
        with fh:
            json.dump(payload, fh, indent=2)
        if no_overwrite:
            base, ext = os.path.splitext(abs_path)
            candidate = abs_path
            for _ in range(16):
                try:
                    os.link(tmp_path, candidate)
                except FileExistsError:
                    candidate = f"{base}-{uuid.uuid4().hex[:6]}{ext}"
                    continue
                try:
                    os.unlink(tmp_path)
                    tmp_path = None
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
                return candidate
            raise RuntimeError(f"failed to allocate non-existing report path from {abs_path}")
        os.replace(tmp_path, abs_path)
        tmp_path = None
        return abs_path
    except BaseException:
        _unlink_owned_stage(tmp_path)
        raise


def bench_cold_start(endpoint: str, iterations: int) -> dict[str, Any]:
    client = SandboxClient(endpoint=endpoint, timeout=30.0)
    create_start_ms: list[float] = []
    first_exec_ms: list[float] = []
    teardown_ms: list[float] = []
    failures: list[str] = []
    cleanup_errors: list[str] = []

    for i in range(iterations):
        sid = ""
        sid_started = False
        t0 = time.perf_counter()
        try:
            created = client.create_instance({"name": f"bench-cold-{i}-{uuid.uuid4().hex[:6]}", "workload": "shell"})
            sid = created["data"]["id"]
            client.start_instance(sid)
            sid_started = True
            t1 = time.perf_counter()
            sess = SandboxSession(sid, client)
            out = sess.execute_command("echo READY").strip()
            if out != "READY":
                raise RuntimeError(f"unexpected cold-start output: {out!r}")
            t2 = time.perf_counter()
            create_start_ms.append((t1 - t0) * 1000.0)
            first_exec_ms.append((t2 - t0) * 1000.0)
        except Exception as exc:
            failures.append(f"iter {i}: {exc}")
        finally:
            if sid:
                t3 = time.perf_counter()
                err = _safe_destroy_instance(endpoint, sid, started=sid_started)
                teardown_ms.append((time.perf_counter() - t3) * 1000.0)
                if err:
                    cleanup_errors.append(err)

    return {
        "requested": iterations,
        "succeeded": len(first_exec_ms),
        "failed": len(failures),
        "skipped": max(0, iterations - len(first_exec_ms) - len(failures)),
        "cleanup_errors": len(cleanup_errors),
        "failure_samples": failures[:5],
        "cleanup_error_samples": cleanup_errors[:5],
        "create_plus_start": stats_ms(create_start_ms),
        "cold_start_to_first_exec": stats_ms(first_exec_ms),
        "teardown": stats_ms(teardown_ms),
    }


def bench_prestarted_exec(endpoint: str, pool_size: int) -> dict[str, Any]:
    """Measure first /exec latency against already-running `/instances` containers.

    Explicitly NOT a server-side Composable Warm Pool inventory checkout benchmark;
    use `benchmarks/deerflow_benchmark.py` for real server-side Warm Pool measurements.
    """
    client = SandboxClient(endpoint=endpoint, timeout=30.0)
    prestarted_ids: list[str] = []
    started_ids: set[str] = set()
    ids_lock = threading.Lock()
    prestarted_exec_ms: list[float] = []
    failures: list[str] = []
    cleanup_errors: list[str] = []

    try:
        def _start_one(idx: int) -> str:
            c = SandboxClient(endpoint=endpoint, timeout=30.0)
            created = c.create_instance({"name": f"bench-prestarted-{idx}-{uuid.uuid4().hex[:6]}", "workload": "shell"})
            sid = created["data"]["id"]
            with ids_lock:
                prestarted_ids.append(sid)
            c.start_instance(sid)
            with ids_lock:
                started_ids.add(sid)
            return sid

        ready_ids: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=pool_size) as ex:
            futs = [ex.submit(_start_one, i) for i in range(pool_size)]
            for idx, f in enumerate(futs):
                try:
                    ready_ids.append(f.result())
                except Exception as exc:
                    failures.append(f"prestart {idx}: {exc}")

        for sid in ready_ids:
            try:
                t0 = time.perf_counter()
                sess = SandboxSession(sid, client)
                out = sess.execute_command("echo PRESTARTED_OK").strip()
                if out != "PRESTARTED_OK":
                    raise RuntimeError(f"unexpected prestarted output: {out!r}")
                prestarted_exec_ms.append((time.perf_counter() - t0) * 1000.0)
            except Exception as exc:
                failures.append(f"exec {sid}: {exc}")
    finally:
        for sid in prestarted_ids:
            err = _safe_destroy_instance(endpoint, sid, started=(sid in started_ids))
            if err:
                cleanup_errors.append(err)

    return {
        "measurement_scope": "prestarted_instance_first_exec (not server-side Warm Pool checkout)",
        "requested": pool_size,
        "succeeded": len(prestarted_exec_ms),
        "failed": len(failures),
        "skipped": max(0, pool_size - len(prestarted_exec_ms) - len(failures)),
        "cleanup_errors": len(cleanup_errors),
        "failure_samples": failures[:5],
        "cleanup_error_samples": cleanup_errors[:5],
        "prestarted_to_first_exec": stats_ms(prestarted_exec_ms),
    }


def bench_exec_rtt(endpoint: str, iterations: int) -> dict[str, Any]:
    client = SandboxClient(endpoint=endpoint, timeout=30.0)
    sid = ""
    sid_started = False
    latencies: list[float] = []
    failures: list[str] = []
    cleanup_errors: list[str] = []
    setup_error: str | None = None
    total_s = 0.0
    try:
        created = client.create_instance({"name": f"bench-exec-{uuid.uuid4().hex[:6]}", "workload": "shell"})
        sid = created["data"]["id"]
        client.start_instance(sid)
        sid_started = True
        sess = SandboxSession(sid, client)
        t_all = time.perf_counter()
        for i in range(iterations):
            t0 = time.perf_counter()
            try:
                out = sess.execute_command(f"echo ping-{i}").strip()
                if out != f"ping-{i}":
                    raise RuntimeError(f"unexpected ping output: {out!r}")
                latencies.append((time.perf_counter() - t0) * 1000.0)
            except Exception as exc:
                failures.append(f"iter {i}: {exc}")
        total_s = time.perf_counter() - t_all
    except Exception as exc:
        setup_error = str(exc)
    finally:
        if sid:
            err = _safe_destroy_instance(endpoint, sid, started=sid_started)
            if err:
                cleanup_errors.append(err)

    skipped = max(0, iterations - len(latencies) - len(failures))
    out: dict[str, Any] = {
        "requested": iterations,
        "succeeded": len(latencies),
        "failed": len(failures),
        "skipped": skipped,
        "cleanup_errors": len(cleanup_errors),
        "failure_samples": failures[:5],
        "cleanup_error_samples": cleanup_errors[:5],
        "exec_rtt": stats_ms(latencies),
        "throughput_ops_per_sec": round(len(latencies) / max(total_s, 1e-6), 2) if latencies else None,
    }
    if setup_error is not None:
        out["setup_error"] = setup_error
    return out


def bench_concurrency(endpoint: str, controller_id: str, levels: list[int]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    for conc in levels:
        t_total = time.perf_counter()
        created_sids: list[str] = []
        started_sids: set[str] = set()
        sids_lock = threading.Lock()
        create_start_ms: list[float] = []
        per_sandbox_ready_ms: list[float] = []
        hostnames: set[str] = set()
        failures: list[str] = []
        cleanup_errors: list[str] = []
        mem_mibs: list[float] = []
        stats_error: str | None = None
        residual_error: str | None = None

        def _spawn_and_exec(idx: int) -> tuple[float, float, str]:
            c = SandboxClient(endpoint=endpoint, timeout=45.0)
            t0 = time.perf_counter()
            created = c.create_instance({"name": f"bench-c{conc}-{idx}-{uuid.uuid4().hex[:6]}", "workload": "shell"})
            sid = created["data"]["id"]
            # Register cleanup ownership immediately after creation so mid-flight
            # start/exec failures never lose track of created containers.
            with sids_lock:
                created_sids.append(sid)
            c.start_instance(sid)
            with sids_lock:
                started_sids.add(sid)
            t1 = time.perf_counter()
            sess = SandboxSession(sid, c)
            out = sess.execute_command("echo $(id -u):$(id -g) $(hostname)").strip()
            t2 = time.perf_counter()
            parts = out.split()
            if len(parts) < 2 or parts[0] != "1000:1000":
                raise RuntimeError(f"non-root verification failed: {out!r}")
            return (t1 - t0) * 1000.0, (t2 - t0) * 1000.0, parts[1]

        t_spawn = time.perf_counter()
        spawn_exec_wall_ms = 0.0
        stats_ms_elapsed = 0.0
        teardown_wall_ms = 0.0
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                futs = [ex.submit(_spawn_and_exec, i) for i in range(conc)]
                for idx, f in enumerate(futs):
                    try:
                        cs_ms, ready_ms, host = f.result()
                        create_start_ms.append(cs_ms)
                        per_sandbox_ready_ms.append(ready_ms)
                        hostnames.add(host)
                    except Exception as exc:
                        failures.append(f"worker {idx}: {exc}")
            spawn_exec_wall_ms = round((time.perf_counter() - t_spawn) * 1000.0, 2)

            # Measure container `docker stats` MemUsage (not process RSS, and excluding host/daemon overhead).
            t_stats = time.perf_counter()
            try:
                cids = _docker_controller_containers(controller_id)
                if cids:
                    stats_out = subprocess.check_output(
                        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", *cids],
                        text=True,
                        timeout=30,
                    ).strip()
                    for ln in stats_out.splitlines():
                        parsed = _parse_mem_mib(ln.strip())
                        if parsed is not None:
                            mem_mibs.append(parsed)
            except Exception as exc:
                stats_error = str(exc)
            stats_ms_elapsed = round((time.perf_counter() - t_stats) * 1000.0, 2)
        finally:
            t_td = time.perf_counter()
            destroyed: set[str] = set()
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                    td_futs = [
                        (sid, ex.submit(_safe_destroy_instance, endpoint, sid, started=(sid in started_sids)))
                        for sid in created_sids
                    ]
                    for sid, f in td_futs:
                        try:
                            err = f.result()
                            destroyed.add(sid)
                            if err:
                                cleanup_errors.append(err)
                        except Exception as exc:
                            cleanup_errors.append(f"{sid}: {exc}")
            except Exception as exc:
                cleanup_errors.append(f"teardown executor failed: {exc}")
                for sid in created_sids:
                    if sid not in destroyed:
                        err = _safe_destroy_instance(endpoint, sid, started=(sid in started_sids))
                        if err:
                            cleanup_errors.append(err)
            teardown_wall_ms = round((time.perf_counter() - t_td) * 1000.0, 2)

        total_wall_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
        residual: int | None = None
        try:
            residual = len(_docker_controller_containers(controller_id))
        except Exception as exc:
            residual_error = str(exc)

        entry: dict[str, Any] = {
            "concurrency": conc,
            "requested": conc,
            "created": len(created_sids),
            "succeeded": len(per_sandbox_ready_ms),
            "failed": len(failures),
            "skipped": max(0, conc - len(per_sandbox_ready_ms) - len(failures)),
            "cleanup_errors": len(cleanup_errors),
            "failure_samples": failures[:5],
            "cleanup_error_samples": cleanup_errors[:5],
            "unique_hostnames": len(hostnames),
            "spawn_exec_wall_ms": spawn_exec_wall_ms,
            "stats_sample_ms": stats_ms_elapsed,
            "teardown_wall_ms": teardown_wall_ms,
            "total_wall_ms": total_wall_ms,
            "per_sandbox_create_start": stats_ms(create_start_ms),
            "per_sandbox_ready": stats_ms(per_sandbox_ready_ms),
            "docker_mem_usage_sample_count": len(mem_mibs),
            "avg_docker_mem_usage_mib": round(statistics.mean(mem_mibs), 2) if mem_mibs else None,
            "total_docker_mem_usage_mib": round(sum(mem_mibs), 2) if mem_mibs else None,
            "memory_metric_note": "docker stats MemUsage per container only; excludes Docker daemon, host page cache, and control plane",
            "residual_controller_containers_after_teardown": residual,
        }
        if stats_error is not None:
            entry["docker_stats_error"] = stats_error
        if residual_error is not None:
            entry["residual_check_error"] = residual_error
        results.append(entry)
    return results


def _is_volume_absent_inspect(insp: subprocess.CompletedProcess[str], vol: str) -> bool:
    if insp.returncode == 0:
        return False
    stdout_clean = (insp.stdout or "").strip()
    if stdout_clean not in ("", "[]"):
        return False
    err_lines = [ln.strip() for ln in (insp.stderr or "").splitlines() if ln.strip()]
    if len(err_lines) != 1:
        return False
    v = re.escape(vol)
    return bool(
        re.fullmatch(
            rf"(?i:error(?:\s+response\s+from\s+daemon)?:\s*)?(?:(?i:get\s+){v}(?i::\s*no such volume)|(?i:no such volume:\s*){v})",
            err_lines[0],
        )
    )


def bench_shared_volume_io(endpoint: str, controller_id: str, size_mib: int = 32) -> dict[str, Any]:
    vol = f"sandbox-bench-vol-{controller_id}-{uuid.uuid4().hex[:8]}"
    client = SandboxClient(endpoint=endpoint, timeout=45.0)
    sid1 = sid2 = ""
    sid1_started = sid2_started = False
    vol_attempted = False
    vol_created = False
    cleanup_errors: list[str] = []
    result: dict[str, Any] = {
        "volume_name": vol,
        "payload_mib": size_mib,
        "write_and_hash_ms": None,
        "write_mib_per_sec": None,
        "cross_instance_read_hash_ms": None,
        "cross_instance_read_mib_per_sec": None,
        "shared_volume_sha256_match": False,
        "integrity_note": "proves persistent volume handoff and SHA-256 content integrity across sequential /instances lifecycles (exclusive volume attachment enforced)",
        "cleanup_errors": 0,
        "cleanup_error_samples": [],
    }
    try:
        vol_attempted = True
        subprocess.run(
            [
                "docker",
                "volume",
                "create",
                "--label",
                f"io.github.shell-echo.sandbox.controller-id={controller_id}",
                vol,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        vol_created = True
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--label",
                f"io.github.shell-echo.sandbox.controller-id={controller_id}",
                "-v",
                f"{vol}:/mnt/user-data",
                "alpine:3.23",
                "sh",
                "-c",
                "mkdir -p /mnt/user-data/workspace /mnt/user-data/outputs && chown -R 1000:1000 /mnt/user-data",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )

        c1 = client.create_instance({"name": f"bench-io-writer-{uuid.uuid4().hex[:6]}", "workload": "shell", "workspace_volume": vol})
        sid1 = c1["data"]["id"]
        client.start_instance(sid1)
        sid1_started = True
        s1 = SandboxSession(sid1, client)

        t0 = time.perf_counter()
        sha_w = s1.execute_command(
            f"dd if=/dev/urandom of=/mnt/user-data/workspace/bench.bin bs=1M count={size_mib} 2>/dev/null "
            "&& sha256sum /mnt/user-data/workspace/bench.bin | awk '{print $1}'"
        ).strip()
        write_ms = (time.perf_counter() - t0) * 1000.0
        result["write_and_hash_ms"] = round(write_ms, 2)
        result["write_mib_per_sec"] = round(size_mib / max(write_ms / 1000.0, 1e-6), 2)

        # Detach writer before attaching reader: `/instances` enforces exclusive workspace ownership.
        removed1, err1 = _destroy_instance_detailed(endpoint, sid1, started=sid1_started)
        if removed1:
            sid1 = ""
        if err1 is not None:
            cleanup_errors.append(err1)
            raise RuntimeError(f"writer detach failed before reader handoff: {err1}")

        c2 = client.create_instance({"name": f"bench-io-reader-{uuid.uuid4().hex[:6]}", "workload": "shell", "workspace_volume": vol})
        sid2 = c2["data"]["id"]
        client.start_instance(sid2)
        sid2_started = True
        s2 = SandboxSession(sid2, client)

        t1 = time.perf_counter()
        sha_r = s2.execute_command("sha256sum /mnt/user-data/workspace/bench.bin | awk '{print $1}'").strip()
        read_ms = (time.perf_counter() - t1) * 1000.0
        result["cross_instance_read_hash_ms"] = round(read_ms, 2)
        result["cross_instance_read_mib_per_sec"] = round(size_mib / max(read_ms / 1000.0, 1e-6), 2)
        result["shared_volume_sha256_match"] = (sha_w == sha_r and len(sha_w) == 64)
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        for sid, was_started in ((sid1, sid1_started), (sid2, sid2_started)):
            if sid:
                err = _safe_destroy_instance(endpoint, sid, started=was_started)
                if err:
                    cleanup_errors.append(err)
        if vol_attempted:
            try:
                rm_proc = subprocess.run(
                    ["docker", "volume", "rm", "-f", vol],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if rm_proc.returncode != 0:
                    # If volume creation failed/timed out before Docker created it,
                    # confirm absence via inspect; otherwise record a cleanup failure.
                    absent = False
                    if not vol_created:
                        try:
                            insp = subprocess.run(
                                ["docker", "volume", "inspect", vol],
                                capture_output=True,
                                text=True,
                                timeout=15,
                            )
                            absent = _is_volume_absent_inspect(insp, vol)
                        except Exception:
                            absent = False
                    if not absent:
                        cleanup_errors.append(f"volume rm {vol} rc={rm_proc.returncode}: {rm_proc.stderr.strip()}")
            except Exception as exc:
                cleanup_errors.append(f"volume rm {vol}: {exc}")
        result["cleanup_errors"] = len(cleanup_errors)
        result["cleanup_error_samples"] = cleanup_errors[:5]
    return result


def bench_security_and_governance(endpoint: str, controller_id: str) -> dict[str, Any]:
    client = SandboxClient(endpoint=endpoint, timeout=30.0)
    sid = ""
    sid_started = False
    cleanup_errors: list[str] = []
    checks: dict[str, Any] = {
        "non_root_1000_1000": False,
        "read_only_rootfs_mount_and_write_denied": False,
        "sdk_path_traversal_blocked": False,
        "seccomp_filter_and_capeff_zero_probe": False,
        "gateway_revocation_fencing_suite_pass": False,
        "cleanup_errors": 0,
        "cleanup_error_samples": [],
    }
    try:
        created = client.create_instance({"name": f"bench-sec-{uuid.uuid4().hex[:6]}", "workload": "shell"})
        sid = created["data"]["id"]
        client.start_instance(sid)
        sid_started = True
        sess = SandboxSession(sid, client)
        uid_gid = sess.execute_command("echo $(id -u):$(id -g)").strip()
        checks["non_root_1000_1000"] = uid_gid == "1000:1000"

        # Verify BOTH that the active `/` mount options include `ro` AND that writing `/` fails.
        ro_probe = sess.execute_command(
            "awk '$2==\"/\" {opts=$4} END {print opts}' /proc/mounts; "
            "touch /ro-bench-probe >/dev/null 2>&1 && echo WRITABLE || echo BLOCKED"
        ).strip().splitlines()
        root_opts = ro_probe[0].split(",") if ro_probe else []
        write_res = ro_probe[-1].strip() if len(ro_probe) >= 2 else ""
        checks["read_only_rootfs_mount_and_write_denied"] = ("ro" in root_opts and write_res == "BLOCKED")

        # Verify SDK path-traversal guard
        traversal_blocked = False
        try:
            sess.read_file("../../etc/passwd")
        except ValueError:
            traversal_blocked = True
        checks["sdk_path_traversal_blocked"] = traversal_blocked
    except Exception as exc:
        checks["container_probe_error"] = str(exc)
    finally:
        if sid:
            err = _safe_destroy_instance(endpoint, sid, started=sid_started)
            if err:
                cleanup_errors.append(err)
        checks["cleanup_errors"] = len(cleanup_errors)
        checks["cleanup_error_samples"] = cleanup_errors[:5]

    # Verify custom Chromium seccomp JSON loads with --cap-drop ALL in filter mode (Seccomp: 2, CapEff: 0).
    # Note: this proves profile loading + zero effective caps on Alpine, not full Chromium runtime syscall behavior.
    seccomp = str(REPO_ROOT / "profiles/browser/image/chromium-seccomp.json")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [
                "docker", "run", "--rm",
                "--label", f"io.github.shell-echo.sandbox.controller-id={controller_id}",
                "--user", "1000:1000", "--network", "none", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--security-opt", f"seccomp={seccomp}",
                "alpine:3.23", "sh", "-c",
                "awk '/^(CapEff|Seccomp):/ {print $1 $2}' /proc/self/status",
            ],
            capture_output=True, text=True, timeout=20,
        )
        status_lines = set(proc.stdout.strip().splitlines())
        checks["seccomp_filter_and_capeff_zero_probe"] = (
            proc.returncode == 0
            and "CapEff:0000000000000000" in status_lines
            and "Seccomp:2" in status_lines
        )
        if not checks["seccomp_filter_and_capeff_zero_probe"]:
            checks["seccomp_probe_error"] = (proc.stdout + proc.stderr).strip()[-300:]
    except Exception as exc:
        checks["seccomp_probe_error"] = str(exc)
    checks["seccomp_probe_scope"] = "verifies seccomp profile loads in filter mode (Seccomp=2) with CapEff=0 on Alpine; not Chromium runtime coverage"
    checks["hardened_seccomp_probe_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # Measure gateway revocation fencing unit suite in ./gateway (must actually match & pass tests)
    go_bin = os.environ.get("GO_BIN", "go")
    t_rev = time.perf_counter()
    try:
        rev_proc = subprocess.run(
            [go_bin, "test", "-v", "-run", "Revok|Revoc", "-count=1", "./gateway"],
            cwd=str(REPO_ROOT),
            capture_output=True, text=True, timeout=60,
        )
        rev_out = rev_proc.stdout + rev_proc.stderr
        matched_pass = ("--- PASS:" in rev_out) and ("[no tests to run]" not in rev_out)
        checks["gateway_revocation_fencing_suite_pass"] = (rev_proc.returncode == 0 and matched_pass)
        if not checks["gateway_revocation_fencing_suite_pass"]:
            checks["gateway_revocation_error"] = rev_out.strip()[-300:]
    except Exception as exc:
        checks["gateway_revocation_error"] = str(exc)
    checks["gateway_revocation_suite_ms"] = round((time.perf_counter() - t_rev) * 1000.0, 2)
    return checks


def evaluate_gates(report: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    suites = report.get("suites", {})

    for suite_name in ("cold_start", "prestarted_instance_exec", "exec_rtt"):
        st = suites.get(suite_name, {})
        if st.get("suite_error"):
            failures.append(f"{suite_name} aborted with suite_error: {st.get('suite_error')}")
            continue
        req = st.get("requested", 0)
        succ = st.get("succeeded", 0)
        fail = st.get("failed", 0)
        skip = st.get("skipped", 0)
        cerr = st.get("cleanup_errors", 0)
        if req <= 0 or succ != req or fail > 0 or skip > 0 or cerr > 0 or st.get("setup_error"):
            failures.append(
                f"{suite_name} failed accounting/cleanup (requested={req}, succeeded={succ}, failed={fail}, skipped={skip}, cleanup_errors={cerr})"
            )

    conc_list = suites.get("concurrency")
    if isinstance(conc_list, dict) and conc_list.get("suite_error"):
        failures.append(f"concurrency aborted with suite_error: {conc_list.get('suite_error')}")
    elif not isinstance(conc_list, list) or len(conc_list) == 0:
        failures.append("concurrency suite produced no levels")
    else:
        for c in conc_list:
            req = c.get("requested", 0)
            succ = c.get("succeeded", 0)
            fail = c.get("failed", 0)
            skip = c.get("skipped", 0)
            cerr = c.get("cleanup_errors", 0)
            if req <= 0 or succ != req or fail > 0 or skip > 0 or cerr > 0:
                failures.append(
                    f"concurrency C={c.get('concurrency')} failed (requested={req}, succeeded={succ}, failed={fail}, skipped={skip}, cleanup_errors={cerr})"
                )
            res = c.get("residual_controller_containers_after_teardown")
            if res != 0 or c.get("residual_check_error"):
                failures.append(
                    f"concurrency C={c.get('concurrency')} residual container check failed (residual={res!r}, error={c.get('residual_check_error')!r})"
                )

    io = suites.get("shared_volume_io", {})
    if io.get("suite_error"):
        failures.append(f"shared_volume_io aborted with suite_error: {io.get('suite_error')}")
    elif not io.get("shared_volume_sha256_match", False) or io.get("cleanup_errors", 0) > 0 or io.get("error"):
        failures.append(
            f"shared_volume_io failed (sha256_match={io.get('shared_volume_sha256_match')}, cleanup_errors={io.get('cleanup_errors')}, error={io.get('error')!r})"
        )

    sg = suites.get("security_governance", {})
    if sg.get("suite_error"):
        failures.append(f"security_governance aborted with suite_error: {sg.get('suite_error')}")
    else:
        if sg.get("cleanup_errors", 0) > 0:
            failures.append(f"security_governance cleanup failed (cleanup_errors={sg.get('cleanup_errors')})")
        for key in (
            "non_root_1000_1000",
            "read_only_rootfs_mount_and_write_denied",
            "sdk_path_traversal_blocked",
            "seccomp_filter_and_capeff_zero_probe",
            "gateway_revocation_fencing_suite_pass",
        ):
            if sg.get(key) is not True:
                failures.append(f"security_governance.{key} != True (got {sg.get(key)!r})")

    hygiene = report.get("final_hygiene", {})
    if hygiene.get("residual_controller_containers") != 0 or hygiene.get("check_error"):
        failures.append(
            f"final_hygiene residual controller check failed (residual={hygiene.get('residual_controller_containers')!r}, error={hygiene.get('check_error')!r})"
        )

    return failures


def _fmt_ms(val: float | None) -> str:
    return f"{val}ms" if val is not None else "unavailable"


def _positive_int(raw: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from exc
    if val < 1:
        raise argparse.ArgumentTypeError(f"value must be >= 1, got {val}")
    return val


def _parse_concurrency_levels(raw: str) -> list[int]:
    parts = [x.strip() for x in raw.split(",") if x.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("--concurrency must specify at least one positive integer")
    levels: list[int] = []
    for p in parts:
        levels.append(_positive_int(p))
    return levels


def main() -> int:
    parser = argparse.ArgumentParser(
        description="sandbox infrastructure benchmark runner",
        allow_abbrev=False,
    )
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--controller-id", required=True)
    parser.add_argument("--cold-iters", type=_positive_int, default=8)
    parser.add_argument("--prestarted-size", "--warm-size", dest="prestarted_size", type=_positive_int, default=5)
    parser.add_argument("--exec-iters", type=_positive_int, default=25)
    parser.add_argument("--concurrency", type=_parse_concurrency_levels, default="5,10")
    parser.add_argument("--io-mib", type=_positive_int, default=32)
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--no-overwrite", action="store_true", help="exclusively create report file; add unique suffix on collision")
    parser.add_argument("--staged-output", action="store_true", help="label console gate/report lines as staged until outer wrapper completes cleanup and final publish")
    args = parser.parse_args()

    def _handle_signal(signum: int, _frame: Any) -> None:
        if args.staged_output:
            # Under wrapper-managed --staged-output mode, exit immediately so
            # run-benchmark.sh's bounded EXIT trap performs authoritative server
            # shutdown and controller-labeled container/volume teardown within
            # its 72.5s budget (well under Tier A's 90s outer grace window).
            os._exit(128 + signum)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _handle_signal)
    if args.staged_output:
        signal.signal(signal.SIGINT, _handle_signal)

    conc_levels: list[int] = args.concurrency
    coding_image = "alpine:3.23"
    # Ensure the benchmark base image is present locally BEFORE collecting image
    # digest/ID metadata and BEFORE Suite [1/6] cold-start timing so fresh hosts
    # never record unknown image metadata or include image download time in cold start.
    inspect_proc = subprocess.run(
        ["docker", "image", "inspect", coding_image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
    )
    if inspect_proc.returncode != 0:
        print(f"==> Pre-pulling {coding_image} before timing & metadata collection...", flush=True)
        subprocess.run(["docker", "pull", coding_image], check=True, timeout=180)
    try:
        docker_ver = subprocess.check_output(["docker", "version", "--format", "{{.Server.Version}}"], text=True, timeout=15).strip()
    except Exception as exc:
        docker_ver = f"unavailable ({exc})"

    env_meta: dict[str, Any] = {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "docker_version": docker_ver,
        "runtime_driver": "docker",
    }
    env_meta.update(_collect_git_and_image_metadata(coding_image))

    report: dict[str, Any] = {
        "schema_version": 2,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "parameters": {
            "cold_iters": args.cold_iters,
            "prestarted_size": args.prestarted_size,
            "exec_iters": args.exec_iters,
            "concurrency": conc_levels,
            "io_mib": args.io_mib,
        },
        "environment": env_meta,
        "suites": {},
    }

    def _run_suite(fn, fallback_payload: dict[str, Any]) -> Any:
        try:
            return fn()
        except Exception as exc:
            err_payload = dict(fallback_payload)
            err_payload["suite_error"] = str(exc)
            return err_payload

    print("[1/6] Cold Start Latency (Create + Start -> First /exec)...", flush=True)
    report["suites"]["cold_start"] = _run_suite(
        lambda: bench_cold_start(args.endpoint, args.cold_iters),
        {"requested": args.cold_iters, "succeeded": 0, "failed": 0, "skipped": args.cold_iters, "cleanup_errors": 0, "cold_start_to_first_exec": stats_ms([])},
    )

    print("[2/6] Pre-started Instance Latency (Ready Container -> First /exec; not server-side Warm Pool)...", flush=True)
    report["suites"]["prestarted_instance_exec"] = _run_suite(
        lambda: bench_prestarted_exec(args.endpoint, args.prestarted_size),
        {"requested": args.prestarted_size, "succeeded": 0, "failed": 0, "skipped": args.prestarted_size, "cleanup_errors": 0, "prestarted_to_first_exec": stats_ms([])},
    )

    print("[3/6] Sequential Exec RTT & Throughput...", flush=True)
    report["suites"]["exec_rtt"] = _run_suite(
        lambda: bench_exec_rtt(args.endpoint, args.exec_iters),
        {"requested": args.exec_iters, "succeeded": 0, "failed": 0, "skipped": args.exec_iters, "cleanup_errors": 0, "exec_rtt": stats_ms([]), "throughput_ops_per_sec": None},
    )

    print(f"[4/6] Parallel Concurrency ({conc_levels}), Docker MemUsage & Residual Container Check...", flush=True)
    report["suites"]["concurrency"] = _run_suite(
        lambda: bench_concurrency(args.endpoint, args.controller_id, conc_levels),
        {"requested_levels": conc_levels},
    )

    print(f"[5/6] Persistent Volume Handoff Integrity & I/O ({args.io_mib} MiB)...", flush=True)
    report["suites"]["shared_volume_io"] = _run_suite(
        lambda: bench_shared_volume_io(args.endpoint, args.controller_id, args.io_mib),
        {"payload_mib": args.io_mib, "shared_volume_sha256_match": False, "cleanup_errors": 0},
    )

    print("[6/6] Security & Revocation Governance Gate...", flush=True)
    report["suites"]["security_governance"] = _run_suite(
        lambda: bench_security_and_governance(args.endpoint, args.controller_id),
        {"cleanup_errors": 0},
    )

    try:
        final_residual = len(_docker_controller_containers(args.controller_id))
        report["final_hygiene"] = {"residual_controller_containers": final_residual, "check_error": None}
    except Exception as exc:
        report["final_hygiene"] = {"residual_controller_containers": None, "check_error": str(exc)}

    gate_failures = evaluate_gates(report)
    report["gate_summary"] = {
        "passed": len(gate_failures) == 0,
        "failures": gate_failures,
    }

    written_path = _write_json_report(args.output_json, report, no_overwrite=args.no_overwrite)

    cs = report["suites"]["cold_start"].get("cold_start_to_first_exec", stats_ms([]))
    ps = report["suites"]["prestarted_instance_exec"].get("prestarted_to_first_exec", stats_ms([]))
    ex = report["suites"]["exec_rtt"].get("exec_rtt", stats_ms([]))
    io = report["suites"]["shared_volume_io"]
    sg = report["suites"]["security_governance"]
    fh = report["final_hygiene"]

    try:
        print("\n================ BENCHMARK SUMMARY ================")
        print(f"Cold Start -> 1st Exec       : p50={_fmt_ms(cs.get('p50_ms'))} | p95={_fmt_ms(cs.get('p95_ms'))} | p99={_fmt_ms(cs.get('p99_ms'))} (n={cs.get('count', 0)})")
        print(f"Pre-started -> 1st Exec      : p50={_fmt_ms(ps.get('p50_ms'))} | p95={_fmt_ms(ps.get('p95_ms'))} | p99={_fmt_ms(ps.get('p99_ms'))} (n={ps.get('count', 0)}; not server-side Warm Pool)")
        print(f"Exec RTT ({args.exec_iters} ops)            : p50={_fmt_ms(ex.get('p50_ms'))} | p95={_fmt_ms(ex.get('p95_ms'))} | {report['suites']['exec_rtt'].get('throughput_ops_per_sec')} ops/s")
        conc_val = report["suites"]["concurrency"]
        if isinstance(conc_val, list):
            for c in conc_val:
                mem_txt = f"{c['avg_docker_mem_usage_mib']} MiB" if c.get("avg_docker_mem_usage_mib") is not None else "unavailable"
                print(
                    f"Concurrency C={c['concurrency']:<2d}             : {c['succeeded']}/{c['requested']} ok (failed={c['failed']}, skipped={c['skipped']}, cleanup_err={c['cleanup_errors']}) | "
                    f"spawn_exec={c['spawn_exec_wall_ms']}ms | teardown={c['teardown_wall_ms']}ms | "
                    f"avg_docker_mem={mem_txt} | hostnames={c['unique_hostnames']} | residual={c['residual_controller_containers_after_teardown']}"
                )
        else:
            print(f"Concurrency                  : ERROR ({conc_val.get('suite_error')})")
        print(
            f"Volume Handoff ({io.get('payload_mib', args.io_mib)} MiB)      : write={io.get('write_mib_per_sec')} MiB/s | "
            f"handoff read={io.get('cross_instance_read_mib_per_sec')} MiB/s | sha256_match={io.get('shared_volume_sha256_match')} | cleanup_err={io.get('cleanup_errors')}"
        )
        print(
            f"Security & Governance Gate   : non_root={sg.get('non_root_1000_1000')} | ro_rootfs={sg.get('read_only_rootfs_mount_and_write_denied')} | "
            f"path_guard={sg.get('sdk_path_traversal_blocked')} | seccomp_capeff={sg.get('seccomp_filter_and_capeff_zero_probe')} | "
            f"revocation_suite={sg.get('gateway_revocation_fencing_suite_pass')} | cleanup_err={sg.get('cleanup_errors')}"
        )
        print(f"Final Residual Containers    : {fh.get('residual_controller_containers')} (error={fh.get('check_error')})")
        if args.staged_output:
            print(f"Runner Gate Status           : {'PASS' if not gate_failures else 'FAIL'} (pending wrapper cleanup & final publish)")
        else:
            print(f"Gate Status                  : {'PASS' if not gate_failures else 'FAIL'}")
        if gate_failures:
            for item in gate_failures:
                print(f"  - GATE FAILURE: {item}")
        if args.staged_output:
            print(f"Staged Report                : {written_path}", flush=True)
        else:
            print(f"JSON Report                  : {written_path}", flush=True)
    except (OSError, UnicodeError):
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, sys.stdout.fileno())
            finally:
                os.close(devnull)
        except OSError:
            try:
                sys.stdout.close()
            except OSError:
                pass
            sys.stdout = StringIO()
    return 0 if not gate_failures else 1


if __name__ == "__main__":
    raise SystemExit(main())

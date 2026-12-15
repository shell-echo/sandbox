#!/usr/bin/env python3
"""Standard Reproducible 6-Dimension Infrastructure Benchmark for sandbox-runtime.

Measures real Docker-backed sandbox performance, concurrency density, zero-leak
hygiene, cross-slot shared volume throughput, and security/governance controls
using Python stdlib + `sdk/python` only.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from sandbox_runtime import SandboxRuntimeClient, SandboxSession  # noqa: E402


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] * (c - k) + s[c] * (k - f), 2)


def stats_ms(values: list[float]) -> dict[str, float]:
    return {
        "count": len(values),
        "min_ms": round(min(values), 2) if values else 0.0,
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "max_ms": round(max(values), 2) if values else 0.0,
        "mean_ms": round(statistics.mean(values), 2) if values else 0.0,
    }


def _parse_mem_mib(mem_str: str) -> float:
    # Example: "3.42MiB / 256MiB" or "920KiB / 256MiB"
    used = mem_str.split("/")[0].strip()
    for unit, div in (("GiB", 1 / 1024.0), ("MiB", 1.0), ("KiB", 1024.0), ("B", 1024.0 * 1024.0)):
        if used.endswith(unit):
            return round(float(used[: -len(unit)].strip()) / div, 2)
    return 0.0


def _docker_controller_containers(controller_id: str) -> list[str]:
    out = subprocess.check_output(
        [
            "docker",
            "ps",
            "-aq",
            "--filter",
            f"label=io.github.shell-echo.sandbox-runtime.controller-id={controller_id}",
        ],
        text=True,
    ).strip()
    return [ln for ln in out.splitlines() if ln.strip()]


def bench_cold_start(endpoint: str, iterations: int) -> dict[str, Any]:
    client = SandboxRuntimeClient(endpoint=endpoint, timeout=30.0)
    create_start_ms: list[float] = []
    first_exec_ms: list[float] = []
    teardown_ms: list[float] = []

    for i in range(iterations):
        t0 = time.perf_counter()
        created = client.create_instance({"name": f"bench-cold-{i}-{int(time.time())}", "workload": "shell"})
        sid = created["data"]["id"]
        try:
            client.start_instance(sid)
            t1 = time.perf_counter()
            sess = SandboxSession(sid, client)
            out = sess.execute_command("echo READY").strip()
            assert out == "READY", f"unexpected output: {out!r}"
            t2 = time.perf_counter()
            create_start_ms.append((t1 - t0) * 1000.0)
            first_exec_ms.append((t2 - t0) * 1000.0)
        finally:
            t3 = time.perf_counter()
            client.stop_instance(sid)
            client.remove_instance(sid)
            teardown_ms.append((time.perf_counter() - t3) * 1000.0)

    return {
        "create_plus_start": stats_ms(create_start_ms),
        "cold_start_to_first_exec": stats_ms(first_exec_ms),
        "teardown": stats_ms(teardown_ms),
    }


def bench_warm_pool(endpoint: str, pool_size: int) -> dict[str, Any]:
    client = SandboxRuntimeClient(endpoint=endpoint, timeout=30.0)
    warm_ids: list[str] = []
    checkout_exec_ms: list[float] = []

    try:
        # Pre-warm N containers concurrently
        def _warm_one(idx: int) -> str:
            c = SandboxRuntimeClient(endpoint=endpoint, timeout=30.0)
            created = c.create_instance({"name": f"bench-warm-{idx}-{int(time.time())}", "workload": "shell"})
            sid = created["data"]["id"]
            c.start_instance(sid)
            return sid

        with concurrent.futures.ThreadPoolExecutor(max_workers=pool_size) as ex:
            warm_ids = list(ex.map(_warm_one, range(pool_size)))

        # Simulate warm pool checkout -> immediate first tool call
        queue = list(warm_ids)
        while queue:
            t0 = time.perf_counter()
            sid = queue.pop(0)
            sess = SandboxSession(sid, client)
            out = sess.execute_command("echo WARM_OK").strip()
            assert out == "WARM_OK"
            checkout_exec_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        for sid in warm_ids:
            try:
                client.stop_instance(sid)
                client.remove_instance(sid)
            except Exception:
                pass

    return {
        "pool_size": pool_size,
        "warm_checkout_to_first_exec": stats_ms(checkout_exec_ms),
    }


def bench_exec_rtt(endpoint: str, iterations: int) -> dict[str, Any]:
    client = SandboxRuntimeClient(endpoint=endpoint, timeout=30.0)
    created = client.create_instance({"name": f"bench-exec-{int(time.time())}", "workload": "shell"})
    sid = created["data"]["id"]
    latencies: list[float] = []
    try:
        client.start_instance(sid)
        sess = SandboxSession(sid, client)
        t_all = time.perf_counter()
        for i in range(iterations):
            t0 = time.perf_counter()
            out = sess.execute_command(f"echo ping-{i}").strip()
            assert out == f"ping-{i}"
            latencies.append((time.perf_counter() - t0) * 1000.0)
        total_s = time.perf_counter() - t_all
    finally:
        client.stop_instance(sid)
        client.remove_instance(sid)

    return {
        "exec_rtt": stats_ms(latencies),
        "throughput_ops_per_sec": round(iterations / max(total_s, 1e-6), 2),
    }


def bench_concurrency(endpoint: str, controller_id: str, levels: list[int]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    for conc in levels:
        t_wall = time.perf_counter()
        sids: list[str] = []

        def _spawn_and_exec(idx: int) -> tuple[str, float, str]:
            c = SandboxRuntimeClient(endpoint=endpoint, timeout=45.0)
            t0 = time.perf_counter()
            created = c.create_instance({"name": f"bench-c{conc}-{idx}-{int(time.time())}", "workload": "shell"})
            sid = created["data"]["id"]
            c.start_instance(sid)
            sess = SandboxSession(sid, c)
            out = sess.execute_command("echo $(id -u):$(id -g) $(hostname)").strip()
            return sid, (time.perf_counter() - t0) * 1000.0, out

        per_sandbox_ms: list[float] = []
        hostnames: set[str] = set()
        mem_mibs: list[float] = []
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                futs = [ex.submit(_spawn_and_exec, i) for i in range(conc)]
                for f in futs:
                    sid, ms, out = f.result()
                    sids.append(sid)
                    per_sandbox_ms.append(ms)
                    parts = out.split()
                    assert parts[0] == "1000:1000", f"non-root failed: {out}"
                    hostnames.add(parts[1])

            # Measure real live RSS memory across all running benchmark containers
            cids = _docker_controller_containers(controller_id)
            if cids:
                stats_out = subprocess.check_output(
                    ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", *cids],
                    text=True,
                ).strip()
                for ln in stats_out.splitlines():
                    if ln.strip():
                        mem_mibs.append(_parse_mem_mib(ln))
        finally:
            def _destroy(sid: str) -> None:
                c = SandboxRuntimeClient(endpoint=endpoint, timeout=30.0)
                c.stop_instance(sid)
                c.remove_instance(sid)

            with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
                list(ex.map(_destroy, sids))

        wall_ms = round((time.perf_counter() - t_wall) * 1000.0, 2)
        leaked = len(_docker_controller_containers(controller_id))
        results.append(
            {
                "concurrency": conc,
                "succeeded": len(sids),
                "unique_namespaces": len(hostnames),
                "wall_time_ms": wall_ms,
                "per_sandbox_ready": stats_ms(per_sandbox_ms),
                "avg_memory_mib": round(statistics.mean(mem_mibs), 2) if mem_mibs else 0.0,
                "total_memory_mib": round(sum(mem_mibs), 2) if mem_mibs else 0.0,
                "leaked_containers": leaked,
            }
        )
    return results


def bench_shared_volume_io(endpoint: str, size_mib: int = 32) -> dict[str, Any]:
    vol = f"sandbox-bench-vol-{os.getpid()}"
    subprocess.run(["docker", "volume", "create", vol], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{vol}:/mnt/user-data",
            "alpine:3.23",
            "sh",
            "-c",
            "mkdir -p /mnt/user-data/workspace /mnt/user-data/outputs && chown -R 1000:1000 /mnt/user-data",
        ],
        check=True,
    )
    client = SandboxRuntimeClient(endpoint=endpoint, timeout=45.0)
    sid1 = sid2 = ""
    try:
        c1 = client.create_instance({"name": "bench-io-writer", "workload": "shell", "workspace_volume": vol})
        sid1 = c1["data"]["id"]
        client.start_instance(sid1)
        s1 = SandboxSession(sid1, client)

        t0 = time.perf_counter()
        sha_w = s1.execute_command(
            f"dd if=/dev/urandom of=/mnt/user-data/workspace/bench.bin bs=1M count={size_mib} 2>/dev/null "
            "&& sha256sum /mnt/user-data/workspace/bench.bin | awk '{print $1}'"
        ).strip()
        write_ms = (time.perf_counter() - t0) * 1000.0

        c2 = client.create_instance({"name": "bench-io-reader", "workload": "shell", "workspace_volume": vol})
        sid2 = c2["data"]["id"]
        client.start_instance(sid2)
        s2 = SandboxSession(sid2, client)

        t1 = time.perf_counter()
        sha_r = s2.execute_command("sha256sum /mnt/user-data/workspace/bench.bin | awk '{print $1}'").strip()
        read_ms = (time.perf_counter() - t1) * 1000.0
        assert sha_w == sha_r and len(sha_w) == 64, f"SHA mismatch: {sha_w} vs {sha_r}"

        return {
            "payload_mib": size_mib,
            "write_and_hash_ms": round(write_ms, 2),
            "write_mib_per_sec": round(size_mib / max(write_ms / 1000.0, 1e-6), 2),
            "cross_slot_read_hash_ms": round(read_ms, 2),
            "cross_slot_read_mib_per_sec": round(size_mib / max(read_ms / 1000.0, 1e-6), 2),
            "zero_copy_sha256_match": True,
        }
    finally:
        for sid in (sid1, sid2):
            if sid:
                try:
                    client.stop_instance(sid)
                    client.remove_instance(sid)
                except Exception:
                    pass
        subprocess.run(["docker", "volume", "rm", "-f", vol], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def bench_security_and_governance(endpoint: str) -> dict[str, Any]:
    client = SandboxRuntimeClient(endpoint=endpoint, timeout=30.0)
    created = client.create_instance({"name": f"bench-sec-{int(time.time())}", "workload": "shell"})
    sid = created["data"]["id"]
    checks: dict[str, Any] = {}
    try:
        client.start_instance(sid)
        sess = SandboxSession(sid, client)
        uid_gid = sess.execute_command("echo $(id -u):$(id -g)").strip()
        checks["non_root_1000_1000"] = uid_gid == "1000:1000"

        ro = sess.execute_command("touch /ro-bench-probe >/dev/null 2>&1 && echo WRITABLE || echo BLOCKED").strip()
        checks["read_only_rootfs_enforced"] = ro == "BLOCKED"

        # Verify SDK path-traversal guard
        traversal_blocked = False
        try:
            sess.read_file("../../etc/passwd")
        except ValueError:
            traversal_blocked = True
        checks["path_traversal_blocked"] = traversal_blocked

        # Verify Chromium custom seccomp profile exists and runs non-root with cap-drop ALL
        seccomp = str(REPO_ROOT / "profiles/browser/image/chromium-seccomp.json")
        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                "docker", "run", "--rm",
                "--user", "1000:1000", "--network", "none", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--security-opt", f"seccomp={seccomp}",
                "alpine:3.23", "sh", "-c", "grep CapEff /proc/self/status | awk '{print $2}'",
            ],
            capture_output=True, text=True, timeout=20,
        )
        checks["custom_seccomp_cap_drop_all"] = (proc.returncode == 0 and proc.stdout.strip() == "0000000000000000")
        checks["hardened_seccomp_probe_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    finally:
        client.stop_instance(sid)
        client.remove_instance(sid)

    # Measure real-time revocation fencing suite in ./gateway
    go_bin = os.environ.get("GO_BIN", "go")
    t_rev = time.perf_counter()
    rev_proc = subprocess.run(
        [go_bin, "test", "-run", "Revok|Revoc", "-count=1", "./gateway"],
        cwd=str(REPO_ROOT),
        capture_output=True, text=True, timeout=60,
    )
    checks["gateway_revocation_fencing_suite_pass"] = rev_proc.returncode == 0
    checks["gateway_revocation_suite_ms"] = round((time.perf_counter() - t_rev) * 1000.0, 2)
    if rev_proc.returncode != 0:
        checks["gateway_revocation_error"] = (rev_proc.stdout + rev_proc.stderr).strip()[-300:]
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description="sandbox-runtime infrastructure benchmark runner")
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--controller-id", required=True)
    parser.add_argument("--cold-iters", type=int, default=8)
    parser.add_argument("--warm-size", type=int, default=5)
    parser.add_argument("--exec-iters", type=int, default=25)
    parser.add_argument("--concurrency", default="5,10")
    parser.add_argument("--io-mib", type=int, default=32)
    parser.add_argument("--output-json", required=True)
    args = parser.parse_args()

    conc_levels = [int(x.strip()) for x in args.concurrency.split(",") if x.strip()]
    docker_ver = subprocess.check_output(["docker", "version", "--format", "{{.Server.Version}}"], text=True).strip()

    report: dict[str, Any] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count(),
            "docker_version": docker_ver,
            "runtime_driver": "docker",
            "coding_image": "alpine:3.23",
        },
        "suites": {},
    }

    print("[1/6] Cold Start Latency (Create + Start -> First /exec)...", flush=True)
    report["suites"]["cold_start"] = bench_cold_start(args.endpoint, args.cold_iters)

    print("[2/6] Warm Pool Checkout Latency (Ready Container -> First /exec)...", flush=True)
    report["suites"]["warm_pool"] = bench_warm_pool(args.endpoint, args.warm_size)

    print("[3/6] Sequential Exec RTT & Throughput...", flush=True)
    report["suites"]["exec_rtt"] = bench_exec_rtt(args.endpoint, args.exec_iters)

    print(f"[4/6] Parallel Concurrency ({conc_levels}), Memory Density & Zero-Leak Check...", flush=True)
    report["suites"]["concurrency"] = bench_concurrency(args.endpoint, args.controller_id, conc_levels)

    print(f"[5/6] Cross-Slot Zero-Copy Shared Volume I/O ({args.io_mib} MiB)...", flush=True)
    report["suites"]["shared_volume_io"] = bench_shared_volume_io(args.endpoint, args.io_mib)

    print("[6/6] Security & Revocation Governance Gate...", flush=True)
    report["suites"]["security_governance"] = bench_security_and_governance(args.endpoint)

    os.makedirs(os.path.dirname(os.path.abspath(args.output_json)), exist_ok=True)
    with open(args.output_json, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    cs = report["suites"]["cold_start"]["cold_start_to_first_exec"]
    wp = report["suites"]["warm_pool"]["warm_checkout_to_first_exec"]
    ex = report["suites"]["exec_rtt"]["exec_rtt"]
    io = report["suites"]["shared_volume_io"]
    sg = report["suites"]["security_governance"]

    print("\n================ BENCHMARK SUMMARY ================")
    print(f"Cold Start -> 1st Exec : p50={cs['p50_ms']}ms | p95={cs['p95_ms']}ms | p99={cs['p99_ms']}ms")
    print(f"Warm Pool -> 1st Exec  : p50={wp['p50_ms']}ms | p95={wp['p95_ms']}ms | p99={wp['p99_ms']}ms")
    print(f"Exec RTT ({args.exec_iters} ops)      : p50={ex['p50_ms']}ms | p95={ex['p95_ms']}ms | {report['suites']['exec_rtt']['throughput_ops_per_sec']} ops/s")
    for c in report["suites"]["concurrency"]:
        print(
            f"Concurrency C={c['concurrency']:<2d}       : {c['succeeded']}/{c['concurrency']} ok | "
            f"wall={c['wall_time_ms']}ms | avg_mem={c['avg_memory_mib']} MiB | leaked={c['leaked_containers']}"
        )
    print(
        f"Shared Volume ({io['payload_mib']} MiB) : write={io['write_mib_per_sec']} MiB/s | "
        f"cross-slot read={io['cross_slot_read_mib_per_sec']} MiB/s | sha256_match={io['zero_copy_sha256_match']}"
    )
    print(
        f"Security & Governance  : non_root={sg['non_root_1000_1000']} | ro_rootfs={sg['read_only_rootfs_enforced']} | "
        f"path_guard={sg['path_traversal_blocked']} | seccomp_capdrop={sg['custom_seccomp_cap_drop_all']} | "
        f"revocation_suite={sg['gateway_revocation_fencing_suite_pass']}"
    )
    print(f"JSON Report            : {args.output_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

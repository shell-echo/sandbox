#!/usr/bin/env bash
# Reproducible same-host, apples-to-apples peer benchmark for Linux Docker hosts.
#
# Measures:
#   - Tier A: sandbox `coding` profile (real `sandbox serve` 6-dimension suite)
#   - Tier B: sandbox `browser` profile (hardened Chromium CDP ready + RSS)
#   - Tier C: Full GUI Sandbox comparison on the EXACT same host & Docker daemon:
#       * sandbox `full / workbench` (TigerVNC + XFCE4 + Full GUI Chromium + PTY)
#       * ghcr.io/agent-infra/sandbox:latest (Chrome + VNC + Terminal + VS Code + Jupyter)
#       * ghcr.io/m1k1o/neko/chromium:latest (WebRTC + Xorg + Chromium + PulseAudio)
#
# All images are pre-pulled/built BEFORE timing so cold-start measures pure container
# and service initialization (not network download speed).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ITERS="${ITERS:-3}"
OUT_JSON="${OUT_JSON:-${REPO_ROOT}/benchmarks/peer-benchmark-results.json}"

python3 -u - "${REPO_ROOT}" "${ITERS}" "${OUT_JSON}" <<'PY'
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
import urllib.request

REPO_ROOT = sys.argv[1]
ITERS = int(sys.argv[2])
OUT_JSON = sys.argv[3]

def sh(cmd, check=True, timeout=300):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"cmd failed ({p.returncode}): {cmd}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()

def http_ready(url, timeout=1.0):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sandbox-peer-bench"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return 200 <= r.status < 400
    except Exception:
        return False

def parse_mem_mib(mem_usage_str):
    # docker stats MemUsage looks like "342.5MiB / 7.65GiB" or "1.12GiB / 7.65GiB"
    first = mem_usage_str.split("/")[0].strip()
    m = re.match(r"^([0-9.]+)\s*([KMG]i?B|B)$", first)
    if not m:
        return 0.0
    val, unit = float(m.group(1)), m.group(2)
    factors = {"B": 1 / (1024 * 1024), "KB": 1 / 1024, "KiB": 1 / 1024, "MB": 1.0, "MiB": 1.0, "GB": 1024.0, "GiB": 1024.0}
    return round(val * factors.get(unit, 1.0), 2)

def docker_stats_rss(ctr):
    out = sh(f"docker stats --no-stream --format '{{{{.MemUsage}}}}' {ctr}", check=False)
    return parse_mem_mib(out)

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

def bench_container(name, tier, image, bundled_services, run_cmd_fn, ready_urls, wait_timeout=90.0):
    print(f"\n=== Benchmarking [{tier}] {name} ({image}) x{ITERS} ===")
    cold_ms_list = []
    rss_mib_list = []
    teardown_ms_list = []
    proc_counts = []
    for i in range(1, ITERS + 1):
        ctr = f"bench-{re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')}-{i}-{os.getpid()}"
        sh(f"docker rm -f {ctr} >/dev/null 2>&1 || true", check=False)
        t0 = time.perf_counter()
        sh(run_cmd_fn(ctr))
        deadline = time.time() + wait_timeout
        ready = False
        while time.time() < deadline:
            if all(http_ready(u) for u in ready_urls):
                ready = True
                break
            time.sleep(0.1)
        cold_ms = (time.perf_counter() - t0) * 1000.0
        if not ready:
            logs = sh(f"docker logs --tail 30 {ctr} 2>&1 || true", check=False)
            sh(f"docker rm -f {ctr} >/dev/null 2>&1 || true", check=False)
            raise RuntimeError(f"{name} did not become ready within {wait_timeout}s.\nLogs:\n{logs}")

        # Let processes settle for 10s for honest steady-state RSS
        time.sleep(10.0)
        rss = docker_stats_rss(ctr)
        procs = sh(f"docker top {ctr} -eo pid 2>/dev/null | tail -n +2 | wc -l", check=False)
        proc_cnt = int(procs.strip()) if procs.strip().isdigit() else 0

        td0 = time.perf_counter()
        sh(f"docker rm -f {ctr} >/dev/null 2>&1")
        td_ms = (time.perf_counter() - td0) * 1000.0

        cold_ms_list.append(round(cold_ms, 1))
        rss_mib_list.append(rss)
        teardown_ms_list.append(round(td_ms, 1))
        proc_counts.append(proc_cnt)
        print(f"  iter {i}: ready={cold_ms:.1f}ms | rss@t+10s={rss:.1f} MiB | procs={proc_cnt} | teardown={td_ms:.1f}ms")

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
        "steady_rss_mib": {
            "p50": round(statistics.median(rss_mib_list), 1),
            "min": min(rss_mib_list),
            "max": max(rss_mib_list),
            "samples": rss_mib_list,
        },
        "teardown_ms": {
            "p50": round(statistics.median(teardown_ms_list), 1),
            "samples": teardown_ms_list,
        },
        "process_count_median": int(statistics.median(proc_counts)),
    }

host = collect_host_info()
print("Host:", json.dumps(host, indent=2))

# Ensure images are pre-pulled / built before timing
print("\n==> Pre-pulling & building images (excluded from cold-start timing)...")
sh("docker pull alpine:3.23 >/dev/null")
sh("docker pull chromedp/headless-shell:latest >/dev/null")
if sh("docker image inspect sandbox-full:local >/dev/null 2>&1 && echo ok || true", check=False) != "ok":
    sh(f"docker build -t sandbox-full:local {REPO_ROOT}/profiles/full", timeout=900)
if sh("docker image inspect sandbox-workbench:local >/dev/null 2>&1 && echo ok || true", check=False) != "ok":
    sh(f"docker build -t sandbox-workbench:local -f {REPO_ROOT}/examples/demo/workbench/Dockerfile.workbench {REPO_ROOT}/examples/demo/workbench", timeout=900)

peer_results = []

# Optional peer images (pull cleanly; skip with clear note if unreachable)
aio_img = "ghcr.io/agent-infra/sandbox:latest"
aio_ok = False
try:
    sh(f"docker pull {aio_img}", timeout=600)
    aio_ok = True
except Exception as e:
    print(f"WARN: Could not pull {aio_img}: {e}")

neko_img = "ghcr.io/m1k1o/neko/chromium:latest"
neko_ok = False
try:
    sh(f"docker pull {neko_img}", timeout=600)
    neko_ok = True
except Exception as e:
    print(f"WARN: Could not pull {neko_img}: {e}")

# Tier A: Run standard 6-dimension `coding` benchmark
print("\n=== Benchmarking [Tier A] sandbox coding (6-dimension suite) ===")
coding_json = "/tmp/sandbox_coding_bench.json"
sh(f"cd {REPO_ROOT} && SANDBOX_BENCH_OUT={coding_json} ./benchmarks/run-benchmark.sh --cold-iters 8 --warm-size 5 --exec-iters 25 --concurrency 5,10 --io-mib 32", timeout=600)
with open(coding_json) as f:
    coding_report = json.load(f)

# Tier B: sandbox browser profile (hardened chromedp + custom seccomp)
seccomp = os.path.join(REPO_ROOT, "profiles/browser/image/chromium-seccomp.json")
peer_results.append(
    bench_container(
        name="sandbox (browser profile)",
        tier="Tier B: Headless / CDP Browser",
        image="chromedp/headless-shell:latest",
        bundled_services="Chromium headless-shell (CDP), non-root 1000:1000, cap-drop=ALL, custom seccomp",
        run_cmd_fn=lambda ctr: (
            f"docker run -d --name {ctr} --user 1000:1000 --cap-drop ALL "
            f"--security-opt no-new-privileges --security-opt seccomp={seccomp} "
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
peer_results.append(
    bench_container(
        name="sandbox (full / workbench)",
        tier="Tier C: Full GUI Browser + Desktop + Terminal",
        image="sandbox-workbench:local",
        bundled_services="TigerVNC (Xvnc 1366x768) + XFCE4 + noVNC + Full GUI Chromium (CDP) + Linux PTY WS (non-root 1000:1000, cap-drop=ALL, custom seccomp; no VS Code/Jupyter)",
        run_cmd_fn=lambda ctr: (
            f"docker run -d --name {ctr} --user 1000:1000 --cap-drop ALL "
            f"--security-opt no-new-privileges --security-opt seccomp={seccomp} "
            f"--memory 3g --cpus 2 --shm-size 512m --tmpfs /tmp:rw,nosuid,nodev,size=256m "
            f"-p 127.0.0.1:29223:9222 -p 127.0.0.1:26080:6080 -p 127.0.0.1:27681:7681 "
            f"-e HOME=/home/sandbox -e DISPLAY=:99 -e XDG_RUNTIME_DIR=/tmp/xdg-runtime "
            f"-v {wb_dir}/pty_server.py:/opt/workbench/pty_server.py:ro "
            f"-v {wb_dir}/vnc_embed.html:/usr/share/novnc/embed.html:ro "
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

summary = {
    "host": host,
    "tier_a_coding": coding_report,
    "peers": peer_results,
}
with open(OUT_JSON, "w") as f:
    json.dump(summary, f, indent=2)
print(f"\nSaved complete peer benchmark results to {OUT_JSON}")
PY

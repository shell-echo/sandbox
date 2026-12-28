# Infrastructure Benchmarks & Same-Host Comparison

English | [简体中文](benchmarks.zh-CN.md)

`sandbox` ships three reproducible benchmark harnesses:

- **[`benchmarks/run-benchmark.sh`](../benchmarks/run-benchmark.sh)** (`bench_runner.py`) — 6-dimension `/instances` Docker suite (cold start, pre-started instance first `/exec`, `/exec` RTT, parallel concurrency & Docker `MemUsage`, cross-container shared-volume integrity/I/O, and fail-closed security/revocation gates).
- **[`benchmarks/run-deerflow-benchmark.sh`](../benchmarks/run-deerflow-benchmark.sh)** (`deerflow_benchmark.py`) — Real Composable + server-side Warm Pool (`coding-dev-warm`) benchmark.
- **[`benchmarks/run-peer-benchmark.sh`](../benchmarks/run-peer-benchmark.sh)** — Same-host comparison across `sandbox` (`coding`, `browser`, `full / workbench`) and self-hosted peers (`agent-infra/sandbox`, `m1k1o/neko`) using each workload's native readiness probe.

---

## Historical Linux Reference Summary (Pre-Refinement Snapshot)

> **Provenance & Scope Notice**
>
> The numbers below are a **historical reference summary** recorded on a single Alibaba Cloud `ecs.c9i.xlarge` Linux host prior to the `bench_runner.py` methodology update (the original raw JSON from that cloud host is not committed in Git; local runs write timestamped JSON files under `benchmarks/results/run-*.json` with Git SHA, image digests, parameters, and failure counts so published runs can be bound to immutable artifacts). Treat these numbers as a **single-host cached-image reference**, not a multi-node cluster capacity plan or tail-latency SLA.

- **Cloud Instance**: Alibaba Cloud `ecs.c9i.xlarge` (Hong Kong, non-burstable compute-optimized)
- **CPU**: `Intel(R) Xeon(R) 6982P-C` · 4 vCPU (`x86_64`)
- **Memory**: `8 GiB` (`7.4 GiB` usable RAM, `0 B` swap)
- **Storage**: `80 GiB` ESSD PL0 NVMe (`/dev/nvme0n1p3`)
- **OS / Kernel**: `Ubuntu 24.04.5 LTS` · Linux `6.8.0-151-generic`
- **Container Engine**: Native Docker Engine `29.10.2` (`runtime.driver = "docker"`, `repository.driver = "file"`, pre-pulled/built images)
- **Reproduce on your host**: `./benchmarks/run-peer-benchmark.sh`

---

## 1. Same-Host Multi-Tier Comparison (Workload-Specific Readiness Probes)

> **Methodology & Limits**: Tier A (`coding`) runs through `sandbox serve` (`1 vCPU`, `256 MiB` limit), while each Tier B/C container is launched 3 times sequentially via `docker run` on the same Docker daemon (`--cpus 2`; memory limits differ by tier: Tier B `1 GiB`, Tier C `3 GiB`). **Ready Latency (`p50`)** uses tier-specific start/probe boundaries: Tier A is timed end-to-end from before `create_instance()` through `start_instance()` until first `/exec` completes, whereas Tier B/C containers are timed from `docker run` until each image's own readiness probe succeeds (CDP `/json/version` for `browser`, noVNC + CDP for `full`, `/v1/sandbox` for `agent-infra`, `/` for `neko`). Because start boundaries, readiness semantics, resource limits, and bundled daemons intentionally differ across projects, this is a **same-host comparison with workload-specific readiness probes**, not a task-identical apples-to-apples benchmark. **Docker `MemUsage`** is sampled via `docker stats --no-stream` (immediately after concurrent `C=10` spawn/exec for Tier A, and at `t+10s` after readiness for Tier B/C; container cgroup `MemUsage` only — **not** process RSS and **excluding** Docker daemon, host page cache, and control-plane memory).

| Tier | Runtime / Project | Unpacked Image Size | Cold Start → Ready (`p50`) | Docker `MemUsage` | Teardown (`p50`) | Processes | Bundled Services & Hardening Scope |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Tier A · Code / Shell** | **`sandbox` (`coding` slot)** | **13 MiB** (`alpine:3.23`) | **169 ms** cold / **39 ms** pre-started* | **0.63 MiB** avg (`C=10`, post-exec) | **56 ms** | 1 | Minimal shell/exec slot (`256 MiB` limit); non-root `1000:1000`, RO rootfs, `--cap-drop ALL` |
| **Tier B · CDP Browser** | **`sandbox` (`browser` slot)** | **795 MiB** (`chromedp`) | **244 ms** (`233–262 ms`, `n=3`) | **49.8 MiB** `p50` (`t+10s`, `49.8–75.4 MiB`) | **157 ms** | 9 | Headless Chromium CDP (`1 GiB` limit); non-root `1000:1000`, `--cap-drop ALL`, custom `chromium-seccomp.json` |
| **Tier C · Full GUI + Browser** | **`sandbox` (`full / workbench`)** | **2.50 GiB** | **614 ms** (`607–1,277 ms`, `n=3`) | **250.9 MiB** `p50` (`t+10s`, `249–473 MiB`) | **248 ms** | 31 | TigerVNC (`1366×768`) + XFCE4 + noVNC + Full GUI Chromium (CDP) + Linux PTY WS (`3 GiB` limit); non-root `1000:1000`, `--cap-drop ALL`, custom seccomp *(no VS Code / Jupyter)* |
| **Tier C · Full GUI + Browser** | **[m1k1o/neko](https://github.com/m1k1o/neko)** (`chromium:latest`) | **2.04 GiB** | **1,875 ms** (`1,770–7,414 ms`, `n=3`) | **365.3 MiB** `p50` (`t+10s`, `365–1,145 MiB`) | **239 ms** | 20 | WebRTC media server + Xorg + Chromium + PulseAudio (`3 GiB` limit; *no PTY / coding API*) |
| **Tier C · Full GUI + Browser** | **[agent-infra/sandbox](https://github.com/agent-infra/sandbox)** (`latest`) | **12.23 GiB** | **2,807 ms** (`2,720–9,745 ms`, `n=3`) | **598.5 MiB** `p50` (`t+10s`, `590–1,371 MiB`) | **207 ms** | 33 | All-in-One (`3 GiB` limit): Chromium + VNC + Terminal + File/Shell API + **VS Code Server** + **Jupyter Server** *(requires `seccomp=unconfined`)* |

*\*Note on "39 ms pre-started"*: In `run-benchmark.sh`, this measures **first `/exec` against an already-running `/instances` container**, not server-side Composable Warm Pool inventory checkout/contention. Use `./benchmarks/run-deerflow-benchmark.sh` (`coding-dev-warm`) to measure real server-side Warm Pool checkout.

**Key Takeaways (Fair Reading)**:

- **Tier C Service Composition Differences**: `sandbox (full / workbench)` includes TigerVNC + XFCE4 + noVNC + Chromium CDP + PTY under non-root + custom seccomp (no VS Code or Jupyter). `agent-infra/sandbox` additionally bundles **VS Code Server** and **Jupyter Server** inside every container (**12.23 GiB** image), while `m1k1o/neko` includes an Xorg + WebRTC audio/video media pipeline. Differences in startup latency and `MemUsage` reflect both image/service composition and readiness probes rather than an isolated single-component comparison.
- **Why Composable Slots Matter**: When an agent task only needs shell/code execution (`Tier A`) or headless browser automation (`Tier B`), `sandbox` avoids loading the Tier C GUI image and services altogether, while attaching additional slots on demand over the shared `/mnt/user-data` volume.

---

## 2. Historical 6-Dimension Detail (`sandbox` `coding` Slot on `ecs.c9i.xlarge`)

Recorded on the same `ecs.c9i.xlarge` Linux host (`n=8` cold, `n=5` pre-started, `n=25` exec). Because `n=8` and `n=5` are small samples, `p95`/`p99` below are empirical interpolations only—not tail-latency guarantees.

### Latency & Throughput

| Metric | p50 | p95 (empirical) | p99 (empirical) | Sample & Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Container `Create + Start`** | **131.60 ms** | 171.10 ms | 187.47 ms | `n=8` cold iterations (`alpine:3.23`, non-root, RO rootfs) |
| **Cold Start → 1st `/exec`** | **169.09 ms** | 210.86 ms | 226.60 ms | `Create + Start + first command` (`n=8`) |
| **Pre-started Instance → 1st `/exec`** | **38.67 ms** | 38.87 ms | 38.88 ms | Already-running `/instances` container (`n=5`; **not** server-side Warm Pool) |
| **Sequential `/exec` RTT** | **37.35 ms** | 39.19 ms | 39.62 ms | `n=25` consecutive commands · **26.67 ops/s** |
| **Container Teardown (`Stop + Remove`)** | **56.27 ms** | 57.90 ms | 58.00 ms | Clean stop + removal (`n=8`) |

### Concurrency, Docker `MemUsage` & Residual Container Hygiene

> In the historical snapshot below, wall time combines spawn + exec + `docker stats` + destroy; the updated `bench_runner.py` now reports `spawn_exec_wall_ms`, `stats_sample_ms`, and `teardown_wall_ms` separately and fails non-zero on any request/cleanup error or residual container.

| Concurrency | Success Rate | Unique Hostnames | Historical Combined Wall Time | Avg Docker `MemUsage` / Container | Residual Controller Containers After Teardown |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **C = 5** | 5 / 5 (100%) | 5 | 2,509.54 ms | **0.63 MiB** (`3.16 MiB` total; container only) | **0** |
| **C = 10** | 10 / 10 (100%) | 10 | 2,084.26 ms | **0.63 MiB** (`6.30 MiB` total; container only) | **0** |

### Cross-Container Shared Volume Integrity & I/O (32 MiB)

| Operation | Throughput | Integrity Scope |
| :--- | :---: | :--- |
| Write + SHA-256 (Coding slot) | **122.72 MiB/s** | Written inside `/mnt/user-data/workspace` |
| Cross-container Read + SHA-256 (Peer slot) | **177.45 MiB/s** | **100% SHA-256 content integrity across shared volume** |

### Security & Governance Gate (Historical Snapshot vs Current v2 Runner)

> The historical Linux snapshot above ran the pre-refinement runner (which verified `touch /ro-bench-probe` failure, `CapEff=0`, and `go test` exit status `0`). The tightened v2 `bench_runner.py` checks listed below add `/proc/mounts` `ro` verification, `Seccomp: 2`, explicit matched `--- PASS:` assertion, final cleanup/residual gates, and non-zero exit on any failure; they await a fresh Linux cloud run for published Linux reference JSON.

| Check | Historical Cloud Snapshot | Tightened Current `bench_runner.py` (v2) |
| :--- | :---: | :--- |
| Non-root execution (`1000:1000`) | **PASS** *(pre-refinement)* | Live `id -u` / `id -g` inside Docker container |
| Read-only root filesystem | **PASS** *(write failure only)* | `/` mount `ro` flag in `/proc/mounts` **and** `touch /ro-bench-probe` denied *(pending fresh Linux publish)* |
| SDK path-traversal guard (`../../etc/passwd`) | **PASS** *(pre-refinement)* | Rejected before execution by Python SDK/session layer |
| Seccomp profile load + `--cap-drop ALL` probe | **PASS** *(`CapEff=0` only)* | Alpine probe with `chromium-seccomp.json` verifies `Seccomp: 2` **and** `CapEff: 0000000000000000` *(profile load probe, not full Chromium syscall coverage; pending fresh Linux publish)* |
| Gateway revocation fencing suite | **PASS** *(exit code `0` only)* | `go test -v -run 'Revok\|Revoc' -count=1 ./gateway` verifies exit code `0` **and** matched `--- PASS:` cases *(pending fresh Linux publish)* |
| Gate exit & final cleanup hygiene | Informational *(returned `0`)* | Returns **non-zero** if any check, request accounting, cleanup, or final residual container check fails |

---

## 3. Architecture & Isolation Positioning (Non-Benchmark)

For platforms running on a different isolation layer (such as hardware microVMs or managed SaaS), direct container timings are not comparable without accounting for the isolation boundary:

| Project / Platform | Packaging Model | Isolation Layer | Primary Strength |
| :--- | :--- | :--- | :--- |
| **`sandbox`** | Composable on-demand slots + optional `full` image | Hardened shared-kernel Linux containers by default (`1000:1000`, RO rootfs, `--cap-drop ALL`, custom seccomp); supports explicit registered OCI runtimes (`runsc`/Kata) | Composable resource footprint, contract-locked Provider API, same-screen human takeover & mid-session revocation |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | Single All-in-One container | Linux container | Turnkey single-container dev/agent box with pre-bundled VS Code + Jupyter |
| **[Neko](https://github.com/m1k1o/neko)** | Browser / Desktop streaming container | Linux container | Low-latency WebRTC audio/video streaming & multi-user room control |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** / **E2B** / **Kata** | Hardware-virtualized microVM | Dedicated guest kernel (OpenVMM / Firecracker / Kata) | Hardware-grade kernel isolation for hostile untrusted workloads |

> **Honest Boundary Note**: Shared-kernel containers and hardware microVMs operate on fundamentally different isolation boundaries, so timings are not directly comparable across layers; `sandbox` does **not** claim hardware VM/microVM kernel isolation against hostile untrusted workloads (`hostile_workload_isolation`). See [Security](security.md) for the L1–L4 verification matrix and threat model.

---

## 4. Agent Task Compatibility Mapping

Upstream agent evaluation suites map onto `sandbox` profiles as follows:

- **SWE-bench (Software Engineering)** → `coding` slot (isolated repo edits, unit tests, deterministic teardown)
- **WebArena (Web Automation)** → `browser` slot / GUI Chromium with CDP + restricted egress
- **OSWorld (Computer Use GUI)** → `desktop` / `full` slot (configurable target-FPS TigerVNC + XFCE4 + GUI apps; actual delivered FPS depends on encoding, client, and network conditions)

Reproduce any benchmark on your own Linux hardware:

```bash
./benchmarks/run-benchmark.sh           # 6-dimension coding + fail-closed security/revocation gate
./benchmarks/run-deerflow-benchmark.sh  # Real Composable + server-side Warm Pool benchmark
./benchmarks/run-peer-benchmark.sh      # Same-host Tier A/B/C comparison
```

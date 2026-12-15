# Infrastructure Benchmarks & Peer Comparison

English | [简体中文](benchmarks.zh-CN.md)

`sandbox` ships two reproducible benchmark harnesses:

- **[`benchmarks/run-benchmark.sh`](../benchmarks/run-benchmark.sh)** — 6-dimension infrastructure suite (cold start, warm-pool checkout, `/exec` RTT, parallel concurrency & memory density, zero-copy shared volume I/O, and security/revocation gates).
- **[`benchmarks/run-peer-benchmark.sh`](../benchmarks/run-peer-benchmark.sh)** — Same-host, apples-to-apples tiered comparison across `sandbox` (`coding`, `browser`, `full / workbench`) and self-hosted open-source peers (`agent-infra/sandbox`, `m1k1o/neko`).

---

## Reference Cloud Testbed (Native Linux)

All numbers below were measured on the **exact same clean cloud Linux host** with all container images pre-pulled/built before timing (so cold start measures pure container + service initialization, excluding network download time):

- **Cloud Instance**: Alibaba Cloud `ecs.c9i.xlarge` (Hong Kong, non-burstable compute-optimized)
- **CPU**: `Intel(R) Xeon(R) 6982P-C` · 4 vCPU (`x86_64`)
- **Memory**: `8 GiB` (`7.4 GiB` usable RAM, `0 B` swap)
- **Storage**: `80 GiB` ESSD PL0 NVMe (`/dev/nvme0n1p3`)
- **OS / Kernel**: `Ubuntu 24.04.5 LTS` · Linux `6.8.0-151-generic`
- **Container Engine**: Native Docker Engine `29.10.2` (`runtime.driver = "docker"`, `repository.driver = "file"`)
- **Reproduce**: `./benchmarks/run-peer-benchmark.sh`

---

## 1. Apples-to-Apples Multi-Tier Comparison (Same Host, Same Docker Engine)

> **Methodology**: Each Tier B/C container is launched 3 times sequentially on the same Docker daemon (`--cpus 2`, identical memory ceiling). **Ready Latency (`p50`)** is the median wall time from `docker run` until all target HTTP/CDP/GUI endpoints return HTTP 200. **Steady-State Memory (`p50`)** is sampled via `docker stats --no-stream` at `t+10s` after readiness (median of 3 runs; run 1 also includes cold NVMe page-cache warm-up on Linux cgroups v2, noted in the range). **Every bundled daemon is explicitly listed** so differences in included services (such as VS Code / Jupyter / WebRTC audio) are 100% transparent.

| Tier | Runtime / Project | Unpacked Image Size | Cold Start → Ready (`p50`) | Steady-State Memory (`t+10s`, `p50`) | Teardown (`p50`) | Processes | Bundled Services & Hardening Scope |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Tier A · Code / Shell** | **`sandbox` (`coding` slot)** | **13 MiB** (`alpine:3.23`) | **169 ms** cold / **39 ms** warm | **0.63 MiB** avg (`C=10`) | **56 ms** | 1 | Minimal shell/exec slot; non-root `1000:1000`, RO rootfs, `--cap-drop ALL` |
| **Tier B · CDP Browser** | **`sandbox` (`browser` slot)** | **795 MiB** (`chromedp`) | **244 ms** (`233–262 ms`) | **49.8 MiB** (`49.8–75.4 MiB`) | **157 ms** | 9 | Headless Chromium CDP; non-root `1000:1000`, `--cap-drop ALL`, custom `chromium-seccomp.json` |
| **Tier C · Full GUI + Browser** | **`sandbox` (`full / workbench`)** | **2.50 GiB** | **614 ms** (`607–1,277 ms`) | **250.9 MiB** (`249–473 MiB`) | **248 ms** | 31 | TigerVNC (`1366×768`) + XFCE4 + noVNC + Full GUI Chromium (CDP) + Linux PTY WS; non-root `1000:1000`, `--cap-drop ALL`, custom seccomp *(no VS Code / Jupyter)* |
| **Tier C · Full GUI + Browser** | **[m1k1o/neko](https://github.com/m1k1o/neko)** (`chromium:latest`) | **2.04 GiB** | **1,875 ms** (`1,770–7,414 ms`) | **365.3 MiB** (`365–1,145 MiB`) | **239 ms** | 20 | WebRTC media server + Xorg + Chromium + PulseAudio *(no PTY / coding API)* |
| **Tier C · Full GUI + Browser** | **[agent-infra/sandbox](https://github.com/agent-infra/sandbox)** (`latest`) | **12.23 GiB** | **2,807 ms** (`2,720–9,745 ms`) | **598.5 MiB** (`590–1,371 MiB`) | **207 ms** | 33 | All-in-One: Chromium + VNC + Terminal + File/Shell API + **VS Code Server** + **Jupyter Server** *(requires `seccomp=unconfined`)* |

**Key Takeaways (Fair Reading)**:

- **Equivalent Full-GUI Tier (Tier C)**: `sandbox (full / workbench)` boots to live noVNC + Chromium CDP in **614 ms** (`p50`) at **251 MiB** steady-state RAM under non-root + custom seccomp. `agent-infra/sandbox` takes **2.81 s** / **599 MiB** (with a **12.23 GiB** image) primarily because it also pre-bundles and launches **VS Code Server** and **Jupyter Server** inside every container. `m1k1o/neko` takes **1.88 s** / **365 MiB** due to its Xorg + WebRTC audio/video pipeline.
- **Why Composable Slots Matter**: When an agent task only needs shell/code execution (`Tier A`) or headless browser automation (`Tier B`), `sandbox` avoids paying the Tier C GUI memory/disk footprint altogether — dropping to **169 ms / 0.63 MiB** (coding) or **244 ms / 50 MiB** (browser), while still allowing on-demand slot attachment over the shared `/mnt/user-data` volume.

---

## 2. Detailed 6-Dimension Infrastructure Baseline (`sandbox` `coding` Slot)

Measured on the same `ecs.c9i.xlarge` Linux host (`./benchmarks/run-benchmark.sh --cold-iters 8 --warm-size 5 --exec-iters 25 --concurrency 5,10 --io-mib 32`):

### Latency & Throughput

| Metric | p50 | p95 | p99 | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Container `Create + Start`** | **131.60 ms** | 171.10 ms | 187.47 ms | 8 cold iterations (`alpine:3.23`, non-root, RO rootfs) |
| **Cold Start → 1st `/exec`** | **169.09 ms** | 210.86 ms | 226.60 ms | `Create + Start + first command` (8 iterations) |
| **Warm Pool Checkout → 1st `/exec`** | **38.67 ms** | 38.87 ms | 38.88 ms | Pre-warmed ready container checkout (`pool=5`) |
| **Sequential `/exec` RTT** | **37.35 ms** | 39.19 ms | 39.62 ms | 25 consecutive commands · **26.67 ops/s** |
| **Container Teardown (`Stop + Remove`)** | **56.27 ms** | 57.90 ms | 58.00 ms | Clean stop + removal |

### Concurrency, Memory Density & Zero-Leak Hygiene

| Concurrency | Success Rate | Unique Namespaces | Wall Time (Spawn + Exec + Stats + Destroy) | Avg RSS / Sandbox | Leaked Containers |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **C = 5** | 5 / 5 (100%) | 5 | 2,509.54 ms | **0.63 MiB** (`3.16 MiB` total) | **0** |
| **C = 10** | 10 / 10 (100%) | 10 | 2,084.26 ms | **0.63 MiB** (`6.30 MiB` total) | **0** |

### Cross-Slot Zero-Copy Shared Volume I/O (32 MiB)

| Operation | Throughput | Integrity |
| :--- | :---: | :--- |
| Write + SHA-256 (Coding slot) | **122.72 MiB/s** | Written inside `/mnt/user-data/workspace` |
| Cross-slot Read + SHA-256 (Peer slot) | **177.45 MiB/s** | **100% exact match (zero-copy)** |

### Security & Governance Gate

| Check | Result | Verification Method |
| :--- | :---: | :--- |
| Non-root execution (`1000:1000`) | **PASS** | Live `id -u` / `id -g` inside Docker container |
| Read-only root filesystem | **PASS** | `touch /ro-bench-probe` rejected by kernel |
| Path-traversal guard (`../../etc/passwd`) | **PASS** | Rejected before execution by SDK/session layer |
| `--cap-drop ALL` + custom `chromium-seccomp.json` | **PASS** | `/proc/self/status` `CapEff = 0000000000000000` (no `seccomp=unconfined`) |
| Gateway revocation fencing suite | **PASS** | `go test -run 'Revok|Revoc' -count=1 ./gateway` |

---

## 3. Architecture & Isolation Positioning (Non-Benchmark)

For platforms running on a different isolation layer (such as hardware microVMs or managed SaaS), direct container timings are not comparable without accounting for the isolation boundary:

| Project / Platform | Packaging Model | Isolation Layer | Primary Strength |
| :--- | :--- | :--- | :--- |
| **`sandbox`** | Composable on-demand slots + optional `full` image | Hardened shared-kernel Linux containers (`1000:1000`, RO rootfs, `--cap-drop ALL`, custom seccomp) | Composable resource footprint, contract-locked Provider API, same-screen human takeover & `403` live revocation |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | Single All-in-One container | Linux container | Turnkey single-container dev/agent box with pre-bundled VS Code + Jupyter |
| **[Neko](https://github.com/m1k1o/neko)** | Browser / Desktop streaming container | Linux container | Low-latency WebRTC audio/video streaming & multi-user room control |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** / **E2B** / **Kata** | Hardware-virtualized microVM | Dedicated guest kernel (OpenVMM / Firecracker / Kata) | Hardware-grade kernel isolation for hostile untrusted workloads |

> **Honest Boundary Note**: Shared-kernel hardened containers achieve lower startup overhead and higher density than microVMs, but `sandbox` does **not** claim hardware VM/microVM kernel isolation against hostile untrusted workloads (`hostile_workload_isolation`). See [Security](security.md) for the exact threat model.

---

## 4. Agent Task Compatibility Benchmarks

Upstream agent evaluation suites map directly onto `sandbox` profiles:

- **SWE-bench (Software Engineering)** → `coding` slot (isolated repo edits, unit tests, deterministic teardown)
- **WebArena (Web Automation)** → `browser` slot / Live GUI Chromium with CDP + restricted egress
- **OSWorld (Computer Use GUI)** → `desktop` / `full` slot (30fps TigerVNC + XFCE4 + real GUI apps)

Reproduce either benchmark on your own hardware at any time:

```bash
./benchmarks/run-benchmark.sh         # 6-dimension coding + security/revocation suite
./benchmarks/run-peer-benchmark.sh    # Full Tier A/B/C same-host peer comparison
```

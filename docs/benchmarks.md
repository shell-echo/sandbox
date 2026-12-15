# Infrastructure Benchmarks

English | [简体中文](benchmarks.zh-CN.md)

`sandbox-runtime` ships a reproducible 6-dimension infrastructure benchmark harness ([`benchmarks/run-benchmark.sh`](../benchmarks/run-benchmark.sh)) covering startup latency, warm-pool checkout, command execution RTT, parallel concurrency & memory density, zero-copy shared volume I/O, and security/revocation gates.

---

## Reference Baseline (Measured)

**Test Environment**:
- Host: Apple Silicon (`arm64`, 10 CPU cores, macOS Darwin 27.2)
- Container Runtime: Docker Engine `29.9.2` (`runtime.driver = "docker"`, `repository.driver = "file"`)
- Coding Profile Image: `alpine:3.23` (non-root `1000:1000`, read-only rootfs, `cap-drop=ALL`, 256 MiB / 1 vCPU limit)
- Command: `./benchmarks/run-benchmark.sh --cold-iters 8 --warm-size 5 --exec-iters 25 --concurrency 5,10 --io-mib 32`

### 1. Latency & Throughput

| Metric | p50 | p95 | p99 | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Cold Start → 1st `/exec`** | **156.42 ms** | 211.24 ms | 231.77 ms | `Create + Start + first command` (8 iterations) |
| **Warm Pool Checkout → 1st `/exec`** | **23.73 ms** | 26.03 ms | 26.33 ms | Pre-warmed ready container checkout (`pool=5`) |
| **Sequential `/exec` RTT** | **16.79 ms** | 19.89 ms | 21.60 ms | 25 consecutive commands · **58.29 ops/s** |
| **Container Teardown (`Stop + Remove`)** | **89.56 ms** | 101.85 ms | 101.95 ms | Clean stop + removal |

### 2. Concurrency, Memory Density & Zero-Leak Hygiene

| Concurrency | Success Rate | Unique Namespaces | Wall Time (Spawn + Exec + Stats + Destroy) | Avg RSS / Sandbox | Leaked Containers |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **C = 5** | 5 / 5 (100%) | 5 | 2,873.88 ms | **2.12 MiB** | **0** |
| **C = 10** | 10 / 10 (100%) | 10 | 3,469.54 ms | **1.46 MiB** | **0** |

### 3. Cross-Slot Zero-Copy Shared Volume I/O (32 MiB)

| Operation | Throughput | Integrity |
| :--- | :---: | :---: |
| Write + SHA-256 (Coding slot) | **155.73 MiB/s** | SHA-256 computed in-container |
| Cross-slot Read + SHA-256 (Peer slot) | **257.66 MiB/s** | **100% SHA-256 exact match (zero-copy)** |

### 4. Security & Governance Gate

| Check | Result | Verification Method |
| :--- | :---: | :--- |
| Non-root execution (`1000:1000`) | **PASS** | Live `id -u`/`id -g` inside Docker container |
| Read-only root filesystem | **PASS** | `touch /ro-bench-probe` rejected by kernel |
| Path-traversal guard (`../../etc/passwd`) | **PASS** | Rejected before execution by SDK/session layer |
| `--cap-drop ALL` + custom `chromium-seccomp.json` | **PASS** | `/proc/self/status` `CapEff = 0000000000000000` (no `seccomp=unconfined`) |
| Gateway revocation fencing suite | **PASS** | `go test -run 'Revok|Revoc' -count=1 ./gateway` |

---

## Industry Context (Different Isolation Tiers)

When comparing against public sandbox platforms, always account for the underlying isolation tier:

| Runtime / Platform | Isolation Layer | Typical Cold Start (p50) | Idle Footprint / Sandbox | Primary Strength |
| :--- | :--- | :---: | :---: | :--- |
| **`sandbox-runtime` (Coding + Warm Pool)** | Hardened Linux containers (`1000:1000`, RO rootfs, custom seccomp) | **~156 ms** cold / **~24 ms** warm | **~1.5–2.2 MiB** (Coding slot) | Ultra-fast startup, composable slots, human takeover & 403 live revocation |
| **Agent Infra Sandbox** | Single all-in-one container | ~2–5 s (heavy all-in-one boot) | ~600 MiB–1.5 GiB (VS Code + Jupyter + Chrome) | One-container convenience for single-user dev |
| **E2B** | Firecracker microVM | ~250–700 ms (snapshot-assisted) | Dedicated guest kernel RAM | Hardware microVM isolation for untrusted code |
| **Daytona** | Containers / Kata | ~740–820 ms (end-to-end API) | Container / Kata dependent | Multi-OS developer workspaces |
| **Modal** | gVisor / Serverless | ~920–2,400 ms | Scale-to-zero | Bursty serverless compute & GPU workloads |

> **Honest Boundary Note**: Shared-kernel hardened containers achieve lower latency and higher memory density than microVMs, but do **not** claim hardware VM/microVM kernel isolation against hostile untrusted workloads (`hostile_workload_isolation`). See [Security](security.md) for the exact threat model.

---

## Agent Task Compatibility Benchmarks

Beyond infrastructure telemetry, real-world agent evaluation suites (**SWE-bench**, **WebArena**, **OSWorld**) map directly onto our runtime profiles:

- **SWE-bench (Software Engineering)** → `coding` slot (isolated repo edits, unit tests, deterministic teardown)
- **WebArena (Web Automation)** → `browser` slot / Live GUI Chromium with CDP + restricted egress
- **OSWorld (Computer Use GUI)** → `desktop` / `full` slot (30fps TigerVNC + XFCE4 + real GUI apps)

Reproduce the infrastructure benchmark on your own hardware at any time:

```bash
./benchmarks/run-benchmark.sh
```

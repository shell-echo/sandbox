# Benchmarks

English | [简体中文](README.zh-CN.md)

This directory contains three reproducible infrastructure benchmark scripts for `sandbox`:

| Script | Runner | Scope |
| :--- | :--- | :--- |
| `./benchmarks/run-benchmark.sh` | `bench_runner.py` | 6-dimension `/instances` Docker infrastructure suite with fail-closed non-zero exit codes |
| `./benchmarks/run-deerflow-benchmark.sh` | `deerflow_benchmark.py` | Real Composable + server-side Warm Pool (`coding-dev-warm`) benchmark |
| `./benchmarks/run-peer-benchmark.sh` | Shell harness | Same-host comparison across `sandbox` (`coding`, `browser`, `full / workbench`) and self-hosted peers using workload-specific readiness probes |

---

## Quick Run

Run the default 6-dimension suite:

```bash
./benchmarks/run-benchmark.sh
```

Run with custom sample sizes and concurrency:

```bash
./benchmarks/run-benchmark.sh \
  --cold-iters 8 \
  --prestarted-size 5 \
  --exec-iters 25 \
  --concurrency 5,10 \
  --io-mib 32
```

### Output & Exit Behavior

- **Non-destructive JSON output**: Results write exclusively to `benchmarks/results/run-<timestamp>-<uuid8>.json` (gitignored, appending a random suffix on collision so local runs never overwrite existing reports or reference evidence). Override with `SANDBOX_BENCH_OUT=/path/to/out.json`.
- **Fail-closed exit status**: The runner writes the full structured JSON report and exits **non-zero** if any required security check, shared-volume SHA-256 check, lifecycle request, or post-teardown residual container check fails.

---

## Measured Dimensions (`run-benchmark.sh`)

1. **Cold Start Latency**: `Create + Start → First /exec` plus teardown latency (small default sample `n=8` reports empirical percentiles and notes when `n < 20`).
2. **Pre-started Instance → First `/exec`**: First `/exec` against already-running `/instances` containers (explicitly **not** server-side Composable Warm Pool checkout; use `./benchmarks/run-deerflow-benchmark.sh` for Warm Pool measurements).
3. **Exec RTT & Throughput**: Sequential `POST /instances/:id/exec` latency and ops/sec.
4. **Parallel Concurrency, Docker `MemUsage` & Residual Hygiene**:
   - Measures concurrent spawn/exec, `docker stats --no-stream` container `MemUsage` (excluding Docker daemon, host page cache, and control plane), and teardown timing separately.
   - Tracks per-request failures, cleanup errors, unique container hostnames, and residual controller containers after teardown.
5. **Persistent Volume Handoff Integrity & I/O**: Writes 32 MiB from one `/instances` container, cleanly detaches (respecting exclusive `/instances` attachment), and attaches/reads from a second container with SHA-256 verification on `/mnt/user-data`.
6. **Security & Revocation Governance Gate**:
   - Verifies non-root `1000:1000`, `/` mount `ro` flag + write denial, and SDK path-traversal blocking.
   - Runs an Alpine seccomp filter-mode (`Seccomp: 2`) + `CapEff=0` load probe with `profiles/browser/image/chromium-seccomp.json`.
   - Runs the Go `./gateway` revocation fencing test suite and verifies matched `--- PASS:` cases.

See the [Benchmarks Report](../docs/benchmarks.md) for measured baseline summaries and methodology limits.

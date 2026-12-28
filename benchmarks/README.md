# Benchmarks

English | [简体中文](README.zh-CN.md)

This directory contains the reproducible infrastructure benchmark scripts for `sandbox`:

- **`./benchmarks/run-benchmark.sh`** (`bench_runner.py`): 6-dimension `/instances` Docker infrastructure suite with fail-closed gate exit codes.
- **`./benchmarks/run-deerflow-benchmark.sh`** (`deerflow_benchmark.py`): Real Composable + server-side Warm Pool (`coding-dev-warm`) benchmark.
- **`./benchmarks/run-peer-benchmark.sh`**: Same-host comparison across `sandbox` (`coding`, `browser`, `full / workbench`) and self-hosted peers using workload-specific readiness probes.

## Quick Run

```bash
./benchmarks/run-benchmark.sh
```

Custom parameters:

```bash
./benchmarks/run-benchmark.sh \
  --cold-iters 8 \
  --prestarted-size 5 \
  --exec-iters 25 \
  --concurrency 5,10 \
  --io-mib 32
```

By default, JSON output is written exclusively to a timestamped local file under `benchmarks/results/run-<timestamp>-<uuid8>.json` (gitignored, appending a random suffix on collision so local runs never overwrite existing reports or published reference evidence). Override the destination with `SANDBOX_BENCH_OUT=/path/to/out.json`.

The runner exits **non-zero** if any required security check, shared-volume SHA-256 verification, lifecycle request, or post-teardown residual container check fails (while still writing the structured JSON report).

## Measured Dimensions (`run-benchmark.sh`)

1. **Cold Start Latency**: `Create + Start → First /exec` plus teardown latency (small default sample `n=8` reports empirical percentiles and notes when `n < 20`).
2. **Pre-started Instance → First `/exec`**: Measures first `/exec` against already-running `/instances` containers (explicitly **not** server-side Composable Warm Pool checkout; use `./benchmarks/run-deerflow-benchmark.sh` for real server-side Warm Pool measurement).
3. **Exec RTT & Throughput**: Sequential `POST /instances/:id/exec` latency and ops/sec.
4. **Parallel Concurrency, Docker `MemUsage` & Residual Container Hygiene**: Concurrent spawn/exec, `docker stats --no-stream` container `MemUsage` (excludes Docker daemon, host page cache, and control plane), separate teardown timing, per-request failure/cleanup accounting, unique container hostnames, and observed residual controller containers after teardown.
5. **Persistent Volume Handoff Integrity & I/O**: 32 MiB write by one `/instances` container, clean detach (respecting exclusive `/instances` workspace attachment), and sequential attach/read by a second container with SHA-256 verification on `/mnt/user-data`.
6. **Security & Revocation Governance Gate**: Non-root `1000:1000`, `/` mount `ro` option + write denial, SDK path-traversal guard, Alpine seccomp filter-mode (`Seccomp: 2`) + `CapEff=0` load probe with `profiles/browser/image/chromium-seccomp.json`, and the Go `./gateway` revocation fencing test suite (verifying real matched `--- PASS:` cases).

See [Benchmarks Report](../docs/benchmarks.md) for measured baseline summaries and methodology limits.

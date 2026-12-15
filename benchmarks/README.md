# Benchmarks

English | [简体中文](README.zh-CN.md)

This directory contains the reproducible 6-dimension infrastructure benchmark harness for `sandbox-runtime`.

## Quick Run

```bash
./benchmarks/run-benchmark.sh
```

Custom parameters:

```bash
./benchmarks/run-benchmark.sh \
  --cold-iters 8 \
  --warm-size 5 \
  --exec-iters 25 \
  --concurrency 5,10 \
  --io-mib 32
```

JSON output is written to `benchmarks/results/latest.json` (gitignored).

## Measured Dimensions

1. **Cold Start Latency**: `Create + Start → First /exec` (`p50 / p95 / p99` + teardown latency).
2. **Warm Pool Checkout Latency**: Pre-warmed ready container checkout to first `/exec` (`p50 / p95 / p99`).
3. **Exec RTT & Throughput**: Sequential `POST /instances/:id/exec` latency (`p50 / p95 / p99`) and ops/sec.
4. **Parallel Concurrency, Memory Density & Zero-Leak Hygiene**: Concurrent creation/execution/teardown (`C=5`, `C=10`), real `docker stats` per-container RSS memory, isolated namespace count, and strict `0` leaked containers check.
5. **Cross-Slot Zero-Copy Shared Volume I/O**: 32 MiB write + cross-container read with SHA-256 verification on `/mnt/user-data`.
6. **Security & Revocation Governance Gate**: Non-root `1000:1000`, read-only rootfs enforcement, SDK path-traversal guard, `--cap-drop ALL` + custom `chromium-seccomp.json` capability check, and Go gateway revocation fencing suite.

See [Benchmarks Report](../docs/benchmarks.md) for measured baseline numbers and industry context.

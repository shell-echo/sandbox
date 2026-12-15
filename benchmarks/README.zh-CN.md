# 基准测试套件（Benchmarks）

[English](README.md) | 简体中文

本目录提供 `sandbox-runtime` 的一键可复现 **6 维基础设施标准 Benchmark 套件**。

## 一键运行

```bash
./benchmarks/run-benchmark.sh
```

自定义压测参数：

```bash
./benchmarks/run-benchmark.sh \
  --cold-iters 8 \
  --warm-size 5 \
  --exec-iters 25 \
  --concurrency 5,10 \
  --io-mib 32
```

结构化结果自动写入 `benchmarks/results/latest.json`（默认被 `.gitignore` 忽略）。

## 覆盖的 6 个评测维度

1. **冷启动延迟（Cold Start Latency）**：`Create + Start → 首次 /exec 返回`（`p50 / p95 / p99` + 销毁耗时）。
2. **预热池领取延迟（Warm Pool Checkout）**：预热就绪容器领取到首条命令返回耗时（`p50 / p95 / p99`）。
3. **命令执行往返与吞吐（Exec RTT & Throughput）**：连续 `POST /instances/:id/exec` 延迟分位数与每秒操作数（ops/s）。
4. **并发密度与 0 残留（Concurrency, Memory Density & Zero-Leak）**：并发拉起 `C=5` / `C=10` 个独立沙箱并行执行，通过 `docker stats` 采集真实单容器 RSS 内存，并校验销毁后 **0 残留容器**。
5. **跨槽位零拷贝共享卷 I/O（Shared Volume Zero-Copy）**：32 MiB 载荷跨容器写入/读取与 SHA-256 一致性验证。
6. **安全基线与吊销围栏门禁（Security & Governance Gate）**：非 root `1000:1000`、只读根拦截、路径穿越拦截、`--cap-drop ALL` + 定制 `chromium-seccomp.json` 零能力验证，以及 Go Gateway 实时吊销测试套件。

完整实测数据与行业对比请参阅 [性能基准报告](../docs/benchmarks.zh-CN.md)。

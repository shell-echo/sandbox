# 基准测试套件（Benchmarks）

[English](README.md) | 简体中文

本目录包含 `sandbox` 的三套可复现基准脚本：

- **`./benchmarks/run-benchmark.sh`**（`bench_runner.py`）：面向 `/instances` 的 6 维 Docker 基础设施套件，内置 fail-closed 门禁非零退出码。
- **`./benchmarks/run-deerflow-benchmark.sh`**（`deerflow_benchmark.py`）：面向真实 Composable 与服务端 Warm Pool（`coding-dev-warm`）的基准套件。
- **`./benchmarks/run-peer-benchmark.sh`**：同宿主机、同 Docker Engine 下，按各自工作负载就绪探针对比 `sandbox`（`coding` / `browser` / `full / workbench`）与自托管同类镜像。

## 一键运行

```bash
./benchmarks/run-benchmark.sh
```

自定义压测参数：

```bash
./benchmarks/run-benchmark.sh \
  --cold-iters 8 \
  --prestarted-size 5 \
  --exec-iters 25 \
  --concurrency 5,10 \
  --io-mib 32
```

结果默认以独占方式写入带时间戳与 8 位随机 UUID 的本地文件 `benchmarks/results/run-<timestamp>-<uuid8>.json`（已被 `.gitignore` 忽略，若默认路径发生冲突则自动追加随机后缀，绝不覆盖已有结果或已发布基线）；可通过 `SANDBOX_BENCH_OUT=/path/to/out.json` 自定义路径。

任意一项必选安全探针、共享卷 SHA-256 校验、并发请求或销毁后残留容器检查失败时，脚本仍会写出完整结构化 JSON 报告，并以**非零退出码**失败。

## 覆盖的 6 个评测维度（`run-benchmark.sh`）

1. **冷启动延迟（Cold Start Latency）**：`Create + Start → 首次 /exec 返回`与销毁耗时（默认小样本 `n=8` 会明确标注经验分位数说明）。
2. **预启动实例 → 首次 `/exec`**：测量已运行 `/instances` 容器的首次命令延迟（**并非**服务端 Composable Warm Pool 领取；真实服务端 Warm Pool 请运行 `./benchmarks/run-deerflow-benchmark.sh`）。
3. **命令执行往返与吞吐（Exec RTT & Throughput）**：连续 `POST /instances/:id/exec` 延迟与每秒操作数（ops/s）。
4. **并发调度、Docker `MemUsage` 与残留容器核查**：分别计时并发创建/执行、`docker stats --no-stream` 采样与销毁阶段；记录单容器 `MemUsage`（不含 Docker daemon、宿主机页缓存与控制面内存，采集失败报告 `unavailable` 而非 `0`）、逐请求失败与清理异常计数、独立主机名数及销毁后本次 controller 残留容器数。
5. **持久化卷交接完整性与 I/O（Persistent Volume Handoff I/O）**：32 MiB 载荷由首个 `/instances` 容器写入并卸载（遵守 `/instances` 单实例独占卷围栏），再由第二个容器挂载读取并执行 SHA-256 内容完整性校验。
6. **安全基线与吊销围栏门禁（Security & Governance Gate）**：非 root `1000:1000`、`/` 挂载 `ro` 标志与写入拒绝、SDK 路径穿越拦截、Alpine 加载 `profiles/browser/image/chromium-seccomp.json` 校验 `Seccomp: 2` + `CapEff=0`，以及 Go `./gateway` 实时吊销单测套件（显式断言命中真实 `--- PASS:` 用例）。

完整基线摘要与评测边界请参阅 [性能基准报告](../docs/benchmarks.zh-CN.md)。

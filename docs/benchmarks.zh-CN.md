# 性能与治理基准报告（Benchmarks）

[English](benchmarks.md) | 简体中文

`sandbox-runtime` 内置了一键可复现的 **6 维基础设施标准 Benchmark 套件**（[`benchmarks/run-benchmark.sh`](../benchmarks/run-benchmark.sh)），涵盖冷启动延迟、预热池领取、高频 `/exec` 往返吞吐、并发密度与 0 残留卫生、跨槽位零拷贝共享卷 I/O，以及安全与实时吊销门禁。

---

## 本机实测基线数据

**测试环境**：
- 宿主机：Apple Silicon（`arm64`，10 核 CPU，macOS Darwin 27.2）
- 容器运行时：Docker Engine `29.9.2`（`runtime.driver = "docker"`，`repository.driver = "file"`）
- Coding 运行镜像：`alpine:3.23`（非 root `1000:1000`、只读根文件系统、`cap-drop=ALL`、256 MiB / 1 vCPU 限额）
- 复现命令：`./benchmarks/run-benchmark.sh --cold-iters 8 --warm-size 5 --exec-iters 25 --concurrency 5,10 --io-mib 32`

### 1. 启动与执行延迟

| 指标 | p50 | p95 | p99 | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| **冷启动 → 首次 `/exec` 返回** | **156.42 ms** | 211.24 ms | 231.77 ms | `Create + Start + 首条命令`（8 轮实测） |
| **Warm Pool 预热领取 → 首次 `/exec`** | **23.73 ms** | 26.03 ms | 26.33 ms | 预热就绪容器领取即执行（`pool=5`） |
| **连续 `/exec` 往返延迟（RTT）** | **16.79 ms** | 19.89 ms | 21.60 ms | 连续 25 次调用 · 吞吐 **58.29 ops/s** |
| **沙箱销毁（`Stop + Remove`）** | **89.56 ms** | 101.85 ms | 101.95 ms | 完整停止并删除容器 |

### 2. 并发调度、内存密度与 0 残留校验

| 并发规模 | 成功率 | 独立隔离命名空间 | 总墙钟耗时（创建 + 执行 + 采样 + 销毁） | 单沙箱平均 RSS 内存 | 销毁后残留容器 |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **C = 5** | 5 / 5（100%） | 5 | 2,873.88 ms | **2.12 MiB** | **0** |
| **C = 10** | 10 / 10（100%） | 10 | 3,469.54 ms | **1.46 MiB** | **0** |

### 3. 跨槽位零拷贝共享卷 I/O（32 MiB）

| 操作 | 吞吐 | 数据完整性 |
| :--- | :---: | :--- |
| Coding 槽位写入 + SHA-256 计算 | **155.73 MiB/s** | 容器内写入 `/mnt/user-data/workspace` |
| 对端槽位直接读取 + SHA-256 校验 | **257.66 MiB/s** | **100% SHA-256 精确一致（零拷贝）** |

### 4. 安全与治理门禁

| 校验项 | 结果 | 验证方式 |
| :--- | :---: | :--- |
| 非 root 运行（`1000:1000`） | **PASS** | 容器内实测 `id -u` / `id -g` |
| 只读根文件系统强制生效 | **PASS** | `touch /ro-bench-probe` 被内核拒绝 |
| 路径穿越拦截（`../../etc/passwd`） | **PASS** | 会话与 SDK 层执行前拦截 |
| `--cap-drop ALL` + 定制 `chromium-seccomp.json` | **PASS** | `/proc/self/status` 中 `CapEff = 0000000000000000`（无 `seccomp=unconfined`） |
| Gateway 实时吊销围栏套件 | **PASS** | `go test -run 'Revok|Revoc' -count=1 ./gateway` 全部通过 |

---

## 行业横向参考（按隔离层级客观对比）

横向对比不同沙箱平台时，必须同时区分底层隔离层级：

| 运行时 / 平台 | 底层隔离层级 | 典型冷启动（p50） | 单沙箱空载内存 | 核心长处 |
| :--- | :--- | :---: | :---: | :--- |
| **`sandbox-runtime`（Coding + Warm Pool）** | 加固 Linux 容器（`1000:1000`、只读根、定制 seccomp） | **~156 ms** 冷启 / **~24 ms** 预热 | **~1.5–2.2 MiB**（Coding 槽位） | 极速启动、按需热插拔槽位、同屏人工接管与 403 实时吊销 |
| **Agent Infra Sandbox** | 重型单容器 All-in-One | ~2–5 s（含多服务拉起） | ~600 MiB–1.5 GiB（含 VS Code/Jupyter/Chrome） | 单用户单容器开箱即用 |
| **E2B** | Firecracker microVM | ~250–700 ms（快照加速） | 独立 Guest 内核内存 | 面向不可信代码的硬件级 microVM 隔离 |
| **Daytona** | 容器 / Kata | ~740–820 ms（端到端 API） | 视容器 / Kata 而定 | 多操作系统开发工作区 |
| **Modal** | gVisor / Serverless | ~920–2,400 ms | 缩容至零 | 弹性 Serverless 算力与 GPU 沙箱 |

> **诚实边界说明**：共享内核加固容器在启动速度与内存密度上具备天然优势，但**不声明**等价于针对恶意内核攻击负载的硬件 microVM 硬隔离（`hostile_workload_isolation`）。详细威胁模型请参阅 [安全模型](security.zh-CN.md)。

---

## 与业界上层 Agent 评测基准的对应关系

业界三大执行类 Agent 评测基准可以直接映射到 `sandbox-runtime` 的各能力槽位：

- **SWE-bench（代码工程）** → `coding` 槽位（隔离仓库修改、单测执行、确定性清理）
- **WebArena（真实 Web 交互）** → `browser` 槽位 / 实时图形 Chromium CDP + 受限出口
- **OSWorld（Computer Use 桌面操控）** → `desktop` / `full` 槽位（30fps TigerVNC + XFCE4 + 真实图形应用）

随时可在你自己的机器上复现上述全部 6 维基础设施评测：

```bash
./benchmarks/run-benchmark.sh
```

# 性能基准与同机对比报告（Benchmarks）

[English](benchmarks.md) | 简体中文

本报告汇总了 `sandbox` 在单台 Linux 主机上的基础设施基准数据，以及同机自托管竞品的透明对照。文中完整列出硬件规格、就绪探针边界、内存采样口径与脚本升级差异，方便客观解读并在本地复现。

**本文导航：**
- [内置三套压测脚本](#内置三套压测脚本)
- [历史 Linux 参考摘要（脚本口径升级前快照）](#历史-linux-参考摘要脚本口径升级前快照)
- [1. 同机多形态对比（按工作负载就绪探针）](#1-同机多形态对比按工作负载就绪探针)
- [2. 历史 6 维详细摘要（`sandbox` `coding` 槽位，`ecs.c9i.xlarge`）](#2-历史-6-维详细摘要sandbox-coding-槽位ecsc9ixlarge)
- [3. 架构定位与隔离层级对比（非基准项）](#3-架构定位与隔离层级对比非基准项)
- [4. 与业界上层 Agent 评测基准的对应关系](#4-与业界上层-agent-评测基准的对应关系)

---

## 内置三套压测脚本

`sandbox` 内置三套可复现基准套件：

- **[`benchmarks/run-benchmark.sh`](../benchmarks/run-benchmark.sh)**（`bench_runner.py`）：面向 `/instances` 的 6 维基础设施套件（冷启动、预启动实例首次 `/exec`、`/exec` 往返吞吐、并发调度与 Docker `MemUsage`、跨容器共享卷完整性/I/O，以及 fail-closed 安全与吊销门禁）。
- **[`benchmarks/run-deerflow-benchmark.sh`](../benchmarks/run-deerflow-benchmark.sh)**（`deerflow_benchmark.py`）：面向真实 Composable 与服务端 Warm Pool（`coding-dev-warm`）的基准套件。
- **[`benchmarks/run-peer-benchmark.sh`](../benchmarks/run-peer-benchmark.sh)**：同宿主机、同 Docker Engine 下，按各自工作负载就绪探针对比 `sandbox`（`coding` / `browser` / `full / workbench`）与自托管同类镜像（`agent-infra/sandbox`、`m1k1o/neko`）。

---

## 历史 Linux 参考摘要（脚本口径升级前快照）

> [!IMPORTANT]
> **溯源与适用范围说明**
>
> - 以下数值为 `bench_runner.py` 口径升级前，在单台阿里云 `ecs.c9i.xlarge` Linux 主机上采集的**历史参考摘要**。
> - 该次云主机原始 JSON 未提交入库；升级后的脚本默认将包含 Git SHA、镜像摘要、完整参数与失败计数的结果写入 `benchmarks/results/run-*.json`，便于正式发布绑定不可变原始附件。
> - 请将本摘要视为**单机镜像预缓存参考**，切勿直接外推为多节点集群容量规划或生产尾延迟 SLA。

**参考主机规格：**

- **云主机规格**：阿里云 `ecs.c9i.xlarge`（中国香港，非突发计算型）
- **CPU**：`Intel(R) Xeon(R) 6982P-C` · 4 vCPU（`x86_64`）
- **内存**：`8 GiB`（可用 `7.4 GiB` RAM，Swap `0 B`）
- **存储**：`80 GiB` ESSD PL0 NVMe（`/dev/nvme0n1p3`）
- **操作系统 / 内核**：`Ubuntu 24.04.5 LTS` · Linux `6.8.0-151-generic`
- **容器运行时**：原生 Docker Engine `29.10.2`（`runtime.driver = "docker"`，`repository.driver = "file"`，镜像预缓存）
- **本地复现命令**：`./benchmarks/run-peer-benchmark.sh`

---

## 1. 同机多形态对比（按工作负载就绪探针）

### 评测方法与统计边界

- **启动方式与资源限额**：层级 A（`coding`）经 `sandbox serve` 运行（`1 vCPU`、`256 MiB` 限额）；层级 B 与层级 C 的每个容器在同一 Docker 守护进程下以 `docker run --cpus 2` 连续运行 3 轮（内存上限分别为层级 B `1 GiB`、层级 C `3 GiB`）。
- **冷启动至就绪（`p50`）计时边界**：
  - **层级 A**：从 `create_instance()` 调用前开始端到端计时，历经 `start_instance()` 直至首次 `/exec` 完成。
  - **层级 B/C**：从 `docker run` 开始，直至各镜像自身就绪探针成功（`browser`：CDP `/json/version`；`full`：noVNC + CDP；`agent-infra`：`/v1/sandbox`；`neko`：根页面 `/`）。
- **Docker `MemUsage` 口径**：通过 `docker stats --no-stream` 采集（层级 A 在 `C=10` 并发创建执行后即时采样，层级 B/C 在就绪后 `t+10s` 采样）。仅统计容器 cgroup `MemUsage`——**不等同于**进程 RSS，且**不含** Docker daemon、宿主机页缓存与控制面内存。
- **对照边界**：由于各项目计时起点、预装服务、资源限额与就绪语义不同，本表属于**同机、按各自就绪探针的透明对照**，而非任务完全等同的严格 apples-to-apples 跑分。

### 对比结果汇总

| 能力分层 | 运行时 / 项目 | 镜像解压体积 | 冷启动 → 就绪（`p50`） | Docker `MemUsage` | 销毁耗时（`p50`） | 进程数 | 实际常驻服务与安全基线 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **层级 A · 代码 / Shell** | **`sandbox`（`coding` 槽位）** | **13 MiB**（`alpine:3.23`） | **169 ms** 冷启 / **39 ms** 预启动* | **0.63 MiB** 均值（`C=10`，执行后即时采样） | **56 ms** | 1 | 极简代码执行槽位（`256 MiB`）；`1000:1000`、只读根、`--cap-drop ALL` |
| **层级 B · CDP 浏览器** | **`sandbox`（`browser` 槽位）** | **795 MiB**（`chromedp`） | **244 ms**（`233–262 ms`，`n=3`） | **49.8 MiB** `p50`（`t+10s`，`49.8–75.4 MiB`） | **157 ms** | 9 | 无头 Chromium CDP（`1 GiB`）；`1000:1000`、`--cap-drop ALL`、`chromium-seccomp.json` |
| **层级 C · 完整 GUI** | **`sandbox`（`full / workbench`）** | **2.50 GiB** | **614 ms**（`607–1,277 ms`，`n=3`） | **250.9 MiB** `p50`（`t+10s`，`249–473 MiB`） | **248 ms** | 31 | TigerVNC（`1366×768`）+ XFCE4 + noVNC + 图形 Chrome（CDP）+ PTY WS（`3 GiB`；`1000:1000`、`--cap-drop ALL`、定制 seccomp；*不含 VS Code / Jupyter*） |
| **层级 C · 完整 GUI** | **[m1k1o/neko](https://github.com/m1k1o/neko)**（`chromium:latest`） | **2.04 GiB** | **1,875 ms**（`1,770–7,414 ms`，`n=3`） | **365.3 MiB** `p50`（`t+10s`，`365–1,145 MiB`） | **239 ms** | 20 | WebRTC 媒体服务 + Xorg + Chromium + PulseAudio（`3 GiB`；*不含 PTY / 代码执行 API*） |
| **层级 C · 完整 GUI** | **[agent-infra/sandbox](https://github.com/agent-infra/sandbox)**（`latest`） | **12.23 GiB** | **2,807 ms**（`2,720–9,745 ms`，`n=3`） | **598.5 MiB** `p50`（`t+10s`，`590–1,371 MiB`） | **207 ms** | 33 | All-in-One（`3 GiB`）：Chromium + VNC + 终端 + 文件/Shell API + **VS Code** + **Jupyter** *（需 `seccomp=unconfined`）* |

*\*关于“39 ms 预启动”的说明*：`run-benchmark.sh` 该项测量的是**已启动 `/instances` 容器上的首次 `/exec` 延迟**，并非服务端 Composable Warm Pool 的库存领取与竞争开销；如需测试真实服务端 Warm Pool，请运行 `./benchmarks/run-deerflow-benchmark.sh`（`coding-dev-warm`）。

### 客观解读

- **层级 C 服务构成不同**：
  - `sandbox（full / workbench）` 打包了非 root + 定制 seccomp 下的 TigerVNC、XFCE4、noVNC、图形 Chrome（CDP）与 Linux PTY（不含 VS Code 与 Jupyter）。
  - `agent-infra/sandbox` 在每个容器中额外内置并运行 **VS Code Server** 与 **Jupyter Server**（镜像 **12.23 GiB**）；`m1k1o/neko` 则包含 Xorg + WebRTC 音视频流管线。
  - 启动耗时与 `MemUsage` 差异同时反映了打包服务范围与就绪探针语义的差异。
- **按需组合槽位的架构收益**：当 Agent 任务只需要代码/Shell 执行（层级 A）或无头浏览器自动化（层级 B）时，`sandbox` 无需加载层级 C 的 GUI 镜像与服务，必要时再通过 `/mnt/user-data` 共享卷按需热插拔其他槽位。

---

## 2. 历史 6 维详细摘要（`sandbox` `coding` 槽位，`ecs.c9i.xlarge`）

同台 `ecs.c9i.xlarge` 实测（冷启动 `n=8`、预启动 `n=5`、顺序执行 `n=25`）。由于 `n=8` 与 `n=5` 属于小样本，下表 `p95`/`p99` 仅为经验插值参考，不构成生产尾延迟承诺。

### 启动与执行延迟

| 指标 | p50 | p95（经验插值） | p99（经验插值） | 样本与说明 |
| :--- | :---: | :---: | :---: | :--- |
| **容器创建 + 启动（`Create + Start`）** | **131.60 ms** | 171.10 ms | 187.47 ms | `n=8` 轮冷启动（`alpine:3.23`，非 root，只读根） |
| **冷启动 → 首次 `/exec` 返回** | **169.09 ms** | 210.86 ms | 226.60 ms | `Create + Start + 首条命令`（`n=8`） |
| **预启动实例 → 首次 `/exec`** | **38.67 ms** | 38.87 ms | 38.88 ms | 已启动 `/instances` 容器（`n=5`；**非**服务端 Warm Pool） |
| **连续 `/exec` 往返延迟（RTT）** | **37.35 ms** | 39.19 ms | 39.62 ms | `n=25` 次连续调用 · 吞吐 **26.67 ops/s** |
| **沙箱销毁（`Stop + Remove`）** | **56.27 ms** | 57.90 ms | 58.00 ms | 完整停止并删除容器（`n=8`） |

### 并发调度、Docker `MemUsage` 与销毁后残留核查

> [!NOTE]
> 下列历史快照的总墙钟耗时混合了创建、执行、`docker stats` 与销毁耗时。升级后的 `bench_runner.py` 现已分别输出 `spawn_exec_wall_ms`、`stats_sample_ms` 与 `teardown_wall_ms`，且任意请求/清理失败或残留容器均会导致非零退出。

| 并发规模 | 成功率 | 独立主机名数 | 历史合并墙钟耗时 | 单容器平均 Docker `MemUsage` | 销毁后残留容器 |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **C = 5** | 5 / 5（100%） | 5 | 2,509.54 ms | **0.63 MiB**（总计 `3.16 MiB`；仅容器口径） | **0** |
| **C = 10** | 10 / 10（100%） | 10 | 2,084.26 ms | **0.63 MiB**（总计 `6.30 MiB`；仅容器口径） | **0** |

### 跨容器共享卷完整性与 I/O（32 MiB）

| 操作 | 吞吐 | 验证范围 |
| :--- | :---: | :--- |
| Coding 槽位写入 + SHA-256 计算 | **122.72 MiB/s** | 容器内写入 `/mnt/user-data/workspace` |
| 对端容器读取 + SHA-256 校验 | **177.45 MiB/s** | **100% 共享卷跨容器可见性与 SHA-256 内容完整性** |

### 安全与治理门禁（历史快照 vs 当前 v2 脚本定义）

上述历史 Linux 快照由口径升级前的旧版脚本采集（仅校验根目录写入失败、`CapEff=0` 与 `go test` 退出码 `0`）。升级后的 v2 `bench_runner.py` 新增断言定义如下，待在新一轮 Linux 云主机复测后产出正式版本化报告：

| 校验项 | 历史云主机快照 | 当前升级版 `bench_runner.py`（v2）门禁定义 |
| :--- | :---: | :--- |
| 非 root 运行（`1000:1000`） | **PASS** *（升级前）* | 容器内实测 `id -u` / `id -g` |
| 只读根文件系统强制生效 | **PASS** *（仅写失败探针）* | `/proc/mounts` 校验 `/` 含 `ro` 标志**且** `touch /ro-bench-probe` 被拒 *（待新 Linux 报告）* |
| SDK 路径穿越拦截（`../../etc/passwd`） | **PASS** *（升级前）* | Python SDK / 会话层在执行前拦截 |
| Seccomp 策略加载 + `--cap-drop ALL` 探针 | **PASS** *（仅 `CapEff=0`）* | Alpine 加载 `chromium-seccomp.json` 校验 `Seccomp: 2` **且** `CapEff: 0000000000000000` *（策略加载探针，不等价于完整 Chromium 覆盖；待新 Linux 报告）* |
| Gateway 实时吊销围栏套件 | **PASS** *（仅退出码 `0`）* | `go test -v -run 'Revok\|Revoc' -count=1 ./gateway` 校验退出码 `0` **且**命中真实 `--- PASS:` 用例 *（待新 Linux 报告）* |
| 门禁退出码与最终残留核查 | 仅打印 *（曾固定返回 `0`）* | 任一安全探针、请求核算、清理异常或最终残留容器非零时返回**非零退出码** |

---

## 3. 架构定位与隔离层级对比（非基准项）

对于不同底层隔离边界（如硬件 microVM 或托管 SaaS 平台），不应脱离隔离模型直接对比容器启动耗时：

| 项目 / 平台 | 形态与组合方式 | 底层隔离层级 | 核心适用场景 |
| :--- | :--- | :--- | :--- |
| **`sandbox`** | 按需可组合槽位 + 可选 `full` 镜像 | 默认加固共享内核 Linux 容器（`1000:1000`、只读根、`--cap-drop ALL`、定制 seccomp）；支持显式注册 OCI 运行时（`runsc`/Kata） | 按需付开销、契约锁定 Provider API、同屏人工接管与会话期实时吊销 |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | 单容器 All-in-One | Linux 容器 | 开箱即用的单容器全能开发/Agent 工作台（自带 VS Code 与 Jupyter） |
| **[Neko](https://github.com/m1k1o/neko)** | 浏览器 / 桌面流式容器 | Linux 容器 | 低延迟 WebRTC 音视频远程浏览器与多人协作控制 |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** / **E2B** / **Kata** | 硬件虚拟化 microVM | 独立 Guest 内核（OpenVMM / Firecracker / Kata） | 面向不可信/恶意代码的硬件级内核硬隔离 |

> [!WARNING]
> **诚实边界说明**：共享内核容器与硬件 microVM 处于不同安全隔离层级，不应脱离隔离边界直接横向对比耗时。`sandbox` **不声明**针对恶意内核攻击负载的硬件 microVM 硬隔离（`hostile_workload_isolation`）。完整 L1–L4 安全验证矩阵与威胁模型请参阅 [安全模型](security.zh-CN.md)。

---

## 4. 与业界上层 Agent 评测基准的对应关系

- **SWE-bench（代码工程）** → `coding` 槽位（隔离仓库修改、单测执行、确定性清理）
- **WebArena（真实 Web 交互）** → `browser` 槽位 / 图形 Chromium CDP + 受限出口
- **OSWorld（Computer Use 桌面操控）** → `desktop` / `full` 槽位（可配置目标帧率的 TigerVNC + XFCE4 + 真实图形应用；实际端到端帧率取决于编码、客户端与网络条件）

随时可在自己的 Linux 机器上复现全部基准：

```bash
./benchmarks/run-benchmark.sh           # 6 维 coding + fail-closed 安全/吊销门禁
./benchmarks/run-deerflow-benchmark.sh  # 真实 Composable + 服务端 Warm Pool 压测
./benchmarks/run-peer-benchmark.sh      # Tier A/B/C 同机对比
```

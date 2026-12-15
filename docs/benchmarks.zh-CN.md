# 性能基准与同机对等实测报告（Benchmarks）

[English](benchmarks.md) | 简体中文

`sandbox` 内置两套一键可复现的标准压测脚本：

- **[`benchmarks/run-benchmark.sh`](../benchmarks/run-benchmark.sh)**：6 维基础设施基准套件（冷启动、Warm Pool 预热领取、`/exec` 往返吞吐、并发密度与 0 残留、跨槽位零拷贝共享卷 I/O、安全与实时吊销门禁）。
- **[`benchmarks/run-peer-benchmark.sh`](../benchmarks/run-peer-benchmark.sh)**：同宿主机、同容器引擎、按能力分层的对等横向实测脚本，依次测试 `sandbox`（`coding` / `browser` / `full`）与开源同类项目（`agent-infra/sandbox`、`m1k1o/neko`）。

---

## 独立 Linux 云主机实测环境

以下全部数据均在**同一台独立 Linux 云主机**上实测取得，所有镜像均在计时前完成预拉取/预构建（因此冷启动耗时反映的是纯容器与服务拉起速度，不包含公网下载耗时）：

- **云主机规格**：阿里云 `ecs.c9i.xlarge`（中国香港，非突发计算型）
- **CPU**：`Intel(R) Xeon(R) 6982P-C` · 4 vCPU（`x86_64`）
- **内存**：`8 GiB`（可用 `7.4 GiB` RAM，Swap `0 B`）
- **存储**：`80 GiB` ESSD PL0 NVMe（`/dev/nvme0n1p3`）
- **操作系统 / 内核**：`Ubuntu 24.04.5 LTS` · Linux `6.8.0-151-generic`
- **容器运行时**：原生 Docker Engine `29.10.2`（`runtime.driver = "docker"`，`repository.driver = "file"`）
- **复现命令**：`./benchmarks/run-peer-benchmark.sh`

---

## 1. 同机同级对等横向实测（Apples-to-Apples）

> **评测方法说明**：层级 B 与层级 C 的每个容器均在同一 Docker 守护进程下以统一 CPU 限额（`--cpus 2`）连续运行 3 轮。**冷启动至就绪（`p50`）** 为从 `docker run` 到目标 HTTP/CDP/GUI 端点全部返回 HTTP 200 的中位耗时；**稳态内存（`t+10s`，`p50`）** 为就绪后静置 10 秒通过 `docker stats --no-stream` 采集的中位值（括号内给出 3 轮区间，首轮包含 Linux cgroups v2 冷磁盘页缓存预热）。**表中完整列出每个镜像实际启动的全部常驻服务**，确保 VS Code / Jupyter / WebRTC 音频等组件差异完全透明、客观可比。

| 能力分层 | 运行时 / 项目 | 镜像解压体积 | 冷启动 → 就绪（`p50`） | 稳态内存（`t+10s`，`p50`） | 销毁耗时（`p50`） | 进程数 | 实际常驻服务与安全基线 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **层级 A · 轻量代码 / Shell** | **`sandbox`（`coding` 槽位）** | **13 MiB**（`alpine:3.23`） | **169 ms** 冷启 / **39 ms** 预热 | **0.63 MiB** 均值（`C=10`） | **56 ms** | 1 | 极简代码执行槽位；非 root `1000:1000`、只读根、`--cap-drop ALL` |
| **层级 B · CDP 浏览器** | **`sandbox`（`browser` 槽位）** | **795 MiB**（`chromedp`） | **244 ms**（`233–262 ms`） | **49.8 MiB**（`49.8–75.4 MiB`） | **157 ms** | 9 | 无头 Chromium CDP；非 root `1000:1000`、`--cap-drop ALL`、定制 `chromium-seccomp.json` |
| **层级 C · 完整 GUI 桌面 + 浏览器** | **`sandbox`（`full / workbench`）** | **2.50 GiB** | **614 ms**（`607–1,277 ms`） | **250.9 MiB**（`249–473 MiB`） | **248 ms** | 31 | TigerVNC（`1366×768`）+ XFCE4 + noVNC + 图形 Chrome（CDP）+ Linux PTY WS；非 root `1000:1000`、`--cap-drop ALL`、定制 seccomp *（不含 VS Code / Jupyter）* |
| **层级 C · 完整 GUI 桌面 + 浏览器** | **[m1k1o/neko](https://github.com/m1k1o/neko)**（`chromium:latest`） | **2.04 GiB** | **1,875 ms**（`1,770–7,414 ms`） | **365.3 MiB**（`365–1,145 MiB`） | **239 ms** | 20 | WebRTC 媒体服务 + Xorg + Chromium + PulseAudio *（不含 PTY / 代码执行 API）* |
| **层级 C · 完整 GUI 桌面 + 浏览器** | **[agent-infra/sandbox](https://github.com/agent-infra/sandbox)**（`latest`） | **12.23 GiB** | **2,807 ms**（`2,720–9,745 ms`） | **598.5 MiB**（`590–1,371 MiB`） | **207 ms** | 33 | All-in-One：Chromium + VNC + 终端 + 文件/Shell API + **VS Code Server** + **Jupyter Server** *（需 `seccomp=unconfined`）* |

**客观解读**：

- **同为层级 C（完整 GUI + 浏览器）对比**：在非 root + 定制 seccomp 加固前提下，`sandbox（full / workbench）` 拉起 noVNC + 图形 Chrome CDP 的中位耗时为 **614 ms**、稳态内存 **251 MiB**。`agent-infra/sandbox` 为 **2.81 s** / **599 MiB**（镜像解压体积 **12.23 GiB**），主要原因在于它默认同时打包并拉起了 **VS Code Server** 与 **Jupyter Server**；`m1k1o/neko` 为 **1.88 s** / **365 MiB**，主要包含完整的 Xorg + WebRTC 音视频流管线。
- **按需组合槽位的架构收益**：当 Agent 任务只需要代码/Shell 执行（层级 A）或无头浏览器抓取（层级 B）时，`sandbox` 无需为每个会话背负完整 GUI 镜像的内存与磁盘开销——可将资源降至 **169 ms / 0.63 MiB**（`coding`）或 **244 ms / 50 MiB**（`browser`），并在需要时通过 `/mnt/user-data` 零拷贝共享卷按需热插拔其他槽位。

---

## 2. 6 维基础设施详细基线（`sandbox` `coding` 槽位）

同台香港 `ecs.c9i.xlarge` 实测（`./benchmarks/run-benchmark.sh --cold-iters 8 --warm-size 5 --exec-iters 25 --concurrency 5,10 --io-mib 32`）：

### 启动与执行延迟

| 指标 | p50 | p95 | p99 | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| **容器创建 + 启动（`Create + Start`）** | **131.60 ms** | 171.10 ms | 187.47 ms | 8 轮冷启动（`alpine:3.23`，非 root，只读根） |
| **冷启动 → 首次 `/exec` 返回** | **169.09 ms** | 210.86 ms | 226.60 ms | `Create + Start + 首条命令`（8 轮实测） |
| **Warm Pool 预热领取 → 首次 `/exec`** | **38.67 ms** | 38.87 ms | 38.88 ms | 预热就绪容器领取即执行（`pool=5`） |
| **连续 `/exec` 往返延迟（RTT）** | **37.35 ms** | 39.19 ms | 39.62 ms | 连续 25 次调用 · 吞吐 **26.67 ops/s** |
| **沙箱销毁（`Stop + Remove`）** | **56.27 ms** | 57.90 ms | 58.00 ms | 完整停止并删除容器 |

### 并发调度、内存密度与 0 残留校验

| 并发规模 | 成功率 | 独立隔离命名空间 | 总墙钟耗时（创建 + 执行 + 采样 + 销毁） | 单沙箱平均 RSS 内存 | 销毁后残留容器 |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **C = 5** | 5 / 5（100%） | 5 | 2,509.54 ms | **0.63 MiB**（总计 `3.16 MiB`） | **0** |
| **C = 10** | 10 / 10（100%） | 10 | 2,084.26 ms | **0.63 MiB**（总计 `6.30 MiB`） | **0** |

### 跨槽位零拷贝共享卷 I/O（32 MiB）

| 操作 | 吞吐 | 数据完整性 |
| :--- | :---: | :--- |
| Coding 槽位写入 + SHA-256 计算 | **122.72 MiB/s** | 容器内写入 `/mnt/user-data/workspace` |
| 对端槽位直接读取 + SHA-256 校验 | **177.45 MiB/s** | **100% 精确一致（零拷贝）** |

### 安全与治理门禁

| 校验项 | 结果 | 验证方式 |
| :--- | :---: | :--- |
| 非 root 运行（`1000:1000`） | **PASS** | 容器内实测 `id -u` / `id -g` |
| 只读根文件系统强制生效 | **PASS** | `touch /ro-bench-probe` 被内核拒绝 |
| 路径穿越拦截（`../../etc/passwd`） | **PASS** | 会话与 SDK 层执行前拦截 |
| `--cap-drop ALL` + 定制 `chromium-seccomp.json` | **PASS** | `/proc/self/status` 中 `CapEff = 0000000000000000`（无 `seccomp=unconfined`） |
| Gateway 实时吊销围栏套件 | **PASS** | `go test -run 'Revok|Revoc' -count=1 ./gateway` 全部通过 |

---

## 3. 架构定位与隔离层级对比（非基准项）

对于不同底层隔离边界（如硬件 microVM 或托管 SaaS 平台），不应脱离隔离模型直接对比容器启动耗时：

| 项目 / 平台 | 形态与组合方式 | 底层隔离层级 | 核心适用场景 |
| :--- | :--- | :--- | :--- |
| **`sandbox`** | 按需可组合槽位 + 可选 `full` 镜像 | 加固共享内核 Linux 容器（`1000:1000`、只读根、`--cap-drop ALL`、定制 seccomp） | 按需付开销、契约锁定 Provider API、同屏人工接管与 `403` 实时吊销 |
| **[Agent Infra Sandbox](https://github.com/agent-infra/sandbox)** | 单容器 All-in-One | Linux 容器 | 开箱即用的单容器全能开发/Agent 工作台（自带 VS Code 与 Jupyter） |
| **[Neko](https://github.com/m1k1o/neko)** | 浏览器 / 桌面流式容器 | Linux 容器 | 低延迟 WebRTC 音视频远程浏览器与多人协作控制 |
| **[Microsoft NVX](https://github.com/microsoft/nvx)** / **E2B** / **Kata** | 硬件虚拟化 microVM | 独立 Guest 内核（OpenVMM / Firecracker / Kata） | 面向不可信/恶意代码的硬件级内核硬隔离 |

> **诚实边界说明**：共享内核加固容器在启动速度与内存密度上天然优于 microVM，但 `sandbox` **不声明**针对恶意内核攻击负载的硬件 microVM 硬隔离（`hostile_workload_isolation`）。详细威胁模型请参阅 [安全模型](security.zh-CN.md)。

---

## 4. 与业界上层 Agent 评测基准的对应关系

- **SWE-bench（代码工程）** → `coding` 槽位（隔离仓库修改、单测执行、确定性清理）
- **WebArena（真实 Web 交互）** → `browser` 槽位 / 实时图形 Chromium CDP + 受限出口
- **OSWorld（Computer Use 桌面操控）** → `desktop` / `full` 槽位（30fps TigerVNC + XFCE4 + 真实图形应用）

随时可在你自己的 Linux 机器上复现上述两套评测：

```bash
./benchmarks/run-benchmark.sh         # 6 维 coding + 安全/吊销门禁压测
./benchmarks/run-peer-benchmark.sh    # Tier A/B/C 同机同级对等横向实测
```

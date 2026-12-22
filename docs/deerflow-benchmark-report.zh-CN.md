# DeerFlow 沙箱替代与性能/安全实测对比报告

本报告由仓库内置的一键可复现验证脚本 [`benchmarks/run-deerflow-benchmark.sh`](../benchmarks/run-deerflow-benchmark.sh) 自动实测生成，覆盖 **DeerFlow 契约兼容性**、**冷启动 TTFR**、**`exec` 延迟（P50/P95）**、**单会话与并发内存占用**、**零残留清理**以及**安全隔离边界**。

## 1. 实测环境

- **采集时间（UTC）**：`2026-12-22T10:35:38Z`
- **宿主机系统 / 架构**：`Darwin 27.2.0` · `arm64` · `10 CPUs`
- **Docker 引擎**：`Docker Desktop` · Docker `29.9.2`
- **Python 工具链**：`Python 3.15.3`（DeerFlow Harness：`零依赖同构契约桩（与 DeerFlow Sandbox/SandboxProvider 签名严格一致）`）
- **压测参数**：冷启动 `6` 轮 · 顺序 `exec` `25` 轮 · 并发级别 `[4, 8]`

---

## 2. DeerFlow 契约兼容性验证结果

| 契约校验项 | `sandbox` (`/instances` + `full`) | `sandbox` (`composable` + `coding-dev`) | `sandbox` (`composable` + WarmPool) |
| :--- | :---: | :---: | :---: |
| `acquire` / 同 Scope 幂等复用 | PASS | PASS | PASS |
| `get_scoped` 跨会话隔离 | PASS | PASS | PASS |
| `sandbox_network_mode() == 'isolated'` | PASS | PASS | PASS |
| `execute_command` Bash + 结构化 `env` | PASS | PASS | PASS |
| 非零 `exit_code` 透传（`CommandOutput`） | PASS | PASS | PASS |
| 非法环境变量键拦截（`ValueError`） | PASS | PASS | PASS |
| `write_file` / 追加 / 空文件 / `read_file` 行切片 | PASS | PASS | PASS |
| 超 `32 KiB` 分片二进制传输 + SHA-256 一致性 | PASS | PASS | PASS |
| `FileNotFoundError` / `EFBIG` / 越界 `PermissionError` | PASS | PASS | PASS |
| `list_dir` / `glob` / `grep`（含忽略 `node_modules`） | PASS | PASS | PASS |
| `replicas` 并发上限拦截（`SandboxCapacityExceededError`） | PASS | PASS | PASS |
| `release()` 后句柄即时清除 | PASS | PASS | PASS |
| 跨 `release()` 重建持久化 `/mnt/user-data` | PASS | PASS | — |
| Composable 能力发现（`/composable/capabilities`） | — | PASS | PASS |
| 按需槽位热插拔 + 跨槽位零拷贝共享 + 卸载 | — | PASS | — |
| 工作区有状态 Python 内核（变量保持 + Reset） | — | PASS | PASS |
| 工作区不可变 SHA-256 快照（创建 / 恢复 / 删除） | — | PASS | — |

- **`sandbox` (`/instances`)**：`13 / 13` 全部通过（100% 向后兼容）。
- **`sandbox` (`composable` + `coding-dev`)**：`17 / 17` 全部通过（按需挂载 `coding` 槽位 `319.85 ms`，有状态 Python 内核执行 `1 ms`，快照创建 `18.62 ms` / 恢复 `15.3 ms`）。
- **`sandbox` (`composable` + WarmPool)**：`14 / 14` 全部通过。

---

## 3. 核心性能与内存对比（本机同环境实测）

| 沙箱方案 | 镜像体积 | 冷启动 / Acquire TTFR `P50` (`P95`) | `exec` 延迟 `P50` (`P95`) | `exec` 吞吐 | 单会话稳态内存（RSS） | 销毁 `release` `P50` | 隔离级别 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **DeerFlow Local (Host Subprocess)** | 0 MiB (宿主机) | **7.48 ms** (9.95 ms) | **5.53 ms** (10.34 ms) | 154.38 ops/s | **26.91 MiB** (1 PIDs) | 0.72 ms | 无隔离（宿主机直跑） |
| **sandbox (/instances + full)** | 2346.4 MiB | **524.71 ms** (582.27 ms) | **39.32 ms** (51.41 ms) | 24.27 ops/s | **1.7 MiB** (3 PIDs) | 190.02 ms | 零信任容器（`sandbox-full:local`） |
| **sandbox (composable + coding-dev)** | 226.3 MiB | **441.7 ms** (808.05 ms) | **43.07 ms** (62.75 ms) | 21.88 ops/s | **2.06 MiB** (3 PIDs) | 159.14 ms | 零信任容器 + POSIX 共享/快照/槽位 |
| **sandbox (composable + WarmPool)** | 226.3 MiB | **122.42 ms** (142.64 ms) | **63.55 ms** (87.81 ms) | 15.75 ops/s | **0.94 MiB** (3 PIDs) | 105.74 ms | 零信任容器 + WarmPool 预热池 |
| **DeerFlow AIO Docker（Linux 云主机参考）\*** | 12523.5 MiB (12.23 GiB) | **2807.0 ms** | — | — | **598.5 MiB** (33 PIDs) | 207.0 ms | 单容器 AIO（需 `seccomp=unconfined`） |

> **\* 透明标注**：本机未预拉取 `ghcr.io/agent-infra/sandbox:latest`（解压体积 12.23 GiB），故上表 AIO Docker 行为仓库同机 Linux 云主机（`ecs.c9i.xlarge`，详见 [`docs/benchmarks.zh-CN.md`](benchmarks.zh-CN.md)）的已核验实测参考值；在已拉取 AIO 镜像的宿主机上执行 `./benchmarks/run-deerflow-benchmark.sh --aio-image ghcr.io/agent-infra/sandbox:latest` 即可原地输出全量同机实时对比。

---

## 4. 并发内存占用与零残留清理实测

| 沙箱方案 | 并发数 `C` | 成功率 | 独立命名空间 | 墙钟总耗时 | 单会话 TTFR `P50` (`P95`) | 平均单会话 RSS | 并发总 RSS | 销毁后残留容器 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **DeerFlow Local (Host Subprocess)** | `C=4` | 4/4 | 1 | 19.68 ms | 8.17 ms (8.84 ms) | 0.0 MiB | **0.0 MiB** | **0** |
| **DeerFlow Local (Host Subprocess)** | `C=8` | 8/8 | 1 | 31.41 ms | 13.6 ms (17.74 ms) | 0.0 MiB | **0.0 MiB** | **0** |
| **sandbox (/instances + full)** | `C=4` | 4/4 | 4 | 4546.54 ms | 807.59 ms (1001.05 ms) | 1.6 MiB | **6.41 MiB** | **0** |
| **sandbox (/instances + full)** | `C=8` | 8/8 | 8 | 6387.47 ms | 1418.51 ms (2686.19 ms) | 1.27 MiB | **10.15 MiB** | **0** |
| **sandbox (composable + coding-dev)** | `C=4` | 4/4 | 4 | 3917.65 ms | 498.92 ms (516.52 ms) | 1.46 MiB | **5.82 MiB** | **0** |
| **sandbox (composable + coding-dev)** | `C=8` | 8/8 | 8 | 4767.12 ms | 939.03 ms (1019.64 ms) | 0.95 MiB | **7.62 MiB** | **0** |
| **sandbox (composable + WarmPool)** | `C=4` | 4/4 | 4 | 3679.48 ms | 248.13 ms (255.21 ms) | 0.95 MiB | **3.8 MiB** | **0** |
| **sandbox (composable + WarmPool)** | `C=8` | 8/8 | 8 | 4311.74 ms | 382.01 ms (395.67 ms) | 0.81 MiB | **6.48 MiB** | **0** |

---

## 5. 安全隔离边界实测矩阵

| 安全隔离检查项 | DeerFlow Local | `sandbox` (`/instances`) | `sandbox` (`composable` + `coding-dev`) | `sandbox` (`composable` + WarmPool) | DeerFlow AIO Docker |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 非 root 固定身份（非 root `uid:gid`） | FAIL | PASS | PASS | PASS | 默认含 root/多服务 |
| 只读根文件系统（`ReadonlyRootfs`） | FAIL | PASS | PASS | PASS | 否（可写根） |
| 零 Linux Capabilities（`CapEff=0`） | FAIL | PASS | PASS | PASS | 否 |
| `NoNewPrivs=1` 禁止提权 | FAIL | PASS | PASS | PASS | 否 |
| Seccomp 过滤生效（`Seccomp=2`，非 unconfined） | FAIL | PASS | PASS | PASS | 需 `seccomp=unconfined` |
| 默认断网隔离（`NetworkMode=none`，仅 `lo`） | FAIL | PASS | PASS | PASS | 否（暴露 8080 端口） |
| 宿主机敏感文件不可读（FS 隔离） | FAIL | PASS | PASS | PASS | 容器隔离 |
| 独立 PID 命名空间（不可见宿主机进程） | FAIL | PASS | PASS | PASS | 容器隔离 |
| 下载路径越界 / `..` 路径穿越拦截 | FAIL | PASS | PASS | PASS | 依赖 AIO API |
| 控制面未授权访问返回 `401`（Bearer 鉴权） | — | — | PASS | PASS | 默认无鉴权 |

---

## 6. 关键发现与选型建议

1. **镜像瘦身 90.4% 与极低内存密度**：`composable` 模式采用 `coding-dev` 轻量底座（`226.3 MiB`，内置 `bash`/`git`/`python3`/`node`/`ripgrep`），相比原有 `sandbox-full:local`（`2346.4 MiB`）与 DeerFlow AIO Docker（`12.23 GiB`）大幅压缩磁盘与内存占用，单会话稳态内存仅 **`2.06 MiB`**（并发 `C=8` 总计仅 **`7.62 MiB`**，远低于 AIO Docker 单会话 ~599 MiB）。
2. **WarmPool 预热池大幅降低冷启动 TTFR**：通过 `coding-dev-warm` 预热池，会话领取至首条命令返回的 `P50` 从 `524.71 ms`（`/instances`） / `441.7 ms`（`composable` 持久冷启）降至 **`122.42 ms`**（约 **4.3x** 加速），同时保持全部零信任内核隔离项 **100% PASS**。
3. **按需能力槽位与不可变快照**：在不破坏原有 `/instances` 100% 向后兼容的前提下，`backend: composable` 原生为 DeerFlow 带来多槽位零拷贝 `/mnt/user-data` 共享（`ensure_capability` / `detach_capability`）、亚 10ms 有状态 Python 内核（`create_code_context` / `execute_code`）与 SHA-256 校验工作区快照回滚（`create_snapshot` / `restore_snapshot`），无需每个会话预装重型 IDE 或浏览器。
4. **零残留与安全边界闭环**：全量并发场景释放后容器残留均为 **0**；相比 DeerFlow Local（无容器隔离、可直接读取宿主机敏感文件与网络）和 AIO Docker（需 `seccomp=unconfined` 且默认无控制面鉴权），`sandbox` 强制落盘非 root `1000:1000`、只读根、`CapEff=0`、`NoNewPrivs=1`、`Seccomp=2`、`NetworkMode=none` 以及 Bearer 分域鉴权（未授权返回 `401`）。

## 7. 复现命令

```bash
./benchmarks/run-deerflow-benchmark.sh
# 若宿主机已拉取 DeerFlow AIO 镜像，可追加实测对比：
./benchmarks/run-deerflow-benchmark.sh --aio-image ghcr.io/agent-infra/sandbox:latest
```

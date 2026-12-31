# 运行时镜像与 Profile 定义

[English](README.md)

本目录存放 `sandbox` **统一可组合能力层**（`coding` 底座 + 按需插拔能力）的加固容器镜像构建上下文，以及 Phase 6 生产安全与角色 Profile 定义。

## 快速构建

```bash
# 无头 Debian/glibc 数据与文档运行时（推荐默认）：
docker build -t sandbox/coding-data:local profiles/coding-data/image

# 轻量 Alpine CLI 底座：
docker build -t sandbox/coding-dev:local profiles/coding-dev/image

# Full 单容器复合镜像（Coding + Browser + Desktop）：
docker build -t sandbox/full:local profiles/full
```

## 目录结构

| 路径 | 能力 / 角色 | 适用接口面 | 要点 |
| :--- | :--- | :--- | :--- |
| [`coding/capability.yaml`](coding/capability.yaml) | `coding` 默认预设 | 仅 Local Composable | 内置 `sandbox.capability/v1` 清单，基于轻量 `alpine:3.24`。 |
| [`coding-shell/`](coding-shell/) | `coding` 锁定生产镜像 | Provider / Product + Local | 非 root（`65532:65532`）只读根代码执行与远程 Shell 运行时。 |
| [`coding-dev/`](coding-dev/capability.yaml) | `coding-dev` CLI 底座 | 仅 Local Composable | Alpine 3.24（`1000:1000`，`~226 MiB`）：`bash`/`git`/`curl`/`jq`/`ripgrep`/`python3`/`nodejs`，支持 `/mnt/projected` tmpfs。 |
| [`coding-data/`](coding-data/capability.yaml) | `coding-data` glibc 数据/文档底座 | Local Composable + 生产 `/instances` | Debian Bookworm（`1000:1000`，`~350–450 MiB`）：Python 3.12（`uv`/`pandas`/`matplotlib`/`openpyxl`/`pillow`/`pypdf`/`python-docx`/`python-pptx`/`duckdb`/`pdfplumber`）、Node.js、`ripgrep`/`jq`/`sqlite3`，无 GUI 开销。 |
| [`browser/`](browser/capability.yaml) | `browser` 能力 | Provider / Product + Local | 加固 Chromium 运行时，附带 `capability.yaml` 与定制 `chromium-seccomp.json`。 |
| [`desktop/`](desktop/capability.yaml) | `desktop` 能力 | Provider / Product + Local | Xvfb + Openbox + FFmpeg 隔离 Linux 桌面运行时，附带 `capability.yaml`。 |
| [`vscode/`](vscode/capability.yaml) | `vscode`（`code-server`） | 仅 Local Composable | 默认禁用（`0/0` 零常驻），经 Linux UDS 与独立 Origin Web Gateway 按需挂载。 |
| [`jupyter/`](jupyter/capability.yaml) | `jupyter`（`JupyterLab`） | 仅 Local Composable | 默认禁用（`0/0` 零常驻），经 Linux UDS 与独立 Origin Web Gateway 按需挂载。 |
| [`full/`](full/capability.yaml) | 可选 `full` 复合镜像 | Local / 单机 | 单容器整合 Coding + Browser + Desktop（`provides: [coding, browser, desktop]`），见 [`full/README.zh-CN.md`](full/README.zh-CN.md)。 |
| [`podruntime/`](podruntime/README.zh-CN.md) | `podruntime` 多容器底座 | Kubernetes / Pod 运行时 | 非 root（`1000:1000`）单二进制三模式 `sandbox-pod-runtime`（`supervisor`/`worker`/`browser`），支持 `INSTALL_BROWSER=true`。 |
| [`phase6/`](phase6/) | 生产安全与本地角色 Profile | Production / 运维 | 封存的 Phase 6 `local-role/` 与 `security/` Profile，由 `cmd/verify-product-phase6-*` 校验。 |

全部 8 个内置能力通过 [`builtin.go`](builtin.go) 嵌入，与第三方插件（见 [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md)）共用同一套 `sandbox.capability/v1` 编译与安全校验管线。

## 相关文档

- [开放能力插件开发标准（`sandbox.capability/v1`）](../docs/capability-plugin-standard.zh-CN.md)
- [架构设计](../docs/architecture.zh-CN.md)
- [可组合能力层指南](../docs/composable-capabilities.zh-CN.md)
- [安全模型](../docs/security.zh-CN.md)

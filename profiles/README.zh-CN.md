# 运行时镜像与 Profile 定义

[English](README.md)

本目录存放 `sandbox` **统一可组合能力层**（`coding` 底座 + 平级按需插拔能力）所对应的加固容器镜像构建上下文，以及 Phase 6 生产安全与角色 Profile 定义。

## 目录结构

| 路径 | 能力 / 角色 | 适用接口面 | 说明 |
| :--- | :--- | :--- | :--- |
| [`coding/capability.yaml`](coding/capability.yaml) | `coding` 默认预设 | 仅 Local Composable | 默认启用的轻量 `alpine:3.24` 底座，遵循 `sandbox.capability/v1` 标准清单。 |
| [`coding-shell/`](coding-shell/) | `coding` 锁定生产镜像 | Provider / Product + Local | 极轻非 root（`65532:65532`）只读根文件系统代码执行与远程 Shell 运行时。 |
| [`coding-dev/`](coding-dev/capability.yaml) | `coding-dev` CLI 开发底座 | 仅 Local Composable | 轻量 Alpine 3.24 非 root（`1000:1000`，`~226 MiB`）常用开发工具链底座（`bash`/`git`/`curl`/`jq`/`ripgrep`/`python3`/`nodejs`），预置 `/mnt/projected` tmpfs 挂载点并附带标准 `capability.yaml`。 |
| [`coding-data/`](coding-data/capability.yaml) | `coding-data` glibc 数据/文档底座 | Local Composable + 生产 `/instances` | 轻量 Debian Bookworm（`glibc`）非 root（`1000:1000`，`~350–450 MiB`）Python 3.12 数据/文档与 Node.js 工具链（`uv`/`pandas`/`matplotlib`/`openpyxl`/`pillow`/`pypdf`/`python-docx`/`python-pptx`/`duckdb`/`pdfplumber`/`ripgrep`/`jq`/`sqlite3`），支持 `/mnt/projected` tmpfs，无 GUI/Chrome 开销。 |
| [`browser/`](browser/capability.yaml) | `browser` 能力 | Provider / Product + Local | 加固 Chromium 运行时，附带标准 `capability.yaml` 与定制 `chromium-seccomp.json`。 |
| [`desktop/`](desktop/capability.yaml) | `desktop` 能力 | Provider / Product + Local | 基于 Xvfb + Openbox + FFmpeg 的隔离 Linux 桌面运行时，附带标准 `capability.yaml`。 |
| [`vscode/`](vscode/capability.yaml) | `vscode`（`code-server`） | 仅 Local Composable | 默认禁用（`0/0` 零常驻），通过原生 Linux UDS 与独立 Origin Web Gateway 按需热插拔。 |
| [`jupyter/`](jupyter/capability.yaml) | `jupyter`（`JupyterLab`） | 仅 Local Composable | 默认禁用（`0/0` 零常驻），通过原生 Linux UDS 与独立 Origin Web Gateway 按需热插拔。 |
| [`full/`](full/capability.yaml) | 可选 `full` 复合镜像 | Local / 单机 | 单容器整合 Coding + Browser + Desktop（`provides: [coding, browser, desktop]`），详见 [`full/README.zh-CN.md`](full/README.zh-CN.md)。 |
| [`podruntime/`](podruntime/README.zh-CN.md) | `podruntime` 多容器通用底座 | Kubernetes / Pod 运行时 | 非 root（`1000:1000`）单二进制三模式 `sandbox-pod-runtime` 镜像（`supervisor`/`worker`/`browser`），支持 `INSTALL_BROWSER=true` 与自定义派生。 |
| [`phase6/`](phase6/) | 生产安全与本地角色 Profile | Production / 运维 | 封存的 Phase 6 `local-role/` 与 `security/` Profile，由 `cmd/verify-product-phase6-*` 校验。 |

全部 8 个内置能力均通过 [`builtin.go`](builtin.go) 嵌入，与第三方插件（参考 [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md)）共用同一套 `sandbox.capability/v1` 编译与安全校验管线。

## 相关文档

- [开放能力插件开发标准（`sandbox.capability/v1`）](../docs/capability-plugin-standard.zh-CN.md)
- [架构设计](../docs/architecture.zh-CN.md)
- [可组合能力层指南](../docs/composable-capabilities.zh-CN.md)
- [安全模型](../docs/security.zh-CN.md)

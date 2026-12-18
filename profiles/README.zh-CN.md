# 运行时镜像与 Profile 定义

[English](README.md)

本目录存放 `sandbox` **统一可组合能力层**（`coding` 底座 + 平级按需插拔能力）所对应的加固容器镜像构建上下文，以及 Phase 6 生产安全与角色 Profile 定义。

## 目录结构

| 路径 | 能力 / 角色 | 适用接口面 | 说明 |
| :--- | :--- | :--- | :--- |
| [`coding-shell/`](coding-shell/) | `coding` 轻量底座 | Provider / Product + Local | 极轻非 root（`65532:65532`）只读根文件系统代码执行与远程 Shell 运行时。 |
| [`coding-dev/`](coding-dev/image/README.md) | `coding-dev` CLI 开发底座 | 仅 Local Composable | 轻量 Alpine 3.23 非 root（`1000:1000`）常用开发工具链底座（`bash`/`git`/`curl`/`jq`/`ripgrep`/`python3`/`nodejs`），适合可插拔工作区起步。 |
| [`browser/`](browser/) | `browser` 能力 | Provider / Product + Local | 加固 Chromium 运行时，附带按 Apache-2.0 派生自 Playwright 的定制 `chromium-seccomp.json`。 |
| [`desktop/`](desktop/) | `desktop` 能力 | Provider / Product + Local | 基于 Xvfb + Openbox + FFmpeg 的隔离 Linux 桌面运行时。 |
| [`vscode/`](vscode/) | `vscode`（`code-server`） | 仅 Local Composable | 默认禁用（`0/0` 零常驻），通过原生 Linux UDS 与独立 Origin Web Gateway 按需热插拔。 |
| [`jupyter/`](jupyter/) | `jupyter`（`JupyterLab`） | 仅 Local Composable | 默认禁用（`0/0` 零常驻），通过原生 Linux UDS 与独立 Origin Web Gateway 按需热插拔。 |
| [`full/`](full/) | 可选 `full` 复合镜像 | Local / 单机 | 单容器整合 Coding + Browser + Desktop（刻意不含 VS Code / Jupyter），详见 [`full/README.zh-CN.md`](full/README.zh-CN.md)。 |
| [`phase6/`](phase6/) | 生产安全与本地角色 Profile | Production / 运维 | 封存的 Phase 6 `local-role/` 与 `security/` Profile，由 `cmd/verify-product-phase6-*` 校验。 |

## 相关文档

- [架构设计](../docs/architecture.zh-CN.md)
- [可组合能力层指南](../docs/composable-capabilities.zh-CN.md)
- [安全模型](../docs/security.zh-CN.md)

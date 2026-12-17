# SDK 快速上手示例（Python & TypeScript）

[English](README.md)

零第三方运行时依赖的极简上手示例，演示 Python（`sdk/python/`）与 TypeScript（`sdk/typescript/`）SDK 的实例生命周期、有界命令执行、分块文件传输、路径穿越拦截以及能力发现。

两个脚本均支持 `--mock`（自包含进程内 Mock 服务，无需 Docker 即可立刻跑通）与 `--endpoint`（直连真实 `sandbox serve`）。

> **直连真实服务前提**：使用 `--endpoint` 直连本地 `sandbox serve` 时，请确保所用镜像与工作区卷为当前运行用户准备了可写的 `/mnt/user-data/workspace`、`/mnt/user-data/uploads` 与 `/mnt/user-data/outputs` 目录（参考 [`examples/deerflow/sandbox-config.toml`](../deerflow/sandbox-config.toml) 与 [`docs/deerflow-integration.zh-CN.md`](../../docs/deerflow-integration.zh-CN.md)）。

## Python 快速上手

```bash
# 无需 Docker 的自包含 Mock 演练
python3 examples/sdk-quickstart/python_quickstart.py --mock

# 直连本地 sandbox serve
python3 examples/sdk-quickstart/python_quickstart.py --endpoint http://127.0.0.1:8080
```

## TypeScript / Node 快速上手

```bash
# 无需 Docker 的自包含 Mock 演练
node examples/sdk-quickstart/typescript_quickstart.mjs --mock

# 直连本地 sandbox serve
SANDBOX_URL=http://127.0.0.1:8080 node examples/sdk-quickstart/typescript_quickstart.mjs
```

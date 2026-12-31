# SDK 快速上手示例（Python & TypeScript）

[English](README.md)

零第三方运行时依赖的极简示例，演示 Python（`sdk/python/`）与 TypeScript（`sdk/typescript/`）SDK 的实例生命周期、有界命令执行、分块文件读写、路径穿越拦截与能力发现。

## 快速运行（零 Docker）

两个脚本均支持内置 `--mock` 进程内服务，无需 Docker 即可立刻验证：

```bash
# Python SDK
python3 examples/sdk-quickstart/python_quickstart.py --mock

# TypeScript / Node SDK
node examples/sdk-quickstart/typescript_quickstart.mjs --mock
```

## 直连本地 `sandbox serve`

```bash
# Python SDK
python3 examples/sdk-quickstart/python_quickstart.py --endpoint http://127.0.0.1:8080

# TypeScript / Node SDK
SANDBOX_URL=http://127.0.0.1:8080 node examples/sdk-quickstart/typescript_quickstart.mjs
```

> [!NOTE]
> **直连真实服务前提**：请确保镜像或工作区卷为运行用户准备了可写的 `/mnt/user-data/workspace`、`/mnt/user-data/uploads` 与 `/mnt/user-data/outputs`。参考 [`examples/deerflow/sandbox-config.toml`](../deerflow/sandbox-config.toml) 与 [`docs/deerflow-integration.zh-CN.md`](../../docs/deerflow-integration.zh-CN.md)。

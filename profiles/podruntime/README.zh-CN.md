# 通用 Pod 运行时镜像（`profiles/podruntime/`）

[English](README.md)

本目录提供 [`cmd/sandbox-pod-runtime/`](../../cmd/sandbox-pod-runtime/) 的多阶段非 root（`1000:1000`）最小容器镜像构建配方，可在单个镜像内以 `supervisor`、`worker`、`browser` 三种角色启动，零业务框架耦合。

## 构建命令

从仓库根目录执行：

```bash
# 1. 精简通用编码/执行运行时镜像（默认不安装 Chromium）
docker build -f profiles/podruntime/Dockerfile -t shell-echo/sandbox-pod-runtime:latest .

# 2. 含无头 Chromium 的完整运行时镜像
docker build -f profiles/podruntime/Dockerfile \
  --build-arg INSTALL_BROWSER=true \
  -t shell-echo/sandbox-pod-runtime:browser .
```

## 派生自定义软件镜像

业务团队或下游开发者可以基于本镜像叠加自己的工具链、脚本或系统依赖（完整模板见 [`examples/pod-runtime/Dockerfile.custom-example`](../../examples/pod-runtime/Dockerfile.custom-example)）：

```dockerfile
FROM shell-echo/sandbox-pod-runtime:latest
USER 0
RUN apt-get update && apt-get install -y --no-install-recommends python3 jq ripgrep \
    && rm -rf /var/lib/apt/lists/*
COPY ./my-scripts/ /extensions/builtin-tools/
RUN chmod -R a+rX,go-w /extensions/builtin-tools
USER 1000:1000
```

详见 [通用多容器 Pod 运行时与扩展指南](../../docs/pod-runtime.zh-CN.md)。

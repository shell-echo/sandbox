# 多容器 Pod 运行时与自定义扩展演示

[English](README.md)

**零 Docker、开箱即跑**的 Go 端到端演示，展示 `podruntime/` 基础设施与用户扩展机制，并附带自定义软件镜像 `Dockerfile` 模板。

## 快速运行

在仓库根目录执行：

```bash
go run ./examples/pod-runtime
```

## 演示步骤

1. 启动两个相互隔离的 `supervisor + worker` 节点（`node-a`、`node-b`），完成一次性 UDS 握手与 Ed25519 双向验签。
2. 通过 `RegisterExtensionHandler` 注册自定义认证路由（`/v1/ext/custom-info/ping`）。
3. 通过 `InstallExtension` 动态热安装只读用户脚本包（免重建镜像）并在 `node-a` 的 `worker` 中执行。
4. 执行受限正则搜索与两次跨节点增量同步（`SyncWorkspaceCrossNode`），验证第二次同步跳过未变更的 `512 KiB` 文件。

## 自定义软件镜像模板

如需打包团队自定义工具链或脚本，请参考 [`Dockerfile.custom-example`](Dockerfile.custom-example) 与 [通用多容器 Pod 运行时与扩展指南](../../docs/pod-runtime.zh-CN.md)。

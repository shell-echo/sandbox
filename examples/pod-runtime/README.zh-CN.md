# 多容器 Pod 运行时与自定义扩展可运行示例（`examples/pod-runtime/`）

[English](README.md)

本目录提供一个**零 Docker 依赖、开箱即跑**的端到端 Go 演示，展示如何使用 `podruntime/` 基础设施与用户扩展机制：

1. 启动两个相互隔离的 `supervisor + worker` 节点（`node-a`、`node-b`），完成一次性 UDS 握手与 Ed25519 双向验签。
2. 通过 `RegisterExtensionHandler` 注册自定义认证路由（`/v1/ext/custom-info/ping`）。
3. 通过 `InstallExtension` 动态热安装一个只读用户脚本包（免重建镜像）并在 `worker` 中执行。
4. 执行受限目录正则搜索与两次跨节点增量同步（`SyncWorkspaceCrossNode`），验证二次同步跳过未变更的 512 KiB 大文件。

## 一键运行

从仓库根目录执行：

```bash
go run ./examples/pod-runtime
```

## 自定义软件镜像模板

如需把团队自定义工具软件、脚本或依赖打包进运行镜像，直接参考 [`Dockerfile.custom-example`](Dockerfile.custom-example) 与 [通用多容器 Pod 运行时与扩展指南](../../docs/pod-runtime.zh-CN.md)。

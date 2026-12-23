# 冒烟校验与构建脚本（`scripts/`）

[English](README.md)

本目录存放用于冒烟验证、冷启动快测及 `linux/arm64` 角色镜像构建的独立 Shell 脚本。

## 脚本说明

| 脚本 | 用途 |
| :--- | :--- |
| [`check-dockerhub-image.sh`](check-dockerhub-image.sh) | 检查待发布镜像的架构、运行用户和基础工具。 [Docker Hub 发布指南](../docs/dockerhub.zh-CN.md) |
| [`docker-smoke.sh`](docker-smoke.sh) | 在 Docker 容器中构建并运行 `sandbox`（使用内存模拟运行时）执行 HTTP API 冒烟验证。 |
| [`apple-container-smoke.sh`](apple-container-smoke.sh) | 在 macOS Apple Container 中构建并运行 `sandbox`（使用内存模拟运行时）执行 HTTP API 冒烟验证。 |
| [`kubernetes-smoke.sh`](kubernetes-smoke.sh) | 渲染并校验 Kubernetes `development/` Kustomize 覆盖层。 |
| [`bench-startup.sh`](bench-startup.sh) | 轻量容器冷启动耗时测算脚本（完整 6 维基准套件见 [`benchmarks/`](../benchmarks/README.zh-CN.md)）。 |
| [`build-role-arm64-images.sh`](build-role-arm64-images.sh) | 构建加固 `linux/arm64` 各角色容器镜像。 |
| [`run-formal-arm64-gate.sh`](run-formal-arm64-gate.sh) | 对已构建的 `arm64` 角色镜像运行正式验证门禁。 |

完整测试与冒烟用法请参阅 [`docs/development.zh-CN.md`](../docs/development.zh-CN.md)。

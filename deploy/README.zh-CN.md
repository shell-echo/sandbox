# 部署清单（`deploy/`）

[English](README.md)

本目录提供适用于本地全栈开发、精简控制面起步及加固生产集群的 Docker Compose 与 Kubernetes Kustomize 清单。

## 目录结构

| 路径 | 定位与用途 |
| :--- | :--- |
| [`docker-compose.yml`](docker-compose.yml) | 本地一体化开发栈（`sandbox`、PostgreSQL 18、Valkey 9、MinIO）。 |
| [`docker-compose.prod.yml`](docker-compose.prod.yml) | 精简生产模式（Compact Profile）三容器 Product 控制面核心（`product`、`postgres`、`valkey`；Provider、Gateway 与 Egress 角色独立部署接入）。如需完整的四角色 Product v2 ↔ Provider v2 Coding 上手配置包，请运行 `sandbox init --profile prod-coding`（详见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)）。 |
| [`.env.example`](.env.example) | 配合 Compose 清单使用的环境变量示例文件。 |
| [`kubernetes/`](kubernetes/) | Kubernetes Kustomize 基础编排、`development/` 与加固 `production/` 覆盖层。详见 [`kubernetes/README.zh-CN.md`](kubernetes/README.zh-CN.md)。 |

## 相关指南

- [部署概览](../docs/deployment.zh-CN.md)
- [Docker 指南](../docs/docker.zh-CN.md)
- [Kubernetes 指南](../docs/kubernetes.zh-CN.md)
- [运维与支持范围](../docs/operations.zh-CN.md)

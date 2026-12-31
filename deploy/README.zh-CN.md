# 部署清单（`deploy/`）

[English](README.md)

本目录提供适用于本地全栈开发、精简控制面起步及加固生产集群的 Docker Compose 与 Kubernetes Kustomize 清单。

## 快速命令

```bash
# 渲染开发态 Kubernetes 覆盖层
kubectl kustomize deploy/kubernetes/development

# 渲染加固生产态 Product 覆盖层
kubectl kustomize deploy/kubernetes/production

# 生成四角色 Product v2 <-> Provider v2 Coding 上手配置包
sandbox init --profile prod-coding
```

## 目录结构

| 路径 | 定位与用途 |
| :--- | :--- |
| [`docker-compose.yml`](docker-compose.yml) | 本地一体化开发栈（`sandbox`、PostgreSQL 18、Valkey 9、MinIO）。 |
| [`docker-compose.prod.yml`](docker-compose.prod.yml) | 精简生产模式三容器 Product 控制面核心（`product`、`postgres`、`valkey`）；Provider、Gateway 与 Egress 独立部署接入。 |
| [`.env.example`](.env.example) | 配合 Compose 清单使用的环境变量模板。 |
| [`kubernetes/`](kubernetes/) | Kustomize 基础编排、`development/` 与加固 `production/` 覆盖层（见 [`kubernetes/README.zh-CN.md`](kubernetes/README.zh-CN.md)）。 |

> [!TIP]
> 如需完整的四角色 Product v2 ↔ Provider v2 Coding 上手配置包，请运行 `sandbox init --profile prod-coding`（见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)）。

## 相关指南

- [部署概览](../docs/deployment.zh-CN.md)
- [Docker 指南](../docs/docker.zh-CN.md)
- [Kubernetes 指南](../docs/kubernetes.zh-CN.md)
- [运维与支持范围](../docs/operations.zh-CN.md)

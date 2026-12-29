# 部署概览

[English](deployment.md)

`sandbox` 支持三种部署形态：

| 形态 | 适用场景 | 详细指南 |
| :--- | :--- | :--- |
| **Docker** | 本地开发、CI 烟测及单机加固容器运行 | [Docker 指南](docker.zh-CN.md) |
| **Kubernetes** | 多副本集群部署，提供 `development/` 与 `production/` 两套 Kustomize 配置 | [Kubernetes 指南](kubernetes.zh-CN.md) |
| **Apple Container** | macOS 本地单机开发（基于 Apple `container` CLI） | [Apple Container 指南](apple-container.zh-CN.md) |

---

## 容器镜像构建

根目录 `Dockerfile` 基于固定摘要的基础镜像，构建静态可复现的多架构镜像（`linux/amd64`、`linux/arm64/v8`）：

- 非 root 运行（`1000:1000`）
- 兼容只读根文件系统与 `--cap-drop ALL`
- 通过 `.github/workflows/application-image.yml` 发布多架构不可变镜像至 `ghcr.io/shell-echo/sandbox`

---

## 开发模式与生产模式区别

- **开发模式（`serve`）**：使用 `config.tpl.toml` 或 `deploy/kubernetes/development/`，仅运行本地 `/instances` 接口，无需外部 PostgreSQL、Valkey 或 PKI。
- **生产模式（`product serve` / `provider serve` / `gateway serve`）**：强制执行启动期 fail-closed 校验，需要配置固定摘要镜像、只读密钥挂载（`0400`）、内部 mTLS/PKI、PostgreSQL/Valkey/S3 与严格的网络策略（详见 [运维指南](operations.zh-CN.md) 与 [`deploy/kubernetes/README.zh-CN.md`](../deploy/kubernetes/README.zh-CN.md)）。如需按需启用 Product v2 ↔ Provider v2 四角色 Coding 执行闭环，可使用 `sandbox init --profile prod-coding` 生成加固配置包并通过 `sandbox doctor --strict` 门禁验收（见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)）。

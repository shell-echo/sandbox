# Kubernetes 部署清单

[English](README.md) | 简体中文

本目录包含两套 Kustomize 编排覆盖层（Overlay）：

## `development/`

单副本开发覆盖层，以开发模式运行 `sandbox-runtime serve`：

- 非 root 安全上下文（`1000:1000`）、只读根文件系统、`drop: [ALL]`、`RuntimeDefault` seccomp
- 包含 `ConfigMap`（`config.toml`）、`Service` 与最小化 `NetworkPolicy`

本地渲染检查：

```bash
kubectl kustomize deploy/kubernetes/development
```

## `production/`

面向 `product serve` 的加固多副本生产覆盖层：

- `replicas: 2`、无中断滚动发布（`maxUnavailable: 0`）、跨可用区 `topologySpreadConstraints` 与 `PodDisruptionBudget`（`minAvailable: 1`）
- 专用 `ServiceAccount`（`automountServiceAccountToken: false`）
- 严格按 Digest 锁定的不可变 OCI 镜像（禁止使用 `:latest`）
- 非 root（`1000:1000`）、只读根文件系统、`allowPrivilegeEscalation: false`、`drop: [ALL]`、`RuntimeDefault` seccomp
- 只读密钥挂载（`defaultMode: 0400`）于 `/run/sandbox-runtime/secrets`
- 严格 `NetworkPolicy`：仅放行网关入站（`8443`）、PostgreSQL（`5432`）、对象存储（`443`）、Vault（`8200`）与 DNS（`53`）

部署到集群前，请先准备 `sandbox-runtime-product-secrets` Secret，并配置 PostgreSQL、对象存储与 PKI 端点参数。

本地渲染检查：

```bash
kubectl kustomize deploy/kubernetes/production
```

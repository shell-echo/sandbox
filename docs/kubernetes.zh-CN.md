# Kubernetes 应用部署

[English](kubernetes.md)

本文说明如何将 `sandbox` 应用本身部署到 Kubernetes。它**不会**将 Kubernetes 实现为沙箱执行后端。

跨平台边界参见 [部署概览](deployment.zh-CN.md)。

---

## `deploy/kubernetes/` 目录结构

| Overlay / 目录 | 适用场景 | 关键配置与参考文档 |
| :--- | :--- | :--- |
| `deploy/kubernetes/development` | 单副本开发配置 | 使用内存 Fake Runtime 与本地 `/instances` 管理 API |
| `deploy/kubernetes/production` | 加固的多副本生产配置（`sandbox product serve`） | `replicas: 2`、`PodDisruptionBudget`、可用区打散、固定摘要 OCI 镜像、只读密钥挂载与严格 `NetworkPolicy` — 详见 [`deploy/kubernetes/README.zh-CN.md`](../deploy/kubernetes/README.zh-CN.md) |
| `deploy/kubernetes/storage` | 独立存储组件与参考示例 | CFS/JuiceFS/NFS RWX PVC 模板、合规 `0600` Secret 投递 initContainer 与 S3 出口 `NetworkPolicy` — 详见 [`deploy/kubernetes/storage/README.zh-CN.md`](../deploy/kubernetes/storage/README.zh-CN.md) 与 [本地工作区持久化存储](workspace-storage.zh-CN.md) |

> [!WARNING]
> 请勿将 `deploy/kubernetes/storage` 直接叠加到 `deploy/kubernetes/production`。

---

## 包含的资源（`development` Base）

开发态 Kustomize Base 包含：

- 一个选择开发模式与 `8080` 端口的 `ConfigMap`；
- 一个带启动、就绪与存活探针的单副本 `Deployment`；
- 一个 `ClusterIP` `Service`；
- 一个默认限制入口的 `NetworkPolicy`，仅允许同一 Namespace 中带有 `sandbox.shell-echo.dev/client=true` 标签的 Pod 访问 `8080`；
- 加固 Pod 安全上下文：数字非 root 身份、默认 seccomp、禁用 ServiceAccount Token、只读根文件系统、禁止权限提升、清除全部 Linux capabilities；
- 明确的 CPU/内存边界以及仅挂载到 `/tmp` 的限额 `emptyDir`。

由于开发 Fake Runtime 属于进程内且不持久化，单副本与 `Recreate` 策略是有意设计，而非生产高可用方案。

---

## 离线校验

无需集群即可渲染 Kustomize Base 并检查必需的安全约束：

```bash
./scripts/kubernetes-smoke.sh
```

该检查仅提供结构级证据，不能证明真实 Kubernetes API、Scheduler、CNI、Kubelet 或容器 Runtime 已接受并运行这些资源。

---

## 实际集群 Smoke Test

### 前置条件

- 当前 `kubectl` Context 指向可访问的集群
- 一个空闲本地端口（默认 `18082`）
- 所有目标节点均已预载 `sandbox:local` 镜像（开发 Deployment 使用 `imagePullPolicy: Never`，因默认未发布应用镜像）

### 执行测试

创建唯一 Namespace、部署资源、等待 Rollout、转发 Service 端口、验证 health/create/list 并在结束后删除 Namespace：

```bash
SANDBOX_KUBERNETES_LIVE=1 \
  ./scripts/kubernetes-smoke.sh
```

设置 `SANDBOX_KUBERNETES_KEEP_NAMESPACE=1` 可保留 Namespace 便于排查。如需指定其他已预载镜像标签：

```bash
SANDBOX_KUBERNETES_LIVE=1 \
SANDBOX_KUBERNETES_IMAGE=sandbox:test \
  ./scripts/kubernetes-smoke.sh
```

---

## 本地 `kind` 示例

在已安装 Docker 与 `kind` 的机器上运行（Smoke Test 仅管理其唯一 Namespace；集群创建、镜像加载与销毁均由操作者显式控制）：

```bash
kind create cluster --name sandbox
docker build --tag sandbox:local .
kind load docker-image sandbox:local --name sandbox
SANDBOX_KUBERNETES_LIVE=1 ./scripts/kubernetes-smoke.sh
kind delete cluster --name sandbox
```

---

## 手动部署

创建 Namespace、应用开发 Base 并等待就绪：

```bash
kubectl create namespace sandbox
kubectl apply --namespace sandbox \
  --kustomize deploy/kubernetes/development
kubectl rollout status --namespace sandbox \
  deployment/sandbox --timeout=180s
```

切换至远端 Registry 前，请在运维自管的 Overlay 中将 `sandbox:local` 替换为不可变 Digest 并调整 Pull Policy。切勿把凭据放入 `ConfigMap`，应使用独立 Secret 与受保护的 Provider 配置模型。

---

## 安全与生产边界

- **本地管理 API 无认证**：`ClusterIP` 与 `NetworkPolicy` 仅能缩小暴露面而不能替代认证，且 `NetworkPolicy` 是否生效取决于集群 CNI。切勿为该开发配置添加 Ingress 或公开 LoadBalancer。
- **不构成生产就绪声明**：生产部署仍需单独审查身份认证、mTLS/JWS 准入、持久化仓库、能力依赖、Gateway、Secret 投递、可观测性、可用性/中断设计、备份恢复及不可变发布镜像。

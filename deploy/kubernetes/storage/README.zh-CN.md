# Kubernetes 存储组件与参考示例

[English](README.md)

提供可复用的 Kubernetes 存储资源组件、合规 Secret 投递片段与 CSI 参考示例，帮助运维侧准备共享 RWX 存储或规划后续 Kubernetes 原生执行拓扑。

> [!IMPORTANT]
> **架构边界**
> - [`deploy/kubernetes/production/`](../production/) 运行 **`sandbox product serve`**（2 副本 Product 控制面），**严禁修改或向其叠加 PVC 与 Docker 宿主机挂载**。
> - 一期 **Local Workspace Storage v1**（`sandbox serve` + Docker runtime）面向单控制器 Linux 宿主机或专用 VM，确保控制进程与本地 Docker daemon 共享一致的文件系统视图。
> - 清单本身不含云 API 创建调用，但 PVC 是否触发动态创建及云上计费取决于集群 `StorageClass` 与 CSI 驱动；如需严格复用既有资源，请使用静态 `PersistentVolume` 并显式绑定（`storageClassName: ""`）。

## 目录结构

| 路径 | 说明 |
| :--- | :--- |
| `components/cfs-rwx/` | 腾讯云 CFS / CFS Turbo CSI 的 RWX `PersistentVolumeClaim` 模板。 |
| `components/juicefs-rwx/` | JuiceFS CSI 的 RWX `PersistentVolumeClaim` 模板。 |
| `components/nfs-rwx/` | 通用 NFS / 阿里云 NAS / AWS EFS CSI 的 RWX `PersistentVolumeClaim` 模板。 |
| `components/s3-scratch/` | 参考 Pod 片段：非 root `initContainer` 将只读 `Secret` 拷贝为内存 `emptyDir` 中的 `0600` 普通文件（非软链，满足 `internal/secretfile.Read`），并配置带 `sizeLimit` 与 `ephemeral-storage` 上下限的 scratch 卷。 |
| `examples/` | 分厂商参考示例：`tke-cfs/`、`tke-cfs-turbo/`、`juicefs/`、`generic-rwx/`、`s3/`。 |

## 安全与身份约束

### 1. 三类身份分离

- 明确隔离存储 Provisioner、控制进程与 Docker 工作负载（`runtime.docker.user`，默认 `65532:65532`）的 UID/GID。
- 禁止使用 `0777` 目录或特权容器递归 `chown`。

### 2. Secret 投递与 `secretfile.Read` 兼容

- Kubernetes 原生投影 Secret 包含软链且常为 `0400`，`internal/secretfile.Read` 会主动拒绝。
- 必须由非 root `initContainer` 复制为仅控制进程可见的内存 `0600` 普通文件，绝不挂载到沙箱工作负载容器。

### 3. 按连接主体划分 NetworkPolicy

- **S3 / COS / OSS API**：仅放行存储控制进程访问已批准的私网 Endpoint 或 Egress Gateway（避免放开 `0.0.0.0/0:443`）。
- **CFS / NAS / EFS / NFS**：连接源自节点 kubelet 或 CSI Node 进程，应在节点安全组与存储权限组层管控。
- **JuiceFS**：仅放行 CSI Mount Pod 访问元数据库与对象存储。
- **沙箱工作负载**：保持默认拒绝（Local Docker runtime 默认 `NetworkMode: none`）。

### 4. Scratch 卷持久性边界

- `emptyDir` 属于易失存储；Pod 驱逐、`SIGKILL` 或节点故障将丢失尚未提交的本地修改。
- 不可仅依赖 `terminationGracePeriodSeconds` 假定大对象必然回写完成。

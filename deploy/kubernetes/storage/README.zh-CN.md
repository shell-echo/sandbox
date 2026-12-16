# Kubernetes 存储组件与参考示例

[English](README.md)

> **重要架构边界**
>
> - [`deploy/kubernetes/production/`](../production/) 运行的是 **`sandbox product serve`**（2 副本 Product 控制面），**严禁直接修改或叠加 Docker 宿主机挂载**。
> - 一期 **Local Workspace Storage v1**（`sandbox serve` + Docker runtime）的推荐部署形态为单控制器 Linux 宿主机 / 专用 VM，确保控制进程与本地 Docker daemon 具有一致的文件系统视图。
> - 本目录提供**存储资源组件、合规 Secret 投递模式与 CSI 参考示例**，用于运维侧准备共享 RWX 存储或规划后续 Kubernetes 原生执行拓扑。清单本身未包含云资源创建调用，但 PVC 是否触发动态 provisioning 及云上计费取决于集群 `StorageClass` 与 CSI 配置；如需严格复用既有资源，请采用静态 `PersistentVolume` 并显式绑定（`storageClassName: ""`）。

## 目录结构

- `components/cfs-rwx/` — 腾讯云 CFS / CFS Turbo CSI 的 RWX `PersistentVolumeClaim` 模板。
- `components/juicefs-rwx/` — JuiceFS CSI 的 RWX `PersistentVolumeClaim` 模板。
- `components/nfs-rwx/` — 通用 NFS / 阿里云 NAS / AWS EFS CSI 的 RWX `PersistentVolumeClaim` 模板。
- `components/s3-scratch/` — 参考 Pod 片段，展示：
  - 非 root `initContainer` 将只读 Kubernetes `Secret` 拷贝至内存 `emptyDir` 中的普通 `0600` 文件（非符号链接，完全兼容 `internal/secretfile.Read` 且不降级安全校验）；
  - 同时配置 `emptyDir.sizeLimit` 与 `ephemeral-storage` 请求/上限的受限 scratch 卷。
- `examples/` — 分厂商参考示例（`tke-cfs/`、`tke-cfs-turbo/`、`juicefs/`、`generic-rwx/`、`s3/`）。

## 安全与身份约束说明

1. **三类身份分离**：明确区分存储 Provisioner、控制进程与 Docker 工作负载（`runtime.docker.user`，默认 `65532:65532`）的 UID/GID，禁止采用 `0777` 目录或特权容器递归 `chown`。
2. **Secret 投递与 `secretfile.Read` 兼容**：Kubernetes 原生投影 Secret 包含符号链接且常为 `0400`，`internal/secretfile.Read` 会主动拒绝。必须通过非 root initContainer 将凭据复制为仅控制进程可见的内存 `0600` 普通文件，且绝不挂载到沙箱工作负载容器。
3. **按真实连接主体划分 NetworkPolicy**：
   - **S3 / COS / OSS API**：仅允许存储控制进程访问已批准的私网 Endpoint 或受控 Egress Gateway（避免直接放开 `0.0.0.0/0:443`）。
   - **CFS / NAS / EFS / NFS**：通常由节点 kubelet 或 CSI Node 进程发起连接，需在节点安全组与存储权限组层控制。
   - **JuiceFS**：按实际部署限制 CSI Mount Pod 访问元数据库与对象存储的出口。
   - **沙箱工作负载**：保持默认拒绝（Local Docker runtime 默认 `NetworkMode: none`）。
4. **Scratch 卷持久性边界**：`emptyDir` 属于易失存储层；Pod 驱逐、`SIGKILL` 或节点故障会导致尚未提交的本地修改丢失，不可仅依赖 `terminationGracePeriodSeconds` 假定大对象必然回写完成。

# Kubernetes Storage Components & Reference Examples

[简体中文](README.zh-CN.md)

Reusable Kubernetes storage components, compliant secret-staging fragments, and CSI reference examples for operators provisioning shared RWX storage or preparing future Kubernetes-native execution topologies.

> [!IMPORTANT]
> **Architectural Boundaries**
> - [`deploy/kubernetes/production/`](../production/) runs **`sandbox product serve`** (2 replicas, Product control plane) and is **intentionally untouched**. Never overlay these PVCs or mount a host Docker socket onto that Deployment.
> - Phase 1 **Local Workspace Storage v1** (`sandbox serve` + Docker runtime) targets a single-controller Linux host or dedicated VM where the controller and local Docker daemon share the same filesystem view.
> - These manifests do not call cloud provisioning APIs directly, though a `PersistentVolumeClaim` may trigger dynamic provisioning and cloud billing depending on your `StorageClass` and CSI driver.
>   To strictly reuse pre-provisioned storage, bind a static `PersistentVolume` explicitly (`storageClassName: ""`).

## Directory Layout

| Path | What It Provides |
| :--- | :--- |
| `components/cfs-rwx/` | RWX `PersistentVolumeClaim` template for Tencent Cloud CFS / CFS Turbo CSI. |
| `components/juicefs-rwx/` | RWX `PersistentVolumeClaim` template for JuiceFS CSI. |
| `components/nfs-rwx/` | Generic RWX `PersistentVolumeClaim` template for NFS / Aliyun NAS / AWS EFS CSI. |
| `components/s3-scratch/` | Pod fragment with a non-root `initContainer` (copies a read-only `Secret` to a memory `emptyDir` as a `0600` regular non-symlink file for `internal/secretfile.Read`) plus a bounded `emptyDir` scratch volume with `ephemeral-storage` requests/limits. |
| `examples/` | Vendor-specific references: `tke-cfs/`, `tke-cfs-turbo/`, `juicefs/`, `generic-rwx/`, `s3/`. |

## Security & Identity Notes

### 1. Identity Separation

- Keep storage provisioner identity, control process identity, and Docker workload identity (`runtime.docker.user`, default `65532:65532`) strictly separated.
- Never use `0777` directories or privileged recursive `chown`.

### 2. Secret Staging vs. `secretfile.Read`

- Kubernetes projected `Secret` volumes mount `0400` symlinks, which `internal/secretfile.Read` intentionally rejects.
- Stage credentials via the non-root `initContainer` into a private memory-backed `emptyDir` (`0600` regular file) visible **only** to the storage control process—never mount credentials into sandbox workloads.

### 3. NetworkPolicy by Connecting Entity

- **S3 / COS / OSS API**: Allow HTTPS egress only from the storage control process to approved VPC endpoints or an egress gateway (avoid blanket `0.0.0.0/0:443`).
- **CFS / NAS / EFS / NFS**: Traffic originates from node kubelet / CSI Node daemons; restrict via node security groups and storage permission groups.
- **JuiceFS**: Restrict egress from JuiceFS CSI Mount Pods to the metadata engine and object store.
- **Sandbox workloads**: Keep default-deny (`NetworkMode: none` in Local Docker runtime).

### 4. Ephemeral Scratch Durability

- `emptyDir` scratch volumes are volatile: Pod eviction, `SIGKILL`, or node loss discards uncommitted local changes.
- Do not rely on `terminationGracePeriodSeconds` alone to guarantee large-object flush completion.

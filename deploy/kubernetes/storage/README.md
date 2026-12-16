# Kubernetes Storage Components & Reference Examples

[简体中文](README.zh-CN.md)

> **Important Architectural Boundary**
>
> - [`deploy/kubernetes/production/`](../production/) runs **`sandbox product serve`** (2 replicas, Product control plane). It is **intentionally untouched**.
> - Do **not** overlay these PVCs or mount a host Docker socket onto the Product production Deployment.
> - Phase 1 **Local Workspace Storage v1** (`sandbox serve` + Docker runtime) targets a single-controller Linux host or dedicated VM with consistent filesystem visibility between the controller and local Docker daemon.
> - These manifests provide **storage resource components, secret-delivery patterns, and CSI reference examples** for operators provisioning shared RWX storage or preparing for future Kubernetes-native execution topologies. These manifests do not invoke cloud provisioning APIs directly, but whether a `PersistentVolumeClaim` triggers dynamic provisioning and cloud billing depends on your cluster's `StorageClass` and CSI driver configuration. To strictly reuse pre-provisioned infrastructure, use static `PersistentVolume` objects with explicit binding (`storageClassName: ""`).

## Directory Layout

- `components/cfs-rwx/` — RWX `PersistentVolumeClaim` template for Tencent Cloud CFS / CFS Turbo CSI.
- `components/juicefs-rwx/` — RWX `PersistentVolumeClaim` template for JuiceFS CSI.
- `components/nfs-rwx/` — Generic RWX `PersistentVolumeClaim` template for NFS / Aliyun NAS / AWS EFS CSI.
- `components/s3-scratch/` — Reference Pod fragment combining:
  - a non-root `initContainer` that stages a read-only Kubernetes `Secret` into a memory-backed `emptyDir` as a regular `0600` non-symlink file (satisfying `internal/secretfile.Read` without weakening symlink or permission checks);
  - a bounded `emptyDir` scratch volume paired with `ephemeral-storage` resource requests/limits.
- `examples/` — Vendor-specific reference configurations (`tke-cfs/`, `tke-cfs-turbo/`, `juicefs/`, `generic-rwx/`, `s3/`).

## Security & Identity Notes

1. **Identity alignment**: Keep storage provisioner identity, control process identity, and Docker workload identity (`runtime.docker.user`, default `65532:65532`) explicitly separated. Never rely on `0777` directories or privileged recursive `chown`.
2. **Secret projection vs `secretfile.Read`**: Kubernetes projected `Secret` volumes mount symlinks with mode `0400`, which `internal/secretfile.Read` intentionally rejects. Always stage credentials via the non-root init container into a private memory `emptyDir` (`0600` regular file) visible only to the storage control process—never mount credentials into sandbox workloads.
3. **NetworkPolicy by connecting entity**:
   - **S3 / COS / OSS API**: Allow HTTPS egress only from the storage control process to approved VPC endpoints or an egress gateway (avoid blanket `0.0.0.0/0:443`).
   - **CFS / NAS / EFS / NFS**: Connections originate from node kubelet / CSI Node daemons; restrict via node security groups and storage permission groups.
   - **JuiceFS**: Restrict egress from JuiceFS CSI Mount Pods to the metadata engine and object store.
   - **Sandbox workloads**: Remain default-deny (`NetworkMode: none` in Local Docker runtime).
4. **Ephemeral scratch durability**: `emptyDir` scratch volumes are volatile. Uncommitted local modifications are lost on Pod eviction, `SIGKILL`, or node loss; do not rely on `terminationGracePeriodSeconds` alone to guarantee flush completion.

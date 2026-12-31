# Kubernetes Manifests

English | [简体中文](README.zh-CN.md)

Kustomize overlays for deploying `sandbox` to Kubernetes—a single-replica development overlay (`sandbox serve`) and a hardened multi-replica production overlay (`product serve`).

## Quick Render

```bash
kubectl kustomize deploy/kubernetes/development
kubectl kustomize deploy/kubernetes/production
```

## `development/`

Single-replica development overlay running `sandbox serve` in development mode:

- Non-root (`1000:1000`), read-only root filesystem, `drop: [ALL]`, `RuntimeDefault` seccomp
- Includes `ConfigMap` (`config.toml`), `Service`, and a restrictive `NetworkPolicy`

## `production/`

Hardened multi-replica production overlay for `product serve`:

- **Availability**: `replicas: 2`, rolling update (`maxUnavailable: 0`), zone `topologySpreadConstraints`, and `PodDisruptionBudget` (`minAvailable: 1`)
- **Identity & image**: Dedicated `ServiceAccount` (`automountServiceAccountToken: false`) and digest-pinned immutable OCI image (never `:latest`)
- **Security**: Non-root (`1000:1000`), read-only rootfs, `allowPrivilegeEscalation: false`, `drop: [ALL]`, `RuntimeDefault` seccomp, and read-only secret mount (`defaultMode: 0400`) at `/run/sandbox/secrets`
- **NetworkPolicy**: Allows only gateway ingress (`8443`), PostgreSQL (`5432`), object storage (`443`), Vault (`8200`), and DNS (`53`)

Before applying to a cluster, provide the `sandbox-product-secrets` Secret plus endpoint wiring for PostgreSQL, object storage, and PKI.

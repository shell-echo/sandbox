# Kubernetes Manifests

English | [简体中文](README.zh-CN.md)

This directory contains two Kustomize overlays:

## `development/`

Single-replica development overlay running `sandbox-runtime serve` in development mode with:

- Non-root security context (`1000:1000`), read-only root filesystem, `drop: [ALL]`, `RuntimeDefault` seccomp
- `ConfigMap` (`config.toml`), `Service`, and restrictive `NetworkPolicy`

Render and inspect:

```bash
kubectl kustomize deploy/kubernetes/development
```

## `production/`

Hardened multi-replica production overlay for `product serve` with:

- `replicas: 2`, rolling update (`maxUnavailable: 0`), zone `topologySpreadConstraints`, and `PodDisruptionBudget` (`minAvailable: 1`)
- Dedicated `ServiceAccount` (`automountServiceAccountToken: false`)
- Digest-pinned immutable OCI image (never `:latest`)
- Non-root (`1000:1000`), read-only root filesystem, `allowPrivilegeEscalation: false`, `drop: [ALL]`, `RuntimeDefault` seccomp
- Read-only secret mount (`defaultMode: 0400`) at `/run/sandbox-runtime/secrets`
- Restrictive `NetworkPolicy` allowing only gateway ingress (`8443`), PostgreSQL (`5432`), object storage (`443`), Vault (`8200`), and DNS (`53`)

Before deploying to a cluster, provide the `sandbox-runtime-product-secrets` Secret and environment/config wiring for your PostgreSQL, object storage, and PKI endpoints.

Render and inspect:

```bash
kubectl kustomize deploy/kubernetes/production
```

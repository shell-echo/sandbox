# Kubernetes Application Deployment

[简体中文](kubernetes.zh-CN.md)

This guide deploys the `sandbox` application itself to Kubernetes. It does **not** implement Kubernetes as a sandbox execution backend.

See [Application Deployment](deployment.md) for the cross-platform boundary.

---

## Kustomize Overlays Under `deploy/kubernetes/`

| Overlay / Directory | Purpose | Key Features & Reference |
| :--- | :--- | :--- |
| `deploy/kubernetes/development` | Single-replica local/dev deployment | In-memory fake runtime and local `/instances` API |
| `deploy/kubernetes/production` | Hardened multi-replica production deployment (`sandbox product serve`) | `replicas: 2`, `PodDisruptionBudget`, zone spread, digest-pinned OCI image, read-only secret mount, restrictive `NetworkPolicy` — see [`deploy/kubernetes/README.md`](../deploy/kubernetes/README.md) |
| `deploy/kubernetes/storage` | Standalone storage components & examples | RWX PVC templates (CFS/JuiceFS/NFS), compliant `0600` Secret staging initContainer, scoped S3 egress `NetworkPolicy` — see [`deploy/kubernetes/storage/README.md`](../deploy/kubernetes/storage/README.md) and [Local Workspace Storage](workspace-storage.md) |

> [!WARNING]
> Do **not** overlay `deploy/kubernetes/storage` directly onto `deploy/kubernetes/production`.

---

## Included Resources (`development` Base)

The development Kustomize base defines:

- A `ConfigMap` selecting development mode and port `8080`.
- A single-replica `Deployment` with startup, readiness, and liveness probes.
- A `ClusterIP` `Service`.
- A default-deny-style ingress `NetworkPolicy` allowing port `8080` only from same-namespace Pods labelled `sandbox.shell-echo.dev/client=true`.
- Hardened pod security: numeric non-root identity, default seccomp, no service-account token, read-only root filesystem, no privilege escalation, and all Linux capabilities dropped.
- Explicit CPU/memory bounds and a bounded `emptyDir` mounted only at `/tmp`.

The `Recreate` strategy and single replica are deliberate because the development fake runtime is process-local and non-durable.

---

## Offline Validation

Render the Kustomize base and check its required security invariants without needing a cluster:

```bash
./scripts/kubernetes-smoke.sh
```

This provides structural evidence only—it does not prove that a live Kubernetes API, scheduler, CNI, kubelet, or container runtime accepted and ran the resources.

---

## Live Smoke Test

### Prerequisites

- A reachable current `kubectl` context
- An unused local port (`18082` by default)
- `sandbox:local` preloaded on every target node (the checked-in development Deployment sets `imagePullPolicy: Never` because no application image is published by default)

### Run Against a Cluster

Create a uniquely named namespace, deploy, wait for rollout, port-forward the Service, verify health/create/list, and delete the namespace:

```bash
SANDBOX_KUBERNETES_LIVE=1 \
  ./scripts/kubernetes-smoke.sh
```

Set `SANDBOX_KUBERNETES_KEEP_NAMESPACE=1` to keep the namespace for debugging. To test another preloaded image tag:

```bash
SANDBOX_KUBERNETES_LIVE=1 \
SANDBOX_KUBERNETES_IMAGE=sandbox:test \
  ./scripts/kubernetes-smoke.sh
```

---

## Local `kind` Example

With Docker and `kind` installed (the smoke script owns only its unique namespace; cluster lifecycle and image loading stay explicit operator actions):

```bash
kind create cluster --name sandbox
docker build --tag sandbox:local .
kind load docker-image sandbox:local --name sandbox
SANDBOX_KUBERNETES_LIVE=1 ./scripts/kubernetes-smoke.sh
kind delete cluster --name sandbox
```

---

## Manual Deployment

Create a namespace, apply the development base, and wait for rollout:

```bash
kubectl create namespace sandbox
kubectl apply --namespace sandbox \
  --kustomize deploy/kubernetes/development
kubectl rollout status --namespace sandbox \
  deployment/sandbox --timeout=180s
```

Before pulling from a remote registry, replace `sandbox:local` with an immutable digest and update the pull policy in an operator-owned overlay. Never place credentials in the `ConfigMap`; use a dedicated Secret and the protected Provider configuration model.

---

## Security and Production Boundary

- **Unauthenticated local API**: `ClusterIP` plus `NetworkPolicy` reduces exposure but is not authentication, and `NetworkPolicy` enforcement depends on the cluster CNI. Never add an Ingress or public LoadBalancer to the development profile.
- **Not production-ready**: Production requires separately reviewed identity, mTLS/JWS admission, durable repositories, capability dependencies, Gateway, secret delivery, observability, disruption/availability design, backup/restore, and an immutable published image. The development manifests establish none of those claims.

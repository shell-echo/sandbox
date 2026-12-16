# Kubernetes Application Deployment

[简体中文](kubernetes.zh-CN.md)

This guide deploys the `sandbox` application itself to Kubernetes. It
does not implement Kubernetes as a sandbox execution backend.

The repository provides two Kustomize overlays under `deploy/kubernetes/`:

- `deploy/kubernetes/development`: single-replica development profile using the in-memory fake runtime and local `/instances` API.
- `deploy/kubernetes/production`: hardened multi-replica production overlay (`replicas: 2`, `PodDisruptionBudget`, zone spread, digest-pinned OCI image, read-only secret mount, and restrictive `NetworkPolicy`) running `sandbox product serve`. See [`deploy/kubernetes/README.md`](../deploy/kubernetes/README.md).
- `deploy/kubernetes/storage`: standalone storage resource components and reference examples (RWX PVC templates for CFS/JuiceFS/NFS, compliant `0600` Secret staging initContainer, and scoped S3 egress NetworkPolicy). See [`deploy/kubernetes/storage/README.md`](../deploy/kubernetes/storage/README.md) and [Local Workspace Storage](workspace-storage.md). Do not overlay these directly onto `deploy/kubernetes/production`.

See [Application Deployment](deployment.md) for the cross-platform boundary.

## Included resources

The Kustomize base contains:

- a `ConfigMap` selecting development mode and port `8080`;
- a single-replica `Deployment` with startup, readiness, and liveness probes;
- a `ClusterIP` `Service`;
- a default-deny-style ingress `NetworkPolicy` that permits port `8080` only
  from same-namespace Pods labelled
  `sandbox.shell-echo.dev/client=true`;
- numeric non-root identity, default seccomp, no service-account token,
  read-only root filesystem, no privilege escalation, and no Linux
  capabilities;
- explicit CPU/memory bounds; and
- a bounded `emptyDir` mounted only at `/tmp`.

The `Recreate` strategy and one replica are deliberate because the development
fake runtime is process-local and non-durable.

## Offline validation

No cluster is needed to render the Kustomize base and check its required
security invariants:

```bash
./scripts/kubernetes-smoke.sh
```

This is structural evidence only. It does not prove that a Kubernetes API,
scheduler, CNI, kubelet, or container runtime accepted and ran the resources.

## Live smoke test

The live mode requires:

- a reachable current `kubectl` context;
- an unused local port, `18082` by default; and
- `sandbox:local` already available to every target node. The checked-in
  development Deployment uses `imagePullPolicy: Never` because no application
  image is published yet.

Run:

```bash
SANDBOX_KUBERNETES_LIVE=1 \
  ./scripts/kubernetes-smoke.sh
```

The script creates a uniquely named namespace, deploys the resources, waits for
rollout, port-forwards the Service, verifies health/create/list, and deletes the
namespace. Set `SANDBOX_KUBERNETES_KEEP_NAMESPACE=1` to retain it.

For another preloaded image tag:

```bash
SANDBOX_KUBERNETES_LIVE=1 \
SANDBOX_KUBERNETES_IMAGE=sandbox:test \
  ./scripts/kubernetes-smoke.sh
```

## Local kind example

With Docker and kind available:

```bash
kind create cluster --name sandbox
docker build --tag sandbox:local .
kind load docker-image sandbox:local --name sandbox
SANDBOX_KUBERNETES_LIVE=1 ./scripts/kubernetes-smoke.sh
kind delete cluster --name sandbox
```

The smoke script owns only its unique namespace. Cluster creation, image
loading, and cluster deletion stay explicit operator actions.

## Manual deployment

Create a namespace and apply the development base:

```bash
kubectl create namespace sandbox
kubectl apply --namespace sandbox \
  --kustomize deploy/kubernetes/development
kubectl rollout status --namespace sandbox \
  deployment/sandbox --timeout=180s
```

Before using a remote registry, replace `sandbox:local` with an
immutable digest and change the pull policy in an operator-owned overlay. Do
not put credentials in the `ConfigMap`; use a separate Secret and the protected
Provider configuration model.

## Security and production boundary

The local management API is unauthenticated. A `ClusterIP` plus NetworkPolicy
reduces exposure but is not authentication, and NetworkPolicy enforcement
depends on the cluster CNI. Do not add an Ingress or public LoadBalancer for
this development profile.

Production use still requires separately reviewed identity, mTLS/JWS admission,
durable repositories, capability dependencies, Gateway, secret delivery,
observability, disruption/availability design, backup/restore, and an immutable
published image. These development manifests establish none of those claims.

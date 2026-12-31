# Deployment Manifests (`deploy/`)

[简体中文](README.zh-CN.md)

Docker Compose stacks and Kubernetes Kustomize overlays for running `sandbox` across local development, compact control-plane setups, and hardened production clusters.

## Quick Commands

```bash
# Render the development Kubernetes overlay
kubectl kustomize deploy/kubernetes/development

# Render the hardened production Product overlay
kubectl kustomize deploy/kubernetes/production

# Scaffold a 4-role Product v2 <-> Provider v2 Coding bundle
sandbox init --profile prod-coding
```

## Layout

| Path | Positioning |
| :--- | :--- |
| [`docker-compose.yml`](docker-compose.yml) | Local all-in-one dev stack (`sandbox`, PostgreSQL 18, Valkey 9, MinIO). |
| [`docker-compose.prod.yml`](docker-compose.prod.yml) | Compact 3-container Product control plane (`product`, `postgres`, `valkey`); deploy Provider, Gateway, and Egress separately. |
| [`.env.example`](.env.example) | Environment variable template for the Compose stacks. |
| [`kubernetes/`](kubernetes/) | Kustomize base + `development/` and hardened `production/` overlays ([`kubernetes/README.md`](kubernetes/README.md)). |

> [!TIP]
> Need a complete 4-role Product v2 ↔ Provider v2 Coding onboarding bundle? Run `sandbox init --profile prod-coding` (see [`examples/production-coding/README.md`](../examples/production-coding/README.md)).

## Related Guides

- [Deployment Overview](../docs/deployment.md)
- [Docker Guide](../docs/docker.md)
- [Kubernetes Guide](../docs/kubernetes.md)
- [Operations & Supported Scope](../docs/operations.md)

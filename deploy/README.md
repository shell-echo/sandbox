# Deployment Manifests (`deploy/`)

[简体中文](README.zh-CN.md)

Docker Compose stacks and Kubernetes Kustomize overlays for running `sandbox` across local development, compact single-cluster, and hardened production topologies.

## Layout

| Path | Positioning |
| :--- | :--- |
| [`docker-compose.yml`](docker-compose.yml) | Local all-in-one development stack (`sandbox`, PostgreSQL 18, Valkey 8, MinIO). |
| [`docker-compose.prod.yml`](docker-compose.prod.yml) | Compact production starter for the 3-container Product control plane (`product`, `postgres`, `valkey`; Provider, Gateway, and Egress roles deploy separately). For a 4-role Product v2 ↔ Provider v2 Coding onboarding bundle, run `sandbox init --profile prod-coding` (see [`examples/production-coding/README.md`](../examples/production-coding/README.md)). |
| [`.env.example`](.env.example) | Environment variable template paired with the Compose files. |
| [`kubernetes/`](kubernetes/) | Kubernetes Kustomize base + `development/` and hardened `production/` overlays. See [`kubernetes/README.md`](kubernetes/README.md). |

## Related Guides

- [Deployment Overview](../docs/deployment.md)
- [Docker Guide](../docs/docker.md)
- [Kubernetes Guide](../docs/kubernetes.md)
- [Operations & Supported Scope](../docs/operations.md)

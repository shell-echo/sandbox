# Deployment Overview

[中文文档](deployment.zh-CN.md)

`sandbox` supports three deployment profiles, from single-host local development to hardened multi-replica Kubernetes clusters. Choose the profile that matches your host platform and operational boundary.

| Profile | Target Use Case | Guide |
| :--- | :--- | :--- |
| **Docker** | Local development, CI smoke validation, and single-host hardened container runs | [Docker Guide](docker.md) |
| **Kubernetes** | Multi-replica cluster deployments with `development/` and `production/` Kustomize overlays | [Kubernetes Guide](kubernetes.md) |
| **Apple Container** | Single-host macOS local development using Apple's `container` CLI | [Apple Container Guide](apple-container.md) |

---

## Container Image Packaging

The root `Dockerfile` builds a static, reproducible multi-platform binary (`linux/amd64` and `linux/arm64/v8`) on digest-pinned builder and runtime base images:

- Runs as non-root `1000:1000`
- Compatible with read-only root filesystems and `--cap-drop ALL`
- Multi-platform release images publish to GitHub Container Registry (`ghcr.io/shell-echo/sandbox`) via `.github/workflows/application-image.yml`

---

## Development vs. Production Configuration

- **Development (`sandbox serve`)**:
  - Uses `config.tpl.toml` or `deploy/kubernetes/development/` for local `/instances` management.
  - Requires no external PostgreSQL, Valkey, or PKI dependencies.
- **Production (`product serve` / `provider serve` / `gateway serve`)**:
  - Enforces fail-closed startup validation across all roles.
  - Operators must provide digest-pinned images, read-only secret mounts (`0400`), TLS/mTLS identities, PostgreSQL/Valkey/S3 endpoints, and restrictive network policies (see [Operations](operations.md) and [`deploy/kubernetes/README.md`](../deploy/kubernetes/README.md)).
- **Opt-In 4-Role Production Coding Vertical (Product v2 ↔ Provider v2)**:
  - Scaffold hardened role configs with `sandbox init --profile prod-coding`.
  - Gate rollout with `sandbox doctor --strict` (see [`examples/production-coding/README.md`](../examples/production-coding/README.md)).

# Deployment Overview

[中文文档](deployment.zh-CN.md)

`sandbox` supports three deployment profiles:

| Profile | Target Use Case | Guide |
| :--- | :--- | :--- |
| **Docker** | Local development, CI smoke validation, and single-host hardened container runs | [Docker Guide](docker.md) |
| **Kubernetes** | Multi-replica cluster deployments with `development/` and `production/` Kustomize overlays | [Kubernetes Guide](kubernetes.md) |
| **Apple Container** | Single-host macOS local development using Apple's `container` CLI | [Apple Container Guide](apple-container.md) |

---

## Container Image Packaging

The root `Dockerfile` builds a static, reproducible multi-platform binary (`linux/amd64` and `linux/arm64/v8`) using digest-pinned builder and runtime base images:

- Runs as non-root `1000:1000`
- Compatible with read-only root filesystems and `--cap-drop ALL`
- Multi-platform release images are published to GitHub Container Registry (`ghcr.io/shell-echo/sandbox`) via `.github/workflows/application-image.yml`

---

## Development vs. Production Configuration

- **Development (`serve`)**: Uses `config.tpl.toml` or `deploy/kubernetes/development/` for local `/instances` management without external PostgreSQL, Valkey, or PKI dependencies.
- **Production (`product serve` / `provider serve` / `gateway serve`)**: Enforces fail-closed startup validation. Operators must supply digest-pinned images, read-only secret mounts (`0400`), TLS/mTLS identities, PostgreSQL/Valkey/S3 endpoints, and strict network policies (see [Operations](operations.md) and [`deploy/kubernetes/README.md`](../deploy/kubernetes/README.md)). For the opt-in 4-role Product v2 ↔ Provider v2 Coding execution vertical, scaffold hardened role configs with `sandbox init --profile prod-coding` and gate rollout with `sandbox doctor --strict` (see [`examples/production-coding/README.md`](../examples/production-coding/README.md)).

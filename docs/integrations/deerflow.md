# DeerFlow 2.0 Smooth Migration Guide

This guide explains how to migrate a [DeerFlow](https://github.com/bytedance/deer-flow) project from `agent-infra/sandbox` (`AioSandboxProvider`) to `sandbox-runtime` with **zero changes to your Agent prompts or tool code**.

---

## 1. Install the Python SDK

```bash
pip install -e ./sdk/python
```

The package has zero third-party runtime dependencies (Python 3.10+ standard library only) and provides `sandbox_runtime.deerflow:SandboxRuntimeProvider`.

---

## 2. Start `sandbox-runtime`

For local development or single-host deployment:

```bash
docker compose -f deploy/docker-compose.yml up -d
```

For compact production deployment (2–4 GiB control plane with Warm Pool enabled):

```bash
./sandbox-runtime init --profile compact-prod --out ./prod-runtime
docker compose -f deploy/docker-compose.prod.yml --env-file ./prod-runtime/.env up -d
```

---

## 3. Switch DeerFlow `config.yaml` (3 Lines)

Replace `deerflow.community.aio_sandbox:AioSandboxProvider` with `sandbox_runtime.deerflow:SandboxRuntimeProvider`:

```yaml
sandbox:
  use: sandbox_runtime.deerflow:SandboxRuntimeProvider
  endpoint: http://127.0.0.1:8080
  api_token: ${SANDBOX_RUNTIME_TOKEN}
  profile: coding-shell
```

---

## Compatibility & Upgrades Over `AioSandboxProvider`

| Aspect | Behavior in `SandboxRuntimeProvider` |
| :--- | :--- |
| **Virtual Paths** | Preserves `/mnt/user-data/workspace`, `/mnt/user-data/uploads`, and `/mnt/user-data/outputs` with strict path-traversal rejection (`..` escape blocked). |
| **Thread Mapping** | Maps DeerFlow `thread_id` deterministically (`acquire`/`get`/`release`) across agent turns. |
| **Multi-Worker / Multi-Pod** | Warm pooling and lifecycle coordination live on the `sandbox-runtime` server rather than host-local `fcntl.flock` files. |
| **Zero Cross-Session Reuse** | `release()` destroys the container instead of recycling a dirty container back into the warm pool. |
| **Security Posture** | Inherits non-root `1000:1000`, read-only rootfs, `--cap-drop ALL`, custom Chromium seccomp (no `seccomp=unconfined`), and mid-session revocation. |

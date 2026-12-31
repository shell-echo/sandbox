# Docker Application Deployment

[简体中文](docker.zh-CN.md)

This guide builds and runs the `sandbox` application itself inside Docker using the in-memory fake runtime and local `/instances` management API. It does **not** configure Docker as the sandbox execution backend.

See [Application Deployment](deployment.md) for the cross-platform boundary and support matrix.

---

## Verified Scope

The repository smoke test verifies that:

1. The root `Dockerfile` builds a Linux application image.
2. The image declares numeric user and group `1000:1000`.
3. The container runs with a read-only root filesystem, all Linux capabilities dropped, and privilege escalation disabled.
4. Port `8080` is published only on host loopback.
5. `/health` responds successfully.
6. One local fake instance can be created and listed.

> [!NOTE]
> This smoke test does **not** verify the protected Provider API, Docker-backed sandbox execution, multi-controller operation, hostile multi-tenant isolation, or production readiness.

---

## Prerequisites

- Docker CLI and a reachable Linux Docker Engine
- `curl`
- An unused loopback TCP port (`18081` by default)

---

## Run the Smoke Test

Run the automated smoke test (uses a unique image tag and container name, removing both on success or failure):

```bash
./scripts/docker-smoke.sh
```

Retain the built image for inspection:

```bash
SANDBOX_DOCKER_SMOKE_KEEP_IMAGE=1 \
  ./scripts/docker-smoke.sh
```

Use a custom host loopback port:

```bash
SANDBOX_DOCKER_SMOKE_PORT=28081 \
  ./scripts/docker-smoke.sh
```

---

## Manual Development Run

Build the image and run the hardened development container bound to host loopback:

```bash
docker build --tag sandbox:local .

docker run --rm \
  --name sandbox \
  --publish 127.0.0.1:8080:8080 \
  --env SANDBOX_APPLICATION_MODE=development \
  --env SANDBOX_SERVER_API_HOST=0.0.0.0 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 128 \
  sandbox:local
```

Verify health in another shell:

```bash
curl --fail http://127.0.0.1:8080/health
```

> [!WARNING]
> The local `/instances` API has no end-user authentication. Never publish this port on an untrusted network. A protected Provider deployment requires its own configuration, credentials, durable state, caller identity, and Gateway composition.

---

## Docker-Backed Sandboxes Are Separate

The container above has no Docker socket mounted. Mounting a host Docker socket grants the application substantial control over the host daemon and is intentionally excluded from this application-deployment smoke test. Docker-backed Provider capabilities require their separately reviewed configuration and integration tests.

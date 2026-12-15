# Security Model

[简体中文](security.zh-CN.md)

## Container & Runtime Isolation Baseline

Every hardened runtime container follows least-privilege defaults:

- **Non-root execution**: Runs as UID/GID `1000:1000` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`).
- **Read-only root filesystem**: Rootfs is mounted read-only; writable scratch space is limited to explicit bounded `tmpfs` / `emptyDir` mounts.
- **Dropped capabilities**: `--cap-drop ALL` with `seccompProfile: RuntimeDefault` (or workload-specific seccomp profiles for Chromium/roles).
- **Resource & process bounds**: Explicit CPU, memory, and PID limits (`--pids-limit`).
- **Network separation**: Restricted sandbox networks deny ambient egress by default; browser egress routes through a dedicated egress gateway with policy enforcement.

---

## Identity, Internal mTLS & Revocation

- **API Admission**: Provider and Product endpoints enforce strict authentication before body authority, bounded request sizes, and `DisallowUnknownFields()`.
- **Internal mTLS / PKI**: Service-to-service traffic uses short-lived workload certificates issued by the internal PKI / certificate controller and served via local Unix-socket workload TLS agents.
- **CRL & Witness Guards**: Sensitive roles (including browser action ingress and gateway revocation) verify peer revocation state and fail closed when witness or CRL freshness degrades.
- **Least-Privilege PostgreSQL Witness**: The action-history witness runtime role (`sandbox_runtime_witness`) is restricted to `SELECT` and column-scoped `UPDATE` only — `INSERT`, `CREATE`, `TEMPORARY`, and privilege escalation (`SET ROLE`) are explicitly denied and verified at startup.

---

## Secrets, KMS & Break-Glass

- **Scoped Secret Registries**: Secrets are mounted read-only (`0400`) or resolved via scoped secret/KMS references (`internal/secretref`).
- **No Secret Leakage**: Error responses, structured logs, metrics, and API projections redact credentials, tokens, host paths, and internal backend identifiers.
- **Break-Glass Controls**: Emergency access is mediated by `break-glass-controller` and `break-glass-operator` with explicit auditability and bounded lifetimes.

---

## Supply Chain & Startup Artifact Verification

- **Reproducible Multi-Platform Builds**: The root `Dockerfile` builds static Go binaries (`CGO_ENABLED=0 -trimpath -buildvcs=false`) on digest-pinned base images for `linux/amd64` and `linux/arm64/v8`.
- **SBOM, Provenance & Signing**: Release publication generates CycloneDX SBOMs, SLSA provenance, license compliance reports, and signed supply-chain bundles verified independently before promotion.
- **Startup Preflight**: Production roles support fail-closed startup artifact verification (`internal/artifactverify`) prior to serving traffic.

---

## Explicit Non-Claims

`sandbox-runtime` explicitly **does NOT claim**:

- **`hostile_workload_isolation`**: Linux namespace, cgroup, capability-drop, and seccomp isolation on a shared kernel does not replace hardware-virtualized VM/microVM isolation against hostile kernel-exploit workloads.
- **Automatic Cloud IAM / HSM Bootstrap**: First-operation PKI/KMS bootstrap remains an operator responsibility in each deployment environment.

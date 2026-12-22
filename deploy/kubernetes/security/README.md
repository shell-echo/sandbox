# Enterprise Kubernetes Security Hardening (`deploy/kubernetes/security/`)

This directory pairs with `deploy/kubernetes/enterprise/` to enforce runtime defense-in-depth aligned with ADR 0057 and ADR 0058:

1. **[`kyverno-kata-lockdown.yaml`](kyverno-kata-lockdown.yaml)** — Admission-time enforcement:
   - Denies `io.katacontainers.config.*` Pod annotations (closing hypervisor path/kernel override escape vectors).
   - Enforces `automountServiceAccountToken: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: [ALL]`.
   - Enforces explicit `resources.limits.cpu` / `resources.limits.memory` (preventing Kata's inverted `1 vCPU / 2 GiB` default VM) and forbids `subPath` mounts on Kata microVM Pods.
2. **[`tetragon-tracing-policy.yaml`](tetragon-tracing-policy.yaml)** — Unforgeable kernel-level runtime evidence & enforcement via Cilium Tetragon:
   - Audits access to sensitive host/credential paths (`/etc/shadow`, Kubernetes ServiceAccount tokens, `.ssh`, `.aws`).
   - Enforces `SIGKILL` on `ptrace` attempts and direct TCP connections to cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`).
3. **Posture & Configuration Drift Verifier (`cmd/verify-posture`)**:
   ```bash
   go run ./cmd/verify-posture --root .
   ```

# Security Policy

For the full zero-trust architecture, isolation tier boundaries, and reproducible L1–L4 security verification matrix, see [docs/security.md](docs/security.md) ([简体中文](docs/security.zh-CN.md)).

## Supported Scope & Trust Boundaries

Security reports apply to the active `main` branch across:

- **Sandbox Core & Composable Runtime** (`driver/`, `podruntime/`, `guestagent/`, `storage/`, `capabilities/`, `internal/composable/`, `server/api/`): container confinement, non-root/read-only rootfs defaults, directory-FD (`O_NOFOLLOW`) file isolation, capability slot grants, and snapshot integrity.
- **Transparent Egress Gateway & Secret Relay** (`internal/egresscore/`, `internal/egressgateway/`, `internal/egressproxy/`, `internal/egressrelay/`): DNS/HTTP/TLS SNI policy enforcement, private/IMDS IP blocking, and out-of-container credential injection.
- **Enterprise Control Plane & Streaming Gateway** (`provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `internal/workloadpki/`, `internal/secretref/`, `internal/breakglass/`): mTLS/Ed25519 admission, replay protection, CDP fencing, and mid-session revocation.
- **Optional Web UIs & SDKs** (`server/fleet/`, `productweb/`, `sdk/python/`, `sdk/typescript/`, `sdk/viewer/`): strict CSP, zero `innerHTML`, path-traversal guards, and isolated-origin session handoff.

### Explicit Non-Goals & Scope Boundaries

- **Shared-Kernel Containers vs. Hardware MicroVMs**: Default hardened shared-kernel Linux containers do not provide hardware-virtualized isolation against hostile kernel-exploit payloads. Pair `sandbox` with verified gVisor (`runsc`) or Kata/Firecracker (`kata-clh`, `kata-fc`) runtimes on hardened nodes for untrusted hostile workloads.
- **Local Composable vs. Production Roles**: Local `/composable/*`, UDS Web Gateway, `fake` driver, and Solo Fleet are development conveniences and fail closed under `application.mode = "production"`.
- **TLS SNI Passthrough**: The transparent egress gateway inspects TLS `ClientHello` SNI without TLS MITM decryption; strict L7 inspection against shared-IP CDN domain fronting requires an explicit terminating L7 proxy.

## Reporting a Vulnerability

**Please do not disclose unpatched security vulnerabilities in public issues, pull requests, or discussions.**

If you discover a potential vulnerability:

1. Submit a **private report** through GitHub Private Vulnerability Reporting (Security Advisories) for `shell-echo/sandbox` or contact the maintainers via a private channel.
2. Include enough detail to reproduce safely:
   - Affected package, CLI role, profile, or SDK (and branch/version).
   - Impacted trust boundary (for example container escape, path traversal, egress/IMDS bypass, cross-tenant disclosure, replay/auth bypass, mid-session revocation failure, or XSS/CSRF in Web UIs).
   - Minimal reproduction steps using sanitized test data (never include live credentials, private keys, or sensitive user data).
   - Suggested remediation or hardening ideas, if known.

Maintainers aim to acknowledge reports promptly, validate reproducibility against `main`, coordinate a fail-closed fix with regression tests, and publish remediation details once verified.

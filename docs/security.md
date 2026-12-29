# Security Model & Verification Matrix

[简体中文](security.zh-CN.md)

## What "Zero Trust" Means Here

In `sandbox`, zero trust means **never trust by default, verify every boundary, and assume any container could be compromised**—neither running inside a container, sitting on a private network, nor having authenticated earlier grants implicit trust:

- **Untrusted code inside containers**: Non-root execution, read-only rootfs, dropped Linux capabilities, Seccomp syscall filtering, and directory-FD (`O_NOFOLLOW`) file confinement against symlink escapes.
- **Untrusted network location**: Ambient egress and cloud metadata endpoints are blocked by default; upstream API keys stay outside the container in dedicated egress relays.
- **No implicit trust in static tokens or IPs**: Internal control RPCs enforce mutual Ed25519 signing / mTLS pinned to Pod identity; live session tickets are single-use and active sessions terminate fail-closed when revocation propagates or authority freshness degrades.
- **Single-use warm containers**: Pre-warmed containers stay network-isolated and tenant-free until claimed, and are always destroyed after one use—never recycled.
- **Fail-closed on anomalies**: Unsafe production config, missing verification, or broken audit logs deny execution rather than silently degrading.

---

## Container & Runtime Isolation Tiers

Every hardened runtime container follows least-privilege defaults:

- **Non-root execution**: Hardened runtime containers run as non-root (`1000:1000` in default Docker, Composable, Browser, and Desktop profiles; `65532:65532` in `profiles/coding-shell/image/Dockerfile`; `runAsNonRoot: true`, `allowPrivilegeEscalation: false`).
- **Read-only root filesystem**: Rootfs is mounted read-only; writable scratch space is limited to explicit bounded `tmpfs` / `emptyDir` mounts.
- **Dropped capabilities**: `--cap-drop ALL` with `seccompProfile: RuntimeDefault` (or workload-specific seccomp profiles for Chromium/roles).
- **Resource & process bounds**: Explicit CPU, memory, and PID limits (`--pids-limit`).
- **Explicit OCI runtime & Kubernetes `RuntimeClass` tiers**:
  - **Docker Engine (`driver/docker/`)**: Defaults to hardened shared-kernel containers, and supports explicit registered OCI runtimes (`runsc`, `kata`, `kata-runtime`, `kata-clh`, `kata-qemu`, `kata-fc`, `sysbox-runc`) verified against Docker Engine at startup.
  - **Kubernetes `RuntimePod` (`driver/kubernetes/`)**: Implements multi-container Pod specs plus live `RuntimeClass` discovery and handler allowlist validation (`standard` / `hardened` (`gvisor`) / `microvm` (`kata-clh`)) so misconfigured classes cannot silently downgrade. Currently wired in Enterprise Fleet (`sandbox fleet serve` / `sandbox fleet peer`); meanwhile `sandbox serve` wires Docker/`fake`, `sandbox provider serve` wires Docker lifecycle drivers in production mode, and `sandbox product serve` composes Provider, Gateway, PostgreSQL, and S3.

---

## Transparent Egress, Image Pinning & Transport Boundaries

- **Unified Transparent Egress Gateway & Relay (`internal/egressgateway/`, `internal/egressproxy/`, `internal/egressrelay/`, ADR 0056)**:
  - **Unified Runtime Across Surfaces**: Local Composable (`[composable.egress_gateway]`), Production Provider Browser/Desktop (multi-policy per controller), and opt-in non-v3 Production Coding (`[provider_process.coding.restricted_network]`; Phase 6 v3 Coding remains strictly airgapped `NetworkMode = "none"`) share the same `internal/egresscore` policy compiler and `internal/egressgateway` runtime (supporting decoupled `listen_address`/`advertised_address` and unprivileged ports `5353/8080/8443` on Kubernetes).
  - **DNS (`:53` or custom `dns_port`, `dns.go`)**: Enforces compiled domain policy (exact hosts, PSL-guarded `*.example.com` wildcards, and `denied_hosts` in both `allowlist` and `public_web`) plus per-lease DNS QPS (`dnsLimiter`) over UDP/TCP.
  - **HTTP (`:80` or custom `http_port`, `server.go`)**: Validates the plaintext `Host` header against compiled policy, rejects HTTP `Upgrade` and duplicate `Location` headers, scrubs RFC 7230 `Connection`-nominated hop-by-hop headers, enforces plaintext `3xx` redirect checks, bounds accepted HTTP connections (`64` default), and enforces connect QPS (`connLimit`) plus per-tunnel and cumulative per-slot byte (`SlotByteBudget`), duration, and concurrency quotas.
  - **TLS (`:443` or custom `https_port`, `server.go`)**: Inspects the TLS `ClientHello` SNI against policy before dialing upstream, resolves DNS once, normalizes IPv4 representations and rejects RFC1918/loopback/link-local/IMDS (`169.254.169.254`)/IPv6 ULA/site-local (`fec0::/10`)/IPv4-compatible & IPv4-mapped IPv6 (`::/96`, `::ffff:0:0:0/96`)/NAT64 (`64:ff9b::/96`)/multicast/non-public addresses before dialing the validated public IP literal (or chaining through a corporate `upstream_proxy` via `internal/egressproxy` with `O_NOFOLLOW` secret/CA file loading, zero direct fallback, and no SOCKS5 `0x00` auth downgrade), bounds pre-handshake pending TLS connections (`32` default) with immediate socket teardown on shutdown, and forwards raw TLS bytes end-to-end without TLS MITM decryption.
  - **Secret-Injecting Egress Relay (`internal/egressrelay/`)**: Supports explicit target ports (`1..65535`), operator-pinned private services (`PinnedPrivateIP` / `AllowInternalHostname` + custom CA), corporate `UpstreamProxy`, and mutually exclusive secret sources (`secret_file`, `oauth2_m2m`, `sigv4`) while keeping all upstream credentials outside sandbox containers.
  - **Explicit L7 Boundary**: Because `:443` is SNI-level passthrough (no TLS MITM), the gateway cannot inspect encrypted HTTP `Host` / HTTP/2 `:authority` headers, paths, or encrypted redirects inside TLS tunnels. Workloads requiring strict L7 host enforcement against shared-IP CDN domain fronting must use an explicit terminating L7 proxy.
- **Image Digest Pinning Boundary**:
  - Production `sandbox serve` Docker runtime (`cmd/serve.go`) requires a `@sha256:` pinned `runtime.docker.image`, and production Provider/Product/Browser roles enforce digest verification.
  - Local Composable (`config/composable.go`) defaults to `require_pinned_images = false` for local development convenience with explicit opt-in (`composable.require_pinned_images = true` and `sandbox capability validate --require-pinned-images`). Enabling digest pinning does **not** permit running Local Composable in `application.mode = "production"`, which remains unconditionally fail-closed (`cmd/composable.go`).
- **Process Listener Bounds**:
  - Public Browser Gateway (`gateway/edge/server.go`) enforces TLS 1.3 HTTP/1.1 with explicit `MaxConnections`.
  - Public Product API listener (`productapi/process/server.go`) enforces an in-process connection cap (`256` default) shared across `/api/`, Web BFF, and `/livez` / `/readyz`; `PrivateGuestServer` (`productapi/process/private_guest.go`) runs on a physically separate bounded mTLS listener.

---

## Identity, Internal mTLS, Secrets & Break-Glass

- **API Admission**: Provider and Product endpoints enforce strict authentication before body authority, bounded request sizes, and `DisallowUnknownFields()`.
- **Internal mTLS / PKI**: Service-to-service traffic uses short-lived workload certificates issued by the internal PKI / certificate controller and served via local Unix-socket workload TLS agents.
- **CRL, Mid-Session Revocation & Witness Guards**: Browser action ingress, CDP fencing, and gateway revocation enforce active session termination when revocation propagates or when witness/CRL freshness degrades (fail-closed). The PostgreSQL action-history witness runtime role (`sandbox_witness`) is restricted to `SELECT` and column-scoped `UPDATE` only (`INSERT`, `CREATE`, `TEMPORARY`, and `SET ROLE` denied and verified at startup).
- **Scoped Secret Registries & Break-Glass**: Local secret files loaded via `internal/secretfile` require exact `0600` permissions (rejecting group/world-readable modes), while Kubernetes/container secret mounts use read-only (`0400`/`0440`) volume permissions or scoped KMS references (`internal/secretref`), redacted from errors/logs/metrics/DTOs; emergency access is mediated by `break-glass-controller` / `break-glass-operator` (and ADR 0054 dual approval in Enterprise Fleet).

---

## Supply Chain & CI Posture Verification (By Workflow)

- **Reproducible Multi-Platform Builds**: The root `Dockerfile` builds static Go binaries (`CGO_ENABLED=0 -trimpath -buildvcs=false`) on digest-pinned base images for `linux/amd64` and `linux/arm64/v8`.
- **Application Image Supply-Chain Pipeline (`.github/workflows/application-image.yml`, manual trigger)**: Generates CycloneDX SBOMs, SLSA provenance, license compliance reports, signed supply-chain evidence bundles, and tamper-negative verification checks; production roles support fail-closed startup preflight (`internal/artifactverify`).
- **Profile Image Publication (`.github/workflows/dockerhub.yml`, tag push / manual validation)**: Builds and verifies multi-arch profile images (`full`, `coding-dev`, `egress-gateway`, `vscode`, `jupyter`); manual dispatch validates builds locally while matching tag pushes publish to Docker Hub with digest verification and smoke checks, configured with `provenance: false` (does **not** claim the same SLSA provenance bundle as `application-image.yml`).
- **Automated CI vs Manual E2E Workflows**:
  - **Automatic on PR / `main` push**: `.github/workflows/ci.yml` (locked Provider/Product contracts & conformance, `go test -race -shuffle=on`, `go vet`, `go run ./cmd/verify-posture -root .`, SDK/example tests, PostgreSQL, Docker, and real-binary `product-execution-integration` E2E tests) and `.github/workflows/composable-e2e.yml` (`scripts/linux-composable-smoke.sh` on Linux).
  - **Manual-dispatch E2E workflows**: `browser-e2e.yml`, `reference-e2e.yml`, `platform-candidate-e2e.yml`, `shared-capacity-e2e.yml`, `durable-revocation-e2e.yml`, `downstream-fencing-e2e.yml`, `downstream-fencing-v2-e2e.yml`, `postgres-controlled-restore-e2e.yml`, and `application-image.yml`. Having a workflow definition does not imply every PR executed that suite.

---

## Reproducible Security & Fault Verification Matrix (L1–L4)

Evidence levels are strictly separated so unit tests are never conflated with real host/cluster proof:

- **L1 (Unit / Component)**: Pure Go in-process tests with `-race` and deterministic static posture checks (`verify-posture` checks YAML/manifest structure, not live cluster enforcement).
- **L2 (Single-Host Docker / Postgres Integration)**: Real Docker Engine / PostgreSQL containers (`-tags=integration` or Linux smoke script).
- **L3 (Multi-Process `e2e/` Module)**: Separate Go module ([`e2e/go.mod`](../e2e/go.mod), see [`e2e/README.md`](../e2e/README.md); **not** run by root `go test ./...`) driving real external processes (Valkey, PostgreSQL, Provider, Gateway, Browser).
- **L4 (Target Production Cluster / Host)**: Live multi-node Kubernetes CNI, node-level gVisor/Kata runtime, and host firewall / packet-path verification (must be validated in the operator's target environment).

| Threat Area | Control & Assertion | Level | Commands | Remaining Limitation |
| :--- | :--- | :---: | :---: | :--- |
| **E-01 · DNS Rebinding & Private IP / IMDS Egress** | Single DNS resolution + `ValidateResolvedIPs` normalizes IPv4 via `To4()` and blocks private/loopback/link-local/IMDS/multicast/non-public ranges before dialing IP literal (`ValidateResolvedAddr` also rejects IPv4-mapped IPv6 directly) | **L1** | [E-01](#verify-e01) | Does not replace host-level `iptables`/`nftables` packet-path checks on Docker bridge (L4) |
| **E-04 / E-06 · TLS Slowloris, Pending Cap, Shutdown Drain & Real Gateway Process** | Bounded pre-handshake pending TLS (`32`), immediate shutdown close of pending sockets, bounded HTTP listener (`64`), DNS/connect QPS, tunnel byte caps, and real unprivileged `sandbox-egress-gateway` binary/container enforcement (`:53`/`:80`/`:443`, `healthcheck`, `SIGTERM` drain & stderr JSON audit flush) | **L1 / L2** | [E-04 / E-06](#verify-e04-e06) | Pending/HTTP defaults are bounded engineering baselines, not cluster-scale load-tested limits; L2 container test validates policy denials, pending saturation/recovery, and `SIGTERM` drain without an external internet/L4 bridge bypass check |
| **E-05 · Egress Credential Rotation & Revocation Drain** | Credential/witness drift or lease revocation latches and drains active tunnels fail-closed | **L1** | [E-05](#verify-e05) | L1 in-process guard/controller tests only; cross-process egress credential-rotation & live tunnel-drain L3 verification is not yet automated (`durable-revocation-e2e` covers Browser Gateway revocation, not egress credential rotation) |
| **T-01 / T-03 / T-04 · Cross-Tenant Isolation, Five-Tuple Fencing & Snapshot Integrity** | Identical workspace IDs across tenants map to distinct physical paths; cross-tenant/stale mutations & tampered snapshots fail closed | **L1** | [T-01 / T-03 / T-04](#verify-t01-t04) | Local Composable is dev-only (fail-closed in prod); real Docker volume/mount enforcement needs L2/L4 |
| **T-02 / S-05 · Provider & Product Auth Order, Replay Guard & Public Listener Cap** | mTLS/JWS & Product Ed25519 auth before body parsing; mutation JTI replay blocked; Product public listener enforces bounded concurrency (plaintext & TLS 1.3) | **L1** | [T-02 / S-05](#verify-t02-s05) | `/livez` and `/readyz` share the public Product listener cap; production ingress should still enforce edge rate limits |
| **P-01 · Opt-In Product -> Provider Coding Execution & Bounded Reconciliation** | Opt-in v2 `provider_execution` enforces TLS 1.3 mTLS + Ed25519 admission, single-binding retirement, prepared-dispatch idempotency, closed `(status, code, retryable)` error classification, schema-validated termination, and verified zero-container teardown | **L1 / L2** | [P-01](#verify-p01) | Covers the opt-in v2 `coding_shell` execution vertical (native `amd64` in CI `product-execution-integration`, native `arm64` locally); Browser/Desktop execution and multi-node K8s cluster scheduling remain separate scopes |
| **G-01..G-09 / T-05 · Browser CDP Fencing, Mid-Session Revocation & Edge TLS** | Old upstream closes before higher activation dials; every CDP action re-checks authority; active streams drop on revocation or authority loss | **L1 / L3** | [G-01..G-09 / T-05](#verify-g01-g09) | Full L3 suites run via manual workflows and require external Docker/Valkey/PostgreSQL + clean locked checkout (`e2e/internal/lock`) |
| **L-01..L-10 · Fail-Closed Production Gates, Shutdown Ordering & Verifiable Erasure** | Production mode rejects fake runtime, Local Composable, and uncomposed Product capabilities; crash-idempotent verifiable erasure receipts | **L1 / L2 / L3** | [L-01..L-10](#verify-l01-l10) | Docker daemon crash/restart recovery and 100+ concurrent cluster fault injection remain L4 |
| **K-05..K-09 · Kubernetes `RuntimeClass` Handler Allowlist, Pod Security & Static Posture** | Verifies `gvisor`/`kata-clh` handler allowlist, `preconditions.uid` atomic replacement, PVC ownership, plus Kyverno/Tetragon/NetworkPolicy YAML posture | **L1** | [K-05..K-09](#verify-k05-k09) | Static YAML & fake-client validation only; live CNI `NetworkPolicy`, Kyverno admission, and node microVM runtime execution require an L4 cluster |
| **E-02 / K-01..K-04 · Live Docker Bridge Egress Bypass & Real Cluster Network Isolation** | Verify workload container cannot bypass Egress Gateway to host ports, Docker API, cloud IMDS, or peer tenant pods/networks | **L4** | Operator environment checks | **Not verified by unit tests**; must be verified on target Linux host / cluster before multi-tenant hostile production use |

### Copy-Safe Verification Commands

All commands below use plain unescaped regex syntax in fenced blocks so they copy identically from both rendered pages and raw Markdown files:

<a id="verify-e01"></a>
#### E-01 · DNS Rebinding & Private IP / IMDS Egress

```bash
go test -race -v -count=1 ./internal/egresscore -run '^TestDialContextSingleResolutionAndBlockedIPRanges$'
go test -race -v -count=1 ./internal/egressrelay -run '^TestRelayEndToEndHeadersSecretsRedirectsAndDNSBlocking$'
```

<a id="verify-e04-e06"></a>
#### E-04 / E-06 · TLS Slowloris, Pending Cap, Shutdown Drain & Gateway Process

```bash
# L1: In-process gateway concurrency, pending TLS saturation, drain budget & telemetry classification
go test -race -v -count=1 ./internal/egressgateway -run '^TestGateway'
go test -race -v -count=1 ./internal/telemetry -run '^TestEgressMetricsRecorderLowCardinalityAndExposition$'
go test -race -v -count=1 ./cmd/sandbox-egress-gateway

# L2: Real compiled sandbox-egress-gateway in unprivileged scratch container (:53/:80/:443, healthcheck, Slowloris 32-conn cap, SIGTERM drain & JSON audit flush)
SANDBOX_DOCKER_INTEGRATION=1 go test -tags=integration -v -count=1 ./cmd/sandbox-egress-gateway
```

<a id="verify-e05"></a>
#### E-05 · Egress Credential Rotation & Revocation Drain

```bash
go test -race -v -count=1 ./internal/egress -run '^Test(CredentialGuard|PostgresOwnGuard|WitnessRoleGuard)'
go test -race -v -count=1 ./internal/egresscore -run '^Test(QPSLimiterAndTunnelRegistryRevocation|DynamicPolicyControllerPhaseTighteningDrainsViolatingTunnels)$'
```

<a id="verify-t01-t04"></a>
#### T-01 / T-03 / T-04 · Cross-Tenant Isolation & Snapshot Integrity

```bash
go test -race -v -count=1 ./internal/composable -run '^Test(MultiTenantSameWorkspaceIDIsolationAndNoGenerationOracle|TenantOwnershipAndFiveTupleFencingPreventCrossTenantOrStaleMutation|PlatformNegativeSecurityAcceptanceMatrix|WorkspaceSnapshotsRollbackCloneTenantIsolationAndTamperDetection)$'
```

<a id="verify-t02-s05"></a>
#### T-02 / S-05 · Provider & Product Auth, Replay Guard & Public Listener Cap

```bash
go test -race -v -count=1 ./provider/admission -run '^TestProtectedOperationGate'
go test -race -v -count=1 ./productapi/tokenidentity -run '^TestProductionIdentity'
go test -race -v -count=1 ./productapi/v1 -run '^TestHandler(AuthenticatesBeforeBodyAuthority|RejectsDuplicateSecurityHeaders|AcceptsStrictBrowserSessionAuthorityRequest)$'
go test -race -v -count=1 ./productapi/process -run '^Test(PublicListenerCapacityRecoveryAndCancel|PublicListenerGracefulShutdownWhileOccupied|PrivateGuestServerCapacityClosesExcessAndReopensAfterClose)$'
```

<a id="verify-p01"></a>
#### P-01 · Opt-In Product -> Provider Coding Execution & Bounded Reconciliation

> **Material Revocation & Reload Policy (v2)**: At startup, the Product execution assembly pins each Provider execution binding's digest, revision, and version. When any required Provider execution material binding fails, expires, is revoked, or rotates to a different digest/revision at runtime, the Product dependency monitor flips `/readyz` to `503` and gates both Provider admission signing and background execution workers fail-closed. Transient agent unavailability recovers automatically when the identical pinned binding returns healthy; rotated static v2 keys remain blocked until process restart reloads the updated bindings.

```bash
# L1: Real providerapi + admission.Gate interop, coding create spec pin, strict DTO schema decoding, closed error classification, bounded reconciler matrix, schema-validated desired-state & /readyz material fault gate
go test -race -v -count=1 ./product -run '^Test(PrimaryReconcilerCompleteObservationMatrix|ApplicationCreateIdempotencyBeforePolicyAndDesiredState)$'
go test -race -v -count=1 ./product/adapter/provider -run '^TestPrimaryClient'
go test -race -v -count=1 ./productapi/v1 -run '^TestDesiredStateRoute'
go test -race -v -count=1 ./cmd -run '^TestProviderExecution'

# L2: Real PostgreSQL CTE isolation, strict lease/row-count writebacks & prepared-attempt state machine + real-binary Provider/Product/Docker E2E (amd64 in CI, arm64 locally)
SANDBOX_PRODUCT_POSTGRES_URL="<postgres-dsn>" go test -tags=integration -race -v -count=1 ./product/adapter/postgres -run '^TestIntegrationPrimary'
SANDBOX_PRODUCT_EXECUTION_INTEGRATION=1 go test -tags=integration -race -v -count=1 ./cmd -run '^TestProductProductionCodingExecutionEndToEnd$'
```

<a id="verify-g01-g09"></a>
#### G-01..G-09 / T-05 · Browser CDP Fencing, Revocation & Edge TLS

```bash
# L1
go test -race -v -count=1 ./gateway -run '^TestGateway(Revocation|DownstreamFence|AuthenticatedCapacity|PreRevokedGrantStopsBeforeResolution)'
go test -race -v -count=1 ./gateway/cdpfence -run '^Test(OpenRejectsDuplicateActiveClaimWithoutSecondDial|SendAuthorizesEveryCompleteBufferedAction|HigherActivationDoesNotDialUntilOldUpstreamCloses|AuthorizeCDPFrameFailClosed|BrowserV2Network)'
go test -race -v -count=1 ./gateway/edge -run '^TestNewTLSServer'

# L3 (full run requires locked checkout + external Valkey/PostgreSQL/Docker; add -check for lock/input preflight only)
(cd e2e && go run ./cmd/durable-revocation-e2e)
# Related L3 suites: downstream-fencing-v2-e2e, shared-capacity-e2e, browser-e2e
```

<a id="verify-l01-l10"></a>
#### L-01..L-10 · Fail-Closed Production Gates, Shutdown & Erasure

```bash
# L1
go test -race -v -count=1 ./cmd -run '^Test(NewComposableRuntimeFailClosedGuards|ValidateServeConfigurationProductionBoundaries|ValidateProductProductionCapabilitiesFailsClosedWhenUncomposed|ProductionBrowserShutdownRevokesBeforeExactAllocationCleanup)$'
go test -race -v -count=1 ./internal/erasure -run '^Test(VerifiableErasureLifecycleRetryAndOrphanGuard|ErasureCrashIdempotentPendingReceiptImmutableKMSAndTruncatedLedger)$'

# L2 (Docker integration)
SANDBOX_DOCKER_INTEGRATION=1 go test -tags=integration -v -count=1 ./cmd ./cmd/sandbox-egress-gateway ./driver/docker ./provider/lifecycle/driver/docker

# L3 (full run requires locked checkout + PostgreSQL; add -check for lock/input preflight only)
(cd e2e && go run ./cmd/postgres-controlled-restore-e2e)
```

<a id="verify-k05-k09"></a>
#### K-05..K-09 · Kubernetes `RuntimeClass`, Pod Security & Static Posture

```bash
go test -race -v -count=1 ./driver/kubernetes -run '^Test(BatchCK8sHandlerAllowlistAnchorMonotonicityAndQuantityGrammar|KubernetesPodSchedulingSecurityContextAndLiveRouting|KubernetesUIDPreconditionedDeleteRestartPolicyAndTerminalReplacement|KubernetesAnchorEnforcementPruningAndProductionTLS)$'
go run ./cmd/verify-posture -root .
```

> **Tip against false-green `go test -run`**: Always confirm the test output lists concrete `--- PASS:` test cases (never `[no tests to run]`) and does not rely on skipped integration tests.

---

## Explicit Non-Claims

`sandbox` explicitly **does NOT claim**:

- **`hostile_workload_isolation`**: Linux namespace, cgroup, capability-drop, and seccomp isolation on a shared kernel does not replace hardware-virtualized VM/microVM isolation against hostile kernel-exploit workloads.
- **L7 HTTPS Host Inspection on Transparent `:443` Egress**: Transparent TLS egress enforces SNI + validated public IP pinning without TLS MITM decryption.
- **Zero-Latency Global Revocation Across Network Partitions**: Revocation and authority freshness checks fail closed when propagation or witness checks degrade, rather than promising instantaneous 0ms termination across arbitrary partitions.
- **Automatic Cloud IAM / HSM Bootstrap**: First-operation PKI/KMS bootstrap remains an operator responsibility in each deployment environment.

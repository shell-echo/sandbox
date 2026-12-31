# Security Model & Verification Matrix

[简体中文](security.zh-CN.md)

`sandbox` isolates untrusted agent workloads by combining least-privilege containers, transparent outbound egress controls, mutual workload authentication, and fail-closed startup gates. Every security claim in this document is paired with an explicit evidence level (L1–L4) and reproducible test commands so operators can distinguish in-process unit checks from live host or cluster validation.

**On this page:**
- [What "Zero Trust" Means Here](#what-zero-trust-means-here)
- [Container & Runtime Isolation Tiers](#container--runtime-isolation-tiers)
- [Transparent Egress, Image Pinning & Transport Boundaries](#transparent-egress-image-pinning--transport-boundaries)
- [Identity, Internal mTLS, Secrets & Break-Glass](#identity-internal-mtls-secrets--break-glass)
- [Supply Chain & CI Posture Verification (By Workflow)](#supply-chain--ci-posture-verification-by-workflow)
- [Reproducible Security & Fault Verification Matrix (L1–L4)](#reproducible-security--fault-verification-matrix-l1l4)
- [Explicit Non-Claims](#explicit-non-claims)

---

## What "Zero Trust" Means Here

Zero trust in `sandbox` means **never trust by default, verify every boundary, and assume any container can be compromised**. Neither running inside a container, sitting on a private network, nor having authenticated earlier grants implicit trust:

- **Untrusted code inside containers**: Enforces non-root execution, read-only rootfs, dropped Linux capabilities, Seccomp syscall filtering, and directory-FD (`O_NOFOLLOW`) file confinement against symlink escapes.
- **Untrusted network location**: Blocks ambient egress and cloud metadata endpoints by default; upstream API keys stay outside the container in dedicated egress relays.
- **No implicit trust in static tokens or IPs**: Internal control RPCs enforce mutual Ed25519 signing / mTLS pinned to Pod identity. Live session tickets are single-use, and active sessions terminate fail-closed when revocation propagates or authority freshness degrades.
- **Single-use warm containers**: Pre-warmed containers stay network-isolated and tenant-free until claimed, and are destroyed after one use—never recycled.
- **Fail-closed on anomalies**: Unsafe production config, missing verification, or broken audit logs deny execution rather than silently degrading.

---

## Container & Runtime Isolation Tiers

### Default Hardening Baseline

Every hardened runtime container follows least-privilege defaults:

- **Non-root execution**: Runs as `1000:1000` in default Docker, Composable, Browser, and Desktop profiles, and as `65532:65532` in `profiles/coding-shell/image/Dockerfile` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`).
- **Read-only root filesystem**: Rootfs is mounted read-only; writable scratch space is restricted to bounded `tmpfs` / `emptyDir` mounts or dedicated workspace volumes.
- **Dropped capabilities & Seccomp**: Enforces `--cap-drop ALL` with `seccompProfile: RuntimeDefault`, or workload-specific seccomp profiles for Chromium/roles (such as custom `chromium-seccomp.json` without `seccomp=unconfined`).
- **Resource & process bounds**: Enforces explicit CPU, memory, and PID limits (`--pids-limit`).

### Explicit OCI Runtime & Kubernetes `RuntimeClass` Tiers

- **Docker Engine (`driver/docker/`)**:
  - Defaults to hardened shared-kernel containers.
  - Supports explicit registered OCI runtimes (`runsc`, `kata`, `kata-runtime`, `kata-clh`, `kata-qemu`, `kata-fc`, `sysbox-runc`), verified against Docker Engine at startup.
- **Kubernetes `RuntimePod` (`driver/kubernetes/`)**:
  - Implements multi-container Pod specs with live `RuntimeClass` discovery and handler allowlist validation: `standard`, `hardened` (`gvisor`), and `microvm` (`kata-clh`).
  - Prevents misconfigured classes from silently downgrading.

### Runtime Wiring by Subcommand

| Command | Wired Runtime / Composition |
| :--- | :--- |
| `sandbox serve` | Docker or `fake` runtime |
| `sandbox provider serve` | Docker lifecycle drivers in production mode |
| `sandbox product serve` | Composes Provider, Gateway, PostgreSQL, and S3 |
| `sandbox fleet serve` / `sandbox fleet peer` | Wires Kubernetes `RuntimePod` (`driver/kubernetes/`) in Enterprise Fleet |

---

## Transparent Egress, Image Pinning & Transport Boundaries

### Unified Transparent Egress Gateway & Relay (ADR 0056)

Core packages: `internal/egresscore`, `internal/egressgateway/`, `internal/egressproxy/`, and `internal/egressrelay/`.

- **Shared runtime across surfaces**:
  - Used by Local Composable (`[composable.egress_gateway]`), Production Provider Browser/Desktop (multi-policy per controller), and opt-in non-v3 Production Coding (`[provider_process.coding.restricted_network]`).
  - Phase 6 v3 Coding remains strictly airgapped (`NetworkMode = "none"`).
  - Supports decoupled `listen_address` / `advertised_address` and unprivileged ports (`5353/8080/8443`) on Kubernetes.

- **DNS (`:53` or custom `dns_port`, `dns.go`)**:
  - Enforces compiled domain policy over UDP and TCP: exact hosts, PSL-guarded `*.example.com` wildcards, and `denied_hosts` in both `allowlist` and `public_web` modes.
  - Applies per-lease DNS QPS rate limiting (`dnsLimiter`).

- **HTTP (`:80` or custom `http_port`, `server.go`)**:
  - Validates the plaintext `Host` header and plaintext `3xx` redirect targets against compiled policy.
  - Rejects HTTP `Upgrade` and duplicate `Location` headers, and scrubs RFC 7230 `Connection`-nominated hop-by-hop headers.
  - Enforces accepted HTTP connection bounds (`64` default), connect QPS (`connLimit`), per-tunnel and cumulative per-slot byte budgets (`SlotByteBudget`), duration limits, and concurrency quotas.

- **TLS (`:443` or custom `https_port`, `server.go`)**:
  - Inspects `ClientHello` SNI against compiled policy before dialing upstream, then resolves DNS once.
  - Normalizes IPv4 representations and blocks non-public targets before dialing the validated public IP literal:
    - RFC1918 private networks, loopback, link-local, and cloud IMDS (`169.254.169.254`)
    - IPv6 ULA, site-local (`fec0::/10`), IPv4-compatible (`::/96`), IPv4-mapped (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`), multicast, and other non-public ranges
  - Supports chaining through a corporate `upstream_proxy` via `internal/egressproxy` with `O_NOFOLLOW` secret/CA loading, zero direct fallback, and no SOCKS5 `0x00` auth downgrade.
  - Caps pre-handshake pending TLS connections (`32` default), closes pending sockets immediately on shutdown, and forwards raw TLS bytes end-to-end without TLS MITM decryption.

- **Secret-Injecting Egress Relay (`internal/egressrelay/`)**:
  - Keeps all upstream API credentials outside sandbox containers.
  - Supports explicit target ports (`1..65535`), operator-pinned private services (`PinnedPrivateIP` / `AllowInternalHostname` + custom CA), corporate `UpstreamProxy`, and mutually exclusive secret sources (`secret_file`, `oauth2_m2m`, `sigv4`).

- **Explicit L7 Boundary**:
  - Because `:443` is SNI-level passthrough (no TLS MITM), the gateway cannot inspect encrypted HTTP `Host` / HTTP/2 `:authority` headers, paths, or encrypted redirects inside TLS tunnels.
  - Workloads requiring strict L7 host enforcement against shared-IP CDN domain fronting must use an explicit terminating L7 proxy.

### Image Digest Pinning Boundary

- **Production enforcement**: Production `sandbox serve` Docker runtime (`cmd/serve.go`) requires a `@sha256:` pinned `runtime.docker.image`. Production Provider, Product, and Browser roles also enforce digest verification.
- **Local Composable default**: `config/composable.go` defaults to `require_pinned_images = false` for local development convenience, with explicit opt-in via `composable.require_pinned_images = true` and `sandbox capability validate --require-pinned-images`.
- **Fail-closed production rule**: Enabling digest pinning does **not** permit running Local Composable in `application.mode = "production"`, which remains unconditionally fail-closed (`cmd/composable.go`).

### Process Listener Bounds

- **Public Browser Gateway (`gateway/edge/server.go`)**: Enforces TLS 1.3 HTTP/1.1 with an explicit `MaxConnections` cap.
- **Public Product API (`productapi/process/server.go`)**: Enforces an in-process connection cap (`256` default) shared across `/api/`, Web BFF, and `/livez` / `/readyz`.
- **Private Guest Listener (`productapi/process/private_guest.go`)**: `PrivateGuestServer` runs on a physically separate bounded mTLS listener.

---

## Identity, Internal mTLS, Secrets & Break-Glass

- **API admission**: Provider and Product endpoints authenticate callers before parsing request bodies, bound request sizes, and enforce `DisallowUnknownFields()`.
- **Internal mTLS / PKI**: Service-to-service traffic uses short-lived workload certificates issued by the internal PKI / certificate controller and served via local Unix-socket workload TLS agents.
- **CRL & mid-session revocation**: Browser action ingress, CDP fencing, and gateway revocation terminate active sessions fail-closed when revocation propagates or when witness/CRL freshness degrades.
- **PostgreSQL witness role (`sandbox_witness`)**: Restricted to `SELECT` and column-scoped `UPDATE` only. `INSERT`, `CREATE`, `TEMPORARY`, and `SET ROLE` are denied and verified at startup.
- **Scoped secret files & KMS**:
  - Local secret files loaded via `internal/secretfile` require exact `0600` permissions (rejecting group/world-readable modes).
  - Kubernetes/container secret mounts use read-only (`0400`/`0440`) volume permissions or scoped KMS references (`internal/secretref`).
  - All secrets are redacted from errors, logs, metrics, and DTOs.
- **Emergency Break-Glass**: Mediated by `break-glass-controller` / `break-glass-operator`, plus ADR 0054 dual approval in Enterprise Fleet.

---

## Supply Chain & CI Posture Verification (By Workflow)

- **Reproducible multi-platform builds**: The root `Dockerfile` builds static Go binaries (`CGO_ENABLED=0 -trimpath -buildvcs=false`) on digest-pinned base images for `linux/amd64` and `linux/arm64/v8`.

### Workflow Coverage & Claims

| Workflow | Trigger | Scope & Supply-Chain Boundary |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` | PR / `main` push (path-gated) + nightly full sweep | Locked Provider/Product contracts & conformance, 4-shard parallel `go test -race -shuffle=on`, `go vet`, `nofleet` & `verify-posture`, SDK/example tests, plus path-gated PostgreSQL, Docker, macOS supervisor, GHCR provenance, and real-binary `product-execution-integration` E2E tests |
| `.github/workflows/composable-e2e.yml` | PR / `main` push (Composable paths) + nightly | Runs `scripts/linux-composable-smoke.sh` on Linux |
| `.github/workflows/postgres-witness-integration.yml` | PR / `main` push (`gateway/**`) + nightly | Runs least-privilege PostgreSQL witness + Valkey rollback integration tests |
| `.github/workflows/application-image.yml` | Manual dispatch | Generates CycloneDX SBOMs, SLSA provenance, license compliance reports, signed supply-chain evidence bundles, and tamper-negative checks; production roles support fail-closed startup preflight (`internal/artifactverify`) |
| `.github/workflows/dockerhub.yml` | Tag push / manual validation | Builds and verifies multi-arch profile images (`full`, `coding-dev`, `egress-gateway`, `vscode`, `jupyter`). Manual dispatch validates locally; matching tag pushes publish to Docker Hub with digest verification and smoke checks. Uses `provenance: false` (does **not** claim the SLSA bundle from `application-image.yml`) |

- **Manual-dispatch E2E workflows**: `browser-e2e.yml`, `reference-e2e.yml`, `platform-candidate-e2e.yml`, `shared-capacity-e2e.yml`, `durable-revocation-e2e.yml`, `downstream-fencing-e2e.yml`, `downstream-fencing-v2-e2e.yml`, `postgres-controlled-restore-e2e.yml`, and `application-image.yml`. Having a workflow file in `.github/workflows/` does not imply every PR ran that suite.

---

## Reproducible Security & Fault Verification Matrix (L1–L4)

Evidence levels are strictly separated so unit tests are never conflated with real host or cluster proof:

- **L1 (Unit / Component)**: Pure Go in-process tests with `-race` and deterministic static posture checks (`verify-posture` checks YAML/manifest structure, not live cluster enforcement).
- **L2 (Single-Host Docker / Postgres Integration)**: Real Docker Engine / PostgreSQL containers (`-tags=integration` or Linux smoke script).
- **L3 (Multi-Process `e2e/` Module)**: Separate Go module ([`e2e/go.mod`](../e2e/go.mod), see [`e2e/README.md`](../e2e/README.md); **not** run by root `go test ./...`) driving real external processes (Valkey, PostgreSQL, Provider, Gateway, Browser).
- **L4 (Target Production Cluster / Host)**: Live multi-node Kubernetes CNI, node-level gVisor/Kata runtime, and host firewall / packet-path checks validated in the operator's target environment.

| Threat Area | Core Control & Assertion | Level | Commands | Remaining Limitation |
| :--- | :--- | :---: | :---: | :--- |
| **E-01 · DNS Rebinding & Private IP / IMDS Egress** | Single DNS resolution + `ValidateResolvedIPs` (`To4()`) / `ValidateResolvedAddr` block private, IMDS, IPv4-mapped IPv6, and non-public ranges before dialing IP literal | **L1** | [E-01](#verify-e01) | Does not replace host `iptables`/`nftables` Docker bridge packet checks (L4) |
| **E-04 / E-06 · TLS Slowloris, Pending Cap, Shutdown Drain & Gateway Process** | Pending TLS cap (`32`), shutdown close, HTTP cap (`64`), DNS/connect QPS, byte caps, and real unprivileged `sandbox-egress-gateway` container checks | **L1 / L2** | [E-04 / E-06](#verify-e04-e06) | Engineering baseline defaults, not cluster-scale load limits; no external L4 bridge bypass test |
| **E-05 · Egress Credential Rotation & Revocation Drain** | Credential/witness drift or lease revocation latches and drains active tunnels fail-closed | **L1** | [E-05](#verify-e05) | L1 in-process tests only; cross-process egress rotation/drain L3 is not yet automated |
| **T-01 / T-03 / T-04 · Cross-Tenant Isolation, Five-Tuple Fencing & Snapshots** | Same workspace IDs across tenants map to distinct paths; stale/cross-tenant mutations and tampered snapshots fail closed | **L1** | [T-01 / T-03 / T-04](#verify-t01-t04) | Local Composable is dev-only (fail-closed in prod); real Docker mounts need L2/L4 |
| **T-02 / S-05 · Provider & Product Auth, Replay Guard & Listener Cap** | mTLS/JWS & Ed25519 auth before body parse; JTI replay blocked; bounded Product public listener (plaintext & TLS 1.3) | **L1** | [T-02 / S-05](#verify-t02-s05) | `/livez` and `/readyz` share the public Product listener cap; add edge rate limits in prod |
| **P-01 · Opt-In Product -> Provider Coding Execution & Reconciliation** | TLS 1.3 mTLS + Ed25519 admission, single-binding retirement, idempotent dispatch, closed error classification, and zero-container teardown | **L1 / L2** | [P-01](#verify-p01) | Covers v2 `coding_shell` vertical (`amd64` CI, `arm64` local); Browser/Desktop & multi-node K8s are separate |
| **G-01..G-09 / T-05 · Browser CDP Fencing, Revocation & Edge TLS** | Old upstream closes before higher activation dials; per-action CDP authorization; active streams drop on revocation | **L1 / L3** | [G-01..G-09 / T-05](#verify-g01-g09) | Full L3 suites are manual workflows needing Docker/Valkey/PostgreSQL + locked checkout (`e2e/internal/lock`) |
| **L-01..L-10 · Fail-Closed Production Gates, Shutdown & Erasure** | Production rejects fake runtime, Local Composable, and uncomposed capabilities; crash-idempotent erasure receipts | **L1 / L2 / L3** | [L-01..L-10](#verify-l01-l10) | Docker daemon crash/restart recovery and 100+ concurrent cluster fault injection remain L4 |
| **K-05..K-09 · K8s `RuntimeClass`, Pod Security & Static Posture** | `gvisor`/`kata-clh` handler allowlist, `preconditions.uid` atomic replacement, PVC ownership, and Kyverno/Tetragon/NetworkPolicy YAML posture | **L1** | [K-05..K-09](#verify-k05-k09) | Static YAML & fake-client checks only; live CNI, Kyverno, and node microVMs require L4 |
| **E-02 / K-01..K-04 · Live Docker Bridge Bypass & Cluster Isolation** | Verify containers cannot bypass Egress Gateway to host ports, Docker API, cloud IMDS, or peer tenant networks | **L4** | Operator checks | **Not verified by unit tests**; required on target host/cluster before hostile multi-tenant prod |

### Copy-Safe Verification Commands

All commands below use plain unescaped regex syntax in fenced blocks so they copy identically from rendered pages and raw Markdown files.

<a id="verify-e01"></a>
#### E-01 · DNS Rebinding & Private IP / IMDS Egress

Checks single DNS resolution, `ValidateResolvedIPs` (`To4()` IPv4 normalization and private/loopback/link-local/IMDS/multicast/non-public IP blocking), and `ValidateResolvedAddr` (direct IPv4-mapped IPv6 rejection) across both egress core and relay paths:

```bash
go test -race -v -count=1 ./internal/egresscore -run '^TestDialContextSingleResolutionAndBlockedIPRanges$'
go test -race -v -count=1 ./internal/egressrelay -run '^TestRelayEndToEndHeadersSecretsRedirectsAndDNSBlocking$'
```

<a id="verify-e04-e06"></a>
#### E-04 / E-06 · TLS Slowloris, Pending Cap, Shutdown Drain & Gateway Process

Checks bounded pending TLS (`32`), immediate shutdown socket close, bounded HTTP listener (`64`), QPS/byte caps, and real unprivileged `sandbox-egress-gateway` enforcement (`:53`/`:80`/`:443`, `healthcheck`, pending saturation/recovery, `SIGTERM` drain, and stderr JSON audit flush). Note: L2 container tests do not cover external internet or L4 Docker bridge bypass paths.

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

Checks in-process credential/witness guards and tunnel revocation draining. Note: `durable-revocation-e2e` covers Browser Gateway revocation, not cross-process egress credential rotation.

```bash
go test -race -v -count=1 ./internal/egress -run '^Test(CredentialGuard|PostgresOwnGuard|WitnessRoleGuard)'
go test -race -v -count=1 ./internal/egresscore -run '^Test(QPSLimiterAndTunnelRegistryRevocation|DynamicPolicyControllerPhaseTighteningDrainsViolatingTunnels)$'
```

<a id="verify-t01-t04"></a>
#### T-01 / T-03 / T-04 · Cross-Tenant Isolation & Snapshot Integrity

Checks per-tenant workspace path isolation, five-tuple fencing against cross-tenant or stale mutations, negative security acceptance cases, and snapshot tamper detection:

```bash
go test -race -v -count=1 ./internal/composable -run '^Test(MultiTenantSameWorkspaceIDIsolationAndNoGenerationOracle|TenantOwnershipAndFiveTupleFencingPreventCrossTenantOrStaleMutation|PlatformNegativeSecurityAcceptanceMatrix|WorkspaceSnapshotsRollbackCloneTenantIsolationAndTamperDetection)$'
```

<a id="verify-t02-s05"></a>
#### T-02 / S-05 · Provider & Product Auth, Replay Guard & Public Listener Cap

Checks pre-body authentication, duplicate security header rejection, mutation JTI replay blocking, and bounded listener concurrency on both public and private guest servers:

```bash
go test -race -v -count=1 ./provider/admission -run '^TestProtectedOperationGate'
go test -race -v -count=1 ./productapi/tokenidentity -run '^TestProductionIdentity'
go test -race -v -count=1 ./productapi/v1 -run '^TestHandler(AuthenticatesBeforeBodyAuthority|RejectsDuplicateSecurityHeaders|AcceptsStrictBrowserSessionAuthorityRequest)$'
go test -race -v -count=1 ./productapi/process -run '^Test(PublicListenerCapacityRecoveryAndCancel|PublicListenerGracefulShutdownWhileOccupied|PrivateGuestServerCapacityClosesExcessAndReopensAfterClose)$'
```

<a id="verify-p01"></a>
#### P-01 · Opt-In Product -> Provider Coding Execution & Bounded Reconciliation

Covers opt-in v2 `provider_execution` (`coding_shell`): TLS 1.3 mTLS + Ed25519 admission, single-binding retirement, prepared-dispatch idempotency, closed `(status, code, retryable)` error classification, schema-validated termination, and verified zero-container teardown.

> [!NOTE]
> **Material Revocation & Reload Policy (v2)**
>
> - At startup, the Product execution assembly pins each Provider execution binding's digest, revision, and version.
> - If any required binding fails, expires, is revoked, or rotates at runtime, the dependency monitor flips `/readyz` to `503` and gates both Provider admission signing and background execution workers fail-closed.
> - Transient agent outages recover automatically when the identical pinned binding returns healthy; rotated static v2 keys stay blocked until a process restart reloads the updated bindings.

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

Checks downstream fencing, per-action CDP authorization, revocation stream teardown, and TLS 1.3 edge listener enforcement:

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

Checks fail-closed production startup guards, shutdown revocation ordering, crash-idempotent verifiable erasure receipts, Docker integration, and controlled PostgreSQL restore:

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

Checks `gvisor`/`kata-clh` handler allowlist validation, `preconditions.uid` atomic replacement, PVC ownership, and static Kyverno/Tetragon/NetworkPolicy YAML posture:

```bash
go test -race -v -count=1 ./driver/kubernetes -run '^Test(BatchCK8sHandlerAllowlistAnchorMonotonicityAndQuantityGrammar|KubernetesPodSchedulingSecurityContextAndLiveRouting|KubernetesUIDPreconditionedDeleteRestartPolicyAndTerminalReplacement|KubernetesAnchorEnforcementPruningAndProductionTLS)$'
go run ./cmd/verify-posture -root .
```

> [!TIP]
> **Guard against false-green `go test -run`**: Always confirm the output lists concrete `--- PASS:` test cases (never `[no tests to run]`) and does not rely on skipped integration tests.

---

## Explicit Non-Claims

`sandbox` explicitly **does NOT claim**:

- **`hostile_workload_isolation`**: Linux namespace, cgroup, capability-drop, and seccomp isolation on a shared kernel does not replace hardware-virtualized VM/microVM isolation against hostile kernel-exploit workloads.
- **L7 HTTPS Host Inspection on Transparent `:443` Egress**: Transparent TLS egress enforces SNI + validated public IP pinning without TLS MITM decryption.
- **Zero-Latency Global Revocation Across Network Partitions**: Revocation and authority freshness checks fail closed when propagation or witness checks degrade, rather than promising instantaneous 0ms termination across arbitrary partitions.
- **Automatic Cloud IAM / HSM Bootstrap**: First-operation PKI/KMS bootstrap remains an operator responsibility in each deployment environment.

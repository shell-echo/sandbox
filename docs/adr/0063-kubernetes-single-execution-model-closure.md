# ADR 0063: Kubernetes Single Execution Model Closure and Sanitized Cluster Observation

- **Status**: Accepted
- **Date**: 2026-12-25
- **Supersedes / Extends**: Extends ADR 0057 (Dual-Mode Architecture), ADR 0059 (Core/Addons Boundaries), ADR 0061 (Quotas & Metering), ADR 0062 (Hibernation & Verifiable Erasure)

## Context

`driver/kubernetes` and `podruntime` already provide the hardened multi-container
`RuntimePodSpec` (`supervisor` + `worker` + optional `browser` + custom user
sidecars), dependency-free Kubernetes REST client, and mutually authenticated
Ed25519 in-Pod supervisor/worker RPC stack. However, four gaps kept the
Kubernetes execution path from operating as a closed, production-grade single
execution model:

1. **Cluster capability & PVC verification**: `RESTClient` lacked live
   `RuntimeClass` discovery (`GET /apis/node.k8s.io/v1/runtimeclasses`), API
   readiness checks (`GET /readyz`), ServiceAccount token-file reload for
   projected 1-hour tokens, and live `PersistentVolumeClaim` ownership/capacity
   verification (`PVCVerifier`).
2. **RuntimePod lifecycle & Pod-UID-pinned execution**: `Driver` built
   `RuntimePodSpec` but did not expose `CreateRuntimeSlotPod`,
   `ReplaceTerminalRuntimeSlotPod`, `ResolveSupervisorEndpoint`,
   `WaitSupervisorReady`, or a Pod-UID-pinned `RuntimePodExecutor` connecting
   `driver/kubernetes` to `podruntime/client`.
3. **Configuration & fail-closed boundaries**: `config.RuntimeDriver` only
   supported `fake` and `docker`, leaving no strict, fail-closed
   `[runtime.kubernetes]` configuration schema.
4. **Sanitized multi-node Fleet observation**: Fleet Console lacked a
   Kubernetes read-only `InventorySource` capable of projecting multi-node
   managed Pods into sanitized Tier-2 operational metadata without exposing
   `PodIP`, `PodUID`, `NodeName`, `Namespace`, or raw Kubernetes diagnostics.

## Decision

### 1. Closed Kubernetes Single Execution Model (`driver/kubernetes`)

- **Hardened Multi-Container RuntimePod as the Single Execution Unit**:
  - `Driver.CreateRuntimeSlotPod`, `Driver.ReplaceTerminalRuntimeSlotPod`, and
    `Driver.DeleteSlotPodWithUID` manage the complete lifecycle of multi-container
    `RuntimePodSpec` workloads (`supervisor`, `worker`, optional `browser`,
    optional hardened sidecars).
  - Pod names are deterministically derived from the case-sensitive ownership
    tuple `(tenant_id, workspace_id, slot_id)` as valid RFC 1123 DNS labels
    ($\le 63$ characters), eliminating cross-tenant and case-folding collisions
    in shared namespaces. All Kubernetes labels (including `LabelSlotHash` and
    RFC-safe `LabelSlotID`) are validated against Kubernetes 63-character label
    value syntax even for 128-character or punctuation-edged `SlotID`s.
  - Creation captures the Kubernetes API-server-assigned `metadata.uid` via
    `CreateRuntimePodWithUID` and records a trusted creation-time
    `SlotIdentityAnchor` (`PodUID`, `RuntimeClassName`, `IsolationProfile`,
    `InstanceID`, `BootGeneration`), which can also be hydrated from an
    authoritative control-plane store via `RegisterSlotAnchor`.
  - Replacement strictly validates the new `RuntimePodPlan`, verifies existing
    Pod controller/tenant/workspace/slot ownership and strictly monotonic
    `SlotGeneration`, confirms terminal phase, deletes the old Pod via atomic
    Kubernetes API `preconditions.uid`, waits for the terminating UID to
    disappear (aborting if a concurrent replacement with a newer generation
    appears), and submits the replacement.
  - Legacy single-container `SlotPlan` PVC mounts fail closed if `PVCVerifier`
    is nil, and `VerifyWorkspacePVC` requires `status.phase == "Bound"` with
    verified bound capacity parsed via exact rational Kubernetes Quantity
    semantics (`big.Rat`, supporting fractional/scientific/milli values with
    ceiling rounding and overflow rejection).
- **Restore-First Readiness Separation (Zero Boot Deadlock)**:
  - By default (`RuntimePodPlan.InitialReady == false`), `supervisor` starts in
    `StateRestoreReady` (`/restore-ready` = 200, `/readyz` = 503).
    `Driver.ResolveRestoreEndpoint` / `WaitRestoreReady` verify ownership,
    RuntimeClass, creation-time UID anchor, `Phase == "Running"`, zero
    restarts, and valid `PodIP` without requiring Kubernetes `Ready=True`.
  - `RuntimePodExecutor.RestoreClientForSlot` returns a restricted
    `*RestoreClient` exposing ONLY `/restore-ready`, epoch/receipt setup,
    resumable workspace import/commit, and `SetStateReady` (zero `Exec` or
    arbitrary file-write access). Once workspace hydration commits with
    `MarkReady: true` (or `SetStateReady`), `/readyz` turns `Ready=True` and
    `ClientForSlot` opens normal execution. Brand-new empty workspaces can
    explicitly opt into `RuntimePodPlan.InitialReady = true`.
- **Fail-Closed Cluster Discovery, Handler Verification & Token Refresh (`RESTClient`)**:
  - `InClusterRESTClientConfig()` loads `KUBERNETES_SERVICE_HOST` / `PORT`
    (validated IP/hostname and port `1..65535`), non-empty bounded CA bundle
    (never silently falling back to system CAs on an empty CA file), and
    projected ServiceAccount token file (`BearerTokenFile`) with fd-verified
    bounded reads and context-cancellable single-flight rotation supporting
    atomic kubelet `..data` symlink swaps.
  - `RESTClient` implements `RuntimePodUIDClient`, `PVCVerifier`,
    `ClusterCapabilitiesDiscoverer`, and `RuntimeClassInfoDiscoverer`
    (`ListRuntimeClassInfos` reading both `metadata.name` and `handler`).
  - `Driver.DiscoverAndVerifyCluster(ctx)` serializes concurrent discovery
    calls, invalidates cached classes on error, and rejects hardened or
    microVM `RuntimeClass` entries whose `handler` is not a trusted gVisor
    (`runsc*`) or Kata/Firecracker (`kata*`/`firecracker`) engine.
  - Distinct sentinels (`ErrPodListTruncated`, `ErrRuntimeClassListTruncated`,
    `ErrResponseTooLarge`, `ErrAPIAuthDenied`) ensure permanent errors fail
    fast instead of spinning polling loops.
- **Zero-Body Pre-Flight Peer Authentication, TLS Binding & Pod-UID-Pinned RPC (`RuntimePodExecutor`)**:
  - `podruntime/client.Client` disables HTTP redirects and ambient proxy
    environment variables by default.
  - Before returning any client or transmitting any command, environment
    variable, or file body, `RuntimePodExecutor` verifies `SlotKeyMaterial`
    (`InstanceID`, `BootGeneration`) against any registered `SlotIdentityAnchor`
    (mandatory when `RequireIdentityAnchor` is enabled, as in
    `NewProductionRuntimePodExecutor`) and executes a zero-body
    `VerifyPeerIdentity` Ed25519 + `X-Sandbox-Pod-UID` handshake pinned to the
    verified Pod UID and `ServerPubKey`.
  - **Transport-layer boundary**: End-to-end zero-byte payload protection across
    mid-connection Pod IP reuse requires TLS/mTLS (`RequireTLS: true` / `https`,
    enforced by `NewProductionRuntimePodExecutor`). Plaintext `http` provides
    pre-flight peer verification and mutual per-request Ed25519 authentication,
    but does not protect payload confidentiality across a mid-flight TCP
    reconnection to a reassigned IP.
  - Cross-node workspace migration (`SyncWorkspaceBetweenSlots` and
    `SyncWorkspaceToRestoreSlot`) binds `srcWorkspaceID == dstWorkspaceID == opts.WorkspaceID`
    and verifies source manifest stability across transfer.
  - Enterprise manifests (`deploy/kubernetes/enterprise/`) include dedicated
    least-privilege `sandbox-control-plane` ServiceAccount (`Role` / `RoleBinding`
    for namespaced `pods` and `persistentvolumeclaims`, `ClusterRole` /
    `ClusterRoleBinding` for read-only `node.k8s.io` `runtimeclasses`),
    non-root `fsGroup: 1000` with `0440` projected token/CA mounts, and explicit
    bidirectional TCP `:8443` NetworkPolicy rules between `control-plane` and
    managed workload Pods while keeping workload Pods at
    `automountServiceAccountToken: false`.

### 2. Optional Fail-Closed Configuration & Core Separation (`config/runtime_k8s.go`, `cmd/k8s_driver.go`)

- Add `runtime.driver = "kubernetes"` and `[runtime.kubernetes]` to
  `config/runtime.go` and `config.tpl.toml` while keeping default
  `runtime.driver = "fake"` and existing Docker Solo behavior unchanged. Local
  single-host `sandbox serve` `/instances` intentionally rejects
  `runtime.driver = "kubernetes"` fail-closed; `cmd.NewKubernetesDriverFromConfig`
  (in always-compiled `cmd/k8s_driver.go`, available in `-tags nofleet` Core
  builds) constructs the validated Kubernetes driver and verifies configured
  `default_isolation_profile` availability at startup when
  `verify_runtime_classes = true`. `sandbox fleet serve` actively wires this
  factory for read-only sanitized Kubernetes observation (`k8ssource`); wiring
  `RuntimePodExecutor` (`NewProductionRuntimePodExecutor`) and
  `CreateRuntimeSlotPod` into an Enterprise workload-scheduling API server
  entrypoint builds directly on these verified library primitives.
- Strictly reject unknown TOML keys, invalid Kubernetes label `controller_id`,
  non-clean/traversal seccomp paths, identical hardened/microVM RuntimeClass
  names, invalid API ports, plaintext non-loopback HTTP `api_base_url`,
  non-clean/relative secret or CA file paths, and identical
  `supervisor_auth_secret` and `bootstrap_token_secret`.

### 3. Sanitized Kubernetes Fleet `InventorySource` (`internal/fleet/k8ssource`)

- **Strict Dependency Inversion & Architecture Guard**:
  - `internal/fleet/k8ssource` depends ONLY on `internal/fleet` and its own
    narrow read-only `PodObserver` interface — enforced by both
    `fleet-k8ssource-containment` and an explicit direct repo-local import
    allowlist test (`TestK8sSourceDirectRepoImportAllowlist`) in
    `internal/archguard`.
  - Composition-root Fleet wiring lives in `cmd/k8s_source.go`
    (`//go:build !nofleet`), preserving clean `-tags nofleet` Core builds.
- **Tier-2 Sanitization & Honest Degradation**:
  - Managed Pods are verified against `ExpectedControllerID` and aggregated by
    `(TenantHash, WorkspaceHash)` into sanitized `fleet.RawWorkspace` /
    `fleet.RawSlot` views.
  - `PodIP`, `PodUID`, `NodeName`, `Namespace`, container images, and raw
    Kubernetes event strings NEVER enter Fleet DTOs or Prometheus labels;
    `CapabilityID` and `NetworkPolicyRef` pass through closed operational
    allowlists so arbitrary label strings can never smuggle node/environment
    identifiers.
  - Missing/invalid attribution labels, mismatched controller IDs, duplicate
    slots, or truncated Pod lists set `Degraded = true` so `Overview` reports
    `completeness: "partial"` honestly.
  - Workspace states aggregate across all member slots (e.g., all-`Succeeded`
    Pods report `"destroyed"`, never `"ready"`), prolonged `Running + NotReady`
    exceeding threshold escalates to failed/degraded, and Pod timestamps never
    fabricate user idle duration (`LastActivityUnknown = true`).

## Consequences

- Enterprise Kubernetes deployments gain a hardened, fail-closed single
  execution foundation from strict config -> handler-verified `RuntimeClass`
  & bound-PVC verification -> collision-free multi-node `RuntimePod`
  scheduling -> restore-first hydration & zero-body-authenticated
  Pod-UID-pinned Ed25519 RPC execution -> sanitized Fleet read-only cluster
  visibility.
- Pure Sandbox Core (`-tags nofleet`) retains `cmd.NewKubernetesDriverFromConfig`
  with zero Fleet dependencies, and Solo Docker workflows remain completely
  unaffected.

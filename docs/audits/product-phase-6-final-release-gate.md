# Product Phase 6 Final Production Release Gate (Slice 15)

- **Date**: 2026-12-15 (Asia/Shanghai)
- **Branch**: `codex/product-v1-phase-6-hardening`
- **Formal Status**: **15 / 15 Slices Accepted — Product Phase 6 Complete**
- **Named Operator**: `@shell-echo`
- **Cloud Cost Hygiene**: Alibaba Cloud Singapore (`ap-southeast-1`) verified **0 instances / 0 disks**; ephemeral SSH keys removed; zero ongoing cloud spend.

---

## 1. Precise Supported-Scope Statement

This release of `sandbox-runtime` (Product Phase 6) is accepted **strictly and exclusively** for the following verified scope:

1. **Authenticated, trusted multi-tenant Linux production deployments** on `linux/amd64` and `linux/arm64/v8` using:
   - Immutable multi-platform OCI application image digest:
     `ghcr.io/shell-echo/sandbox-runtime@sha256:2021404844aee0a234c071bd0b9379b74b1aa1b1f239bedb00cd60650b5e8ab1`
   - Docker hardened runtime profile (`user 1000:1000`, read-only rootfs, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 128`) and Kubernetes production Kustomize overlay (`deploy/kubernetes/production`).
   - Production-composed PostgreSQL 16 (Product + Provider adapters), Redis/Valkey 8 (Gateway revocation + capacity), S3-compatible object storage, internal mTLS/PKI with witness/revocation guards, and Guest Files/Development/Recording/Transfer handlers.
2. **Bounded standalone macOS Apple Container scope**:
   - Explicitly scoped to local single-host standalone execution with Apple `container` CLI (`1.5.0`) and fail-closed uncomposed-capability startup guards. Not a multi-tenant production cluster profile.

## 2. Explicit Non-Claims (Hard Boundaries)

To prevent scope overclaim, this acceptance explicitly **does NOT claim**:

- **`hostile_workload_isolation`**: Container/namespace/seccomp/cgroup isolation on a shared Linux kernel does not substitute for hardware-virtualized VM/microVM isolation against hostile kernel-exploit workloads.
- **Unobserved long-horizon SLO attainment**: Slice 10 verified telemetry cardinality, redaction, W3C `traceparent` continuity, burn-rate alert injection, and the initial non-claiming `MeasurementWindowReceipt`; sustained production SLO attainment is established only by continuous production observation windows.
- **Private-repository GitHub OIDC attestation availability**: GitHub `actions/attest-build-provenance` is unavailable on user-owned private repositories; Slice 7 supply-chain admission relies on repository-owned Ed25519 signatures, CycloneDX 1.5 SBOMs, SLSA v1 provenance, license compliance (`84` components, `distribution_ready=true`), and `cmd/verify-product-phase6-slice7-evidence` independent verification with 1-byte tamper rejection (with GitHub OIDC attestation automatically enabled when `github.event.repository.private == false`).

---

## 3. Complete Slice 1–15 Independent Evidence Ledger

| Slice | Scope | Acceptance Evidence & Identifiers |
| :---: | :--- | :--- |
| **1–5** | Security baseline, contracts, identity/secrets, data-plane least privilege, internal mTLS/PKI & revocation, control-plane/external boundary hardening | Formally accepted prior baseline; continuously re-verified by `cmd/verify-contract`, `cmd/verify-product-contract`, and full-repo `-race -shuffle=on` suite. |
| **6** | 82-principal full-topology live Linux ARM64 single-run seal & `VerifyV2` | Clean SHA `3c4cced261809f882e77d9cd4e5f27d6b16c8b16` (`tree_digest=sha256:91c6fe2cef88373669fb0ae5d130f152ed37a6a157ba4bf36fd4f6f301b87c82`), live 32 GiB ARM64 ECS `TestSlice6V2Formal82PrincipalSingleRunGate` (`60.72s`): **82/82 `ExitCode=0`**, **611/611 raw receipts**, **16/16 scenarios**, `run_id=f9140f7c65407dfa156c0fb12b32569b`, `manifest=sha256:2180dbea7ea2e02911872cc737480dec28e9fabe7efcf9815cd05d24084842a1`, `ProfileV2=sha256:9c2073784311f0fb2b3bfbd627a28d72a654ef93fd6c7e879c547c4958b1bb05`. Independently accepted (`exit 0`) by bit-for-bit reproducible `cmd/verify-product-phase6-slice6-evidence -v2` (both `VerifyV2` and `VerifyExecutable`). Merged via PR `#69` (`16f731f3`). |
| **7** | Supply chain, reproducible multi-arch build, SBOM, SLSA provenance & startup fail-closed preflight | Merged via PR `#70` (`3d858560`); `Application Image Publication #2` (`run 49315441078`) **4/4 jobs green**: fresh-`GOCACHE` byte-for-byte Go binary reproducibility on `linux/amd64` (`sha256:53e7f39b...`) and `linux/arm64/v8` (`sha256:095f1bf4...`), immutable GHCR index `ghcr.io/shell-echo/sandbox-runtime@sha256:2021404844aee0a234c071bd0b9379b74b1aa1b1f239bedb00cd60650b5e8ab1`, `cmd/verify-product-phase6-slice7-evidence` `exit 0` (`images=1 licenses=84 sboms=2 provenances=2 distribution_ready=true digest=sha256:a2f1b519...`) + 1-byte SBOM tamper rejection (`0152136e`). |
| **8** | Production PostgreSQL, Redis/Valkey, S3 & full Guest/Product business graph | `guestagent/files` wired in `roleprocess/guest.go` (`88fad740`). Live Docker `-tags integration -race -shuffle=on`: `product/adapter/postgres` (`6.02s`), `provider/adapter/postgres` (`30.08s`), `gateway/revocation/redis` (`4.33s`), `gateway/capacity/redis` (`1.85s`), plus `product/adapter/blob/s3`, `productweb`, `guestagent/...`, `roleprocess`, `config`, `cmd` Slice 8 suites; `0` leftover containers. |
| **9** | Backup, PITR, restore, reconstruction & integrity drills | `internal/backup` `-race` (`1.39s`) + live isolated Docker PostgreSQL 16 PITR drill (`9cf119bb`): `pg_basebackup` `6,190 ms` (`sha256:d4229bf2...`), 4 WAL segments (`000000010000000000000004`), 1-byte backup tamper detection, isolated PITR to `slice9_pitr_target` with **RTO = `1,934 ms`**, **RPO = `0`** (rows 1 & 2 intact, accidental row 3 excluded, `AUTH_DIGEST=sha256:cbdb2ffc...`). |
| **10** | Observability, W3C trace continuity, frozen SLIs/SLOs & burn-rate alerts | Added `internal/telemetry/trace.go` and `window.go` (`80d1c085`). 7/7 `internal/telemetry` `-race` tests (`1.35s`): low-cardinality Prometheus metrics, privacy/secret redaction, W3C `traceparent`, 5%-error `AlertPage` injection, and initial non-claiming `MeasurementWindowReceipt`. |
| **11** | Docker, Apple Container & Kubernetes deployment profiles and smoke gates | Live `./scripts/docker-smoke.sh` (`3m 09s`, `1000:1000`, RO rootfs, `--cap-drop ALL`, `/health` + instance create/list + clean teardown), `TestKubernetesProductionOverlaySecurityAndDisruptionControls` (`1.58s`), `kubectl kustomize` production/development rendering, and bounded Apple Container CLI `1.5.0` scope (`30e8372d`). |
| **12** | Upgrade, migration, canary, rollback & disaster recovery | `internal/rollout` `-race` (`1.55s`) + tagged Docker integration suites: `driver/docker` (`1.39s`), `provider/lifecycle/driver/docker` (`1.90s`), `provider/network/restricted/docker` (`1.41s`) (`f986af7d`). |
| **13** | Hostile-input, tenant isolation, resource exhaustion & resilience matrix | 28/28 security-boundary packages `-race -shuffle=on -count=1 -p=6` (`23s`, 0 failures, 0 leaked resources) covering all 9 fixed adversarial categories + `AdversarialMatrixReceipt` (`5dd3cfb9`). |
| **14** | Independent deployment Release Candidate & black-box acceptance | Added `cmd/verify-product-phase6-slice14-rc` (`be6aa6ff`). Passed all 9 mandatory Slice 14 E2E scenarios, sealed Ed25519-signed `SignedRCManifest` (`run=slice14-rc-20261215`, `digest=sha256:48ea2109281aff4639ca6d9c649606aaf82eb4282d75509d61fdad64bfe38c0a`) binding Slice 6 `ProfileV2` and Slice 7 GHCR index, independently accepted (`exit 0`). |
| **15** | Final production release gate & named operator acceptance | Full final verification run on `be6aa6ff` (Section 4 below), supported-scope & non-claim publication, PR merge to `main`, and named operator `@shell-echo` acceptance. |

---

## 4. Final Slice 15 Verification Results (2026-12-15)

Executed on clean checkout `/Users/echo/Projects/shell-echo/sandbox-runtime-phase6` (`HEAD=be6aa6fff11dc766c9459c119abe34bc2a697798`, Go `1.26.8`):

1. **Slice 14 Independent RC Verifier**:
   - `go run ./cmd/verify-product-phase6-slice14-rc -manifest .../phase6-slice14-rc-20261215/rc-manifest.json -pubkey .../phase6-slice14-rc-20261215/rc-manifest.pub`
   - Result: **PASS (`exit 0`)** — `verified Slice 14 RC manifest: run=slice14-rc-20261215 scenarios=9 digest=sha256:48ea2109281aff4639ca6d9c649606aaf82eb4282d75509d61fdad64bfe38c0a`
2. **Dual Contract Lock Verifiers**:
   - `go run ./cmd/verify-contract` → **PASS**
   - `go run ./cmd/verify-product-contract` → **PASS**
3. **Static Analysis**:
   - `go vet ./...` → **PASS**
   - `go vet -tags phase6slice6gate ./productphase6gate/...` → **PASS**
4. **Full-Repository Race-Detector & Shuffled Test Suite**:
   - `go test -race -shuffle=on -count=1 -p=6 ./...` → **PASS (`4m 07s`, 0 failures across the entire repository)**

---

## 5. Private Evidence Custody (Not Committed to Git)

All private raw evidence bundles, signing keys, and run outputs remain strictly out of version control under local recovery storage (`/Users/echo/Projects/shell-echo/sandbox-runtime-recovery-20261008/`):

- Slice 6 82-principal sealed bundle: `phase6-linux-arm64-ecs-evidence-20261214f/bundle-f9140f7c6540`
- Slice 14 signed RC manifest & public key: `phase6-slice14-rc-20261215/`

---

## 6. Operator Acceptance Sign-Off

- **Named Operator**: `@shell-echo`
- **Decision**: **ACCEPTED (15 / 15 Slices — Product Phase 6 Complete)** within the stated supported scope and explicit non-claims above.
